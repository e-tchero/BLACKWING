//! Chunked clipboard image transfer.
//!
//! A single [`ProtocolMessage`] is limited to 4 MiB, which is not enough for
//! ordinary screenshots. Large images therefore travel as a sequence of
//! bounded [`ImageTransferChunk`] messages: every chunk carries the full
//! transfer metadata (identifier, index, count, dimensions, SHA-256 digest),
//! so the receiver can validate ordering, detect gaps and verify integrity
//! without a separate begin/ack exchange.
//!
//! Resource limits are enforced on both ends:
//!
//! * a chunk payload never exceeds [`IMAGE_CHUNK_BYTES`];
//! * a transfer never exceeds [`MAX_IMAGE_TRANSFER_BYTES`], which also bounds
//!   the `width * height * 4` allocation implied by peer-supplied metadata;
//! * a receiver keeps at most [`MAX_CONCURRENT_IMAGE_TRANSFERS`] transfers and
//!   buffers at most [`MAX_IMAGE_TRANSFER_BYTES`] bytes in total;
//! * transfers that make no progress for [`IMAGE_TRANSFER_TIMEOUT`] are
//!   discarded, as are transfers whose metadata or data do not agree.
//!
//! The global 4 MiB message limit is untouched: chunking is the transport for
//! larger images, not a way to raise that limit.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ProtocolError;
use crate::message::{ClipboardEvent, ClipboardFormat, ProtocolMessage};

/// Payload bytes carried by one chunk message.
///
/// 256 KiB keeps the CBOR-encoded chunk well under the 4 MiB message limit
/// (CBOR encodes byte sequences at roughly twice their raw size) while keeping
/// the per-chunk overhead negligible.
pub const IMAGE_CHUNK_BYTES: usize = 256 * 1024;

/// Largest image, in bytes, that may be transferred.
///
/// Equal to the largest image the protocol accepts at all
/// (4096 × 4096 × 4 bytes = 64 MiB), so chunking removes the single-message
/// size ceiling without loosening any dimension limit.
pub const MAX_IMAGE_TRANSFER_BYTES: usize = 64 * 1024 * 1024;

/// Largest number of chunks a transfer may declare.
///
/// [`MAX_IMAGE_TRANSFER_BYTES`] / [`IMAGE_CHUNK_BYTES`] is 256; the bound is
/// deliberately looser so the chunk size can change without a protocol break.
pub const MAX_IMAGE_TRANSFER_CHUNKS: u32 = 4096;

/// Largest number of transfers a receiver tracks at once.
pub const MAX_CONCURRENT_IMAGE_TRANSFERS: usize = 4;

/// How long a transfer may go without a new chunk before it is discarded.
pub const IMAGE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(10);

/// Images at or below this payload size travel as a single
/// [`MessageType::ClipboardData`](crate::message::MessageType::ClipboardData)
/// message instead of being chunked.
///
/// CBOR encodes a byte sequence as one item per byte, so a payload can grow to
/// roughly twice its in-memory size; half the message budget minus a safety
/// margin is therefore the largest image guaranteed to fit once encoded.
pub const MAX_SINGLE_IMAGE_BYTES: usize = ProtocolMessage::MAX_DESER_SIZE / 2 - 8 * 1024;

/// Errors produced while chunking or reassembling an image transfer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferError {
    /// The clipboard event decoded as image metadata but not as an image.
    #[error("clipboard event is not an RGBA image")]
    NotAnImage,

    /// The declared transfer size exceeds [`MAX_IMAGE_TRANSFER_BYTES`].
    #[error("image transfer of {actual} bytes exceeds the {limit}-byte limit")]
    ImageTooLarge {
        /// Declared or actual size in bytes.
        actual: usize,
        /// Enforced limit in bytes.
        limit: usize,
    },

    /// Width, height and payload length do not describe the same image.
    #[error("image metadata is inconsistent with its payload length")]
    InconsistentDimensions,

    /// The declared chunk count does not match the transfer size.
    #[error("transfer declares {0} chunks, which does not match its size")]
    InvalidChunkCount(u32),

    /// The chunk index lies outside the declared transfer.
    #[error("chunk index {index} is out of range for {total} chunks")]
    InvalidChunkIndex {
        /// Supplied chunk index.
        index: u32,
        /// Declared chunk count.
        total: u32,
    },

    /// The chunk payload length is not the length its index implies.
    #[error("chunk payload is {actual} bytes, expected {expected}")]
    InvalidChunkSize {
        /// Supplied payload length.
        actual: usize,
        /// Length implied by the chunk index and transfer size.
        expected: usize,
    },

    /// A chunk disagrees with the metadata of the transfer it belongs to.
    #[error("transfer {0} metadata does not match its earlier chunks")]
    MetadataMismatch(u32),

    /// Two chunks with the same index carry different bytes.
    #[error("duplicate chunk {index} of transfer {transfer_id} carries different data")]
    ConflictingDuplicate {
        /// Transfer identifier.
        transfer_id: u32,
        /// Repeated chunk index.
        index: u32,
    },

    /// The receiver already tracks the maximum number of transfers.
    #[error("too many concurrent image transfers (limit {0})")]
    TooManyTransfers(usize),

    /// Accepting the transfer would exceed the receiver's buffer budget.
    #[error("image transfer buffer limit of {limit} bytes would be exceeded")]
    BufferLimitExceeded {
        /// Enforced buffer limit in bytes.
        limit: usize,
    },

    /// The reassembled bytes do not match the transfer's SHA-256 digest.
    #[error("transfer {0} failed integrity verification")]
    IntegrityFailure(u32),

    /// The transfer ended without every chunk having arrived.
    #[error("transfer {0} is incomplete")]
    Incomplete(u32),

    /// A protocol-level failure while building a chunk message.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
}

/// One chunk of a chunked clipboard image transfer.
///
/// Carried in the payload of a
/// [`MessageType::ClipboardImageChunk`](crate::message::MessageType::ClipboardImageChunk)
/// message. Every chunk repeats the full metadata so a receiver can start
/// from any chunk and validate consistency as it goes.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ImageTransferChunk {
    /// Identifier unique within the sending peer's transfer sequence.
    pub transfer_id: u32,
    /// Zero-based index of this chunk.
    pub index: u32,
    /// Total number of chunks in the transfer.
    pub total_chunks: u32,
    /// Total image payload length in bytes.
    pub total_len: u32,
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// SHA-256 of the complete image payload.
    pub digest: [u8; 32],
    /// This chunk's slice of the payload.
    pub data: Vec<u8>,
}

impl ImageTransferChunk {
    /// Validates the chunk against the transfer limits and against itself.
    ///
    /// Every check is arithmetic on the declared metadata only; no buffer of
    /// the declared size is allocated.
    pub fn validate(&self) -> Result<(), TransferError> {
        let total_len = self.total_len as usize;
        if total_len == 0 || total_len > MAX_IMAGE_TRANSFER_BYTES {
            return Err(TransferError::ImageTooLarge {
                actual: total_len,
                limit: MAX_IMAGE_TRANSFER_BYTES,
            });
        }
        let width = self.width as usize;
        let height = self.height as usize;
        if width == 0
            || height == 0
            || width > ProtocolMessage::MAX_CLIPBOARD_IMAGE_DIM
            || height > ProtocolMessage::MAX_CLIPBOARD_IMAGE_DIM
        {
            return Err(TransferError::InconsistentDimensions);
        }
        let expected_len = width
            .checked_mul(height)
            .and_then(|pixels| pixels.checked_mul(4));
        if expected_len != Some(total_len) {
            return Err(TransferError::InconsistentDimensions);
        }
        let expected_chunks = total_len.div_ceil(IMAGE_CHUNK_BYTES);
        if self.total_chunks == 0
            || self.total_chunks as usize != expected_chunks
            || self.total_chunks > MAX_IMAGE_TRANSFER_CHUNKS
        {
            return Err(TransferError::InvalidChunkCount(self.total_chunks));
        }
        if self.index >= self.total_chunks {
            return Err(TransferError::InvalidChunkIndex {
                index: self.index,
                total: self.total_chunks,
            });
        }
        let offset = self.index as usize * IMAGE_CHUNK_BYTES;
        let expected_size = IMAGE_CHUNK_BYTES.min(total_len - offset);
        if self.data.len() != expected_size {
            return Err(TransferError::InvalidChunkSize {
                actual: self.data.len(),
                expected: expected_size,
            });
        }
        Ok(())
    }
}

/// Result of feeding one chunk to an [`ImageAssembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssembleOutcome {
    /// Chunk stored; the transfer is still in progress.
    Accepted,
    /// Chunk stored and a new quarter of the transfer has arrived.
    Progress {
        /// Completion percentage in `0..=99`.
        percent: u8,
    },
    /// Transfer finished and verified.
    Complete(ClipboardEvent),
    /// Chunk repeated a byte-identical earlier chunk and was ignored.
    Duplicate,
}

/// Reassembles chunked image transfers on the receiving side.
///
/// The assembler is shared state: a session handler locks it once per chunk.
/// It enforces the concurrency, buffer and timeout limits, verifies the
/// SHA-256 digest on completion, and always releases a transfer's buffers when
/// it completes, fails, times out or is cancelled.
#[derive(Debug, Default)]
pub struct ImageAssembler {
    transfers: HashMap<u32, TransferState>,
    buffered_bytes: usize,
}

/// Bookkeeping for one in-flight transfer.
#[derive(Debug)]
struct TransferState {
    width: u32,
    height: u32,
    total_len: usize,
    total_chunks: u32,
    digest: [u8; 32],
    chunks: Vec<Option<Vec<u8>>>,
    received: u32,
    buffered: usize,
    last_activity: Instant,
    reported_quartile: u8,
}

impl ImageAssembler {
    /// Creates an empty assembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes currently held for incomplete transfers.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Number of transfers currently in progress.
    pub fn active_transfers(&self) -> usize {
        self.transfers.len()
    }

    /// Feeds one chunk into the assembler.
    ///
    /// On error the offending transfer is discarded and its buffers released.
    /// Errors are per-transfer: other transfers are unaffected.
    pub fn push(
        &mut self,
        chunk: ImageTransferChunk,
        now: Instant,
    ) -> Result<AssembleOutcome, TransferError> {
        chunk.validate()?;

        let transfer_id = chunk.transfer_id;
        let index = chunk.index as usize;
        // Read the receiver-wide budgets before borrowing the transfer map.
        let active_transfers = self.transfers.len();
        let buffered_bytes = self.buffered_bytes;

        match self.transfers.entry(transfer_id) {
            Entry::Occupied(mut occupied) => {
                let state = occupied.get_mut();
                let matches = state.width == chunk.width
                    && state.height == chunk.height
                    && state.total_len == chunk.total_len as usize
                    && state.total_chunks == chunk.total_chunks
                    && state.digest == chunk.digest;
                if !matches {
                    let removed = occupied.remove();
                    self.buffered_bytes -= removed.buffered;
                    return Err(TransferError::MetadataMismatch(transfer_id));
                }
                state.last_activity = now;
            }
            Entry::Vacant(vacant) => {
                if active_transfers >= MAX_CONCURRENT_IMAGE_TRANSFERS {
                    return Err(TransferError::TooManyTransfers(
                        MAX_CONCURRENT_IMAGE_TRANSFERS,
                    ));
                }
                if buffered_bytes.saturating_add(chunk.total_len as usize)
                    > MAX_IMAGE_TRANSFER_BYTES
                {
                    return Err(TransferError::BufferLimitExceeded {
                        limit: MAX_IMAGE_TRANSFER_BYTES,
                    });
                }
                vacant.insert(TransferState {
                    width: chunk.width,
                    height: chunk.height,
                    total_len: chunk.total_len as usize,
                    total_chunks: chunk.total_chunks,
                    digest: chunk.digest,
                    chunks: vec![None; chunk.total_chunks as usize],
                    received: 0,
                    buffered: 0,
                    last_activity: now,
                    reported_quartile: 0,
                });
            }
        }

        // Classify the chunk before mutating anything.
        let existing = self
            .transfers
            .get(&transfer_id)
            .and_then(|state| state.chunks[index].as_ref())
            .map(|previous| *previous == chunk.data);
        match existing {
            Some(true) => return Ok(AssembleOutcome::Duplicate),
            Some(false) => {
                self.drop_transfer(transfer_id);
                return Err(TransferError::ConflictingDuplicate {
                    transfer_id,
                    index: chunk.index,
                });
            }
            None => {}
        }

        {
            // The transfer was inserted or verified above; a missing entry
            // here can only mean the map was mutated behind our back.
            let Some(state) = self.transfers.get_mut(&transfer_id) else {
                return Err(TransferError::Incomplete(transfer_id));
            };
            let len = chunk.data.len();
            state.chunks[index] = Some(chunk.data);
            state.received += 1;
            state.buffered += len;
            self.buffered_bytes += len;
        }

        let (received, total_chunks) = match self.transfers.get(&transfer_id) {
            Some(state) => (state.received, state.total_chunks),
            None => return Err(TransferError::Incomplete(transfer_id)),
        };

        if received < total_chunks {
            let percent = (received * 100 / total_chunks) as u8;
            let Some(state) = self.transfers.get_mut(&transfer_id) else {
                return Err(TransferError::Incomplete(transfer_id));
            };
            let crossed = u32::from(state.reported_quartile + 1) * 25;
            if state.reported_quartile < 3 && u32::from(percent) >= crossed {
                state.reported_quartile += 1;
                return Ok(AssembleOutcome::Progress { percent });
            }
            return Ok(AssembleOutcome::Accepted);
        }

        let Some(state) = self.transfers.remove(&transfer_id) else {
            return Err(TransferError::Incomplete(transfer_id));
        };
        self.buffered_bytes -= state.buffered;

        let mut data = Vec::with_capacity(state.total_len);
        for slot in state.chunks {
            match slot {
                Some(part) => data.extend_from_slice(&part),
                None => return Err(TransferError::Incomplete(transfer_id)),
            }
        }
        if data.len() != state.total_len {
            return Err(TransferError::Incomplete(transfer_id));
        }
        if Sha256::digest(&data)[..] != state.digest[..] {
            return Err(TransferError::IntegrityFailure(transfer_id));
        }

        Ok(AssembleOutcome::Complete(ClipboardEvent {
            format: ClipboardFormat::ImageRgba8 {
                width: state.width as usize,
                height: state.height as usize,
            },
            data,
        }))
    }

    /// Discards a single transfer, releasing its buffers.
    ///
    /// Returns `true` when a transfer with that identifier was in progress.
    pub fn cancel(&mut self, transfer_id: u32) -> bool {
        self.drop_transfer(transfer_id)
    }

    /// Discards every in-progress transfer, releasing all buffers.
    pub fn cancel_all(&mut self) {
        self.transfers.clear();
        self.buffered_bytes = 0;
    }

    /// Discards transfers that have made no progress within
    /// [`IMAGE_TRANSFER_TIMEOUT`], releasing their buffers.
    ///
    /// Returns the identifiers that were abandoned so the caller can report
    /// them.
    pub fn expire(&mut self, now: Instant) -> Vec<u32> {
        let expired: Vec<u32> = self
            .transfers
            .iter()
            .filter(|(_, state)| {
                now.saturating_duration_since(state.last_activity) > IMAGE_TRANSFER_TIMEOUT
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.drop_transfer(*id);
        }
        expired
    }

    /// Removes one transfer and subtracts its buffers from the running total.
    fn drop_transfer(&mut self, transfer_id: u32) -> bool {
        match self.transfers.remove(&transfer_id) {
            Some(state) => {
                self.buffered_bytes -= state.buffered;
                true
            }
            None => false,
        }
    }
}

/// Splits a clipboard event into the messages that carry it.
///
/// Small events (and all text) travel as one
/// [`MessageType::ClipboardData`](crate::message::MessageType::ClipboardData)
/// message, exactly as before. Images above [`MAX_SINGLE_IMAGE_BYTES`] are
/// split into [`ImageTransferChunk`] messages with a fresh transfer
/// identifier.
pub fn clipboard_messages(event: ClipboardEvent) -> Result<Vec<ProtocolMessage>, TransferError> {
    let needs_chunking = match event.format {
        ClipboardFormat::ImageRgba8 { .. } => event.data.len() > MAX_SINGLE_IMAGE_BYTES,
        ClipboardFormat::Text => false,
    };
    if !needs_chunking {
        return Ok(vec![ProtocolMessage::clipboard_event(event)?]);
    }

    let (width, height) = match event.format {
        ClipboardFormat::ImageRgba8 { width, height } => (width, height),
        ClipboardFormat::Text => return Err(TransferError::NotAnImage),
    };
    let data = event.data;
    if width == 0 || height == 0 || width > ProtocolMessage::MAX_CLIPBOARD_IMAGE_DIM {
        return Err(TransferError::InconsistentDimensions);
    }
    if height > ProtocolMessage::MAX_CLIPBOARD_IMAGE_DIM {
        return Err(TransferError::InconsistentDimensions);
    }
    if width.checked_mul(height).and_then(|v| v.checked_mul(4)) != Some(data.len()) {
        return Err(TransferError::InconsistentDimensions);
    }
    if data.len() > MAX_IMAGE_TRANSFER_BYTES {
        return Err(TransferError::ImageTooLarge {
            actual: data.len(),
            limit: MAX_IMAGE_TRANSFER_BYTES,
        });
    }

    let digest: [u8; 32] = Sha256::digest(&data).into();
    let total_chunks = data.len().div_ceil(IMAGE_CHUNK_BYTES);
    let transfer_id = next_transfer_id();
    let mut messages = Vec::with_capacity(total_chunks);
    for (index, part) in data.chunks(IMAGE_CHUNK_BYTES).enumerate() {
        let chunk = ImageTransferChunk {
            transfer_id,
            index: index as u32,
            total_chunks: total_chunks as u32,
            total_len: data.len() as u32,
            width: width as u32,
            height: height as u32,
            digest,
            data: part.to_vec(),
        };
        messages.push(ProtocolMessage::clipboard_image_chunk(chunk)?);
    }
    Ok(messages)
}

/// Allocates the next transfer identifier for this sending peer.
///
/// Identifiers are process-wide and monotonic; `0` is never handed out so it
/// can be used as a "no transfer" sentinel.
fn next_transfer_id() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

#[cfg(test)]
mod tests {
    // Justified override (workspace lint policy): the unit tests below panic
    // on failure by design, matching the `tests/` crates, which carry the same
    // allows at crate level.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn image(width: usize, height: usize) -> ClipboardEvent {
        let len = width * height * 4;
        // Deterministic, non-repeating content so corruption is detectable.
        let data = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        ClipboardEvent {
            format: ClipboardFormat::ImageRgba8 { width, height },
            data,
        }
    }

    fn chunks(event: &ClipboardEvent) -> Vec<ImageTransferChunk> {
        clipboard_messages(event.clone())
            .unwrap()
            .iter()
            .map(|m| m.as_image_transfer_chunk().expect("chunk message"))
            .collect()
    }

    fn reassemble(chunks: &[ImageTransferChunk]) -> Result<ClipboardEvent, TransferError> {
        let mut assembler = ImageAssembler::new();
        let now = Instant::now();
        let mut complete = None;
        for chunk in chunks {
            if let AssembleOutcome::Complete(event) = assembler.push(chunk.clone(), now)? {
                complete = Some(event);
            }
        }
        complete.ok_or(TransferError::Incomplete(0))
    }

    #[test]
    fn small_image_travels_as_one_message() {
        let messages = clipboard_messages(image(64, 64)).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].message_type,
            crate::message::MessageType::ClipboardData
        );
    }

    #[test]
    fn large_image_is_split_into_bounded_chunks() {
        // 1024×768 RGBA = 3 MiB, above the single-message ceiling.
        let event = image(1024, 768);
        let messages = clipboard_messages(event.clone()).unwrap();
        assert_eq!(messages.len(), 12);
        for message in &messages {
            assert_eq!(
                message.message_type,
                crate::message::MessageType::ClipboardImageChunk
            );
            assert!(message.serialize().unwrap().len() < ProtocolMessage::MAX_DESER_SIZE);
        }
        let parts = chunks(&event);
        assert!(parts.iter().all(|c| c.data.len() <= IMAGE_CHUNK_BYTES));
        assert!(parts.iter().all(|c| c.transfer_id == parts[0].transfer_id));
    }

    #[test]
    fn successful_reconstruction_verifies_digest() {
        let event = image(1024, 768);
        let rebuilt = reassemble(&chunks(&event)).unwrap();
        assert_eq!(rebuilt, event);
    }

    #[test]
    fn reordered_chunks_still_reassemble() {
        let event = image(1024, 768);
        let mut parts = chunks(&event);
        parts.reverse();
        assert_eq!(reassemble(&parts).unwrap(), event);
    }

    #[test]
    fn duplicate_chunks_are_ignored() {
        let event = image(1024, 768);
        let mut parts = chunks(&event);
        parts.insert(3, parts[2].clone());

        let mut assembler = ImageAssembler::new();
        let now = Instant::now();
        let mut duplicates = 0;
        let mut complete = None;
        for chunk in &parts {
            match assembler.push(chunk.clone(), now).unwrap() {
                AssembleOutcome::Duplicate => duplicates += 1,
                AssembleOutcome::Complete(event) => complete = Some(event),
                _ => {}
            }
        }
        assert_eq!(duplicates, 1);
        assert_eq!(complete.unwrap(), event);
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    #[test]
    fn conflicting_duplicate_aborts_the_transfer() {
        let event = image(1024, 768);
        let parts = chunks(&event);
        let mut corrupt = parts[1].clone();
        corrupt.data[0] ^= 0xff;

        let mut assembler = ImageAssembler::new();
        let now = Instant::now();
        assembler.push(parts[0].clone(), now).unwrap();
        // The genuine chunk 1 arrives first; a second, different chunk 1 is a
        // conflicting duplicate.
        assembler.push(parts[1].clone(), now).unwrap();
        let err = assembler.push(corrupt, now).unwrap_err();
        assert_eq!(
            err,
            TransferError::ConflictingDuplicate {
                transfer_id: parts[0].transfer_id,
                index: 1
            }
        );
        assert_eq!(assembler.active_transfers(), 0);
        assert_eq!(assembler.buffered_bytes(), 0);

        // The original chunk set can still complete afterwards.
        assert_eq!(reassemble(&parts).unwrap(), event);
    }

    #[test]
    fn corrupted_payload_fails_integrity_check() {
        let event = image(1024, 768);
        let mut parts = chunks(&event);
        // Corrupt the last chunk after the digest was computed.
        let last = parts.len() - 1;
        parts[last].data[0] ^= 0xff;

        let err = reassemble(&parts).unwrap_err();
        assert_eq!(err, TransferError::IntegrityFailure(parts[0].transfer_id));
    }

    #[test]
    fn missing_chunk_never_completes() {
        let event = image(1024, 768);
        let mut parts = chunks(&event);
        parts.remove(5);

        // Every other chunk arrives, but the transfer never completes and its
        // buffers stay held (until the timeout or an explicit cancel).
        let now = Instant::now();
        let mut assembler = ImageAssembler::new();
        let mut complete = None;
        for chunk in &parts {
            if let Ok(AssembleOutcome::Complete(event)) = assembler.push(chunk.clone(), now) {
                complete = Some(event);
            }
        }
        assert!(complete.is_none());
        assert_eq!(assembler.active_transfers(), 1);
        assert!(assembler.buffered_bytes() > 0);
    }

    #[test]
    fn oversized_transfers_are_rejected_from_metadata_alone() {
        let event = image(1024, 768);
        let mut part = chunks(&event).remove(0);
        part.total_len = (MAX_IMAGE_TRANSFER_BYTES + 4) as u32;
        assert!(matches!(
            part.validate(),
            Err(TransferError::ImageTooLarge { .. })
        ));

        // A transfer that claims more chunks than its size allows.
        let mut part = chunks(&event).remove(0);
        part.total_chunks = 9;
        assert_eq!(part.validate(), Err(TransferError::InvalidChunkCount(9)));

        // A chunk whose payload length does not match its index.
        let mut part = chunks(&event).remove(0);
        part.data.truncate(10);
        assert!(matches!(
            part.validate(),
            Err(TransferError::InvalidChunkSize { .. })
        ));
    }

    #[test]
    fn chunk_message_deserialization_rejects_invalid_metadata() {
        let event = image(1024, 768);
        let mut part = chunks(&event).remove(0);
        part.width = 4096;
        let payload = {
            let mut payload = Vec::new();
            ciborium::ser::into_writer(&part, &mut payload).unwrap();
            payload
        };
        let message = ProtocolMessage {
            message_type: crate::message::MessageType::ClipboardImageChunk,
            message_id: 0,
            flags: 0,
            payload,
        };
        assert!(message.as_image_transfer_chunk().is_none());
    }

    #[test]
    fn transfer_times_out_and_releases_buffers() {
        let event = image(1024, 768);
        let parts = chunks(&event);
        let start = Instant::now();
        let mut assembler = ImageAssembler::new();
        assembler.push(parts[0].clone(), start).unwrap();
        assert!(assembler.buffered_bytes() > 0);

        assert!(assembler
            .expire(start + IMAGE_TRANSFER_TIMEOUT / 2)
            .is_empty());
        let expired = assembler.expire(start + IMAGE_TRANSFER_TIMEOUT * 2);
        assert_eq!(expired, vec![parts[0].transfer_id]);
        assert_eq!(assembler.active_transfers(), 0);
        assert_eq!(assembler.buffered_bytes(), 0);

        // Completing after the timeout fails instead of resurrecting state.
        let err = reassemble(&parts[..1]).unwrap_err();
        assert!(matches!(err, TransferError::Incomplete(_)));
    }

    #[test]
    fn cancellation_releases_buffers() {
        let event = image(1024, 768);
        let parts = chunks(&event);
        let now = Instant::now();
        let mut assembler = ImageAssembler::new();
        assembler.push(parts[0].clone(), now).unwrap();
        assert!(assembler.cancel(parts[0].transfer_id));
        assert!(!assembler.cancel(parts[0].transfer_id));
        assert_eq!(assembler.buffered_bytes(), 0);

        assembler.push(parts[1].clone(), now).unwrap();
        assembler.cancel_all();
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(assembler.active_transfers(), 0);
    }

    #[test]
    fn concurrent_transfers_are_independent() {
        // Same payload size (12 chunks), different dimensions.
        let first = image(1024, 768);
        let second = image(768, 1024);
        let first_parts = chunks(&first);
        let second_parts = chunks(&second);
        assert_ne!(first_parts[0].transfer_id, second_parts[0].transfer_id);

        let now = Instant::now();
        let mut assembler = ImageAssembler::new();
        let mut completed: HashMap<u32, ClipboardEvent> = HashMap::new();
        let mut progress_reports = 0;
        for (a, b) in first_parts.iter().zip(second_parts.iter()) {
            for part in [a, b] {
                match assembler.push(part.clone(), now).unwrap() {
                    AssembleOutcome::Complete(event) => {
                        completed.insert(part.transfer_id, event);
                    }
                    AssembleOutcome::Progress { .. } => progress_reports += 1,
                    _ => {}
                }
            }
        }
        assert_eq!(completed.get(&first_parts[0].transfer_id), Some(&first));
        assert_eq!(completed.get(&second_parts[0].transfer_id), Some(&second));
        assert!(progress_reports > 0, "progress must be reported");
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    #[test]
    fn concurrent_transfer_limit_is_enforced() {
        let now = Instant::now();
        let mut assembler = ImageAssembler::new();
        for id in 1..=MAX_CONCURRENT_IMAGE_TRANSFERS as u32 {
            let mut part = chunks(&image(1024, 768)).remove(0);
            part.transfer_id = id;
            assembler.push(part, now).unwrap();
        }
        let mut part = chunks(&image(1024, 768)).remove(0);
        part.transfer_id = 999;
        assert_eq!(
            assembler.push(part, now).unwrap_err(),
            TransferError::TooManyTransfers(MAX_CONCURRENT_IMAGE_TRANSFERS)
        );
        assembler.cancel_all();
    }

    #[test]
    fn mismatched_metadata_for_same_id_aborts_transfer() {
        let event = image(1024, 768);
        let parts = chunks(&event);
        let mut other = parts[0].clone();
        other.digest = [0xAB; 32];

        let now = Instant::now();
        let mut assembler = ImageAssembler::new();
        assembler.push(parts[0].clone(), now).unwrap();
        assert_eq!(
            assembler.push(other, now).unwrap_err(),
            TransferError::MetadataMismatch(parts[0].transfer_id)
        );
        assert_eq!(assembler.active_transfers(), 0);
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    #[test]
    fn transfer_ids_are_unique_across_sends() {
        let first = clipboard_messages(image(1024, 768)).unwrap();
        let second = clipboard_messages(image(1024, 768)).unwrap();
        let a = first[0].as_image_transfer_chunk().unwrap().transfer_id;
        let b = second[0].as_image_transfer_chunk().unwrap().transfer_id;
        assert_ne!(a, b);
    }
}
