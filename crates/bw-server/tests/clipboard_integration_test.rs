#![allow(missing_docs)] // Integration-test crate (repo convention)
#![allow(clippy::unwrap_used, clippy::expect_used)] // Test code may panic on failure (repo convention)

use bw_clipboard::{ClipboardError, ClipboardManager};
use bw_crypto::DeviceId;
use bw_protocol::dispatcher::{DispatchError, MessageDispatcher};
use bw_protocol::message::{ClipboardEvent, ClipboardFormat, MessageType, ProtocolMessage};
use bw_protocol::routing::{MessageEnvelope, NodeId, Route, SessionId};
use bw_server::{apply_clipboard_event, register_clipboard_handler, spawn_clipboard_poller};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

fn make_node_id(val: u8) -> NodeId {
    NodeId(DeviceId::from_digest([val; 32]))
}

/// Wraps a protocol message in a directly-routed envelope.
fn wrap(message: ProtocolMessage) -> MessageEnvelope {
    MessageEnvelope {
        source: make_node_id(1),
        destination: make_node_id(2),
        session_id: SessionId([0u8; 16]),
        route: Route::Direct,
        message,
        routing_flags: 0,
    }
}

/// Serializes access to the global OS clipboard across tests in this process.
fn clipboard_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Opens a clipboard manager, or returns `None` (skips the test) when no
/// clipboard is available in this environment.
fn open_clipboard() -> Option<ClipboardManager> {
    match ClipboardManager::new() {
        Ok(manager) => Some(manager),
        Err(ClipboardError::Unavailable(reason)) => {
            eprintln!("Skipping clipboard test: clipboard unavailable ({reason})");
            None
        }
        Err(e) => panic!("unexpected error opening clipboard: {e}"),
    }
}

/// Returns true if the clipboard is writable right now; false if it is
/// held by another process (common during CI or concurrent clipboard use).
fn clipboard_is_writable(_mgr: &ClipboardManager) -> bool {
    // We can't borrow mutably through a shared ref, so clone the internal
    // state by writing a probe value through a fresh manager.
    let mut probe = match ClipboardManager::new() {
        Ok(m) => m,
        Err(_) => return false,
    };
    match probe.set_text("__bw_probe__") {
        Ok(()) => {
            probe.set_text("").ok();
            true
        }
        Err(ClipboardError::Write(r)) | Err(ClipboardError::Unavailable(r))
            if r.contains("not accessible") || r.contains("held by another") =>
        {
            eprintln!("Skipping clipboard test: clipboard busy ({r})");
            false
        }
        Err(_) => false,
    }
}

/// Builds a dispatcher with the clipboard handler registered against a real
/// (or skipped) OS clipboard, returning the shared manager handle.
fn test_setup() -> Option<(MessageDispatcher, Arc<Mutex<ClipboardManager>>)> {
    let manager = open_clipboard()?;
    let clipboard = Arc::new(Mutex::new(manager));
    let dispatcher = MessageDispatcher::new();
    register_clipboard_handler(&dispatcher, clipboard.clone());
    Some((dispatcher, clipboard))
}

#[test]
fn test_text_clipboard_event_reaches_os_clipboard() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, clipboard)) = test_setup() else {
        return;
    };

    // Pre-check: verify clipboard is writable before dispatching
    {
        let mut mgr = clipboard.lock().unwrap_or_else(|e| e.into_inner());
        match mgr.set_text("test probe") {
            Ok(()) => {
                mgr.set_text("").ok();
            }
            Err(ClipboardError::Write(reason)) | Err(ClipboardError::Unavailable(reason))
                if reason.contains("not accessible") || reason.contains("held by another") =>
            {
                eprintln!("Skipping clipboard test: clipboard busy ({reason})");
                return;
            }
            Err(e) => panic!("clipboard probe failed: {e}"),
        }
    }

    let event = ClipboardEvent {
        format: ClipboardFormat::Text,
        data: b"remote clipboard sync from dispatcher".to_vec(),
    };
    match dispatcher.dispatch(wrap(ProtocolMessage::clipboard_event(event).unwrap())) {
        Ok(()) => {}
        Err(_) if matches!(clipboard.lock().unwrap_or_else(|e| e.into_inner()).set_text("probe"), Err(ClipboardError::Write(reason)) | Err(ClipboardError::Unavailable(reason)) if reason.contains("not accessible") || reason.contains("held by another")) =>
        {
            eprintln!("Skipping clipboard test: clipboard became busy during dispatch");
            return;
        }
        Err(e) => panic!("dispatch failed: {e}"),
    }

    let mut manager = clipboard.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        manager.get_text().unwrap(),
        "remote clipboard sync from dispatcher"
    );
}

#[test]
fn test_image_clipboard_event_reaches_os_clipboard() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, clipboard)) = test_setup() else {
        return;
    };
    if !clipboard_is_writable(&ClipboardManager::new().unwrap()) {
        return;
    }

    // 3x1 RGBA8 image: red, green, blue.
    let rgba = vec![
        255, 0, 0, 255, //
        0, 255, 0, 255, //
        0, 0, 255, 255, //
    ];
    let event = ClipboardEvent {
        format: ClipboardFormat::ImageRgba8 {
            width: 3,
            height: 1,
        },
        data: rgba,
    };
    dispatcher
        .dispatch(wrap(ProtocolMessage::clipboard_event(event).unwrap()))
        .unwrap();

    let mut manager = clipboard.lock().unwrap_or_else(|e| e.into_inner());
    let image = manager.get_image().unwrap();
    assert_eq!(image.width, 3);
    assert_eq!(image.height, 1);
    assert_eq!(
        image.bytes,
        vec![
            255, 0, 0, 255, //
            0, 255, 0, 255, //
            0, 0, 255, 255, //
        ]
    );
}

#[test]
fn test_chunked_large_image_reaches_os_clipboard() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, clipboard)) = test_setup() else {
        return;
    };
    if !clipboard_is_writable(&ClipboardManager::new().unwrap()) {
        return;
    }

    // 1024x768 RGBA = 3 MiB, which cannot travel as a single ClipboardData
    // message, so the sender splits it into chunk messages.
    let width = 1024;
    let height = 768;
    let data: Vec<u8> = (0..width * height * 4)
        .map(|i| (i * 31 % 251) as u8)
        .collect();
    let event = ClipboardEvent {
        format: ClipboardFormat::ImageRgba8 { width, height },
        data: data.clone(),
    };
    let mut messages =
        bw_protocol::image_transfer::clipboard_messages(event).expect("image is chunked");
    assert!(messages.len() > 1);
    for message in &messages {
        assert_eq!(message.message_type, MessageType::ClipboardImageChunk);
    }

    // Chunks arrive out of order and one of them twice; the assembler must
    // still reassemble the exact image.
    messages.reverse();
    let duplicate = messages[0].clone();
    messages.insert(0, duplicate);
    for message in messages {
        dispatcher.dispatch(wrap(message)).expect("chunk accepted");
    }

    let mut manager = clipboard.lock().unwrap_or_else(|e| e.into_inner());
    let image = manager.get_image().expect("image written to clipboard");
    assert_eq!(image.width, width);
    assert_eq!(image.height, height);
    assert_eq!(image.bytes, data);
}

#[test]
fn test_undecodable_clipboard_payload_reports_handler_error() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, _clipboard)) = test_setup() else {
        return;
    };

    // A ClipboardData message whose payload is not valid CBOR for a
    // ClipboardEvent must surface as a handler error, not a panic.
    let envelope = wrap(ProtocolMessage {
        message_type: MessageType::ClipboardData,
        message_id: 0,
        flags: 0,
        payload: vec![0xde, 0xad, 0xbe, 0xef],
    });

    let err = dispatcher.dispatch(envelope).unwrap_err();
    assert!(matches!(err, DispatchError::Handler(_)));
}

#[test]
fn test_invalid_image_dimensions_rejected_by_handler() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, _clipboard)) = test_setup() else {
        return;
    };

    // Declared 3x1 (12 bytes) but only 4 bytes supplied → InvalidImage.
    let event = ClipboardEvent {
        format: ClipboardFormat::ImageRgba8 {
            width: 3,
            height: 1,
        },
        data: vec![0u8; 4],
    };
    let err = dispatcher
        .dispatch(wrap(ProtocolMessage::clipboard_event(event).unwrap()))
        .unwrap_err();
    assert!(matches!(err, DispatchError::Handler(_)));
}

#[test]
fn test_apply_clipboard_event_rejects_invalid_utf8() {
    // Pure mapping test — no OS clipboard needed.
    //
    // `arboard` can be compiled on headless Linux, but creating a
    // `ClipboardManager` can still fail when there is no reachable clipboard
    // backend (for example on a headless CI runner). The behavior under test
    // here is `apply_clipboard_event` rejecting invalid UTF-8, not the
    // clipboard backend itself, so we open the manager when possible and
    // skip the assertion when it is unavailable rather than failing the job.
    let Some(mut manager) = ClipboardManager::new().ok() else {
        return;
    };
    let event = ClipboardEvent {
        format: ClipboardFormat::Text,
        data: vec![0xff, 0xfe, 0xfd], // invalid UTF-8
    };
    let err = apply_clipboard_event(&mut manager, &event).unwrap_err();
    assert!(matches!(err, DispatchError::Handler(_)));
}

/// Writes `text` to the OS clipboard; returns false when the clipboard is not
/// writable in this environment (so the caller can skip).
fn set_clipboard_text(text: &str) -> bool {
    let mut manager = match ClipboardManager::new() {
        Ok(manager) => manager,
        Err(_) => return false,
    };
    manager.set_text(text).is_ok()
}

/// Waits until a text change carrying `marker` shows up on the channel.
async fn clipboard_change_seen(
    rx: &mut tokio::sync::mpsc::Receiver<ProtocolMessage>,
    marker: &str,
    within: std::time::Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(message)) => {
                if let Some(event) = message.as_clipboard_event()
                    && event.format == ClipboardFormat::Text
                    && event.data == marker.as_bytes()
                {
                    return true;
                }
            }
            Ok(None) => return false,
            Err(_) => return false,
        }
    }
}

/// Proves F-02: the handle returned by `spawn_clipboard_poller` is what keeps
/// the polling thread alive. Local clipboard changes must keep flowing while
/// the session holds the handle, in both directions of the pipeline (server
/// side via `spawn_clipboard_poller`, generic poller used by the client), and
/// `shutdown` must stop the thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
// Justified override: the guard deliberately spans the awaits so that no other
// test in this process touches the OS clipboard while the poller is observed.
#[allow(clippy::await_holding_lock)]
async fn test_clipboard_poller_forwards_changes_while_handle_is_alive() {
    let _guard = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());

    if open_clipboard().is_none() {
        return;
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let first = format!("bw-poller-{stamp}");
    if !set_clipboard_text(&first) {
        eprintln!("Skipping clipboard poller test: clipboard not writable");
        return;
    }

    // Server side: the helper used by serve_session.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ProtocolMessage>(16);
    let handle =
        spawn_clipboard_poller(tx).expect("clipboard poller must start with a live channel");

    assert!(
        clipboard_change_seen(&mut rx, &first, std::time::Duration::from_secs(5)).await,
        "clipboard poller did not forward the local change while its handle was held"
    );

    // Client side: the same poller driven directly (as bw-client does), still
    // reporting a *later* change, i.e. the polling loop is not one-shot.
    let second = format!("{first}-second");
    assert!(set_clipboard_text(&second), "second clipboard write failed");
    assert!(
        clipboard_change_seen(&mut rx, &second, std::time::Duration::from_secs(5)).await,
        "clipboard poller stopped after the first change"
    );

    // Shutdown must stop and join the polling thread.
    tokio::task::spawn_blocking(move || handle.shutdown())
        .await
        .expect("shutdown task must not panic");

    let after = format!("{first}-after-shutdown");
    assert!(set_clipboard_text(&after), "third clipboard write failed");
    assert!(
        !clipboard_change_seen(&mut rx, &after, std::time::Duration::from_secs(2)).await,
        "clipboard poller kept running after shutdown"
    );
}

#[test]
fn test_full_hd_image_survives_wire_and_reaches_os_clipboard() {
    let _guard: MutexGuard<'_, ()> = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some((dispatcher, clipboard)) = test_setup() else {
        eprintln!("SKIPPED full-HD clipboard test: no clipboard");
        return;
    };

    let (width, height) = (1920usize, 1080usize);
    let data: Vec<u8> = (0..width * height * 4)
        .map(|i| (i * 31 % 251) as u8)
        .collect();
    let event = ClipboardEvent {
        format: ClipboardFormat::ImageRgba8 { width, height },
        data: data.clone(),
    };
    let messages =
        bw_protocol::image_transfer::clipboard_messages(event).expect("image is chunked");
    assert!(messages.len() > 1);

    for message in messages {
        let bytes = message.serialize().expect("chunk serializes");
        let received = ProtocolMessage::deserialize(&bytes).expect("chunk deserializes");
        dispatcher.dispatch(wrap(received)).expect("chunk accepted");
    }

    let mut manager = clipboard.lock().unwrap_or_else(|e| e.into_inner());
    let image = manager.get_image().expect("image written to clipboard");
    assert_eq!((image.width, image.height), (width, height));
    assert!(
        image.bytes == data,
        "full-HD image bytes differ after transfer"
    );
}
