//! The OS clipboard abstraction.
//!
//! [`ClipboardManager`] wraps an [`arboard::Clipboard`] so callers never touch
//! the platform-specific clipboard directly. Text is exchanged as UTF-8
//! strings; images are exchanged as tightly-packed RGBA8 pixels via
//! [`ClipboardImage`].

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::error::ClipboardError;

/// Serialises every OS clipboard call in this process. Each session polls the
/// clipboard from its own thread, and the Windows clipboard is a single shared
/// resource.
static OS_CLIPBOARD: Mutex<()> = Mutex::new(());

fn os_clipboard() -> MutexGuard<'static, ()> {
    OS_CLIPBOARD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An owned RGBA8 image, the clipboard image representation used across
/// BLACKWING.
///
/// Pixels are stored row-major, four bytes per pixel (red, green, blue,
/// alpha), exactly matching `arboard::ImageData` and the protocol's
/// `ClipboardFormat::ImageRgba8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardImage {
    /// Image width in pixels.
    pub width: usize,
    /// Image height in pixels.
    pub height: usize,
    /// Tightly-packed RGBA8 pixels, exactly `width * height * 4` bytes.
    pub bytes: Vec<u8>,
}

impl ClipboardImage {
    /// Builds an image, validating that the pixel data length matches the
    /// declared dimensions.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::InvalidImage`] when `bytes.len()` is not
    /// exactly `width * height * 4`.
    pub fn new(width: usize, height: usize, bytes: Vec<u8>) -> Result<Self, ClipboardError> {
        let expected = width
            .checked_mul(height)
            .and_then(|area| area.checked_mul(4))
            .ok_or(ClipboardError::InvalidImage {
                width,
                height,
                len: bytes.len(),
            })?;
        if bytes.len() != expected {
            return Err(ClipboardError::InvalidImage {
                width,
                height,
                len: bytes.len(),
            });
        }
        Ok(Self {
            width,
            height,
            bytes,
        })
    }
}

/// Provides safe access to the OS clipboard.
///
/// `arboard` requires `&mut` for every operation (the clipboard may only be
/// opened by one thread at a time on Windows), so `ClipboardManager` exposes
/// the same mutating interface.
pub struct ClipboardManager {
    clipboard: arboard::Clipboard,
}

impl ClipboardManager {
    /// Opens the OS clipboard.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::Unavailable`] when the platform or desktop
    /// environment does not provide a clipboard (e.g. a headless session).
    pub fn new() -> Result<Self, ClipboardError> {
        let _os = os_clipboard();
        arboard::Clipboard::new()
            .map(|clipboard| Self { clipboard })
            .map_err(|e| ClipboardError::Unavailable(e.to_string()))
    }

    /// Returns the current clipboard text, if the clipboard holds UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::Read`] when the clipboard is empty, holds
    /// non-text content, or the platform cannot be read from.
    pub fn get_text(&mut self) -> Result<String, ClipboardError> {
        let _os = os_clipboard();
        self.clipboard
            .get_text()
            .map_err(|e| ClipboardError::Read(e.to_string()))
    }

    /// Places UTF-8 text onto the clipboard.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::Write`] when the text cannot be stored.
    pub fn set_text(&mut self, text: &str) -> Result<(), ClipboardError> {
        let _os = os_clipboard();
        retry_while_occupied(|| self.clipboard.set_text(text))
    }

    /// Returns the current clipboard image, if the clipboard holds one.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::Read`] when the clipboard is empty, holds
    /// non-image content, or the image format cannot be decoded.
    pub fn get_image(&mut self) -> Result<ClipboardImage, ClipboardError> {
        let _os = os_clipboard();
        let image = self
            .clipboard
            .get_image()
            .map_err(|e| ClipboardError::Read(e.to_string()))?;
        let width = image.width;
        let height = image.height;
        let bytes = image.into_owned_bytes().into_owned();
        Ok(ClipboardImage {
            width,
            height,
            bytes,
        })
    }

    /// Places an RGBA8 image onto the clipboard.
    ///
    /// # Errors
    ///
    /// Returns [`ClipboardError::Write`] when the image cannot be stored, or
    /// [`ClipboardError::InvalidImage`] when the image dimensions are
    /// inconsistent with its pixel data.
    pub fn set_image(&mut self, image: &ClipboardImage) -> Result<(), ClipboardError> {
        let _os = os_clipboard();
        retry_while_occupied(|| {
            self.clipboard.set_image(arboard::ImageData {
                width: image.width,
                height: image.height,
                bytes: std::borrow::Cow::Borrowed(&image.bytes),
            })
        })
    }
}

/// Attempts made before a write to a busy clipboard is reported as failed.
const WRITE_ATTEMPTS: u32 = 20;
/// Pause between those attempts.
const WRITE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Runs a clipboard write, retrying while another process holds the clipboard.
///
/// Only the "occupied" error is retried; every other failure returns at once.
fn retry_while_occupied(
    mut write: impl FnMut() -> Result<(), arboard::Error>,
) -> Result<(), ClipboardError> {
    let mut attempt = 1;
    loop {
        match write() {
            Err(arboard::Error::ClipboardOccupied) if attempt < WRITE_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(WRITE_RETRY_DELAY);
            }
            result => return result.map_err(|e| ClipboardError::Write(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_clipboard_is_retried_then_succeeds() {
        let mut calls = 0;
        let result = retry_while_occupied(|| {
            calls += 1;
            if calls < 3 {
                Err(arboard::Error::ClipboardOccupied)
            } else {
                Ok(())
            }
        });
        assert!(result.is_ok());
        assert_eq!(calls, 3);
    }

    #[test]
    fn permanently_busy_clipboard_gives_up() {
        let mut calls = 0;
        let result = retry_while_occupied(|| {
            calls += 1;
            Err(arboard::Error::ClipboardOccupied)
        });
        assert!(matches!(result, Err(ClipboardError::Write(_))));
        assert_eq!(calls, WRITE_ATTEMPTS);
    }
}
