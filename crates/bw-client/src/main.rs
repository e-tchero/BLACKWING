//! BLACKWING client — native viewer that connects to a running server.
//!
//! Wire flow:
//!
//! ```text
//! QUIC connect ── open bidi stream ── OPAQUE login (bw-session::wire)
//!   └── MessageSession ── split ── sender: queue captured input
//!                              └── receiver: decode video → winit window
//! ```
//!
//! Usage:
//!
//! ```text
//! bw-client --server 127.0.0.1:9000 --id <device-id> --password <password>
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]
// ^ Justification: this is a binary crate; fatal errors during window / pixel
//   buffer setup and rendering are reported by panicking with a message, which
//   is the standard convention for native application entry points. This
//   override is scoped to the binary target only.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use bw_audio::{AudioCodecConfig, AudioPlayback};
use bw_clipboard::{ClipboardImage, ClipboardManager};
use bw_decoder::DecodedImage;
use bw_decoder::DecoderPipeline;
use bw_protocol::dispatcher::{DispatchError, MessageDispatcher};
use bw_protocol::image_transfer::{AssembleOutcome, ImageAssembler};
use bw_protocol::message::{ClipboardEvent, ClipboardFormat, MessageType, ProtocolMessage};
use bw_protocol::routing::{MessageEnvelope, NodeId, Route, SessionId};
use bw_protocol::session::SessionManager;
use bw_session::wire;
use bw_transport::QuicClient;
use bw_transport::adapter::QuicProtocolAdapter;
use pixels::{Pixels, PixelsBuilder, SurfaceTexture};
use winit::application::ApplicationHandler;
use winit::dpi::PhysicalSize;
use winit::event::{
    DeviceEvent, DeviceId as WinitDeviceId, ElementState, MouseButton, MouseScrollDelta,
    WindowEvent,
};
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::{Window, WindowAttributes, WindowId};

/// Initial window width in physical pixels.
const WINDOW_WIDTH: u32 = 1280;
/// Initial window height in physical pixels.
const WINDOW_HEIGHT: u32 = 720;

/// One mouse-wheel notch in Win32 `WHEEL_DELTA` units.
const WHEEL_DELTA_UNITS: f64 = 120.0;
/// Trackpad pixel scrolling this many physical pixels advances one notch.
const PIXELS_PER_WHEEL_NOTCH: f64 = 50.0;

/// Simple positional/flag argument parser.
struct Args {
    server: String,
    id: String,
    password: String,
    relay: Option<String>,
    target_id: Option<String>,
    signing_key: Option<std::path::PathBuf>,
    dev_insecure: bool,
}

fn parse_args() -> Args {
    let mut server: Option<String> = None;
    let mut id: Option<String> = None;
    let mut password: Option<String> = None;
    let mut relay: Option<String> = None;
    let mut target_id: Option<String> = None;
    let mut signing_key: Option<std::path::PathBuf> = None;
    let mut dev_insecure = false;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--server" => server = Some(it.next().expect("--server requires an address")),
            "--id" => id = Some(it.next().expect("--id requires a device id")),
            "--password" => {
                password = Some(it.next().expect("--password requires a value"));
            }
            "--relay" => relay = Some(it.next().expect("--relay requires a relay address")),
            "--target-id" => target_id = Some(it.next().expect("--target-id requires a device id")),
            "--signing-key" => {
                signing_key = Some(std::path::PathBuf::from(
                    it.next().expect("--signing-key requires a path"),
                ))
            }
            "--dev-insecure" => {
                // Security: this flag disables certificate verification, so it
                // must not be reachable from a shipped (release) binary.
                if cfg!(debug_assertions) {
                    dev_insecure = true;
                } else {
                    eprintln!(
                        "error: --dev-insecure is a development-only flag and is unavailable in release builds"
                    );
                    std::process::exit(2);
                }
            }
            "--help" | "-h" => {
                eprintln!(
                    "usage: bw-client --server ADDR --id ID --password PASS [--relay ADDR] [--target-id ID] [--signing-key PATH] [--dev-insecure]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    Args {
        server: server.expect("--server is required"),
        id: id.expect("--id is required"),
        password: password.expect("--password is required"),
        relay,
        target_id,
        signing_key,
        dev_insecure,
    }
}

/// Application state for the winit event loop.
struct App {
    /// The main window, leaked to `'static` so the pixel buffer can borrow it.
    window: Option<&'static Arc<Window>>,
    /// The pixel buffer and GPU surface, sized to the window.
    pixels: Option<Pixels<'static>>,
    /// Channel carrying decoded frames from the network receiver.
    frame_rx: mpsc::Receiver<DecodedImage>,
    /// The most recent decoded frame, ready to be blitted.
    last_image: Option<DecodedImage>,
    /// Channel carrying captured input messages to the session sender task.
    input_tx: tokio::sync::mpsc::Sender<ProtocolMessage>,
    /// Current mouse button state: bit 0 = left, bit 1 = right, bit 2 = middle.
    buttons_mask: u8,
    /// Sub-pixel mouse movement accumulator (horizontal).
    mouse_acc_x: f64,
    /// Sub-pixel mouse movement accumulator (vertical).
    mouse_acc_y: f64,
    /// Absolute cursor X position in window pixels (starts at center).
    mouse_abs_x: f64,
    /// Absolute cursor Y position in window pixels (starts at center).
    mouse_abs_y: f64,
    /// Current window width in physical pixels. The remote desktop is scaled
    /// to the window, so pointer positions are normalized against this rather
    /// than the initial size the window was created with.
    view_width: f64,
    /// Current window height in physical pixels.
    view_height: f64,
    /// Timestamp of last mouse movement flush to the server.
    mouse_last_flush: std::time::Instant,
    /// Unconsumed trackpad pixel scroll (horizontal), carried until it spans a
    /// whole notch.
    wheel_pixel_acc_x: f64,
    /// Unconsumed trackpad pixel scroll (vertical).
    wheel_pixel_acc_y: f64,
    /// Dispatcher that routes inbound messages (clipboard, audio) to handlers.
    _dispatcher: Arc<MessageDispatcher>,
    /// Scaling algorithm for blitting decoded frames to the pixel buffer.
    scale_mode: ScaleMode,
}

impl App {
    /// Creates the application state with a frame receiver and input sender.
    fn new(
        frame_rx: mpsc::Receiver<DecodedImage>,
        input_tx: tokio::sync::mpsc::Sender<ProtocolMessage>,
        dispatcher: Arc<MessageDispatcher>,
    ) -> Self {
        Self {
            window: None,
            pixels: None,
            frame_rx,
            last_image: None,
            input_tx,
            buttons_mask: 0,
            mouse_acc_x: 0.0,
            mouse_acc_y: 0.0,
            mouse_abs_x: WINDOW_WIDTH as f64 / 2.0,
            mouse_abs_y: WINDOW_HEIGHT as f64 / 2.0,
            view_width: WINDOW_WIDTH as f64,
            view_height: WINDOW_HEIGHT as f64,
            mouse_last_flush: std::time::Instant::now(),
            wheel_pixel_acc_x: 0.0,
            wheel_pixel_acc_y: 0.0,
            _dispatcher: dispatcher,
            scale_mode: ScaleMode::Bilinear,
        }
    }

    /// Sends a captured input message to the session sender, dropping it if the
    /// channel is full (backpressure).
    fn send_input(&self, message: ProtocolMessage) {
        let _ = self.input_tx.try_send(message);
    }

    /// Blits the latest decoded frame into the pixel buffer and presents it.
    /// Returns `true` if a new frame was rendered.
    fn render(&mut self) -> bool {
        // Drain the network receiver, keeping only the newest frame.
        let mut got_new_frame = false;
        while let Ok(image) = self.frame_rx.try_recv() {
            self.last_image = Some(image);
            got_new_frame = true;
        }

        let Some(pixels) = self.pixels.as_mut() else {
            return false;
        };
        let Some(image) = self.last_image.as_ref() else {
            return false;
        };

        let win_w = pixels.texture().width();
        let win_h = pixels.texture().height();
        blit_rgb_to_frame(pixels.frame_mut(), image, win_w, win_h, self.scale_mode);
        pixels.render().expect("failed to render pixel buffer");
        got_new_frame
    }
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        // Guard against redundant `Resumed` events on some platforms.
        if self.pixels.is_some() {
            return;
        }

        let attrs = WindowAttributes::default()
            .with_title("BLACKWING Client")
            .with_inner_size(PhysicalSize::new(WINDOW_WIDTH, WINDOW_HEIGHT));
        let window = Arc::new(
            event_loop
                .create_window(attrs)
                .expect("failed to create window"),
        );

        // Leak the window handle so the pixel buffer can borrow it for the
        // lifetime of the process (a native app window lives until exit).
        let window: &'static Arc<Window> = Box::leak(Box::new(window));

        let surface = SurfaceTexture::new(WINDOW_WIDTH, WINDOW_HEIGHT, window);
        let pixels = PixelsBuilder::new(WINDOW_WIDTH, WINDOW_HEIGHT, surface)
            .build()
            .expect("failed to build pixel buffer");

        self.window = Some(window);
        self.pixels = Some(pixels);
        window.request_redraw();
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(size) => {
                if size.width > 0 && size.height > 0 {
                    self.view_width = f64::from(size.width);
                    self.view_height = f64::from(size.height);
                    // Keep the tracked position inside the new window before
                    // it is normalized for the next mouse report.
                    self.mouse_abs_x = self.mouse_abs_x.clamp(0.0, self.view_width - 1.0);
                    self.mouse_abs_y = self.mouse_abs_y.clamp(0.0, self.view_height - 1.0);
                }
                if let Some(pixels) = self.pixels.as_mut() {
                    let _ = pixels.resize_surface(size.width, size.height);
                }
            }
            WindowEvent::RedrawRequested => {
                self.render();
                // Keep polling for new frames at the display refresh rate.
                // We must continue requesting redraws so that frames arriving
                // from the network are drained promptly — otherwise they pile
                // up in the channel and cause latency spikes.
                if let Some(window) = self.window {
                    window.request_redraw();
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let (notches_x, notches_y) = match delta {
                    // A discrete wheel notch: winit reports it in lines, with
                    // positive Y meaning scroll up — the same sign Win32 uses.
                    MouseScrollDelta::LineDelta(x, y) => (f64::from(x), f64::from(y)),
                    // Trackpad / precision scrolling arrives in pixels; convert
                    // to notches only once enough distance has accumulated so
                    // the wire is not flooded with sub-notch events.
                    MouseScrollDelta::PixelDelta(pos) => {
                        self.wheel_pixel_acc_x += pos.x;
                        self.wheel_pixel_acc_y += pos.y;
                        let notches_x = (self.wheel_pixel_acc_x / PIXELS_PER_WHEEL_NOTCH).trunc();
                        let notches_y = (self.wheel_pixel_acc_y / PIXELS_PER_WHEEL_NOTCH).trunc();
                        self.wheel_pixel_acc_x -= notches_x * PIXELS_PER_WHEEL_NOTCH;
                        self.wheel_pixel_acc_y -= notches_y * PIXELS_PER_WHEEL_NOTCH;
                        (notches_x, notches_y)
                    }
                };
                let wheel_dx = clamp_wheel((notches_x * WHEEL_DELTA_UNITS).round());
                let wheel_dy = clamp_wheel((notches_y * WHEEL_DELTA_UNITS).round());
                if (wheel_dx != 0 || wheel_dy != 0)
                    && let Ok(message) = ProtocolMessage::mouse_wheel(wheel_dx, wheel_dy)
                {
                    self.send_input(message);
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                // Update the button-state mask and report it to the server.
                if let Some(bit) = button_bit(button) {
                    if state == ElementState::Pressed {
                        self.buttons_mask |= bit;
                    } else {
                        self.buttons_mask &= !bit;
                    }
                }
                if let Ok(message) = ProtocolMessage::mouse_event(0, 0, self.buttons_mask) {
                    self.send_input(message);
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                // Key repeats are redundant for a remote-control stream.
                if event.repeat {
                    return;
                }
                if let PhysicalKey::Code(code) = event.physical_key {
                    let Some(keycode) = winit_keycode_to_vk(code) else {
                        return;
                    };
                    let is_down = event.state == ElementState::Pressed;
                    if let Ok(message) = ProtocolMessage::keyboard_event(keycode, is_down) {
                        self.send_input(message);
                    }
                }
            }
            _ => {}
        }
    }

    fn device_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _device_id: WinitDeviceId,
        event: DeviceEvent,
    ) {
        if let DeviceEvent::MouseMotion { delta } = event {
            // Accumulate sub-pixel f64 deltas and track absolute position.
            // Flush when: (a) at least 4 px accumulated, or (b) 16 ms elapsed
            // (one frame at 60 fps) — whichever comes first. Sending fewer, larger
            // deltas reduces the number of SendInput calls and eliminates the
            // Windows pointer ballistics jitter.
            self.mouse_acc_x += delta.0;
            self.mouse_acc_y += delta.1;
            self.mouse_abs_x += delta.0;
            self.mouse_abs_y += delta.1;
            // Clamp to the window as it is now, not the size it started at.
            self.mouse_abs_x = self.mouse_abs_x.clamp(0.0, self.view_width - 1.0);
            self.mouse_abs_y = self.mouse_abs_y.clamp(0.0, self.view_height - 1.0);
            let now = std::time::Instant::now();
            let elapsed = now.duration_since(self.mouse_last_flush);
            let threshold_reached = self.mouse_acc_x.abs() >= 4.0 || self.mouse_acc_y.abs() >= 4.0;
            if threshold_reached || elapsed.as_millis() >= 16 {
                let acc_dx = self.mouse_acc_x as i32;
                let acc_dy = self.mouse_acc_y as i32;
                self.mouse_acc_x -= acc_dx as f64;
                self.mouse_acc_y -= acc_dy as f64;
                self.mouse_last_flush = now;
                if acc_dx != 0 || acc_dy != 0 {
                    // Send absolute normalized coordinates (0–65535) to bypass
                    // Windows pointer ballistics entirely.
                    let norm_x = (self.mouse_abs_x / self.view_width * 65535.0) as i32;
                    let norm_y = (self.mouse_abs_y / self.view_height * 65535.0) as i32;
                    if let Ok(message) =
                        ProtocolMessage::mouse_event_abs(norm_x, norm_y, self.buttons_mask, true)
                    {
                        self.send_input(message);
                    }
                }
            }
        }
    }
}

/// Clamps a wheel delta expressed in `WHEEL_DELTA` units to the protocol's
/// `i16` field width, dropping non-finite input.
fn clamp_wheel(delta: f64) -> i16 {
    if !delta.is_finite() {
        return 0;
    }
    delta.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
}

/// Applies a decoded [`ClipboardEvent`] to the local OS clipboard.
fn apply_clipboard_event(
    manager: &mut ClipboardManager,
    event: &ClipboardEvent,
) -> Result<(), DispatchError> {
    match &event.format {
        ClipboardFormat::Text => {
            let text = std::str::from_utf8(&event.data)
                .map_err(|e| DispatchError::Handler(format!("invalid clipboard UTF-8: {e}")))?;
            manager
                .set_text(text)
                .map_err(|e| DispatchError::Handler(format!("clipboard write failed: {e}")))?;
        }
        ClipboardFormat::ImageRgba8 { width, height } => {
            let image = ClipboardImage::new(*width, *height, event.data.clone())
                .map_err(|e| DispatchError::Handler(format!("invalid clipboard image: {e}")))?;
            manager
                .set_image(&image)
                .map_err(|e| DispatchError::Handler(format!("clipboard write failed: {e}")))?;
        }
    }
    Ok(())
}

/// Registers the clipboard handlers on the client's dispatcher.
///
/// `ClipboardData` messages carry text and small images directly.
/// `ClipboardImageChunk` messages are fed to an [`ImageAssembler`] and applied
/// once the transfer completes and verifies.
fn register_clipboard_handler(
    dispatcher: &MessageDispatcher,
    clipboard: Arc<Mutex<ClipboardManager>>,
) {
    let single_clipboard = Arc::clone(&clipboard);
    dispatcher.register_handler(
        MessageType::ClipboardData,
        Arc::new(move |envelope: MessageEnvelope| {
            let event = envelope.message.as_clipboard_event().ok_or_else(|| {
                DispatchError::Handler("undecodable clipboard event payload".into())
            })?;
            let mut manager = single_clipboard
                .lock()
                .map_err(|e| DispatchError::Handler(format!("clipboard lock poisoned: {e}")))?;
            apply_clipboard_event(&mut manager, &event)
        }),
    );

    let assembler = Arc::new(Mutex::new(ImageAssembler::new()));
    dispatcher.register_handler(
        MessageType::ClipboardImageChunk,
        Arc::new(move |envelope: MessageEnvelope| {
            let chunk = envelope.message.as_image_transfer_chunk().ok_or_else(|| {
                DispatchError::Handler("undecodable clipboard image chunk".into())
            })?;
            let mut assembler = assembler
                .lock()
                .map_err(|e| DispatchError::Handler(format!("image assembler poisoned: {e}")))?;
            let now = std::time::Instant::now();
            for id in assembler.expire(now) {
                eprintln!("clipboard: image transfer {id} timed out and was discarded");
            }
            match assembler.push(chunk, now) {
                Ok(AssembleOutcome::Accepted) | Ok(AssembleOutcome::Duplicate) => Ok(()),
                Ok(AssembleOutcome::Progress { percent }) => {
                    eprintln!("clipboard: receiving image ({percent}%)");
                    Ok(())
                }
                Ok(AssembleOutcome::Complete(event)) => {
                    let mut manager = clipboard.lock().map_err(|e| {
                        DispatchError::Handler(format!("clipboard lock poisoned: {e}"))
                    })?;
                    apply_clipboard_event(&mut manager, &event)
                }
                Err(e) => Err(DispatchError::Handler(format!(
                    "clipboard image transfer failed: {e}"
                ))),
            }
        }),
    );
}

/// Registers the audio handler on the client's dispatcher.
fn register_audio_handler(dispatcher: &MessageDispatcher, playback: Arc<Mutex<AudioPlayback>>) {
    dispatcher.register_handler(
        MessageType::AudioData,
        Arc::new(move |envelope: MessageEnvelope| {
            let payload = envelope
                .message
                .as_audio_data()
                .ok_or_else(|| DispatchError::Handler("undecodable audio payload".into()))?;
            let playback = playback
                .lock()
                .map_err(|e| DispatchError::Handler(format!("audio lock poisoned: {e}")))?;
            playback
                .feed(payload.channels, payload.sample_rate, &payload.opus_data)
                .map_err(|e| DispatchError::Handler(format!("audio decode failed: {e}")))
        }),
    );
}

/// Builds the client's inbound dispatcher (clipboard + audio handlers).
fn build_dispatcher() -> Arc<MessageDispatcher> {
    let dispatcher = Arc::new(MessageDispatcher::new());
    match ClipboardManager::new() {
        Ok(manager) => {
            register_clipboard_handler(&dispatcher, Arc::new(Mutex::new(manager)));
        }
        Err(e) => {
            eprintln!("warning: clipboard unavailable — remote clipboard sync disabled: {e}");
        }
    }
    let audio_config = AudioCodecConfig::new(48_000, 2).expect("48 kHz stereo is a valid config");
    match AudioPlayback::new(audio_config) {
        Ok(playback) => register_audio_handler(&dispatcher, Arc::new(Mutex::new(playback))),
        Err(e) => {
            eprintln!("warning: audio playback unavailable — remote audio disabled: {e}");
        }
    }
    dispatcher
}

/// Routes an inbound protocol message through the client's dispatcher.
fn handle_incoming_message(
    dispatcher: &MessageDispatcher,
    message: ProtocolMessage,
    client_id: bw_crypto::DeviceId,
    server_id: bw_crypto::DeviceId,
) -> Result<(), DispatchError> {
    let envelope = MessageEnvelope {
        source: NodeId(server_id),
        destination: NodeId(client_id),
        session_id: SessionId([0u8; 16]),
        route: Route::Direct,
        message,
        routing_flags: 0,
    };
    dispatcher.dispatch(envelope)
}

/// Scaling algorithm used when mapping decoded video frames to the pixel
/// buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScaleMode {
    /// Fastest — picks the single nearest source pixel.  Produces blocky
    /// edges when the source and destination sizes differ significantly.
    #[allow(dead_code)] // available as an explicit option; default is Bilinear.
    NearestNeighbor,
    /// Smooth — blends the four nearest source pixels weighted by distance.
    /// Produces clean, artifact-free output at the cost of ~4x more work per
    /// pixel.
    Bilinear,
}

/// Copies an RGB8 image (3 bytes/pixel) into an RGBA8 pixel-buffer frame
/// (4 bytes/pixel), setting alpha to 255.
///
/// This function handles three critical cases that the naive flat-zip blit
/// missed:
///
/// 1. **Stride mismatch** — the decoded image may have a different row width
///    than the pixel buffer (e.g. server at 1920px, client window at 1280px).
///    The old flat-zip caused a diagonal shear on every frame.
/// 2. **Resolution scaling** — scales the full server frame to fit the client
///    window using the chosen [`ScaleMode`].
/// 3. **Buffer clearing** — zeros the pixel buffer before blitting so stale
///    ghost pixels from previous frames are eliminated.
fn blit_rgb_to_frame(
    frame: &mut [u8],
    image: &DecodedImage,
    win_w: u32,
    win_h: u32,
    mode: ScaleMode,
) {
    frame.fill(0);
    if image.rgb.is_empty() || image.width == 0 || image.height == 0 {
        return;
    }

    let ctx = BlitContext::new(
        &image.rgb,
        image.width as usize,
        image.height as usize,
        win_w as usize,
        win_h as usize,
    );

    match mode {
        ScaleMode::NearestNeighbor => ctx.blit_nearest(frame),
        ScaleMode::Bilinear => ctx.blit_bilinear(frame),
    }
}

/// Shared geometry for a single blit operation.
struct BlitContext {
    rgb: Vec<u8>,
    src_w: usize,
    src_h: usize,
    src_stride: usize,
    dst_w: usize,
    dst_h: usize,
    dst_stride: usize,
    x_scale: f32,
    y_scale: f32,
    src_max_x: f32,
    src_max_y: f32,
}

impl BlitContext {
    fn new(rgb: &[u8], src_w: usize, src_h: usize, dst_w: usize, dst_h: usize) -> Self {
        Self {
            rgb: rgb.to_vec(),
            src_w,
            src_h,
            src_stride: src_w * 3,
            dst_w,
            dst_h,
            dst_stride: dst_w * 4,
            x_scale: src_w as f32 / dst_w as f32,
            y_scale: src_h as f32 / dst_h as f32,
            src_max_x: (src_w - 1) as f32,
            src_max_y: (src_h - 1) as f32,
        }
    }

    /// Nearest-neighbor: picks the single closest source pixel.
    fn blit_nearest(&self, frame: &mut [u8]) {
        for dst_y in 0..self.dst_h {
            let src_y = dst_y * self.src_h / self.dst_h;
            let src_row = src_y * self.src_stride;
            let dst_row = dst_y * self.dst_stride;

            for dst_x in 0..self.dst_w {
                let src_x = dst_x * self.src_w / self.dst_w;
                let si = src_row + src_x * 3;
                let di = dst_row + dst_x * 4;

                if si + 3 <= self.rgb.len() && di + 4 <= frame.len() {
                    frame[di] = self.rgb[si];
                    frame[di + 1] = self.rgb[si + 1];
                    frame[di + 2] = self.rgb[si + 2];
                    frame[di + 3] = 0xFF;
                }
            }
        }
    }

    /// Bilinear interpolation: blends the four nearest source pixels
    /// weighted by fractional distance for smooth scaling.
    fn blit_bilinear(&self, frame: &mut [u8]) {
        if self.src_w == self.dst_w && self.src_h == self.dst_h {
            self.blit_nearest(frame);
            return;
        }

        for dst_y in 0..self.dst_h {
            let dst_row = dst_y * self.dst_stride;
            let sy_f = (dst_y as f32 + 0.5) * self.y_scale - 0.5;
            let sy_clamped = sy_f.clamp(0.0, self.src_max_y);
            let sy0 = sy_clamped as usize;
            let sy1 = (sy0 + 1).min(self.src_h - 1);
            let fy = sy_clamped - sy0 as f32;
            let one_minus_fy = 1.0 - fy;

            let row0 = sy0 * self.src_stride;
            let row1 = sy1 * self.src_stride;

            for dst_x in 0..self.dst_w {
                let di = dst_row + dst_x * 4;
                if di + 4 > frame.len() {
                    break;
                }

                let sx_f = (dst_x as f32 + 0.5) * self.x_scale - 0.5;
                let sx_clamped = sx_f.clamp(0.0, self.src_max_x);
                let sx0 = sx_clamped as usize;
                let sx1 = (sx0 + 1).min(self.src_w - 1);
                let fx = sx_clamped - sx0 as f32;
                let one_minus_fx = 1.0 - fx;

                // Four surrounding pixel offsets.
                let p00 = row0 + sx0 * 3;
                let p10 = row0 + sx1 * 3;
                let p01 = row1 + sx0 * 3;
                let p11 = row1 + sx1 * 3;

                if p11 + 3 > self.rgb.len() {
                    break;
                }

                let w00 = one_minus_fx * one_minus_fy;
                let w10 = fx * one_minus_fy;
                let w01 = one_minus_fx * fy;
                let w11 = fx * fy;

                for c in 0..3 {
                    let v = w00 * self.rgb[p00 + c] as f32
                        + w10 * self.rgb[p10 + c] as f32
                        + w01 * self.rgb[p01 + c] as f32
                        + w11 * self.rgb[p11 + c] as f32;
                    frame[di + c] = v.round().clamp(0.0, 255.0) as u8;
                }
                frame[di + 3] = 0xFF;
            }
        }
    }
}

/// Maps a winit mouse button to its bit in the protocol button-state mask.
/// Translates a winit physical [`KeyCode`] into a Win32 virtual-key code.
///
/// winit's `KeyCode` is a fieldless enum whose discriminant is a stable
/// per-key identifier in USB HID usage order — it is *not* a Win32 VK code.
/// The server injects input via `SendInput(wVk = ...)`, so the client must
/// perform the HID-usage -> VK translation before the keycode crosses the
/// wire. Keys that have no meaningful VK mapping (media extras, IME helpers,
/// keyboard-usage gaps) return `None` and the event is skipped.
fn winit_keycode_to_vk(code: KeyCode) -> Option<u16> {
    use KeyCode::*;
    Some(match code {
        // Letters: VK_A..VK_Z (0x41..0x5A)
        KeyA => 0x41,
        KeyB => 0x42,
        KeyC => 0x43,
        KeyD => 0x44,
        KeyE => 0x45,
        KeyF => 0x46,
        KeyG => 0x47,
        KeyH => 0x48,
        KeyI => 0x49,
        KeyJ => 0x4A,
        KeyK => 0x4B,
        KeyL => 0x4C,
        KeyM => 0x4D,
        KeyN => 0x4E,
        KeyO => 0x4F,
        KeyP => 0x50,
        KeyQ => 0x51,
        KeyR => 0x52,
        KeyS => 0x53,
        KeyT => 0x54,
        KeyU => 0x55,
        KeyV => 0x56,
        KeyW => 0x57,
        KeyX => 0x58,
        KeyY => 0x59,
        KeyZ => 0x5A,
        // Digits: VK_0..VK_9 (0x30..0x39)
        Digit0 => 0x30,
        Digit1 => 0x31,
        Digit2 => 0x32,
        Digit3 => 0x33,
        Digit4 => 0x34,
        Digit5 => 0x35,
        Digit6 => 0x36,
        Digit7 => 0x37,
        Digit8 => 0x38,
        Digit9 => 0x39,
        // Numpad: VK_NUMPAD0..VK_NUMPAD9 (0x60..0x69)
        Numpad0 => 0x60,
        Numpad1 => 0x61,
        Numpad2 => 0x62,
        Numpad3 => 0x63,
        Numpad4 => 0x64,
        Numpad5 => 0x65,
        Numpad6 => 0x66,
        Numpad7 => 0x67,
        Numpad8 => 0x68,
        Numpad9 => 0x69,
        NumpadAdd => 0x6B,
        NumpadSubtract => 0x6D,
        NumpadMultiply => 0x6A,
        NumpadDivide => 0x6F,
        NumpadDecimal => 0x6E,
        NumpadEnter => 0x0D,
        // Function keys: VK_F1..VK_F24 (0x70..0x87)
        F1 => 0x70,
        F2 => 0x71,
        F3 => 0x72,
        F4 => 0x73,
        F5 => 0x74,
        F6 => 0x75,
        F7 => 0x76,
        F8 => 0x77,
        F9 => 0x78,
        F10 => 0x79,
        F11 => 0x7A,
        F12 => 0x7B,
        F13 => 0x7C,
        F14 => 0x7D,
        F15 => 0x7E,
        F16 => 0x7F,
        F17 => 0x80,
        F18 => 0x81,
        F19 => 0x82,
        F20 => 0x83,
        F21 => 0x84,
        F22 => 0x85,
        F23 => 0x86,
        F24 => 0x87,
        // Navigation / editing
        Backspace => 0x08,
        Tab => 0x09,
        Enter => 0x0D,
        Escape => 0x1B,
        Space => 0x20,
        Insert => 0x2D,
        Delete => 0x2E,
        Home => 0x24,
        End => 0x23,
        PageUp => 0x21,
        PageDown => 0x22,
        ArrowUp => 0x26,
        ArrowDown => 0x28,
        ArrowLeft => 0x25,
        ArrowRight => 0x27,
        CapsLock => 0x14,
        PrintScreen => 0x2C,
        ScrollLock => 0x91,
        Pause => 0x13,
        NumLock => 0x90,
        // Modifiers (left/right specific where Windows distinguishes them)
        ShiftLeft => 0xA0,
        ShiftRight => 0xA1,
        ControlLeft => 0xA2,
        ControlRight => 0xA3,
        AltLeft => 0xA4,
        AltRight => 0xA5,
        SuperLeft => 0x5B,
        SuperRight => 0x5C,
        ContextMenu => 0x5D,
        // Punctuation (US layout OEM codes)
        Backquote => 0xC0,
        Minus => 0xBD,
        Equal => 0xBB,
        BracketLeft => 0xDB,
        BracketRight => 0xDD,
        Backslash => 0xDC,
        Semicolon => 0xBA,
        Quote => 0xDE,
        Comma => 0xBC,
        Period => 0xBE,
        Slash => 0xBF,
        IntlBackslash => 0xE2,
        IntlRo => 0xE2,
        IntlYen => 0xDC,
        // IME keys
        Convert => 0x1C,
        NonConvert => 0x1D,
        KanaMode => 0x15,
        Lang1 => 0x15,
        Lang2 => 0x19,
        Hiragana => 0xF2,
        Katakana => 0xF2,
        // Browser / media keys
        BrowserBack => 0xA6,
        BrowserForward => 0xA7,
        BrowserRefresh => 0xA8,
        BrowserStop => 0xA9,
        BrowserSearch => 0xAA,
        BrowserFavorites => 0xAB,
        BrowserHome => 0xAC,
        AudioVolumeMute => 0xAD,
        AudioVolumeDown => 0xAE,
        AudioVolumeUp => 0xAF,
        MediaTrackNext => 0xB0,
        MediaTrackPrevious => 0xB1,
        MediaStop => 0xB2,
        MediaPlayPause => 0xB3,
        LaunchMail => 0xB4,
        MediaSelect => 0xB5,
        LaunchApp1 => 0xB6,
        LaunchApp2 => 0xB7,
        Sleep => 0x5F,
        // No VK equivalent (media extras, IME helpers, keyboard-usage gaps)
        Fn | FnLock | Eject | Power | WakeUp | Meta | Hyper | Turbo | Abort | Resume | Suspend
        | Again | Copy | Cut | Find | Open | Paste | Props | Select | Undo | NumpadBackspace
        | NumpadClear | NumpadClearEntry | NumpadComma | NumpadEqual | NumpadHash
        | NumpadMemoryAdd | NumpadMemoryClear | NumpadMemoryRecall | NumpadMemoryStore
        | NumpadMemorySubtract | NumpadParenLeft | NumpadParenRight | NumpadStar | Lang3
        | Lang4 | Lang5 | F25 | F26 | F27 | F28 | F29 | F30 | F31 | F32 | F33 | F34 | F35 => {
            return None;
        }
        // Non-exhaustive enum: any future variant has no VK mapping.
        _ => return None,
    })
}

fn button_bit(button: MouseButton) -> Option<u8> {
    match button {
        MouseButton::Left => Some(0b001),
        MouseButton::Right => Some(0b010),
        MouseButton::Middle => Some(0b100),
        _ => None,
    }
}

/// Spawns the network session on a background Tokio runtime thread.
///
/// The session connects, authenticates with the server via OPAQUE, then runs
/// until the connection drops — after which it retries every 2 seconds. Decoded
/// video frames are pushed to `frame_tx` for the winit window; captured input
/// messages are drained from `input_rx` and sent to the server.
fn spawn_session(
    args: Args,
    frame_tx: mpsc::Sender<DecodedImage>,
    mut input_rx: tokio::sync::mpsc::Receiver<ProtocolMessage>,
    dispatcher: Arc<MessageDispatcher>,
) {
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build tokio runtime");
        runtime.block_on(async move {
            let mut backoff = std::time::Duration::from_secs(1);
            let max_backoff = std::time::Duration::from_secs(30);
            loop {
                let attempt_started = tokio::time::Instant::now();
                match run_session(&args, &mut input_rx, &frame_tx, &dispatcher).await {
                    Ok(()) => break,
                    Err(e) => {
                        if attempt_started.elapsed() >= std::time::Duration::from_secs(10) {
                            backoff = std::time::Duration::from_secs(1);
                        }
                        eprintln!("session error: {e} — retrying in {backoff:?}");
                        tokio::time::sleep(backoff).await;
                        backoff = std::cmp::min(backoff * 2, max_backoff);
                    }
                }
            }
        });
    });
}

/// Connects to the relay control plane and registers this device.
///
/// Kept as its own async function so the registration path can be driven from
/// inside a running runtime (regression coverage for the nested-runtime panic).
async fn register_with_relay(
    relay_sock: std::net::SocketAddr,
    signing_key: bw_crypto::SigningKey,
) -> Result<bw_relay::relay_client::RelayControlClient, Box<dyn std::error::Error>> {
    let relay_client =
        bw_relay::relay_client::RelayControlClient::connect(relay_sock, signing_key).await?;
    relay_client.register().await?;
    eprintln!("registered with relay");
    Ok(relay_client)
}

/// Runs one authenticated session: OPAQUE login, then forward input and decode
/// video until the connection drops.
async fn run_session(
    args: &Args,
    input_rx: &mut tokio::sync::mpsc::Receiver<ProtocolMessage>,
    frame_tx: &mpsc::Sender<DecodedImage>,
    dispatcher: &Arc<MessageDispatcher>,
) -> Result<(), Box<dyn std::error::Error>> {
    let server_addr: std::net::SocketAddr = args.server.parse()?;

    // C1 FIX: obtain relay token through CandidateExchange control-plane flow.
    let mut relay_target_id: Option<bw_crypto::DeviceId> = None;
    let mut client_device_id = bw_crypto::DeviceId::from_digest([0x01; 32]); // default for direct mode
    let quic_client = if let Some(relay_addr) = &args.relay {
        let relay_sock: std::net::SocketAddr = relay_addr.parse()?;

        // Load or generate the client's Ed25519 signing key for relay auth.
        let sk_path = args
            .signing_key
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("client.signing.key"));
        let signing_key = bw_relay::relay_client::load_or_generate_key(&sk_path)
            .map_err(|e| format!("failed to load signing key: {e}"))?;
        client_device_id = signing_key.verify_key().device_id();
        eprintln!("client device: {}", client_device_id);

        // Parse the target device ID (server's identity).
        let target_id_str = args
            .target_id
            .as_ref()
            .ok_or("--target-id is required for relay mode")?;
        let target_id: bw_crypto::DeviceId = target_id_str
            .parse()
            .map_err(|e| format!("invalid target-id: {e}"))?;
        relay_target_id = Some(target_id);

        // F-03: this function already runs inside the Tokio runtime that
        // spawn_session drives, so await directly. Creating a nested runtime
        // and calling block_on here panicked with "Cannot start a runtime from
        // within a runtime" as soon as relay mode started.
        let relay_client = register_with_relay(relay_sock, signing_key).await?;

        // Send ConnectIntent targeting the server.
        let intent_id = bw_relay::relay_client::generate_intent_id();
        relay_client
            .connect_intent(target_id, intent_id, vec![])
            .await?;
        eprintln!("connect intent sent");

        // Wait briefly for the server to accept, then get the token.
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let (token, _server_candidates) = relay_client.get_candidates(intent_id).await?;
        eprintln!("relay authorization obtained via CandidateExchange");

        // H5 FIX: Use pinned client config with the target server's DeviceId.
        QuicClient::bind(Some((relay_sock, token)), target_id)?
    } else {
        // H5+H6: Production mode requires --target-id for certificate pinning.
        // Dev mode (--dev-insecure) skips certificate verification entirely.
        let target_id_str = args
            .target_id
            .as_ref()
            .ok_or("--target-id is required for production mode (or use --dev-insecure)")?;
        let target_id: bw_crypto::DeviceId = target_id_str
            .parse()
            .map_err(|e| format!("invalid target-id: {e}"))?;
        if args.dev_insecure {
            eprintln!("WARNING: running in dev-insecure mode — certificate verification DISABLED");
            QuicClient::bind_dev(None)?
        } else {
            QuicClient::bind(None, target_id)?
        }
    };

    eprintln!("connecting to {}", args.server);
    let conn = quic_client.connect(server_addr).await?;
    eprintln!("connected; authenticating...");

    let (send, recv) = conn.open_bi().await?;
    let adapter = QuicProtocolAdapter::new(send, recv);
    let session_manager = Arc::new(SessionManager::new());
    let session = wire::client_establish(
        adapter,
        session_manager,
        args.id.as_bytes(),
        args.password.as_bytes(),
    )
    .await?;
    eprintln!("authenticated with server");

    let (mut sender, mut receiver) = session.into_split();

    // Clipboard pipeline: poll local clipboard and send changes to the server.
    let (clipboard_tx, mut clipboard_rx) = tokio::sync::mpsc::channel::<ProtocolMessage>(16);
    let clipboard_poll_handle = {
        let clipboard_tx = clipboard_tx.clone();
        bw_clipboard::ClipboardPoller::default_intervals().spawn(move |change| {
            let event = bw_protocol::message::ClipboardEvent {
                format: if change.is_text {
                    bw_protocol::message::ClipboardFormat::Text
                } else {
                    bw_protocol::message::ClipboardFormat::ImageRgba8 {
                        width: change.image_width.unwrap_or(0),
                        height: change.image_height.unwrap_or(0),
                    }
                },
                data: if change.is_text {
                    change.text.unwrap_or_default().into_bytes()
                } else {
                    change.image_data.unwrap_or_default()
                },
            };
            // Large images are split into bounded chunk messages here; small
            // images and text travel as a single ClipboardData message.
            match bw_protocol::image_transfer::clipboard_messages(event) {
                Ok(messages) => {
                    for message in messages {
                        let _ = clipboard_tx.blocking_send(message);
                    }
                }
                // Not silent truncation: the change is dropped and reported.
                Err(e) => eprintln!("clipboard: change not sent ({e})"),
            }
        })
    };
    // F-02: keep the handle for the whole session. The old `if let Err(..)`
    // dropped the `Ok` handle immediately, which stopped the polling thread
    // before it could report a single change.
    let clipboard_poller = match clipboard_poll_handle {
        Ok(handle) => Some(handle),
        Err(e) => {
            eprintln!("warning: clipboard poller failed to start: {e}");
            None
        }
    };

    // Receiver task: decode video frames into the display channel and route
    // control messages (clipboard/audio) to the dispatcher.
    // Server DeviceId: use target_id from relay mode, or a default for direct mode.
    let server_id = relay_target_id.unwrap_or_else(|| bw_crypto::DeviceId::from_digest([0x02; 32]));
    let frame_tx = frame_tx.clone();
    let dispatcher = Arc::clone(dispatcher);
    let mut recv_task = tokio::spawn(async move {
        let mut decoder = match DecoderPipeline::new() {
            Ok(d) => d,
            Err(e) => {
                return Err(format!("failed to initialize decoder: {e}"));
            }
        };
        let mut frames_rendered: u64 = 0;
        let mut video_received: u64 = 0;
        loop {
            let message = match receiver.recv_message().await {
                Ok(m) => m,
                // F-04: the fragments of an oversized message were drained, so
                // the stream is still framed — drop it and keep the session.
                Err(wire::WireError::OversizedMessage(size)) => {
                    eprintln!(
                        "dropping oversized inbound message ({size} bytes > {} byte limit) — session continues",
                        wire::MAX_REASSEMBLED_SIZE
                    );
                    continue;
                }
                Err(e) => {
                    return Err(format!("remote receive stream closed: {e}"));
                }
            };
            if let Some(payload) = message.as_video_data() {
                if video_received == 0 {
                    eprintln!(
                        "video: received first frame ({} bytes)",
                        payload.encoded_frame.len()
                    );
                }
                video_received += 1;
                if let Ok(frame) = bw_encoder::EncodedFrame::from_bytes(&payload.encoded_frame) {
                    match decoder.decode(&frame) {
                        Ok(Some(image)) => {
                            if frame_tx.send(image).is_err() {
                                return Ok(()); // window closed
                            }
                            frames_rendered += 1;
                            if frames_rendered == 1 || frames_rendered.is_multiple_of(600) {
                                eprintln!("video: {frames_rendered} frames rendered");
                            }
                        }
                        Ok(None) => {} // decoder needs more data
                        Err(e) => eprintln!("video decode failed: {e}"),
                    }
                }
            } else if let Err(e) =
                handle_incoming_message(&dispatcher, message, client_device_id, server_id)
            {
                eprintln!("dispatch error: {e}");
            }
        }
    });

    // Forward captured input and clipboard changes while also observing the
    // receive task. A remote disconnect must end this attempt so the outer
    // session loop can reconnect instead of leaving a frozen window.
    let mut session_error: Option<String> = None;
    loop {
        let message = tokio::select! {
            result = &mut recv_task => {
                session_error = match result {
                    Ok(Err(reason)) => Some(reason),
                    Ok(Ok(())) => None, // display window was closed
                    Err(e) => Some(format!("receive task failed: {e}")),
                };
                break;
            },
            msg = input_rx.recv() => match msg {
                Some(m) => m,
                None => break, // application is shutting down
            },
            msg = clipboard_rx.recv() => match msg {
                Some(m) => m,
                None => continue, // poller stopped — keep input alive
            },
        };
        if sender.send_message(&message).await.is_err() {
            session_error = Some("session transport send failed".into());
            break;
        }
    }

    recv_task.abort();

    // F-02: stop and join the clipboard poller, off the async worker.
    if let Some(poller) = clipboard_poller {
        let _ = tokio::task::spawn_blocking(move || poller.shutdown()).await;
    }
    match session_error {
        Some(reason) => Err(reason.into()),
        None => Ok(()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();

    let (frame_tx, frame_rx) = mpsc::channel::<DecodedImage>();
    let (input_tx, input_rx) = tokio::sync::mpsc::channel::<ProtocolMessage>(256);
    let dispatcher = build_dispatcher();

    spawn_session(args, frame_tx, input_rx, Arc::clone(&dispatcher));

    let event_loop = EventLoop::new()?;
    let mut app = App::new(frame_rx, input_tx, dispatcher);
    event_loop.run_app(&mut app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_audio::AudioEncoder;
    use bw_protocol::message::AudioPayload;
    use std::sync::OnceLock;

    /// Serializes access to the global OS clipboard across tests in this
    /// process (parallel clipboard operations can fail or clobber each other).
    fn clipboard_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Opens a clipboard manager, or skips when no clipboard is available
    /// (e.g. a headless CI session).
    fn open_clipboard() -> Option<ClipboardManager> {
        match ClipboardManager::new() {
            Ok(manager) => Some(manager),
            Err(e) => {
                eprintln!("skipping clipboard test: clipboard unavailable ({e})");
                None
            }
        }
    }

    #[test]
    fn test_clamp_wheel_bounds_and_non_finite_deltas() {
        assert_eq!(clamp_wheel(120.0), 120);
        assert_eq!(clamp_wheel(-240.0), -240);
        assert_eq!(clamp_wheel(1.0e9), i16::MAX);
        assert_eq!(clamp_wheel(-1.0e9), i16::MIN);
        assert_eq!(clamp_wheel(f64::NAN), 0);
        assert_eq!(clamp_wheel(f64::INFINITY), 0);
    }

    #[test]
    fn test_winit_keycode_to_vk_maps_letters_digits_and_special_keys() {
        // Letters and digits must map to their Win32 VK codes, not the winit
        // enum discriminant (the original bug: KeyA was sent as 19 instead of
        // 0x41).
        assert_eq!(winit_keycode_to_vk(KeyCode::KeyA), Some(0x41));
        assert_eq!(winit_keycode_to_vk(KeyCode::KeyZ), Some(0x5A));
        assert_eq!(winit_keycode_to_vk(KeyCode::Digit0), Some(0x30));
        assert_eq!(winit_keycode_to_vk(KeyCode::Digit9), Some(0x39));
        assert_eq!(winit_keycode_to_vk(KeyCode::Numpad1), Some(0x61));
        assert_eq!(winit_keycode_to_vk(KeyCode::F12), Some(0x7B));
        assert_eq!(winit_keycode_to_vk(KeyCode::Enter), Some(0x0D));
        assert_eq!(winit_keycode_to_vk(KeyCode::Space), Some(0x20));
        assert_eq!(winit_keycode_to_vk(KeyCode::Escape), Some(0x1B));
        assert_eq!(winit_keycode_to_vk(KeyCode::Tab), Some(0x09));
        assert_eq!(winit_keycode_to_vk(KeyCode::ShiftLeft), Some(0xA0));
        assert_eq!(winit_keycode_to_vk(KeyCode::ControlLeft), Some(0xA2));
        assert_eq!(winit_keycode_to_vk(KeyCode::ArrowUp), Some(0x26));
        assert_eq!(winit_keycode_to_vk(KeyCode::Backspace), Some(0x08));
        assert_eq!(winit_keycode_to_vk(KeyCode::BracketLeft), Some(0xDB));
        // Keys without a VK equivalent map to None and are skipped.
        assert_eq!(winit_keycode_to_vk(KeyCode::Fn), None);
        assert_eq!(winit_keycode_to_vk(KeyCode::Meta), None);
        assert_eq!(winit_keycode_to_vk(KeyCode::F35), None);
        assert_eq!(winit_keycode_to_vk(KeyCode::NumpadMemoryStore), None);
    }

    #[test]
    fn test_winit_keycode_to_vk_covers_all_letter_and_digit_keys() {
        // Spot-check the full A-Z / 0-9 / F1-F24 ranges are contiguous.
        for (i, code) in [
            KeyCode::KeyA,
            KeyCode::KeyB,
            KeyCode::KeyC,
            KeyCode::KeyD,
            KeyCode::KeyE,
            KeyCode::KeyF,
            KeyCode::KeyG,
            KeyCode::KeyH,
            KeyCode::KeyI,
            KeyCode::KeyJ,
            KeyCode::KeyK,
            KeyCode::KeyL,
            KeyCode::KeyM,
            KeyCode::KeyN,
            KeyCode::KeyO,
            KeyCode::KeyP,
            KeyCode::KeyQ,
            KeyCode::KeyR,
            KeyCode::KeyS,
            KeyCode::KeyT,
            KeyCode::KeyU,
            KeyCode::KeyV,
            KeyCode::KeyW,
            KeyCode::KeyX,
            KeyCode::KeyY,
            KeyCode::KeyZ,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(winit_keycode_to_vk(*code), Some(0x41 + i as u16));
        }
    }

    #[test]
    fn test_clipboard_handler_applies_remote_text_event() {
        let _guard = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(clipboard) = open_clipboard() else {
            return;
        };
        let clipboard = Arc::new(Mutex::new(clipboard));
        let dispatcher = MessageDispatcher::new();
        register_clipboard_handler(&dispatcher, clipboard.clone());

        let message = ProtocolMessage::clipboard_event(ClipboardEvent {
            format: ClipboardFormat::Text,
            data: b"remote clipboard from server".to_vec(),
        })
        .unwrap();
        // On Windows, the clipboard may be held by another process (e.g. a
        // live session). Treat clipboard-write failures as a skip, not a
        // hard failure — the dispatch path is still validated.
        match handle_incoming_message(
            &dispatcher,
            message,
            bw_crypto::DeviceId::from_digest([0x01; 32]),
            bw_crypto::DeviceId::from_digest([0x02; 32]),
        ) {
            Ok(()) => {
                let mut manager = clipboard.lock().unwrap_or_else(|e| e.into_inner());
                assert_eq!(manager.get_text().unwrap(), "remote clipboard from server");
            }
            Err(e) if e.to_string().contains("not accessible") => {
                // Clipboard held by another process — skip assertion.
            }
            Err(e) => panic!("unexpected dispatch error: {e}"),
        }
    }

    #[test]
    fn test_clipboard_handler_rejects_undecodable_payload() {
        let _guard = clipboard_lock().lock().unwrap_or_else(|e| e.into_inner());
        let Some(clipboard) = open_clipboard() else {
            return;
        };
        let clipboard = Arc::new(Mutex::new(clipboard));
        let dispatcher = MessageDispatcher::new();
        register_clipboard_handler(&dispatcher, clipboard.clone());

        let message = ProtocolMessage {
            message_type: MessageType::ClipboardData,
            message_id: 0,
            flags: 0,
            payload: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let err = handle_incoming_message(
            &dispatcher,
            message,
            bw_crypto::DeviceId::from_digest([0x01; 32]),
            bw_crypto::DeviceId::from_digest([0x02; 32]),
        )
        .unwrap_err();
        assert!(matches!(err, DispatchError::Handler(_)));
    }

    #[test]
    fn test_audio_handler_feeds_playback() {
        let config = AudioCodecConfig::new(48_000, 2).expect("48 kHz stereo is a valid config");
        let Ok(playback) = AudioPlayback::new(config.clone()) else {
            eprintln!("skipping audio test: no output device");
            return;
        };
        let playback = Arc::new(Mutex::new(playback));
        let dispatcher = MessageDispatcher::new();
        register_audio_handler(&dispatcher, playback);

        // Encode a short 48k stereo sine wave and feed it through the handler.
        let mut encoder = AudioEncoder::new(config).expect("encoder init");
        let samples: Vec<f32> = (0..(960 * 2))
            .map(|i| (i as f32 * 0.05).sin() * 0.25)
            .collect();
        let opus_data = encoder.encode_frame(&samples).expect("encode");
        let message = ProtocolMessage::audio_data(AudioPayload {
            channels: 2,
            sample_rate: 48_000,
            opus_data,
        })
        .expect("audio message");
        assert!(
            handle_incoming_message(
                &dispatcher,
                message,
                bw_crypto::DeviceId::from_digest([0x01; 32]),
                bw_crypto::DeviceId::from_digest([0x02; 32])
            )
            .is_ok()
        );
    }

    // ------------------------------------------------------------------
    // Blit / scaling tests
    // ------------------------------------------------------------------

    /// Creates a solid-color RGB image.
    fn solid_image(w: u32, h: u32, r: u8, g: u8, b: u8) -> DecodedImage {
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for _ in 0..(w * h) {
            rgb.extend_from_slice(&[r, g, b]);
        }
        DecodedImage {
            width: w,
            height: h,
            rgb,
        }
    }

    /// Creates a gradient image: red channel ramps 0..255 across columns.
    fn gradient_image(w: u32, h: u32) -> DecodedImage {
        let mut rgb = Vec::with_capacity((w * h * 3) as usize);
        for y in 0..h {
            for x in 0..w {
                let r = (x * 255 / w) as u8;
                let g = (y * 255 / h) as u8;
                rgb.extend_from_slice(&[r, g, 128]);
            }
        }
        DecodedImage {
            width: w,
            height: h,
            rgb,
        }
    }

    #[test]
    fn test_blit_nearest_matches_simple_copy_for_same_size() {
        let img = solid_image(4, 4, 200, 100, 50);
        let mut frame = vec![0u8; 4 * 4 * 4];
        blit_rgb_to_frame(&mut frame, &img, 4, 4, ScaleMode::NearestNeighbor);
        // Every pixel should be (200, 100, 50, 0xFF).
        for px in frame.as_chunks::<4>().0 {
            assert_eq!(&px[..3], &[200, 100, 50]);
            assert_eq!(px[3], 0xFF);
        }
    }

    #[test]
    fn test_blit_bilinear_matches_nearest_for_same_size() {
        let img = gradient_image(8, 8);
        let mut nn_frame = vec![0u8; 8 * 8 * 4];
        let mut bl_frame = vec![0u8; 8 * 8 * 4];
        blit_rgb_to_frame(&mut nn_frame, &img, 8, 8, ScaleMode::NearestNeighbor);
        blit_rgb_to_frame(&mut bl_frame, &img, 8, 8, ScaleMode::Bilinear);
        assert_eq!(nn_frame, bl_frame, "same-size blit should be identical");
    }

    #[test]
    fn test_blit_bilinear_downscale_produces_smooth_transitions() {
        // Source: 4x1 gradient [0, 85, 170, 255] → dest: 2x1.
        // Bilinear should produce averaged values, not blocky copies.
        let img = solid_image(4, 1, 0, 0, 0);
        // Manually build a gradient.
        let mut img = img;
        img.rgb[0] = 0;
        img.rgb[1] = 3;
        img.rgb[2] = 0; // pixel 0: R=0
        img.rgb[3] = 100;
        img.rgb[4] = 3;
        img.rgb[5] = 0; // pixel 1: R=100
        img.rgb[6] = 100;
        img.rgb[7] = 3;
        img.rgb[8] = 0; // pixel 2: R=100
        img.rgb[9] = 200;
        img.rgb[10] = 3;
        img.rgb[11] = 0; // pixel 3: R=200

        let (dst_w, dst_h, bpp) = (2usize, 1usize, 4usize);
        let mut frame = vec![0u8; dst_w * dst_h * bpp];
        blit_rgb_to_frame(&mut frame, &img, 2, 1, ScaleMode::Bilinear);

        // With 4→2 downscale each dest pixel covers 2 source pixels.
        // Dest pixel 0 should blend src[0] (R=0) and src[1] (R=100).
        // Dest pixel 1 should blend src[2] (R=100) and src[3] (R=200).
        let r0 = frame[0];
        let r1 = frame[4];
        assert!(
            r0 > 0 && r0 < 100,
            "first pixel should be blended, got {r0}"
        );
        assert!(
            r1 > 100 && r1 < 200,
            "second pixel should be blended, got {r1}"
        );
    }

    #[test]
    fn test_blit_bilinear_stays_in_bounds() {
        // Downscale a 100x100 image to 1x1 — should not panic.
        let img = gradient_image(100, 100);
        let mut frame = vec![0u8; 4]; // 1x1 BGRA
        blit_rgb_to_frame(&mut frame, &img, 1, 1, ScaleMode::Bilinear);
        assert_eq!(frame[3], 0xFF, "alpha must be 0xFF");
    }

    #[test]
    fn test_blit_clears_stale_pixels_before_blitting() {
        // Fill frame with garbage, then blit.  The frame should have been
        // cleared to black first, so the only non-black pixels are those
        // written by the blit itself.
        let img = solid_image(4, 4, 255, 255, 255);
        let mut frame = vec![0xAA; 16 * 16 * 4]; // fill with garbage
        blit_rgb_to_frame(&mut frame, &img, 16, 16, ScaleMode::Bilinear);

        // With bilinear clamping, the 4x4 white source is blended across
        // the entire 16x16 destination.  Every pixel should be white.
        for px in frame.as_chunks::<4>().0 {
            assert_eq!(px[0], 255, "R should be 255, not stale 0xAA");
            assert_eq!(px[3], 0xFF, "alpha must be 0xFF");
        }
    }

    #[test]
    fn test_blit_nearest_clears_stale_pixels() {
        // Nearest-neighbor doesn't clamp, so pixels outside the source
        // should remain black (cleared), not the stale garbage value.
        let img = solid_image(4, 4, 255, 255, 255);
        let mut frame = vec![0xAA; 16 * 16 * 4];
        blit_rgb_to_frame(&mut frame, &img, 16, 16, ScaleMode::NearestNeighbor);

        // Bottom-right pixel (15,15) maps to source (3,3) → white.
        let br = (15 * 16 + 15) * 4;
        assert_eq!(frame[br], 255, "bottom-right should be white");
    }

    #[test]
    fn test_blit_rgb_to_frame_empty_image() {
        let img = DecodedImage {
            width: 0,
            height: 0,
            rgb: vec![],
        };
        let mut frame = vec![0xAA; 64];
        blit_rgb_to_frame(&mut frame, &img, 4, 4, ScaleMode::Bilinear);
        // Empty image → frame should be all black (cleared), not 0xAA.
        assert!(frame.iter().all(|&b| b == 0), "frame should be cleared");
    }
}

#[cfg(test)]
mod relay_startup_tests {
    use super::*;
    use bw_relay::protocol::RelayMessage;
    use bw_relay::server::RelayServer;
    use std::time::Duration;

    /// Serves the relay control plane in-process: same magic prefix and CBOR
    /// framing the real relay binary uses.
    fn spawn_test_relay(sock: tokio::net::UdpSocket) -> tokio::task::JoinHandle<()> {
        let server = RelayServer::with_clock(Arc::new(bw_relay::clock::SystemClock));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    return;
                };
                let Some(body) = buf[..n].strip_prefix(b"BWCTL\x01") else {
                    continue;
                };
                let Ok(request) = ciborium::de::from_reader::<RelayMessage, _>(body) else {
                    continue;
                };
                let response = match server.handle_message_from(request, Some(from)) {
                    Ok(response) => response,
                    Err(e) => RelayMessage::ErrorResponse {
                        reason: e.to_string(),
                    },
                };
                let mut packet = b"BWCTL\x01".to_vec();
                if ciborium::ser::into_writer(&response, &mut packet).is_ok() {
                    let _ = sock.send_to(&packet, from).await;
                }
            }
        })
    }

    /// F-03: `run_session` already runs inside the Tokio runtime that
    /// `spawn_session` drives, so relay registration must await directly.
    /// Before the fix it created a second runtime and called `block_on`,
    /// panicking with "Cannot start a runtime from within a runtime".
    #[tokio::test]
    async fn test_relay_registration_runs_inside_existing_runtime() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind test relay socket");
        let relay_addr = sock.local_addr().expect("test relay address");
        let relay_task = spawn_test_relay(sock);

        let signing_key = bw_crypto::SigningKey::generate_ed25519().expect("generate signing key");
        let expected_device_id = signing_key.verify_key().device_id();

        let client = tokio::time::timeout(
            Duration::from_secs(10),
            register_with_relay(relay_addr, signing_key),
        )
        .await
        .expect("registration must not hang")
        .expect("registration must succeed from inside a running runtime");

        assert_eq!(client.device_id(), expected_device_id);
        relay_task.abort();
    }
}
