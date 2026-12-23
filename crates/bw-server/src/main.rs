//! BLACKWING server (agent) — accepts authenticated remote sessions.
//!
//! Wire flow:
//!
//! ```text
//! QUIC listener ── accept ── bidi stream ── OPAQUE login (bw-session::wire)
//!   └── MessageSession ── split ── receiver: dispatch input/clipboard/ICE
//!                              └── sender: stream video (DXGI→OpenH264) + audio
//! ```
//!
//! The operator enrolls a device password first:
//!
//! ```text
//! bw-server --register <device-id> --password <password> --data-dir <dir>
//! ```
//!
//! then runs:
//!
//! ```text
//! bw-server --listen 0.0.0.0:9000 --data-dir <dir>
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]
// ^ Justification: binary crate entry points report fatal startup errors by
//   panicking with a message, per native-application convention.

use std::path::PathBuf;

use bw_crypto::random::{OsRandom, SecureRandom};
use std::sync::Arc;

use bw_auth::store::EnrollmentStore;
use bw_capture::{CaptureBackend, CaptureThread, DisplayInfo};

#[cfg(target_os = "windows")]
use bw_capture::DxgiCaptureBackend;
use bw_encoder::EncoderPipeline;
use bw_encoder::h264::OpenH264Backend;
use bw_protocol::dispatcher::MessageDispatcher;
use bw_protocol::message::{ProtocolMessage, VideoPayload};
use bw_protocol::routing::{MessageEnvelope, NodeId, Route, SessionId};
use bw_protocol::session::SessionManager;
use bw_server::{audio_packet_message, register_clipboard_handler, register_input_handlers};
use bw_session::wire;
use bw_transport::QuicServer;
use bw_transport::adapter::QuicProtocolAdapter;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc};

const DEFAULT_LISTEN: &str = "0.0.0.0:9000";
const FRAME_CAPACITY: usize = 4;

/// Maximum number of concurrent OPAQUE handshakes allowed.
/// Prevents CPU/memory exhaustion from authentication floods.
const MAX_CONCURRENT_HANDSHAKES: usize = 4;

/// Maximum number of authentication attempts allowed per source IP
/// within the tracking window.
const MAX_AUTH_ATTEMPTS_PER_IP: usize = 10;

/// Duration after which per-IP rate-limit counters reset.
const IP_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Hard timeout for the entire OPAQUE handshake sequence.
/// If the handshake does not complete within this duration, it is aborted
/// and the connection is closed.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Tracks per-IP authentication attempts within a sliding window.
///
/// Bounded to avoid unbounded memory growth from spoofed source IPs.
struct PerIpRateLimiter {
    attempts: Mutex<HashMap<std::net::IpAddr, (usize, Instant)>>,
}

impl PerIpRateLimiter {
    fn new() -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true if the IP is allowed to attempt authentication.
    /// Bounded to MAX_AUTH_ATTEMPTS_PER_IP per IP_RATE_WINDOW.
    /// Evicts stale entries when the map grows beyond a reasonable bound.
    fn check_and_record(&self, ip: std::net::IpAddr) -> bool {
        let mut map = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        // Evict stale entries if map is large (prevent memory exhaustion)
        if map.len() > 1024 {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < IP_RATE_WINDOW);
        }

        let entry = map.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) >= IP_RATE_WINDOW {
            // Window expired — reset
            *entry = (1, now);
            true
        } else if entry.0 >= MAX_AUTH_ATTEMPTS_PER_IP {
            false
        } else {
            entry.0 += 1;
            true
        }
    }
}

/// Simple positional/flag argument parser.
struct Args {
    listen: String,
    data_dir: Option<PathBuf>,
    register: Option<(String, String)>,
    relay: Option<String>,
    signing_key: Option<PathBuf>,
}

fn parse_args() -> Args {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut data_dir: Option<PathBuf> = None;
    let mut register: Option<(String, String)> = None;
    let mut relay: Option<String> = None;
    let mut signing_key: Option<PathBuf> = None;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => listen = it.next().expect("--listen requires an address"),
            "--data-dir" => {
                data_dir = Some(it.next().expect("--data-dir requires a path").into());
            }
            "--register" => {
                let id = it.next().expect("--register requires a device id");
                let password = it.next().expect("--register requires a password");
                register = Some((id, password));
            }
            "--relay" => relay = Some(it.next().expect("--relay requires a relay address")),
            "--signing-key" => {
                signing_key = Some(it.next().expect("--signing-key requires a path").into())
            }
            "--help" | "-h" => {
                eprintln!(
                    "usage: bw-server [--listen ADDR] [--data-dir DIR] [--register ID PASS] [--relay ADDR] [--signing-key PATH]"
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
        listen,
        data_dir,
        register,
        relay,
        signing_key,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();

    let data_dir = args
        .data_dir
        .unwrap_or_else(|| std::env::temp_dir().join("blackwing-server"));

    // Enrollment mode: register a device password and exit.
    if let Some((id, password)) = args.register {
        let mut store = match EnrollmentStore::load_from_dir(&data_dir) {
            Ok(store) => store,
            Err(_) => EnrollmentStore::new(),
        };
        store.register(id.as_bytes(), password.as_bytes())?;
        store.save_to_dir(&data_dir)?;
        eprintln!("enrolled device '{id}' in {}", data_dir.display());
        return Ok(());
    }

    let store = match EnrollmentStore::load_from_dir(&data_dir) {
        Ok(store) => store,
        Err(e) => {
            eprintln!(
                "no enrollment data at {} — run `bw-server --register <id> <password> --data-dir {}` first ({e})",
                data_dir.display(),
                data_dir.display()
            );
            std::process::exit(1);
        }
    };
    eprintln!(
        "loaded {} enrollment(s) from {}",
        store.len(),
        data_dir.display()
    );

    let listen_addr: std::net::SocketAddr = args.listen.parse()?;
    eprintln!("starting BLACKWING server on {listen_addr}");

    let tokio_runtime = tokio::runtime::Runtime::new()?;
    tokio_runtime.block_on(run_server(
        listen_addr,
        Arc::new(store),
        args.relay,
        args.signing_key,
        data_dir,
    ))?;
    Ok(())
}

async fn run_server(
    listen_addr: std::net::SocketAddr,
    store: Arc<EnrollmentStore>,
    relay: Option<String>,
    signing_key_arg: Option<std::path::PathBuf>,
    data_dir: std::path::PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let dispatcher = Arc::new(MessageDispatcher::new());
    register_input_handlers(&dispatcher, bw_input::InputInjector::new());
    let clipboard = Arc::new(std::sync::Mutex::new(bw_clipboard::ClipboardManager::new()?));
    register_clipboard_handler(&dispatcher, clipboard);

    let session_manager = Arc::new(SessionManager::new());

    // H5 FIX: Load/generate the server's Ed25519 TLS keypair.
    // The TLS keypair is used for:
    //   1. TLS certificate generation (certificate pinning)
    //   2. Device identity derivation (SHA-256 of public key = DeviceId)
    let tls_key_path = data_dir.join("server.tls.key");
    let tls_keypair = bw_transport::cert::load_or_generate_tls_keypair(&tls_key_path)
        .map_err(|e| format!("failed to load TLS keypair: {e}"))?;
    let server_device_id = bw_transport::cert::device_id_from_keypair(&tls_keypair);
    eprintln!("server device: {}", server_device_id);

    // Also load the relay/OPAQUE signing key (separate from TLS key).
    let sk_path_val = signing_key_arg
        .clone()
        .unwrap_or_else(|| data_dir.join("server.signing.key"));
    let server_signing_key = bw_relay::relay_client::load_or_generate_key(&sk_path_val)
        .map_err(|e| format!("failed to load signing key: {e}"))?;

    // Compute Subject Alternative Names for the TLS certificate.
    // H6 FIX: Use actual listen address SANs instead of hardcoded "localhost".
    let mut san_listeners: Vec<String> = vec!["127.0.0.1".into()];
    match listen_addr {
        std::net::SocketAddr::V4(v4) => {
            let ip_str = v4.ip().to_string();
            if ip_str == "0.0.0.0" {
                // When binding to 0.0.0.0, determine the LAN IP for LAN clients.
                if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0")
                    && socket.connect("8.8.8.8:80").is_ok()
                    && let Ok(local_addr) = socket.local_addr()
                    && let std::net::SocketAddr::V4(v4_addr) = local_addr
                {
                    let s = v4_addr.ip().to_string();
                    if s != "127.0.0.1" && !san_listeners.contains(&s) {
                        san_listeners.push(s);
                    }
                }
            } else if ip_str != "127.0.0.1" {
                san_listeners.push(ip_str);
            }
        }
        std::net::SocketAddr::V6(v6) => {
            san_listeners.push(v6.ip().to_string());
        }
    }
    eprintln!("TLS certificate SANs: {:?}", san_listeners);

    // H3 FIX: admission control — semaphore + per-IP rate limiter.
    let handshake_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let rate_limiter = Arc::new(PerIpRateLimiter::new());

    if let Some(relay_addr) = relay {
        // ── Relay mode: rendezvous lifecycle (RT-001/RT-002 FIX) ──────────
        // The relay control client stays registered and the rendezvous loop
        // runs for the server's lifetime: poll → accept → serve one session →
        // return to polling. Per-intent failures (expired/rejected intents)
        // are skipped, never fatal, and an initiator that never connects is
        // abandoned after INITIATOR_CONNECT_TIMEOUT so polling resumes.
        let relay_sock: std::net::SocketAddr = relay_addr.parse()?;

        // Register with the relay control plane.
        let relay_client =
            bw_relay::relay_client::RelayControlClient::connect(relay_sock, server_signing_key)
                .await?;
        relay_client.register().await?;
        eprintln!("registered with relay");

        let driver = bw_server::rendezvous::RendezvousDriver::new(
            relay_client,
            bw_server::rendezvous::RELAY_POLL_INTERVAL,
            bw_server::rendezvous::INITIATOR_CONNECT_TIMEOUT,
        );
        eprintln!("relay rendezvous active — polling for connection intents");

        let serve = |token: [u8; 32], initiator_timeout: std::time::Duration| {
            let tls_keypair = &tls_keypair;
            let san_listeners = san_listeners.clone();
            let store = Arc::clone(&store);
            let dispatcher = Arc::clone(&dispatcher);
            let session_manager = Arc::clone(&session_manager);
            let handshake_semaphore = Arc::clone(&handshake_semaphore);
            let rate_limiter = Arc::clone(&rate_limiter);
            async move {
                // Bind a per-session QUIC endpoint carrying the relay-issued
                // session token (C1: relay-generated, session-scoped).
                let session_server = match QuicServer::bind(
                    listen_addr,
                    Some((relay_sock, token)),
                    tls_keypair,
                    san_listeners,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("relay session bind failed: {e}");
                        return;
                    }
                };
                eprintln!("relay session endpoint bound — waiting for initiator");

                // RT-001: bound the wait for the initiator. An intent whose
                // initiator never establishes the data-plane connection must
                // not block rendezvous polling indefinitely.
                let conn = match tokio::time::timeout(initiator_timeout, session_server.accept())
                    .await
                {
                    Ok(Some(conn)) => conn,
                    Ok(None) => {
                        eprintln!("relay session endpoint closed before the initiator connected");
                        return;
                    }
                    Err(_) => {
                        eprintln!(
                            "initiator did not connect within {initiator_timeout:?} — abandoning session and returning to polling"
                        );
                        return;
                    }
                };

                // Serve exactly one session; rendezvous polling resumes when
                // it ends (RT-001: accepting an intent never terminates the
                // polling lifecycle).
                if let Some(task) = spawn_session_task(
                    conn,
                    handshake_semaphore,
                    rate_limiter,
                    store,
                    dispatcher,
                    session_manager,
                    server_device_id,
                ) {
                    let _ = task.await;
                }
            }
        };

        // Runs until a systemic control-plane failure (fail closed) or
        // process shutdown (cancellation-safe).
        driver.run(serve).await?;
    } else {
        // ── Direct LAN mode: bind once and accept concurrently. ──────────
        let quic_server = QuicServer::bind(listen_addr, None, &tls_keypair, san_listeners)?;

        eprintln!("server ready — max concurrent handshakes: {MAX_CONCURRENT_HANDSHAKES}");
        loop {
            let Some(conn) = quic_server.accept().await else {
                continue;
            };
            // Fire-and-forget: direct LAN mode serves concurrent sessions.
            let _ = spawn_session_task(
                conn,
                Arc::clone(&handshake_semaphore),
                Arc::clone(&rate_limiter),
                Arc::clone(&store),
                Arc::clone(&dispatcher),
                Arc::clone(&session_manager),
                server_device_id,
            );
        }
    }

    Ok(())
}

/// Applies H3 admission control to one accepted QUIC connection and spawns
/// the authenticated-session handler.
///
/// Returns the spawned task handle so the caller can either await it
/// (relay mode — sessions are served sequentially) or detach it
/// (direct LAN mode — concurrent sessions).
///
/// Returns `None` when admission control rejects the connection (rate limit
/// or handshake limit); the connection is closed before returning.
fn spawn_session_task(
    conn: quinn::Connection,
    handshake_semaphore: Arc<Semaphore>,
    rate_limiter: Arc<PerIpRateLimiter>,
    store: Arc<EnrollmentStore>,
    dispatcher: Arc<MessageDispatcher>,
    session_manager: Arc<SessionManager>,
    server_device_id: bw_crypto::DeviceId,
) -> Option<tokio::task::JoinHandle<()>> {
    // H3: extract remote IP for per-IP admission control.
    let remote_ip = conn.remote_address().ip();

    // H3: per-IP rate limit check.
    if !rate_limiter.check_and_record(remote_ip) {
        eprintln!("rate limit exceeded for {remote_ip} — rejecting");
        conn.close(0u32.into(), b"rate limit exceeded");
        return None;
    }

    // H3: acquire handshake permit BEFORE spawning expensive work.
    // Use try_acquire_owned so we never queue unlimited tasks.
    let permit = match handshake_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("handshake limit reached — rejecting {remote_ip}");
            conn.close(0u32.into(), b"too many concurrent handshakes");
            return None;
        }
    };

    eprintln!("connection accepted from {remote_ip}");
    let task = tokio::spawn(async move {
        // F-01: the handshake timeout covers authentication only. An
        // established session is not time-boxed — the receiver loop below
        // runs until the peer disconnects or the stream fails.
        let authenticated = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            authenticate_session(conn, &store, &session_manager),
        )
        .await;

        // F-05: release the admission permit as soon as authentication
        // finishes, successfully or not. Only the OPAQUE exchange is
        // expensive enough to bound; a live session must not hold a slot.
        drop(permit);

        match authenticated {
            Ok(Ok((session, identifier))) => {
                if let Err(e) =
                    serve_session(session, identifier, &dispatcher, server_device_id).await
                {
                    eprintln!("session error: {e}");
                }
            }
            Ok(Err(e)) => eprintln!("session error: {e}"),
            Err(_) => eprintln!("handshake timed out for {remote_ip}"),
        }
    });
    Some(task)
}

/// Performs the OPAQUE login on the connection's first bidi stream.
///
/// This is the only part of a session bounded by [`HANDSHAKE_TIMEOUT`]; on
/// success it returns the established session and the authenticated
/// identifier.
async fn authenticate_session(
    conn: quinn::Connection,
    store: &EnrollmentStore,
    session_manager: &Arc<SessionManager>,
) -> Result<(wire::MessageSession, String), wire::WireError> {
    // The client opens the first bidi stream and initiates the OPAQUE login.
    let (send, recv) = conn
        .accept_bi()
        .await
        .map_err(|_| wire::WireError::Closed)?;
    let adapter = QuicProtocolAdapter::new(send, recv);
    let (session, identifier) =
        wire::server_establish(adapter, Arc::clone(session_manager), store).await?;
    let identifier = String::from_utf8_lossy(&identifier).to_string();
    eprintln!("authenticated client '{identifier}'");
    Ok((session, identifier))
}

/// Serves one authenticated client session: streams inbound control messages
/// to the dispatcher and outbound video/audio until the session ends.
async fn serve_session(
    session: wire::MessageSession,
    identifier: String,
    dispatcher: &Arc<MessageDispatcher>,
    server_device_id: bw_crypto::DeviceId,
) -> Result<(), wire::WireError> {
    let (mut sender, mut receiver) = session.into_split();

    // Outbound channel: video frames and audio packets queue here and are
    // drained by the sender task below.
    let (out_tx, mut out_rx) = mpsc::channel::<ProtocolMessage>(FRAME_CAPACITY);

    // Sender task: drain the outbound queue onto the encrypted session.
    let sender_task = tokio::spawn(async move {
        while let Some(message) = out_rx.recv().await {
            if sender.send_message(&message).await.is_err() {
                break;
            }
        }
    });

    // Video pipeline: capture the primary display and encode to H.264.
    let video_pipeline = spawn_video_pipeline(out_tx.clone());

    // Audio pipeline: capture host output and queue AudioData messages.
    spawn_audio_pipeline(out_tx.clone());

    // Clipboard pipeline: poll local clipboard and send changes to the client.
    // F-02: the handle is retained for the session's whole lifetime — dropping
    // it stops the polling thread.
    let clipboard_poller = bw_server::spawn_clipboard_poller(out_tx);

    // Generate a unique session ID for this connection so that per-session
    // state (e.g. button tracking) does not leak across sessions.
    let mut session_bytes = [0u8; 16];
    let mut rng = OsRandom;
    let _ = rng.fill(&mut session_bytes);
    let session_id = SessionId(session_bytes);

    // Receiver loop: dispatch inbound control messages (input, clipboard).
    let outcome = loop {
        let message = match receiver.recv_message().await {
            Ok(message) => message,
            // F-04: the fragments of an oversized message are drained, so the
            // stream is still framed; drop the payload and keep serving.
            Err(wire::WireError::OversizedMessage(size)) => {
                eprintln!(
                    "dropping oversized inbound message ({size} bytes > {} byte limit) — session continues",
                    wire::MAX_REASSEMBLED_SIZE
                );
                continue;
            }
            Err(e) => break Err(e),
        };
        eprintln!("received message type {:?}", message.message_type);
        // M8 FIX: use actual authenticated device ID instead of hardcoded fakes.
        // The client's device_id was authenticated via OPAQUE login above.
        let mut id_bytes = [0u8; 32];
        let n = identifier.len().min(32);
        id_bytes[..n].copy_from_slice(identifier.as_bytes());
        let client_id = bw_crypto::DeviceId::from_digest(id_bytes);
        let envelope = MessageEnvelope {
            source: NodeId(client_id),
            destination: NodeId(server_device_id),
            session_id,
            route: Route::Direct,
            message,
            routing_flags: 0,
        };
        if let Err(e) = dispatcher.dispatch(envelope) {
            eprintln!("dispatch error: {e}");
        }
    };

    // Session teardown. Ordering matters: aborting the sender first drops the
    // outbound receiver, so any thread blocked in `blocking_send` fails fast
    // instead of waiting for a dead connection.
    sender_task.abort();

    // F-02: stop and join this session's clipboard poller, off the async worker.
    if let Some(poller) = clipboard_poller {
        let _ = tokio::task::spawn_blocking(move || poller.shutdown()).await;
    }

    // Release the display: DXGI allows one duplication per output, so a leaked
    // capture thread would stop the next session (or a reconnect) from
    // streaming video at all.
    if let Some(pipeline) = video_pipeline {
        let _ = tokio::task::spawn_blocking(move || pipeline.shutdown()).await;
    }

    outcome
}

/// Handles for every thread/task owned by one session's video pipeline.
struct VideoPipelineHandle {
    capture: CaptureThread,
    compositor: std::thread::JoinHandle<()>,
    encoder: EncoderPipeline,
    forwarder: tokio::task::JoinHandle<()>,
}

impl VideoPipelineHandle {
    /// Stops capture, then joins the compositor and encoder threads it feeds.
    ///
    /// Runs blocking joins, so callers should invoke this from
    /// [`tokio::task::spawn_blocking`].
    fn shutdown(mut self) {
        // Stopping capture closes the frame channel, which lets the
        // compositor drain and exit; dropping it in turn closes the encoder's
        // input and lets the encoder thread exit.
        self.capture.stop();
        let _ = self.compositor.join();
        self.forwarder.abort();
        drop(self.encoder);
    }
}

/// Spawns the DXGI capture → OpenH264 encode → VideoData pipeline.
///
/// Returns `None` when capture cannot start (non-Windows, no display, or the
/// output is already being duplicated by another session).
fn spawn_video_pipeline(out_tx: mpsc::Sender<ProtocolMessage>) -> Option<VideoPipelineHandle> {
    let (capture, display) = match start_capture() {
        Some(v) => v,
        None => {
            eprintln!("warning: screen capture unavailable — video streaming disabled");
            return None;
        }
    };

    // Capture thread → cursor compositor → encoder pipeline → encoded frames.
    let (capture_thread, mut frame_rx) =
        match CaptureThread::spawn(capture, display, FRAME_CAPACITY) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "warning: failed to start capture thread — video streaming disabled: {e}"
                );
                return None;
            }
        };

    // Cursor compositor: reads raw frames, composites the cursor overlay,
    // and forwards to the encoder. This runs on a dedicated OS thread to
    // avoid blocking the async runtime or the capture thread.
    let (compositor_tx, compositor_rx) = mpsc::channel::<bw_capture::Frame>(FRAME_CAPACITY);
    let compositor_handle = std::thread::Builder::new()
        .name("bw-cursor-compositor".into())
        .spawn(move || {
            while let Some(mut frame) = frame_rx.blocking_recv() {
                // LATENCY FIX: drain to newest frame before compositing.
                while let Ok(newer) = frame_rx.try_recv() {
                    frame = newer;
                }
                // Composite the cursor overlay onto the frame buffer if
                // cursor data is available.
                if let Some(cursor) = &frame.cursor {
                    bw_server::composite_cursor(
                        &mut frame.buffer,
                        frame.stride,
                        frame.width,
                        frame.height,
                        cursor.x,
                        cursor.y,
                        cursor.visible,
                    );
                }
                if compositor_tx.blocking_send(frame).is_err() {
                    break; // Encoder dropped
                }
            }
        })
        .expect("failed to spawn cursor compositor thread");

    let (encoded_tx, mut encoded_rx) = mpsc::channel::<bw_encoder::EncodedFrame>(FRAME_CAPACITY);
    let encoder =
        EncoderPipeline::spawn(Box::new(OpenH264Backend::new()), compositor_rx, encoded_tx);

    let forwarder = tokio::spawn(async move {
        let mut frames_sent: u64 = 0;
        while let Some(frame) = encoded_rx.recv().await {
            let payload = VideoPayload {
                encoded_frame: frame.to_bytes(),
            };
            match ProtocolMessage::video_data(payload) {
                Ok(message) => {
                    if frames_sent == 0 {
                        eprintln!(
                            "video: first frame {} bytes (u16 payload max is 65535)",
                            frame.to_bytes().len()
                        );
                    }
                    if out_tx.send(message).await.is_err() {
                        break;
                    }
                    frames_sent += 1;
                    if frames_sent == 1 || frames_sent.is_multiple_of(600) {
                        eprintln!("video: {frames_sent} frames sent to client");
                    }
                }
                Err(e) => eprintln!("video message serialization failed: {e}"),
            }
        }
    });

    Some(VideoPipelineHandle {
        capture: capture_thread,
        compositor: compositor_handle,
        encoder,
        forwarder,
    })
}

/// Starts the primary-display capture backend.
///
/// Returns a boxed capture backend (Windows: DXGI; other platforms: none) and
/// the primary display info. Non-Windows platforms return `None` and the video
/// pipeline is disabled gracefully by the caller.
fn start_capture() -> Option<(Box<dyn CaptureBackend>, DisplayInfo)> {
    #[cfg(target_os = "windows")]
    {
        let backend = DxgiCaptureBackend::new().ok()?;
        let displays = backend.displays().ok()?;
        let primary = displays
            .iter()
            .find(|d| d.is_primary)
            .or_else(|| displays.first())?
            .clone();
        Some((Box::new(backend), primary))
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Spawns host audio capture, queuing each Opus frame as an AudioData message.
fn spawn_audio_pipeline(out_tx: mpsc::Sender<ProtocolMessage>) {
    let (capture, packets) = match bw_audio::AudioCapture::new() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("warning: audio capture unavailable — host audio disabled: {e}");
            return;
        }
    };
    let channels = capture.config().channels;
    let sample_rate = capture.config().sample_rate;

    std::thread::spawn(move || {
        let _capture = capture; // keep the audio device alive
        for packet in packets {
            match audio_packet_message(channels, sample_rate, packet) {
                Ok(message) => {
                    if out_tx.blocking_send(message).is_err() {
                        break; // session closed
                    }
                }
                Err(e) => eprintln!("audio message serialization failed: {e}"),
            }
        }
    });
}

#[cfg(test)]
mod session_lifetime_tests {
    use super::*;
    use bw_protocol::dispatcher::DispatchError;
    use bw_protocol::message::MessageType;
    use bw_transport::QuicClient;
    use std::net::SocketAddr;

    const TEST_ID: &str = "lifetime-device";
    const TEST_PASSWORD: &[u8] = b"correct horse battery staple";

    /// A dev-mode server wired exactly like `main`: same permit pool, rate
    /// limiter and session spawner.
    struct TestServer {
        addr: SocketAddr,
        received: Arc<Mutex<Vec<Vec<u8>>>>,
        accept_task: tokio::task::JoinHandle<()>,
    }

    impl TestServer {
        async fn start() -> Self {
            let mut store = EnrollmentStore::new();
            store
                .register(TEST_ID.as_bytes(), TEST_PASSWORD)
                .expect("enroll test device");
            let store = Arc::new(store);

            let quic_server =
                QuicServer::bind_dev("127.0.0.1:0".parse().expect("valid listen addr"), None)
                    .expect("bind dev server");
            let addr = quic_server.endpoint.local_addr().expect("bound address");

            let dispatcher = Arc::new(MessageDispatcher::new());
            let received = Arc::new(Mutex::new(Vec::new()));
            dispatcher.register_handler(
                MessageType::Data,
                Arc::new({
                    let received = Arc::clone(&received);
                    move |envelope: MessageEnvelope| -> Result<(), DispatchError> {
                        received
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(envelope.message.payload);
                        Ok(())
                    }
                }),
            );

            let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
            let limiter = Arc::new(PerIpRateLimiter::new());
            let session_manager = Arc::new(SessionManager::new());
            let server_device_id = bw_crypto::DeviceId::from_digest([0x22; 32]);

            let accept_task = tokio::spawn(async move {
                let mut sessions: Vec<tokio::task::JoinHandle<()>> = Vec::new();
                while let Some(conn) = quic_server.accept().await {
                    if let Some(task) = spawn_session_task(
                        conn,
                        Arc::clone(&semaphore),
                        Arc::clone(&limiter),
                        Arc::clone(&store),
                        Arc::clone(&dispatcher),
                        Arc::clone(&session_manager),
                        server_device_id,
                    ) {
                        sessions.push(task);
                    }
                }
            });

            Self {
                addr,
                received,
                accept_task,
            }
        }

        /// Waits until the dispatcher has seen a message with this payload.
        async fn wait_for(&self, marker: &[u8], within: Duration) -> bool {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                if self
                    .received
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|payload| payload == marker)
                {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        fn shutdown(self) {
            self.accept_task.abort();
        }
    }

    fn probe_message(marker: &[u8]) -> ProtocolMessage {
        ProtocolMessage {
            message_type: MessageType::Data,
            message_id: 0,
            flags: 0,
            payload: marker.to_vec(),
        }
    }

    async fn connect(addr: SocketAddr) -> (quinn::Connection, wire::MessageSession) {
        let client = QuicClient::bind_dev(None).expect("bind dev client");
        let conn = tokio::time::timeout(Duration::from_secs(10), client.connect(addr))
            .await
            .expect("connect within timeout")
            .expect("connect succeeds");
        let (send, recv) = conn.open_bi().await.expect("open bidi stream");
        let adapter = QuicProtocolAdapter::new(send, recv);
        let session = wire::client_establish(
            adapter,
            Arc::new(SessionManager::new()),
            TEST_ID.as_bytes(),
            TEST_PASSWORD,
        )
        .await
        .expect("client handshake succeeds");
        (conn, session)
    }

    /// F-01: the 15 s handshake timeout must cover authentication only. An
    /// authenticated session keeps serving for well over that timeout, in both
    /// directions, until the client goes away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_authenticated_session_outlives_handshake_timeout() {
        let server = TestServer::start().await;
        let (_conn, mut session) = connect(server.addr).await;
        let started = Instant::now();

        let mut probes = 0u32;
        while started.elapsed() < Duration::from_secs(45) {
            tokio::time::sleep(Duration::from_secs(5)).await;

            let marker = format!("lifetime-probe-{probes}").into_bytes();
            session
                .send_message(&probe_message(&marker))
                .await
                .unwrap_or_else(|e| panic!("session died after {:?}: {e}", started.elapsed()));
            assert!(
                server.wait_for(&marker, Duration::from_secs(5)).await,
                "server stopped dispatching after {:?}: session ended early",
                started.elapsed()
            );
            probes += 1;
        }

        assert!(
            probes >= 9,
            "expected at least 9 probes over 45 s, sent {probes}"
        );
        session.close().await;
        server.shutdown();
    }

    /// F-05: authentication must not hold a handshake slot for the session's
    /// lifetime, so five simultaneously served sessions must all be accepted
    /// even though only [`MAX_CONCURRENT_HANDSHAKES`] handshakes may run at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_five_concurrent_sessions_stay_active() {
        let server = TestServer::start().await;

        // Established one after another and kept open: before the fix the
        // first four permanently occupied the permits and the fifth was
        // rejected with "too many concurrent handshakes".
        let mut sessions = Vec::new();
        for index in 0..5u32 {
            let (conn, session) = connect(server.addr).await;
            eprintln!("session {index} authenticated");
            sessions.push((conn, session));
        }

        for (index, (_conn, session)) in sessions.iter_mut().enumerate() {
            let marker = format!("concurrent-probe-{index}").into_bytes();
            session
                .send_message(&probe_message(&marker))
                .await
                .unwrap_or_else(|e| panic!("session {index} died: {e}"));
            assert!(
                server.wait_for(&marker, Duration::from_secs(5)).await,
                "session {index} is connected but no longer served"
            );
        }

        for (_conn, mut session) in sessions {
            session.close().await;
        }
        server.shutdown();
    }
}
