//! Server-side audio capture.
//!
//! [`AudioCapture`] captures PCM from the default output device via `cpal`.
//! On Windows this opens a WASAPI input stream on the render endpoint, which
//! captures **loopback** audio (everything the host is playing). Samples are
//! accumulated into 20 ms frames, encoded with [`AudioEncoder`], and pushed
//! as Opus packets onto a channel.

use std::sync::{Arc, Mutex, mpsc};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, Sample, SampleFormat, SizedSample};

use crate::codec::{AudioCodecConfig, AudioEncoder};
use crate::error::AudioError;
use crate::resample::LinearResampler;

/// Sample rate Opus streams always use. Device audio is resampled to this
/// rate so a 44.1 kHz output device does not disable audio entirely.
const OPUS_SAMPLE_RATE: u32 = 48_000;

/// Internal state shared between the capture callback (audio thread) and the
/// capture handle.
struct CaptureState {
    encoder: AudioEncoder,
    /// Interleaved f32 samples not yet formed into a complete frame.
    pending: Vec<f32>,
    /// Total samples per frame (frame_size x channels).
    frame_len: usize,
    /// Opus packets are pushed here as frames complete.
    packets: mpsc::Sender<Vec<u8>>,
    /// Converts the device's native rate to [`OPUS_SAMPLE_RATE`]; `None` when
    /// the device already runs at 48 kHz.
    resampler: Option<LinearResampler>,
}

/// Captures the host's output audio and emits Opus-encoded frames.
pub struct AudioCapture {
    /// The format the capture is running at.
    config: AudioCodecConfig,
    /// Held so the capture stream keeps running until this is dropped.
    _stream: cpal::Stream,
}

impl AudioCapture {
    /// Opens a loopback capture on the default output device and starts it.
    ///
    /// Returns the capture handle and a channel of Opus packets (one per
    /// 20 ms frame).
    ///
    /// # Errors
    ///
    /// Returns [`AudioError::NoOutputDevice`] when no output device exists,
    /// [`AudioError::UnsupportedSampleFormat`] when the device format is not
    /// supported, or a stream error when capture cannot be opened (e.g. the
    /// platform/backend does not support loopback).
    pub fn new() -> Result<(Self, mpsc::Receiver<Vec<u8>>), AudioError> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or(AudioError::NoOutputDevice)?;
        let supported = device
            .default_output_config()
            .map_err(|e| AudioError::StreamBuild(format!("no default output config: {e}")))?;

        let channels = supported.channels().min(2);
        let device_rate = supported.sample_rate();
        // Encode at 48 kHz regardless of the device rate; Opus does not accept
        // 44.1 kHz and silently disabling audio is worse than resampling.
        let config = AudioCodecConfig::new(OPUS_SAMPLE_RATE, channels)?;
        let encoder = AudioEncoder::new(config.clone())?;
        let frame_len = config.frame_size * config.channels as usize;
        let resampler = if device_rate == OPUS_SAMPLE_RATE {
            None
        } else {
            Some(
                LinearResampler::new(device_rate, OPUS_SAMPLE_RATE, channels as usize).ok_or_else(
                    || {
                        AudioError::InvalidParameters(format!(
                            "cannot resample {device_rate} Hz to {OPUS_SAMPLE_RATE} Hz"
                        ))
                    },
                )?,
            )
        };

        let (tx, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new(CaptureState {
            encoder,
            pending: Vec::with_capacity(frame_len),
            frame_len,
            packets: tx,
            resampler,
        }));

        let stream_config = cpal::StreamConfig {
            channels,
            sample_rate: device_rate,
            buffer_size: cpal::BufferSize::Default,
        };

        let stream = match supported.sample_format() {
            SampleFormat::F32 => build_capture::<f32>(&device, &stream_config, state)?,
            SampleFormat::I16 => build_capture::<i16>(&device, &stream_config, state)?,
            SampleFormat::U16 => build_capture::<u16>(&device, &stream_config, state)?,
            other => return Err(AudioError::UnsupportedSampleFormat(other)),
        };
        stream
            .play()
            .map_err(|e| AudioError::StreamPlay(e.to_string()))?;

        Ok((
            Self {
                config,
                _stream: stream,
            },
            rx,
        ))
    }

    /// Returns the format this capture is running at.
    pub fn config(&self) -> &AudioCodecConfig {
        &self.config
    }
}

/// Builds a typed capture stream whose callback converts samples to f32,
/// frames them, and encodes them into Opus packets.
fn build_capture<T>(
    device: &cpal::Device,
    stream_config: &cpal::StreamConfig,
    state: Arc<Mutex<CaptureState>>,
) -> Result<cpal::Stream, AudioError>
where
    T: SizedSample + Sample,
    f32: FromSample<T>,
{
    device
        .build_input_stream(
            *stream_config,
            move |data: &[T], _: &cpal::InputCallbackInfo| {
                let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                let incoming: Vec<f32> = data.iter().map(|sample| sample.to_sample()).collect();
                match s.resampler.as_mut() {
                    Some(resampler) => {
                        let converted = resampler.process(&incoming);
                        s.pending.extend_from_slice(&converted);
                    }
                    None => s.pending.extend_from_slice(&incoming),
                }
                while s.pending.len() >= s.frame_len {
                    let frame_len = s.frame_len;
                    let frame: Vec<f32> = s.pending.drain(..frame_len).collect();
                    if let Ok(packet) = s.encoder.encode_frame(&frame) {
                        let _ = s.packets.send(packet);
                    }
                }
            },
            |err| eprintln!("audio capture stream error: {err}"),
            None,
        )
        .map_err(|e| AudioError::StreamBuild(e.to_string()))
}
