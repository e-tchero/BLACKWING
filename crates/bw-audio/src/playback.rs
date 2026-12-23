//! Client-side audio playback.
//!
//! [`AudioPlayback`] receives Opus packets ([`AudioPlayback::feed`]), decodes
//! them with [`AudioDecoder`], and queues the PCM for the output device. The
//! `cpal` output callback (audio thread) drains the queue, so decoding never
//! runs on the real-time thread.
//!
//! The output stream is opened with the device's *native* format rather than
//! the stream's format: a 44.1 kHz endpoint would otherwise reject the 48 kHz
//! Opus stream outright. Decoded audio is channel-mapped and resampled to the
//! device rate before it is queued, and the queue is bounded so a slow device
//! (or a burst of packets) cannot grow latency without limit.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, Sample, SampleFormat, SizedSample};

use crate::codec::{AudioCodecConfig, AudioDecoder};
use crate::error::AudioError;
use crate::resample::{LinearResampler, map_channels};

/// Maximum audio buffered for the output device, in milliseconds.
const MAX_QUEUED_MS: usize = 120;

/// Decodes and plays Opus packets on the default output device.
pub struct AudioPlayback {
    /// Decoder for the current stream format (recreated if the format
    /// changes between packets).
    decoder: Mutex<AudioDecoder>,
    /// Decoded f32 samples waiting for the output callback.
    pending: Arc<Mutex<VecDeque<f32>>>,
    /// Output device rate, in Hz.
    device_rate: u32,
    /// Output device channel count.
    device_channels: usize,
    /// Converts the decoder's output to the device format.
    converter: Mutex<Converter>,
    /// Hard cap on queued samples (oldest are dropped first).
    max_queued_samples: usize,
    /// Held so the playback stream keeps running until this is dropped.
    _stream: cpal::Stream,
}

/// Per-stream conversion state from the decoder format to the device format.
struct Converter {
    source_rate: u32,
    source_channels: u16,
    resampler: Option<LinearResampler>,
}

impl Converter {
    fn new() -> Self {
        Self {
            source_rate: 0,
            source_channels: 0,
            resampler: None,
        }
    }

    /// Rebuilds the resampler when the incoming stream format changes.
    fn prepare(&mut self, source: &AudioCodecConfig, device_rate: u32, device_channels: usize) {
        if self.source_rate == source.sample_rate && self.source_channels == source.channels {
            return;
        }
        self.source_rate = source.sample_rate;
        self.source_channels = source.channels;
        self.resampler = if source.sample_rate == device_rate {
            None
        } else {
            LinearResampler::new(source.sample_rate, device_rate, device_channels)
        };
    }
}

impl AudioPlayback {
    /// Opens the default output device for playback and starts the stream.
    ///
    /// `config` describes the encoded stream (Opus frame format). The output
    /// stream itself always uses the device's default format.
    ///
    /// # Errors
    ///
    /// Returns [`AudioError::NoOutputDevice`] when no output device exists,
    /// [`AudioError::UnsupportedSampleFormat`] when the device format is not
    /// supported, or a stream error when the device rejects the format.
    pub fn new(config: AudioCodecConfig) -> Result<Self, AudioError> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or(AudioError::NoOutputDevice)?;
        let supported = device
            .default_output_config()
            .map_err(|e| AudioError::StreamBuild(format!("no default output config: {e}")))?;

        let device_channels = usize::from(supported.channels().max(1));
        let device_rate = match supported.sample_rate() {
            0 => 48_000,
            rate => rate,
        };

        let decoder = AudioDecoder::new(config)?;
        let pending = Arc::new(Mutex::new(VecDeque::new()));

        let stream_config = cpal::StreamConfig {
            channels: device_channels as u16,
            sample_rate: device_rate,
            buffer_size: cpal::BufferSize::Default,
        };

        let stream = match supported.sample_format() {
            SampleFormat::F32 => build_playback::<f32>(&device, &stream_config, pending.clone())?,
            SampleFormat::I16 => build_playback::<i16>(&device, &stream_config, pending.clone())?,
            SampleFormat::U16 => build_playback::<u16>(&device, &stream_config, pending.clone())?,
            other => return Err(AudioError::UnsupportedSampleFormat(other)),
        };
        stream
            .play()
            .map_err(|e| AudioError::StreamPlay(e.to_string()))?;

        Ok(Self {
            decoder: Mutex::new(decoder),
            pending,
            device_rate,
            device_channels,
            converter: Mutex::new(Converter::new()),
            max_queued_samples: (device_rate as usize * device_channels * MAX_QUEUED_MS) / 1000,
            _stream: stream,
        })
    }

    /// Decodes an Opus packet and queues it for playback.
    ///
    /// The `channels`/`sample_rate` come from the received protocol payload;
    /// if they differ from the current decoder's config the decoder is
    /// recreated for the new format.
    ///
    /// # Errors
    ///
    /// Returns [`AudioError::Decode`] when the packet is not valid Opus data.
    pub fn feed(
        &self,
        channels: u16,
        sample_rate: u32,
        opus_data: &[u8],
    ) -> Result<(), AudioError> {
        let config = AudioCodecConfig::new(sample_rate, channels)?;
        let pcm = {
            let mut decoder = self.decoder.lock().unwrap_or_else(|e| e.into_inner());
            if decoder.config() != &config {
                *decoder = AudioDecoder::new(config.clone())?;
            }
            decoder.decode_frame(opus_data)?
        };

        // Channel-map first so the resampler always sees device-width frames.
        let mapped = map_channels(&pcm, config.channels as usize, self.device_channels);
        let converted = {
            let mut converter = self.converter.lock().unwrap_or_else(|e| e.into_inner());
            converter.prepare(&config, self.device_rate, self.device_channels);
            match converter.resampler.as_mut() {
                Some(resampler) => resampler.process(&mapped),
                None => mapped,
            }
        };

        self.queue(&converted);
        Ok(())
    }

    /// Pushes samples onto the playback queue, dropping the oldest audio when
    /// the queue exceeds its cap.
    fn queue(&self, samples: &[f32]) {
        if samples.is_empty() {
            return;
        }
        let mut queue = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        queue.extend(samples.iter().copied());
        if queue.len() > self.max_queued_samples {
            let excess = queue.len() - self.max_queued_samples;
            queue.drain(..excess);
        }
    }
}

/// Builds a typed playback stream whose callback drains decoded samples from
/// the shared queue, writing silence when none are buffered.
fn build_playback<T>(
    device: &cpal::Device,
    stream_config: &cpal::StreamConfig,
    pending: Arc<Mutex<VecDeque<f32>>>,
) -> Result<cpal::Stream, AudioError>
where
    T: SizedSample + Sample + FromSample<f32>,
{
    device
        .build_output_stream(
            *stream_config,
            move |data: &mut [T], _: &cpal::OutputCallbackInfo| {
                let mut queue = pending.lock().unwrap_or_else(|e| e.into_inner());
                for out in data.iter_mut() {
                    *out = queue
                        .pop_front()
                        .map(T::from_sample)
                        .unwrap_or(T::EQUILIBRIUM);
                }
            },
            |err| eprintln!("audio playback stream error: {err}"),
            None,
        )
        .map_err(|e| AudioError::StreamBuild(e.to_string()))
}
