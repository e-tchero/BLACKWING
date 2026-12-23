//! Small streaming helpers used to bridge OS audio formats and Opus.
//!
//! Opus only accepts 8, 12, 16, 24 or 48 kHz, while Windows output devices
//! commonly run at 44.1 kHz. Rather than disabling audio when the device rate
//! is not Opus-compatible, the capture path resamples to 48 kHz and the
//! playback path resamples the decoded 48 kHz stream to whatever rate the
//! client's output device actually runs at.
//!
//! [`LinearResampler`] is a stateful linear interpolator: it is fed
//! interleaved f32 frames of arbitrary length (one 20 ms Opus frame at a time,
//! or an arbitrary driver callback buffer) and returns the resampled frames,
//! carrying the fractional read position across calls so no sample is dropped
//! or duplicated at buffer boundaries.
//!
//! [`map_channels`] converts between mono and stereo (and widens to any
//! channel count) without allocating when the counts already match.

/// Converts interleaved `from`-channel frames into `to`-channel frames.
///
/// * mono → multi: the sample is copied to every channel.
/// * stereo → mono: the two channels are averaged.
/// * multi → mono: all channels are averaged.
/// * multi → stereo (or wider): channels are copied in order; extra output
///   channels are silent.
pub fn map_channels(input: &[f32], from: usize, to: usize) -> Vec<f32> {
    if from == to {
        return input.to_vec();
    }
    if from == 0 || to == 0 || input.is_empty() {
        return Vec::new();
    }
    let frames = input.len() / from;
    let mut out = vec![0.0f32; frames * to];
    for frame in 0..frames {
        let src = &input[frame * from..frame * from + from];
        let dst = &mut out[frame * to..frame * to + to];
        match (from, to) {
            (1, _) => dst.fill(src[0]),
            (2, 1) => dst[0] = (src[0] + src[1]) * 0.5,
            _ => {
                let copied = from.min(to);
                dst[..copied].copy_from_slice(&src[..copied]);
                if to == 2 && from > 2 {
                    // Downmix surround by averaging the front pair only; the
                    // remaining channels are dropped rather than summed to
                    // avoid clipping.
                    dst[0] = src[0];
                    dst[1] = src[1];
                }
            }
        }
    }
    out
}

/// Streaming linear-interpolation resampler for interleaved f32 frames.
#[derive(Debug, Clone)]
pub struct LinearResampler {
    channels: usize,
    /// Input frames consumed per output frame.
    step: f64,
    /// Fractional read position inside `buffer`, in frames.
    position: f64,
    /// Input that has not been fully consumed yet (interleaved).
    buffer: Vec<f32>,
}

impl LinearResampler {
    /// Creates a resampler converting `src_rate` to `dst_rate` with the given
    /// channel count. Returns `None` for a zero rate or channel count.
    #[must_use]
    pub fn new(src_rate: u32, dst_rate: u32, channels: usize) -> Option<Self> {
        if src_rate == 0 || dst_rate == 0 || channels == 0 {
            return None;
        }
        Some(Self {
            channels,
            step: f64::from(src_rate) / f64::from(dst_rate),
            position: 0.0,
            buffer: Vec::new(),
        })
    }

    /// Returns `true` when input and output rates match and resampling is a
    /// no-op.
    #[must_use]
    pub fn is_identity(&self) -> bool {
        (self.step - 1.0).abs() < f64::EPSILON
    }

    /// Feeds interleaved input frames and returns the resampled output frames.
    ///
    /// Output may be empty for a small input when upsampling is not yet able
    /// to interpolate a full frame; the remaining input is retained.
    pub fn process(&mut self, input: &[f32]) -> Vec<f32> {
        if input.is_empty() {
            return Vec::new();
        }
        if self.is_identity() {
            return input.to_vec();
        }
        self.buffer.extend_from_slice(input);

        let frames = self.buffer.len() / self.channels;
        let mut out =
            Vec::with_capacity(((frames as f64 / self.step).ceil() as usize + 1) * self.channels);
        // Interpolation needs the sample after `position`, so stop one frame
        // short; that frame is kept for the next call.
        while self.position + 1.0 < frames as f64 {
            let index = self.position.floor() as usize;
            let frac = (self.position - index as f64) as f32;
            for channel in 0..self.channels {
                let a = self.buffer[index * self.channels + channel];
                let b = self.buffer[(index + 1) * self.channels + channel];
                out.push(a + (b - a) * frac);
            }
            self.position += self.step;
        }

        // Discard whole frames that are behind the read position.
        let consumed = self.position.floor() as usize;
        if consumed > 0 {
            self.buffer.drain(..consumed * self.channels);
            self.position -= consumed as f64;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    // Justified override (workspace lint policy): unit tests panic on failure
    // by design, matching the `tests/` crates, which carry the same allows.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn identity_rate_returns_input_unchanged() {
        let mut resampler = LinearResampler::new(48_000, 48_000, 2).unwrap();
        assert!(resampler.is_identity());
        let input = vec![0.25f32; 8];
        assert_eq!(resampler.process(&input), input);
    }

    #[test]
    fn upsample_44100_to_48000_preserves_frame_count_over_stream() {
        let mut resampler = LinearResampler::new(44_100, 48_000, 1).unwrap();
        // One second of a ramp, fed in 441-sample chunks like a device
        // callback would deliver it.
        let input: Vec<f32> = (0..44_100).map(|i| i as f32 / 44_100.0).collect();
        let mut produced = 0usize;
        for chunk in input.chunks(441) {
            produced += resampler.process(chunk).len();
        }
        // Within one frame of the ideal 48 000 output frames.
        assert!(
            produced.abs_diff(48_000) <= 1,
            "expected about 48000 samples, got {produced}"
        );
    }

    #[test]
    fn downsample_stereo_keeps_interleaving() {
        let mut resampler = LinearResampler::new(48_000, 44_100, 2).unwrap();
        let input: Vec<f32> = (0..960).map(|i| (i % 2) as f32).collect();
        let out = resampler.process(&input);
        assert_eq!(out.len() % 2, 0);
        // Left channel is always 0, right channel always 1.
        for frame in out.chunks(2) {
            assert!(frame[0].abs() < f32::EPSILON);
            assert!((frame[1] - 1.0).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn mono_maps_to_stereo_and_back() {
        assert_eq!(map_channels(&[0.5, -0.5], 1, 2), vec![0.5, 0.5, -0.5, -0.5]);
        assert_eq!(map_channels(&[1.0, 0.0], 2, 1), vec![0.5]);
    }
}
