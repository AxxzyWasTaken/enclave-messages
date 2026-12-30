//! Shared PCM-to-waveform peak extraction for voice recording and playback.

/// Standard bar count used by iMessage-style voice bubbles in Enclave.
pub const VOICE_WAVEFORM_PEAKS: usize = 36;
/// Minimum visual bar height level (`0..=100`) so silent regions remain legible.
pub const MIN_PEAK_LEVEL: u8 = 8;
/// Sample rate used by sandboxed `ffmpeg` waveform decoding (`-ar 8000 -ac 1 -f s16le`).
pub const WAVEFORM_PCM_SAMPLE_RATE: f64 = 8000.0;

/// Compute `bar_count` normalized RMS waveform bars (`MIN_PEAK_LEVEL..=100`) from mono `i16` PCM.
pub fn compute_waveform_peaks_i16(samples: &[i16], bar_count: usize) -> Vec<u8> {
    if bar_count == 0 {
        return Vec::new();
    }
    if samples.is_empty() {
        return vec![24; bar_count];
    }
    let n = samples.len();
    let mut peaks = Vec::with_capacity(bar_count);
    for bar in 0..bar_count {
        let start = (bar * n) / bar_count;
        let end = (((bar + 1) * n) / bar_count).max(start + 1).min(n);
        let slice = &samples[start..end];
        let mut sq_sum: u128 = 0;
        for &s in slice {
            let v = i64::from(s);
            sq_sum += u128::from((v * v) as u64);
        }
        let scale_sq = 32768.0_f64 * 32768.0_f64;
        let rms = ((sq_sum as f64) / (slice.len() as f64 * scale_sq)).sqrt();
        // Perceptual dBFS curve (-54 dB .. -6 dB) -> MIN_PEAK_LEVEL..=100.
        let level = if !rms.is_finite() || rms <= 1e-6 {
            MIN_PEAK_LEVEL
        } else {
            let db = 20.0 * rms.min(1.0).log10();
            let norm = ((db + 54.0) / 48.0).clamp(0.0, 1.0);
            ((norm * 100.0).round() as u8).clamp(MIN_PEAK_LEVEL, 100)
        };
        peaks.push(level);
    }
    peaks
}

/// Convert raw mono `s16le` PCM bytes into normalized RMS peaks and duration in seconds.
pub fn peaks_and_duration_from_s16le(
    pcm_le: &[u8],
    sample_rate: f64,
    bar_count: usize,
) -> Option<(Vec<u8>, f64)> {
    if pcm_le.len() < 2 || !sample_rate.is_finite() || sample_rate <= 0.0 {
        return None;
    }
    let samples: Vec<i16> = pcm_le
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| i16::from_le_bytes(pair))
        .collect();
    if samples.is_empty() {
        return None;
    }
    let duration_secs = samples.len() as f64 / sample_rate;
    let peaks = compute_waveform_peaks_i16(&samples, bar_count);
    Some((peaks, duration_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bounded_peaks_and_duration_from_s16le() {
        assert_eq!(
            compute_waveform_peaks_i16(&[], VOICE_WAVEFORM_PEAKS).len(),
            VOICE_WAVEFORM_PEAKS
        );
        assert_eq!(
            compute_waveform_peaks_i16(&[0i16; 1000], VOICE_WAVEFORM_PEAKS),
            vec![MIN_PEAK_LEVEL; VOICE_WAVEFORM_PEAKS]
        );
        // 8000 samples @ 8 kHz = 1.0 s
        let mut bytes = Vec::with_capacity(8000 * 2);
        for i in 0..8000 {
            let sample: i16 = if (2500..5500).contains(&i) { 16000 } else { 0 };
            bytes.extend_from_slice(&sample.to_le_bytes());
        }
        let (peaks, dur) =
            peaks_and_duration_from_s16le(&bytes, WAVEFORM_PCM_SAMPLE_RATE, VOICE_WAVEFORM_PEAKS)
                .expect("decoded peaks");
        assert_eq!(peaks.len(), VOICE_WAVEFORM_PEAKS);
        assert!((dur - 1.0).abs() < 1e-6);
        assert!(peaks[18] > peaks[0] + 40);
    }
}
