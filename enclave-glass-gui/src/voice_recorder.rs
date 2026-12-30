//! Voice message microphone capture and waveform peak extraction for `enclave-glass-gui`.
//!
//! Captures microphone audio via `ffmpeg -f pulse -i default` directly into a `0600` `.caf`
//! (24 kHz mono Opus) file inside a private `0700` directory, with `pw-record` + `ffmpeg`
//! `.caf`/`.m4a` encoding fallback, computes 36 normalized RMS waveform peaks (`0..=100`)
//! on stop, and guarantees clean child reaping & temp-file removal on cancel or `Drop`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{kill_process, Pid, Signal};

pub const VOICE_WAVEFORM_PEAKS: usize = 36;
const STOP_CHILD_TIMEOUT: Duration = Duration::from_millis(1800);
const MIN_PEAK_LEVEL: u8 = 8;

static SEQ_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Output produced by [`VoiceRecorder::stop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedVoice {
    pub path: PathBuf,
    pub duration_ms: u64,
    pub peaks: Vec<u8>,
}

struct ActiveRecording {
    child: Child,
    capture_path: PathBuf,
    caf_target_path: PathBuf,
    needs_encode: bool,
    started_at: Instant,
}

/// Single-active microphone voice recorder with RAII cleanup.
pub struct VoiceRecorder {
    recordings_dir: Option<PathBuf>,
    active: Option<ActiveRecording>,
}

impl VoiceRecorder {
    pub fn new(recordings_dir: Option<PathBuf>) -> Self {
        Self {
            recordings_dir,
            active: None,
        }
    }

    pub fn is_recording(&self) -> bool {
        self.active.is_some()
    }

    pub fn elapsed_ms(&self) -> Option<u64> {
        self.active
            .as_ref()
            .map(|a| u64::try_from(a.started_at.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    /// Check whether the underlying capture process died prematurely.
    pub fn poll_error(&mut self) -> Option<String> {
        let exited = match self.active.as_mut() {
            Some(a) => match a.child.try_wait() {
                Ok(Some(status)) => Some(format!("microphone capture exited early ({status})")),
                Ok(None) => None,
                Err(err) => Some(format!("microphone capture status check failed: {err}")),
            },
            None => None,
        };
        if let Some(reason) = exited {
            self.cancel();
            return Some(reason);
        }
        None
    }

    /// Start recording microphone audio into a private `0600` file.
    pub fn start(&mut self) -> Result<(), String> {
        if self.active.is_some() {
            return Err("voice recording is already active".to_string());
        }
        let dir = resolve_recordings_dir(self.recordings_dir.as_deref())?;
        ensure_private_dir(&dir)?;

        let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let caf_path = dir.join(format!("voice-{pid}-{seq}.caf"));
        let wav_path = dir.join(format!("voice-{pid}-{seq}.wav"));

        if create_private_file(&caf_path).is_ok() {
            if let Ok(mut child) = Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "pulse",
                    "-i",
                    "default",
                    "-c:a",
                    "libopus",
                    "-ar",
                    "24000",
                    "-ac",
                    "1",
                    "-b:a",
                    "24k",
                    "-f",
                    "caf",
                ])
                .arg(&caf_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                // Brief startup probe: if ffmpeg exits right away (e.g., no pulse backend), try pw-record.
                thread::sleep(Duration::from_millis(60));
                if matches!(child.try_wait(), Ok(None)) {
                    self.active = Some(ActiveRecording {
                        child,
                        capture_path: caf_path.clone(),
                        caf_target_path: caf_path,
                        needs_encode: false,
                        started_at: Instant::now(),
                    });
                    return Ok(());
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = fs::remove_file(&caf_path);
        }

        // Fallback: PipeWire capture into a private WAV file, encoded on stop.
        create_private_file(&wav_path)?;
        let mut child = match Command::new("pw-record")
            .args(["--rate", "24000", "--channels", "1", "--format", "s16"])
            .arg(&wav_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                let _ = fs::remove_file(&wav_path);
                return Err(format!(
                    "could not start microphone recorder (ffmpeg pulse and pw-record failed): {err}"
                ));
            }
        };

        thread::sleep(Duration::from_millis(60));
        if let Ok(Some(status)) = child.try_wait() {
            let _ = child.wait();
            let _ = fs::remove_file(&wav_path);
            return Err(format!("microphone capture failed to start ({status})"));
        }

        self.active = Some(ActiveRecording {
            child,
            capture_path: wav_path,
            caf_target_path: caf_path,
            needs_encode: true,
            started_at: Instant::now(),
        });
        Ok(())
    }

    /// Stop active recording cleanly, encode if needed, compute waveform peaks, and enforce `0600`.
    pub fn stop(&mut self) -> Result<RecordedVoice, String> {
        let mut active = self
            .active
            .take()
            .ok_or_else(|| "no active voice recording".to_string())?;

        let elapsed_ms = u64::try_from(active.started_at.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);

        stop_child_gracefully(&mut active.child, STOP_CHILD_TIMEOUT);

        let final_path = if active.needs_encode {
            let res = encode_wav_to_caf_or_m4a(&active.capture_path, &active.caf_target_path);
            let _ = fs::remove_file(&active.capture_path);
            match res {
                Ok(p) => p,
                Err(err) => {
                    let _ = fs::remove_file(&active.caf_target_path);
                    return Err(err);
                }
            }
        } else {
            active.capture_path
        };

        let meta = fs::symlink_metadata(&final_path)
            .map_err(|e| format!("missing recorded voice file: {e}"))?;
        if !meta.is_file() || meta.len() == 0 {
            let _ = fs::remove_file(&final_path);
            return Err("recorded voice file is empty".to_string());
        }
        enforce_private_file_mode(&final_path)?;

        let duration_ms = probe_duration_ms(&final_path).unwrap_or(elapsed_ms).max(1);
        let peaks = extract_waveform_peaks(&final_path, VOICE_WAVEFORM_PEAKS);

        Ok(RecordedVoice {
            path: final_path,
            duration_ms,
            peaks,
        })
    }

    /// Cancel recording, reap the capture child, and delete any temporary files.
    pub fn cancel(&mut self) {
        if let Some(mut active) = self.active.take() {
            let _ = active.child.kill();
            let _ = active.child.wait();
            let _ = fs::remove_file(&active.capture_path);
            let _ = fs::remove_file(&active.caf_target_path);
        }
    }
}

impl Drop for VoiceRecorder {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Compute `bar_count` normalized RMS waveform bars (`0..=100`) from mono `i16` PCM.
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
        // Perceptual dBFS curve (-54 dB .. -6 dB) -> 8..=100.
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

fn extract_waveform_peaks(path: &Path, bar_count: usize) -> Vec<u8> {
    let fallback = vec![32u8; bar_count];
    let Ok(out) = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-i",
        ])
        .arg(path)
        .args(["-f", "s16le", "-ac", "1", "-ar", "8000", "pipe:1"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return fallback;
    };
    if !out.status.success() || out.stdout.len() < 2 {
        return fallback;
    }
    let samples: Vec<i16> = out
        .stdout
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| i16::from_le_bytes(pair))
        .collect();
    if samples.is_empty() {
        return fallback;
    }
    compute_waveform_peaks_i16(&samples, bar_count)
}

fn probe_duration_ms(path: &Path) -> Option<u64> {
    let out = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            "--",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?.trim();
    let secs = text.parse::<f64>().ok()?;
    if !secs.is_finite() || secs <= 0.0 {
        return None;
    }
    Some((secs * 1000.0).round() as u64)
}

fn encode_wav_to_caf_or_m4a(wav_path: &Path, caf_path: &Path) -> Result<PathBuf, String> {
    create_private_file(caf_path)?;
    let caf_ok = Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
        .arg(wav_path)
        .args(["-c:a", "libopus", "-ar", "24000", "-ac", "1", "-b:a", "24k", "-f", "caf"])
        .arg(caf_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if caf_ok && fs::symlink_metadata(caf_path).is_ok_and(|m| m.is_file() && m.len() > 0) {
        enforce_private_file_mode(caf_path)?;
        return Ok(caf_path.to_path_buf());
    }
    let _ = fs::remove_file(caf_path);

    let m4a_path = caf_path.with_extension("m4a");
    create_private_file(&m4a_path)?;
    let m4a_ok = Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-y", "-i"])
        .arg(wav_path)
        .args([
            "-c:a",
            "aac",
            "-ar",
            "24000",
            "-ac",
            "1",
            "-b:a",
            "32k",
            "-movflags",
            "+faststart",
            "-f",
            "ipod",
        ])
        .arg(&m4a_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if m4a_ok && fs::symlink_metadata(&m4a_path).is_ok_and(|m| m.is_file() && m.len() > 0) {
        enforce_private_file_mode(&m4a_path)?;
        return Ok(m4a_path);
    }
    let _ = fs::remove_file(&m4a_path);
    Err("ffmpeg could not encode voice recording to CAF or M4A".to_string())
}

fn stop_child_gracefully(child: &mut Child, timeout: Duration) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    if let Ok(raw) = i32::try_from(child.id()) {
        if let Some(pid) = Pid::from_raw(raw) {
            let _ = kill_process(pid, Signal::INT);
        }
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn resolve_recordings_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("enclave-recordings"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".cache/enclave/recordings"));
    }
    Err("cannot determine private directory for voice recordings".to_string())
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    }
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat {}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(format!("{} is not a private directory owned by this user", dir.display()));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot protect {}: {e}", dir.display()))?;
    }
    Ok(())
}

fn create_private_file(path: &Path) -> Result<(), String> {
    let _ = fs::remove_file(path);
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    enforce_private_file_mode(path)
}

fn enforce_private_file_mode(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot protect {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_bounded_waveform_peaks_from_pcm() {
        assert_eq!(compute_waveform_peaks_i16(&[], VOICE_WAVEFORM_PEAKS).len(), VOICE_WAVEFORM_PEAKS);
        assert_eq!(compute_waveform_peaks_i16(&[0i16; 1000], VOICE_WAVEFORM_PEAKS), vec![MIN_PEAK_LEVEL; 36]);

        let mut mixed = vec![0i16; 3600];
        // Loud middle third -> clearly higher bars in middle than ends.
        for s in &mut mixed[1200..2400] {
            *s = 16000;
        }
        let peaks = compute_waveform_peaks_i16(&mixed, VOICE_WAVEFORM_PEAKS);
        assert_eq!(peaks.len(), 36);
        assert!(peaks.iter().all(|&p| (MIN_PEAK_LEVEL..=100).contains(&p)));
        assert!(peaks[18] > peaks[0] + 40, "expected loud middle peak: {peaks:?}");
    }

    #[test]
    fn creates_private_0700_dir_and_0600_file_and_reaps_cancelled_child() {
        let dir = std::env::temp_dir().join(format!("enclave-rec-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).expect("private dir");
        let dir_mode = fs::metadata(&dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let f = dir.join("sample.caf");
        create_private_file(&f).expect("private file");
        let file_mode = fs::metadata(&f).expect("meta").permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        // Simulate active child + Drop/cancel cleanup.
        let child = Command::new("sleep")
            .arg("10")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let tmp_cap = dir.join("tmp.caf");
        create_private_file(&tmp_cap).expect("tmp cap");
        let mut rec = VoiceRecorder::new(Some(dir.clone()));
        rec.active = Some(ActiveRecording {
            child,
            capture_path: tmp_cap.clone(),
            caf_target_path: tmp_cap.clone(),
            needs_encode: false,
            started_at: Instant::now(),
        });
        assert!(rec.is_recording());
        assert!(rec.elapsed_ms().is_some());
        rec.cancel();
        assert!(!rec.is_recording());
        assert!(!tmp_cap.exists(), "cancel must delete temp capture file");

        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
