//! Inline audio / voice message playback for `enclave-glass-gui`.
//!
//! Plays a clicked `AudioCard` attachment asynchronously via `mpv --no-video`
//! (falling back to `ffplay -nodisp -autoexit`), supporting instant pause/resume
//! with `SIGSTOP`/`SIGCONT` via safe `rustix::process::kill_process`, cached
//! `ffprobe` duration probing, bounded ~15 Hz progress repaints while active,
//! and clean `Drop` process reaping.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rust_glass::prelude::Context;
use rust_glass::Waker;
use rustix::process::{kill_process, Pid, Signal};

const AUDIO_PROGRESS_REFRESH: Duration = Duration::from_millis(66);

/// Read-only snapshot of currently active audio playback for UI overlay rendering.
#[derive(Debug, Clone)]
pub struct ActiveAudioPlayback {
    pub name: String,
    pub paused: bool,
    pub elapsed_secs: f64,
    pub duration_secs: Option<f64>,
}

struct ActiveAudio {
    name: String,
    child: Child,
    started_at: Instant,
    paused_at: Option<Instant>,
    paused_accum: Duration,
    duration_secs: Option<f64>,
}

impl ActiveAudio {
    fn is_paused(&self) -> bool {
        self.paused_at.is_some()
    }

    fn elapsed_secs_at(&self, now: Instant) -> f64 {
        let paused_total = self.paused_accum
            + self
                .paused_at
                .map(|p| now.saturating_duration_since(p))
                .unwrap_or(Duration::ZERO);
        let raw = now
            .saturating_duration_since(self.started_at)
            .saturating_sub(paused_total)
            .as_secs_f64();
        match self.duration_secs {
            Some(dur) if dur.is_finite() && dur > 0.0 => raw.clamp(0.0, dur),
            _ => raw.max(0.0),
        }
    }

    fn toggle_pause(&mut self, now: Instant) {
        if let Some(paused_at) = self.paused_at.take() {
            self.paused_accum += now.saturating_duration_since(paused_at);
            signal_child(&self.child, Signal::CONT);
        } else {
            self.paused_at = Some(now);
            signal_child(&self.child, Signal::STOP);
        }
    }

    fn terminate(mut self) {
        signal_child(&self.child, Signal::CONT);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Manages single-active inline audio message playback in `enclave-glass-gui`.
#[derive(Default)]
pub struct InlineAudioPlayer {
    active: Option<ActiveAudio>,
    duration_cache: HashMap<PathBuf, Option<f64>>,
    waker: Option<Waker>,
}

impl InlineAudioPlayer {
    pub fn set_waker(&mut self, waker: Option<Waker>) {
        self.waker = waker;
    }

    pub fn active_name(&self) -> Option<&str> {
        self.active.as_ref().map(|a| a.name.as_str())
    }

    /// Start playing `name` at `path`, or toggle pause/resume if `name` is already active.
    pub fn toggle_play_pause(&mut self, name: &str, path: &Path, duration_hint_ms: u32) {
        let now = Instant::now();
        if let Some(active) = self.active.as_mut() {
            if active.name == name {
                active.toggle_pause(now);
                if let Some(w) = &self.waker {
                    w.wake();
                }
                return;
            }
        }
        self.stop();
        self.start(name, path, duration_hint_ms);
    }

    fn start(&mut self, name: &str, path: &Path, duration_hint_ms: u32) {
        let probed = self
            .duration_cache
            .entry(path.to_path_buf())
            .or_insert_with(|| probe_audio_duration(path));
        let hint_secs = (duration_hint_ms > 0).then(|| f64::from(duration_hint_ms) / 1000.0);
        let duration_secs = (*probed).or(hint_secs);

        let Some(child) = spawn_audio_process(path) else {
            return;
        };

        self.active = Some(ActiveAudio {
            name: name.to_owned(),
            child,
            started_at: Instant::now(),
            paused_at: None,
            paused_accum: Duration::ZERO,
            duration_secs,
        });
        if let Some(w) = &self.waker {
            w.wake();
        }
    }

    /// Poll child status, schedule repaint while playing, and return overlay state if active.
    pub fn poll(&mut self, ctx: &mut Context) -> Option<ActiveAudioPlayback> {
        let mut finished = false;
        let snapshot = if let Some(active) = self.active.as_mut() {
            match active.child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    finished = true;
                    None
                }
                Ok(None) => {
                    let paused = active.is_paused();
                    let elapsed_secs = active.elapsed_secs_at(Instant::now());
                    if !paused {
                        ctx.request_repaint_after(AUDIO_PROGRESS_REFRESH);
                    }
                    Some(ActiveAudioPlayback {
                        name: active.name.clone(),
                        paused,
                        elapsed_secs,
                        duration_secs: active.duration_secs,
                    })
                }
            }
        } else {
            None
        };

        if finished {
            self.stop();
            return None;
        }
        snapshot
    }

    /// Stop active playback cleanly and reap the child process.
    pub fn stop(&mut self) {
        if let Some(active) = self.active.take() {
            active.terminate();
        }
    }
}

impl Drop for InlineAudioPlayer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Format seconds cleanly as `M:SS` or `H:MM:SS`.
pub fn format_audio_time(secs: f64) -> String {
    let safe = if secs.is_finite() && secs > 0.0 {
        secs.floor() as u64
    } else {
        0
    };
    let hours = safe / 3600;
    let mins = (safe % 3600) / 60;
    let rem = safe % 60;
    if hours > 0 {
        format!("{hours}:{mins:02}:{rem:02}")
    } else {
        format!("{mins}:{rem:02}")
    }
}

fn parse_ffprobe_duration(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") {
        return None;
    }
    let val = trimmed.parse::<f64>().ok()?;
    (val.is_finite() && val > 0.0).then_some(val)
}

fn probe_audio_duration(path: &Path) -> Option<f64> {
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
    let text = std::str::from_utf8(&out.stdout).ok()?;
    parse_ffprobe_duration(text)
}

fn spawn_audio_process(path: &Path) -> Option<Child> {
    if let Ok(child) = Command::new("mpv")
        .args(["--no-video", "--no-terminal", "--really-quiet", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        return Some(child);
    }
    Command::new("ffplay")
        .args(["-nodisp", "-autoexit", "-loglevel", "quiet", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

fn signal_child(child: &Child, sig: Signal) {
    if let Ok(raw) = i32::try_from(child.id()) {
        if let Some(pid) = Pid::from_raw(raw) {
            let _ = kill_process(pid, sig);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ffprobe_duration_safely() {
        assert_eq!(parse_ffprobe_duration("12.345\n"), Some(12.345));
        assert_eq!(parse_ffprobe_duration("N/A\n"), None);
        assert_eq!(parse_ffprobe_duration(""), None);
        assert_eq!(parse_ffprobe_duration("0.0"), None);
        assert_eq!(parse_ffprobe_duration("-2.5"), None);
    }

    #[test]
    fn formats_audio_duration_mmss() {
        assert_eq!(format_audio_time(0.0), "0:00");
        assert_eq!(format_audio_time(4.9), "0:04");
        assert_eq!(format_audio_time(65.2), "1:05");
        assert_eq!(format_audio_time(3661.0), "1:01:01");
    }

    #[test]
    fn elapsed_accounting_excludes_paused_intervals_and_reaps_child() {
        let child = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let start = Instant::now();
        let mut active = ActiveAudio {
            name: "voice.caf".into(),
            child,
            started_at: start,
            paused_at: None,
            paused_accum: Duration::from_secs(2),
            duration_secs: Some(10.0),
        };
        let t1 = start + Duration::from_secs(5);
        let e1 = active.elapsed_secs_at(t1);
        assert!((e1 - 3.0).abs() < 0.05, "got {e1}");

        active.toggle_pause(t1);
        assert!(active.is_paused());
        let t2 = start + Duration::from_secs(8);
        let e2 = active.elapsed_secs_at(t2);
        assert!((e2 - 3.0).abs() < 0.05, "paused elapsed drifted: {e2}");

        active.toggle_pause(t2);
        assert!(!active.is_paused());
        let t3 = start + Duration::from_secs(10);
        let e3 = active.elapsed_secs_at(t3);
        assert!((e3 - 5.0).abs() < 0.05, "resumed elapsed wrong: {e3}");

        active.terminate();
    }
}
