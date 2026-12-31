//! Inline audio / voice message playback and non-blocking waveform analysis for `enclave-glass-gui`.
//!
//! Plays a clicked `AudioSource` attachment inside `bwrap` via `mpv --no-video`
//! controlled over a private `0700` JSON-IPC Unix socket (`pause`, `seek`, `speed`,
//! `time-pos`, `duration`, `quit`), automatically falling back to sandboxed `ffplay`
//! when `mpv` is unavailable or fails early on startup.
//!
//! Waveform peaks (36 perceptual dBFS RMS bars) and exact durations are decoded off
//! the UI thread by a single bounded background `AudioAnalysisWorker` using sandboxed
//! `ffmpeg` (`DecoderOnly`, `--unshare-net`, zero audio sockets) with `ffprobe` fallback
//! for clips >= 10 minutes.

use std::collections::HashMap;
use std::fs::{self, DirBuilder};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rust_glass::prelude::Context;
use rust_glass::Waker;

use crate::audio_waveform::{
    peaks_and_duration_from_s16le, VOICE_WAVEFORM_PEAKS, WAVEFORM_PCM_SAMPLE_RATE,
};
use crate::power::{redraw_wait, WindowActivity};
use crate::media_sandbox::{
    self, AudioBackendKind, AudioPlaybackOptions,
};

const AUDIO_PROGRESS_REFRESH: Duration = Duration::from_millis(66);
const ERROR_DISPLAY_DURATION: Duration = Duration::from_secs(6);
/// mpv accepts a seek before it has moved. Until it has, for at most this long, a position further
/// than the tolerance from the target is the old one.
const SEEK_SETTLE: Duration = Duration::from_millis(600);
const SEEK_TOLERANCE_SECS: f64 = 0.3;
const MPV_EARLY_FALLBACK_WINDOW: Duration = Duration::from_secs(3);
const MAX_STDERR_BYTES: usize = 2048;

/// Maximum PCM decoded by `ffmpeg_audio_waveform_command` (`-t 600` @ 8 kHz mono s16le).
const MAX_WAVEFORM_PCM_BYTES: usize = 600 * 8000 * 2 + 4096;
const WAVEFORM_CAP_SECS: f64 = 599.5;
const MAX_ANALYSIS_CACHE: usize = 512;
const MAX_ANALYSIS_QUEUED: usize = 64;

const SPEED_STEPS: [f64; 4] = [1.0, 1.25, 1.5, 2.0];

static IPC_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Decoded waveform peaks and exact duration for a voice/audio attachment.
#[derive(Debug, Clone)]
pub struct AudioMeta {
    pub duration_secs: Option<f64>,
    pub peaks: Vec<u8>,
}

/// Read-only snapshot of currently active audio playback for UI rendering.
#[derive(Debug, Clone)]
pub struct ActiveAudioPlayback {
    pub name: String,
    pub paused: bool,
    pub elapsed_secs: f64,
    pub duration_secs: Option<f64>,
    pub speed: f64,
}

/// Private `0700` temporary directory holding `/run/mpv/ipc.sock` on the host.
/// Automatically removed on `Drop`.
pub(crate) struct TempIpcDir {
    path: PathBuf,
}

impl TempIpcDir {
    pub(crate) fn create(tag: &str) -> io::Result<Self> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let seq = IPC_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("enclave-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn sock_path(&self) -> PathBuf {
        self.path.join("ipc.sock")
    }
}

impl Drop for TempIpcDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Non-blocking JSON-IPC client for a sandboxed `mpv` instance.
pub(crate) struct MpvIpc {
    sock_path: PathBuf,
    writer: Option<UnixStream>,
    reader: Option<BufReader<UnixStream>>,
    next_req_id: u64,
    file_loaded: bool,
}

impl MpvIpc {
    pub(crate) fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            writer: None,
            reader: None,
            next_req_id: 1,
            file_loaded: false,
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.writer.is_some()
    }

    pub(crate) fn try_connect(&mut self) -> bool {
        if self.writer.is_some() {
            return true;
        }
        let Ok(stream) = UnixStream::connect(&self.sock_path) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(12)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(12)));
        let Ok(reader_stream) = stream.try_clone() else {
            return false;
        };
        self.writer = Some(stream);
        self.reader = Some(BufReader::new(reader_stream));
        self.drain_events_nonblocking();
        true
    }

    fn disconnect(&mut self) {
        self.writer = None;
        self.reader = None;
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    fn drain_events_nonblocking(&mut self) {
        let Some(reader) = self.reader.as_mut() else {
            return;
        };
        if reader.get_ref().set_nonblocking(true).is_err() {
            return;
        }
        let mut line = String::new();
        for _ in 0..32 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = reader.get_ref().set_nonblocking(false);
                    self.disconnect();
                    return;
                }
                Ok(_) => {
                    if line.contains("\"file-loaded\"") || line.contains("\"playback-restart\"") {
                        self.file_loaded = true;
                    }
                }
                Err(_) => break,
            }
        }
        if let Some(reader) = self.reader.as_mut() {
            let _ = reader.get_ref().set_nonblocking(false);
        }
    }

    fn send_and_recv(&mut self, command: serde_json::Value, timeout: Duration) -> Option<serde_json::Value> {
        if !self.try_connect() {
            return None;
        }
        self.drain_events_nonblocking();
        let req_id = self.next_id();
        let payload = serde_json::json!({
            "command": command,
            "request_id": req_id,
        });
        let writer = self.writer.as_mut()?;
        if writeln!(writer, "{payload}").is_err() || writer.flush().is_err() {
            self.disconnect();
            return None;
        }
        let reader = self.reader.as_mut()?;
        let _ = reader.get_ref().set_read_timeout(Some(timeout));
        let deadline = Instant::now() + timeout;
        let mut line = String::new();
        for _ in 0..24 {
            if Instant::now() >= deadline {
                break;
            }
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    self.disconnect();
                    return None;
                }
                Ok(_) => {
                    if line.contains("\"file-loaded\"") || line.contains("\"playback-restart\"") {
                        self.file_loaded = true;
                    }
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                        if val.get("request_id").and_then(|v| v.as_u64()) == Some(req_id) {
                            return Some(val);
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(_) => {
                    self.disconnect();
                    return None;
                }
            }
        }
        None
    }

    pub(crate) fn set_pause(&mut self, paused: bool) -> bool {
        self.send_and_recv(
            serde_json::json!(["set_property", "pause", paused]),
            Duration::from_millis(15),
        )
        .is_some_and(|v| v.get("error").and_then(|e| e.as_str()) == Some("success"))
    }

    pub(crate) fn set_speed(&mut self, speed: f64) -> bool {
        self.send_and_recv(
            serde_json::json!(["set_property", "speed", speed]),
            Duration::from_millis(15),
        )
        .is_some_and(|v| v.get("error").and_then(|e| e.as_str()) == Some("success"))
    }

    pub(crate) fn seek_absolute(&mut self, secs: f64) -> bool {
        let clamped = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        let resp = self.send_and_recv(
            serde_json::json!(["seek", clamped, "absolute+exact"]),
            Duration::from_millis(20),
        );
        let ok = resp
            .as_ref()
            .is_some_and(|v| v.get("error").and_then(|e| e.as_str()) == Some("success"));
        if ok {
            self.file_loaded = true;
        }
        ok
    }

    pub(crate) fn get_f64_property(&mut self, prop: &str) -> Option<f64> {
        let resp = self.send_and_recv(
            serde_json::json!(["get_property", prop]),
            Duration::from_millis(15),
        )?;
        if resp.get("error").and_then(|e| e.as_str()) != Some("success") {
            return None;
        }
        let val = resp.get("data").and_then(|v| v.as_f64())?;
        if val.is_finite() {
            if prop == "time-pos" {
                self.file_loaded = true;
            }
            Some(val)
        } else {
            None
        }
    }

    pub(crate) fn send_quit(&mut self) {
        if !self.try_connect() {
            return;
        }
        if let Some(writer) = self.writer.as_mut() {
            let _ = writeln!(writer, "{{\"command\":[\"quit\"]}}");
            let _ = writer.flush();
        }
        self.disconnect();
    }
}

/// Companion audio controller reused by `InlineVideoPlayer` so pausing or seeking a video
/// cleanly pauses/seeks sandboxed `mpv` via JSON-IPC (or restarts `ffplay` at the seeked
/// timestamp on resume/seek).
pub(crate) struct CompanionAudio {
    path: PathBuf,
    backend: AudioBackendKind,
    child: Option<Child>,
    ipc_dir: Option<TempIpcDir>,
    ipc: Option<MpvIpc>,
    paused: bool,
    ipc_paused_synced: bool,
    pending_seek: Option<f64>,
    started_at: Instant,
    tried_ffplay_fallback: bool,
}

fn sanitize_seek_secs(secs: f64) -> f64 {
    if secs.is_finite() && secs > 0.0 {
        secs
    } else {
        0.0
    }
}

impl CompanionAudio {
    pub(crate) fn spawn(path: &Path) -> Option<Self> {
        Self::spawn_at(path, 0.0)
    }

    pub(crate) fn spawn_at(path: &Path, start_secs: f64) -> Option<Self> {
        Self::spawn_with(path, sanitize_seek_secs(start_secs), false)
    }

    fn spawn_with(path: &Path, start_secs: f64, ffplay_only: bool) -> Option<Self> {
        let start_secs = sanitize_seek_secs(start_secs);
        let ipc_dir = (!ffplay_only).then(|| TempIpcDir::create("vid-ipc").ok()).flatten();
        let opts = AudioPlaybackOptions {
            is_video_container: true,
            ipc_dir: ipc_dir.as_ref().map(TempIpcDir::path),
            start_secs,
            speed: 1.0,
            mpv_ao_override: None,
        };
        let cmds = media_sandbox::audio_playback_commands_with_options(path, opts).ok()?;
        for (backend, mut cmd) in cmds {
            if ffplay_only && backend != AudioBackendKind::Ffplay {
                continue;
            }
            if let Ok(child) = cmd.spawn() {
                let (kept_dir, ipc) = if backend == AudioBackendKind::Mpv {
                    let ipc = ipc_dir.as_ref().map(|d| MpvIpc::new(d.sock_path()));
                    (ipc_dir, ipc)
                } else {
                    (None, None)
                };
                return Some(Self {
                    path: path.to_path_buf(),
                    backend,
                    child: Some(child),
                    ipc_dir: kept_dir,
                    ipc,
                    paused: false,
                    ipc_paused_synced: true,
                    pending_seek: None,
                    started_at: Instant::now(),
                    tried_ffplay_fallback: ffplay_only || backend == AudioBackendKind::Ffplay,
                });
            }
        }
        None
    }

    pub(crate) fn seek(&mut self, target_secs: f64) {
        let target = sanitize_seek_secs(target_secs);
        if self.paused {
            if self.backend == AudioBackendKind::Mpv && self.child.is_some() {
                if self
                    .ipc
                    .as_mut()
                    .is_some_and(|ipc| ipc.seek_absolute(target))
                {
                    self.pending_seek = None;
                } else {
                    self.pending_seek = Some(target);
                }
            } else {
                // Keep audio stopped while paused; resume will spawn at the seeked position.
                self.pending_seek = Some(target);
            }
            return;
        }
        if self.backend == AudioBackendKind::Mpv && self.child.is_some() {
            if self
                .ipc
                .as_mut()
                .is_some_and(|ipc| ipc.seek_absolute(target))
            {
                self.pending_seek = None;
            } else {
                self.pending_seek = Some(target);
            }
            return;
        }
        let ffplay_only = self.backend == AudioBackendKind::Ffplay && self.tried_ffplay_fallback;
        let path = self.path.clone();
        self.terminate();
        if let Some(restarted) = Self::spawn_with(&path, target, ffplay_only) {
            *self = restarted;
        }
    }

    pub(crate) fn set_paused(&mut self, paused: bool, resume_at_secs: f64) {
        let resume_at = sanitize_seek_secs(resume_at_secs);
        self.paused = paused;
        match self.backend {
            AudioBackendKind::Mpv => {
                if !paused && self.child.is_none() {
                    let path = self.path.clone();
                    if let Some(restarted) = Self::spawn_with(&path, resume_at, false) {
                        *self = restarted;
                    }
                    return;
                }
                if let Some(ipc) = self.ipc.as_mut() {
                    if !paused {
                        if let Some(pending) = self.pending_seek {
                            if ipc.seek_absolute(pending) {
                                self.pending_seek = None;
                            }
                        }
                    }
                    self.ipc_paused_synced = ipc.set_pause(paused);
                } else {
                    self.ipc_paused_synced = false;
                }
            }
            AudioBackendKind::Ffplay => {
                if paused {
                    self.pending_seek = None;
                    if let Some(mut c) = self.child.take() {
                        reap_child_quickly(&mut c);
                    }
                } else if self.child.is_none() {
                    let path = self.path.clone();
                    if let Some(restarted) = Self::spawn_with(&path, resume_at, true) {
                        *self = restarted;
                    }
                }
            }
        }
    }

    pub(crate) fn poll(&mut self, current_elapsed_secs: f64) {
        if let Some(child) = self.child.as_mut() {
            if let Ok(Some(status)) = child.try_wait() {
                let stderr_text = read_bounded_stderr(child);
                self.child = None;
                if !status.success()
                    && self.backend == AudioBackendKind::Mpv
                    && !self.tried_ffplay_fallback
                    && self.started_at.elapsed() <= MPV_EARLY_FALLBACK_WINDOW
                {
                    log::warn!(
                        "sandboxed mpv companion audio exited early ({status}: {}); retrying with ffplay",
                        sanitize_stderr_for_log(&stderr_text)
                    );
                    if let Some(fallback) = Self::spawn_with(&self.path, current_elapsed_secs, true) {
                        let paused = self.paused;
                        *self = fallback;
                        if paused {
                            self.set_paused(true, current_elapsed_secs);
                        }
                    }
                }
                return;
            }
        }
        if self.backend == AudioBackendKind::Mpv && self.child.is_some() {
            if let Some(ipc) = self.ipc.as_mut() {
                if let Some(pending) = self.pending_seek {
                    if ipc.seek_absolute(pending) {
                        self.pending_seek = None;
                    }
                }
                if !self.ipc_paused_synced && ipc.set_pause(self.paused) {
                    self.ipc_paused_synced = true;
                }
            }
        }
    }

    pub(crate) fn terminate(&mut self) {
        if let Some(ipc) = self.ipc.as_mut() {
            ipc.send_quit();
        }
        if let Some(mut child) = self.child.take() {
            reap_child_quickly(&mut child);
        }
        self.ipc = None;
        self.ipc_dir = None;
        self.pending_seek = None;
    }
}

impl Drop for CompanionAudio {
    fn drop(&mut self) {
        self.terminate();
    }
}

enum AnalysisEntry {
    Pending { last_used: u64 },
    Ready { meta: AudioMeta, last_used: u64 },
    Failed { last_used: u64 },
}

/// Single-thread non-blocking background worker decoding waveform peaks + exact duration
/// inside `bwrap` (`DecoderOnly`) so the Wayland/Vulkan UI thread never blocks.
struct AudioAnalysisWorker {
    jobs: SyncSender<PathBuf>,
    done: Receiver<(PathBuf, Option<AudioMeta>)>,
    waker: Arc<Mutex<Option<Waker>>>,
    cache: HashMap<PathBuf, AnalysisEntry>,
    tick: u64,
}

impl AudioAnalysisWorker {
    fn new() -> Self {
        let (jobs, todo) = sync_channel::<PathBuf>(MAX_ANALYSIS_QUEUED);
        let (finished, done) = sync_channel::<(PathBuf, Option<AudioMeta>)>(MAX_ANALYSIS_QUEUED);
        let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
        let wake = Arc::clone(&waker);
        let _ = thread::Builder::new()
            .name("enclave-audio-meta".into())
            .spawn(move || {
                while let Ok(path) = todo.recv() {
                    let meta = analyze_audio_file(&path);
                    if finished.send((path, meta)).is_err() {
                        return;
                    }
                    if let Some(w) = wake.lock().ok().and_then(|g| g.clone()) {
                        w.wake();
                    }
                }
            });
        Self {
            jobs,
            done,
            waker,
            cache: HashMap::new(),
            tick: 0,
        }
    }

    fn set_waker(&self, waker: Option<Waker>) {
        if let Ok(mut g) = self.waker.lock() {
            *g = waker;
        }
    }

    fn drain(&mut self) -> Vec<(PathBuf, AudioMeta)> {
        let mut newly_ready = Vec::new();
        loop {
            match self.done.try_recv() {
                Ok((path, Some(meta))) => {
                    self.tick = self.tick.saturating_add(1);
                    newly_ready.push((path.clone(), meta.clone()));
                    self.cache.insert(
                        path,
                        AnalysisEntry::Ready {
                            meta,
                            last_used: self.tick,
                        },
                    );
                }
                Ok((path, None)) => {
                    self.tick = self.tick.saturating_add(1);
                    self.cache.insert(
                        path,
                        AnalysisEntry::Failed {
                            last_used: self.tick,
                        },
                    );
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        self.evict_if_needed();
        newly_ready
    }

    fn get_or_request(&mut self, path: &Path) -> Option<&AudioMeta> {
        let _ = self.drain();
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        if let Some(entry) = self.cache.get_mut(path) {
            match entry {
                AnalysisEntry::Pending { last_used }
                | AnalysisEntry::Failed { last_used }
                | AnalysisEntry::Ready { last_used, .. } => {
                    *last_used = tick;
                }
            }
            return match self.cache.get(path) {
                Some(AnalysisEntry::Ready { meta, .. }) => Some(meta),
                _ => None,
            };
        }
        let owned = path.to_path_buf();
        match self.jobs.try_send(owned.clone()) {
            Ok(()) => {
                self.cache.insert(owned, AnalysisEntry::Pending { last_used: tick });
                self.evict_if_needed();
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {}
        }
        None
    }

    fn cached_duration(&self, path: &Path) -> Option<f64> {
        match self.cache.get(path) {
            Some(AnalysisEntry::Ready { meta, .. }) => meta.duration_secs,
            _ => None,
        }
    }

    fn evict_if_needed(&mut self) {
        if self.cache.len() <= MAX_ANALYSIS_CACHE {
            return;
        }
        let mut candidates: Vec<(u64, PathBuf)> = self
            .cache
            .iter()
            .filter_map(|(k, v)| match v {
                AnalysisEntry::Pending { .. } => None,
                AnalysisEntry::Ready { last_used, .. }
                | AnalysisEntry::Failed { last_used } => Some((*last_used, k.clone())),
            })
            .collect();
        candidates.sort_by_key(|(used, _)| *used);
        let excess = self.cache.len().saturating_sub(MAX_ANALYSIS_CACHE);
        for (_, key) in candidates.into_iter().take(excess) {
            self.cache.remove(&key);
        }
    }
}

struct ActiveAudio {
    name: String,
    path: PathBuf,
    backend: AudioBackendKind,
    child: Option<Child>,
    ipc_dir: Option<TempIpcDir>,
    ipc: Option<MpvIpc>,
    anchor_pos_secs: f64,
    anchor_at: Instant,
    paused: bool,
    speed: f64,
    duration_secs: Option<f64>,
    started_at: Instant,
    tried_ffplay_fallback: bool,
    ipc_pause_synced: bool,
    ipc_speed_synced: bool,
    pending_seek: Option<f64>,
    /// When mpv accepted a seek that its position does not show yet.
    seek_accepted: Option<Instant>,
    mpv_ao_override: Option<&'static str>,
}

impl ActiveAudio {
    fn estimated_elapsed(&self, now: Instant) -> f64 {
        let raw = if self.paused {
            self.anchor_pos_secs
        } else {
            self.anchor_pos_secs
                + now.saturating_duration_since(self.anchor_at).as_secs_f64() * self.speed
        };
        match self.duration_secs {
            Some(dur) if dur.is_finite() && dur > 0.0 => raw.clamp(0.0, dur),
            _ => raw.max(0.0),
        }
    }

    fn set_anchor(&mut self, pos_secs: f64, now: Instant) {
        let clamped = match self.duration_secs {
            Some(dur) if dur.is_finite() && dur > 0.0 => pos_secs.clamp(0.0, dur),
            _ => pos_secs.max(0.0),
        };
        self.anchor_pos_secs = clamped;
        self.anchor_at = now;
    }

    /// Takes over a position reported by mpv, unless it is from before the last seek.
    fn follow_position(&mut self, pos: f64, now: Instant) {
        if let Some(at) = self.seek_accepted {
            let old = (pos - self.estimated_elapsed(now)).abs() > SEEK_TOLERANCE_SECS;
            if old && now.saturating_duration_since(at) < SEEK_SETTLE {
                return;
            }
            self.seek_accepted = None;
        }
        self.set_anchor(pos, now);
    }

    fn sync_ipc(&mut self, now: Instant) {
        if self.backend != AudioBackendKind::Mpv {
            return;
        }
        let mut sought: Option<f64> = None;
        let mut position: Option<f64> = None;
        {
            let Some(ipc) = self.ipc.as_mut() else {
                return;
            };
            if !ipc.try_connect() {
                return;
            }
            if !self.ipc_speed_synced && ipc.set_speed(self.speed) {
                self.ipc_speed_synced = true;
            }
            if !self.ipc_pause_synced && ipc.set_pause(self.paused) {
                self.ipc_pause_synced = true;
            }
            if let Some(target) = self.pending_seek {
                if ipc.seek_absolute(target) {
                    self.pending_seek = None;
                    sought = Some(target);
                }
            }
            if self.duration_secs.is_none() {
                if let Some(dur) = ipc.get_f64_property("duration").filter(|d| *d > 0.01) {
                    self.duration_secs = Some(dur);
                }
            }
            if self.pending_seek.is_none() {
                position = ipc.get_f64_property("time-pos");
            }
        }
        if let Some(target) = sought {
            self.set_anchor(target, now);
            self.seek_accepted = Some(now);
        }
        if let Some(pos) = position {
            self.follow_position(pos, now);
        }
    }

    fn terminate(mut self) {
        if let Some(ipc) = self.ipc.as_mut() {
            ipc.send_quit();
        }
        if let Some(mut child) = self.child.take() {
            reap_child_quickly(&mut child);
        }
        self.ipc = None;
        self.ipc_dir = None;
    }
}

struct AudioPlaybackError {
    name: String,
    message: String,
    at: Instant,
}

/// Manages single-active inline audio message playback + non-blocking waveform analysis
/// in `enclave-glass-gui`.
pub struct InlineAudioPlayer {
    active: Option<ActiveAudio>,
    analysis: AudioAnalysisWorker,
    waker: Option<Waker>,
    last_error: Option<AudioPlaybackError>,
    pending_played: Option<String>,
    activity: WindowActivity,
    #[cfg(test)]
    test_mpv_ao_override: Option<&'static str>,
}

impl Default for InlineAudioPlayer {
    fn default() -> Self {
        Self {
            active: None,
            analysis: AudioAnalysisWorker::new(),
            waker: None,
            last_error: None,
            pending_played: None,
            activity: WindowActivity::default(),
            #[cfg(test)]
            test_mpv_ao_override: None,
        }
    }
}

impl InlineAudioPlayer {
    pub fn set_activity(&mut self, activity: WindowActivity) {
        self.activity = activity;
    }

    /// Schedule the next step of the progress display.
    fn refresh_progress(&self, ctx: &mut Context) {
        if let Some(wait) = redraw_wait(self.activity, AUDIO_PROGRESS_REFRESH) {
            ctx.request_repaint_after(wait);
        }
    }

    pub fn set_waker(&mut self, waker: Option<Waker>) {
        self.analysis.set_waker(waker.clone());
        self.waker = waker;
    }

    /// Take the attachment name of a newly started audio clip, if any, so the host
    /// can emit `audio_played` to `enclave-ui-client` for `c=103` Played receipts.
    pub fn take_started_attachment(&mut self) -> Option<String> {
        self.pending_played.take()
    }

    #[cfg(test)]
    pub(crate) fn has_active(&self) -> bool {
        self.active.is_some()
    }

    #[cfg(test)]
    pub(crate) fn inject_test_active(&mut self, name: &str, path: PathBuf, child: Child) {
        let now = Instant::now();
        self.active = Some(ActiveAudio {
            name: name.to_owned(),
            path,
            backend: AudioBackendKind::Ffplay,
            child: Some(child),
            ipc_dir: None,
            ipc: None,
            anchor_pos_secs: 0.5,
            anchor_at: now,
            paused: false,
            speed: 1.0,
            duration_secs: Some(2.0),
            started_at: now,
            tried_ffplay_fallback: true,
            ipc_pause_synced: true,
            ipc_speed_synced: true,
            pending_seek: None,
            seek_accepted: None,
            mpv_ao_override: None,
        });
    }

    /// Return cached waveform peaks + duration for `path`, or queue background decoding
    /// without blocking the UI thread.
    pub fn meta_for(&mut self, path: &Path) -> Option<&AudioMeta> {
        self.analysis.get_or_request(path)
    }

    /// Return a concise recent playback error for `name`, if any.
    pub fn error_for(&self, name: &str) -> Option<&str> {
        let err = self.last_error.as_ref()?;
        if err.name == name && err.at.elapsed() <= ERROR_DISPLAY_DURATION {
            Some(err.message.as_str())
        } else {
            None
        }
    }

    /// Start playing `name` at `path`, or toggle pause/resume if `name` is already active.
    pub fn toggle_play_pause(&mut self, name: &str, path: &Path, duration_hint_ms: u32) {
        self.clear_error_for(name);
        let now = Instant::now();
        let is_same = self.active.as_ref().is_some_and(|a| a.name == name);
        if is_same {
            self.toggle_active_pause(now);
            self.wake();
            return;
        }
        self.stop();
        self.start(name, path, duration_hint_ms, 0.0, 1.0, false);
    }

    /// Seek `name` to fractional position `frac` (`0.0..=1.0`). Starts playback at `frac`
    /// if `name` is currently idle, or seeks immediately if `name` is playing/paused.
    pub fn seek_fraction(&mut self, name: &str, path: &Path, duration_hint_ms: u32, frac: f32) {
        self.clear_error_for(name);
        let frac = if frac.is_finite() {
            f64::from(frac.clamp(0.0, 1.0))
        } else {
            0.0
        };
        let now = Instant::now();
        let duration = self.resolve_duration(path, duration_hint_ms);
        let target = duration
            .map(|d| (d * frac).clamp(0.0, (d - 0.05).max(0.0)))
            .unwrap_or(0.0);

        let is_same = self.active.as_ref().is_some_and(|a| a.name == name);
        if is_same {
            self.seek_active_to(target, now);
            self.wake();
            return;
        }
        self.stop();
        self.start(name, path, duration_hint_ms, target, 1.0, false);
    }

    /// Cycle playback speed (`1x -> 1.25x -> 1.5x -> 2x -> 1x`) for the active audio clip.
    pub fn cycle_speed(&mut self, name: &str) {
        let now = Instant::now();
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if active.name != name {
            return;
        }
        let cur_pos = active.estimated_elapsed(now);
        let next = next_speed_step(active.speed);
        active.set_anchor(cur_pos, now);
        active.speed = next;
        match active.backend {
            AudioBackendKind::Mpv => {
                active.ipc_speed_synced = active
                    .ipc
                    .as_mut()
                    .is_some_and(|ipc| ipc.set_speed(next));
            }
            AudioBackendKind::Ffplay => {
                if !active.paused {
                    let path = active.path.clone();
                    let dur_ms = active
                        .duration_secs
                        .map(|d| (d * 1000.0).round() as u32)
                        .unwrap_or(0);
                    let clip_name = active.name.clone();
                    self.stop();
                    self.start(&clip_name, &path, dur_ms, cur_pos, next, true);
                }
            }
        }
        self.wake();
    }

    fn toggle_active_pause(&mut self, now: Instant) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        let cur_pos = active.estimated_elapsed(now);
        let next_paused = !active.paused;
        active.set_anchor(cur_pos, now);
        active.paused = next_paused;

        match active.backend {
            AudioBackendKind::Mpv => {
                active.ipc_pause_synced = active
                    .ipc
                    .as_mut()
                    .is_some_and(|ipc| ipc.set_pause(next_paused));
            }
            AudioBackendKind::Ffplay => {
                if next_paused {
                    if let Some(mut c) = active.child.take() {
                        reap_child_quickly(&mut c);
                    }
                } else {
                    let path = active.path.clone();
                    let speed = active.speed;
                    let dur_ms = active
                        .duration_secs
                        .map(|d| (d * 1000.0).round() as u32)
                        .unwrap_or(0);
                    let clip_name = active.name.clone();
                    self.stop();
                    self.start(&clip_name, &path, dur_ms, cur_pos, speed, true);
                }
            }
        }
    }

    fn seek_active_to(&mut self, target_secs: f64, now: Instant) {
        let Some(active) = self.active.as_mut() else {
            return;
        };
        active.set_anchor(target_secs, now);
        match active.backend {
            AudioBackendKind::Mpv => {
                if active
                    .ipc
                    .as_mut()
                    .is_some_and(|ipc| ipc.seek_absolute(target_secs))
                {
                    active.pending_seek = None;
                    active.seek_accepted = Some(now);
                } else {
                    active.pending_seek = Some(target_secs);
                }
            }
            AudioBackendKind::Ffplay => {
                if !active.paused {
                    let path = active.path.clone();
                    let speed = active.speed;
                    let dur_ms = active
                        .duration_secs
                        .map(|d| (d * 1000.0).round() as u32)
                        .unwrap_or(0);
                    let clip_name = active.name.clone();
                    self.stop();
                    self.start(&clip_name, &path, dur_ms, target_secs, speed, true);
                }
            }
        }
    }

    fn resolve_duration(&self, path: &Path, duration_hint_ms: u32) -> Option<f64> {
        let active_dur = self
            .active
            .as_ref()
            .filter(|a| a.path == path)
            .and_then(|a| a.duration_secs);
        let cached = self.analysis.cached_duration(path);
        let hint = (duration_hint_ms > 0).then(|| f64::from(duration_hint_ms) / 1000.0);
        active_dur.or(cached).or(hint)
    }

    fn start(
        &mut self,
        name: &str,
        path: &Path,
        duration_hint_ms: u32,
        start_secs: f64,
        speed: f64,
        ffplay_only: bool,
    ) {
        // Trigger non-blocking analysis if not yet cached.
        let _ = self.analysis.get_or_request(path);
        let duration_secs = self.resolve_duration(path, duration_hint_ms);

        let ipc_dir = (!ffplay_only)
            .then(|| TempIpcDir::create("audio-ipc").ok())
            .flatten();
        #[cfg(test)]
        let mpv_ao_override = self.test_mpv_ao_override;
        #[cfg(not(test))]
        let mpv_ao_override: Option<&'static str> = None;

        let opts = AudioPlaybackOptions {
            is_video_container: false,
            ipc_dir: ipc_dir.as_ref().map(TempIpcDir::path),
            start_secs,
            speed,
            mpv_ao_override,
        };
        let cmds = match media_sandbox::audio_playback_commands_with_options(path, opts) {
            Ok(c) => c,
            Err(err) => {
                let user_msg = summarize_spawn_error(&err);
                log::warn!("sandboxed audio playback refused for {name}: {err}");
                self.record_error(name, user_msg);
                self.wake();
                return;
            }
        };

        let mut last_err: Option<io::Error> = None;
        for (backend, mut cmd) in cmds {
            if ffplay_only && backend != AudioBackendKind::Ffplay {
                continue;
            }
            match cmd.spawn() {
                Ok(child) => {
                    let now = Instant::now();
                    let (kept_dir, ipc) = if backend == AudioBackendKind::Mpv {
                        let ipc = ipc_dir.as_ref().map(|d| MpvIpc::new(d.sock_path()));
                        (ipc_dir, ipc)
                    } else {
                        (None, None)
                    };
                    self.active = Some(ActiveAudio {
                        name: name.to_owned(),
                        path: path.to_path_buf(),
                        backend,
                        child: Some(child),
                        ipc_dir: kept_dir,
                        ipc,
                        anchor_pos_secs: start_secs.max(0.0),
                        anchor_at: now,
                        paused: false,
                        speed,
                        duration_secs,
                        started_at: now,
                        tried_ffplay_fallback: ffplay_only || backend == AudioBackendKind::Ffplay,
                        ipc_pause_synced: true,
                        ipc_speed_synced: true,
                        pending_seek: None,
            seek_accepted: None,
                        mpv_ao_override,
                    });
                    if !ffplay_only {
                        self.pending_played = Some(name.to_owned());
                    }
                    self.wake();
                    return;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }

        let msg = last_err
            .as_ref()
            .map(summarize_spawn_error)
            .unwrap_or_else(|| "Audio player unavailable".to_owned());
        if let Some(err) = last_err {
            log::warn!("failed to spawn sandboxed audio player for {name}: {err}");
        }
        self.record_error(name, msg);
        self.wake();
    }

    /// Poll child status + IPC progress, drain background waveform analyses, schedule
    /// bounded ~15 Hz repaints while playing, and return overlay state if active.
    pub fn poll(&mut self, ctx: &mut Context) -> Option<ActiveAudioPlayback> {
        let newly_ready = self.analysis.drain();
        if !newly_ready.is_empty() {
            if let Some(active) = self.active.as_mut() {
                if active.duration_secs.is_none() {
                    if let Some((_, meta)) = newly_ready.iter().find(|(p, _)| p == &active.path) {
                        if meta.duration_secs.is_some() {
                            active.duration_secs = meta.duration_secs;
                        }
                    }
                }
            }
        }

        if self
            .last_error
            .as_ref()
            .is_some_and(|e| e.at.elapsed() > ERROR_DISPLAY_DURATION)
        {
            self.last_error = None;
        }
        // Nothing else redraws an idle window, so the message must end itself.
        if let Some(e) = &self.last_error {
            let left = ERROR_DISPLAY_DURATION.saturating_sub(e.at.elapsed()) + Duration::from_millis(20);
            if let Some(wait) = redraw_wait(self.activity, left) {
                ctx.request_repaint_after(wait);
            }
        }

        let now = Instant::now();
        enum PollOutcome {
            None,
            Running(ActiveAudioPlayback, bool),
            FinishedOk,
            FallbackToFfplay {
                name: String,
                path: PathBuf,
                pos: f64,
                speed: f64,
                dur_ms: u32,
            },
            Failed {
                name: String,
                message: String,
            },
        }

        let outcome = if let Some(active) = self.active.as_mut() {
            // Paused ffplay holds no child process until resumed.
            if active.backend == AudioBackendKind::Ffplay && active.paused && active.child.is_none()
            {
                PollOutcome::Running(
                    ActiveAudioPlayback {
                        name: active.name.clone(),
                        paused: true,
                        elapsed_secs: active.estimated_elapsed(now),
                        duration_secs: active.duration_secs,
                        speed: active.speed,
                    },
                    false,
                )
            } else if let Some(child) = active.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let stderr_text = read_bounded_stderr(child);
                        if status.success() {
                            PollOutcome::FinishedOk
                        } else if active.backend == AudioBackendKind::Mpv
                            && !active.tried_ffplay_fallback
                            && active.started_at.elapsed() <= MPV_EARLY_FALLBACK_WINDOW
                            && active.mpv_ao_override.is_none()
                        {
                            log::warn!(
                                "sandboxed mpv exited early for {} ({status}: {}); falling back to ffplay",
                                active.name,
                                sanitize_stderr_for_log(&stderr_text)
                            );
                            PollOutcome::FallbackToFfplay {
                                name: active.name.clone(),
                                path: active.path.clone(),
                                pos: active.estimated_elapsed(now),
                                speed: active.speed,
                                dur_ms: active
                                    .duration_secs
                                    .map(|d| (d * 1000.0).round() as u32)
                                    .unwrap_or(0),
                            }
                        } else {
                            log::warn!(
                                "sandboxed audio playback failed for {} ({status}: {})",
                                active.name,
                                sanitize_stderr_for_log(&stderr_text)
                            );
                            PollOutcome::Failed {
                                name: active.name.clone(),
                                message: summarize_exit_error(&stderr_text, status),
                            }
                        }
                    }
                    Err(err) => {
                        log::warn!("audio child wait error for {}: {err}", active.name);
                        PollOutcome::Failed {
                            name: active.name.clone(),
                            message: "Audio playback error".to_owned(),
                        }
                    }
                    Ok(None) => {
                        active.sync_ipc(now);
                        let needs_tick = !active.paused
                            || (active.backend == AudioBackendKind::Mpv
                                && (!active.ipc_pause_synced
                                    || !active.ipc_speed_synced
                                    || active.pending_seek.is_some()
                                    || !active.ipc.as_ref().is_some_and(MpvIpc::is_connected)));
                        let elapsed_secs = active.estimated_elapsed(now);
                        PollOutcome::Running(
                            ActiveAudioPlayback {
                                name: active.name.clone(),
                                paused: active.paused,
                                elapsed_secs,
                                duration_secs: active.duration_secs,
                                speed: active.speed,
                            },
                            needs_tick,
                        )
                    }
                }
            } else {
                PollOutcome::FinishedOk
            }
        } else {
            PollOutcome::None
        };

        match outcome {
            PollOutcome::None => None,
            PollOutcome::Running(snap, needs_tick) => {
                if needs_tick {
                    self.refresh_progress(ctx);
                }
                Some(snap)
            }
            PollOutcome::FinishedOk => {
                self.stop();
                None
            }
            PollOutcome::FallbackToFfplay {
                name,
                path,
                pos,
                speed,
                dur_ms,
            } => {
                self.stop();
                self.start(&name, &path, dur_ms, pos, speed, true);
                if let Some(active) = self.active.as_ref() {
                    self.refresh_progress(ctx);
                    Some(ActiveAudioPlayback {
                        name: active.name.clone(),
                        paused: active.paused,
                        elapsed_secs: active.estimated_elapsed(Instant::now()),
                        duration_secs: active.duration_secs,
                        speed: active.speed,
                    })
                } else {
                    None
                }
            }
            PollOutcome::Failed { name, message } => {
                self.stop();
                self.record_error(&name, message);
                None
            }
        }
    }

    /// Stop active playback cleanly and reap the child process.
    pub fn stop(&mut self) {
        if let Some(active) = self.active.take() {
            active.terminate();
        }
    }

    fn record_error(&mut self, name: &str, message: String) {
        self.last_error = Some(AudioPlaybackError {
            name: name.to_owned(),
            message,
            at: Instant::now(),
        });
    }

    fn clear_error_for(&mut self, name: &str) {
        if self.last_error.as_ref().is_some_and(|e| e.name == name) {
            self.last_error = None;
        }
    }

    fn wake(&self) {
        if let Some(w) = &self.waker {
            w.wake();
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

/// Compact pill label for the active playback speed.
pub fn format_speed_label(speed: f64) -> &'static str {
    if (speed - 1.25).abs() < 0.05 {
        "1.25x"
    } else if (speed - 1.5).abs() < 0.05 {
        "1.5x"
    } else if (speed - 2.0).abs() < 0.05 {
        "2x"
    } else {
        "1x"
    }
}

fn next_speed_step(current: f64) -> f64 {
    for (idx, &step) in SPEED_STEPS.iter().enumerate() {
        if (current - step).abs() < 0.05 {
            return SPEED_STEPS[(idx + 1) % SPEED_STEPS.len()];
        }
    }
    SPEED_STEPS[0]
}

fn analyze_audio_file(path: &Path) -> Option<AudioMeta> {
    let mut peaks = Vec::new();
    let mut decoded_dur: Option<f64> = None;

    if let Ok(mut cmd) = media_sandbox::ffmpeg_audio_waveform_command(path) {
        if let Ok(mut child) = cmd.spawn() {
            let mut pcm = Vec::new();
            if let Some(stdout) = child.stdout.take() {
                let mut limited = stdout.take(MAX_WAVEFORM_PCM_BYTES as u64);
                let _ = limited.read_to_end(&mut pcm);
            }
            let status = child.wait().ok();
            if status.is_some_and(|s| s.success()) {
                if let Some((p, dur)) =
                    peaks_and_duration_from_s16le(&pcm, WAVEFORM_PCM_SAMPLE_RATE, VOICE_WAVEFORM_PEAKS)
                {
                    peaks = p;
                    if dur.is_finite() && dur > 0.01 {
                        decoded_dur = Some(dur);
                    }
                }
            }
        }
    }

    // For clips hitting the 10-minute waveform decode cap (or if decode failed), probe full duration.
    let duration_secs = match decoded_dur {
        Some(dur) if dur < WAVEFORM_CAP_SECS => Some(dur),
        other => probe_audio_duration(path).or(other),
    };

    if peaks.is_empty() && duration_secs.is_none() {
        None
    } else {
        Some(AudioMeta {
            duration_secs,
            peaks,
        })
    }
}

fn probe_audio_duration(path: &Path) -> Option<f64> {
    let mut cmd = media_sandbox::ffprobe_audio_duration_command(path).ok()?;
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    media_sandbox::parse_ffprobe_duration_output(text)
}

fn reap_child_quickly(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_millis(120);
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_bounded_stderr(child: &mut Child) -> String {
    let Some(stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::with_capacity(512);
    let _ = stderr.take(MAX_STDERR_BYTES as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn sanitize_stderr_for_log(raw: &str) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Fontconfig error:"))
        .take(3)
        .collect();
    if lines.is_empty() {
        "no stderr".to_owned()
    } else {
        lines.join(" | ")
    }
}

fn summarize_spawn_error(err: &io::Error) -> String {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("bwrap") {
        "Sandbox unavailable".to_owned()
    } else if msg.contains("mpv") || msg.contains("ffplay") {
        "Audio player missing".to_owned()
    } else if err.kind() == io::ErrorKind::InvalidData {
        "Unsupported audio file".to_owned()
    } else {
        "Audio unavailable".to_owned()
    }
}

fn summarize_exit_error(raw_stderr: &str, status: ExitStatus) -> String {
    let cleaned = sanitize_stderr_for_log(raw_stderr).to_ascii_lowercase();
    if cleaned.contains("bwrap") || cleaned.contains("execvp") {
        "Audio sandbox error".to_owned()
    } else if cleaned.contains("pipewire")
        || cleaned.contains("pulse")
        || cleaned.contains("sdl")
        || cleaned.contains("audio device")
    {
        "Audio output unavailable".to_owned()
    } else if cleaned.contains("invalid data") || cleaned.contains("format") {
        "Unsupported audio file".to_owned()
    } else if status.code() == Some(2) {
        "Audio unavailable".to_owned()
    } else {
        "Playback failed".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn formats_audio_duration_and_speed_labels() {
        assert_eq!(format_audio_time(0.0), "0:00");
        assert_eq!(format_audio_time(4.9), "0:04");
        assert_eq!(format_audio_time(65.2), "1:05");
        assert_eq!(format_audio_time(3661.0), "1:01:01");

        assert_eq!(format_speed_label(1.0), "1x");
        assert_eq!(format_speed_label(1.25), "1.25x");
        assert_eq!(format_speed_label(1.5), "1.5x");
        assert_eq!(format_speed_label(2.0), "2x");

        assert!((next_speed_step(1.0) - 1.25).abs() < 1e-6);
        assert!((next_speed_step(1.25) - 1.5).abs() < 1e-6);
        assert!((next_speed_step(1.5) - 2.0).abs() < 1e-6);
        assert!((next_speed_step(2.0) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn summarizes_errors_while_ignoring_benign_fontconfig_stderr() {
        let cleaned = sanitize_stderr_for_log(
            "Fontconfig error: Cannot load default config file\nALSA/PipeWire failed\n",
        );
        assert_eq!(cleaned, "ALSA/PipeWire failed");
        assert_eq!(
            sanitize_stderr_for_log("Fontconfig error: Cannot load default config file\n"),
            "no stderr"
        );
    }

    #[test]
    fn background_analysis_extracts_36_peaks_and_exact_duration() {
        if media_sandbox::find_bwrap().is_none() || media_sandbox::find_host_binary("ffmpeg").is_none()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "enclave-audio-meta-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let wav = dir.join("voice.wav");
        let status = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=1.5",
            ])
            .arg(&wav)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("gen wav");
        assert!(status.success());

        let mut player = InlineAudioPlayer::default();
        // First request is non-blocking (queues job and returns None).
        assert!(player.meta_for(&wav).is_none());
        let deadline = Instant::now() + Duration::from_secs(5);
        let meta = loop {
            if let Some(m) = player.meta_for(&wav) {
                break m.clone();
            }
            assert!(Instant::now() < deadline, "analysis worker timed out");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(meta.peaks.len(), VOICE_WAVEFORM_PEAKS);
        let dur = meta.duration_secs.expect("duration");
        assert!((dur - 1.5).abs() < 0.15, "unexpected duration {dur}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_position_from_before_a_seek_does_not_move_the_bar_back() {
        let mut player = InlineAudioPlayer::default();
        let child = std::process::Command::new("sleep").arg("5").spawn().expect("sleep");
        player.inject_test_active("clip.wav", PathBuf::from("/nonexistent/clip.wav"), child);
        let active = player.active.as_mut().expect("active");
        active.duration_secs = Some(10.0);
        active.paused = true;
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        active.set_anchor(4.0, t0);
        active.seek_accepted = Some(t0);
        active.follow_position(0.2, ms(5));
        assert_eq!(active.estimated_elapsed(ms(5)), 4.0, "mpv has not moved yet");
        active.follow_position(4.01, ms(20));
        assert_eq!(active.estimated_elapsed(ms(20)), 4.01);
        active.follow_position(0.2, ms(40));
        assert_eq!(active.estimated_elapsed(ms(40)), 0.2, "arrived, so mpv is right again");
        // A seek that never happens is given up.
        active.set_anchor(4.0, t0);
        active.seek_accepted = Some(t0);
        active.follow_position(0.2, ms(700));
        assert_eq!(active.estimated_elapsed(ms(700)), 0.2);
        player.stop();
    }

    #[test]
    fn live_mpv_ipc_pause_seek_speed_and_clean_stop() {
        if media_sandbox::find_bwrap().is_none()
            || media_sandbox::find_host_binary("ffmpeg").is_none()
            || media_sandbox::find_host_binary("mpv").is_none()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "enclave-audio-ipc-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let wav = dir.join("clip.wav");
        let status = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=4.0",
            ])
            .arg(&wav)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("gen wav");
        assert!(status.success());

        let mut player = InlineAudioPlayer::default();
        player.test_mpv_ao_override = Some("null");
        player.toggle_play_pause("clip.wav", &wav, 4000);
        assert!(player.active.is_some());
        assert_eq!(player.take_started_attachment().as_deref(), Some("clip.wav"));
        assert!(player.take_started_attachment().is_none());

        // Wait until IPC connects and file loads.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(active) = player.active.as_mut() {
                active.sync_ipc(Instant::now());
                if active.ipc.as_ref().is_some_and(|i| i.file_loaded) {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "mpv IPC did not load file");
            thread::sleep(Duration::from_millis(20));
        }

        // Pause via IPC.
        player.toggle_play_pause("clip.wav", &wav, 4000);
        assert!(player.active.as_ref().expect("active").paused);
        assert!(player.active.as_ref().expect("active").ipc_pause_synced);

        // Seek to 50% (~2.0s) via IPC while paused.
        player.seek_fraction("clip.wav", &wav, 4000, 0.5);
        if let Some(active) = player.active.as_mut() {
            active.sync_ipc(Instant::now());
            let pos = active.estimated_elapsed(Instant::now());
            assert!((pos - 2.0).abs() < 0.35, "expected seek near 2.0s, got {pos}");
        }

        // Cycle speed: 1.0 -> 1.25 -> 1.5 -> 2.0 -> 1.0.
        player.cycle_speed("clip.wav");
        assert!((player.active.as_ref().expect("active").speed - 1.25).abs() < 1e-6);
        player.cycle_speed("clip.wav");
        assert!((player.active.as_ref().expect("active").speed - 1.5).abs() < 1e-6);

        // Verify IPC socket dir exists before stop and is removed on stop.
        let ipc_path = player
            .active
            .as_ref()
            .and_then(|a| a.ipc_dir.as_ref())
            .map(|d| d.path().to_path_buf())
            .expect("ipc dir");
        assert!(ipc_path.is_dir());

        player.stop();
        assert!(player.active.is_none());
        assert!(!ipc_path.exists(), "stop must remove private IPC dir");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffplay_fallback_handles_pause_seek_speed_and_error_reporting() {
        let dir = std::env::temp_dir().join(format!(
            "enclave-audio-ffplay-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");

        // Spoofed/invalid file surfaces a concise user-facing error instead of failing silently.
        let bad = dir.join("spoof.caf");
        fs::write(&bad, b"#EXTM3U\nhttps://evil.invalid/a.mp3\n").expect("write bad");
        let mut player = InlineAudioPlayer::default();
        player.toggle_play_pause("spoof.caf", &bad, 1000);
        assert!(player.active.is_none());
        assert!(player.take_started_attachment().is_none());
        assert_eq!(player.error_for("spoof.caf"), Some("Unsupported audio file"));

        // Verify ffplay pause/resume/seek/speed accounting cleanly without touching host audio.
        let child = Command::new("sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let now = Instant::now();
        player.active = Some(ActiveAudio {
            name: "voice.caf".into(),
            path: bad.clone(),
            backend: AudioBackendKind::Ffplay,
            child: Some(child),
            ipc_dir: None,
            ipc: None,
            anchor_pos_secs: 1.0,
            anchor_at: now,
            paused: false,
            speed: 1.0,
            duration_secs: Some(10.0),
            started_at: now,
            tried_ffplay_fallback: true,
            ipc_pause_synced: true,
            ipc_speed_synced: true,
            pending_seek: None,
            seek_accepted: None,
            mpv_ao_override: None,
        });
        // Pausing ffplay reaps the child and preserves elapsed position.
        player.toggle_play_pause("voice.caf", &bad, 10_000);
        let act = player.active.as_ref().expect("still active while paused");
        assert!(act.paused);
        assert!(act.child.is_none());
        assert!(act.anchor_pos_secs >= 1.0);

        // Seeking while paused updates the anchor position cleanly.
        player.seek_fraction("voice.caf", &bad, 10_000, 0.5);
        let act = player.active.as_ref().expect("still active");
        assert!((act.anchor_pos_secs - 5.0).abs() < 0.05);

        // Cycling speed while paused updates desired speed for next resume.
        player.cycle_speed("voice.caf");
        assert!((player.active.as_ref().expect("active").speed - 1.25).abs() < 1e-6);

        player.stop();
        assert!(player.active.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn companion_audio_paused_seek_stays_silent_and_records_pending_seek() {
        let mut comp = CompanionAudio {
            path: PathBuf::from("/nonexistent/clip.mp4"),
            backend: AudioBackendKind::Ffplay,
            child: None,
            ipc_dir: None,
            ipc: None,
            paused: true,
            ipc_paused_synced: true,
            pending_seek: None,
            started_at: Instant::now(),
            tried_ffplay_fallback: true,
        };
        comp.seek(7.5);
        assert!(comp.paused);
        assert!(comp.child.is_none(), "paused seek must not spawn audio");
        assert_eq!(comp.pending_seek, Some(7.5));

        // Negative / NaN clamp cleanly to 0.0.
        comp.seek(-4.0);
        assert_eq!(comp.pending_seek, Some(0.0));
        comp.seek(f64::NAN);
        assert_eq!(comp.pending_seek, Some(0.0));
        comp.terminate();
        assert_eq!(comp.pending_seek, None);
    }
}
