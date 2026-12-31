//! Native inline video playback for Enclave Stage 3 video attachment cards.
//!
//! Decodes frames on a dedicated background thread via `ffmpeg` into a single-slot
//! bounded RGBA buffer (`~1.2 MB` max), wall-clock paced against the video's frame rate
//! in lockstep with a companion `mpv --no-video` audio process.
//!
//! Strict safety & lifecycle guarantees:
//! - Strictly `#![forbid(unsafe_code)]`, zero `.unwrap()` / `.expect()` / `panic!()`.
//! - Strictly user-initiated on click (never on idle or during screenshots/tests).
//! - Single streaming GPU `ImageId` updated in place via `ctx.update_image` (zero VRAM churn).
//! - Zero repaints when idle or paused (`0%` idle CPU/GPU).
//! - `stop()` and `Drop` cleanly kill & reap `ffmpeg` and audio child processes.

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rust_glass::prelude::{Context, ImageId};
use rust_glass::Waker;

use crate::audio_player::CompanionAudio;
use crate::media_sandbox;
use crate::power::{redraw_wait, WindowActivity};

/// Maximum decoded long-edge pixel dimension for inline Retina playback.
const MAX_VIDEO_DECODE_EDGE: u32 = 760;
/// Longest time without a frame while a video plays.
const SYNC_FALLBACK: Duration = Duration::from_millis(250);
const DEFAULT_VIDEO_FPS: f64 = 30.0;
const MIN_VIDEO_FPS: f64 = 15.0;
const MAX_VIDEO_FPS: f64 = 60.0;

#[derive(Clone, Debug)]
struct VideoMeta {
    width: u32,
    height: u32,
    rotation_deg: i32,
    fps: f64,
    duration_secs: Option<f64>,
}

impl Default for VideoMeta {
    fn default() -> Self {
        Self {
            width: MAX_VIDEO_DECODE_EDGE,
            height: 428,
            rotation_deg: 0,
            fps: DEFAULT_VIDEO_FPS,
            duration_secs: None,
        }
    }
}

impl VideoMeta {
    fn target_dims(&self) -> (u32, u32) {
        compute_target_dims(self.width, self.height, self.rotation_deg)
    }
}

fn compute_target_dims(width: u32, height: u32, rotation_deg: i32) -> (u32, u32) {
    if width == 0 || height == 0 {
        return (MAX_VIDEO_DECODE_EDGE, 428);
    }
    let norm_rot = rotation_deg.rem_euclid(180);
    let swap = (norm_rot - 90).abs() <= 1;
    let (dw, dh) = if swap { (height, width) } else { (width, height) };
    if dw <= MAX_VIDEO_DECODE_EDGE && dh <= MAX_VIDEO_DECODE_EDGE {
        return ((dw & !1).max(2), (dh & !1).max(2));
    }
    let scale = MAX_VIDEO_DECODE_EDGE as f64 / dw.max(dh) as f64;
    let round_even = |val: f64| -> u32 {
        (((val / 2.0).round() as u32).saturating_mul(2)).clamp(2, MAX_VIDEO_DECODE_EDGE)
    };
    (round_even(dw as f64 * scale), round_even(dh as f64 * scale))
}

fn parse_fps(raw: &str) -> f64 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_VIDEO_FPS;
    }
    let parsed = if let Some((num_s, den_s)) = trimmed.split_once('/') {
        let Ok(num) = num_s.trim().parse::<f64>() else {
            return DEFAULT_VIDEO_FPS;
        };
        let Ok(den) = den_s.trim().parse::<f64>() else {
            return DEFAULT_VIDEO_FPS;
        };
        if !num.is_finite() || !den.is_finite() || den <= 0.0 {
            return DEFAULT_VIDEO_FPS;
        }
        num / den
    } else {
        trimmed.parse::<f64>().unwrap_or(DEFAULT_VIDEO_FPS)
    };
    if !parsed.is_finite() || parsed <= 0.0 {
        DEFAULT_VIDEO_FPS
    } else {
        parsed.clamp(MIN_VIDEO_FPS, MAX_VIDEO_FPS)
    }
}

fn parse_json_number(val: &serde_json::Value) -> Option<f64> {
    if let Some(n) = val.as_f64() {
        Some(n)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<f64>().ok()
    } else {
        None
    }
}

fn extract_rotation_deg(stream: &serde_json::Value) -> i32 {
    if let Some(val) = stream.get("tags").and_then(|t| t.get("rotate")) {
        if let Some(deg) = parse_json_number(val).filter(|d| d.is_finite()) {
            return deg.round() as i32;
        }
    }
    if let Some(list) = stream.get("side_data_list").and_then(|v| v.as_array()) {
        for item in list {
            if let Some(val) = item.get("rotation") {
                if let Some(deg) = parse_json_number(val).filter(|d| d.is_finite()) {
                    return deg.round() as i32;
                }
            }
        }
    }
    0
}

fn probe_video_meta(path: &Path) -> VideoMeta {
    let Ok(mut cmd) = media_sandbox::ffprobe_video_meta_command(path) else {
        return VideoMeta::default();
    };
    let Ok(out) = cmd.output() else {
        return VideoMeta::default();
    };
    if !out.status.success() {
        return VideoMeta::default();
    }
    let Ok(json_str) = std::str::from_utf8(&out.stdout) else {
        return VideoMeta::default();
    };
    let Ok(root) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return VideoMeta::default();
    };
    let Some(stream) = root.get("streams").and_then(|s| s.as_array()).and_then(|a| a.first()) else {
        return VideoMeta::default();
    };
    let Some(width) = stream.get("width").and_then(parse_json_number).map(|v| v as u32) else {
        return VideoMeta::default();
    };
    let Some(height) = stream.get("height").and_then(parse_json_number).map(|v| v as u32) else {
        return VideoMeta::default();
    };
    if width == 0 || height == 0 {
        return VideoMeta::default();
    }
    let rotation_deg = extract_rotation_deg(stream);
    let fps = stream
        .get("avg_frame_rate")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty() && s.trim() != "0/0" && s.trim() != "0")
        .or_else(|| stream.get("r_frame_rate").and_then(|v| v.as_str()))
        .map(parse_fps)
        .unwrap_or(DEFAULT_VIDEO_FPS);
    let duration_secs = root
        .get("format")
        .and_then(|f| f.get("duration"))
        .and_then(parse_json_number)
        .or_else(|| stream.get("duration").and_then(parse_json_number))
        .filter(|d| d.is_finite() && *d > 0.0);
    VideoMeta {
        width,
        height,
        rotation_deg,
        fps,
        duration_secs,
    }
}

pub fn format_video_time(secs: f64) -> String {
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

/// Clamp a requested seek timestamp into `[0.0, duration_secs]` (or `[0.0, +inf)` if
/// duration is unknown / non-positive). Non-finite and negative inputs clamp to `0.0`.
pub(crate) fn clamp_seek_secs(target_secs: f64, duration_secs: Option<f64>) -> f64 {
    if !target_secs.is_finite() || target_secs <= 0.0 {
        return 0.0;
    }
    match duration_secs.filter(|d| d.is_finite() && *d > 0.0) {
        Some(dur) => target_secs.clamp(0.0, dur),
        None => target_secs,
    }
}

/// Convert a normalized scrub fraction (`0.0..=1.0`) into clamped seconds.
pub(crate) fn fraction_to_secs(frac: f32, duration_secs: Option<f64>) -> f64 {
    if !frac.is_finite() {
        return 0.0;
    }
    let clamped = f64::from(frac.clamp(0.0, 1.0));
    match duration_secs.filter(|d| d.is_finite() && *d > 0.0) {
        Some(dur) => (dur * clamped).clamp(0.0, dur),
        None => 0.0,
    }
}

/// Keep the `-ss` input timestamp slightly before exact EOF when seeking to the end of a
/// known-duration video so `ffmpeg` still decodes a valid final frame instead of immediate EOF.
fn decode_start_secs(target_secs: f64, duration_secs: Option<f64>) -> f64 {
    let clamped = clamp_seek_secs(target_secs, duration_secs);
    match duration_secs.filter(|d| d.is_finite() && *d > 0.1) {
        Some(dur) => clamped.min((dur - 0.05).max(0.0)),
        None => clamped,
    }
}

struct FrameSlot {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    frame_seq: u64,
    elapsed_secs: f64,
    preview_done: bool,
    finished: bool,
}

struct SharedSync {
    slot: Mutex<FrameSlot>,
    paused: Mutex<bool>,
    pause_cv: Condvar,
    child: Mutex<Option<Child>>,
    stop: AtomicBool,
}

struct ActivePlayback {
    name: String,
    path: PathBuf,
    meta: VideoMeta,
    duration_secs: Option<f64>,
    sync: Arc<SharedSync>,
    worker: Option<JoinHandle<()>>,
    audio: Option<CompanionAudio>,
    image: Option<(ImageId, u32, u32)>,
    uploaded_seq: u64,
    elapsed_secs: f64,
    paused: bool,
    finished: bool,
    /// True when the active worker only decoded a single paused preview frame (or ended at EOF),
    /// so resuming playback must spawn a continuous decoder starting from `elapsed_secs`.
    needs_respawn_on_resume: bool,
}

impl ActivePlayback {
    fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
        if let Ok(mut guard) = self.sync.paused.lock() {
            *guard = paused;
        }
        self.sync.pause_cv.notify_all();
        if let Some(audio) = self.audio.as_mut() {
            audio.set_paused(paused, self.elapsed_secs);
        }
    }

    fn stop_worker(&mut self) {
        self.sync.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.sync.paused.lock() {
            *guard = false;
        }
        self.sync.pause_cv.notify_all();
        if let Ok(mut guard) = self.sync.child.lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
            }
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Snapshot of the currently active inline video for rendering.
pub struct ActiveVideoFrame<'a> {
    pub name: &'a str,
    pub image: ImageId,
    pub paused: bool,
    pub elapsed_secs: f64,
    pub duration_secs: Option<f64>,
}

/// Manages single-active inline video playback in `enclave-glass-gui`.
#[derive(Default)]
pub struct InlineVideoPlayer {
    active: Option<ActivePlayback>,
    meta_cache: HashMap<PathBuf, VideoMeta>,
    waker: Option<Waker>,
    activity: WindowActivity,
    #[cfg(test)]
    pub(crate) suppress_audio: bool,
}

impl InlineVideoPlayer {
    pub fn set_activity(&mut self, activity: WindowActivity) {
        self.activity = activity;
    }

    /// Pause the active video, if it plays.
    pub fn pause(&mut self) {
        if let Some(active) = self.active.as_mut().filter(|a| !a.paused) {
            active.set_paused(true);
        }
    }

    pub fn set_waker(&mut self, waker: Option<Waker>) {
        self.waker = waker;
    }

    /// Whether any inline video is currently active (playing, paused, or at EOF).
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Whether an inline video is actively playing right now.
    #[cfg(test)]
    pub fn is_playing(&self) -> bool {
        self.active.as_ref().is_some_and(|a| !a.paused && !a.finished)
    }

    /// Name of the video currently active (playing or paused), if any.
    pub fn active_name(&self) -> Option<&str> {
        self.active.as_ref().map(|a| a.name.as_str())
    }

    fn meta_for(&mut self, path: &Path) -> VideoMeta {
        self.meta_cache
            .entry(path.to_path_buf())
            .or_insert_with(|| probe_video_meta(path))
            .clone()
    }

    fn spawn_audio(&self, path: &Path, start_secs: f64) -> Option<CompanionAudio> {
        #[cfg(test)]
        if self.suppress_audio {
            return None;
        }
        if start_secs > 0.0 {
            CompanionAudio::spawn_at(path, start_secs)
        } else {
            CompanionAudio::spawn(path)
        }
    }

    fn wake(&self) {
        if let Some(w) = &self.waker {
            w.wake();
        }
    }

    /// Start playing `name` inline, or toggle pause/resume if `name` is already active.
    /// Resuming after a paused seek continues from the seeked position; resuming after EOF
    /// restarts cleanly from `0.0`.
    pub fn toggle_play_pause(&mut self, name: &str, path: &Path, ctx: Option<&mut Context>) {
        let same_video = self.active.as_ref().is_some_and(|a| a.name == name);
        if same_video {
            let (was_paused, was_finished, needs_respawn, elapsed, dur) = match self.active.as_ref() {
                Some(a) => (
                    a.paused,
                    a.finished,
                    a.needs_respawn_on_resume,
                    a.elapsed_secs,
                    a.duration_secs,
                ),
                None => return,
            };
            if was_finished {
                self.respawn_active(0.0, false, ctx);
                return;
            }
            if was_paused && needs_respawn {
                let resume_at = if dur.is_some_and(|d| d > 0.1 && elapsed >= d - 0.05) {
                    0.0
                } else {
                    clamp_seek_secs(elapsed, dur)
                };
                self.respawn_active(resume_at, false, ctx);
                return;
            }
            if let Some(active) = self.active.as_mut() {
                let next_paused = !active.paused;
                active.set_paused(next_paused);
                if !next_paused {
                    if let Some(ctx) = ctx {
                        ctx.request_repaint();
                    }
                    self.wake();
                }
            }
            return;
        }
        self.stop(ctx);
        self.start_at(name, path, 0.0, false);
    }

    /// Seek `name` to `target_secs` (clamped to `[0.0, duration_secs]`).
    ///
    /// - If currently playing: continues playing from `target_secs` with companion audio in sync.
    /// - If currently paused, finished, or never started: decodes & displays the single frame at
    ///   `target_secs` without starting audio, preserving `elapsed_secs = target_secs` for Play.
    /// - Reuses the existing GPU `ImageId` slot (zero black flicker).
    pub fn seek_to(
        &mut self,
        name: &str,
        path: &Path,
        target_secs: f64,
        mut ctx: Option<&mut Context>,
    ) {
        let same_video = self.active.as_ref().is_some_and(|a| a.name == name);
        if same_video {
            let (was_playing, dur) = match self.active.as_ref() {
                Some(a) => (!a.paused && !a.finished, a.duration_secs),
                None => return,
            };
            let target = clamp_seek_secs(target_secs, dur);
            self.respawn_active(target, !was_playing, ctx);
            return;
        }
        self.stop(ctx.as_deref_mut());
        let meta = self.meta_for(path);
        let target = clamp_seek_secs(target_secs, meta.duration_secs);
        self.start_with_meta(name, path, meta, target, true);
        if let Some(ctx) = ctx {
            ctx.request_repaint();
        }
        self.wake();
    }

    /// Seek the currently active video by `delta_secs` (e.g., `-5.0` or `+5.0`).
    /// Returns `true` if a seek was dispatched on an active video.
    pub fn seek_relative(&mut self, delta_secs: f64, ctx: Option<&mut Context>) -> bool {
        if !delta_secs.is_finite() {
            return false;
        }
        let Some((name, path, current, dur)) = self
            .active
            .as_ref()
            .map(|a| (a.name.clone(), a.path.clone(), a.elapsed_secs, a.duration_secs))
        else {
            return false;
        };
        let target = clamp_seek_secs(current + delta_secs, dur);
        self.seek_to(&name, &path, target, ctx);
        true
    }

    /// Seek `name` to fractional position `frac` (`0.0..=1.0`).
    pub fn seek_fraction(
        &mut self,
        name: &str,
        path: &Path,
        frac: f32,
        ctx: Option<&mut Context>,
    ) {
        let duration_secs = self
            .active
            .as_ref()
            .filter(|a| a.name == name)
            .and_then(|a| a.duration_secs)
            .or_else(|| self.meta_for(path).duration_secs);
        let target = fraction_to_secs(frac, duration_secs);
        self.seek_to(name, path, target, ctx);
    }

    fn respawn_active(&mut self, target_secs: f64, paused: bool, ctx: Option<&mut Context>) {
        let waker = self.waker.clone();
        let Some((path, meta, target)) = self.active.as_ref().map(|a| {
            (
                a.path.clone(),
                a.meta.clone(),
                clamp_seek_secs(target_secs, a.duration_secs),
            )
        }) else {
            return;
        };
        let spawned_audio = if paused {
            None
        } else {
            let needs_new = self
                .active
                .as_ref()
                .is_none_or(|a| a.audio.is_none());
            if needs_new {
                self.spawn_audio(&path, target)
            } else {
                None
            }
        };

        let Some(active) = self.active.as_mut() else {
            return;
        };
        active.stop_worker();
        let Some((sync, worker)) = spawn_decoder_worker(&path, &meta, target, paused, waker) else {
            if let Some(mut a) = spawned_audio {
                a.terminate();
            }
            return;
        };
        active.sync = sync;
        active.worker = Some(worker);
        active.uploaded_seq = 0;
        active.elapsed_secs = target;
        active.paused = paused;
        active.finished = false;
        active.needs_respawn_on_resume = paused;

        if paused {
            if let Some(mut audio) = active.audio.take() {
                audio.terminate();
            }
        } else if let Some(audio) = active.audio.as_mut() {
            audio.set_paused(false, target);
            audio.seek(target);
        } else {
            active.audio = spawned_audio;
        }

        if let Some(ctx) = ctx {
            ctx.request_repaint();
        }
        self.wake();
    }

    fn start_at(&mut self, name: &str, path: &Path, start_secs: f64, paused: bool) {
        let meta = self.meta_for(path);
        self.start_with_meta(name, path, meta, start_secs, paused);
    }

    fn start_with_meta(
        &mut self,
        name: &str,
        path: &Path,
        meta: VideoMeta,
        start_secs: f64,
        paused: bool,
    ) {
        let target = clamp_seek_secs(start_secs, meta.duration_secs);
        let mut audio = if paused {
            None
        } else {
            self.spawn_audio(path, target)
        };
        let Some((sync, worker)) =
            spawn_decoder_worker(path, &meta, target, paused, self.waker.clone())
        else {
            if let Some(a) = audio.as_mut() {
                a.terminate();
            }
            return;
        };
        self.active = Some(ActivePlayback {
            name: name.to_owned(),
            path: path.to_path_buf(),
            duration_secs: meta.duration_secs,
            meta,
            sync,
            worker: Some(worker),
            audio,
            image: None,
            uploaded_seq: 0,
            elapsed_secs: target,
            paused,
            finished: false,
            needs_respawn_on_resume: paused,
        });
    }

    /// Upload the latest decoded RGBA frame into the streaming GPU texture.
    pub fn poll_frame(&mut self, ctx: &mut Context) -> Option<ActiveVideoFrame<'_>> {
        let mut stop_failed = false;
        if let Some(active) = self.active.as_mut() {
            let mut next_frame: Option<(u32, u32, Vec<u8>, u64, f64)> = None;
            let mut finished = false;
            let mut preview_done = false;
            if let Ok(mut slot) = active.sync.slot.lock() {
                finished = slot.finished;
                preview_done = slot.preview_done;
                if slot.frame_seq != active.uploaded_seq && !slot.rgba.is_empty() {
                    let expected = (slot.width as usize)
                        .saturating_mul(slot.height as usize)
                        .saturating_mul(4);
                    if slot.rgba.len() == expected {
                        next_frame = Some((
                            slot.width,
                            slot.height,
                            std::mem::take(&mut slot.rgba),
                            slot.frame_seq,
                            slot.elapsed_secs,
                        ));
                    }
                }
            }
            if let Some((w, h, rgba, seq, elapsed)) = next_frame {
                active.uploaded_seq = seq;
                active.elapsed_secs = elapsed;
                match active.image {
                    Some((id, ew, eh)) if ew == w && eh == h => {
                        ctx.update_image(id, w, h, &rgba);
                    }
                    Some((old, _, _)) => {
                        ctx.remove_image(old);
                        let id = ctx.add_streaming_image(w, h, &rgba);
                        active.image = Some((id, w, h));
                    }
                    None => {
                        let id = ctx.add_streaming_image(w, h, &rgba);
                        active.image = Some((id, w, h));
                    }
                }
            }
            if preview_done {
                if let Some(handle) = active.worker.take() {
                    let _ = handle.join();
                }
                if active.image.is_none() {
                    stop_failed = true;
                }
            } else if finished {
                if active.image.is_none() {
                    stop_failed = true;
                } else {
                    if let Some(handle) = active.worker.take() {
                        let _ = handle.join();
                    }
                    if let Some(mut audio) = active.audio.take() {
                        audio.terminate();
                    }
                    active.paused = true;
                    active.finished = true;
                    active.needs_respawn_on_resume = true;
                    if let Some(dur) = active.duration_secs {
                        active.elapsed_secs = dur;
                    }
                }
            } else {
                if let Some(audio) = active.audio.as_mut() {
                    audio.poll(active.elapsed_secs);
                }
                if !active.paused {
                    // The decoder wakes the window for every picture. This only keeps the sound in step.
                    if let Some(wait) = redraw_wait(self.activity, SYNC_FALLBACK) {
                        ctx.request_repaint_after(wait);
                    }
                } else if active.worker.is_some() && self.waker.is_none() {
                    ctx.request_repaint_after(Duration::from_millis(16));
                }
            }
        }
        if stop_failed {
            self.stop(Some(ctx));
            return None;
        }
        let active = self.active.as_ref()?;
        let (image, _, _) = active.image?;
        Some(ActiveVideoFrame {
            name: active.name.as_str(),
            image,
            paused: active.paused,
            elapsed_secs: active.elapsed_secs,
            duration_secs: active.duration_secs,
        })
    }

    /// Stop playback cleanly, reap child processes, and free the streaming GPU texture.
    pub fn stop(&mut self, ctx: Option<&mut Context>) {
        let Some(mut active) = self.active.take() else {
            return;
        };
        active.stop_worker();
        if let Some(mut audio) = active.audio.take() {
            audio.terminate();
        }
        if let (Some(ctx), Some((id, _, _))) = (ctx, active.image.take()) {
            ctx.remove_image(id);
        }
    }
}

impl Drop for InlineVideoPlayer {
    fn drop(&mut self) {
        self.stop(None);
    }
}

fn spawn_decoder_worker(
    path: &Path,
    meta: &VideoMeta,
    target_secs: f64,
    single_frame: bool,
    waker: Option<Waker>,
) -> Option<(Arc<SharedSync>, JoinHandle<()>)> {
    let (target_w, target_h) = meta.target_dims();
    let fps = meta.fps;
    let frame_bytes = (target_w as usize).saturating_mul(target_h as usize).saturating_mul(4);
    if frame_bytes == 0 || frame_bytes > 16 * 1024 * 1024 {
        return None;
    }
    let clamped_target = clamp_seek_secs(target_secs, meta.duration_secs);
    let decode_start = decode_start_secs(clamped_target, meta.duration_secs);
    let sync = Arc::new(SharedSync {
        slot: Mutex::new(FrameSlot {
            width: target_w,
            height: target_h,
            rgba: Vec::new(),
            frame_seq: 0,
            elapsed_secs: clamped_target,
            preview_done: false,
            finished: false,
        }),
        paused: Mutex::new(false),
        pause_cv: Condvar::new(),
        child: Mutex::new(None),
        stop: AtomicBool::new(false),
    });

    let path_owned = path.to_path_buf();
    let sync_worker = Arc::clone(&sync);
    let duration_secs = meta.duration_secs;
    let worker = thread::Builder::new()
        .name("enclave-video-dec".into())
        .spawn(move || {
            run_ffmpeg_decoder(
                &path_owned,
                target_w,
                target_h,
                fps,
                decode_start,
                clamped_target,
                duration_secs,
                single_frame,
                &sync_worker,
                waker,
            );
        })
        .ok()?;
    Some((sync, worker))
}

#[allow(clippy::too_many_arguments)]
fn run_ffmpeg_decoder(
    path: &Path,
    width: u32,
    height: u32,
    fps: f64,
    decode_start: f64,
    base_secs: f64,
    duration_secs: Option<f64>,
    single_frame: bool,
    sync: &SharedSync,
    waker: Option<Waker>,
) {
    let cmd_res = if single_frame {
        media_sandbox::ffmpeg_video_single_frame_command_at(path, width, height, decode_start)
    } else if decode_start > 0.0 {
        media_sandbox::ffmpeg_video_decode_command_at(path, width, height, decode_start)
    } else {
        media_sandbox::ffmpeg_video_decode_command(path, width, height)
    };
    let Ok(mut cmd) = cmd_res else {
        mark_decoder_done(sync, single_frame, waker.as_ref());
        return;
    };
    let Ok(mut child) = cmd.spawn() else {
        mark_decoder_done(sync, single_frame, waker.as_ref());
        return;
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        mark_decoder_done(sync, single_frame, waker.as_ref());
        return;
    };

    if let Ok(mut guard) = sync.child.lock() {
        if sync.stop.load(Ordering::SeqCst) {
            drop(guard);
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        *guard = Some(child);
    } else {
        let _ = child.kill();
        let _ = child.wait();
        return;
    }

    let frame_bytes = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    let mut reader = BufReader::with_capacity(frame_bytes.min(512 * 1024), stdout);
    let mut buf = vec![0u8; frame_bytes];
    let frame_dur = Duration::from_secs_f64(1.0 / fps.max(1.0));
    let mut frame_idx: u64 = 0;
    let mut start = Instant::now();

    loop {
        if sync.stop.load(Ordering::Relaxed) {
            break;
        }
        // Wait while paused without drifting playback timing.
        if !single_frame {
            if let Ok(mut paused) = sync.paused.lock() {
                if *paused && !sync.stop.load(Ordering::Relaxed) {
                    let pause_started = Instant::now();
                    while *paused && !sync.stop.load(Ordering::Relaxed) {
                        paused = match sync.pause_cv.wait(paused) {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                    }
                    start += pause_started.elapsed();
                }
            }
        }
        if sync.stop.load(Ordering::Relaxed) {
            break;
        }
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        frame_idx += 1;
        if !single_frame && frame_idx > 1 {
            let target_time = start + frame_dur.mul_f64((frame_idx - 1) as f64);
            let now = Instant::now();
            if target_time > now {
                let sleep_for = target_time.saturating_duration_since(now);
                let step = Duration::from_millis(12);
                let mut left = sleep_for;
                while left > Duration::ZERO && !sync.stop.load(Ordering::Relaxed) {
                    let chunk = left.min(step);
                    thread::sleep(chunk);
                    left = left.saturating_sub(chunk);
                }
            }
        }
        if sync.stop.load(Ordering::Relaxed) {
            break;
        }
        let elapsed = if single_frame {
            base_secs
        } else {
            clamp_seek_secs(
                base_secs + (frame_idx - 1) as f64 / fps.max(1.0),
                duration_secs,
            )
        };
        if let Ok(mut slot) = sync.slot.lock() {
            slot.rgba = buf.clone();
            slot.frame_seq = frame_idx;
            slot.elapsed_secs = elapsed;
            if single_frame {
                slot.preview_done = true;
            }
        }
        if let Some(w) = &waker {
            w.wake();
        }
        if single_frame {
            break;
        }
    }

    drop(reader);
    if let Ok(mut guard) = sync.child.lock() {
        if let Some(mut c) = guard.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    if !sync.stop.load(Ordering::Relaxed) {
        mark_decoder_done(sync, single_frame, waker.as_ref());
    }
}

fn mark_decoder_done(sync: &SharedSync, single_frame: bool, waker: Option<&Waker>) {
    if let Ok(mut slot) = sync.slot.lock() {
        if single_frame {
            slot.preview_done = true;
        } else {
            slot.finished = true;
        }
    }
    if let Some(w) = waker {
        w.wake();
    }
}

/// Safe disposition for double-clicking an attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalOpenAction {
    /// Content-sniffed magic bytes match an allowlisted image/audio/video format
    /// AND the file extension agrees with the sniffed format.
    OpenMediaFile(PathBuf),
    /// Non-allowlisted, mismatched, or failed-decode file: reveal the containing
    /// folder instead of invoking arbitrary desktop handlers on the file.
    ShowInFolder(PathBuf),
    /// Path cannot be resolved safely at all.
    Refused,
}

/// Decide whether `path` may be opened directly with `xdg-open` or must fall back
/// to revealing its containing folder.
pub fn classify_external_open(path: &Path) -> ExternalOpenAction {
    if media_sandbox::is_safe_for_xdg_open(path) {
        if let Ok(canon) = fs::canonicalize(path) {
            return ExternalOpenAction::OpenMediaFile(canon);
        }
    }
    if let Some(parent) = path.parent() {
        if let Ok(canon_dir) = fs::canonicalize(parent) {
            if canon_dir.is_dir() {
                return ExternalOpenAction::ShowInFolder(canon_dir);
            }
        }
    }
    ExternalOpenAction::Refused
}

/// Open the containing folder of an untrusted or failed-decode attachment via `xdg-open`
/// instead of executing an arbitrary desktop handler on the file itself.
pub fn show_in_folder(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(canon_dir) = fs::canonicalize(parent) else {
        return;
    };
    if !canon_dir.is_dir() {
        return;
    }
    let _ = Command::new("xdg-open")
        .arg(&canon_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Launch a validated video file in sandboxed `mpv` (falling back to safe `open_file_externally`).
pub fn open_video_externally(path: &Path) {
    if let Ok(mut cmd) = media_sandbox::external_mpv_video_command(path) {
        if cmd.spawn().is_ok() {
            return;
        }
    }
    open_file_externally(path);
}

/// Open an attachment via `xdg-open` ONLY when its content-sniffed magic bytes match
/// an allowlisted safe image/audio/video format AND its extension matches; otherwise
/// open its containing folder ("Show in folder") so untrusted files never trigger
/// arbitrary desktop handlers (`.html`, `.desktop`, `.pdf`, `.sh`, etc.).
pub fn open_file_externally(path: &Path) {
    match classify_external_open(path) {
        ExternalOpenAction::OpenMediaFile(safe_path) => {
            let _ = Command::new("xdg-open")
                .arg(&safe_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        ExternalOpenAction::ShowInFolder(dir) => {
            log::warn!(
                "refusing direct xdg-open on non-allowlisted or mismatched attachment; revealing folder instead"
            );
            let _ = Command::new("xdg-open")
                .arg(&dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        ExternalOpenAction::Refused => {
            log::warn!("refusing xdg-open on unresolvable attachment path");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_dims_respects_rotation_and_even_bounds() {
        assert_eq!(compute_target_dims(1920, 1080, 0), (760, 428));
        assert_eq!(compute_target_dims(1920, 1080, 90), (428, 760));
        assert_eq!(compute_target_dims(481, 321, 0), (480, 320));
    }

    #[test]
    fn format_time_handles_minutes_and_hours() {
        assert_eq!(format_video_time(0.0), "0:00");
        assert_eq!(format_video_time(65.4), "1:05");
        assert_eq!(format_video_time(3661.0), "1:01:01");
    }

    #[test]
    fn seek_clamping_and_fraction_math_handle_edge_cases() {
        // Known positive duration
        assert_eq!(clamp_seek_secs(-5.0, Some(30.0)), 0.0);
        assert_eq!(clamp_seek_secs(f64::NAN, Some(30.0)), 0.0);
        assert_eq!(clamp_seek_secs(f64::INFINITY, Some(30.0)), 0.0);
        assert_eq!(clamp_seek_secs(f64::NEG_INFINITY, Some(30.0)), 0.0);
        assert_eq!(clamp_seek_secs(12.5, Some(30.0)), 12.5);
        assert_eq!(clamp_seek_secs(99.0, Some(30.0)), 30.0);

        // Unknown / zero / invalid duration
        assert_eq!(clamp_seek_secs(-1.0, None), 0.0);
        assert_eq!(clamp_seek_secs(14.0, None), 14.0);
        assert_eq!(clamp_seek_secs(14.0, Some(0.0)), 14.0);
        assert_eq!(clamp_seek_secs(14.0, Some(-2.0)), 14.0);

        // Fraction math
        assert_eq!(fraction_to_secs(-0.5, Some(40.0)), 0.0);
        assert_eq!(fraction_to_secs(0.0, Some(40.0)), 0.0);
        assert!((fraction_to_secs(0.25, Some(40.0)) - 10.0).abs() < 1e-6);
        assert_eq!(fraction_to_secs(1.0, Some(40.0)), 40.0);
        assert_eq!(fraction_to_secs(2.0, Some(40.0)), 40.0);
        assert_eq!(fraction_to_secs(f32::NAN, Some(40.0)), 0.0);
        assert_eq!(fraction_to_secs(0.5, None), 0.0);
        assert_eq!(fraction_to_secs(0.5, Some(0.0)), 0.0);

        // Decode start keeps slightly before EOF on known durations so final frame decodes
        assert!((decode_start_secs(30.0, Some(30.0)) - 29.95).abs() < 1e-6);
        assert_eq!(decode_start_secs(10.0, Some(30.0)), 10.0);
    }

    #[test]
    fn paused_seek_retains_state_resumes_from_seeked_pos_and_reuses_gpu_image() {
        use crate::gpu_test::GpuTest;
        use rust_glass::prelude::{App, FrameInfo};

        if media_sandbox::find_bwrap().is_none() || media_sandbox::find_host_binary("ffmpeg").is_none()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("enclave-video-seek-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let mp4 = dir.join("two_tone.mp4");
        // First 1.5s red, next 1.5s blue (total 3.0s @ 10fps).
        let gen = Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=red:s=64x64:d=1.5",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:s=64x64:d=1.5",
                "-filter_complex",
                "[0:v][1:v]concat=n=2:v=1:a=0[v]",
                "-map",
                "[v]",
                "-r",
                "10",
                "-c:v",
                "mpeg4",
            ])
            .arg(&mp4)
            .status()
            .expect("gen mp4");
        assert!(gen.success());

        struct PollApp {
            player: InlineVideoPlayer,
            last_image: Option<ImageId>,
            last_elapsed: f64,
            last_paused: bool,
        }
        impl App for PollApp {
            fn update(&mut self, ctx: &mut Context, _info: &FrameInfo) {
                if let Some(frame) = self.player.poll_frame(ctx) {
                    self.last_image = Some(frame.image);
                    self.last_elapsed = frame.elapsed_secs;
                    self.last_paused = frame.paused;
                }
            }
        }

        let mut player = InlineVideoPlayer::default();
        player.suppress_audio = true;
        // Inactive seek_relative is a clean no-op.
        assert!(!player.seek_relative(5.0, None));

        // 1. Seek while never started: decodes single paused preview frame at 2.2s without audio.
        player.seek_to("two_tone.mp4", &mp4, 2.2, None);
        assert!(player.is_active());
        assert!(!player.is_playing());
        assert!(player.active.as_ref().expect("active").audio.is_none());
        assert!((player.active.as_ref().expect("active").elapsed_secs - 2.2).abs() < 0.05);

        let mut headless = GpuTest::new(128, 128, 1.0);
        let mut app = PollApp {
            player,
            last_image: None,
            last_elapsed: 0.0,
            last_paused: false,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.last_image.is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
            headless.step(&mut app, 1.0 / 60.0, &[]);
        }
        let first_image = app.last_image.expect("preview frame uploaded");
        assert!(app.last_paused, "seek on idle video must stay paused");
        assert!((app.last_elapsed - 2.2).abs() < 0.05);

        // Wait until preview worker finishes & is reaped.
        let reap_deadline = Instant::now() + Duration::from_secs(3);
        while app.player.active.as_ref().is_some_and(|a| a.worker.is_some())
            && Instant::now() < reap_deadline
        {
            thread::sleep(Duration::from_millis(10));
            headless.step(&mut app, 1.0 / 60.0, &[]);
        }
        assert!(app.player.active.as_ref().expect("active").worker.is_none());

        // 2. Relative seek while paused (-1.7s -> ~0.5s) reuses the exact same GPU ImageId.
        assert!(app.player.seek_relative(-1.7, Some(&mut headless.ctx)));
        assert!(!app.player.is_playing());
        assert!((app.player.active.as_ref().expect("active").elapsed_secs - 0.5).abs() < 0.05);
        let seek_deadline = Instant::now() + Duration::from_secs(5);
        while app.player.active.as_ref().is_some_and(|a| a.uploaded_seq == 0)
            && Instant::now() < seek_deadline
        {
            thread::sleep(Duration::from_millis(15));
            headless.step(&mut app, 1.0 / 60.0, &[]);
        }
        assert_eq!(app.last_image, Some(first_image), "seeking must reuse GPU ImageId");
        assert!((app.last_elapsed - 0.5).abs() < 0.05);

        // 3. Fraction seek (0.75 of 3.0s -> ~2.25s) while paused, then Play resumes from ~2.25s!
        app.player
            .seek_fraction("two_tone.mp4", &mp4, 0.75, Some(&mut headless.ctx));
        let expected_pos = app.player.active.as_ref().expect("active").elapsed_secs;
        assert!(
            expected_pos > 2.0 && expected_pos < 2.5,
            "expected ~2.25s, got {expected_pos}"
        );

        app.player
            .toggle_play_pause("two_tone.mp4", &mp4, Some(&mut headless.ctx));
        assert!(app.player.is_playing(), "Play after paused seek must start playing");
        let resumed_pos = app.player.active.as_ref().expect("active").elapsed_secs;
        assert!(
            (resumed_pos - expected_pos).abs() < 0.15,
            "resuming must start from seeked position {expected_pos}, not 0.0 (got {resumed_pos})"
        );
        // Same GPU ImageId preserved across resume too.
        assert_eq!(
            app.player.active.as_ref().and_then(|a| a.image).map(|(id, _, _)| id),
            Some(first_image)
        );

        // 4. Simulated EOF: toggle_play_pause restarts from 0.0.
        if let Some(active) = app.player.active.as_mut() {
            active.stop_worker();
            active.paused = true;
            active.finished = true;
            active.needs_respawn_on_resume = true;
            active.elapsed_secs = active.duration_secs.unwrap_or(3.0);
        }
        app.player
            .toggle_play_pause("two_tone.mp4", &mp4, Some(&mut headless.ctx));
        assert!(app.player.is_playing());
        assert!(
            app.player.active.as_ref().expect("active").elapsed_secs < 0.05,
            "Play after EOF must restart from 0.0"
        );

        app.player.stop(Some(&mut headless.ctx));
        assert!(!app.player.is_active());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdg_open_refuses_html_desktop_pdf_sh_and_mismatches_and_falls_back_to_folder() {
        let dir = std::env::temp_dir().join(format!("enclave-xdg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let canon_dir = fs::canonicalize(&dir).expect("canon dir");

        let html = dir.join("spoof.html");
        fs::write(&html, b"<!DOCTYPE html><script>alert(1)</script>").expect("write");
        assert_eq!(
            classify_external_open(&html),
            ExternalOpenAction::ShowInFolder(canon_dir.clone())
        );

        let html_with_jpg_magic = dir.join("polyglot.html");
        fs::write(&html_with_jpg_magic, [0xFF, 0xD8, 0xFF, 0xE0]).expect("write");
        assert_eq!(
            classify_external_open(&html_with_jpg_magic),
            ExternalOpenAction::ShowInFolder(canon_dir.clone())
        );

        let desktop = dir.join("launcher.desktop");
        fs::write(&desktop, b"[Desktop Entry]\nType=Application\nExec=sh\n").expect("write");
        assert_eq!(
            classify_external_open(&desktop),
            ExternalOpenAction::ShowInFolder(canon_dir.clone())
        );

        let pdf = dir.join("report.pdf");
        fs::write(&pdf, b"%PDF-1.7\n").expect("write");
        assert_eq!(
            classify_external_open(&pdf),
            ExternalOpenAction::ShowInFolder(canon_dir.clone())
        );

        let script = dir.join("exploit.sh");
        fs::write(&script, b"#!/bin/sh\nid\n").expect("write");
        assert_eq!(
            classify_external_open(&script),
            ExternalOpenAction::ShowInFolder(canon_dir.clone())
        );

        let valid_png = dir.join("photo.png");
        fs::write(
            &valid_png,
            [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00],
        )
        .expect("write");
        assert_eq!(
            classify_external_open(&valid_png),
            ExternalOpenAction::OpenMediaFile(fs::canonicalize(&valid_png).expect("canon"))
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
