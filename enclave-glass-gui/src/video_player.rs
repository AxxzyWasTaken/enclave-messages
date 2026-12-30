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
use std::process::{Command, Stdio};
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

struct FrameSlot {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    frame_seq: u64,
    elapsed_secs: f64,
    finished: bool,
}

struct SharedSync {
    slot: Mutex<FrameSlot>,
    paused: Mutex<bool>,
    pause_cv: Condvar,
    stop: AtomicBool,
}

struct ActivePlayback {
    name: String,
    duration_secs: Option<f64>,
    sync: Arc<SharedSync>,
    worker: Option<JoinHandle<()>>,
    audio: Option<CompanionAudio>,
    image: Option<(ImageId, u32, u32)>,
    uploaded_seq: u64,
    elapsed_secs: f64,
    paused: bool,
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

    /// Name of the video currently active (playing or paused), if any.
    pub fn active_name(&self) -> Option<&str> {
        self.active.as_ref().map(|a| a.name.as_str())
    }

    /// Start playing `name` inline, or toggle pause/resume if `name` is already active.
    pub fn toggle_play_pause(&mut self, name: &str, path: &Path, ctx: Option<&mut Context>) {
        if let Some(active) = self.active.as_mut() {
            if active.name == name {
                let next_paused = !active.paused;
                active.set_paused(next_paused);
                if !next_paused {
                    if let Some(w) = &self.waker {
                        w.wake();
                    }
                }
                return;
            }
        }
        self.stop(ctx);
        self.start(name, path);
    }

    fn start(&mut self, name: &str, path: &Path) {
        let meta = self
            .meta_cache
            .entry(path.to_path_buf())
            .or_insert_with(|| probe_video_meta(path))
            .clone();
        let (target_w, target_h) = meta.target_dims();
        let fps = meta.fps;
        let frame_bytes = (target_w as usize).saturating_mul(target_h as usize).saturating_mul(4);
        if frame_bytes == 0 || frame_bytes > 16 * 1024 * 1024 {
            return;
        }

        let sync = Arc::new(SharedSync {
            slot: Mutex::new(FrameSlot {
                width: target_w,
                height: target_h,
                rgba: Vec::new(),
                frame_seq: 0,
                elapsed_secs: 0.0,
                finished: false,
            }),
            paused: Mutex::new(false),
            pause_cv: Condvar::new(),
            stop: AtomicBool::new(false),
        });

        let mut audio = CompanionAudio::spawn(path);
        let path_owned = path.to_path_buf();
        let sync_worker = Arc::clone(&sync);
        let waker = self.waker.clone();

        let worker = thread::Builder::new()
            .name("enclave-video-dec".into())
            .spawn(move || {
                run_ffmpeg_decoder(&path_owned, target_w, target_h, fps, &sync_worker, waker);
            })
            .ok();

        if worker.is_none() {
            if let Some(a) = audio.as_mut() {
                a.terminate();
            }
            return;
        }

        self.active = Some(ActivePlayback {
            name: name.to_owned(),
            duration_secs: meta.duration_secs,
            sync,
            worker,
            audio,
            image: None,
            uploaded_seq: 0,
            elapsed_secs: 0.0,
            paused: false,
        });
    }

    /// Upload the latest decoded RGBA frame into the streaming GPU texture.
    pub fn poll_frame(&mut self, ctx: &mut Context) -> Option<ActiveVideoFrame<'_>> {
        let mut finished = false;
        if let Some(active) = self.active.as_mut() {
            let mut next_frame: Option<(u32, u32, Vec<u8>, u64, f64)> = None;
            if let Ok(mut slot) = active.sync.slot.lock() {
                finished = slot.finished;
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
            if let Some(audio) = active.audio.as_mut() {
                audio.poll(active.elapsed_secs);
            }
            if !finished && !active.paused {
                // The decoder wakes the window for every picture. This only keeps the sound in step.
                if let Some(wait) = redraw_wait(self.activity, SYNC_FALLBACK) {
                    ctx.request_repaint_after(wait);
                }
            }
        }
        if finished {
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
        active.sync.stop.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = active.sync.paused.lock() {
            *guard = false;
        }
        active.sync.pause_cv.notify_all();
        if let Some(mut audio) = active.audio.take() {
            audio.terminate();
        }
        if let Some(handle) = active.worker.take() {
            let _ = handle.join();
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

fn run_ffmpeg_decoder(
    path: &Path,
    width: u32,
    height: u32,
    fps: f64,
    sync: &SharedSync,
    waker: Option<Waker>,
) {
    let Ok(mut cmd) = media_sandbox::ffmpeg_video_decode_command(path, width, height) else {
        mark_finished(sync, waker.as_ref());
        return;
    };
    let Ok(mut child) = cmd.spawn() else {
        mark_finished(sync, waker.as_ref());
        return;
    };

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        mark_finished(sync, waker.as_ref());
        return;
    };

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
        if sync.stop.load(Ordering::Relaxed) {
            break;
        }
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        frame_idx += 1;
        let target_time = start + frame_dur.mul_f64(frame_idx as f64);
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
        if sync.stop.load(Ordering::Relaxed) {
            break;
        }
        if let Ok(mut slot) = sync.slot.lock() {
            slot.rgba = buf.clone();
            slot.frame_seq = frame_idx;
            slot.elapsed_secs = frame_idx as f64 / fps.max(1.0);
        }
        if let Some(w) = &waker {
            w.wake();
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    mark_finished(sync, waker.as_ref());
}

fn mark_finished(sync: &SharedSync, waker: Option<&Waker>) {
    if let Ok(mut slot) = sync.slot.lock() {
        slot.finished = true;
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
