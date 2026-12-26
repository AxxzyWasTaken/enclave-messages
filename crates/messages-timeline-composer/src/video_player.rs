//! Native inline video playback for message bubble cards.
//!
//! Decodes frames on a dedicated background thread via `ffmpeg` into a single-slot
//! bounded RGBA buffer (`~1.2 MB` max in RAM), wall-clock paced against the video's
//! frame rate so playback stays lip-synced with a companion `mpv` (or `ffplay`
//! fallback) audio track.
//!
//! Strict lifecycle hygiene:
//! - Playback is strictly user-initiated on click (never on idle or during unit tests).
//! - [`InlineVideoState::poll_texture`] allocates one streaming GPU [`ImageId`] via
//!   `ctx.add_streaming_image` and updates it in-place with `ctx.update_image` (zero
//!   VRAM/mipmap churn), then frees it cleanly on stop/EOF (`ctx.remove_image`).
//! - Emits zero `request_repaint()` calls when paused, stopped, or finished (`0%` idle CPU/GPU).
//! - [`InlineVideoState::stop`] and [`Drop`] kill and reap both `ffmpeg` and audio child
//!   processes cleanly and join the decoder thread so zero orphan processes remain.

use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rust_glass::Waker;
use rust_glass::prelude::{Context, ImageId};

/// Maximum decoded long-edge pixel dimension for inline Retina playback (`<= 380 pt` card @ 2×).
pub const MAX_VIDEO_DECODE_EDGE: u32 = 760;
/// Fallback frame rate when `ffprobe` metadata is missing or invalid.
pub const DEFAULT_VIDEO_FPS: f64 = 30.0;
/// Minimum clamped inline playback frame rate.
const MIN_VIDEO_FPS: f64 = 15.0;
/// Maximum clamped inline playback frame rate.
const MAX_VIDEO_FPS: f64 = 60.0;
/// Window (in seconds) to ignore the trailing `clicked` release event right after `double_clicked`.
const DOUBLE_CLICK_SUPPRESS_WINDOW_S: f64 = 0.6;

/// Probed metadata for a local video attachment.
#[derive(Clone, Debug, PartialEq)]
pub struct VideoMeta {
    /// Encoded video stream width in pixels (before displaymatrix rotation).
    pub width: u32,
    /// Encoded video stream height in pixels (before displaymatrix rotation).
    pub height: u32,
    /// Display rotation in degrees from stream tags or side data (`0`, `90`, `-90`, `180`, `270`).
    pub rotation_deg: i32,
    /// Clamped frames per second (`15.0..=60.0`, default `30.0`).
    pub fps: f64,
    /// Total duration in seconds, if available and positive.
    pub duration_secs: Option<f64>,
}

impl Default for VideoMeta {
    fn default() -> Self {
        Self {
            width: MAX_VIDEO_DECODE_EDGE,
            height: 360,
            rotation_deg: 0,
            fps: DEFAULT_VIDEO_FPS,
            duration_secs: None,
        }
    }
}

impl VideoMeta {
    /// Compute the aspect-preserving, even-dimension Retina decode target `(width, height)`.
    pub fn target_dims(&self) -> (u32, u32) {
        compute_target_dims(self.width, self.height, self.rotation_deg)
    }
}

/// Compute aspect-preserving, even-dimension decode resolution capped to [`MAX_VIDEO_DECODE_EDGE`].
///
/// Accounts for `±90°` / `±270°` QuickTime displaymatrix rotation (which `ffmpeg` applies
/// automatically before `-vf scale=...`), never upscales videos already within the cap,
/// and guarantees both output dimensions are even and at least `2 px`.
pub fn compute_target_dims(width: u32, height: u32, rotation_deg: i32) -> (u32, u32) {
    if width == 0 || height == 0 {
        return (MAX_VIDEO_DECODE_EDGE, 360);
    }
    let norm_rot = rotation_deg.rem_euclid(180);
    let swap = (norm_rot - 90).abs() <= 1;
    let (dw, dh) = if swap { (height, width) } else { (width, height) };

    if dw <= MAX_VIDEO_DECODE_EDGE && dh <= MAX_VIDEO_DECODE_EDGE {
        let w = (dw & !1).max(2);
        let h = (dh & !1).max(2);
        return (w, h);
    }

    let scale = MAX_VIDEO_DECODE_EDGE as f64 / dw.max(dh) as f64;
    let round_even = |val: f64| -> u32 {
        (((val / 2.0).round() as u32).saturating_mul(2)).clamp(2, MAX_VIDEO_DECODE_EDGE)
    };
    (round_even(dw as f64 * scale), round_even(dh as f64 * scale))
}

/// Parse an `ffprobe` frame-rate string (fraction like `"30000/1001"` or float like `"24"`)
/// into a safe FPS value clamped to `15.0..=60.0` (falling back to `30.0`).
pub fn parse_fps(raw: &str) -> f64 {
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
        match trimmed.parse::<f64>() {
            Ok(v) => v,
            Err(_) => return DEFAULT_VIDEO_FPS,
        }
    };
    if !parsed.is_finite() || parsed <= 0.0 {
        return DEFAULT_VIDEO_FPS;
    }
    parsed.clamp(MIN_VIDEO_FPS, MAX_VIDEO_FPS)
}

/// Format a video playback timestamp in seconds as `"M:SS"` (or `"H:MM:SS"` for `>= 1 hour`).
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
    if let Some(val) = stream.get("tags").and_then(|t| t.get("rotate"))
        && let Some(deg) = parse_json_number(val)
        && deg.is_finite()
    {
        return deg.round() as i32;
    }
    if let Some(list) = stream.get("side_data_list").and_then(|v| v.as_array()) {
        for item in list {
            if let Some(val) = item.get("rotation")
                && let Some(deg) = parse_json_number(val)
                && deg.is_finite()
            {
                return deg.round() as i32;
            }
        }
    }
    0
}

/// Parse `ffprobe -of json` output into [`VideoMeta`].
pub fn parse_ffprobe_video_meta(json_str: &str) -> Option<VideoMeta> {
    let root: serde_json::Value = serde_json::from_str(json_str).ok()?;
    let stream = root.get("streams")?.as_array()?.first()?;
    let width = stream.get("width").and_then(parse_json_number)? as u32;
    let height = stream.get("height").and_then(parse_json_number)? as u32;
    if width == 0 || height == 0 {
        return None;
    }
    let rotation_deg = extract_rotation_deg(stream);
    let fps = stream
        .get("avg_frame_rate")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty() && s.trim() != "0/0" && s.trim() != "0")
        .or_else(|| stream.get("r_frame_rate").and_then(|v| v.as_str()))
        .map(parse_fps)
        .unwrap_or(DEFAULT_VIDEO_FPS);

    let format_dur = root
        .get("format")
        .and_then(|f| f.get("duration"))
        .and_then(parse_json_number)
        .filter(|&d| d.is_finite() && d > 0.0);

    let duration_secs = format_dur.or_else(|| {
        let nb_frames = stream
            .get("nb_frames")
            .and_then(parse_json_number)
            .filter(|&n| n.is_finite() && n > 0.0)?;
        Some(nb_frames / fps)
    });

    Some(VideoMeta {
        width,
        height,
        rotation_deg,
        fps,
        duration_secs,
    })
}

/// Probe `(width, height, rotation_deg, fps, duration_secs)` for a local video file via `ffprobe`.
///
/// Falls back cleanly to [`VideoMeta::default`] (`640×360`, `30 fps`, unknown duration) if `ffprobe`
/// is unavailable or fails.
pub fn probe_video_meta(path: &Path) -> VideoMeta {
    let output = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=width,height,avg_frame_rate,r_frame_rate,nb_frames:stream_tags=rotate:stream_side_data=rotation:format=duration",
            "-of",
            "json",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_ffprobe_video_meta(&stdout).unwrap_or_default()
        }
        _ => VideoMeta::default(),
    }
}

/// Single-slot shared frame handoff between the background `ffmpeg` decoder thread and the UI thread.
struct FrameSlot {
    rgba: Option<Vec<u8>>,
    /// Recycled RGBA buffer returned by the UI thread after GPU upload to eliminate per-frame allocs.
    recycle: Option<Vec<u8>>,
    width: u32,
    height: u32,
    frame_seq: u64,
    elapsed_s: f64,
    finished: bool,
}

struct ActiveVideoPlayback {
    guid: String,
    path: PathBuf,
    target_w: u32,
    target_h: u32,
    duration_secs: Option<f64>,
    slot: Arc<Mutex<FrameSlot>>,
    stop_flag: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    ffmpeg_child: Arc<Mutex<Option<Child>>>,
    audio_child: Option<Child>,
    decoder_thread: Option<JoinHandle<()>>,
    last_elapsed_s: f64,
}

/// Persistent inline video playback controller owned by [`crate::TimelineState`].
#[derive(Default)]
pub struct InlineVideoState {
    active: Option<ActiveVideoPlayback>,
    current_image: Option<ImageId>,
    uploaded_seq: u64,
    pending_removals: Vec<ImageId>,
    muted: bool,
    paused_positions: HashMap<String, f64>,
    meta_cache: HashMap<PathBuf, VideoMeta>,
    suppress_next_click: Option<(String, f64)>,
    waker: Option<Waker>,
}

impl Drop for InlineVideoState {
    fn drop(&mut self) {
        self.stop(None);
    }
}

impl InlineVideoState {
    /// Create an idle [`InlineVideoState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the host window [`Waker`] so the background decoder wakes the UI strictly on
    /// new video frames (exact video FPS) instead of burning 120 Hz duplicate Liquid Glass repaints.
    pub fn set_waker(&mut self, waker: Option<Waker>) {
        self.waker = waker;
    }

    /// Returns `true` if `guid` is currently playing inline.
    pub fn is_playing(&self, guid: &str) -> bool {
        self.active.as_ref().is_some_and(|a| a.guid == guid)
    }

    /// Returns `true` if any video is currently playing inline.
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Returns `true` when any child process or background decoder thread is currently active.
    pub fn has_active_process(&self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        let has_ffmpeg = active
            .ffmpeg_child
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        has_ffmpeg || active.audio_child.is_some() || active.decoder_thread.is_some()
    }

    /// Returns `true` if inline video audio is currently muted.
    pub fn is_muted(&self) -> bool {
        self.muted
    }

    /// Toggle muted state. When playing inline, immediately kills audio on mute or restarts
    /// audio at the current playback offset on unmute.
    pub fn toggle_mute(&mut self) {
        self.muted = !self.muted;
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if self.muted {
            kill_and_reap(&mut active.audio_child);
        } else {
            kill_and_reap(&mut active.audio_child);
            let elapsed = active
                .slot
                .lock()
                .map(|s| s.elapsed_s)
                .unwrap_or(active.last_elapsed_s);
            active.audio_child = spawn_video_audio(&active.path, elapsed);
        }
    }

    /// Active uploaded GPU [`ImageId`] for `guid`, if currently playing and at least 1 frame arrived.
    pub fn current_image_for(&self, guid: &str) -> Option<ImageId> {
        if self.is_playing(guid) {
            self.current_image
        } else {
            None
        }
    }

    /// Decoded target `(width, height)` for `guid` while playing inline, allowing aspect-accurate
    /// card sizing even before a `.thumb.png` poster exists.
    pub fn dimensions_for(&self, guid: &str) -> Option<(u32, u32)> {
        self.active
            .as_ref()
            .filter(|a| a.guid == guid)
            .map(|a| (a.target_w, a.target_h))
    }

    /// Current `(elapsed_secs, duration_secs)` for `guid` while playing inline.
    pub fn elapsed_and_duration(&self, guid: &str) -> Option<(f64, Option<f64>)> {
        let active = self.active.as_ref().filter(|a| a.guid == guid)?;
        let elapsed = active
            .slot
            .lock()
            .map(|s| s.elapsed_s)
            .unwrap_or(active.last_elapsed_s);
        Some((elapsed, active.duration_secs))
    }

    /// Clear any saved resume timestamp for `guid`.
    pub fn clear_paused_position(&mut self, guid: &str) {
        self.paused_positions.remove(guid);
    }

    /// Record a double-click on `guid` so the trailing pointer-up `clicked` event does not
    /// immediately restart inline playback right after launching the external viewer.
    pub fn suppress_click_after_double_click(&mut self, guid: &str, now_s: f64) {
        self.suppress_next_click = Some((guid.to_owned(), now_s));
    }

    /// Returns `true` if a `clicked` event on `guid` should be ignored because it is the
    /// release half of a just-handled double-click.
    pub fn take_suppressed_click(&mut self, guid: &str, now_s: f64) -> bool {
        let Some((sup_guid, at_s)) = self.suppress_next_click.as_ref() else {
            return false;
        };
        if sup_guid == guid {
            let within = (now_s - *at_s) >= -0.05 && (now_s - *at_s) <= DOUBLE_CLICK_SUPPRESS_WINDOW_S;
            self.suppress_next_click = None;
            within
        } else {
            false
        }
    }

    /// Toggle inline playback for `guid` at `path`.
    ///
    /// - If `guid` is currently playing: pauses cleanly (remembering the elapsed timestamp, killing
    ///   both `ffmpeg` and audio processes, and freeing the GPU texture).
    /// - Otherwise: stops any other active video and starts decoding `path` (resuming from a saved
    ///   pause timestamp if present).
    pub fn toggle_play(&mut self, guid: &str, path: &Path, mut ctx: Option<&mut Context>) {
        if let Some(active) = &self.active
            && active.guid == guid
        {
            let elapsed = active
                .slot
                .lock()
                .map(|s| s.elapsed_s)
                .unwrap_or(active.last_elapsed_s);
            let near_end = active
                .duration_secs
                .is_some_and(|dur| elapsed + 0.35 >= dur);
            if elapsed > 0.1 && !near_end {
                self.paused_positions.insert(guid.to_owned(), elapsed);
            } else {
                self.paused_positions.remove(guid);
            }
            self.stop(ctx);
            return;
        }

        self.stop(ctx.as_deref_mut());

        let seek_s = self.paused_positions.remove(guid).unwrap_or(0.0);
        self.start_playback(guid, path, seek_s, ctx);
    }

    fn start_playback(
        &mut self,
        guid: &str,
        path: &Path,
        seek_s: f64,
        ctx: Option<&mut Context>,
    ) {
        let meta = if let Some(cached) = self.meta_cache.get(path) {
            cached.clone()
        } else {
            let probed = probe_video_meta(path);
            self.meta_cache.insert(path.to_path_buf(), probed.clone());
            probed
        };

        let (target_w, target_h) = meta.target_dims();
        let fps = meta.fps.clamp(MIN_VIDEO_FPS, MAX_VIDEO_FPS);
        let seek_clamped = seek_s.max(0.0);

        let vf = format!(
            "scale={target_w}:{target_h}:flags=fast_bilinear,format=rgba"
        );
        let fps_arg = format!("{fps:.4}");
        let mut cmd = Command::new("ffmpeg");
        cmd.args(["-loglevel", "error", "-hwaccel", "auto", "-threads", "0"]);
        if seek_clamped > 0.05 {
            cmd.args(["-ss", &format!("{seek_clamped:.3}")]);
        }
        cmd.arg("-i")
            .arg(path)
            .args([
                "-an",
                "-sn",
                "-dn",
                "-vf",
                &vf,
                "-r",
                &fps_arg,
                "-pix_fmt",
                "rgba",
                "-f",
                "rawvideo",
                "pipe:1",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut ffmpeg = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                log::warn!(
                    "Failed to spawn ffmpeg for inline video playback ({}): {err}",
                    path.display()
                );
                return;
            }
        };

        let Some(stdout) = ffmpeg.stdout.take() else {
            let _ = ffmpeg.kill();
            let _ = ffmpeg.wait();
            return;
        };

        let audio_child = if self.muted {
            None
        } else {
            spawn_video_audio(path, seek_clamped)
        };

        let slot = Arc::new(Mutex::new(FrameSlot {
            rgba: None,
            recycle: None,
            width: target_w,
            height: target_h,
            frame_seq: 0,
            elapsed_s: seek_clamped,
            finished: false,
        }));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let ffmpeg_child = Arc::new(Mutex::new(Some(ffmpeg)));

        let slot_bg = Arc::clone(&slot);
        let stop_bg = Arc::clone(&stop_flag);
        let signal_bg = Arc::clone(&stop_signal);
        let child_bg = Arc::clone(&ffmpeg_child);
        let waker_bg = self.waker.clone();

        let decoder_thread = match thread::Builder::new()
            .name("enclave-video-decode".to_owned())
            .spawn(move || {
                decode_loop(
                    stdout,
                    target_w,
                    target_h,
                    fps,
                    seek_clamped,
                    slot_bg,
                    stop_bg,
                    signal_bg,
                    child_bg,
                    waker_bg,
                );
            }) {
            Ok(handle) => handle,
            Err(err) => {
                log::warn!("Failed to spawn inline video decode thread: {err}");
                stop_flag.store(true, Ordering::Release);
                if let Ok(mut stopped) = stop_signal.0.lock() {
                    *stopped = true;
                    stop_signal.1.notify_all();
                }
                if let Ok(mut guard) = ffmpeg_child.lock() {
                    kill_and_reap(&mut guard);
                }
                let mut audio = audio_child;
                kill_and_reap(&mut audio);
                return;
            }
        };

        self.uploaded_seq = 0;
        self.active = Some(ActiveVideoPlayback {
            guid: guid.to_owned(),
            path: path.to_path_buf(),
            target_w,
            target_h,
            duration_secs: meta.duration_secs,
            slot,
            stop_flag,
            stop_signal,
            ffmpeg_child,
            audio_child,
            decoder_thread: Some(decoder_thread),
            last_elapsed_s: seek_clamped,
        });

        if let Some(ctx) = ctx {
            ctx.request_repaint();
        }
    }

    /// Stop inline video playback immediately, killing and reaping both `ffmpeg` and audio child
    /// processes, joining the background decoder thread, and freeing the GPU [`ImageId`].
    pub fn stop(&mut self, ctx: Option<&mut Context>) {
        if let Some(mut active) = self.active.take() {
            active.stop_flag.store(true, Ordering::Release);
            if let Ok(mut stopped) = active.stop_signal.0.lock() {
                *stopped = true;
                active.stop_signal.1.notify_all();
            }
            if let Ok(mut guard) = active.ffmpeg_child.lock() {
                kill_and_reap(&mut guard);
            }
            kill_and_reap(&mut active.audio_child);
            if let Some(handle) = active.decoder_thread.take() {
                let _ = handle.join();
            }
        }
        self.uploaded_seq = 0;

        if let Some(old) = self.current_image.take() {
            self.pending_removals.push(old);
        }
        if let Some(ctx) = ctx {
            for id in self.pending_removals.drain(..) {
                ctx.remove_image(id);
            }
        }
    }

    /// Poll the background frame slot, upload any newly decoded frame in-place via
    /// `add_streaming_image` / `update_image` (zero VRAM/mipmap churn), reap finished children,
    /// and request repaints strictly while active.
    pub fn poll_texture(&mut self, ctx: &mut Context) {
        if !self.pending_removals.is_empty() {
            for id in self.pending_removals.drain(..) {
                ctx.remove_image(id);
            }
        }

        let Some(active) = self.active.as_mut() else {
            return;
        };

        // Reap silent-video or naturally finished audio subprocess early so no zombie lingers.
        if let Some(audio) = active.audio_child.as_mut()
            && matches!(audio.try_wait(), Ok(Some(_)) | Err(_))
        {
            active.audio_child = None;
        }

        let (new_frame, w, h, seq, elapsed_s, finished) = match active.slot.lock() {
            Ok(mut slot) => {
                let frame = if slot.frame_seq != self.uploaded_seq {
                    slot.rgba.take()
                } else {
                    None
                };
                (
                    frame,
                    slot.width,
                    slot.height,
                    slot.frame_seq,
                    slot.elapsed_s,
                    slot.finished,
                )
            }
            Err(_) => (None, 0, 0, self.uploaded_seq, active.last_elapsed_s, true),
        };

        active.last_elapsed_s = elapsed_s;

        if finished {
            let finished_guid = active.guid.clone();
            self.paused_positions.remove(&finished_guid);
            self.stop(Some(ctx));
            return;
        }

        if let Some(rgba) = new_frame
            && w > 0
            && h > 0
            && rgba.len() == (w as usize) * (h as usize) * 4
        {
            let updated_in_place = self
                .current_image
                .is_some_and(|id| ctx.update_image(id, w, h, &rgba));
            if !updated_in_place {
                if let Some(old) = self.current_image.take() {
                    ctx.remove_image(old);
                }
                self.current_image = Some(ctx.add_streaming_image(w, h, &rgba));
            }
            self.uploaded_seq = seq;
            // Return the consumed RGBA buffer to the decoder thread for zero-allocation reuse.
            if let Some(active) = self.active.as_ref()
                && let Ok(mut slot) = active.slot.lock()
                && slot.recycle.is_none()
            {
                slot.recycle = Some(rgba);
            }
            // When a window waker is attached and we updated in place, this exact frame is about
            // to paint the uploaded texture; the decoder thread's waker drives the next video
            // frame at exact video FPS (halving GPU work vs forcing an extra follow-up frame).
            if !updated_in_place || self.waker.is_none() {
                ctx.request_repaint();
            }
        } else if self.waker.is_none() {
            // Headless / waker-less fallback: keep polling while active.
            ctx.request_repaint();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_loop<R: Read>(
    stdout: R,
    width: u32,
    height: u32,
    fps: f64,
    seek_s: f64,
    slot: Arc<Mutex<FrameSlot>>,
    stop_flag: Arc<AtomicBool>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    ffmpeg_child: Arc<Mutex<Option<Child>>>,
    waker: Option<Waker>,
) {
    let frame_bytes = (width as usize).saturating_mul(height as usize).saturating_mul(4);
    if frame_bytes == 0 {
        if let Ok(mut s) = slot.lock() {
            s.finished = true;
        }
        if let Some(w) = &waker {
            w.wake();
        }
        return;
    }

    let mut reader = BufReader::with_capacity(frame_bytes.saturating_mul(2), stdout);
    let mut frame_buf = vec![0u8; frame_bytes];
    let mut frame_idx: u64 = 0;
    let mut start_instant: Option<Instant> = None;

    while !stop_flag.load(Ordering::Acquire) {
        if reader.read_exact(&mut frame_buf).is_err() {
            break;
        }
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        // Anchor playback clock on Frame 0 so ffmpeg startup latency never causes an initial stutter burst.
        // Sleep once via Condvar until the exact presentation instant (1 wakeup/frame instead of
        // 4ms polling, and instant 0ms wakeup on stop/pause).
        let origin = *start_instant.get_or_insert_with(Instant::now);
        let target_offset = Duration::from_secs_f64(frame_idx as f64 / fps);
        let target_time = origin + target_offset;
        if let Ok(mut stopped) = stop_signal.0.lock() {
            while !*stopped && !stop_flag.load(Ordering::Acquire) {
                let now = Instant::now();
                if now >= target_time {
                    break;
                }
                let remaining = target_time.saturating_duration_since(now);
                match stop_signal.1.wait_timeout(stopped, remaining) {
                    Ok((guard, _)) => stopped = guard,
                    Err(_) => break,
                }
            }
        }
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        frame_idx = frame_idx.saturating_add(1);
        let elapsed_s = seek_s + (frame_idx as f64 / fps);

        if let Ok(mut s) = slot.lock() {
            // Zero-copy, zero-allocation double-buffer swap with the UI thread's recycled slot.
            let next_buf = s.rgba.take().or_else(|| s.recycle.take());
            s.rgba = Some(frame_buf);
            s.width = width;
            s.height = height;
            s.frame_seq = frame_idx;
            s.elapsed_s = elapsed_s;
            frame_buf = match next_buf {
                Some(mut b) => {
                    if b.len() != frame_bytes {
                        b.resize(frame_bytes, 0);
                    }
                    b
                }
                None => vec![0u8; frame_bytes],
            };
        }
        if let Some(w) = &waker {
            w.wake();
        }
    }

    // Reap `ffmpeg` cleanly on natural EOF if the UI thread hasn't already stopped it.
    if let Ok(mut guard) = ffmpeg_child.lock()
        && let Some(mut child) = guard.take()
    {
        if stop_flag.load(Ordering::Acquire) {
            let _ = child.kill();
        }
        let _ = child.wait();
    }

    if let Ok(mut s) = slot.lock() {
        s.finished = true;
    }
    if let Some(w) = &waker {
        w.wake();
    }
}

fn spawn_video_audio(path: &Path, seek_s: f64) -> Option<Child> {
    let start_arg = format!("--start={:.3}", seek_s.max(0.0));
    match Command::new("mpv")
        .args(["--no-video", "--really-quiet", &start_arg])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => Some(child),
        Err(mpv_err) => {
            let ss_arg = format!("{:.3}", seek_s.max(0.0));
            match Command::new("ffplay")
                .args(["-nodisp", "-autoexit", "-loglevel", "quiet", "-ss", &ss_arg])
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => Some(child),
                Err(ffplay_err) => {
                    log::warn!(
                        "Failed to start inline video audio for {} (mpv: {mpv_err}; ffplay: {ffplay_err})",
                        path.display()
                    );
                    None
                }
            }
        }
    }
}

fn kill_and_reap(child_opt: &mut Option<Child>) {
    if let Some(mut child) = child_opt.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_glass::prelude::vec2;

    #[test]
    fn compute_target_dims_preserves_aspect_even_retina_and_rotation() {
        // 4K landscape (3840x2160) -> 760x428
        assert_eq!(compute_target_dims(3840, 2160, 0), (760, 428));
        // 4K portrait (2160x3840) -> 428x760
        assert_eq!(compute_target_dims(2160, 3840, 0), (428, 760));
        // Vertical iPhone 9:16 (1080x1920) -> 428x760
        assert_eq!(compute_target_dims(1080, 1920, 0), (428, 760));
        // Small 320x240 stays 320x240 (never upscaled)
        assert_eq!(compute_target_dims(320, 240, 0), (320, 240));
        // Odd small dims snap to even
        assert_eq!(compute_target_dims(321, 241, 0), (320, 240));
        // 90° / -90° / 270° rotated 1920x1080 iPhone clips swap to portrait 428x760
        assert_eq!(compute_target_dims(1920, 1080, 90), (428, 760));
        assert_eq!(compute_target_dims(1920, 1080, -90), (428, 760));
        assert_eq!(compute_target_dims(1920, 1080, 270), (428, 760));
        assert_eq!(compute_target_dims(1920, 1080, -270), (428, 760));
        // 180° rotation keeps landscape
        assert_eq!(compute_target_dims(1920, 1080, 180), (760, 428));
        // Zero / invalid dims fall back cleanly
        let (fw, fh) = compute_target_dims(0, 1080, 0);
        assert_eq!(fw % 2, 0);
        assert_eq!(fh % 2, 0);
        assert!(fw > 0 && fh > 0);
    }

    #[test]
    fn parse_fps_and_format_video_time_handle_standard_and_edge_cases() {
        let ntsc = parse_fps("30000/1001");
        assert!((ntsc - 29.97002997).abs() < 1e-4);
        assert_eq!(parse_fps("60/1"), 60.0);
        assert_eq!(parse_fps("24"), 24.0);
        // Clamping high / low values
        assert_eq!(parse_fps("120/1"), 60.0);
        assert_eq!(parse_fps("5/1"), 15.0);
        // Invalid / zero / empty fallback to 30.0
        assert_eq!(parse_fps("0/0"), 30.0);
        assert_eq!(parse_fps("30/0"), 30.0);
        assert_eq!(parse_fps("0"), 30.0);
        assert_eq!(parse_fps("-24"), 30.0);
        assert_eq!(parse_fps("N/A"), 30.0);
        assert_eq!(parse_fps(""), 30.0);

        assert_eq!(format_video_time(0.0), "0:00");
        assert_eq!(format_video_time(4.8), "0:04");
        assert_eq!(format_video_time(18.0), "0:18");
        assert_eq!(format_video_time(75.2), "1:15");
        assert_eq!(format_video_time(3661.0), "1:01:01");
        assert_eq!(format_video_time(-5.0), "0:00");
        assert_eq!(format_video_time(f64::NAN), "0:00");
    }

    #[test]
    fn parse_ffprobe_json_handles_rotation_side_data_and_nb_frames_fallback() {
        let json = r#"{
            "streams": [{
                "width": 1920,
                "height": 1080,
                "r_frame_rate": "30000/1001",
                "nb_frames": "300",
                "side_data_list": [{ "rotation": -90 }]
            }],
            "format": { "duration": "10.010000" }
        }"#;
        let meta = parse_ffprobe_video_meta(json).expect("valid ffprobe json");
        assert_eq!(meta.width, 1920);
        assert_eq!(meta.height, 1080);
        assert_eq!(meta.rotation_deg, -90);
        assert_eq!(meta.target_dims(), (428, 760));
        assert!((meta.fps - 29.97003).abs() < 1e-4);
        assert!((meta.duration_secs.unwrap() - 10.01).abs() < 1e-4);

        let json_tag_fallback = r#"{
            "streams": [{
                "width": 1280,
                "height": 720,
                "r_frame_rate": "24/1",
                "nb_frames": "120",
                "tags": { "rotate": "270" }
            }]
        }"#;
        let meta2 = parse_ffprobe_video_meta(json_tag_fallback).expect("tag fallback json");
        assert_eq!(meta2.rotation_deg, 270);
        assert_eq!(meta2.target_dims(), (428, 760));
        assert!((meta2.duration_secs.unwrap() - 5.0).abs() < 1e-4);
    }

    #[test]
    fn inline_video_state_idle_stop_drop_hygiene_and_zero_idle_repaints() {
        let mut ctx = Context::new();
        {
            let mut video = InlineVideoState::new();
            assert!(!video.is_active());
            assert!(!video.is_playing("ATT-VID-1"));
            assert!(!video.has_active_process());
            assert!(!video.is_muted());
            assert!(video.current_image_for("ATT-VID-1").is_none());
            assert!(video.dimensions_for("ATT-VID-1").is_none());
            assert!(video.elapsed_and_duration("ATT-VID-1").is_none());

            // Mute toggle while idle never spawns processes.
            video.toggle_mute();
            assert!(video.is_muted());
            assert!(!video.has_active_process());

            // Double-click trailing-release suppression works within window and expires cleanly.
            video.suppress_click_after_double_click("ATT-VID-1", 10.0);
            assert!(!video.take_suppressed_click("ATT-VID-OTHER", 10.1));
            assert!(video.take_suppressed_click("ATT-VID-1", 10.15));
            assert!(!video.take_suppressed_click("ATT-VID-1", 10.2));

            video.suppress_click_after_double_click("ATT-VID-1", 10.0);
            assert!(!video.take_suppressed_click("ATT-VID-1", 11.0));

            // Polling idle video state must emit ZERO repaints.
            for f in 0..5 {
                ctx.begin_frame(vec2(800.0, 600.0), 2.0, f as f64 / 60.0, &[]);
                video.poll_texture(&mut ctx);
                ctx.end_frame();
            }
            assert!(
                !ctx.wants_repaint(),
                "idle InlineVideoState must emit zero repaints"
            );

            // Explicit stop on idle state + Drop remain clean and panic-free.
            video.stop(Some(&mut ctx));
            assert!(!video.is_active());
            assert!(!video.has_active_process());
        }
    }

    #[test]
    fn poll_texture_replaces_frames_cleans_up_on_eof_and_returns_to_zero_repaints() {
        let mut ctx = Context::new();
        let mut video = InlineVideoState::new();

        let slot = Arc::new(Mutex::new(FrameSlot {
            rgba: Some(vec![255u8; 4 * 2 * 4]),
            recycle: None,
            width: 4,
            height: 2,
            frame_seq: 1,
            elapsed_s: 0.033,
            finished: false,
        }));
        video.active = Some(ActiveVideoPlayback {
            guid: "ATT-VID-MOCK".to_owned(),
            path: PathBuf::from("/nonexistent/mock.mp4"),
            target_w: 640,
            target_h: 360,
            duration_secs: Some(10.0),
            slot: Arc::clone(&slot),
            stop_flag: Arc::new(AtomicBool::new(false)),
            stop_signal: Arc::new((Mutex::new(false), Condvar::new())),
            ffmpeg_child: Arc::new(Mutex::new(None)),
            audio_child: None,
            decoder_thread: None,
            last_elapsed_s: 0.0,
        });

        // Frame 1 upload.
        ctx.begin_frame(vec2(800.0, 600.0), 2.0, 0.016, &[]);
        video.poll_texture(&mut ctx);
        ctx.end_frame();
        let img1 = video
            .current_image_for("ATT-VID-MOCK")
            .expect("frame 1 uploaded");
        assert_eq!(video.dimensions_for("ATT-VID-MOCK"), Some((640, 360)));
        assert!(ctx.wants_repaint());

        // Frame 2 updates the existing streaming texture in-place (same ImageId, zero VRAM churn).
        {
            let mut s = slot.lock().unwrap();
            s.rgba = Some(vec![128u8; 4 * 2 * 4]);
            s.frame_seq = 2;
            s.elapsed_s = 0.066;
        }
        ctx.begin_frame(vec2(800.0, 600.0), 2.0, 0.033, &[]);
        video.poll_texture(&mut ctx);
        ctx.end_frame();
        let img2 = video
            .current_image_for("ATT-VID-MOCK")
            .expect("frame 2 uploaded");
        assert_eq!(img1, img2, "streaming video texture must update in-place with same ImageId");
        assert!(ctx.wants_repaint());

        // EOF clears active playback and emits ZERO repaints.
        slot.lock().unwrap().finished = true;
        ctx.begin_frame(vec2(800.0, 600.0), 2.0, 0.050, &[]);
        video.poll_texture(&mut ctx);
        ctx.end_frame();
        assert!(!video.is_active());
        assert!(!video.is_playing("ATT-VID-MOCK"));
        assert!(video.current_image_for("ATT-VID-MOCK").is_none());
        assert!(
            !ctx.wants_repaint(),
            "finished video playback must stop requesting repaints immediately"
        );
    }

    #[test]
    fn poll_texture_recycles_rgba_buffer_and_condvar_wakes_decoder_immediately() {
        let mut ctx = Context::new();
        let mut video = InlineVideoState::new();

        let buf1 = vec![200u8; 4 * 2 * 4];
        let ptr1 = buf1.as_ptr() as usize;
        let slot = Arc::new(Mutex::new(FrameSlot {
            rgba: Some(buf1),
            recycle: None,
            width: 4,
            height: 2,
            frame_seq: 1,
            elapsed_s: 0.033,
            finished: false,
        }));
        video.active = Some(ActiveVideoPlayback {
            guid: "ATT-VID-RECYCLE".to_owned(),
            path: PathBuf::from("/nonexistent/mock.mp4"),
            target_w: 640,
            target_h: 360,
            duration_secs: Some(10.0),
            slot: Arc::clone(&slot),
            stop_flag: Arc::new(AtomicBool::new(false)),
            stop_signal: Arc::new((Mutex::new(false), Condvar::new())),
            ffmpeg_child: Arc::new(Mutex::new(None)),
            audio_child: None,
            decoder_thread: None,
            last_elapsed_s: 0.0,
        });

        // Frame 1 uploads and returns the exact consumed RGBA heap allocation to `slot.recycle`.
        ctx.begin_frame(vec2(800.0, 600.0), 2.0, 0.016, &[]);
        video.poll_texture(&mut ctx);
        ctx.end_frame();
        {
            let mut s = slot.lock().unwrap();
            let recycled = s
                .recycle
                .take()
                .expect("UI thread must return consumed RGBA buffer to recycle slot");
            assert_eq!(
                recycled.as_ptr() as usize, ptr1,
                "recycled buffer should be the exact same heap allocation"
            );
            s.rgba = Some(recycled);
            s.frame_seq = 2;
            s.elapsed_s = 0.066;
        }

        // Frame 2 updates in-place and recycles again cleanly.
        ctx.begin_frame(vec2(800.0, 600.0), 2.0, 0.050, &[]);
        video.poll_texture(&mut ctx);
        ctx.end_frame();
        assert!(slot.lock().unwrap().recycle.is_some());

        // Verify Condvar-paced decode_loop wakes instantly (< 200ms) on stop even with a 0.2 fps (5s/frame) cadence.
        let raw_two_frames = vec![42u8; 4 * 2 * 4 * 2];
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let dec_slot = Arc::new(Mutex::new(FrameSlot {
            rgba: None,
            recycle: None,
            width: 0,
            height: 0,
            frame_seq: 0,
            elapsed_s: 0.0,
            finished: false,
        }));
        let dec_child = Arc::new(Mutex::new(None));
        let sf_c = Arc::clone(&stop_flag);
        let ss_c = Arc::clone(&stop_signal);
        let sl_c = Arc::clone(&dec_slot);
        let ch_c = Arc::clone(&dec_child);
        let jh = thread::spawn(move || {
            decode_loop(
                std::io::Cursor::new(raw_two_frames),
                4,
                2,
                0.2, // 5 seconds per frame!
                0.0,
                sl_c,
                sf_c,
                ss_c,
                ch_c,
                None,
            );
        });
        // Wait briefly for frame 0 to be posted and decoder to enter 5s Condvar wait for frame 1.
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while dec_slot.lock().unwrap().frame_seq == 0 && Instant::now() < wait_dl {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(dec_slot.lock().unwrap().frame_seq, 1);

        let stop_t0 = Instant::now();
        stop_flag.store(true, Ordering::Release);
        if let Ok(mut stopped) = stop_signal.0.lock() {
            *stopped = true;
            stop_signal.1.notify_all();
        }
        jh.join().expect("decoder thread should exit cleanly");
        assert!(
            stop_t0.elapsed() < Duration::from_millis(250),
            "Condvar stop signal must wake decoder immediately instead of waiting full frame interval (took {:?})",
            stop_t0.elapsed()
        );
    }
}
