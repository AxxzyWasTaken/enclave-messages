//! Inline media, file attachment cards, scrubbable 36-bar audio waveform pill,
//! Rich URL previews, and iOS 26 Ecosystem Balloon cards (`ParsedBalloon`).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use messages_theme::{ImageRole, MsgIcon, TextureCache, TextureState, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, MessageItem, ParsedBalloon, StoredAttachment, ThemeTokens,
    UiState, extract_core_guid,
};
use rust_glass::context::{Cursor, HostCommand};
use rust_glass::prelude::{
    Color, Corner, Icon, Id, Rect, Sense, TextStyle, Ui, Vec2, Weight, rect, vec2,
};

use crate::video_player::{InlineVideoState, format_video_time};

const PATH_CACHE_POS_TTL_S: f64 = 2.0;
const PATH_CACHE_NEG_TTL_S: f64 = 0.5;
const PATH_CACHE_MAX_ENTRIES: usize = 512;

/// Bounded TTL cache for local attachment path existence and byte sizes.
/// Eliminates synchronous per-frame `stat()` syscalls while scrolling at 120 Hz.
#[derive(Clone, Debug, Default)]
pub struct PathStatusCache {
    entries: HashMap<PathBuf, (f64, bool, u64)>,
}

impl PathStatusCache {
    /// Return whether `path` exists on disk, reusing a recent `metadata()` result within TTL.
    pub fn exists(&mut self, path: &Path, now_s: f64) -> bool {
        if let Some(&(checked_at, exists, _)) = self.entries.get(path) {
            let ttl = if exists {
                PATH_CACHE_POS_TTL_S
            } else {
                PATH_CACHE_NEG_TTL_S
            };
            let age = now_s - checked_at;
            if age >= 0.0 && age < ttl {
                return exists;
            }
        }
        let (exists, len) = match std::fs::metadata(path) {
            Ok(meta) => (true, meta.len()),
            Err(_) => (false, 0),
        };
        self.insert(path, now_s, exists, len);
        exists
    }

    /// Return byte length of `path` (`0` if missing/unreadable), cached within TTL.
    pub fn file_len(&mut self, path: &Path, now_s: f64) -> u64 {
        if let Some(&(checked_at, exists, len)) = self.entries.get(path) {
            let ttl = if exists {
                PATH_CACHE_POS_TTL_S
            } else {
                PATH_CACHE_NEG_TTL_S
            };
            let age = now_s - checked_at;
            if age >= 0.0 && age < ttl {
                return len;
            }
        }
        let (exists, len) = match std::fs::metadata(path) {
            Ok(meta) => (true, meta.len()),
            Err(_) => (false, 0),
        };
        self.insert(path, now_s, exists, len);
        len
    }

    fn insert(&mut self, path: &Path, now_s: f64, exists: bool, len: u64) {
        if self.entries.len() >= PATH_CACHE_MAX_ENTRIES && !self.entries.contains_key(path) {
            // Prune expired entries first before falling back to clearing all entries so hot
            // visible paths avoid an unnecessary stat() burst on eviction.
            self.entries.retain(|_, &mut (checked_at, ex, _)| {
                let ttl = if ex {
                    PATH_CACHE_POS_TTL_S
                } else {
                    PATH_CACHE_NEG_TTL_S
                };
                let age = now_s - checked_at;
                age >= 0.0 && age < ttl
            });
            if self.entries.len() >= PATH_CACHE_MAX_ENTRIES {
                self.entries.clear();
            }
        }
        self.entries.insert(path.to_path_buf(), (now_s, exists, len));
    }

    /// Invalidate all cached path entries (e.g., when a background attachment download finishes).
    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }

    /// Invalidate a specific path entry.
    pub fn invalidate_path(&mut self, path: &Path) {
        self.entries.remove(path);
    }
}

#[inline]
fn path_exists_opt(cache: Option<&mut PathStatusCache>, path: &Path, now_s: f64) -> bool {
    match cache {
        Some(c) => c.exists(path, now_s),
        None => path.exists(),
    }
}

/// Playback & scrub state for interactive Audio Message waveform pills.
/// Audio playback is strictly user-initiated on click (never on idle or during tests)
/// and owns any active `mpv`/`ffplay` child process so [`Drop`] always reaps it cleanly.
#[derive(Debug, Default)]
pub struct AudioPlaybackState {
    pub playing_guid: Option<String>,
    pub progress_by_guid: HashMap<String, f32>,
    pub duration_by_guid: HashMap<String, f32>,
    played_receipt_sent_guids: HashSet<String>,
    pending_played_receipts: Vec<(String, String)>,
    child: Option<Child>,
    last_tick_s: f64,
}

impl Drop for AudioPlaybackState {
    fn drop(&mut self) {
        self.stop();
    }
}

impl AudioPlaybackState {
    /// Current normalized playhead (`0.0..=1.0`) for `guid`.
    pub fn progress(&self, guid: &str) -> f32 {
        self.progress_by_guid.get(guid).copied().unwrap_or(0.0)
    }

    /// Returns `true` if `guid` is currently playing.
    pub fn is_playing(&self, guid: &str) -> bool {
        self.playing_guid.as_deref() == Some(guid)
    }

    /// Cached probed duration in seconds for `guid`, if available.
    pub fn duration(&self, guid: &str) -> Option<f32> {
        self.duration_by_guid.get(guid).copied()
    }

    /// Returns `true` when an external playback subprocess is currently active.
    pub fn has_active_process(&self) -> bool {
        self.child.is_some()
    }

    /// Queue a one-shot `c = 103` Played receipt for an incoming audio message.
    /// Returns `true` the first time this GUID is queued; subsequent calls are no-ops.
    pub fn queue_played_receipt(&mut self, chat_id: &str, guid: &str) -> bool {
        let key = extract_core_guid(guid).to_ascii_uppercase();
        if key.is_empty() || !self.played_receipt_sent_guids.insert(key) {
            return false;
        }
        self.pending_played_receipts
            .push((chat_id.to_owned(), guid.to_owned()));
        true
    }

    /// Drain pending `(chat_id, guid)` Played receipts to dispatch via `BackendCommand::SendPlayedReceipt`.
    pub fn take_pending_played_receipts(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.pending_played_receipts)
    }

    /// Returns `true` if a Played receipt has already been queued for `guid`.
    pub fn has_queued_played_receipt(&self, guid: &str) -> bool {
        let key = extract_core_guid(guid).to_ascii_uppercase();
        self.played_receipt_sent_guids.contains(&key)
    }

    /// Stop active audio playback immediately, killing and reaping any child process.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.playing_guid = None;
    }

    /// Poll any active child process via `try_wait()`. Returns `true` if the child exited
    /// and playback was reset to idle.
    pub fn poll_child(&mut self) -> bool {
        let exited = match self.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(_)) | Err(_) => true,
                Ok(None) => false,
            },
            None => return false,
        };
        if exited {
            self.child = None;
            if let Some(guid) = self.playing_guid.take() {
                self.progress_by_guid.insert(guid, 0.0);
            }
            return true;
        }
        false
    }

    /// Toggle visual play/pause without spawning a subprocess.
    pub fn toggle(&mut self, guid: &str, now_s: f64) {
        if self.playing_guid.as_deref() == Some(guid) {
            self.stop();
        } else {
            self.stop();
            self.playing_guid = Some(guid.to_owned());
            self.last_tick_s = now_s;
            let entry = self.progress_by_guid.entry(guid.to_owned()).or_insert(0.0);
            if *entry >= 0.99 {
                *entry = 0.0;
            }
        }
    }

    /// Toggle play/pause on explicit user click, probing duration via `ffprobe` and
    /// spawning `mpv` (falling back to `ffplay`) when `path` is provided.
    pub fn toggle_with_path(&mut self, guid: &str, path: Option<&Path>, now_s: f64) {
        if self.playing_guid.as_deref() == Some(guid) {
            self.stop();
            return;
        }
        self.stop();
        if let Some(audio_path) = path {
            if !self.duration_by_guid.contains_key(guid)
                && let Some(secs) = probe_audio_duration(audio_path)
            {
                self.duration_by_guid.insert(guid.to_owned(), secs);
            }
            self.child = spawn_audio_player(audio_path);
        }
        self.playing_guid = Some(guid.to_owned());
        self.last_tick_s = now_s;
        let entry = self.progress_by_guid.entry(guid.to_owned()).or_insert(0.0);
        if *entry >= 0.99 {
            *entry = 0.0;
        }
    }

    /// Set normalized playhead directly from scrubbing.
    pub fn set_progress(&mut self, guid: &str, frac: f32) {
        self.progress_by_guid
            .insert(guid.to_owned(), frac.clamp(0.0, 1.0));
    }

    /// Advance active playhead for `guid` if playing, polling any active child process first.
    /// Returns `true` while playback is still running and the UI should repaint.
    pub fn advance(&mut self, guid: &str, now_s: f64, duration_s: f32) -> bool {
        if self.poll_child() {
            return false;
        }
        if self.playing_guid.as_deref() != Some(guid) {
            return false;
        }
        let dt = (now_s - self.last_tick_s).clamp(0.0, 1.0) as f32;
        self.last_tick_s = now_s;
        let entry = self.progress_by_guid.entry(guid.to_owned()).or_insert(0.0);
        *entry += dt / duration_s.max(1.0);
        if self.child.is_some() {
            if *entry > 0.99 {
                *entry = 0.99;
            }
            return true;
        }
        if *entry >= 1.0 {
            *entry = 0.0;
            self.playing_guid = None;
            return false;
        }
        true
    }
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &[u8]) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

#[inline]
fn contains_ignore_ascii_case(haystack: &str, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Returns `true` when `att` represents a playable audio attachment (`.amr`, `.caf`, `.m4a`, `.mp3`, `.ogg`, `.wav`).
pub fn is_audio_attachment(att: &StoredAttachment) -> bool {
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"audio/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ignore_ascii_case(uti, b"audio")
            || contains_ignore_ascii_case(uti, b"coreaudio")
            || contains_ignore_ascii_case(uti, b"amr")
            || contains_ignore_ascii_case(uti, b"mp3")
            || contains_ignore_ascii_case(uti, b"wav")
            || contains_ignore_ascii_case(uti, b"ogg"))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".amr")
            || ends_with_ignore_ascii_case(name, b".caf")
            || ends_with_ignore_ascii_case(name, b".m4a")
            || ends_with_ignore_ascii_case(name, b".mp3")
            || ends_with_ignore_ascii_case(name, b".ogg")
            || ends_with_ignore_ascii_case(name, b".wav");
    }
    false
}

/// Parse floating-point duration output (in seconds) returned by `ffprobe`.
pub fn parse_ffprobe_duration(output: &str) -> Option<f32> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    let secs: f32 = trimmed.parse().ok()?;
    if secs.is_finite() && secs > 0.0 {
        Some(secs)
    } else {
        None
    }
}

/// Format a duration in seconds as `"M:SS"` (e.g. `14.2` -> `"0:14"`, `75.0` -> `"1:15"`).
pub fn format_duration_secs(secs: f32) -> String {
    let total = secs.max(0.0).round() as u64;
    let mins = total / 60;
    let rem = total % 60;
    format!("{mins}:{rem:02}")
}

fn probe_audio_duration(path: &Path) -> Option<f32> {
    let output = Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_ffprobe_duration(&String::from_utf8_lossy(&output.stdout))
}

fn spawn_audio_player(path: &Path) -> Option<Child> {
    match Command::new("mpv")
        .args(["--no-video", "--really-quiet"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => Some(child),
        Err(mpv_err) => {
            match Command::new("ffplay")
                .args(["-nodisp", "-autoexit", "-loglevel", "quiet"])
                .arg(path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => Some(child),
                Err(ffplay_err) => {
                    log::warn!(
                        "Failed to start audio playback for {} (mpv: {mpv_err}; ffplay: {ffplay_err})",
                        path.display()
                    );
                    None
                }
            }
        }
    }
}

/// Returns `true` when `att` represents an inline renderable image attachment.
pub fn is_image_attachment(att: &StoredAttachment) -> bool {
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"image/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ignore_ascii_case(uti, b"heic")
            || contains_ignore_ascii_case(uti, b"heif")
            || contains_ignore_ascii_case(uti, b"jpeg")
            || contains_ignore_ascii_case(uti, b"png")
            || contains_ignore_ascii_case(uti, b"gif")
            || contains_ignore_ascii_case(uti, b"webp")
            || uti.eq_ignore_ascii_case("public.image"))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".png")
            || ends_with_ignore_ascii_case(name, b".jpg")
            || ends_with_ignore_ascii_case(name, b".jpeg")
            || ends_with_ignore_ascii_case(name, b".webp")
            || ends_with_ignore_ascii_case(name, b".gif")
            || ends_with_ignore_ascii_case(name, b".heic")
            || ends_with_ignore_ascii_case(name, b".heif");
    }
    false
}

/// Returns `true` when `att` represents a video attachment (`.mov`, `.mp4`, `.m4v`, `video/*`).
pub fn is_video_attachment(att: &StoredAttachment) -> bool {
    if let Some(mime) = att.mime_type.as_deref()
        && starts_with_ignore_ascii_case(mime, b"video/")
    {
        return true;
    }
    if let Some(uti) = att.uti.as_deref()
        && (contains_ignore_ascii_case(uti, b"movie")
            || contains_ignore_ascii_case(uti, b"mpeg-4")
            || contains_ignore_ascii_case(uti, b"quicktime")
            || contains_ignore_ascii_case(uti, b"video"))
    {
        return true;
    }
    if let Some(name) = att.filename.as_deref() {
        return ends_with_ignore_ascii_case(name, b".mov")
            || ends_with_ignore_ascii_case(name, b".mp4")
            || ends_with_ignore_ascii_case(name, b".m4v")
            || ends_with_ignore_ascii_case(name, b".webm");
    }
    false
}

/// Format a byte count into human-readable units (`"48 KB"`, `"2.4 MB"`).
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Paint an inline photo attachment with aspect-fit rounding, pending shimmer, `Context::morph`
/// handoff into the Lightbox, and deterministic QA marks (`inline_photo_1`, etc.).
///
/// Returns `(photo_rect, secondary_clicked)`.
#[allow(clippy::too_many_arguments)]
pub fn paint_inline_photo(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    photo_ordinal: usize,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    let max_w = max_width.clamp(140.0, 280.0);
    let max_h = 300.0f32;
    let mut target_size = vec2(max_w.min(264.0), 186.0);

    let local_path = att.local_path.as_deref().map(Path::new);
    let cloud_unavailable = local_path.is_none()
        && (att.has_cloud_asset == Some(false) || att.mmcs_url.is_none());
    if local_path.is_none()
        && !cloud_unavailable
        && att
            .mmcs_url
            .as_deref()
            .is_some_and(|u| u.starts_with("cloudkit:") || u.starts_with("https://"))
        && state.auto_download_requested.insert(att.guid.clone())
    {
        backend.send(BackendCommand::DownloadAttachment {
            chat_id: msg.chat_id.clone(),
            msg_guid: msg.guid.clone(),
            attachment_guid: att.guid.clone(),
        });
    }
    let tex_state = match local_path {
        Some(p) => textures.get_or_request(ui.ctx, p, ImageRole::TimelineThumb),
        None => TextureState::Pending,
    };

    if let TextureState::Ready(entry) = tex_state {
        if entry.width > 0 && entry.height > 0 {
            let aspect = entry.width as f32 / entry.height as f32;
            let mut w = max_w;
            let mut h = w / aspect;
            if h > max_h {
                h = max_h;
                w = h * aspect;
            }
            target_size = vec2(w.clamp(110.0, max_w), h.clamp(90.0, max_h));
        }
    }

    let photo_rect = Rect::from_min_size(origin, target_size);
    state
        .marks
        .set(format!("inline_photo_{photo_ordinal}"), photo_rect);
    state
        .marks
        .set(format!("inline_photo_{}", att.guid), photo_rect);

    let id = ui.make_id(("inline_photo", &msg.guid, &att.guid));
    let resp = ui.interact(id, photo_rect, Sense::Click);
    if resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let morph_key = Id::new(format!("media_photo_{}", att.guid));
    let lightbox_owns_this = state
        .lightbox_target
        .as_ref()
        .is_some_and(|(_, ag, _)| ag == &att.guid);
    let drawn_rect = if lightbox_owns_this {
        photo_rect
    } else {
        ui.ctx.morph(morph_key, Id::new("timeline"), photo_rect)
    };

    let card_corner = tokens.card_corner();
    match tex_state {
        TextureState::Ready(entry) => {
            if !lightbox_owns_this {
                ui.painter().image(
                    drawn_rect,
                    card_corner,
                    entry.image_id,
                    rect(0.0, 0.0, 1.0, 1.0),
                    Color::WHITE,
                );
                // Crisp subtle 1pt hairline border around inline media for light/dark edge separation.
                ui.painter()
                    .stroke(drawn_rect, card_corner, 1.0, tokens.card_stroke);
            } else {
                // Soft resting placeholder while the image is lifted into the Lightbox.
                ui.painter().fill(
                    photo_rect,
                    card_corner,
                    tokens.incoming_bubble_fill.fade(0.45),
                );
            }
        }
        TextureState::Pending => {
            // Subtle static/tinted placeholder (does NOT spam request_repaint at idle when no download).
            let bg = if tokens.dark {
                Color::hex(0x222328)
            } else {
                Color::hex(0xE2E4EC)
            };
            ui.painter().fill(photo_rect, card_corner, bg);
            ui.painter()
                .stroke(photo_rect, card_corner, 0.75, tokens.card_stroke);
            ui.painter().icon(
                photo_rect.center() - vec2(0.0, 10.0),
                28.0,
                Icon::Photo,
                tokens.incoming_text_secondary,
            );
            let caption = if cloud_unavailable {
                "Not uploaded to iCloud"
            } else {
                att.filename.as_deref().unwrap_or("Loading photo…")
            };
            let cl = ui.layout_text(caption, &TextStyle::new(11.5).weight(Weight::Medium));
            ui.painter().text(
                vec2(
                    photo_rect.center().x - cl.size.x * 0.5,
                    photo_rect.center().y + 12.0,
                ),
                &cl,
                tokens.incoming_text_secondary,
            );
        }
        TextureState::Failed => {
            ui.painter()
                .fill(photo_rect, card_corner, tokens.incoming_bubble_fill);
            ui.painter()
                .stroke(photo_rect, card_corner, 0.75, tokens.card_stroke);
            let cl = ui.layout_text("Unable to decode image", &TextStyle::new(12.0));
            ui.painter()
                .text_centered(photo_rect, &cl, tokens.incoming_text_secondary, 1.0);
        }
    }

    if resp.clicked {
        if let Some(path) = local_path {
            state.lightbox_target = Some((msg.guid.clone(), att.guid.clone(), path.to_path_buf()));
            ui.ctx.request_repaint();
        } else {
            backend.send(BackendCommand::DownloadAttachment {
                chat_id: msg.chat_id.clone(),
                msg_guid: msg.guid.clone(),
                attachment_guid: att.guid.clone(),
            });
        }
    }

    (photo_rect, resp.secondary_clicked)
}

/// Open a locally cached attachment file with the system default handler
/// (`xdg-open` on Linux, `open` on macOS), bypassing `HostCommand::OpenUrl` which rejects `file://`.
pub fn open_local_file(path: &Path) {
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(not(target_os = "macos"))]
    let program = "xdg-open";

    if let Err(err) = Command::new(program)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        log::warn!("Failed to open {} with {program}: {err}", path.display());
    }
}

/// Companion thumbnail path generated by `ffmpeg` for downloaded videos (`<video>.thumb.png`).
pub fn video_thumbnail_path(video_path: &Path) -> PathBuf {
    let mut os = video_path.as_os_str().to_os_string();
    os.push(".thumb.png");
    PathBuf::from(os)
}

/// Aspect-fit an inline video card within `max_w.clamp(160.0, 280.0) × 240 pt`.
pub(crate) fn fit_video_card_size(dims: Option<(u32, u32)>, max_width: f32) -> Vec2 {
    let max_w = max_width.clamp(180.0, 340.0);
    let max_h = 380.0f32;
    if let Some((dw, dh)) = dims
        && dw > 0
        && dh > 0
    {
        let aspect = dw as f32 / dh as f32;
        let mut w = max_w;
        let mut h = w / aspect;
        if h > max_h {
            h = max_h;
            w = h * aspect;
        }
        return vec2(w.clamp(170.0, max_w), h.clamp(130.0, max_h));
    }
    vec2(max_w.min(300.0), 200.0)
}

/// Paint an inline Video card (`248 × 164 pt`, or aspect-fitted from poster thumbnail / active
/// video dimensions) supporting single-click inline playback with synced audio + mute toggle,
/// double-click external open via [`open_local_file`], live download progress, and quota-empty
/// `"Not in iCloud"` state.
#[allow(clippy::too_many_arguments)]
pub fn paint_video_card(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    video: &mut InlineVideoState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    paint_video_card_inner(
        ui,
        msg,
        att,
        origin,
        max_width,
        download_progress,
        video,
        state,
        backend,
        textures,
        tokens,
        None,
    )
}

/// Cached variant of [`paint_video_card`] that avoids per-frame filesystem `stat()` syscalls.
#[allow(clippy::too_many_arguments)]
pub fn paint_video_card_cached(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    video: &mut InlineVideoState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    path_cache: &mut PathStatusCache,
) -> (Rect, bool) {
    paint_video_card_inner(
        ui,
        msg,
        att,
        origin,
        max_width,
        download_progress,
        video,
        state,
        backend,
        textures,
        tokens,
        Some(path_cache),
    )
}

#[allow(clippy::too_many_arguments)]
fn paint_video_card_inner(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    video: &mut InlineVideoState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    mut path_cache: Option<&mut PathStatusCache>,
) -> (Rect, bool) {
    let now_s = ui.ctx.time;
    let ready_path = att
        .local_path
        .as_deref()
        .map(PathBuf::from)
        .filter(|p| path_exists_opt(path_cache.as_deref_mut(), p, now_s));
    let is_ready = ready_path.is_some();
    let is_downloading = !is_ready && download_progress.is_some();
    let is_unavailable =
        !is_ready && !is_downloading && (att.has_cloud_asset == Some(false) || att.mmcs_url.is_none());
    let is_playing = is_ready && video.is_playing(&att.guid);

    // Automatically download visible videos in the background (deduplicated per attachment GUID)
    // so videos appear ready with poster thumbnails without requiring an extra click first.
    if !is_ready
        && !is_downloading
        && !is_unavailable
        && att
            .mmcs_url
            .as_deref()
            .is_some_and(|u| u.starts_with("cloudkit:") || u.starts_with("https://"))
        && state.auto_download_requested.insert(att.guid.clone())
    {
        backend.send(BackendCommand::DownloadAttachment {
            chat_id: msg.chat_id.clone(),
            msg_guid: msg.guid.clone(),
            attachment_guid: att.guid.clone(),
        });
    }

    let thumb_path = ready_path
        .as_deref()
        .map(video_thumbnail_path)
        .filter(|p| path_exists_opt(path_cache, p, now_s));
    let tex_state = match &thumb_path {
        Some(p) => textures.get_or_request(ui.ctx, p, ImageRole::TimelineThumb),
        None => TextureState::Pending,
    };

    let aspect_dims = match tex_state {
        TextureState::Ready(entry) if entry.width > 0 && entry.height > 0 => {
            Some((entry.width, entry.height))
        }
        _ => video.dimensions_for(&att.guid),
    };
    let target_size = fit_video_card_size(aspect_dims, max_width);

    let card_rect = Rect::from_min_size(origin, target_size);
    let id = ui.make_id(("video_card", &msg.guid, &att.guid));
    let sense = if is_unavailable || is_downloading {
        Sense::Hover
    } else {
        Sense::Click
    };
    let resp = ui.interact(id, card_rect, sense);

    // Top-right Mute/Unmute pill hitbox registered AFTER card_rect so it wins hit-testing
    // above the card surface in rust-glass (`(order, z, idx)` topmost rule).
    let mute_rect = Rect::from_min_size(
        vec2(card_rect.max.x - 26.0 - 8.0, card_rect.min.y + 8.0),
        vec2(26.0, 26.0),
    );
    let mute_resp = if is_playing {
        Some(ui.interact(
            ui.make_id(("video_mute", &msg.guid, &att.guid)),
            mute_rect,
            Sense::Click,
        ))
    } else {
        None
    };
    let mute_clicked = mute_resp.as_ref().is_some_and(|r| r.clicked);
    let mute_hovered = mute_resp.as_ref().is_some_and(|r| r.hovered);

    if (resp.hovered && !is_unavailable && !is_downloading) || mute_hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    // Paint video frame (live inline texture -> poster fallback during first ~100ms -> gradient).
    let card_corner = tokens.card_corner();
    let live_image = is_playing.then(|| video.current_image_for(&att.guid)).flatten();
    if let Some(frame_img) = live_image {
        ui.painter().image(
            card_rect,
            card_corner,
            frame_img,
            rect(0.0, 0.0, 1.0, 1.0),
            Color::WHITE,
        );
    } else {
        match tex_state {
            TextureState::Ready(entry) => {
                ui.painter().image(
                    card_rect,
                    card_corner,
                    entry.image_id,
                    rect(0.0, 0.0, 1.0, 1.0),
                    Color::WHITE,
                );
                if !is_playing {
                    // Subtle dark vignette for Play glyph contrast while idle/paused.
                    ui.painter()
                        .fill(card_rect, card_corner, Color::black(0.18));
                }
            }
            _ => {
                let (top_c, bot_c) = if is_unavailable {
                    if tokens.dark {
                        (Color::hex(0x191A1F), Color::hex(0x131418))
                    } else {
                        (Color::hex(0x373942), Color::hex(0x282A31))
                    }
                } else if tokens.dark {
                    (Color::hex(0x1E2028), Color::hex(0x111216))
                } else {
                    (Color::hex(0x2C2E38), Color::hex(0x1B1D24))
                };
                ui.painter()
                    .gradient(card_rect, card_corner, top_c, bot_c, vec2(0.0, 1.0));
            }
        }
    }
    ui.painter().stroke(
        card_rect,
        card_corner,
        1.0,
        if is_unavailable {
            tokens.card_stroke.fade(0.6)
        } else {
            tokens.card_stroke
        },
    );

    if is_playing {
        let (elapsed_s, duration_opt) = video
            .elapsed_and_duration(&att.guid)
            .unwrap_or((0.0, None));

        // 1. Subtle thin white progress bar (`2.5 pt`) along the bottom inset.
        if let Some(dur) = duration_opt.filter(|&d| d > 0.05) {
            let frac = (elapsed_s / dur).clamp(0.0, 1.0) as f32;
            let track_rect = Rect::from_min_size(
                vec2(card_rect.min.x + 10.0, card_rect.max.y - 8.5),
                vec2((card_rect.width() - 20.0).max(20.0), 2.5),
            );
            ui.painter()
                .fill(track_rect, Corner::Capsule, Color::white(0.28));
            let fill_w = (track_rect.width() * frac).max(2.5);
            let fill_rect = Rect::from_min_size(track_rect.min, vec2(fill_w, track_rect.height()));
            ui.painter()
                .fill(fill_rect, Corner::Capsule, Color::white(0.92));
        }

        // 2. Compact translucent bottom-right time pill (`0:04 / 0:18`, or hover expand hint).
        let time_text = if resp.hovered {
            "Double-click to expand".to_owned()
        } else {
            match duration_opt {
                Some(dur) => format!("{} / {}", format_video_time(elapsed_s), format_video_time(dur)),
                None => format_video_time(elapsed_s),
            }
        };
        let tl = ui.layout_text(&time_text, &TextStyle::new(10.5).weight(Weight::Medium));
        let pill_w = (tl.size.x + 12.0).min(card_rect.width() - 20.0);
        let pill_rect = Rect::from_min_size(
            vec2(card_rect.max.x - pill_w - 8.0, card_rect.max.y - 31.0),
            vec2(pill_w, 18.0),
        );
        ui.painter()
            .fill(pill_rect, Corner::Capsule, Color::black(0.56));
        ui.painter()
            .text_centered(pill_rect, &tl, Color::WHITE, 1.0);

        // 3. Compact translucent top-right Mute/Unmute circular pill (`26×26 pt`).
        let muted = video.is_muted();
        ui.painter().fill(
            mute_rect,
            Corner::Capsule,
            Color::black(if mute_hovered { 0.68 } else { 0.50 }),
        );
        ui.painter().stroke(
            mute_rect,
            Corner::Capsule,
            0.75,
            Color::white(if mute_hovered { 0.36 } else { 0.22 }),
        );
        ui.painter().icon(
            mute_rect.center(),
            13.0,
            Icon::Volume,
            if muted { Color::white(0.52) } else { Color::WHITE },
        );
        if muted {
            ui.painter().line(
                mute_rect.center() + vec2(-5.5, -5.5),
                mute_rect.center() + vec2(5.5, 5.5),
                1.6,
                Color::WHITE,
            );
        }

        // 4. Centered frosted Pause glyph ONLY while hovered so playback stays unobstructed.
        if resp.hovered {
            let pause_rect = Rect::from_center_size(card_rect.center(), Vec2::splat(46.0));
            ui.painter()
                .fill(pause_rect, Corner::Capsule, Color::black(0.56));
            ui.painter()
                .stroke(pause_rect, Corner::Capsule, 1.0, Color::white(0.30));
            ui.painter()
                .icon(pause_rect.center(), 19.0, Icon::Pause, Color::WHITE);
        }
    } else {
        if !is_unavailable {
            // Centered frosted Play / Download circle (dimmed & non-interactive while downloading).
            let hovered_action = resp.hovered && !is_downloading;
            let play_d = if hovered_action { 50.0 } else { 46.0 };
            let play_rect = Rect::from_center_size(card_rect.center(), Vec2::splat(play_d));
            ui.painter().fill(
                play_rect,
                Corner::Capsule,
                Color::black(if hovered_action { 0.62 } else { 0.48 }),
            );
            ui.painter().stroke(
                play_rect,
                Corner::Capsule,
                1.0,
                Color::white(if is_downloading { 0.22 } else { 0.32 }),
            );
            let center_icon = if is_ready {
                Icon::Play
            } else {
                Icon::Download
            };
            let icon_offset = if is_ready {
                vec2(2.0, 0.0)
            } else {
                Vec2::ZERO
            };
            ui.painter().icon(
                play_rect.center() + icon_offset,
                20.0,
                center_icon,
                if is_downloading {
                    Color::white(0.55)
                } else {
                    Color::WHITE
                },
            );
        }

        // Bottom-right translucent badge showing video size / download state / unavailability.
        let badge_text = if is_ready {
            match att.size {
                Some(sz) => format!("Video · {}", format_bytes(sz)),
                None => "Video".to_owned(),
            }
        } else if is_downloading {
            match att.size {
                Some(sz) => format!("Video · {} · Downloading…", format_bytes(sz)),
                None => "Video · Downloading…".to_owned(),
            }
        } else if is_unavailable {
            match att.size {
                Some(sz) => format!("Video · {} · Not in iCloud", format_bytes(sz)),
                None => "Video · Not in iCloud".to_owned(),
            }
        } else {
            match att.size {
                Some(sz) => format!("Video · {} · Download", format_bytes(sz)),
                None => "Video · Download".to_owned(),
            }
        };
        let bl = ui.layout_text(&badge_text, &TextStyle::new(11.0).weight(Weight::Medium));
        let pill_w = (bl.size.x + 14.0).min(card_rect.width() - 16.0);
        let pill_bottom_inset = if is_downloading { 32.0 } else { 26.0 };
        let pill_rect = Rect::from_min_size(
            vec2(
                card_rect.max.x - pill_w - 8.0,
                card_rect.max.y - pill_bottom_inset,
            ),
            vec2(pill_w, 19.0),
        );
        ui.painter().fill(
            pill_rect,
            Corner::Capsule,
            Color::black(if is_unavailable { 0.42 } else { 0.55 }),
        );
        ui.painter().text_centered(
            pill_rect,
            &bl,
            if is_unavailable {
                Color::white(0.68)
            } else {
                Color::WHITE
            },
            1.0,
        );

        // Subtle progress bar along the bottom edge while downloading.
        if let Some(frac) = download_progress.filter(|_| is_downloading) {
            let track_rect = Rect::from_min_size(
                vec2(card_rect.min.x + 10.0, card_rect.max.y - 9.0),
                vec2((card_rect.width() - 20.0).max(20.0), 4.0),
            );
            let fill_w = (track_rect.width() * frac.clamp(0.08, 1.0)).max(8.0);
            let fill_rect = Rect::from_min_size(track_rect.min, vec2(fill_w, track_rect.height()));
            ui.painter()
                .fill(track_rect, Corner::Capsule, Color::white(0.20));
            ui.painter()
                .fill(fill_rect, Corner::Capsule, tokens.imessage_blue_solid);
        }
    }

    // Interaction dispatch: Mute pill first, then double-click external open, then single-click inline toggle.
    if mute_clicked {
        video.toggle_mute();
        ui.ctx.request_repaint();
    } else if !is_downloading && !is_unavailable {
        if let Some(path) = ready_path {
            if resp.double_clicked {
                video.stop(Some(ui.ctx));
                video.clear_paused_position(&att.guid);
                video.suppress_click_after_double_click(&att.guid, ui.ctx.time);
                open_local_file(&path);
            } else if resp.clicked && !video.take_suppressed_click(&att.guid, ui.ctx.time) {
                video.toggle_play(&att.guid, &path, Some(ui.ctx));
            }
        } else if resp.clicked {
            backend.send(BackendCommand::DownloadAttachment {
                chat_id: msg.chat_id.clone(),
                msg_guid: msg.guid.clone(),
                attachment_guid: att.guid.clone(),
            });
        }
    }

    (card_rect, resp.secondary_clicked)
}

const FILE_CARD_CHROME_W: f32 = 108.0; // 10 left + 40 badge + 10 gap + 10 gap + 28 button + 10 right

fn file_size_subtitle(att: &StoredAttachment, is_ready: bool, download_progress: Option<f32>) -> String {
    let is_downloading = !is_ready && download_progress.is_some();
    let is_unavailable =
        !is_ready && !is_downloading && (att.has_cloud_asset == Some(false) || att.mmcs_url.is_none());

    if is_ready {
        match att.size {
            Some(sz) => format!("{} · Ready", format_bytes(sz)),
            None => "Ready to open".to_owned(),
        }
    } else if is_downloading {
        match att.size {
            Some(sz) => format!("{} · Downloading…", format_bytes(sz)),
            None => "Downloading…".to_owned(),
        }
    } else if is_unavailable {
        match att.size {
            Some(sz) => format!("{} · Not in iCloud", format_bytes(sz)),
            None => "Not in iCloud".to_owned(),
        }
    } else {
        match att.size {
            Some(sz) => format!("{} · Click to download", format_bytes(sz)),
            None => "Click to download".to_owned(),
        }
    }
}

/// Measure the ideal width for a document/file attachment card so its filename and subtitle
/// render cleanly without clipping, capped to `max_width`.
pub fn measure_file_card_width(
    ui: &mut Ui,
    att: &StoredAttachment,
    download_progress: Option<f32>,
    max_width: f32,
) -> f32 {
    measure_file_card_width_inner(ui, att, download_progress, max_width, None)
}

/// Cached variant of [`measure_file_card_width`] avoiding per-frame `stat()` syscalls.
pub fn measure_file_card_width_cached(
    ui: &mut Ui,
    att: &StoredAttachment,
    download_progress: Option<f32>,
    max_width: f32,
    path_cache: &mut PathStatusCache,
) -> f32 {
    measure_file_card_width_inner(ui, att, download_progress, max_width, Some(path_cache))
}

fn measure_file_card_width_inner(
    ui: &mut Ui,
    att: &StoredAttachment,
    download_progress: Option<f32>,
    max_width: f32,
    path_cache: Option<&mut PathStatusCache>,
) -> f32 {
    let filename = att.filename.as_deref().unwrap_or("Attachment");
    let now_s = ui.ctx.time;
    let is_ready = att
        .local_path
        .as_deref()
        .is_some_and(|p| path_exists_opt(path_cache, Path::new(p), now_s));
    let subtitle = file_size_subtitle(att, is_ready, download_progress);
    let name_w = ui
        .layout_text(filename, &TextStyle::new(13.0).weight(Weight::Semibold))
        .size
        .x;
    let sub_w = ui.layout_text(&subtitle, &TextStyle::new(11.0)).size.x;
    let desired = name_w.max(sub_w) + FILE_CARD_CHROME_W;
    desired.clamp(220.0, max_width.max(220.0))
}

/// Lay out a single line of text within `max_width`, applying trailing `"…"` only when the
/// measured width genuinely exceeds `max_width` (never wrapping onto a second line).
fn layout_single_line_ellipsis(
    ui: &mut Ui,
    text: &str,
    style: &TextStyle,
    max_width: f32,
) -> std::rc::Rc<rust_glass::text::TextLayout> {
    let full = ui.layout_text(text, style);
    if full.size.x <= max_width {
        return full;
    }
    let mut lo = 0usize;
    let mut hi = text.len();
    let mut best = ui.layout_text("…", style);
    let mut candidate = String::with_capacity(text.len() + 3);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let mut cut = mid;
        while cut > lo && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == lo {
            let Some(ch) = text[lo..hi].chars().next() else {
                break;
            };
            cut = lo + ch.len_utf8();
        }
        if cut >= hi {
            break;
        }
        candidate.clear();
        candidate.push_str(&text[..cut]);
        candidate.push('…');
        let layout = ui.layout_text(&candidate, style);
        if layout.size.x <= max_width {
            best = layout;
            lo = cut;
        } else {
            hi = cut;
        }
    }
    best
}

/// Paint a generic document/file attachment card (PDF, ZIP, code, binaries).
/// Returns `(card_rect, secondary_clicked)`.
#[allow(clippy::too_many_arguments)]
pub fn paint_file_card(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    paint_file_card_inner(
        ui,
        msg,
        att,
        origin,
        max_width,
        download_progress,
        backend,
        tokens,
        None,
    )
}

/// Cached variant of [`paint_file_card`] avoiding per-frame `stat()` syscalls.
#[allow(clippy::too_many_arguments)]
pub fn paint_file_card_cached(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    path_cache: &mut PathStatusCache,
) -> (Rect, bool) {
    paint_file_card_inner(
        ui,
        msg,
        att,
        origin,
        max_width,
        download_progress,
        backend,
        tokens,
        Some(path_cache),
    )
}

#[allow(clippy::too_many_arguments)]
fn paint_file_card_inner(
    ui: &mut Ui,
    msg: &MessageItem,
    att: &StoredAttachment,
    origin: Vec2,
    max_width: f32,
    download_progress: Option<f32>,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    path_cache: Option<&mut PathStatusCache>,
) -> (Rect, bool) {
    let w = max_width.max(220.0);
    let h = 60.0f32;
    let card_rect = Rect::from_min_size(origin, vec2(w, h));

    let now_s = ui.ctx.time;
    let ready_path = att
        .local_path
        .as_deref()
        .map(PathBuf::from)
        .filter(|p| path_exists_opt(path_cache, p, now_s));
    let is_ready = ready_path.is_some();
    let is_downloading = !is_ready && download_progress.is_some();
    let is_unavailable =
        !is_ready && !is_downloading && (att.has_cloud_asset == Some(false) || att.mmcs_url.is_none());

    let id = ui.make_id(("file_card", &msg.guid, &att.guid));
    let sense = if is_unavailable || is_downloading {
        Sense::Hover
    } else {
        Sense::Click
    };
    let resp = ui.interact(id, card_rect, sense);
    let interactive_hover = resp.hovered && !is_unavailable && !is_downloading;
    if interactive_hover {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let file_corner = Corner::Radius((tokens.card_radius - 1.0).max(6.0));
    let bg = if msg.is_from_me {
        Color::white(if interactive_hover { 0.24 } else { 0.18 })
    } else if tokens.dark {
        Color::hex(if interactive_hover { 0x323338 } else { 0x2B2C30 })
    } else {
        Color::hex(if interactive_hover { 0xDCDCE3 } else { 0xE6E6EC })
    };
    let card_border = if msg.is_from_me {
        Color::white(if interactive_hover { 0.34 } else { 0.24 })
    } else {
        tokens.card_stroke
    };
    ui.painter().fill(card_rect, file_corner, bg);
    ui.painter().stroke(card_rect, file_corner, 0.75, card_border);

    // Extension badge (`PDF` red, `ZIP` amber, `DOC` blue, `BIN` slate).
    let filename = att.filename.as_deref().unwrap_or("Attachment");
    let ext = filename
        .rsplit('.')
        .next()
        .filter(|e| e.len() <= 4 && !e.is_empty())
        .unwrap_or("FILE")
        .to_ascii_uppercase();
    let badge_color = match ext.as_str() {
        "PDF" => Color::hex(0xFF3B30),
        "ZIP" | "TAR" | "GZ" | "XZ" => Color::hex(0xFF9500),
        "DOC" | "DOCX" | "TXT" | "MD" | "RS" => Color::hex(0x007AFF),
        _ => Color::hex(0x636366),
    };
    let badge_rect = Rect::from_min_size(card_rect.min + vec2(10.0, 10.0), vec2(40.0, 40.0));
    ui.painter().fill(
        badge_rect,
        Corner::Radius(10.0),
        if is_unavailable {
            badge_color.fade(0.55)
        } else {
            badge_color
        },
    );
    let ext_layout = ui.layout_text(&ext, &TextStyle::new(10.5).weight(Weight::Bold));
    ui.painter()
        .text_centered(badge_rect, &ext_layout, Color::WHITE, 1.0);

    let primary_fg = if msg.is_from_me {
        tokens.outgoing_text_primary
    } else {
        tokens.incoming_text_primary
    };
    let secondary_fg = if msg.is_from_me {
        tokens.outgoing_text_secondary
    } else {
        tokens.incoming_text_secondary
    };

    // Trailing action icon button (Download vs Open; hidden when unavailable).
    let btn_center = vec2(card_rect.max.x - 24.0, card_rect.center().y);
    let btn_rect = Rect::from_center_size(btn_center, vec2(28.0, 28.0));

    // Filename & human byte size — single-line width-measured with clean ellipsis only on genuine overflow.
    let text_x = badge_rect.max.x + 10.0;
    let text_max_w = if is_unavailable {
        (card_rect.max.x - 12.0 - text_x).max(60.0)
    } else {
        (btn_rect.min.x - 10.0 - text_x).max(60.0)
    };
    let name_layout = layout_single_line_ellipsis(
        ui,
        filename,
        &TextStyle::new(13.0).weight(Weight::Semibold),
        text_max_w,
    );
    ui.painter().text(
        vec2(text_x, card_rect.min.y + 12.0),
        &name_layout,
        if is_unavailable {
            primary_fg.fade(0.65)
        } else {
            primary_fg
        },
    );

    let size_label = file_size_subtitle(att, is_ready, download_progress);
    let sz_layout = layout_single_line_ellipsis(
        ui,
        &size_label,
        &TextStyle::new(11.0),
        text_max_w,
    );
    ui.painter()
        .text(vec2(text_x, card_rect.min.y + 33.0), &sz_layout, secondary_fg);

    if !is_unavailable {
        ui.painter().fill(
            btn_rect,
            Corner::Capsule,
            if msg.is_from_me {
                Color::white(0.22)
            } else {
                tokens.imessage_blue_solid.alpha(0.14)
            },
        );
        let action_icon = if is_ready {
            Icon::Folder
        } else {
            Icon::Download
        };
        let icon_fg = if msg.is_from_me {
            Color::WHITE
        } else {
            tokens.imessage_blue_solid
        };
        ui.painter().icon(
            btn_center,
            14.0,
            action_icon,
            if is_downloading {
                icon_fg.fade(0.45)
            } else {
                icon_fg
            },
        );
    }

    if let Some(frac) = download_progress.filter(|_| is_downloading) {
        let track_rect = Rect::from_min_size(
            vec2(card_rect.min.x + 10.0, card_rect.max.y - 6.0),
            vec2((card_rect.width() - 20.0).max(20.0), 3.0),
        );
        let fill_w = (track_rect.width() * frac.clamp(0.08, 1.0)).max(6.0);
        let fill_rect = Rect::from_min_size(track_rect.min, vec2(fill_w, track_rect.height()));
        ui.painter().fill(
            track_rect,
            Corner::Capsule,
            if msg.is_from_me {
                Color::white(0.25)
            } else {
                tokens.imessage_blue_solid.alpha(0.18)
            },
        );
        ui.painter().fill(
            fill_rect,
            Corner::Capsule,
            if msg.is_from_me {
                Color::WHITE
            } else {
                tokens.imessage_blue_solid
            },
        );
    }

    if resp.clicked && !is_downloading && !is_unavailable {
        if let Some(path) = ready_path {
            open_local_file(&path);
        } else {
            backend.send(BackendCommand::DownloadAttachment {
                chat_id: msg.chat_id.clone(),
                msg_guid: msg.guid.clone(),
                attachment_guid: att.guid.clone(),
            });
        }
    }

    (card_rect, resp.secondary_clicked)
}

/// Paint an interactive 36-bar scrubbable Audio Message waveform pill (`252 × 48 pt`).
/// Supports real playback via `mpv`/`ffplay`, on-demand attachment downloads when not yet
/// cached on disk, `"Downloading…"` progress, and `"Not in iCloud"` unavailable states.
/// Returns `(pill_rect, secondary_clicked)`.
#[allow(clippy::too_many_arguments)]
pub fn paint_audio_waveform_pill(
    ui: &mut Ui,
    msg: &MessageItem,
    origin: Vec2,
    audio: &mut AudioPlaybackState,
    state: &UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    paint_audio_waveform_pill_inner(ui, msg, origin, audio, state, backend, tokens, None)
}

/// Cached variant of [`paint_audio_waveform_pill`] avoiding per-frame `stat()` syscalls.
#[allow(clippy::too_many_arguments)]
pub fn paint_audio_waveform_pill_cached(
    ui: &mut Ui,
    msg: &MessageItem,
    origin: Vec2,
    audio: &mut AudioPlaybackState,
    state: &UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    path_cache: &mut PathStatusCache,
) -> (Rect, bool) {
    paint_audio_waveform_pill_inner(
        ui,
        msg,
        origin,
        audio,
        state,
        backend,
        tokens,
        Some(path_cache),
    )
}

#[allow(clippy::too_many_arguments)]
fn paint_audio_waveform_pill_inner(
    ui: &mut Ui,
    msg: &MessageItem,
    origin: Vec2,
    audio: &mut AudioPlaybackState,
    state: &UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    path_cache: Option<&mut PathStatusCache>,
) -> (Rect, bool) {
    let w = 252.0f32;
    let h = 48.0f32;
    let pill_rect = Rect::from_min_size(origin, vec2(w, h));

    let audio_att = msg
        .attachments
        .iter()
        .find(|a| is_audio_attachment(a))
        .or_else(|| msg.attachments.first());
    let now_s = ui.ctx.time;
    let ready_path = audio_att
        .and_then(|a| a.local_path.as_deref())
        .map(Path::new)
        .filter(|p| path_exists_opt(path_cache, p, now_s));
    let download_progress = audio_att.and_then(|a| state.downloading_attachments.get(&a.guid).copied());
    let is_downloading = ready_path.is_none() && download_progress.is_some();
    let is_unavailable = ready_path.is_none()
        && !is_downloading
        && audio_att.is_some_and(|a| a.has_cloud_asset == Some(false));
    let needs_download = ready_path.is_none() && audio_att.is_some() && !is_downloading && !is_unavailable;

    let text_duration_label = msg
        .text
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("0:14");
    let duration_s = audio
        .duration(&msg.guid)
        .or_else(|| parse_duration_secs(text_duration_label))
        .unwrap_or(14.0);

    if audio.advance(&msg.guid, ui.ctx.time, duration_s) {
        // Pace waveform progress updates at 30 Hz while visible & focused (4× less GPU work than
        // 120 Hz), and 2 Hz when unfocused or off-screen solely to detect natural audio EOF.
        let delay = if ui.ctx.input.focused && pill_rect.intersects(&ui.clip) {
            Duration::from_millis(33)
        } else {
            Duration::from_millis(500)
        };
        ui.ctx.request_repaint_after(delay);
    }
    let playing = audio.is_playing(&msg.guid);
    let progress = audio.progress(&msg.guid);

    // Register pill-level hover hit area FIRST so Play button and waveform scrubber sit on top
    // of the pill in hit-testing order and receive clicks/drags cleanly.
    let card_id = ui.make_id(("audio_pill", &msg.guid));
    let card_resp = ui.interact(card_id, pill_rect, Sense::Hover);

    // Bubble shell.
    let audio_corner = if tokens.is_flat() {
        Corner::Radius(tokens.bubble_radius_outer)
    } else {
        Corner::Capsule
    };
    let fill = if msg.is_from_me {
        if state.service_type_for_chat(&msg.chat_id).is_sms() {
            tokens.sms_green_solid
        } else {
            tokens.imessage_blue_solid
        }
    } else {
        tokens.incoming_bubble_fill
    };
    ui.painter().fill(pill_rect, audio_corner, fill);
    if !msg.is_from_me && tokens.incoming_bubble_stroke.a > 0.001 {
        ui.painter()
            .stroke(pill_rect, audio_corner, 0.75, tokens.incoming_bubble_stroke);
    }

    // Leading 32×32 circular Play/Pause/Download button.
    let play_rect = Rect::from_center_size(
        vec2(pill_rect.min.x + 24.0, pill_rect.center().y),
        vec2(32.0, 32.0),
    );
    let play_id = ui.make_id(("audio_play", &msg.guid));
    let play_sense = if is_downloading || is_unavailable {
        Sense::Hover
    } else {
        Sense::Click
    };
    let play_resp = ui.interact(play_id, play_rect, play_sense);
    let play_interactive = !is_downloading && !is_unavailable;
    if play_resp.hovered && play_interactive {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let play_bg = if msg.is_from_me {
        let alpha = if !play_interactive {
            0.14
        } else if play_resp.hovered {
            0.30
        } else {
            0.22
        };
        Color::white(alpha)
    } else if !play_interactive {
        tokens.imessage_blue_solid.fade(0.45)
    } else {
        tokens.imessage_blue_solid
    };
    ui.painter().fill(play_rect, Corner::Capsule, play_bg);
    let (btn_icon, icon_offset) = if playing {
        (Icon::Pause, Vec2::ZERO)
    } else if needs_download || is_downloading {
        (Icon::Download, Vec2::ZERO)
    } else {
        (Icon::Play, vec2(1.0, 0.0))
    };
    ui.painter().icon(
        play_rect.center() + icon_offset,
        14.0,
        btn_icon,
        if play_interactive {
            Color::WHITE
        } else {
            Color::white(0.60)
        },
    );
    if play_resp.clicked && play_interactive {
        let was_playing = audio.is_playing(&msg.guid);
        if let Some(path) = ready_path {
            audio.toggle_with_path(&msg.guid, Some(path), ui.ctx.time);
            if !was_playing && audio.is_playing(&msg.guid) && !msg.is_from_me {
                audio.queue_played_receipt(&msg.chat_id, &msg.guid);
            }
            ui.ctx.request_repaint();
        } else if let Some(att) = audio_att {
            backend.send(BackendCommand::DownloadAttachment {
                chat_id: msg.chat_id.clone(),
                msg_guid: msg.guid.clone(),
                attachment_guid: att.guid.clone(),
            });
            ui.ctx.request_repaint();
        } else {
            audio.toggle(&msg.guid, ui.ctx.time);
            if !was_playing && audio.is_playing(&msg.guid) && !msg.is_from_me {
                audio.queue_played_receipt(&msg.chat_id, &msg.guid);
            }
            ui.ctx.request_repaint();
        }
    }

    // Trailing duration or download/availability status label.
    let trailing_label: Cow<'_, str> = if is_downloading {
        Cow::Borrowed("Downloading…")
    } else if is_unavailable {
        Cow::Borrowed("Not in iCloud")
    } else if let Some(probed) = audio.duration(&msg.guid) {
        Cow::Owned(format_duration_secs(probed))
    } else {
        Cow::Borrowed(text_duration_label)
    };
    let dur_fg = if msg.is_from_me {
        tokens.outgoing_text_secondary
    } else {
        tokens.incoming_text_secondary
    };
    let dur_layout = ui.layout_text(&trailing_label, &TextStyle::new(11.5).weight(Weight::Medium));

    // 36 normalized waveform bars (`width = 2.5 pt`, `gap = 2.0 pt`), trimmed cleanly if a longer status label is visible.
    let wave_x0 = play_rect.max.x + 10.0;
    let bar_w = 2.5f32;
    let bar_gap = 2.0f32;
    let max_wave_w = (pill_rect.max.x - dur_layout.size.x - 16.0 - wave_x0).max(20.0);
    let bar_count = (((max_wave_w + bar_gap) / (bar_w + bar_gap)).floor() as usize).clamp(8, 36);
    let wave_w = bar_count as f32 * (bar_w + bar_gap) - bar_gap;
    let wave_rect = Rect::from_min_size(
        vec2(wave_x0, pill_rect.min.y + 8.0),
        vec2(wave_w, h - 16.0),
    );
    let scrub_id = ui.make_id(("audio_scrub", &msg.guid));
    let scrub_resp = ui.interact(
        scrub_id,
        wave_rect,
        if play_interactive && !needs_download {
            Sense::Drag
        } else {
            Sense::Hover
        },
    );
    if scrub_resp.hovered && play_interactive && !needs_download {
        ui.ctx.cursor = Cursor::Pointer;
    }
    if play_interactive
        && !needs_download
        && (scrub_resp.pressed || scrub_resp.held)
        && let Some(ptr) = scrub_resp.pointer
    {
        let frac = ((ptr.x - wave_rect.min.x) / wave_rect.width().max(1.0)).clamp(0.0, 1.0);
        audio.set_progress(&msg.guid, frac);
    }

    let fallback_peaks = fallback_waveform(&msg.guid, 36);
    let peaks: &[f32] = msg
        .audio_peaks
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or(&fallback_peaks);

    let active_bar_color = if msg.is_from_me {
        Color::WHITE
    } else {
        tokens.imessage_blue_solid
    };
    let idle_bar_color = if msg.is_from_me {
        Color::white(if is_unavailable { 0.25 } else { 0.45 })
    } else {
        tokens
            .incoming_text_secondary
            .fade(if is_unavailable { 0.32 } else { 0.55 })
    };

    let display_progress = if is_downloading {
        download_progress.unwrap_or(0.0).clamp(0.0, 1.0)
    } else {
        progress
    };
    let cy = pill_rect.center().y;
    for i in 0..bar_count {
        let frac = i as f32 / bar_count as f32;
        let peak_idx = (i * peaks.len()) / bar_count.max(1);
        let peak = peaks[peak_idx % peaks.len()].clamp(0.15, 1.0);
        let bh = (6.0 + peak * 20.0).min(26.0);
        let bx = wave_x0 + i as f32 * (bar_w + bar_gap);
        let br = Rect::from_min_size(vec2(bx, cy - bh * 0.5), vec2(bar_w, bh));
        let col = if frac <= display_progress && (playing || is_downloading || progress > 0.0) {
            active_bar_color
        } else {
            idle_bar_color
        };
        ui.painter().fill(br, Corner::Capsule, col);
    }

    ui.painter().text(
        vec2(
            pill_rect.max.x - dur_layout.size.x - 12.0,
            cy - dur_layout.size.y * 0.5,
        ),
        &dur_layout,
        dur_fg,
    );

    (
        pill_rect,
        card_resp.secondary_clicked || play_resp.secondary_clicked || scrub_resp.secondary_clicked,
    )
}

fn is_bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
        )
}

fn strip_bidi_and_control(s: &str) -> String {
    s.chars().filter(|c| !is_bidi_or_control(*c)).collect()
}

/// Extract the verified authority host from an `http://` or `https://` URL.
/// Rejects non-HTTP(S) schemes, embedded `@` userinfo, control/bidi chars, and empty hosts.
fn verified_http_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || is_bidi_or_control(c))
    {
        return None;
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6 = &rest[..close];
        let tail = &rest[close + 1..];
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        ipv6
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => authority,
        }
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.contains("..") {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Paint a Rich URL preview or iOS 26 Ecosystem Balloon (`ParsedBalloon`).
/// Returns `(card_rect, secondary_clicked)`.
#[allow(clippy::too_many_arguments)]
pub fn paint_balloon_card(
    ui: &mut Ui,
    msg: &MessageItem,
    balloon: &ParsedBalloon,
    origin: Vec2,
    max_width: f32,
    local_poll_votes: &mut HashMap<String, String>,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    let card_w = max_width.clamp(240.0, 296.0);
    let card_bg = if tokens.dark {
        Color::hex(0x28292E)
    } else {
        Color::hex(0xEAEAF0)
    };
    let border = if tokens.dark {
        Color::white(0.09)
    } else {
        Color::black(0.07)
    };

    match balloon {
        ParsedBalloon::UrlPreview(url) => {
            let verified_host = verified_http_host(&url.url);
            let clean_url_fallback = strip_bidi_and_control(url.url.trim());
            let clean_title = url
                .title
                .as_deref()
                .map(strip_bidi_and_control)
                .filter(|s| !s.trim().is_empty());
            let title = clean_title.as_deref().unwrap_or(&clean_url_fallback);
            let clean_site = url
                .site_name
                .as_deref()
                .map(strip_bidi_and_control)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let domain = match (&verified_host, clean_site.as_deref()) {
                (Some(host), Some(site))
                    if !site.eq_ignore_ascii_case(host)
                        && !host
                            .strip_prefix("www.")
                            .is_some_and(|h| site.eq_ignore_ascii_case(h)) =>
                {
                    format!("{} · {host}", truncate_ellipsis(site, 24))
                }
                (Some(host), _) => host.clone(),
                (None, _) => "Invalid Link".to_owned(),
            };

            let hero_tex = msg.link_preview_image_path.as_deref().and_then(|p| {
                match textures.get_or_request(ui.ctx, p, ImageRole::TimelineThumb) {
                    TextureState::Ready(entry) if entry.width > 0 && entry.height > 0 => {
                        Some(entry)
                    }
                    _ => None,
                }
            });

            let inner_w = card_w - 24.0;
            let title_l = ui.layout_text(
                &truncate_ellipsis(title, 72),
                &TextStyle::new(13.5).weight(Weight::Semibold).wrap(inner_w),
            );
            let sum_l = url
                .summary
                .as_deref()
                .map(strip_bidi_and_control)
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    ui.layout_text(
                        &truncate_ellipsis(s.trim(), 110),
                        &TextStyle::new(12.0).wrap(inner_w),
                    )
                });
            let dom_l = ui.layout_text(
                &format!("{} ›", truncate_ellipsis(&domain, 42)),
                &TextStyle::new(11.5).weight(Weight::Medium),
            );

            let hero_layout = hero_tex.map(|entry| {
                let hero_w = card_w - 8.0;
                let aspect = entry.width as f32 / entry.height as f32;
                let hero_h = (hero_w / aspect).clamp(92.0, 168.0);
                let target_aspect = hero_w / hero_h;
                let uv = if aspect > target_aspect {
                    let frac = (target_aspect / aspect).clamp(0.01, 1.0);
                    let u0 = (1.0 - frac) * 0.5;
                    Rect::from_min_size(vec2(u0, 0.0), vec2(frac, 1.0))
                } else {
                    let frac = (aspect / target_aspect).clamp(0.01, 1.0);
                    let v0 = (1.0 - frac) * 0.5;
                    Rect::from_min_size(vec2(0.0, v0), vec2(1.0, frac))
                };
                (entry.image_id, hero_w, hero_h, uv)
            });

            let card_corner = tokens.card_corner();
            let inner_hero_corner = Corner::Radius((tokens.card_radius - 4.0).max(4.0));
            let top_h = hero_layout.map_or(28.0, |(_, _, h, _)| h + 6.0);
            let sum_h = sum_l.as_ref().map_or(0.0, |l| l.size.y + 4.0);
            let total_h = top_h + 10.0 + title_l.size.y + 4.0 + sum_h + 10.0 + dom_l.size.y + 12.0;
            let card_rect = Rect::from_min_size(origin, vec2(card_w, total_h));

            let id = ui.make_id(("url_card", &msg.guid));
            let resp = ui.interact(id, card_rect, Sense::Click);
            if resp.hovered && verified_host.is_some() {
                ui.ctx.cursor = Cursor::Pointer;
            }

            ui.painter().fill(card_rect, card_corner, card_bg);
            let mut y = if let Some((image_id, hero_w, hero_h, uv)) = hero_layout {
                // Concentric inset hero strip (`outer - inset 4`).
                let hero_rect =
                    Rect::from_min_size(card_rect.min + vec2(4.0, 4.0), vec2(hero_w, hero_h));
                ui.painter()
                    .image(hero_rect, inner_hero_corner, image_id, uv, Color::WHITE);
                ui.painter()
                    .stroke(hero_rect, inner_hero_corner, 0.5, tokens.card_stroke);
                hero_rect.max.y + 10.0
            } else {
                // Clean top link-preview accent strip (domain appears once cleanly in footer).
                let banner = Rect::from_min_size(card_rect.min, vec2(card_w, 28.0));
                ui.painter().gradient(
                    banner,
                    card_corner,
                    tokens.imessage_blue_solid.alpha(0.18),
                    tokens.imessage_blue_solid.alpha(0.05),
                    vec2(1.0, 0.0),
                );
                ui.painter().icon(
                    vec2(banner.min.x + 17.0, banner.center().y),
                    13.0,
                    Icon::Link,
                    tokens.imessage_blue_solid,
                );
                let hdr_l = ui.layout_text("LINK", &TextStyle::new(10.0).weight(Weight::Bold));
                ui.painter().text(
                    vec2(banner.min.x + 29.0, banner.center().y - hdr_l.size.y * 0.5),
                    &hdr_l,
                    tokens.imessage_blue_solid,
                );
                banner.max.y + 8.0
            };

            ui.painter()
                .text(vec2(card_rect.min.x + 12.0, y), &title_l, tokens.incoming_text_primary);
            y += title_l.size.y + 4.0;
            if let Some(sl) = sum_l {
                ui.painter()
                    .text(vec2(card_rect.min.x + 12.0, y), &sl, tokens.incoming_text_secondary);
                y += sl.size.y + 4.0;
            }
            // Crisp hairline divider separating preview body from the destination domain footer.
            ui.painter().line(
                vec2(card_rect.min.x + 12.0, y + 3.0),
                vec2(card_rect.max.x - 12.0, y + 3.0),
                0.5,
                tokens.card_stroke,
            );
            y += 9.0;
            ui.painter().text(
                vec2(card_rect.min.x + 12.0, y),
                &dom_l,
                if verified_host.is_some() {
                    tokens.imessage_blue_solid
                } else {
                    tokens.incoming_text_secondary
                },
            );
            ui.painter().stroke(card_rect, card_corner, 0.75, border);

            if resp.clicked && verified_host.is_some() {
                ui.ctx
                    .host_commands
                    .push(HostCommand::OpenUrl(url.url.trim().to_owned()));
            }
            (card_rect, resp.secondary_clicked)
        }

        ParsedBalloon::Poll(poll) => {
            let inner_w = card_w - 24.0;
            let q_l = ui.layout_text(
                &poll.question,
                &TextStyle::new(14.0).weight(Weight::Semibold).wrap(inner_w),
            );
            let opt_h = 34.0f32;
            let opt_gap = 6.0f32;
            let opts_h = poll.options.len() as f32 * (opt_h + opt_gap);
            let total_h = 32.0 + q_l.size.y + 10.0 + opts_h + 12.0;
            let card_rect = Rect::from_min_size(origin, vec2(card_w, total_h));

            let card_corner = tokens.card_corner();
            ui.painter().fill(card_rect, card_corner, card_bg);
            ui.painter().stroke(card_rect, card_corner, 0.75, border);

            // Header badge ("POLL").
            paint_icon(
                ui,
                vec2(card_rect.min.x + 18.0, card_rect.min.y + 16.0),
                13.0,
                MsgIcon::PollBars,
                tokens.imessage_blue_solid,
            );
            let badge_l = ui.layout_text("POLL", &TextStyle::new(10.5).weight(Weight::Bold));
            ui.painter().text(
                vec2(card_rect.min.x + 29.0, card_rect.min.y + 10.0),
                &badge_l,
                tokens.imessage_blue_solid,
            );

            let mut y = card_rect.min.y + 28.0;
            ui.painter()
                .text(vec2(card_rect.min.x + 12.0, y), &q_l, tokens.incoming_text_primary);
            y += q_l.size.y + 10.0;

            let local_pick = local_poll_votes.get(&msg.guid).cloned();
            let base_total: usize = poll.options.iter().map(|o| o.voters.len()).sum();
            let total_votes = (base_total + usize::from(local_pick.is_some())).max(1);

            for (i, opt) in poll.options.iter().enumerate() {
                let orect = Rect::from_min_size(vec2(card_rect.min.x + 12.0, y), vec2(inner_w, opt_h));
                let oid = ui.make_id(("poll_opt", &msg.guid, i));
                let oresp = ui.interact(oid, orect, Sense::Click);
                if oresp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }

                let picked_locally = local_pick.as_deref() == Some(opt.id.as_str());
                let votes = opt.voters.len() + usize::from(picked_locally);
                let frac = (votes as f32 / total_votes as f32).clamp(0.0, 1.0);

                // Track background.
                ui.painter().fill(
                    orect,
                    Corner::Radius(10.0),
                    if tokens.dark {
                        Color::white(0.07)
                    } else {
                        Color::black(0.05)
                    },
                );
                // Progress fill bar.
                if frac > 0.01 {
                    let fill_w = (orect.width() * frac).max(16.0);
                    let frect = Rect::from_min_size(orect.min, vec2(fill_w, opt_h));
                    ui.painter().fill(
                        frect,
                        Corner::Radius(10.0),
                        tokens.imessage_blue_solid.alpha(if picked_locally { 0.34 } else { 0.20 }),
                    );
                }
                if picked_locally {
                    ui.painter().stroke(
                        orect,
                        Corner::Radius(10.0),
                        1.2,
                        tokens.imessage_blue_solid.alpha(0.75),
                    );
                }

                let ol = ui.layout_text(&opt.label, &TextStyle::new(12.5).weight(Weight::Medium));
                ui.painter().text(
                    vec2(orect.min.x + 10.0, orect.center().y - ol.size.y * 0.5),
                    &ol,
                    tokens.incoming_text_primary,
                );
                let vl = ui.layout_text(
                    &format!("{votes}"),
                    &TextStyle::new(11.5).weight(Weight::Semibold),
                );
                ui.painter().text(
                    vec2(orect.max.x - vl.size.x - 10.0, orect.center().y - vl.size.y * 0.5),
                    &vl,
                    tokens.imessage_blue_solid,
                );

                if oresp.clicked {
                    if picked_locally {
                        local_poll_votes.remove(&msg.guid);
                    } else {
                        local_poll_votes.insert(msg.guid.clone(), opt.id.clone());
                    }
                    ui.ctx.request_repaint();
                }

                y += opt_h + opt_gap;
            }

            let card_id = ui.make_id(("poll_card", &msg.guid));
            let cresp = ui.interact(card_id, card_rect, Sense::Hover);
            (card_rect, cresp.secondary_clicked)
        }

        ParsedBalloon::CheckIn(ci) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            "CHECK IN",
            &ci.caption,
            &format!("Participant: {}", ci.receiver_handle),
            tokens.pq3_verified_pill_fg,
            card_bg,
            border,
            None,
            tokens,
        ),

        ParsedBalloon::FindMy(fm) => {
            let lat = fm.latitude_e6 as f64 / 1_000_000.0;
            let lon = fm.longitude_e6 as f64 / 1_000_000.0;
            let title = fm
                .label
                .as_deref()
                .unwrap_or(if fm.is_live { "Live Location" } else { "Pinned Location" });
            let sub = format!("{lat:.4}°, {lon:.4}° · Open in Maps ›");
            let url = format!("https://maps.apple.com/?ll={lat:.6},{lon:.6}");
            paint_generic_balloon(
                ui,
                &msg.guid,
                origin,
                card_w,
                "FIND MY",
                title,
                &sub,
                tokens.imessage_blue_solid,
                card_bg,
                border,
                Some(&url),
                tokens,
            )
        }

        ParsedBalloon::Collaboration(c) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            "COLLABORATION",
            &c.title,
            &c.share_url,
            tokens.imessage_blue_solid,
            card_bg,
            border,
            Some(&c.share_url),
            tokens,
        ),

        ParsedBalloon::BusinessChat(b) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            "BUSINESS CHAT",
            &b.title,
            &b.business_uri,
            tokens.imessage_blue_solid,
            card_bg,
            border,
            None,
            tokens,
        ),

        ParsedBalloon::AskToBuy(a) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            "ASK TO BUY",
            &a.title,
            a.subtitle.as_deref().unwrap_or(&a.status),
            tokens.status_warning,
            card_bg,
            border,
            None,
            tokens,
        ),

        ParsedBalloon::AppleCash(cash) => {
            let amt = cash.amount.as_deref().unwrap_or("Apple Cash");
            let sub = cash
                .memo
                .as_deref()
                .unwrap_or("View-only on Linux (Apple Pay SEP required)");
            paint_generic_balloon(
                ui,
                &msg.guid,
                origin,
                card_w,
                "APPLE CASH",
                amt,
                sub,
                Color::hex(0x34C759),
                Color::hex(0x1C1C1E),
                Color::white(0.14),
                None,
                tokens,
            )
        }

        ParsedBalloon::Drawing(d) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            if d.is_digital_touch { "DIGITAL TOUCH" } else { "HANDWRITING" },
            &d.caption,
            &format!("{} bytes stroke data", d.stroke_data.len()),
            tokens.imessage_blue_solid,
            card_bg,
            border,
            None,
            tokens,
        ),

        ParsedBalloon::Unknown(b) => paint_generic_balloon(
            ui,
            &msg.guid,
            origin,
            card_w,
            if b.app.name.is_empty() { "APP" } else { &b.app.name },
            if b.text.is_empty() { &b.app.bundle_id } else { &b.text },
            &b.app.bundle_id,
            tokens.incoming_text_secondary,
            card_bg,
            border,
            None,
            tokens,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_generic_balloon(
    ui: &mut Ui,
    guid: &str,
    origin: Vec2,
    card_w: f32,
    badge: &str,
    title: &str,
    subtitle: &str,
    accent: Color,
    bg: Color,
    border: Color,
    open_url: Option<&str>,
    tokens: &ThemeTokens,
) -> (Rect, bool) {
    let inner_w = card_w - 24.0;
    let badge_l = ui.layout_text(badge, &TextStyle::new(10.5).weight(Weight::Bold));
    let title_l = ui.layout_text(
        &truncate_ellipsis(title, 64),
        &TextStyle::new(14.0).weight(Weight::Semibold).wrap(inner_w),
    );
    let sub_l = ui.layout_text(
        &truncate_ellipsis(subtitle, 96),
        &TextStyle::new(12.0).wrap(inner_w),
    );
    let total_h = 12.0 + badge_l.size.y + 4.0 + title_l.size.y + 4.0 + sub_l.size.y + 12.0;
    let card_rect = Rect::from_min_size(origin, vec2(card_w, total_h));

    let id = ui.make_id(("balloon_card", guid));
    let resp = ui.interact(
        id,
        card_rect,
        if open_url.is_some() { Sense::Click } else { Sense::Hover },
    );
    if open_url.is_some() && resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let card_corner = tokens.card_corner();
    ui.painter().fill(card_rect, card_corner, bg);
    ui.painter().stroke(card_rect, card_corner, 0.75, border);

    let title_fg = if bg == Color::hex(0x1C1C1E) {
        Color::WHITE
    } else {
        tokens.incoming_text_primary
    };
    let sub_fg = if bg == Color::hex(0x1C1C1E) {
        Color::white(0.72)
    } else {
        tokens.incoming_text_secondary
    };

    let mut y = card_rect.min.y + 12.0;
    ui.painter().text(vec2(card_rect.min.x + 12.0, y), &badge_l, accent);
    y += badge_l.size.y + 4.0;
    ui.painter().text(vec2(card_rect.min.x + 12.0, y), &title_l, title_fg);
    y += title_l.size.y + 4.0;
    ui.painter().text(vec2(card_rect.min.x + 12.0, y), &sub_l, sub_fg);

    if resp.clicked
        && let Some(url) = open_url
    {
        ui.ctx
            .host_commands
            .push(HostCommand::OpenUrl(url.to_owned()));
    }
    (card_rect, resp.secondary_clicked)
}

fn parse_duration_secs(s: &str) -> Option<f32> {
    let (m, sec) = s.trim().split_once(':')?;
    let mins: f32 = m.parse().ok()?;
    let secs: f32 = sec.parse().ok()?;
    Some((mins * 60.0 + secs).max(1.0))
}

fn fallback_waveform(seed: &str, bars: usize) -> Vec<f32> {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (0..bars)
        .map(|i| {
            let phase = i as f32 * 0.45 + (h % 17) as f32 * 0.2;
            (0.22 + 0.42 * phase.sin().abs() + 0.28 * (phase * 1.7).cos().abs()).clamp(0.15, 0.96)
        })
        .collect()
}

pub(crate) fn truncate_ellipsis(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let taken: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{taken}…")
    } else {
        taken
    }
}

#[cfg(test)]
mod path_cache_tests {
    use super::*;

    #[test]
    fn path_status_cache_respects_ttl_and_invalidation() {
        let dir = std::env::temp_dir().join(format!(
            "enclave-path-cache-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("sample.bin");
        let _ = std::fs::remove_file(&file);

        let mut cache = PathStatusCache::default();
        assert!(!cache.exists(&file, 1.0));
        assert_eq!(cache.file_len(&file, 1.1), 0);

        // Create file on disk: within negative TTL (0.5s), cached false holds without stat().
        std::fs::write(&file, b"hello world").unwrap();
        assert!(!cache.exists(&file, 1.2));

        // Explicit invalidation (AttachmentReady) immediately reflects new file & byte length!
        cache.invalidate_all();
        assert!(cache.exists(&file, 1.2));
        assert_eq!(cache.file_len(&file, 1.3), 11);

        // After TTL expiry without explicit invalidation, re-stats cleanly.
        let _ = std::fs::remove_file(&file);
        assert!(cache.exists(&file, 2.5)); // still within 2.0s positive TTL
        assert!(!cache.exists(&file, 3.6)); // expired -> re-stat sees removal

        let _ = std::fs::remove_dir_all(&dir);
    }
}
