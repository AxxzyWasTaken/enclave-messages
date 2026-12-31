//! Draws validated `ENCL` v1 display lists with `rust-glass`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use enclave_glass_host::{
    DecodedEnclScene, EnclAlign, EnclDrawCmd, EnclIcon, EnclImageSource, EnclWeight, GlassPanelCmd,
    RustGlassCorner,
};
use rust_glass::prelude::{vec2, Color, Context, Corner, Glass, Id, ImageId, Material, Order, Rect, TextStyle, Vec2, Weight};
use rust_glass::text::TextLayout;
use rust_glass::{Painter, Waker};

use crate::audio_player::{
    format_audio_time, format_speed_label, ActiveAudioPlayback, InlineAudioPlayer,
};
use crate::audio_waveform::VOICE_WAVEFORM_PEAKS;
use crate::compositor_glass::{to_rect, GlassLayout};
use crate::media::{is_video_name, MediaLibrary, Placement};
use crate::power::WindowActivity;
use crate::sprites::{self, CardFace, TAIL_BOTTOM_Y_PT, TAIL_EDGE_X_PT, TAIL_SIZE_PT};
use crate::video_player::{
    format_video_time, open_file_externally, open_video_externally, show_in_folder,
    InlineVideoPlayer,
};

/// Corner patches reach this far, enough to cover the curve of the larger radius.
const CORNER_PATCH_PT: f32 = 25.0;
/// Longest side a picture card is rasterized at.
const MAX_CARD_PX: f32 = 1024.0;
/// Picture cards kept while off screen.
const MAX_IDLE_CARDS: usize = 48;
/// Glass at or above this layer is a popover or sheet.
const POPOVER_LAYER_Z: u32 = 6;

const FULL_UV: Rect = Rect {
    min: Vec2 { x: 0.0, y: 0.0 },
    max: Vec2 { x: 1.0, y: 1.0 },
};

/// Convert packed `0xRRGGBBAA` into `rust_glass::Color`.
#[inline]
pub fn rgba8_to_color(packed: u32) -> Color {
    let ch = |shift: u32| ((packed >> shift) & 0xFF) as f32 / 255.0;
    Color::rgba(ch(24), ch(16), ch(8), ch(0))
}

/// `radius` is the panel's own corner radius: a bar that has grown taller than its pill (search
/// row, several draft lines) keeps that radius instead of turning into a large oval.
fn map_corner(c: RustGlassCorner, radius: f32, height: f32) -> Corner {
    match c {
        RustGlassCorner::Radius(r) => Corner::Radius(r),
        RustGlassCorner::Capsule if radius > 0.0 && height > radius * 2.0 + 1.0 => Corner::Radius(radius),
        RustGlassCorner::Capsule => Corner::Capsule,
        RustGlassCorner::Circular(r) => Corner::Circular(r),
    }
}

/// Glass for a panel command. The wire carries the main optics; the light, rim and tone ranges
/// come from the kind of surface: bar, side panel or popover.
fn glass_material(panel: &GlassPanelCmd, dark: bool) -> Material {
    let sub = panel.to_rust_glass_submission(dark);
    let polarity = |light: f32, d: f32| if dark { d } else { light };
    let base = if panel.layer_z >= POPOVER_LAYER_Z {
        Material {
            outer_refraction: 3.8,
            outer_depth: 5.0,
            light_range: (0.76, 1.0),
            dark_range: (0.10, 0.34),
            rim_width: 0.9,
            rim_base: 0.34,
            shadow: polarity(0.24, 0.34),
            shadow_radius: 34.0,
            shadow_y: 14.0,
            ..Material::THICK
        }
    } else if matches!(sub.corner, RustGlassCorner::Capsule) {
        Material {
            outer_refraction: 3.2,
            outer_depth: 4.0,
            light_range: (0.64, 1.0),
            dark_range: (0.07, 0.46),
            rim_width: 0.85,
            rim_base: 0.36,
            dark_edge: polarity(0.18, 0.24),
            light_spill: polarity(0.20, 0.14),
            inner_glow: polarity(0.16, 0.10),
            shadow: polarity(0.15, 0.22),
            shadow_radius: 18.0,
            shadow_y: 6.0,
            ..Material::REGULAR
        }
    } else {
        Material {
            outer_refraction: 3.6,
            outer_depth: 4.5,
            light_range: (0.70, 1.0),
            dark_range: (0.09, 0.40),
            rim_width: 0.85,
            rim_base: 0.34,
            dark_edge: polarity(0.18, 0.24),
            light_spill: polarity(0.22, 0.14),
            inner_glow: polarity(0.12, 0.07),
            shadow: polarity(0.20, 0.28),
            shadow_radius: 28.0,
            shadow_y: 10.0,
            ..Material::THICK
        }
    };
    let tint = rgba8_to_color(sub.tint_rgba8);
    let mut mat = Material {
        refraction: sub.refraction,
        depth: sub.depth,
        dispersion: sub.dispersion,
        blur: sub.blur,
        saturation: sub.saturation,
        rim: sub.rim,
        shadow: base.shadow.min(sub.shadow),
        tint: (tint.a > 0.001).then_some(tint),
        ..base
    };
    if sub.refraction < 0.5 {
        // Reduced transparency: a frosted, nearly solid sheet.
        mat.outer_refraction = 0.0;
        mat.light_range = (0.94, 1.0);
        mat.dark_range = (0.10, 0.16);
        mat.light_spill = 0.0;
    }
    mat
}

#[derive(Clone, Copy)]
struct Clip {
    rect: Rect,
    mask: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CardKey {
    face: CardFace,
    w: u32,
    h: u32,
    radius: u32,
    rotation_centideg: i32,
}

#[derive(Clone, Copy)]
struct CardShape {
    rect: Rect,
    rotation_deg: f32,
    radius: f32,
}

struct CardSprite {
    image: ImageId,
    size_px: (u32, u32),
    last_used: u64,
}

/// Corner radii of a message bubble.
#[derive(Clone, Copy)]
struct Radii {
    top_left: f32,
    top_right: f32,
    bottom_left: f32,
    bottom_right: f32,
}

impl Radii {
    fn largest(self) -> f32 {
        self.top_left.max(self.top_right).max(self.bottom_left).max(self.bottom_right)
    }

    fn inset(self, by: f32) -> Self {
        let f = |r: f32| (r - by).max(0.0);
        Self {
            top_left: f(self.top_left),
            top_right: f(self.top_right),
            bottom_left: f(self.bottom_left),
            bottom_right: f(self.bottom_right),
        }
    }
}

/// Fill `r` with a vertical gradient and a separate radius per corner.
fn fill_bubble(p: &mut Painter<'_>, r: Rect, radii: Radii, top: Color, bottom: Color) {
    let outer = radii.largest();
    p.gradient(r, Corner::Radius(outer), top, bottom, vec2(0.0, 1.0));
    // The patches lie over the body, so they only work with solid colors.
    if top.a < 0.999 || bottom.a < 0.999 {
        return;
    }
    let size = vec2(
        CORNER_PATCH_PT.min(r.width() * 0.5),
        CORNER_PATCH_PT.min(r.height() * 0.5),
    );
    let h = r.height().max(1.0);
    let at = |y: f32| top.lerp(bottom, ((y - r.min.y) / h).clamp(0.0, 1.0));
    let corners = [
        (radii.top_left, vec2(r.min.x, r.min.y)),
        (radii.top_right, vec2(r.max.x - size.x, r.min.y)),
        (radii.bottom_left, vec2(r.min.x, r.max.y - size.y)),
        (radii.bottom_right, vec2(r.max.x - size.x, r.max.y - size.y)),
    ];
    for (radius, min) in corners {
        if radius + 0.5 < outer {
            let patch = Rect::from_min_size(min, size);
            p.gradient(patch, Corner::Radius(radius), at(patch.min.y), at(patch.max.y), vec2(0.0, 1.0));
        }
    }
}

/// Dashed outline that follows the rounded corners of `rect`.
fn dashed_outline(p: &mut Painter<'_>, rect: Rect, radius: f32, dash: f32, gap: f32, color: Color) {
    let r = rect.shrink(0.75);
    let radius = radius.min(r.width() * 0.5).min(r.height() * 0.5).max(0.0);
    let (sx, sy) = (r.width() - 2.0 * radius, r.height() - 2.0 * radius);
    let quarter = radius * std::f32::consts::FRAC_PI_2;
    let total = 2.0 * (sx + sy) + 4.0 * quarter;
    if !total.is_finite() || total < 8.0 {
        return;
    }
    // Clockwise from the start of the top edge: position after `d` points.
    let sides = [
        (sx, vec2(r.min.x + radius, r.min.y), vec2(1.0, 0.0)),
        (sy, vec2(r.max.x, r.min.y + radius), vec2(0.0, 1.0)),
        (sx, vec2(r.max.x - radius, r.max.y), vec2(-1.0, 0.0)),
        (sy, vec2(r.min.x, r.max.y - radius), vec2(0.0, -1.0)),
    ];
    let point = |d: f32| {
        let mut left = d.rem_euclid(total);
        for (len, start, dir) in sides {
            if left <= len {
                return start + dir * left;
            }
            left -= len;
            if left <= quarter && quarter > 0.0 {
                let end = start + dir * len;
                let a = left / radius.max(0.001);
                let inward = vec2(-dir.y, dir.x);
                return end + dir * (radius * a.sin()) + inward * (radius * (1.0 - a.cos()));
            }
            left -= quarter;
        }
        sides[0].1
    };
    let (dash, gap) = (dash.clamp(1.0, 40.0), gap.clamp(1.0, 40.0));
    let count = (total / (dash + gap)).round().clamp(2.0, 1200.0);
    let step = total / count;
    let dash = dash.min(step - 1.0).max(1.0);
    for i in 0..count as usize {
        let start = i as f32 * step;
        // Two pieces per dash keep it on the curve in the corners.
        let (a, b, c) = (point(start), point(start + dash * 0.5), point(start + dash));
        p.line(a, b, 1.4, color);
        p.line(b, c, 1.4, color);
    }
}

fn map_weight(w: EnclWeight) -> Weight {
    match w {
        EnclWeight::Regular => Weight::Regular,
        EnclWeight::Medium => Weight::Medium,
        EnclWeight::Semibold => Weight::Semibold,
        EnclWeight::Bold => Weight::Bold,
    }
}

/// Lay out one line, shortened with an ellipsis if it is wider than `max_w`.
fn fit_line(ctx: &mut Context, text: &str, style: &TextStyle, max_w: f32) -> Rc<TextLayout> {
    let full = ctx.text.layout(text, style);
    if max_w <= 0.0 || full.size.x <= max_w + 0.5 {
        return full;
    }
    let cuts: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    let (mut lo, mut hi) = (0usize, cuts.len());
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        let candidate = format!("{}…", text[..cuts[mid]].trim_end());
        if ctx.text.layout(&candidate, style).size.x <= max_w {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let end = cuts.get(lo).copied().unwrap_or(0);
    ctx.text.layout(&format!("{}…", text[..end].trim_end()), style)
}

/// Pixel size an icon of `raw` physical pixels is rasterized at. A few steps keep the cache small.
fn icon_sprite_px(raw: f32) -> u32 {
    let raw = raw.clamp(8.0, 128.0);
    if raw <= 36.0 {
        ((raw * 0.5).round() * 2.0) as u32
    } else if raw <= 52.0 {
        ((raw * 0.25).round() * 4.0) as u32
    } else if raw <= 72.0 {
        64
    } else {
        128
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct VideoScrubLayout {
    /// Full interactive hit strip at the bottom of the video card (~30 pt tall).
    pub hit_rect: Rect,
    /// Visual bottom scrim backdrop covering the scrub controls.
    pub scrim_rect: Rect,
    /// Horizontal progress track bar mapping pointer x -> fraction in `[0.0, 1.0]`.
    pub track_rect: Rect,
    /// Center y coordinate of the track bar and circular scrub knob.
    pub track_center_y: f32,
}

/// Compute the interactive bottom scrub bar geometry for a video card rectangle.
pub(crate) fn compute_video_scrub_layout(card_rect: Rect) -> VideoScrubLayout {
    let pad_x = 12.0_f32.min(card_rect.width() * 0.12).max(4.0);
    let hit_h = 30.0_f32.min((card_rect.height() * 0.38).max(16.0));
    let hit_rect = Rect::from_min_size(
        vec2(card_rect.min.x, card_rect.max.y - hit_h),
        vec2(card_rect.width(), hit_h),
    );
    let scrim_h = (hit_h + 22.0).min(card_rect.height() * 0.58);
    let scrim_rect = Rect::from_min_size(
        vec2(card_rect.min.x, card_rect.max.y - scrim_h),
        vec2(card_rect.width(), scrim_h),
    );
    let track_h = 4.0;
    let track_center_y = (card_rect.max.y - 12.0).clamp(hit_rect.min.y + 6.0, card_rect.max.y - 4.0);
    let track_w = (card_rect.width() - pad_x * 2.0).max(8.0);
    let track_rect = Rect::from_min_size(
        vec2(card_rect.min.x + pad_x, track_center_y - track_h * 0.5),
        vec2(track_w, track_h),
    );
    VideoScrubLayout {
        hit_rect,
        scrim_rect,
        track_rect,
        track_center_y,
    }
}

/// Map a pointer X coordinate to a clamped scrub fraction in `0.0..=1.0`.
pub(crate) fn scrub_fraction_for_x(x: f32, track_rect: Rect) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    ((x - track_rect.min.x) / track_rect.width().max(1.0)).clamp(0.0, 1.0)
}

#[derive(Clone)]
struct MediaHit {
    source: EnclImageSource,
    name: String,
    rect: Rect,
    is_video: bool,
    decoded: bool,
    scrub_rect: Option<Rect>,
    track_rect: Option<Rect>,
}

#[derive(Clone)]
struct AudioHit {
    source: EnclImageSource,
    name: String,
    rect: Rect,
    play_rect: Rect,
    wave_rect: Rect,
    speed_rect: Option<Rect>,
    duration_ms: u32,
}

struct AudioScrubState {
    name: String,
    path: PathBuf,
    wave_rect: Rect,
    duration_ms: u32,
    frac: f32,
    last_seek_sent: Instant,
}

struct VideoScrubState {
    name: String,
    path: PathBuf,
    track_rect: Rect,
    frac: f32,
    last_seek_sent: Instant,
    dirty_since_last_seek: bool,
}

#[derive(Clone)]
struct ActiveVideoRender {
    name: String,
    image: ImageId,
    paused: bool,
    elapsed_secs: f64,
    duration_secs: Option<f64>,
}

const DOUBLE_CLICK_WINDOW: Duration = Duration::from_millis(380);
const VIDEO_SCRUB_THROTTLE: Duration = Duration::from_millis(100);

/// Renders display lists and keeps the sprites they use.
#[derive(Default)]
pub struct SceneRenderer {
    icons: HashMap<(EnclIcon, u32), ImageId>,
    tails: HashMap<(u32, bool), ImageId>,
    cards: HashMap<CardKey, CardSprite>,
    frame: u64,
    /// Files for `Image` commands. Without it only the placeholders are drawn.
    media: Option<MediaLibrary>,
    video_player: InlineVideoPlayer,
    audio_player: InlineAudioPlayer,
    media_hits: Vec<MediaHit>,
    audio_hits: Vec<AudioHit>,
    audio_cards: Vec<(Rect, u32)>,
    scrubbing_audio: Option<AudioScrubState>,
    scrubbing_video: Option<VideoScrubState>,
    overlay_rects: Vec<Rect>,
    last_media_click: Option<(String, Instant)>,
    playing_video_rect: Option<Rect>,
    /// Glass of the scene the compositor draws. The window is see-through there.
    compositor: GlassLayout,
    caret_rect: Option<Rect>,
}

impl SceneRenderer {
    pub fn with_media(media: Option<MediaLibrary>) -> Self {
        Self { media, ..Self::default() }
    }

    pub fn media(&self) -> Option<&MediaLibrary> {
        self.media.as_ref()
    }

    pub fn set_waker(&mut self, waker: Option<Waker>) {
        if let Some(media) = self.media.as_ref() {
            media.set_waker(waker.clone());
        }
        self.video_player.set_waker(waker.clone());
        self.audio_player.set_waker(waker);
    }

    pub fn stop_video(&mut self, ctx: Option<&mut Context>) {
        self.scrubbing_video = None;
        self.video_player.stop(ctx);
    }

    pub fn has_active_video(&self) -> bool {
        self.video_player.is_active()
    }

    pub fn seek_video_relative(&mut self, delta_secs: f64, ctx: &mut Context) -> bool {
        if self.video_player.seek_relative(delta_secs, Some(ctx)) {
            ctx.request_repaint();
            true
        } else {
            false
        }
    }

    /// Slow down or stop the timers of playing media.
    pub fn set_activity(&mut self, activity: WindowActivity) {
        self.video_player.set_activity(activity);
        self.audio_player.set_activity(activity);
    }

    pub fn pause_video(&mut self) {
        self.video_player.pause();
    }

    /// Glass that the compositor draws from the next frame on.
    pub fn set_compositor_glass(&mut self, drawn: GlassLayout) {
        self.compositor = drawn;
    }

    /// Where the text caret was drawn in the last frame.
    pub fn caret_rect(&self) -> Option<Rect> {
        self.caret_rect
    }

    pub fn stop_audio(&mut self) {
        self.scrubbing_audio = None;
        self.audio_player.stop();
    }

    pub fn take_audio_played(&mut self) -> Option<String> {
        self.audio_player.take_started_attachment()
    }

    /// Handle a primary click on a rendered audio, video, or photo attachment.
    /// Audio cards support sub-region Play/Pause, waveform click/drag seek, and speed toggle.
    pub fn handle_media_click(&mut self, x: f32, y: f32, ctx: &mut Context) -> bool {
        let pt = vec2(x, y);
        if self.overlay_rects.iter().any(|r| r.contains(pt)) {
            return false;
        }
        if let Some(ahit) = self.audio_hits.iter().rev().find(|h| h.rect.contains(pt)).cloned() {
            if let Some(path) = self
                .media
                .as_ref()
                .and_then(|m| m.attachment_path(ahit.source, &ahit.name))
            {
                if ahit.speed_rect.is_some_and(|sr| sr.contains(pt)) {
                    self.audio_player.cycle_speed(&ahit.name);
                    ctx.request_repaint();
                    return true;
                }
                if ahit.wave_rect.contains(pt) && !ahit.play_rect.contains(pt) {
                    let frac = ((x - ahit.wave_rect.min.x) / ahit.wave_rect.width().max(1.0))
                        .clamp(0.0, 1.0);
                    self.stop_video(Some(ctx));
                    self.audio_player
                        .seek_fraction(&ahit.name, &path, ahit.duration_ms, frac);
                    self.scrubbing_audio = Some(AudioScrubState {
                        name: ahit.name,
                        path,
                        wave_rect: ahit.wave_rect,
                        duration_ms: ahit.duration_ms,
                        frac,
                        last_seek_sent: Instant::now(),
                    });
                    ctx.request_repaint();
                    return true;
                }
                self.stop_video(Some(ctx));
                self.audio_player
                    .toggle_play_pause(&ahit.name, &path, ahit.duration_ms);
                ctx.request_repaint();
                return true;
            }
        }
        let hit = self.media_hits.iter().rev().find(|h| h.rect.contains(pt)).cloned();
        let Some(hit) = hit else {
            return false;
        };
        let Some(path) = self.media.as_ref().and_then(|m| m.attachment_path(hit.source, &hit.name)) else {
            return false;
        };
        // Interactive bottom video scrub bar: seeks immediately and starts drag-scrubbing
        // without triggering play/pause or double-click external mpv.
        if hit.decoded && hit.is_video {
            if let (Some(scrub_rect), Some(track_rect)) = (hit.scrub_rect, hit.track_rect) {
                if scrub_rect.contains(pt) {
                    let frac = scrub_fraction_for_x(x, track_rect);
                    self.last_media_click = None;
                    self.stop_audio();
                    self.video_player.seek_fraction(&hit.name, &path, frac, Some(ctx));
                    self.scrubbing_video = Some(VideoScrubState {
                        name: hit.name,
                        path,
                        track_rect,
                        frac,
                        last_seek_sent: Instant::now(),
                        dirty_since_last_seek: false,
                    });
                    ctx.request_repaint();
                    return true;
                }
            }
        }
        let now = Instant::now();
        let is_double = self
            .last_media_click
            .as_ref()
            .is_some_and(|(prev, at)| prev == &hit.name && now.saturating_duration_since(*at) <= DOUBLE_CLICK_WINDOW);
        if is_double {
            self.last_media_click = None;
            if !hit.decoded {
                show_in_folder(&path);
            } else if hit.is_video {
                self.stop_audio();
                self.stop_video(Some(ctx));
                open_video_externally(&path);
            } else {
                open_file_externally(&path);
            }
            return true;
        }
        self.last_media_click = Some((hit.name.clone(), now));
        if hit.decoded && hit.is_video {
            self.stop_audio();
            self.video_player.toggle_play_pause(&hit.name, &path, Some(ctx));
            ctx.request_repaint();
            return true;
        }
        false
    }

    /// Forward ongoing pointer drag / release for audio waveform and video scrub-bar scrubbing.
    pub fn handle_media_pointer(&mut self, ctx: &mut Context) {
        self.handle_audio_scrub_pointer(ctx);
        self.handle_video_scrub_pointer(ctx);
    }

    fn handle_audio_scrub_pointer(&mut self, ctx: &mut Context) {
        let Some(scrub) = self.scrubbing_audio.as_mut() else {
            return;
        };
        if let Some(p) = ctx.input.pointer {
            let frac = ((p.x - scrub.wave_rect.min.x) / scrub.wave_rect.width().max(1.0))
                .clamp(0.0, 1.0);
            if (frac - scrub.frac).abs() > 0.004 {
                scrub.frac = frac;
                if scrub.last_seek_sent.elapsed() >= Duration::from_millis(40) {
                    scrub.last_seek_sent = Instant::now();
                    self.audio_player.seek_fraction(
                        &scrub.name,
                        &scrub.path,
                        scrub.duration_ms,
                        frac,
                    );
                }
                ctx.request_repaint();
            }
        }
        if ctx.input.released || !ctx.input.down {
            if let Some(done) = self.scrubbing_audio.take() {
                self.audio_player.seek_fraction(
                    &done.name,
                    &done.path,
                    done.duration_ms,
                    done.frac,
                );
                ctx.request_repaint();
            }
        }
    }

    fn handle_video_scrub_pointer(&mut self, ctx: &mut Context) {
        if self.scrubbing_video.is_none() {
            return;
        }
        let mut throttled_seek: Option<(String, PathBuf, f32)> = None;
        if let Some(scrub) = self.scrubbing_video.as_mut() {
            if let Some(p) = ctx.input.pointer {
                let frac = scrub_fraction_for_x(p.x, scrub.track_rect);
                if (frac - scrub.frac).abs() > 0.002 {
                    scrub.frac = frac;
                    scrub.dirty_since_last_seek = true;
                    ctx.request_repaint();
                }
                if scrub.dirty_since_last_seek && scrub.last_seek_sent.elapsed() >= VIDEO_SCRUB_THROTTLE {
                    scrub.last_seek_sent = Instant::now();
                    scrub.dirty_since_last_seek = false;
                    throttled_seek = Some((scrub.name.clone(), scrub.path.clone(), scrub.frac));
                }
            }
        }
        if let Some((name, path, frac)) = throttled_seek {
            self.video_player.seek_fraction(&name, &path, frac, Some(ctx));
            ctx.request_repaint();
        }
        if ctx.input.released || !ctx.input.down {
            if let Some(done) = self.scrubbing_video.take() {
                if done.dirty_since_last_seek {
                    self.video_player
                        .seek_fraction(&done.name, &done.path, done.frac, Some(ctx));
                }
                ctx.request_repaint();
            }
        }
    }

    fn icon(&mut self, ctx: &mut Context, icon: EnclIcon, px: u32) -> ImageId {
        *self
            .icons
            .entry((icon, px))
            .or_insert_with(|| ctx.add_image(px, px, sprites::icon_rgba(icon, px)))
    }

    fn tail(&mut self, ctx: &mut Context, px: u32, outgoing: bool) -> ImageId {
        *self
            .tails
            .entry((px, outgoing))
            .or_insert_with(|| ctx.add_image(px, px, sprites::tail_rgba(px, outgoing)))
    }

    /// Paint a picture card turned around its center, with a soft shadow.
    fn card(&mut self, ctx: &mut Context, layer: usize, clip: Clip, shape: CardShape, face: CardFace) {
        let CardShape { rect: r, rotation_deg, radius } = shape;
        if !r.is_positive() || !r.expand(r.width().max(r.height())).intersects(&clip.rect) {
            return;
        }
        let ppp = ctx.pixels_per_point.max(0.5);
        let scale = ppp.min(MAX_CARD_PX / r.width().max(r.height()));
        let (w, h) = ((r.width() * scale).round().max(1.0), (r.height() * scale).round().max(1.0));
        let key = CardKey {
            face,
            w: w as u32,
            h: h as u32,
            radius: (radius * scale * 4.0).round().max(0.0) as u32,
            rotation_centideg: (rotation_deg.rem_euclid(360.0) * 100.0).round() as i32,
        };
        let frame = self.frame;
        let sprite = self.cards.entry(key).or_insert_with(|| {
            let (cw, ch, rgba) = sprites::card_rgba(face, w, h, rotation_deg, radius * scale);
            CardSprite {
                image: ctx.add_image(cw, ch, rgba),
                size_px: (cw, ch),
                last_used: frame,
            }
        });
        sprite.last_used = frame;
        let size = vec2(sprite.size_px.0 as f32, sprite.size_px.1 as f32) * (1.0 / scale);
        let image = sprite.image;
        let mut p = ctx.painter(layer, clip.rect);
        p.with_mask(clip.mask, |p| {
            p.shadow(
                r.shrink(2.0).translate(vec2(0.0, 3.0)),
                Corner::Radius(radius),
                9.0,
                Color::rgba(0.0, 0.0, 0.0, 0.26),
            );
            p.image(Rect::from_center_size(r.center(), size), Corner::Radius(0.0), image, FULL_UV, Color::WHITE);
        });
    }

    fn drop_idle_cards(&mut self, ctx: &mut Context) {
        if self.cards.len() <= MAX_IDLE_CARDS {
            return;
        }
        let frame = self.frame;
        self.cards.retain(|_, c| {
            let keep = c.last_used == frame;
            if !keep {
                ctx.remove_image(c.image);
            }
            keep
        });
    }

    /// Draw one frame.
    pub fn render(&mut self, ctx: &mut Context, scene: &DecodedEnclScene) {
        self.frame += 1;
        self.media_hits.clear();
        self.audio_hits.clear();
        self.audio_cards.clear();
        self.overlay_rects.clear();
        self.playing_video_rect = None;
        self.caret_rect = None;
        if let Some(media) = self.media.as_mut() {
            media.begin_frame(ctx);
        }
        let active_video = self.video_player.poll_frame(ctx).map(|f| ActiveVideoRender {
            name: f.name.to_owned(),
            image: f.image,
            paused: f.paused,
            elapsed_secs: f.elapsed_secs,
            duration_secs: f.duration_secs,
        });
        let active_audio = self.audio_player.poll(ctx);
        let dark = scene.header.dark;
        ctx.theme.dark = dark;
        let layer = ctx.layer(Id::new("encl_scene_root"), Order::Content);
        if !self.compositor.base && !has_opaque_backdrop(scene, ctx.screen) {
            // Nothing blurs the desktop there, so it must not show. This is also the part a scene
            // does not reach yet while the window is made larger.
            let screen = ctx.screen;
            let base = if dark { Color::gray(0.07) } else { Color::gray(0.95) };
            let mut p = ctx.painter(layer, screen);
            let holes = self.outside_panes(&mut p, scene, 0);
            p.with_mask(holes, |p| p.fill(screen.expand(1.0), Corner::Radius(0.0), base));
        }
        let mut clips = vec![Clip { rect: ctx.screen, mask: 0 }];
        for (idx, cmd) in scene.commands.iter().enumerate() {
            let clip = clips.last().copied().unwrap_or(Clip { rect: ctx.screen, mask: 0 });
            match cmd {
                EnclDrawCmd::PushClip { rect, feather_top, feather_bottom } => {
                    let r = to_rect(*rect);
                    let mut mask = clip.mask;
                    if *feather_top > 0.0 || *feather_bottom > 0.0 {
                        let feather = rust_glass::paint::Feather {
                            left: 0.0,
                            top: *feather_top,
                            right: 0.0,
                            bottom: *feather_bottom,
                        };
                        let mut p = ctx.painter(layer, clip.rect);
                        let mut added = clip.mask;
                        p.with_mask(clip.mask, |p| added = p.add_mask(r, Corner::Radius(0.0), false, feather));
                        mask = added;
                    }
                    clips.push(Clip { rect: clip.rect.intersect(r), mask });
                }
                EnclDrawCmd::PopClip => {
                    if clips.len() > 1 {
                        clips.pop();
                    }
                }
                _ if !clip.rect.is_positive() => {}
                _ => self.draw(
                    ctx,
                    layer,
                    clip,
                    idx,
                    cmd,
                    scene,
                    active_video.as_ref(),
                    active_audio.as_ref(),
                ),
            }
        }
        if let Some(active_name) = self.video_player.active_name().map(str::to_owned) {
            if !self.media_hits.iter().any(|h| h.is_video && h.name == active_name) {
                self.stop_video(Some(ctx));
            }
        }
        // Keep playing voice messages alive while scrolling the timeline off-screen;
        // playback only stops on explicit stop/EOF, starting another media item,
        // starting voice recording, or closing the window.
        self.drop_idle_cards(ctx);
        if let Some(media) = self.media.as_mut() {
            media.end_frame(ctx);
        }
    }

    /// A mask that keeps everything out of the panes the compositor draws.
    fn outside_panes(&self, p: &mut Painter<'_>, scene: &DecodedEnclScene, mut mask: u32) -> u32 {
        for pane in &self.compositor.panes {
            let Some(EnclDrawCmd::GlassPanel(panel)) = scene.commands.get(pane.index) else { continue };
            let corner = map_corner(panel.to_rust_glass_submission(scene.header.dark).corner, panel.corner_radius, panel.rect.h);
            mask = outside(p, to_rect(panel.rect), corner, mask);
        }
        mask
    }

    #[allow(clippy::too_many_arguments)]
    fn draw(
        &mut self,
        ctx: &mut Context,
        layer: usize,
        clip: Clip,
        idx: usize,
        cmd: &EnclDrawCmd,
        scene: &DecodedEnclScene,
        active_video: Option<&ActiveVideoRender>,
        active_audio: Option<&ActiveAudioPlayback>,
    ) {
        let dark = scene.header.dark;
        let card_radius = if scene.header.tahoe_glass { 18.0 } else { 11.0 };
        match cmd {
            EnclDrawCmd::GlassPanel(panel) => {
                let sub = panel.to_rust_glass_submission(dark);
                let r = to_rect(sub.rect);
                if panel.layer_z >= POPOVER_LAYER_Z {
                    self.overlay_rects.push(r);
                }
                let corner = map_corner(sub.corner, panel.corner_radius, panel.rect.h);
                if self.compositor.panes.iter().any(|pane| pane.index == idx) {
                    let material = glass_material(panel, dark);
                    let mut p = ctx.painter(layer, clip.rect);
                    p.with_mask(clip.mask, |p| compositor_pane(p, r, corner, &material, dark));
                    return;
                }
                let mut glass = Glass::new(r, corner, glass_material(panel, dark))
                    .darkness(sub.darkness);
                ctx.prepare_glass(Id::new(("encl_glass", idx as u64)), &mut glass, false);
                ctx.painter(layer, clip.rect).with_mask(clip.mask, |p| p.glass(&glass));
            }
            EnclDrawCmd::MessageBubble {
                rect,
                top_left,
                top_right,
                bottom_left,
                bottom_right,
                has_tail,
                dashed_stroke,
                grad_top_rgba8,
                grad_bottom_rgba8,
                stroke_rgba8,
                dash_len,
                dash_gap,
                dissolve_alpha,
            } => {
                let r = to_rect(*rect);
                if !r.expand(TAIL_SIZE_PT).intersects(&clip.rect) {
                    return;
                }
                let alpha = dissolve_alpha.clamp(0.0, 1.0);
                let top = rgba8_to_color(*grad_top_rgba8).fade(alpha);
                let bottom = rgba8_to_color(*grad_bottom_rgba8).fade(alpha);
                let stroke = rgba8_to_color(*stroke_rgba8).fade(alpha);
                let radii = Radii {
                    top_left: *top_left,
                    top_right: *top_right,
                    bottom_left: *bottom_left,
                    bottom_right: *bottom_right,
                };
                let ppp = ctx.pixels_per_point.max(0.5);
                // The tail points to the side whose bottom corner is tighter, or to the right on a tie.
                let outgoing = *bottom_right <= *bottom_left;
                let tail = (*has_tail && !*dashed_stroke && r.height() >= TAIL_SIZE_PT).then(|| {
                    let px = (TAIL_SIZE_PT * ppp).round().max(8.0) as u32;
                    let x = if outgoing { r.max.x - TAIL_EDGE_X_PT } else { r.min.x - (TAIL_SIZE_PT - TAIL_EDGE_X_PT) };
                    let min = vec2(x, r.max.y - TAIL_BOTTOM_Y_PT);
                    (self.tail(ctx, px, outgoing), Rect::from_min_size(min, vec2(TAIL_SIZE_PT, TAIL_SIZE_PT)))
                });
                let radii = if tail.is_some() {
                    // The tail sprite replaces the tight corner, so the body stays fully round there.
                    let round = radii.largest();
                    Radii { bottom_left: if outgoing { radii.bottom_left } else { round }, bottom_right: if outgoing { round } else { radii.bottom_right }, ..radii }
                } else {
                    radii
                };
                ctx.painter(layer, clip.rect).with_mask(clip.mask, |p| {
                    if let Some((image, at)) = tail {
                        let h = r.height().max(1.0);
                        p.image(at, Corner::Radius(0.0), image, FULL_UV, top.lerp(bottom, ((h - 5.0) / h).clamp(0.0, 1.0)));
                    }
                    if *dashed_stroke {
                        fill_bubble(p, r, radii, top, bottom);
                        if stroke.a > 0.001 {
                            dashed_outline(p, r, radii.largest(), *dash_len, *dash_gap, stroke);
                        }
                    } else if stroke.a > 0.001 {
                        fill_bubble(p, r, radii, stroke, stroke);
                        fill_bubble(p, r.shrink(1.0), radii.inset(1.0), top, bottom);
                    } else {
                        fill_bubble(p, r, radii, top, bottom);
                    }
                });
            }
            EnclDrawCmd::PhotoCard { rect, rotation_deg, corner_radius, .. } => {
                let shape = CardShape { rect: to_rect(*rect), rotation_deg: *rotation_deg, radius: *corner_radius };
                self.card(ctx, layer, clip, shape, CardFace::Placeholder { dark });
            }
            EnclDrawCmd::Artwork { rect, rotation_deg, corner_radius, style } => {
                let shape = CardShape { rect: to_rect(*rect), rotation_deg: *rotation_deg, radius: *corner_radius };
                self.card(ctx, layer, clip, shape, CardFace::Landscape(*style));
            }
            EnclDrawCmd::Image { source, name, rect, rotation_deg, corner_radius } => {
                let r = to_rect(*rect);
                if !r.is_positive() || !r.expand(r.width().max(r.height()) * 0.5).intersects(&clip.rect) {
                    return;
                }
                let vis = r.intersect(clip.rect);
                if let Some(active) = active_video.filter(|a| a.name == name.as_str()) {
                    let scrub_layout = compute_video_scrub_layout(r);
                    let scrub_hit = scrub_layout.hit_rect.intersect(clip.rect);
                    if matches!(source, EnclImageSource::Attachments) && vis.is_positive() {
                        self.media_hits.push(MediaHit {
                            source: *source,
                            name: name.clone(),
                            rect: vis,
                            is_video: true,
                            decoded: true,
                            scrub_rect: scrub_hit.is_positive().then_some(scrub_hit),
                            track_rect: Some(scrub_layout.track_rect),
                        });
                    }
                    let corner = Corner::Circular(corner_radius.min(r.width() * 0.5).min(r.height() * 0.5));
                    if !active.paused {
                        self.playing_video_rect = Some(r);
                    }
                    let active_scrub = self
                        .scrubbing_video
                        .as_ref()
                        .filter(|s| s.name == name.as_str())
                        .map(|s| s.frac);
                    let is_scrubbing = active_scrub.is_some();
                    let is_hovered = ctx
                        .input
                        .pointer
                        .is_some_and(|p| scrub_hit.contains(p));
                    let dur_opt = active.duration_secs.filter(|d| d.is_finite() && *d > 0.01);
                    let display_elapsed = active_scrub
                        .and_then(|f| dur_opt.map(|d| f64::from(f) * d))
                        .unwrap_or(active.elapsed_secs);
                    let display_frac = active_scrub.unwrap_or_else(|| {
                        dur_opt
                            .map(|d| (display_elapsed / d).clamp(0.0, 1.0) as f32)
                            .unwrap_or(0.0)
                    });
                    let time_str = match dur_opt {
                        Some(dur) => format!(
                            "{} / {}",
                            format_video_time(display_elapsed),
                            format_video_time(dur)
                        ),
                        None => format_video_time(display_elapsed),
                    };
                    let time_layout = ctx
                        .text
                        .layout(&time_str, &TextStyle::new(10.5).weight(Weight::Semibold));
                    let emphasized = is_scrubbing || is_hovered;
                    let bar_h = if emphasized { 5.0 } else { 4.0 };
                    let track_rect = Rect::from_min_size(
                        vec2(
                            scrub_layout.track_rect.min.x,
                            scrub_layout.track_center_y - bar_h * 0.5,
                        ),
                        vec2(scrub_layout.track_rect.width(), bar_h),
                    );
                    let knob_d = if emphasized { 13.0 } else { 10.0 };
                    ctx.painter(layer, clip.rect).with_mask(clip.mask, |p| {
                        p.image(r, corner, active.image, FULL_UV, Color::WHITE);
                        // Clip bottom scrim & scrub controls to the video card's rounded corners.
                        let card_mask =
                            p.add_mask(r, corner, false, rust_glass::paint::Feather::default());
                        p.with_mask(card_mask, |p| {
                            // Semi-transparent bottom scrim gradient for crisp control legibility.
                            p.gradient(
                                scrub_layout.scrim_rect,
                                Corner::Radius(0.0),
                                Color::rgba(0.0, 0.0, 0.0, 0.0),
                                Color::rgba(0.0, 0.0, 0.0, 0.68),
                                vec2(0.0, 1.0),
                            );
                            // Track background.
                            p.fill(track_rect, Corner::Capsule, Color::rgba(1.0, 1.0, 1.0, 0.32));
                            // Filled progress bar.
                            let fill_w = (track_rect.width() * display_frac).clamp(0.0, track_rect.width());
                            if fill_w > 0.5 {
                                p.fill(
                                    Rect::from_min_size(track_rect.min, vec2(fill_w.max(bar_h), bar_h)),
                                    Corner::Capsule,
                                    Color::rgba(1.0, 1.0, 1.0, 0.96),
                                );
                            }
                            // Circular scrub handle / knob.
                            let knob_x = (track_rect.min.x + track_rect.width() * display_frac)
                                .clamp(track_rect.min.x, track_rect.max.x);
                            let knob = Rect::from_center_size(
                                vec2(knob_x, scrub_layout.track_center_y),
                                vec2(knob_d, knob_d),
                            );
                            p.shadow(
                                knob.translate(vec2(0.0, 1.0)),
                                Corner::Capsule,
                                4.0,
                                Color::rgba(0.0, 0.0, 0.0, 0.45),
                            );
                            p.fill(knob, Corner::Capsule, Color::WHITE);
                            // Readable elapsed / total timestamp pill.
                            let pill_w = time_layout.size.x + 12.0;
                            let pill_h = 18.0;
                            let pill_y = (scrub_layout.track_center_y - bar_h * 0.5 - pill_h - 6.0)
                                .max(r.min.y + 6.0);
                            let pill = Rect::from_min_size(
                                vec2(track_rect.min.x, pill_y),
                                vec2(pill_w, pill_h),
                            );
                            p.fill(pill, Corner::Capsule, Color::rgba(0.0, 0.0, 0.0, 0.56));
                            p.text(
                                vec2(pill.min.x + 6.0, pill.center().y - time_layout.size.y * 0.5),
                                &time_layout,
                                Color::WHITE,
                            );
                        });
                    });
                    return;
                }
                let ppp = ctx.pixels_per_point.max(0.5);
                let place = Placement { w: r.width(), h: r.height(), rotation_deg: *rotation_deg, radius: *corner_radius };
                let Some(pic) = self.media.as_mut().and_then(|m| m.picture(*source, name, place, ppp)) else {
                    // Only register a non-decoded hit once decoding has failed so double-click
                    // safely opens the containing folder instead of launching a desktop handler.
                    if matches!(source, EnclImageSource::Attachments)
                        && vis.is_positive()
                        && self.media.as_ref().is_some_and(|m| m.has_failed(*source, name))
                    {
                        self.media_hits.push(MediaHit {
                            source: *source,
                            name: name.clone(),
                            rect: vis,
                            is_video: false,
                            decoded: false,
                            scrub_rect: None,
                            track_rect: None,
                        });
                    }
                    return;
                };
                if matches!(source, EnclImageSource::Attachments) && vis.is_positive() {
                    self.media_hits.push(MediaHit {
                        source: *source,
                        name: name.clone(),
                        rect: vis,
                        is_video: is_video_name(name),
                        decoded: true,
                        scrub_rect: None,
                        track_rect: None,
                    });
                }
                // A turned picture already has its corners.
                let (at, corner) = if *rotation_deg == 0.0 {
                    (r, Corner::Circular(corner_radius.min(r.width() * 0.5).min(r.height() * 0.5)))
                } else {
                    (Rect::from_center_size(r.center(), vec2(pic.size_pt.0, pic.size_pt.1)), Corner::Radius(0.0))
                };
                ctx.painter(layer, clip.rect)
                    .with_mask(clip.mask, |p| p.image(at, corner, pic.image, FULL_UV, Color::WHITE));
            }
            EnclDrawCmd::AudioSource { source, name, rect, duration_ms } => {
                let r = to_rect(*rect);
                if !r.is_positive() || !r.intersects(&clip.rect) {
                    return;
                }
                let bar_h = r.height().min(48.0);
                let card_top = Rect::from_min_size(r.min, vec2(r.width(), bar_h));

                // Match the AudioCard fill drawn just before AudioSource so we cleanly
                // cover the static placeholder and adapt ink colors to outgoing vs incoming.
                let fill_rgba8 = self
                    .audio_cards
                    .iter()
                    .rev()
                    .find(|(cr, _)| {
                        (cr.min.x - r.min.x).abs() < 1.5
                            && (cr.min.y - r.min.y).abs() < 1.5
                            && (cr.width() - r.width()).abs() < 1.5
                    })
                    .map(|(_, rgba)| *rgba)
                    .unwrap_or(if dark { 0x262629FF } else { 0xE5E5EAFF });
                let fill_color = rgba8_to_color(fill_rgba8);
                let is_outgoing_colored =
                    (fill_color.b - fill_color.r) > 0.15 || (fill_color.g - fill_color.r) > 0.15;
                let is_light_card =
                    (fill_color.r * 0.299 + fill_color.g * 0.587 + fill_color.b * 0.114) > 0.55;

                // Non-blocking background waveform + exact duration lookup.
                let attachment_path = matches!(source, EnclImageSource::Attachments)
                    .then(|| self.media.as_ref().and_then(|m| m.attachment_path(*source, name)))
                    .flatten();
                let meta_snapshot = attachment_path
                    .as_deref()
                    .and_then(|p| self.audio_player.meta_for(p).cloned());

                let active = active_audio.filter(|a| a.name == name.as_str());
                let scrub_frac = self
                    .scrubbing_audio
                    .as_ref()
                    .filter(|s| s.name == name.as_str())
                    .map(|s| s.frac);
                let error_msg = self.audio_player.error_for(name).map(str::to_owned);

                let dur_secs = active
                    .and_then(|a| a.duration_secs)
                    .or_else(|| meta_snapshot.as_ref().and_then(|m| m.duration_secs))
                    .filter(|d| d.is_finite() && *d > 0.01)
                    .or_else(|| (*duration_ms > 0).then(|| f64::from(*duration_ms) / 1000.0));

                let play_rect = Rect::from_min_size(
                    vec2(r.min.x + 9.0, r.min.y + (bar_h - 30.0) * 0.5),
                    vec2(30.0, 30.0),
                );

                let (time_layout, speed_layout, speed_rect, trail_w, progress, is_playing) =
                    if let Some(act) = active {
                        let elapsed_secs = scrub_frac
                            .and_then(|f| dur_secs.map(|d| f64::from(f) * d))
                            .unwrap_or(act.elapsed_secs);
                        let frac = scrub_frac.unwrap_or_else(|| {
                            dur_secs
                                .map(|d| (elapsed_secs / d).clamp(0.0, 1.0) as f32)
                                .unwrap_or(0.0)
                        });
                        let time_str = match dur_secs {
                            Some(d) => {
                                format!("{} / {}", format_audio_time(elapsed_secs), format_audio_time(d))
                            }
                            None => format_audio_time(elapsed_secs),
                        };
                        let t_layout = ctx
                            .text
                            .layout(&time_str, &TextStyle::new(10.0).weight(Weight::Semibold));
                        let sp_label = format_speed_label(act.speed);
                        let sp_layout = ctx
                            .text
                            .layout(sp_label, &TextStyle::new(10.0).weight(Weight::Semibold));
                        let pill_w = (sp_layout.size.x + 12.0).max(28.0);
                        let sp_rect = Rect::from_min_size(
                            vec2(r.max.x - 10.0 - pill_w, r.min.y + 24.0),
                            vec2(pill_w, 18.0),
                        );
                        let tw = t_layout.size.x.max(pill_w).max(46.0);
                        (t_layout, Some(sp_layout), Some(sp_rect), tw, frac, !act.paused)
                    } else {
                        let time_str = format_audio_time(dur_secs.unwrap_or(0.0));
                        let t_layout = ctx
                            .text
                            .layout(&time_str, &TextStyle::new(11.5).weight(Weight::Medium));
                        let tw = t_layout.size.x.max(30.0);
                        (t_layout, None, None, tw, scrub_frac.unwrap_or(0.0), false)
                    };

                let wave_x = play_rect.max.x + 8.0;
                let wave_w = (r.max.x - 10.0 - trail_w - 8.0 - wave_x).max(16.0);
                let wave_rect = Rect::from_min_size(
                    vec2(wave_x, r.min.y + 6.0),
                    vec2(wave_w, (bar_h - 12.0).max(12.0)),
                );

                if matches!(source, EnclImageSource::Attachments) {
                    let vis = r.intersect(clip.rect);
                    if vis.is_positive() {
                        self.audio_hits.push(AudioHit {
                            source: *source,
                            name: name.clone(),
                            rect: vis,
                            play_rect: play_rect.intersect(clip.rect),
                            wave_rect: wave_rect.intersect(clip.rect),
                            speed_rect: speed_rect.map(|sr| sr.intersect(clip.rect)),
                            duration_ms: *duration_ms,
                        });
                    }
                }

                let icon = if is_playing {
                    EnclIcon::Pause
                } else {
                    EnclIcon::Play
                };
                let ppp = ctx.pixels_per_point.max(0.5);
                let icon_px = icon_sprite_px(15.0 * ppp);
                let icon_img = self.icon(ctx, icon, icon_px);

                let accent_blue = Color::rgba(0.04, 0.52, 1.0, 1.0);
                let (play_bg, bar_lit, bar_unlit, playhead_col, time_col, pill_bg, pill_fg) =
                    if is_outgoing_colored {
                        (
                            Color::rgba(1.0, 1.0, 1.0, if active.is_some() { 0.30 } else { 0.22 }),
                            Color::rgba(1.0, 1.0, 1.0, 0.96),
                            Color::rgba(1.0, 1.0, 1.0, 0.40),
                            Color::WHITE,
                            Color::rgba(1.0, 1.0, 1.0, 0.92),
                            Color::rgba(1.0, 1.0, 1.0, 0.22),
                            Color::WHITE,
                        )
                    } else if is_light_card {
                        (
                            accent_blue,
                            accent_blue,
                            Color::rgba(0.10, 0.12, 0.18, 0.26),
                            accent_blue,
                            Color::rgba(0.10, 0.12, 0.18, 0.82),
                            Color::rgba(0.04, 0.52, 1.0, 0.15),
                            accent_blue,
                        )
                    } else {
                        (
                            accent_blue,
                            accent_blue,
                            Color::rgba(1.0, 1.0, 1.0, 0.34),
                            Color::rgba(0.32, 0.72, 1.0, 1.0),
                            Color::rgba(1.0, 1.0, 1.0, 0.86),
                            Color::rgba(1.0, 1.0, 1.0, 0.16),
                            Color::WHITE,
                        )
                    };

                let err_layout = error_msg
                    .as_deref()
                    .map(|msg| ctx.text.layout(msg, &TextStyle::new(9.5).weight(Weight::Semibold)));

                ctx.painter(layer, clip.rect).with_mask(clip.mask, |p| {
                    // Cleanly cover the static placeholder inside the top 48 pt voice bar
                    // while leaving any expanded transcript below `card_top` untouched.
                    if r.height() <= bar_h + 1.0 {
                        p.fill(card_top, Corner::Radius(card_radius), fill_color);
                    } else {
                        let cover = Rect::from_min_size(
                            vec2(r.min.x + 1.0, r.min.y + 1.0),
                            vec2((r.width() - 2.0).max(0.0), (bar_h - 2.0).max(0.0)),
                        );
                        p.fill(cover, Corner::Radius((card_radius - 1.0).max(0.0)), fill_color);
                    }

                    // Leading circular Play/Pause button.
                    p.fill(play_rect, Corner::Capsule, play_bg);
                    let ic_at = Rect::from_center_size(
                        vec2(
                            play_rect.center().x + if is_playing { 0.0 } else { 1.0 },
                            play_rect.center().y,
                        ),
                        vec2(15.0, 15.0),
                    );
                    p.image(ic_at, Corner::Radius(0.0), icon_img, FULL_UV, Color::WHITE);

                    // 36-bar real waveform (or clean placeholder rhythm while decoding).
                    let bar_count = VOICE_WAVEFORM_PEAKS;
                    let stride = wave_rect.width() / bar_count as f32;
                    let bar_w = (stride * 0.58).clamp(1.5, 2.6);
                    let center_y = wave_rect.center().y;
                    let max_bar_h = (wave_rect.height() - 4.0).clamp(10.0, 28.0);
                    let peaks = meta_snapshot
                        .as_ref()
                        .map(|m| m.peaks.as_slice())
                        .filter(|p| !p.is_empty());

                    for i in 0..bar_count {
                        let level = if let Some(pk) = peaks {
                            let idx = (i * pk.len()) / bar_count;
                            (f32::from(pk[idx]) / 100.0).clamp(0.12, 1.0)
                        } else {
                            // Subtle neutral loading wave until background analysis arrives.
                            let phase = (i as f32 * 0.45).sin().abs();
                            0.20 + phase * 0.16
                        };
                        let bh = (max_bar_h * level).max(3.0);
                        let bx = wave_rect.min.x + i as f32 * stride + (stride - bar_w) * 0.5;
                        let bar_frac = (i as f32 + 0.5) / bar_count as f32;
                        let lit = (active.is_some() || scrub_frac.is_some()) && bar_frac <= progress;
                        p.fill(
                            Rect::from_min_size(vec2(bx, center_y - bh * 0.5), vec2(bar_w, bh)),
                            Corner::Capsule,
                            if lit { bar_lit } else { bar_unlit },
                        );
                    }

                    // Subtle vertical playhead accent while active or scrubbing.
                    if active.is_some() || scrub_frac.is_some() {
                        let px = (wave_rect.min.x + wave_rect.width() * progress)
                            .clamp(wave_rect.min.x, wave_rect.max.x - 1.8);
                        let ph_h = (max_bar_h + 2.0).min(wave_rect.height());
                        p.fill(
                            Rect::from_min_size(vec2(px, center_y - ph_h * 0.5), vec2(1.8, ph_h)),
                            Corner::Capsule,
                            playhead_col,
                        );
                    }

                    // Trailing time label + tappable speed pill (zero overlap with waveform).
                    if let (Some(sp_layout), Some(sp_rect)) = (&speed_layout, speed_rect) {
                        let tx = r.max.x - 10.0 - time_layout.size.x;
                        p.text(vec2(tx, r.min.y + 7.0), &time_layout, time_col);
                        p.fill(sp_rect, Corner::Capsule, pill_bg);
                        let sx = sp_rect.center().x - sp_layout.size.x * 0.5;
                        let sy = sp_rect.center().y - sp_layout.size.y * 0.5;
                        p.text(vec2(sx, sy), sp_layout, pill_fg);
                    } else {
                        let tx = r.max.x - 10.0 - time_layout.size.x;
                        let ty = r.min.y + (bar_h - time_layout.size.y) * 0.5;
                        p.text(vec2(tx, ty), &time_layout, time_col);
                    }

                    // Inline error caption pill if playback failed.
                    if let Some(el) = &err_layout {
                        let ep_w = (el.size.x + 12.0).min(r.width() - 20.0);
                        let ep_rect = Rect::from_min_size(
                            vec2(wave_rect.min.x, r.min.y + bar_h - 17.0),
                            vec2(ep_w, 15.0),
                        );
                        p.fill(ep_rect, Corner::Capsule, Color::rgba(0.84, 0.20, 0.22, 0.94));
                        p.text(
                            vec2(ep_rect.min.x + 6.0, ep_rect.center().y - el.size.y * 0.5),
                            el,
                            Color::WHITE,
                        );
                    }
                });
            }
            EnclDrawCmd::Icon { cx, cy, size, icon, color_rgba8 } => {
                if *icon == EnclIcon::Play {
                    if let Some(vr) = self.playing_video_rect {
                        if vr.contains(vec2(*cx, *cy)) {
                            return;
                        }
                    }
                }
                let at = Rect::from_center_size(vec2(*cx, *cy), vec2(*size, *size));
                let color = rgba8_to_color(*color_rgba8);
                if color.a <= 0.002 || *size <= 0.0 || !at.intersects(&clip.rect) {
                    return;
                }
                let ppp = ctx.pixels_per_point.max(0.5);
                let raw = size * ppp;
                let px = icon_sprite_px(raw);
                let image = self.icon(ctx, *icon, px);
                // Small icons are drawn pixel for pixel on whole pixels.
                let at = if (px as f32 - raw).abs() <= 2.0 {
                    let n = px as f32;
                    let min = vec2((cx * ppp - n * 0.5).round() / ppp, (cy * ppp - n * 0.5).round() / ppp);
                    Rect::from_min_size(min, vec2(n / ppp, n / ppp))
                } else {
                    at.snap(ppp)
                };
                ctx.painter(layer, clip.rect)
                    .with_mask(clip.mask, |p| p.image(at, Corner::Radius(0.0), image, FULL_UV, color));
            }
            EnclDrawCmd::StyledText {
                x,
                y,
                box_w,
                font_pt,
                weight,
                align,
                ellipsis,
                caret,
                color_rgba8,
                text,
            } => {
                let line_h = font_pt * 1.6;
                let bounds = Rect::from_min_size(vec2(x - 2.0, y - 4.0), vec2(box_w.max(1.0) + 4.0, line_h + 8.0));
                if !bounds.intersects(&clip.rect) {
                    return;
                }
                let style = TextStyle::new(*font_pt).weight(map_weight(*weight));
                let color = rgba8_to_color(*color_rgba8);
                let mut layout = ctx.text.layout(text, &style);
                let mut scale = 1.0;
                if *box_w > 0.0 && layout.size.x > *box_w + 0.5 {
                    // The line was measured with other font metrics: shrink a little before cutting.
                    let fit = *box_w / layout.size.x;
                    if !*ellipsis || fit >= 0.94 {
                        scale = fit.max(0.86);
                    }
                    if layout.size.x * scale > *box_w + 0.5 {
                        layout = fit_line(ctx, text, &style, *box_w);
                        scale = 1.0;
                    }
                }
                let w = layout.size.x * scale;
                let left = match align {
                    EnclAlign::Start => *x,
                    EnclAlign::Center => x + (box_w - w) * 0.5,
                    EnclAlign::End => x + box_w - w,
                };
                let caret_at = caret.then(|| {
                    let cx = if text.is_empty() { left } else { left + w + 1.0 };
                    let h = font_pt * 1.24;
                    Rect::from_min_size(vec2(cx, y + (font_pt * 1.28 - h) * 0.5), vec2(2.0, h))
                });
                if caret_at.is_some() {
                    self.caret_rect = caret_at;
                }
                ctx.painter(layer, clip.rect).with_mask(clip.mask, |p| {
                    if !text.is_empty() {
                        let pos = vec2(left, *y);
                        p.text_scaled(pos, &layout, color, scale, vec2(left, y + layout.size.y * 0.5));
                    }
                    if let Some(at) = caret_at {
                        p.fill(at, Corner::Capsule, Color::rgba(0.04, 0.52, 1.0, 1.0));
                    }
                });
            }
            EnclDrawCmd::TextRun { x, y, max_w, font_pt, bold, color_rgba8, text } => {
                if text.is_empty() {
                    return;
                }
                let weight = if *bold { Weight::Semibold } else { Weight::Regular };
                let layout = fit_line(ctx, text, &TextStyle::new(*font_pt).weight(weight), *max_w);
                ctx.painter(layer, clip.rect)
                    .with_mask(clip.mask, |p| p.text(vec2(*x, *y), &layout, rgba8_to_color(*color_rgba8)));
            }
            EnclDrawCmd::BackdropGradient { rect, top_rgba8, bottom_rgba8 } if ctx.transparent => {
                let mut p = ctx.painter(layer, clip.rect);
                let holes = self.outside_panes(&mut p, scene, clip.mask);
                p.with_mask(holes, |p| {
                    // A little larger, or the desktop would shine through its soft edge.
                    p.gradient(
                        to_rect(*rect).expand(1.0),
                        Corner::Radius(0.0),
                        rgba8_to_color(*top_rgba8),
                        rgba8_to_color(*bottom_rgba8),
                        vec2(0.0, 1.0),
                    );
                });
            }
            simple => {
                if let EnclDrawCmd::FlatPanel { rect, corner_radius, layer_z, .. } = simple {
                    let r = to_rect(*rect);
                    if *layer_z >= POPOVER_LAYER_Z {
                        self.overlay_rects.push(r);
                    }
                    // Hide the idle centered play circle while inline video is actively playing.
                    if let Some(vr) = self.playing_video_rect {
                        if (*corner_radius - 23.0).abs() < 0.5 && (r.width() - 46.0).abs() < 0.5 && vr.contains(r.center()) {
                            return;
                        }
                    }
                } else if let EnclDrawCmd::Scrim { rect, layer_z, .. } = simple {
                    if *layer_z >= POPOVER_LAYER_Z {
                        self.overlay_rects.push(to_rect(*rect));
                    }
                } else if let EnclDrawCmd::AudioCard { rect, fill_rgba8, .. } = simple {
                    self.audio_cards.push((to_rect(*rect), *fill_rgba8));
                }
                ctx.painter(layer, clip.rect)
                    .with_mask(clip.mask, |p| draw_shape(p, simple, dark, card_radius));
            }
        }
    }
}

/// Adds a mask that paints only outside of `rect`, on top of `parent`.
fn outside(p: &mut Painter<'_>, rect: Rect, corner: Corner, parent: u32) -> u32 {
    let mut mask = parent;
    p.with_mask(parent, |p| mask = p.add_mask(rect, corner, true, rust_glass::paint::Feather::default()));
    mask
}

/// Whether the scene starts with a backdrop that hides everything behind the window.
fn has_opaque_backdrop(scene: &DecodedEnclScene, screen: Rect) -> bool {
    let Some(EnclDrawCmd::BackdropGradient { rect, top_rgba8, bottom_rgba8 }) = scene.commands.first() else {
        return false;
    };
    let r = to_rect(*rect).expand(0.5);
    top_rgba8 & 0xFF == 0xFF
        && bottom_rgba8 & 0xFF == 0xFF
        && r.contains(screen.min)
        && r.max.x >= screen.max.x
        && r.max.y >= screen.max.y
}

/// What the window adds to a pane of compositor glass: the shadow around it, its tint and its rim.
fn compositor_pane(p: &mut Painter<'_>, r: Rect, corner: Corner, material: &Material, dark: bool) {
    // The current mask becomes its parent, so a clip of the scene still holds.
    let around = p.add_mask(r, corner, true, rust_glass::paint::Feather::default());
    p.with_mask(around, |p| {
        p.shadow(
            r.translate(vec2(0.0, material.shadow_y)),
            corner,
            material.shadow_radius,
            Color::black(material.shadow),
        );
    });
    if let Some(tint) = material.tint {
        p.fill(r, corner, tint);
    }
    p.stroke(r.shrink(0.5), corner, 1.0, Color::white(if dark { 0.16 } else { 0.45 }));
}

/// Commands that need nothing but plain shapes.
fn draw_shape(p: &mut Painter<'_>, cmd: &EnclDrawCmd, dark: bool, card_radius: f32) {
    match cmd {
        EnclDrawCmd::BackdropGradient { rect, top_rgba8, bottom_rgba8 } => {
            p.gradient(
                to_rect(*rect),
                Corner::Radius(0.0),
                rgba8_to_color(*top_rgba8),
                rgba8_to_color(*bottom_rgba8),
                vec2(0.0, 1.0),
            );
        }
        EnclDrawCmd::FlatPanel {
            rect,
            corner_radius,
            fill_rgba8,
            stroke_rgba8,
            stroke_width,
            layer_z,
        } => {
            let r = to_rect(*rect);
            let corner = Corner::Radius(corner_radius.min(r.width() * 0.5).min(r.height() * 0.5));
            let fill = rgba8_to_color(*fill_rgba8);
            let stroke = rgba8_to_color(*stroke_rgba8);
            let has_stroke = *stroke_width > 0.0 && stroke.a > 0.001;
            if *layer_z > POPOVER_LAYER_Z && fill.a > 0.9 {
                p.shadow(
                    r.translate(vec2(0.0, 6.0)),
                    corner,
                    16.0,
                    Color::rgba(0.0, 0.0, 0.0, if dark { 0.42 } else { 0.18 }),
                );
            }
            if fill.a > 0.001 {
                p.fill(r, corner, fill);
            }
            if has_stroke {
                p.stroke(r.shrink(stroke_width * 0.5), corner, *stroke_width, stroke);
            }
        }
        EnclDrawCmd::AudioCard { rect, fill_rgba8, .. } => {
            p.fill(to_rect(*rect), Corner::Radius(card_radius), rgba8_to_color(*fill_rgba8));
        }
        EnclDrawCmd::PollCard { rect, fill_rgba8, .. } => {
            p.fill(to_rect(*rect), Corner::Radius(card_radius), rgba8_to_color(*fill_rgba8));
        }
        EnclDrawCmd::Avatar {
            rect,
            grad_top_rgba8,
            grad_bottom_rgba8,
            has_unread_dot,
            has_typing_badge,
        } => {
            let r = to_rect(*rect);
            if r.width() >= 40.0 {
                p.shadow(
                    r.shrink(1.0).translate(vec2(0.0, 3.0)),
                    Corner::Capsule,
                    7.0,
                    Color::rgba(0.0, 0.0, 0.0, if dark { 0.34 } else { 0.18 }),
                );
            }
            p.gradient(
                r,
                Corner::Capsule,
                rgba8_to_color(*grad_top_rgba8),
                rgba8_to_color(*grad_bottom_rgba8),
                vec2(0.0, 1.0),
            );
            p.stroke(r.shrink(0.5), Corner::Capsule, 1.0, Color::rgba(1.0, 1.0, 1.0, if dark { 0.22 } else { 0.30 }));
            if *has_unread_dot {
                let dot = Rect::from_center_size(vec2(r.min.x - 6.0, r.center().y), vec2(8.0, 8.0));
                p.fill(dot, Corner::Capsule, Color::rgba(0.04, 0.52, 1.0, 1.0));
            }
            if *has_typing_badge {
                let badge = Rect::from_min_size(vec2(r.max.x - 12.0, r.max.y - 12.0), vec2(12.0, 12.0));
                p.fill(badge, Corner::Capsule, Color::rgba(0.20, 0.80, 0.42, 1.0));
                p.stroke(badge, Corner::Capsule, 1.5, Color::rgba(1.0, 1.0, 1.0, 0.9));
            }
        }
        EnclDrawCmd::TapbackBadge { rect, fill_rgba8, .. } => {
            let r = to_rect(*rect);
            p.shadow(
                r.translate(vec2(0.0, 1.5)),
                Corner::Capsule,
                4.0,
                Color::rgba(0.0, 0.0, 0.0, if dark { 0.40 } else { 0.20 }),
            );
            p.fill(r, Corner::Capsule, rgba8_to_color(*fill_rgba8));
            p.stroke(r.shrink(0.5), Corner::Capsule, 1.0, Color::rgba(1.0, 1.0, 1.0, if dark { 0.14 } else { 0.55 }));
        }
        EnclDrawCmd::Scrim { rect, color_rgba8, .. } => {
            p.fill(to_rect(*rect), Corner::Radius(0.0), rgba8_to_color(*color_rgba8));
        }
        EnclDrawCmd::DividerLine { x0, y0, x1, y1, thickness, color_rgba8 } => {
            p.line(vec2(*x0, *y0), vec2(*x1, *y1), thickness.max(0.5), rgba8_to_color(*color_rgba8));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu_test::GpuTest;
    use crate::media::MediaDirs;
    use enclave_glass_host::{EnclHeader, RectF32, ENCL_SCHEMA_VERSION, FLAG_DARK, FLAG_TAHOE_GLASS};
    use rust_glass::prelude::{App, FrameInfo};

    struct AudioScrollTestApp {
        scene: DecodedEnclScene,
        renderer: SceneRenderer,
    }

    impl App for AudioScrollTestApp {
        fn update(&mut self, ctx: &mut Context, _info: &FrameInfo) {
            self.renderer.render(ctx, &self.scene);
        }
    }

    #[test]
    fn voice_bubble_registers_subregion_hits_and_persists_when_scrolled_offscreen() {
        let state = std::env::temp_dir().join(format!("encl-voice-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("attachments")).expect("dir");
        let wav = state.join("attachments/note.wav");
        let gen = std::process::Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:duration=2.0",
            ])
            .arg(&wav)
            .status()
            .expect("gen wav");
        assert!(gen.success());

        let header = EnclHeader {
            version: ENCL_SCHEMA_VERSION,
            flags: FLAG_DARK | FLAG_TAHOE_GLASS,
            dark: true,
            tahoe_glass: true,
            viewport_w_tenths: 4000,
            viewport_h_tenths: 2000,
            glass_pass_count: 0,
            command_count: 2,
        };
        let card_rect = RectF32 { x: 40.0, y: 40.0, w: 268.0, h: 48.0 };
        let with_audio = DecodedEnclScene {
            header,
            commands: vec![
                EnclDrawCmd::AudioCard {
                    rect: card_rect,
                    bar_count: 36,
                    kept: true,
                    transcript_expanded: false,
                    fill_rgba8: 0x0A84FFFF,
                },
                EnclDrawCmd::AudioSource {
                    source: EnclImageSource::Attachments,
                    name: "note.wav".into(),
                    rect: card_rect,
                    duration_ms: 2000,
                },
            ],
        };
        let scrolled_away = DecodedEnclScene {
            header,
            commands: vec![],
        };

        let media = MediaLibrary::new(MediaDirs::in_state_dir(&state)).expect("media");
        let mut headless = GpuTest::new(400, 200, 1.0);
        let mut app = AudioScrollTestApp {
            scene: with_audio,
            renderer: SceneRenderer::with_media(Some(media)),
        };

        headless.step(&mut app, 1.0 / 60.0, &[]);
        assert_eq!(app.renderer.audio_hits.len(), 1);
        let hit = &app.renderer.audio_hits[0];
        assert!(hit.play_rect.is_positive());
        assert!(hit.wave_rect.is_positive());
        assert!(
            hit.play_rect.max.x < hit.wave_rect.min.x,
            "play button and waveform must not overlap"
        );

        // Simulate an active audio clip, then scroll the AudioSource completely off-screen.
        let child = std::process::Command::new("sleep")
            .arg("5")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        app.renderer.audio_player.inject_test_active("note.wav", wav, child);
        assert!(app.renderer.audio_player.has_active());

        // Render active frame (speed pill rect registered) then off-screen frame (playback persists).
        headless.step(&mut app, 1.0 / 60.0, &[]);
        assert!(app.renderer.audio_hits[0].speed_rect.is_some());
        let speed_rect = app.renderer.audio_hits[0].speed_rect.expect("speed pill");
        assert!(
            app.renderer.audio_hits[0].wave_rect.max.x < speed_rect.min.x,
            "waveform and speed pill must not overlap"
        );

        app.scene = scrolled_away;
        headless.step(&mut app, 1.0 / 60.0, &[]);
        assert!(
            app.renderer.audio_player.has_active(),
            "scrolling voice message off-screen must NOT stop playback"
        );

        app.renderer.stop_audio();
        let _ = std::fs::remove_dir_all(&state);
    }

    fn plain_text(caret: bool) -> EnclDrawCmd {
        EnclDrawCmd::StyledText {
            x: 340.0,
            y: 300.0,
            box_w: 200.0,
            font_pt: 14.0,
            weight: EnclWeight::Regular,
            align: EnclAlign::Start,
            ellipsis: false,
            caret,
            color_rgba8: 0xFFFF_FFFF,
            text: "Message".into(),
        }
    }

    fn transparent_scene(with_backdrop: bool) -> DecodedEnclScene {
        use crate::compositor_glass::tests::{backdrop, panel, scene};
        let mut commands = vec![
            EnclDrawCmd::GlassPanel(panel(8.0, 8.0, 240.0, 384.0, 1)),
            EnclDrawCmd::GlassPanel(panel(320.0, 40.0, 200.0, 60.0, 3)),
            plain_text(true),
        ];
        if with_backdrop {
            commands.insert(0, backdrop(640.0, 400.0));
        }
        let mut s = scene(commands);
        s.header.viewport_w_tenths = 6400;
        s.header.viewport_h_tenths = 4000;
        s
    }

    #[test]
    fn the_window_is_see_through_only_where_the_compositor_draws_glass() {
        for with_backdrop in [true, false] {
            let scene = transparent_scene(with_backdrop);
            let layout = GlassLayout::of(&scene);
            assert_eq!((layout.base, layout.panes.len()), (false, 1), "only the sidebar");
            let mut headless = GpuTest::new(640, 400, 1.0);
            headless.set_transparent(true);
            headless.ctx.clear_color = Color::TRANSPARENT;
            let mut app = AudioScrollTestApp { scene, renderer: SceneRenderer::default() };
            app.renderer.set_compositor_glass(layout);
            headless.settle(&mut app, 0.2);
            let px = headless.pixels();
            let alpha = |x: usize, y: usize| px[(y * 640 + x) * 4 + 3];
            // The tint of the panel is 25 % opaque.
            for (x, y) in [(120, 200), (30, 30), (230, 370)] {
                assert!((54..=76).contains(&alpha(x, y)), "pane at {x},{y}: {}", alpha(x, y));
            }
            // Outside, in its corner, under the glass of the window, and behind text.
            for (x, y) in [(300, 200), (4, 200), (9, 9), (420, 70), (639, 399), (0, 0), (639, 200), (350, 310)] {
                assert!(alpha(x, y) >= 250, "window at {x},{y}: {}", alpha(x, y));
            }

            // The plugin is gone: the glass of the window takes over, and nothing is see-through.
            app.renderer.set_compositor_glass(GlassLayout::default());
            headless.set_transparent(false);
            headless.ctx.clear_color = Color::gray(0.85);
            headless.settle(&mut app, 0.2);
            assert!(headless.pixels().iter().skip(3).step_by(4).all(|a| *a == 255));
        }
    }

    #[test]
    fn a_see_through_backdrop_needs_the_glass_of_the_compositor() {
        let mut scene = transparent_scene(false);
        scene.commands.insert(
            0,
            EnclDrawCmd::BackdropGradient {
                rect: RectF32 { x: 256.0, y: 0.0, w: 384.0, h: 400.0 },
                top_rgba8: 0x0E1B_3894,
                bottom_rgba8: 0x0910_2094,
            },
        );
        let mut headless = GpuTest::new(640, 400, 1.0);
        headless.set_transparent(true);
        headless.ctx.clear_color = Color::TRANSPARENT;
        let layout = GlassLayout::of(&scene);
        let mut app = AudioScrollTestApp { scene, renderer: SceneRenderer::default() };
        app.renderer.set_compositor_glass(layout);
        headless.settle(&mut app, 0.2);
        let px = headless.pixels();
        let alpha = |x: usize, y: usize| px[(y * 640 + x) * 4 + 3];
        assert!((144..=152).contains(&alpha(600, 200)), "conversation: {}", alpha(600, 200));
        assert!((54..=76).contains(&alpha(120, 200)), "sidebar: {}", alpha(120, 200));
        assert!(alpha(2, 398) < 60, "around the sidebar: {}", alpha(2, 398));

        // The plugin went away before a new scene came.
        app.renderer.set_compositor_glass(GlassLayout::default());
        headless.settle(&mut app, 0.2);
        assert!(headless.pixels().iter().skip(3).step_by(4).all(|a| *a >= 254));
    }

    #[test]
    fn an_idle_window_asks_for_no_frame_and_would_not_present_one() {
        let mut headless = GpuTest::new(640, 400, 1.0);
        let mut app = AudioScrollTestApp { scene: transparent_scene(true), renderer: SceneRenderer::default() };
        headless.settle(&mut app, 1.0);
        assert!(!headless.ctx.wants_repaint(), "no animation is left");
        assert_eq!(headless.ctx.repaint_deadline(), None, "no timer is left");
        assert!(headless.unchanged(), "the same scene is the same picture");
        // The pointer over plain content changes nothing.
        let moved = rust_glass::input::Event::PointerMoved(vec2(400.0, 200.0));
        headless.step(&mut app, 1.0 / 60.0, &[moved]);
        assert!(headless.unchanged());

        assert!(app.renderer.caret_rect().is_some_and(|c| c.min.x > 340.0 && c.contains(vec2(c.min.x, 310.0))));
        app.scene.commands.pop();
        app.scene.commands.push(plain_text(false));
        headless.step(&mut app, 1.0 / 60.0, &[]);
        assert_eq!(app.renderer.caret_rect(), None);
    }

    #[test]
    fn video_scrub_bar_hit_testing_drag_throttle_and_release_work_cleanly() {
        let card = Rect::from_min_size(vec2(100.0, 50.0), vec2(260.0, 180.0));
        let layout = compute_video_scrub_layout(card);
        assert!(layout.hit_rect.height() >= 28.0 && layout.hit_rect.height() <= 32.0);
        assert!(layout.hit_rect.max.y <= card.max.y + 0.01);
        assert!(layout.track_rect.min.x > card.min.x);
        assert!(layout.track_rect.max.x < card.max.x);
        assert!(layout.hit_rect.contains(vec2(layout.track_rect.center().x, layout.track_center_y)));

        // Fraction mapping clamps cleanly at track ends and handles NaN.
        assert_eq!(scrub_fraction_for_x(layout.track_rect.min.x - 20.0, layout.track_rect), 0.0);
        assert!((scrub_fraction_for_x(layout.track_rect.center().x, layout.track_rect) - 0.5).abs() < 1e-4);
        assert_eq!(scrub_fraction_for_x(layout.track_rect.max.x + 20.0, layout.track_rect), 1.0);
        assert_eq!(scrub_fraction_for_x(f32::NAN, layout.track_rect), 0.0);

        // Set up a temporary real video attachment so handle_media_click & handle_media_pointer
        // can be exercised end-to-end without touching external mpv.
        let state = std::env::temp_dir().join(format!("encl-video-scrub-ui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("attachments")).expect("dir");
        let mp4 = state.join("attachments/clip.mp4");
        if crate::media_sandbox::find_bwrap().is_none()
            || crate::media_sandbox::find_host_binary("ffmpeg").is_none()
        {
            let _ = std::fs::remove_dir_all(&state);
            return;
        }
        let gen = std::process::Command::new("ffmpeg")
            .args([
                "-nostdin",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=c=blue:s=64x64:d=4.0",
                "-r",
                "10",
                "-c:v",
                "mpeg4",
            ])
            .arg(&mp4)
            .status()
            .expect("gen mp4");
        assert!(gen.success());

        let media = MediaLibrary::new(MediaDirs::in_state_dir(&state)).expect("media");
        let mut headless = GpuTest::new(500, 300, 1.0);
        let mut renderer = SceneRenderer::with_media(Some(media));
        renderer.video_player.suppress_audio = true;

        // Seed an active paused video hit (simulating an active video card with bottom scrub bar).
        renderer.video_player.seek_to("clip.mp4", &mp4, 0.5, Some(&mut headless.ctx));
        assert!(renderer.has_active_video());
        assert!(!renderer.video_player.is_playing());
        renderer.media_hits.push(MediaHit {
            source: EnclImageSource::Attachments,
            name: "clip.mp4".into(),
            rect: card,
            is_video: true,
            decoded: true,
            scrub_rect: Some(layout.hit_rect),
            track_rect: Some(layout.track_rect),
        });

        // 1. Clicking inside the bottom scrub bar starts scrubbing and does NOT toggle play/pause
        //    or set last_media_click (preventing accidental double-click mpv launch).
        let mid_x = layout.track_rect.min.x + layout.track_rect.width() * 0.5;
        let scrub_y = layout.track_center_y;
        assert!(renderer.handle_media_click(mid_x, scrub_y, &mut headless.ctx));
        assert!(renderer.scrubbing_video.is_some());
        assert!(renderer.last_media_click.is_none());
        assert!(!renderer.video_player.is_playing(), "scrub click must not unpause");
        let scrub_initial = renderer.scrubbing_video.as_ref().expect("scrub");
        assert!((scrub_initial.frac - 0.5).abs() < 0.01);
        assert!(!scrub_initial.dirty_since_last_seek);
        let sent_at_click = scrub_initial.last_seek_sent;

        // 2. Immediate drag within throttle window updates visual frac & marks dirty WITHOUT
        //    respawning ffmpeg right away.
        let drag_x = layout.track_rect.min.x + layout.track_rect.width() * 0.75;
        headless.ctx.input.down = true;
        headless.ctx.input.released = false;
        headless.ctx.input.pointer = Some(vec2(drag_x, scrub_y - 40.0)); // drifted above scrub bar
        renderer.handle_media_pointer(&mut headless.ctx);
        let scrub_mid = renderer.scrubbing_video.as_ref().expect("still scrubbing");
        assert!((scrub_mid.frac - 0.75).abs() < 0.01);
        assert!(scrub_mid.dirty_since_last_seek, "must throttle rapid drag seeks");
        assert_eq!(scrub_mid.last_seek_sent, sent_at_click);

        // 3. Releasing pointer outside the scrub bar finishes scrubbing and sends final seek.
        headless.ctx.input.down = false;
        headless.ctx.input.released = true;
        headless.ctx.input.pointer = Some(vec2(drag_x, 10.0)); // completely outside card
        renderer.handle_media_pointer(&mut headless.ctx);
        assert!(renderer.scrubbing_video.is_none(), "release must end scrubbing");
        assert!(!renderer.video_player.is_playing(), "paused scrub stays paused on release");

        // 4. Clicking the video body ABOVE the scrub bar toggles play/pause.
        let body_y = card.min.y + 40.0;
        assert!(!layout.hit_rect.contains(vec2(mid_x, body_y)));
        assert!(renderer.handle_media_click(mid_x, body_y, &mut headless.ctx));
        assert!(renderer.scrubbing_video.is_none());
        assert!(renderer.video_player.is_playing(), "body click must start playing");

        renderer.stop_video(Some(&mut headless.ctx));
        let _ = std::fs::remove_dir_all(&state);
    }
}
