//! Liquid Glass FaceTime Audio & Video overlays:
//! - Floating incoming call banner (`Order::Popup`)
//! - Collapsible active FaceTime Audio call card / compact top status pill
//! - Full-stage FaceTime Video overlay with aspect-fit streaming remote video,
//!   draggable horizontally-mirrored self-view PiP, and floating Liquid Glass control dock
//! - Dismissible FaceTime Link created banner with one-click Copy & Insert into Composer
//!
//! Strict rendering hygiene:
//! - Streaming textures are allocated once via `ctx.add_streaming_image` and updated in-place
//!   with `ctx.update_image`, and freed immediately on call end or camera-off via `ctx.remove_image`.
//! - Emits ZERO `request_repaint()` calls when no call is active or ringing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use messages_theme::{AvatarPainter, ImageRole, MsgIcon, TextureCache, paint_icon};
use messages_types::{
    BackendCommand, BackendEvent, BackendHandle, FaceTimeCallInfo, FaceTimeCallKind,
    FaceTimeCallPhase, FaceTimeVideoFrame, GlassPresets, ThemeTokens, UiState,
};
use rust_glass::context::Cursor;
use rust_glass::prelude::{
    Color, Context, Corner, Icon, Id, Image, ImageId, Order, Panel, Rect, Sense, TextStyle,
    Tuning, Ui, Vec2, Weight, rect, vec2,
};

use crate::helpers::{cover_crop_uv, find_contact, truncate_chars, try_texture};

/// Anchor corner for the draggable self-view PiP inside the FaceTime Video overlay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PipCorner {
    TopLeft,
    TopRight,
    BottomLeft,
    #[default]
    BottomRight,
}

/// Persistent UI & GPU streaming-texture state for FaceTime Audio & Video calls.
#[derive(Clone, Debug, Default)]
pub struct FaceTimeUiState {
    pub active_call: Option<FaceTimeCallInfo>,
    pub incoming_call: Option<FaceTimeCallInfo>,
    pub remote_video_tex: Option<ImageId>,
    pub remote_video_dims: Option<(u32, u32)>,
    pub local_video_tex: Option<ImageId>,
    pub local_video_dims: Option<(u32, u32)>,
    pending_remote_frame: Option<FaceTimeVideoFrame>,
    pending_local_frame: Option<FaceTimeVideoFrame>,
    /// True when the active Audio call is collapsed to a top status pill, or the Video call is
    /// minimized to a corner PiP card so chat remains accessible.
    pub minimized: bool,
    /// Snap corner for the draggable mirrored self-view PiP in full-stage Video mode.
    pub pip_corner: PipCorner,
    /// Live top-left position while the user is actively dragging the self-view PiP.
    pip_drag_pos: Option<Vec2>,
    /// Recently generated FaceTime Link banner `(url, chat_id)` offering quick Copy / Insert.
    pub created_link_banner: Option<(String, Option<String>)>,
    /// Optional fixed unix timestamp override (seconds) for deterministic timer tests/QA.
    pub now_unix_override: Option<i64>,
    /// Most recent `call_uuid` for which a desktop notification was already dispatched.
    pub notified_incoming_uuid: Option<String>,
}

impl FaceTimeUiState {
    /// Create an idle [`FaceTimeUiState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when either an incoming or active FaceTime call is live.
    pub fn has_live_call(&self) -> bool {
        self.incoming_call.is_some()
            || self.active_call.as_ref().is_some_and(FaceTimeCallInfo::is_live)
    }

    /// Returns `true` when a full-stage (non-minimized) Video call overlay is visible.
    pub fn is_full_video_stage(&self) -> bool {
        !self.minimized
            && self
                .active_call
                .as_ref()
                .is_some_and(|c| c.is_live() && c.is_video())
    }

    /// Process a [`BackendEvent`], maintaining single-slot latest-frame video latches and
    /// immediately freeing streaming GPU textures on call end or camera-off.
    pub fn apply_event(&mut self, event: &BackendEvent, ctx: &mut Context) {
        match event {
            BackendEvent::IncomingFaceTimeCall(info) => {
                if info.is_live() {
                    self.incoming_call = Some(info.clone());
                }
            }
            BackendEvent::FaceTimeCallUpdated(info) => {
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|inc| inc.call_uuid == info.call_uuid)
                    && info.phase != FaceTimeCallPhase::Ringing
                {
                    self.incoming_call = None;
                }
                if info.is_ended() {
                    if self
                        .active_call
                        .as_ref()
                        .is_some_and(|c| c.call_uuid == info.call_uuid)
                    {
                        self.clear_active_call(ctx);
                    }
                } else {
                    let is_new_call = self
                        .active_call
                        .as_ref()
                        .is_none_or(|c| c.call_uuid != info.call_uuid);
                    if is_new_call {
                        self.free_textures(ctx);
                        self.minimized = false;
                        self.pip_drag_pos = None;
                    }
                    if !info.is_camera_on {
                        self.free_local_texture(ctx);
                    }
                    if !info.is_remote_video_active {
                        self.free_remote_texture(ctx);
                    }
                    self.active_call = Some(info.clone());
                }
            }
            BackendEvent::FaceTimeCallEnded { call_uuid, .. } => {
                if self
                    .active_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == *call_uuid)
                {
                    self.clear_active_call(ctx);
                }
                if self
                    .incoming_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == *call_uuid)
                {
                    self.incoming_call = None;
                }
                if self.notified_incoming_uuid.as_deref() == Some(call_uuid.as_str()) {
                    self.notified_incoming_uuid = None;
                }
            }
            BackendEvent::FaceTimeLinkCreated { url, chat_id } => {
                self.created_link_banner = Some((url.clone(), chat_id.clone()));
                if let Some(call) = self.active_call.as_mut()
                    && (chat_id.is_none() || call.chat_id == *chat_id)
                {
                    call.link_url = Some(url.clone());
                }
            }
            BackendEvent::FaceTimeRemoteVideoFrame { call_uuid, frame } => {
                if frame.is_valid()
                    && self
                        .active_call
                        .as_ref()
                        .is_some_and(|c| c.call_uuid == *call_uuid && c.is_live())
                {
                    // Single-slot overwrite: always retain only the newest frame.
                    self.pending_remote_frame = Some(frame.clone());
                }
            }
            BackendEvent::FaceTimeLocalVideoFrame { call_uuid, frame } => {
                if frame.is_valid()
                    && self.active_call.as_ref().is_some_and(|c| {
                        c.call_uuid == *call_uuid && c.is_live() && c.is_camera_on
                    })
                {
                    // Single-slot overwrite: always retain only the newest frame.
                    self.pending_local_frame = Some(frame.clone());
                }
            }
            _ => {}
        }
    }

    /// Upload any latched remote/local video frame into its persistent streaming GPU texture
    /// via `add_streaming_image` / `update_image` (in-place zero-reallocation).
    ///
    /// Returns `true` if at least one texture was created or updated.
    pub fn upload_pending_frames(&mut self, ctx: &mut Context) -> bool {
        let (uploaded, _) = self.upload_pending_frames_detailed(ctx);
        uploaded
    }

    /// Returns `(any_uploaded, any_newly_allocated)` so callers can avoid requesting a redundant
    /// duplicate frame when an existing streaming texture was updated in place right before paint.
    fn upload_pending_frames_detailed(&mut self, ctx: &mut Context) -> (bool, bool) {
        let mut uploaded = false;
        let mut allocated = false;
        if let Some(frame) = self.pending_remote_frame.take()
            && frame.is_valid()
        {
            let updated = self
                .remote_video_tex
                .is_some_and(|id| ctx.update_image(id, frame.width, frame.height, &frame.rgba));
            if !updated {
                if let Some(old) = self.remote_video_tex.take() {
                    ctx.remove_image(old);
                }
                self.remote_video_tex =
                    Some(ctx.add_streaming_image(frame.width, frame.height, &frame.rgba));
                allocated = true;
            }
            self.remote_video_dims = Some((frame.width, frame.height));
            uploaded = true;
        }
        if let Some(frame) = self.pending_local_frame.take()
            && frame.is_valid()
        {
            let updated = self
                .local_video_tex
                .is_some_and(|id| ctx.update_image(id, frame.width, frame.height, &frame.rgba));
            if !updated {
                if let Some(old) = self.local_video_tex.take() {
                    ctx.remove_image(old);
                }
                self.local_video_tex =
                    Some(ctx.add_streaming_image(frame.width, frame.height, &frame.rgba));
                allocated = true;
            }
            self.local_video_dims = Some((frame.width, frame.height));
            uploaded = true;
        }
        (uploaded, allocated)
    }

    /// Free the remote streaming video texture and drop any pending remote frame.
    pub fn free_remote_texture(&mut self, ctx: &mut Context) {
        self.pending_remote_frame = None;
        self.remote_video_dims = None;
        if let Some(id) = self.remote_video_tex.take() {
            ctx.remove_image(id);
        }
    }

    /// Free the local self-view streaming video texture and drop any pending local frame.
    pub fn free_local_texture(&mut self, ctx: &mut Context) {
        self.pending_local_frame = None;
        self.local_video_dims = None;
        if let Some(id) = self.local_video_tex.take() {
            ctx.remove_image(id);
        }
    }

    /// Free all active FaceTime streaming textures (called on call end and `close_requested`).
    pub fn free_textures(&mut self, ctx: &mut Context) {
        self.free_remote_texture(ctx);
        self.free_local_texture(ctx);
    }

    fn clear_active_call(&mut self, ctx: &mut Context) {
        self.active_call = None;
        self.minimized = false;
        self.pip_drag_pos = None;
        self.free_textures(ctx);
    }

    fn current_unix_s(&self) -> i64 {
        self.now_unix_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        })
    }
}

/// Compute horizontal-mirrored UV rect (optionally combined with aspect cover-crop).
pub fn mirrored_uv(img_dims: Option<(u32, u32)>, dst_size: Vec2) -> Rect {
    let base = match img_dims {
        Some((w, h)) if w > 0 && h > 0 => cover_crop_uv(w, h, dst_size.x, dst_size.y),
        _ => rect(0.0, 0.0, 1.0, 1.0),
    };
    Rect {
        min: vec2(base.max.x, base.min.y),
        max: vec2(base.min.x, base.max.y),
    }
}

/// Aspect-fit `(src_w, src_h)` centered inside `bounds`.
pub fn aspect_fit_rect(src_w: u32, src_h: u32, bounds: Rect) -> Rect {
    if src_w == 0 || src_h == 0 || bounds.width() <= 0.0 || bounds.height() <= 0.0 {
        return bounds;
    }
    let src_aspect = src_w as f32 / src_h as f32;
    let dst_aspect = bounds.width() / bounds.height();
    let (w, h) = if src_aspect > dst_aspect {
        let w = bounds.width();
        (w, w / src_aspect)
    } else {
        let h = bounds.height();
        (h * src_aspect, h)
    };
    Rect::from_center_size(bounds.center(), vec2(w, h))
}

/// Compute the anchor top-left position for a PiP of size `pip_size` inside `safe_bounds`.
pub fn pip_corner_origin(corner: PipCorner, safe_bounds: Rect, pip_size: Vec2) -> Vec2 {
    let min_x = safe_bounds.min.x;
    let min_y = safe_bounds.min.y;
    let max_x = (safe_bounds.max.x - pip_size.x).max(min_x);
    let max_y = (safe_bounds.max.y - pip_size.y).max(min_y);
    match corner {
        PipCorner::TopLeft => vec2(min_x, min_y),
        PipCorner::TopRight => vec2(max_x, min_y),
        PipCorner::BottomLeft => vec2(min_x, max_y),
        PipCorner::BottomRight => vec2(max_x, max_y),
    }
}

/// Choose the nearest [`PipCorner`] for a released PiP whose center is at `pip_center`.
pub fn snap_pip_corner(pip_center: Vec2, safe_bounds: Rect) -> PipCorner {
    let mid = safe_bounds.center();
    match (pip_center.x >= mid.x, pip_center.y >= mid.y) {
        (false, false) => PipCorner::TopLeft,
        (true, false) => PipCorner::TopRight,
        (false, true) => PipCorner::BottomLeft,
        (true, true) => PipCorner::BottomRight,
    }
}

fn call_status_text(call: &FaceTimeCallInfo, now_unix_s: i64) -> String {
    match call.phase {
        FaceTimeCallPhase::Ringing => match call.direction {
            messages_types::FaceTimeCallDirection::Incoming => match call.kind {
                FaceTimeCallKind::Video => "FaceTime Video".to_owned(),
                FaceTimeCallKind::Audio => "FaceTime Audio".to_owned(),
            },
            messages_types::FaceTimeCallDirection::Outgoing => "Ringing…".to_owned(),
        },
        FaceTimeCallPhase::Connecting => "Connecting…".to_owned(),
        FaceTimeCallPhase::Reconnecting => "Reconnecting…".to_owned(),
        FaceTimeCallPhase::Active => {
            if let Some(secs) = call.elapsed_secs(now_unix_s) {
                FaceTimeCallInfo::format_duration(secs)
            } else {
                call.status_detail
                    .clone()
                    .unwrap_or_else(|| "00:00".to_owned())
            }
        }
        FaceTimeCallPhase::Ended => "Call Ended".to_owned(),
    }
}

fn facetime_green(tokens: &ThemeTokens) -> Color {
    if tokens.dark {
        Color::hex(0x30D158)
    } else {
        Color::hex(0x28CD41)
    }
}

fn paint_call_peer_avatar(
    ui: &mut Ui,
    textures: &mut TextureCache,
    state: &UiState,
    call: &FaceTimeCallInfo,
    avatar_rect: Rect,
    tokens: &ThemeTokens,
) {
    let seed_uri = call
        .peer_handles
        .first()
        .map(String::as_str)
        .or(call.chat_id.as_deref())
        .unwrap_or(call.display_name.as_str());
    let avatar_path = find_contact(state, seed_uri).and_then(|c| c.avatar_path.as_deref());
    let img = try_texture(ui.ctx, textures, avatar_path, ImageRole::Avatar);
    AvatarPainter::paint_avatar(ui, avatar_rect, &call.display_name, seed_uri, img, tokens);
}

/// Paint all active FaceTime overlays (created-link pill, incoming call banner, active Audio
/// card/pill, and active Video full-stage/minimized PiP).
///
/// Emits ZERO repaints when no FaceTime call is active or ringing.
#[allow(clippy::too_many_arguments)]
pub fn paint_facetime_ui(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    // 1. Upload any latched latest video frames in-place before painting.
    // The updated texture is drawn immediately below in this same frame, so only request a
    // follow-up frame when a streaming texture was freshly allocated (avoiding 2× GPU frames).
    let (_uploaded, allocated) = ft.upload_pending_frames_detailed(ctx);
    if allocated {
        ctx.request_repaint();
    }

    // 2. Active FaceTime Call (Video full-stage / minimized PiP, or Audio floating card / pill).
    let active_call = ft.active_call.clone().filter(FaceTimeCallInfo::is_live);
    if let Some(call) = active_call {
        if call.is_video() {
            if ft.minimized {
                paint_minimized_video_card(ctx, ft, &call, state, backend, textures, tokens, glass, viewport);
            } else {
                paint_full_video_stage(ctx, ft, &call, state, backend, textures, tokens, glass, viewport);
            }
        } else if ft.minimized {
            paint_minimized_audio_pill(ctx, ft, &call, state, backend, tokens, glass, viewport);
        } else {
            paint_active_audio_card(ctx, ft, &call, state, backend, textures, tokens, glass, viewport);
        }

        // Schedule low-power timer/ring repaint ONLY while a call is live.
        schedule_call_repaint(ctx, call.phase);
    }

    // 3. Floating Incoming Call Banner (rendered above stage/header, never blocks chat typing).
    if let Some(incoming) = ft.incoming_call.clone().filter(FaceTimeCallInfo::is_live) {
        paint_incoming_banner(ctx, &incoming, state, backend, textures, tokens, glass, viewport);
        schedule_call_repaint(ctx, incoming.phase);
    }

    // 4. Dismissible FaceTime Link Created pill (zero idle repaints!).
    if ft.created_link_banner.is_some() && !ft.is_full_video_stage() {
        paint_created_link_banner(ctx, ft, state, tokens, glass, viewport);
    }
}

fn schedule_call_repaint(ctx: &mut Context, phase: FaceTimeCallPhase) {
    match phase {
        FaceTimeCallPhase::Ringing
        | FaceTimeCallPhase::Connecting
        | FaceTimeCallPhase::Reconnecting => {
            if ctx.theme.reduce_motion || !ctx.input.focused {
                ctx.request_repaint_after(Duration::from_secs(1));
            } else {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
        }
        FaceTimeCallPhase::Active => {
            let delay = if ctx.input.focused {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(1)
            };
            ctx.request_repaint_after(delay);
        }
        FaceTimeCallPhase::Ended => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_incoming_banner(
    ctx: &mut Context,
    incoming: &FaceTimeCallInfo,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let is_video = incoming.is_video();
    let banner_w = if is_video { 386.0_f32 } else { 340.0_f32 }.min((viewport.width() - 28.0).max(260.0));
    let banner_h = 84.0_f32;
    let x = if viewport.width() < 540.0 {
        viewport.center().x - banner_w * 0.5
    } else {
        viewport.max.x - banner_w - 18.0
    };
    let y = viewport.min.y + 18.0;
    let banner_rect = Rect::from_min_size(vec2(x, y), vec2(banner_w, banner_h));
    state.marks.set("facetime_incoming_banner", banner_rect);

    let green = facetime_green(tokens);
    let mut action: Option<IncomingAction> = None;

    Panel::new("facetime_incoming_banner", banner_rect)
        .order(Order::Popup)
        .material(glass.tapback_bar)
        .corner(tokens.card_corner())
        .padding(14.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cy = area.center().y;

            // Avatar + pulsing ring
            let av_rect = Rect::from_min_size(vec2(area.min.x + 2.0, cy - 23.0), Vec2::splat(46.0));
            if !ui.ctx.theme.reduce_motion {
                let pulse = ((ui.ctx.time * 2.8).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
                let ring = av_rect.expand(2.5 + pulse * 4.0);
                ui.painter()
                    .stroke(ring, Corner::Capsule, 2.0, green.alpha(0.55 - 0.35 * pulse));
            } else {
                ui.painter()
                    .stroke(av_rect.expand(2.5), Corner::Capsule, 1.8, green.alpha(0.50));
            }
            paint_call_peer_avatar(ui, textures, state, incoming, av_rect, tokens);

            // Right-side action circles
            let btn_d = 38.0_f32;
            let btn_gap = 8.0_f32;
            let mut right_x = area.max.x;

            let accept_video_rect = if is_video {
                right_x -= btn_d;
                let r = Rect::from_min_size(vec2(right_x, cy - btn_d * 0.5), Vec2::splat(btn_d));
                right_x -= btn_gap;
                Some(r)
            } else {
                None
            };

            right_x -= btn_d;
            let accept_audio_rect =
                Rect::from_min_size(vec2(right_x, cy - btn_d * 0.5), Vec2::splat(btn_d));
            right_x -= btn_gap;

            right_x -= btn_d;
            let decline_rect =
                Rect::from_min_size(vec2(right_x, cy - btn_d * 0.5), Vec2::splat(btn_d));

            state.marks.set("facetime_incoming_decline_btn", decline_rect);
            state
                .marks
                .set("facetime_incoming_accept_audio_btn", accept_audio_rect);
            if let Some(vr) = accept_video_rect {
                state.marks.set("facetime_incoming_accept_video_btn", vr);
            }

            // Caller name + subtitle
            let text_x = av_rect.max.x + 12.0;
            let text_avail = (decline_rect.min.x - 10.0 - text_x).max(40.0);
            let max_chars = ((text_avail / 8.0).floor() as usize).max(6);
            let name_str = truncate_chars(&incoming.display_name, max_chars);
            let name_l = ui.layout_text(&name_str, &TextStyle::new(14.5).weight(Weight::Semibold));
            let tc = ui.surface.text_color();
            ui.painter()
                .text(vec2(text_x, cy - name_l.size.y - 1.0), &name_l, tc);

            let sub_str = if is_video {
                "FaceTime Video"
            } else {
                "FaceTime Audio"
            };
            let sub_icon = if is_video {
                MsgIcon::Video
            } else {
                MsgIcon::Phone
            };
            paint_icon(ui, vec2(text_x + 6.0, cy + 9.0), 11.0, sub_icon, green);
            let sub_l = ui.layout_text(sub_str, &TextStyle::new(12.0).weight(Weight::Medium));
            let sc = ui.surface.secondary_color();
            ui.painter()
                .text(vec2(text_x + 16.0, cy + 2.0), &sub_l, sc);

            // Decline (red)
            if paint_round_call_btn(
                ui,
                "facetime_incoming_decline",
                decline_rect,
                MsgIcon::PhoneDown,
                18.0,
                tokens.destructive_red,
                Color::WHITE,
                "Decline",
            ) {
                action = Some(IncomingAction::Decline);
            }

            // Accept Audio (green)
            if paint_round_call_btn(
                ui,
                "facetime_incoming_accept_audio",
                accept_audio_rect,
                MsgIcon::Phone,
                17.0,
                green,
                Color::WHITE,
                if is_video {
                    "Accept Audio Only"
                } else {
                    "Accept FaceTime Audio"
                },
            ) {
                action = Some(IncomingAction::AcceptAudio);
            }

            // Accept Video (green, only for incoming video calls)
            if let Some(vr) = accept_video_rect
                && paint_round_call_btn(
                    ui,
                    "facetime_incoming_accept_video",
                    vr,
                    MsgIcon::Video,
                    18.0,
                    green,
                    Color::WHITE,
                    "Accept FaceTime Video",
                )
            {
                action = Some(IncomingAction::AcceptVideo);
            }
        });

    match action {
        Some(IncomingAction::Decline) => {
            backend.send(BackendCommand::DeclineFaceTimeCall {
                call_uuid: incoming.call_uuid.clone(),
            });
        }
        Some(IncomingAction::AcceptAudio) => {
            backend.send(BackendCommand::AcceptFaceTimeCall {
                call_uuid: incoming.call_uuid.clone(),
                with_video: false,
            });
        }
        Some(IncomingAction::AcceptVideo) => {
            backend.send(BackendCommand::AcceptFaceTimeCall {
                call_uuid: incoming.call_uuid.clone(),
                with_video: true,
            });
        }
        None => {}
    }
}

enum IncomingAction {
    Decline,
    AcceptAudio,
    AcceptVideo,
}

#[allow(clippy::too_many_arguments)]
fn paint_active_audio_card(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    call: &FaceTimeCallInfo,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let card_w = 324.0_f32.min((viewport.width() - 28.0).max(260.0));
    let card_h = 216.0_f32;
    let x = if viewport.width() < 520.0 {
        viewport.center().x - card_w * 0.5
    } else {
        viewport.max.x - card_w - 20.0
    };
    let y = viewport.min.y + 80.0;
    let card_rect = Rect::from_min_size(vec2(x, y), vec2(card_w, card_h));
    state.marks.set("facetime_audio_card", card_rect);

    let now_s = ft.current_unix_s();
    let status_str = call_status_text(call, now_s);
    let green = facetime_green(tokens);
    let has_link = call.link_url.is_some();

    let mut toggle_mute = false;
    let mut upgrade_video = false;
    let mut copy_link = false;
    let mut end_call = false;
    let mut minimize = false;

    Panel::new("facetime_audio_card", card_rect)
        .order(Order::Popup)
        .material(glass.modal_sheet)
        .corner(tokens.modal_corner())
        .padding(16.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cx = area.center().x;

            // Top-left label + top-right collapse button
            let badge_l = ui.layout_text("FaceTime Audio", &TextStyle::new(11.5).weight(Weight::Semibold));
            ui.painter()
                .text(vec2(area.min.x + 2.0, area.min.y + 3.0), &badge_l, green);

            let min_rect = Rect::from_min_size(vec2(area.max.x - 26.0, area.min.y - 2.0), Vec2::splat(26.0));
            state.marks.set("facetime_minimize_btn", min_rect);
            let m_resp = ui.interact(Id::new("facetime_audio_minimize"), min_rect, Sense::Click);
            if m_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let m_bg = ui.surface.fill_color().fade(if m_resp.hovered { 1.15 } else { 0.60 });
            let m_fg = ui.surface.text_color();
            ui.painter().fill(min_rect, Corner::Capsule, m_bg);
            ui.painter().icon(min_rect.center(), 13.0, Icon::ChevronUp, m_fg);
            if m_resp.clicked {
                minimize = true;
            }
            m_resp.on_hover_text(ui, "Minimize to Status Pill");

            // Centered avatar + subtle animated connecting/speaking ring
            let av_rect = Rect::from_center_size(vec2(cx, area.min.y + 58.0), Vec2::splat(60.0));
            let ring_phase = if ui.ctx.theme.reduce_motion {
                0.35
            } else if call.phase == FaceTimeCallPhase::Active {
                ((ui.ctx.time * 2.1).sin() as f32 * 0.5 + 0.5) * 0.55
            } else {
                (ui.ctx.time * 3.0).sin() as f32 * 0.5 + 0.5
            };
            let ring_color = if call.phase == FaceTimeCallPhase::Active {
                green
            } else {
                tokens.imessage_blue_solid
            };
            ui.painter().stroke(
                av_rect.expand(3.0 + ring_phase * 5.0),
                Corner::Capsule,
                2.0,
                ring_color.alpha(0.48 - 0.25 * ring_phase),
            );
            paint_call_peer_avatar(ui, textures, state, call, av_rect, tokens);

            // Peer name + live timer/phase
            let name_str = truncate_chars(&call.display_name, 26);
            let name_l = ui.layout_text(&name_str, &TextStyle::new(16.0).weight(Weight::Semibold));
            let tc = ui.surface.text_color();
            ui.painter()
                .text(vec2(cx - name_l.size.x * 0.5, av_rect.max.y + 10.0), &name_l, tc);

            let st_l = ui.layout_text(&status_str, &TextStyle::new(12.5).weight(Weight::Medium));
            let st_c = if call.phase == FaceTimeCallPhase::Active {
                green
            } else {
                ui.surface.secondary_color()
            };
            ui.painter()
                .text(vec2(cx - st_l.size.x * 0.5, av_rect.max.y + 31.0), &st_l, st_c);

            // Bottom control bar: [Mute] [Video] ([Link]) [End]
            let btn_d = 42.0_f32;
            let gap = 14.0_f32;
            let count = if has_link { 4 } else { 3 };
            let total_w = count as f32 * btn_d + (count - 1) as f32 * gap;
            let mut bx = cx - total_w * 0.5;
            let by = area.max.y - btn_d - 2.0;

            let mute_rect = Rect::from_min_size(vec2(bx, by), Vec2::splat(btn_d));
            state.marks.set("facetime_mute_btn", mute_rect);
            bx += btn_d + gap;

            let video_rect = Rect::from_min_size(vec2(bx, by), Vec2::splat(btn_d));
            state.marks.set("facetime_upgrade_video_btn", video_rect);
            bx += btn_d + gap;

            let link_rect = if has_link {
                let r = Rect::from_min_size(vec2(bx, by), Vec2::splat(btn_d));
                state.marks.set("facetime_copy_link_btn", r);
                bx += btn_d + gap;
                Some(r)
            } else {
                None
            };

            let end_rect = Rect::from_min_size(vec2(bx, by), Vec2::splat(btn_d));
            state.marks.set("facetime_end_btn", end_rect);

            let neutral_bg = ui.surface.strong_fill_color();
            let neutral_fg = ui.surface.text_color();

            if paint_round_call_btn(
                ui,
                "facetime_audio_mute",
                mute_rect,
                if call.is_muted {
                    MsgIcon::MicOff
                } else {
                    MsgIcon::Microphone
                },
                18.0,
                if call.is_muted {
                    Color::WHITE
                } else {
                    neutral_bg
                },
                if call.is_muted {
                    Color::hex(0x161618)
                } else {
                    neutral_fg
                },
                if call.is_muted { "Unmute" } else { "Mute" },
            ) {
                toggle_mute = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_audio_upgrade",
                video_rect,
                MsgIcon::Video,
                18.0,
                neutral_bg,
                neutral_fg,
                "Switch to FaceTime Video",
            ) {
                upgrade_video = true;
            }

            if let Some(lr) = link_rect
                && paint_round_call_btn(
                    ui,
                    "facetime_audio_copy_link",
                    lr,
                    MsgIcon::Link,
                    17.0,
                    neutral_bg,
                    neutral_fg,
                    "Copy FaceTime Link",
                )
            {
                copy_link = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_audio_end",
                end_rect,
                MsgIcon::PhoneDown,
                19.0,
                tokens.destructive_red,
                Color::WHITE,
                "End Call",
            ) {
                end_call = true;
            }
        });

    if minimize {
        ft.minimized = true;
        ctx.request_repaint();
    }
    if toggle_mute {
        backend.send(BackendCommand::ToggleFaceTimeMute {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if upgrade_video {
        backend.send(BackendCommand::UpgradeFaceTimeToVideo {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if copy_link && let Some(url) = call.link_url.clone() {
        ctx.copy_text(url);
        ctx.toast(Some(Icon::Check), "FaceTime Link copied to clipboard");
    }
    if end_call {
        backend.send(BackendCommand::EndFaceTimeCall {
            call_uuid: call.call_uuid.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_minimized_audio_pill(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    call: &FaceTimeCallInfo,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let pill_w = 296.0_f32.min((viewport.width() - 28.0).max(220.0));
    let pill_h = 44.0_f32;
    let pill_rect = Rect::from_min_size(
        vec2(viewport.center().x - pill_w * 0.5, viewport.min.y + 14.0),
        vec2(pill_w, pill_h),
    );
    state.marks.set("facetime_minimized_pill", pill_rect);

    let green = facetime_green(tokens);
    let status = call_status_text(call, ft.current_unix_s());
    let mut expand = false;
    let mut toggle_mute = false;
    let mut end_call = false;

    Panel::new("facetime_minimized_audio_pill", pill_rect)
        .order(Order::Popup)
        .material(glass.tapback_bar)
        .corner(tokens.pill_corner())
        .padding(7.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cy = area.center().y;

            let btn_d = 30.0_f32;
            let end_rect = Rect::from_min_size(vec2(area.max.x - btn_d, cy - btn_d * 0.5), Vec2::splat(btn_d));
            let mute_rect = Rect::from_min_size(
                vec2(end_rect.min.x - 6.0 - btn_d, cy - btn_d * 0.5),
                Vec2::splat(btn_d),
            );
            state.marks.set("facetime_mute_btn", mute_rect);
            state.marks.set("facetime_end_btn", end_rect);

            let expand_rect = Rect {
                min: area.min,
                max: vec2((mute_rect.min.x - 6.0).max(area.min.x + 40.0), area.max.y),
            };
            let exp_resp = ui.interact(Id::new("facetime_expand_audio_pill"), expand_rect, Sense::Click);
            if exp_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            if exp_resp.clicked {
                expand = true;
            }
            exp_resp.on_hover_text(ui, "Expand FaceTime Call");

            // Green live pill icon
            let dot_r = Rect::from_center_size(vec2(area.min.x + 14.0, cy), Vec2::splat(22.0));
            ui.painter().fill(dot_r, Corner::Capsule, green);
            paint_icon(ui, dot_r.center(), 12.0, MsgIcon::Phone, Color::WHITE);

            let label_x = dot_r.max.x + 8.0;
            let avail = (expand_rect.max.x - label_x).max(30.0);
            let text = format!("{} · {}", truncate_chars(&call.display_name, 14), status);
            let max_c = ((avail / 7.2).floor() as usize).max(6);
            let tl = ui.layout_text(&truncate_chars(&text, max_c), &TextStyle::new(12.5).weight(Weight::Semibold));
            let tc = ui.surface.text_color();
            ui.painter().text(vec2(label_x, cy - tl.size.y * 0.5), &tl, tc);

            let neutral_bg = ui.surface.strong_fill_color();
            let neutral_fg = ui.surface.text_color();
            if paint_round_call_btn(
                ui,
                "facetime_pill_mute",
                mute_rect,
                if call.is_muted {
                    MsgIcon::MicOff
                } else {
                    MsgIcon::Microphone
                },
                14.0,
                if call.is_muted {
                    Color::WHITE
                } else {
                    neutral_bg
                },
                if call.is_muted {
                    Color::hex(0x161618)
                } else {
                    neutral_fg
                },
                if call.is_muted { "Unmute" } else { "Mute" },
            ) {
                toggle_mute = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_pill_end",
                end_rect,
                MsgIcon::PhoneDown,
                14.5,
                tokens.destructive_red,
                Color::WHITE,
                "End Call",
            ) {
                end_call = true;
            }
        });

    if expand {
        ft.minimized = false;
        ctx.request_repaint();
    }
    if toggle_mute {
        backend.send(BackendCommand::ToggleFaceTimeMute {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if end_call {
        backend.send(BackendCommand::EndFaceTimeCall {
            call_uuid: call.call_uuid.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_full_video_stage(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    call: &FaceTimeCallInfo,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let stage_rect = viewport.shrink(10.0);
    state.marks.set("facetime_video_overlay", stage_rect);

    let now_s = ft.current_unix_s();
    let status_str = call_status_text(call, now_s);
    let green = facetime_green(tokens);
    let has_link = call.link_url.is_some();

    let mut toggle_mute = false;
    let mut toggle_camera = false;
    let mut copy_link = false;
    let mut minimize = false;
    let mut end_call = false;

    // Layer 1 (Order::Modal): dark studio backdrop + aspect-fit remote video + top bar + draggable mirrored PiP.
    let modal_layer = ctx.layer(Id::new("facetime_video_stage_layer"), Order::Modal);
    {
        let mut ui = Ui::new(ctx, modal_layer, Id::new("facetime_video_stage_ui"), viewport);

        // Full-window scrim so clicks don't pass through to the timeline behind the call.
        let _bg_block = ui.interact(Id::new("facetime_stage_blocker"), viewport, Sense::Hover);
        ui.painter().fill(viewport, 0.0, Color::hex(0x07080C).alpha(0.92));

        // Rounded studio video canvas
        ui.painter().gradient(
            stage_rect,
            Corner::Radius(20.0),
            Color::hex(0x11131B),
            Color::hex(0x090A0F),
            vec2(0.0, 1.0),
        );

        let video_bounds = stage_rect.shrink(6.0);
        if call.is_remote_video_active
            && let Some(remote_tex) = ft.remote_video_tex
        {
            let fit_rect = match ft.remote_video_dims {
                Some((w, h)) => aspect_fit_rect(w, h, video_bounds),
                None => video_bounds,
            };
            ui.painter().image(
                fit_rect,
                Corner::Radius(16.0),
                remote_tex,
                rect(0.0, 0.0, 1.0, 1.0),
                Color::WHITE,
            );
            state.marks.set("facetime_remote_video_canvas", fit_rect);
        } else {
            // Graceful dark glass avatar fallback while remote camera is off or connecting.
            let av_rect = Rect::from_center_size(
                stage_rect.center() - vec2(0.0, 26.0),
                Vec2::splat(96.0),
            );
            let ring_pulse = if ui.ctx.theme.reduce_motion {
                0.3
            } else {
                (ui.ctx.time * 2.4).sin() as f32 * 0.5 + 0.5
            };
            ui.painter().stroke(
                av_rect.expand(4.0 + ring_pulse * 8.0),
                Corner::Capsule,
                2.2,
                green.alpha(0.45 - 0.25 * ring_pulse),
            );
            paint_call_peer_avatar(&mut ui, textures, state, call, av_rect, tokens);

            let name_l = ui.layout_text(
                &truncate_chars(&call.display_name, 34),
                &TextStyle::new(22.0).weight(Weight::Semibold),
            );
            ui.painter().text(
                vec2(stage_rect.center().x - name_l.size.x * 0.5, av_rect.max.y + 18.0),
                &name_l,
                Color::WHITE,
            );
            let sub_text = if call.phase == FaceTimeCallPhase::Active {
                "Camera Off".to_owned()
            } else {
                status_str.clone()
            };
            let sub_l = ui.layout_text(&sub_text, &TextStyle::new(14.0).weight(Weight::Medium));
            ui.painter().text(
                vec2(stage_rect.center().x - sub_l.size.x * 0.5, av_rect.max.y + 48.0),
                &sub_l,
                Color::white(0.68),
            );
            state.marks.set("facetime_remote_video_canvas", video_bounds);
        }

        // Crisp subtle stage frame stroke
        ui.painter()
            .stroke(stage_rect, Corner::Radius(20.0), 1.0, Color::white(0.12));

        // Top-left floating translucent call title + live timer pill
        let title_str = truncate_chars(&call.display_name, 26);
        let title_l = ui.layout_text(&title_str, &TextStyle::new(14.0).weight(Weight::Semibold));
        let timer_l = ui.layout_text(&status_str, &TextStyle::new(12.5).weight(Weight::Medium));
        let pill_w = (title_l.size.x + timer_l.size.x + 56.0).min(stage_rect.width() - 90.0);
        let top_pill = Rect::from_min_size(
            vec2(stage_rect.min.x + 16.0, stage_rect.min.y + 16.0),
            vec2(pill_w, 36.0),
        );
        ui.painter()
            .fill(top_pill, Corner::Capsule, Color::black(0.46));
        ui.painter()
            .stroke(top_pill, Corner::Capsule, 0.75, Color::white(0.18));
        paint_icon(
            &mut ui,
            vec2(top_pill.min.x + 18.0, top_pill.center().y),
            14.5,
            MsgIcon::Video,
            green,
        );
        ui.painter().text(
            vec2(top_pill.min.x + 32.0, top_pill.center().y - title_l.size.y * 0.5),
            &title_l,
            Color::WHITE,
        );
        ui.painter().text(
            vec2(
                top_pill.min.x + 42.0 + title_l.size.x,
                top_pill.center().y - timer_l.size.y * 0.5,
            ),
            &timer_l,
            Color::white(0.76),
        );

        // Draggable mirrored self-view PiP (snaps to corners on release)
        let pip_w = (stage_rect.width() * 0.22).clamp(148.0, 212.0);
        let pip_h = (pip_w * 9.0 / 16.0).round();
        let pip_size = vec2(pip_w, pip_h);
        let safe_bounds = Rect {
            min: vec2(stage_rect.min.x + 16.0, stage_rect.min.y + 64.0),
            max: vec2(stage_rect.max.x - 16.0, (stage_rect.max.y - 96.0).max(stage_rect.min.y + 64.0 + pip_h)),
        };

        let target_origin = pip_corner_origin(ft.pip_corner, safe_bounds, pip_size);
        let origin = if let Some(drag_pos) = ft.pip_drag_pos {
            vec2(
                drag_pos.x.clamp(safe_bounds.min.x, (safe_bounds.max.x - pip_size.x).max(safe_bounds.min.x)),
                drag_pos.y.clamp(safe_bounds.min.y, (safe_bounds.max.y - pip_size.y).max(safe_bounds.min.y)),
            )
        } else {
            let ax = ui.ctx.animate(Id::new("facetime_pip_x"), target_origin.x, Tuning::SMOOTH);
            let ay = ui.ctx.animate(Id::new("facetime_pip_y"), target_origin.y, Tuning::SMOOTH);
            vec2(ax, ay)
        };
        let pip_rect = Rect::from_min_size(origin, pip_size);
        state.marks.set("facetime_local_pip", pip_rect);

        if call.is_camera_on
            && let Some(local_tex) = ft.local_video_tex
        {
            // Horizontally mirrored self-view via Image::uv(...)
            let uv = mirrored_uv(ft.local_video_dims, pip_size);
            ui.in_rect("facetime_local_pip_image", pip_rect, |ui| {
                ui.add(
                    Image::new(local_tex, pip_size)
                        .corner(Corner::Radius(16.0))
                        .uv(uv),
                );
            });
        } else {
            ui.painter().fill(
                pip_rect,
                Corner::Radius(16.0),
                Color::hex(0x1B1D24).alpha(0.92),
            );
            paint_icon(
                &mut ui,
                pip_rect.center() - vec2(0.0, 9.0),
                22.0,
                MsgIcon::VideoOff,
                Color::white(0.70),
            );
            let off_l = ui.layout_text("Camera Off", &TextStyle::new(11.0).weight(Weight::Medium));
            ui.painter().text(
                vec2(pip_rect.center().x - off_l.size.x * 0.5, pip_rect.center().y + 10.0),
                &off_l,
                Color::white(0.65),
            );
        }

        let pip_resp = ui.interact(Id::new("facetime_local_pip"), pip_rect, Sense::Drag);
        if pip_resp.hovered || pip_resp.held {
            ui.ctx.cursor = Cursor::Pointer;
        }
        ui.painter().stroke(
            pip_rect,
            Corner::Radius(16.0),
            if pip_resp.held { 1.8 } else { 1.0 },
            Color::white(if pip_resp.held { 0.45 } else { 0.24 }),
        );
        if pip_resp.hovered || pip_resp.held {
            let you_l = ui.layout_text("You", &TextStyle::new(10.5).weight(Weight::Semibold));
            let tag_r = Rect::from_min_size(
                vec2(pip_rect.min.x + 8.0, pip_rect.min.y + 8.0),
                vec2(you_l.size.x + 12.0, 18.0),
            );
            ui.painter()
                .fill(tag_r, Corner::Capsule, Color::black(0.55));
            ui.painter()
                .text_centered(tag_r, &you_l, Color::WHITE, 1.0);
        }

        if pip_resp.pressed {
            ft.pip_drag_pos = Some(origin);
        }
        if pip_resp.held {
            let cur = ft.pip_drag_pos.unwrap_or(origin);
            let next = cur + pip_resp.delta;
            ft.pip_drag_pos = Some(vec2(
                next.x.clamp(safe_bounds.min.x, (safe_bounds.max.x - pip_size.x).max(safe_bounds.min.x)),
                next.y.clamp(safe_bounds.min.y, (safe_bounds.max.y - pip_size.y).max(safe_bounds.min.y)),
            ));
            ui.ctx.request_repaint();
        }
        if pip_resp.released {
            let final_origin = ft.pip_drag_pos.take().unwrap_or(origin);
            let final_center = final_origin + pip_size * 0.5;
            ft.pip_corner = snap_pip_corner(final_center, safe_bounds);
            ui.ctx.request_repaint();
        }
    }

    // Layer 2 (Order::Popup): Floating bottom Liquid Glass control dock refracting the live video!
    let btn_d = 46.0_f32;
    let gap = 12.0_f32;
    let btn_count = if has_link { 5 } else { 4 };
    let dock_w = btn_count as f32 * btn_d + (btn_count - 1) as f32 * gap + 28.0;
    let dock_h = 68.0_f32;
    let dock_rect = Rect::from_min_size(
        vec2(stage_rect.center().x - dock_w * 0.5, stage_rect.max.y - dock_h - 16.0),
        vec2(dock_w, dock_h),
    );
    state.marks.set("facetime_video_dock", dock_rect);

    Panel::new("facetime_video_control_dock", dock_rect)
        .order(Order::Popup)
        .material(glass.tapback_bar)
        .corner(Corner::Capsule)
        .padding(11.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cy = area.center().y;
            let mut bx = area.min.x + 3.0;

            let mute_rect = Rect::from_min_size(vec2(bx, cy - btn_d * 0.5), Vec2::splat(btn_d));
            state.marks.set("facetime_mute_btn", mute_rect);
            bx += btn_d + gap;

            let cam_rect = Rect::from_min_size(vec2(bx, cy - btn_d * 0.5), Vec2::splat(btn_d));
            state.marks.set("facetime_camera_btn", cam_rect);
            bx += btn_d + gap;

            let link_rect = if has_link {
                let r = Rect::from_min_size(vec2(bx, cy - btn_d * 0.5), Vec2::splat(btn_d));
                state.marks.set("facetime_copy_link_btn", r);
                bx += btn_d + gap;
                Some(r)
            } else {
                None
            };

            let min_rect = Rect::from_min_size(vec2(bx, cy - btn_d * 0.5), Vec2::splat(btn_d));
            state.marks.set("facetime_minimize_btn", min_rect);
            bx += btn_d + gap;

            let end_rect = Rect::from_min_size(vec2(bx, cy - btn_d * 0.5), Vec2::splat(btn_d));
            state.marks.set("facetime_end_btn", end_rect);

            let dark_glass_btn = Color::white(0.16);

            if paint_round_call_btn(
                ui,
                "facetime_video_mute",
                mute_rect,
                if call.is_muted {
                    MsgIcon::MicOff
                } else {
                    MsgIcon::Microphone
                },
                19.0,
                if call.is_muted {
                    Color::WHITE
                } else {
                    dark_glass_btn
                },
                if call.is_muted {
                    Color::hex(0x161618)
                } else {
                    Color::WHITE
                },
                if call.is_muted { "Unmute" } else { "Mute" },
            ) {
                toggle_mute = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_video_camera",
                cam_rect,
                if call.is_camera_on {
                    MsgIcon::Video
                } else {
                    MsgIcon::VideoOff
                },
                19.0,
                if call.is_camera_on {
                    dark_glass_btn
                } else {
                    Color::WHITE
                },
                if call.is_camera_on {
                    Color::WHITE
                } else {
                    Color::hex(0x161618)
                },
                if call.is_camera_on {
                    "Turn Camera Off"
                } else {
                    "Turn Camera On"
                },
            ) {
                toggle_camera = true;
            }

            if let Some(lr) = link_rect
                && paint_round_call_btn(
                    ui,
                    "facetime_video_copy_link",
                    lr,
                    MsgIcon::Link,
                    18.0,
                    dark_glass_btn,
                    Color::WHITE,
                    "Copy FaceTime Link",
                )
            {
                copy_link = true;
            }

            // Minimize to Corner PiP
            let m_resp = ui.interact(Id::new("facetime_video_minimize"), min_rect, Sense::Click);
            if m_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let m_hov = ui.ctx.animate_bool(m_resp.id.with("h"), m_resp.hovered, Tuning::SNAP);
            ui.painter()
                .fill(min_rect, Corner::Capsule, dark_glass_btn.fade(1.0 + 0.35 * m_hov));
            ui.painter()
                .icon(min_rect.center(), 18.0, Icon::ChevronDown, Color::WHITE);
            if m_resp.clicked {
                minimize = true;
            }
            m_resp.on_hover_text(ui, "Minimize to Corner");

            if paint_round_call_btn(
                ui,
                "facetime_video_end",
                end_rect,
                MsgIcon::PhoneDown,
                21.0,
                tokens.destructive_red,
                Color::WHITE,
                "End Call",
            ) {
                end_call = true;
            }
        });

    if toggle_mute {
        backend.send(BackendCommand::ToggleFaceTimeMute {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if toggle_camera {
        backend.send(BackendCommand::ToggleFaceTimeCamera {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if copy_link && let Some(url) = call.link_url.clone() {
        ctx.copy_text(url);
        ctx.toast(Some(Icon::Check), "FaceTime Link copied to clipboard");
    }
    if minimize {
        ft.minimized = true;
        ctx.request_repaint();
    }
    if end_call {
        backend.send(BackendCommand::EndFaceTimeCall {
            call_uuid: call.call_uuid.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_minimized_video_card(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    call: &FaceTimeCallInfo,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let card_w = 256.0_f32;
    let card_h = 166.0_f32;
    let card_rect = Rect::from_min_size(
        vec2(
            (viewport.max.x - card_w - 18.0).max(viewport.min.x + 12.0),
            (viewport.max.y - card_h - 86.0).max(viewport.min.y + 72.0),
        ),
        vec2(card_w, card_h),
    );
    state.marks.set("facetime_minimized_video_card", card_rect);

    let green = facetime_green(tokens);
    let status = call_status_text(call, ft.current_unix_s());
    let mut expand = false;
    let mut toggle_mute = false;
    let mut toggle_camera = false;
    let mut end_call = false;

    Panel::new("facetime_minimized_video_card", card_rect)
        .order(Order::Popup)
        .material(glass.modal_sheet)
        .corner(Corner::Radius(20.0))
        .padding(6.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let preview_rect = Rect::from_min_size(area.min, vec2(area.width(), area.height() - 40.0));
            let exp_resp = ui.interact(Id::new("facetime_expand_video_card"), preview_rect, Sense::Click);
            if exp_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            if exp_resp.clicked {
                expand = true;
            }
            exp_resp.on_hover_text(ui, "Return to Full-Stage Video");

            if call.is_remote_video_active
                && let Some(remote_tex) = ft.remote_video_tex
            {
                let uv = match ft.remote_video_dims {
                    Some((w, h)) => cover_crop_uv(w, h, preview_rect.width(), preview_rect.height()),
                    None => rect(0.0, 0.0, 1.0, 1.0),
                };
                ui.painter().image(
                    preview_rect,
                    Corner::Radius(14.0),
                    remote_tex,
                    uv,
                    Color::WHITE,
                );
            } else {
                ui.painter()
                    .fill(preview_rect, Corner::Radius(14.0), Color::hex(0x14161D));
                let av_rect = Rect::from_center_size(preview_rect.center(), Vec2::splat(48.0));
                paint_call_peer_avatar(ui, textures, state, call, av_rect, tokens);
            }

            // Top-left live timer badge
            let badge_txt = format!("{} · {}", truncate_chars(&call.display_name, 12), status);
            let bl = ui.layout_text(&badge_txt, &TextStyle::new(10.5).weight(Weight::Semibold));
            let badge_r = Rect::from_min_size(
                vec2(preview_rect.min.x + 8.0, preview_rect.min.y + 8.0),
                vec2((bl.size.x + 18.0).min(preview_rect.width() - 16.0), 20.0),
            );
            ui.painter()
                .fill(badge_r, Corner::Capsule, Color::black(0.56));
            ui.painter().fill(
                Rect::from_center_size(vec2(badge_r.min.x + 8.0, badge_r.center().y), Vec2::splat(6.0)),
                Corner::Capsule,
                green,
            );
            ui.painter().text(
                vec2(badge_r.min.x + 15.0, badge_r.center().y - bl.size.y * 0.5),
                &bl,
                Color::WHITE,
            );

            // Bottom mini control bar
            let bar_cy = area.max.y - 17.0;
            let btn_d = 30.0_f32;
            let gap = 10.0_f32;
            let start_x = area.center().x - (3.0 * btn_d + 2.0 * gap) * 0.5;
            let mute_rect = Rect::from_min_size(vec2(start_x, bar_cy - btn_d * 0.5), Vec2::splat(btn_d));
            let cam_rect = Rect::from_min_size(vec2(start_x + btn_d + gap, bar_cy - btn_d * 0.5), Vec2::splat(btn_d));
            let end_rect = Rect::from_min_size(vec2(start_x + (btn_d + gap) * 2.0, bar_cy - btn_d * 0.5), Vec2::splat(btn_d));
            state.marks.set("facetime_mute_btn", mute_rect);
            state.marks.set("facetime_camera_btn", cam_rect);
            state.marks.set("facetime_end_btn", end_rect);

            let neutral_bg = ui.surface.strong_fill_color();
            let neutral_fg = ui.surface.text_color();

            if paint_round_call_btn(
                ui,
                "facetime_min_vid_mute",
                mute_rect,
                if call.is_muted {
                    MsgIcon::MicOff
                } else {
                    MsgIcon::Microphone
                },
                14.0,
                if call.is_muted { Color::WHITE } else { neutral_bg },
                if call.is_muted { Color::hex(0x161618) } else { neutral_fg },
                if call.is_muted { "Unmute" } else { "Mute" },
            ) {
                toggle_mute = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_min_vid_cam",
                cam_rect,
                if call.is_camera_on {
                    MsgIcon::Video
                } else {
                    MsgIcon::VideoOff
                },
                14.0,
                if call.is_camera_on { neutral_bg } else { Color::WHITE },
                if call.is_camera_on { neutral_fg } else { Color::hex(0x161618) },
                if call.is_camera_on {
                    "Turn Camera Off"
                } else {
                    "Turn Camera On"
                },
            ) {
                toggle_camera = true;
            }

            if paint_round_call_btn(
                ui,
                "facetime_min_vid_end",
                end_rect,
                MsgIcon::PhoneDown,
                14.5,
                tokens.destructive_red,
                Color::WHITE,
                "End Call",
            ) {
                end_call = true;
            }
        });

    if expand {
        ft.minimized = false;
        ctx.request_repaint();
    }
    if toggle_mute {
        backend.send(BackendCommand::ToggleFaceTimeMute {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if toggle_camera {
        backend.send(BackendCommand::ToggleFaceTimeCamera {
            call_uuid: call.call_uuid.clone(),
        });
    }
    if end_call {
        backend.send(BackendCommand::EndFaceTimeCall {
            call_uuid: call.call_uuid.clone(),
        });
    }
}

fn paint_created_link_banner(
    ctx: &mut Context,
    ft: &mut FaceTimeUiState,
    state: &mut UiState,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let Some((url, _chat_id)) = ft.created_link_banner.clone() else {
        return;
    };
    let banner_w = 376.0_f32.min((viewport.width() - 28.0).max(260.0));
    let banner_h = 54.0_f32;
    let y_offset = if ft.incoming_call.is_some() { 112.0 } else { 78.0 };
    let banner_rect = Rect::from_min_size(
        vec2(viewport.max.x - banner_w - 18.0, viewport.min.y + y_offset),
        vec2(banner_w, banner_h),
    );
    state.marks.set("facetime_link_banner", banner_rect);

    let mut copy_now = false;
    let mut insert_now = false;
    let mut dismiss = false;

    Panel::new("facetime_created_link_banner", banner_rect)
        .order(Order::Popup)
        .material(glass.header_capsule)
        .corner(Corner::Capsule)
        .padding(10.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cy = area.center().y;

            let close_r = Rect::from_min_size(vec2(area.max.x - 26.0, cy - 13.0), Vec2::splat(26.0));
            let insert_r = Rect::from_min_size(vec2(close_r.min.x - 68.0, cy - 14.0), vec2(62.0, 28.0));
            let copy_r = Rect::from_min_size(vec2(insert_r.min.x - 56.0, cy - 14.0), vec2(50.0, 28.0));
            state.marks.set("facetime_link_insert_btn", insert_r);
            state.marks.set("facetime_link_copy_btn", copy_r);

            paint_icon(
                ui,
                vec2(area.min.x + 12.0, cy),
                15.0,
                MsgIcon::Link,
                tokens.imessage_blue_solid,
            );
            let tx = area.min.x + 26.0;
            let text_w = (copy_r.min.x - 8.0 - tx).max(40.0);
            let max_c = ((text_w / 7.2).floor() as usize).max(8);
            let label = truncate_chars(
                url.strip_prefix("https://").unwrap_or(&url),
                max_c,
            );
            let l = ui.layout_text(&label, &TextStyle::new(12.0).weight(Weight::Medium));
            let tc = ui.surface.text_color();
            ui.painter().text(vec2(tx, cy - l.size.y * 0.5), &l, tc);

            // Copy button
            let c_resp = ui.interact(Id::new("facetime_link_copy"), copy_r, Sense::Click);
            if c_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let c_bg = ui.surface.strong_fill_color().fade(if c_resp.hovered { 1.15 } else { 0.85 });
            let c_l = ui.layout_text("Copy", &TextStyle::new(11.5).weight(Weight::Semibold));
            ui.painter().fill(copy_r, Corner::Capsule, c_bg);
            ui.painter().text_centered(copy_r, &c_l, tc, 1.0);
            if c_resp.clicked {
                copy_now = true;
            }

            // Insert into composer button
            let i_resp = ui.interact(Id::new("facetime_link_insert"), insert_r, Sense::Click);
            if i_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let i_l = ui.layout_text("Insert", &TextStyle::new(11.5).weight(Weight::Semibold));
            ui.painter()
                .fill(insert_r, Corner::Capsule, tokens.imessage_blue_solid);
            ui.painter()
                .text_centered(insert_r, &i_l, Color::WHITE, 1.0);
            if i_resp.clicked {
                insert_now = true;
            }

            // Dismiss button
            let x_resp = ui.interact(Id::new("facetime_link_dismiss"), close_r, Sense::Click);
            if x_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
                let hbg = ui.surface.fill_color();
                ui.painter().fill(close_r, Corner::Capsule, hbg);
            }
            let sc = ui.surface.secondary_color();
            ui.painter().icon(close_r.center(), 12.0, Icon::Close, sc);
            if x_resp.clicked {
                dismiss = true;
            }
        });

    if copy_now {
        ctx.copy_text(url.clone());
        ctx.toast(Some(Icon::Check), "FaceTime Link copied to clipboard");
    }
    if insert_now {
        let draft = state.active_draft_mut();
        if !draft.text.is_empty() && !draft.text.ends_with(' ') && !draft.text.ends_with('\n') {
            draft.text.push(' ');
        }
        draft.text.push_str(&url);
        ft.created_link_banner = None;
        ctx.request_repaint();
    } else if dismiss {
        ft.created_link_banner = None;
        ctx.request_repaint();
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_round_call_btn(
    ui: &mut Ui,
    id_salt: &str,
    btn_rect: Rect,
    icon: MsgIcon,
    icon_size: f32,
    bg: Color,
    fg: Color,
    tooltip: &str,
) -> bool {
    let resp = ui.interact(Id::new(id_salt), btn_rect, Sense::Click);
    if resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let hov = ui.ctx.animate_bool(resp.id.with("h"), resp.hovered, Tuning::SNAP);
    let fill = if resp.held {
        bg.lerp(Color::BLACK, 0.14)
    } else {
        bg.fade(1.0 + 0.15 * hov)
    };
    ui.painter().fill(btn_rect, Corner::Capsule, fill);
    paint_icon(ui, btn_rect.center(), icon_size, icon, fg);
    resp.on_hover_text(ui, tooltip);
    resp.clicked
}
