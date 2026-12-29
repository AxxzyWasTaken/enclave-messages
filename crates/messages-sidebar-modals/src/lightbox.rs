//! Liquid Glass Media Lightbox Viewer using `Context::morph` for seamless photo lift transitions.

use messages_theme::{ImageRole, TextureCache, TextureState};
use messages_types::{GlassPresets, ThemeTokens, UiState};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Color, Context, Corner, Glass, Icon, Id, Material, Order, Rect, Sense, TextStyle, Tuning, Ui,
    Vec2, Weight, rect, vec2,
};

use crate::helpers::truncate_chars;

/// Persistent UI controller state for the Liquid Glass media lightbox.
#[derive(Clone, Debug)]
pub struct LightboxState {
    /// Current image zoom factor (`0.5..=6.0`, `1.0` = aspect-fitted).
    pub zoom: f32,
    /// Current pan offset in logical points (relative to centered image).
    pub pan: Vec2,
    /// Currently opened attachment GUID (used to reset zoom/pan and trigger eviction on close).
    active_att_guid: Option<String>,
}

impl Default for LightboxState {
    fn default() -> Self {
        Self::new()
    }
}

impl LightboxState {
    /// Create a fresh [`LightboxState`] at `1.0×` zoom and zero pan.
    pub fn new() -> Self {
        Self {
            zoom: 1.0,
            pan: Vec2::ZERO,
            active_att_guid: None,
        }
    }

    /// Reset zoom and pan back to aspect-fitted defaults.
    pub fn reset_view(&mut self) {
        self.zoom = 1.0;
        self.pan = Vec2::ZERO;
    }
}

/// Paint the full-view Liquid Glass media Lightbox in `Order::Modal` with `Context::morph`.
#[allow(clippy::too_many_arguments)]
pub fn paint_lightbox(
    ctx: &mut Context,
    lightbox: &mut LightboxState,
    state: &mut UiState,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    _glass: &GlassPresets,
    viewport: Rect,
) {
    let Some((_msg_guid, att_guid, path)) = state.lightbox_target.clone() else {
        if lightbox.active_att_guid.take().is_some() {
            textures.evict_role(ctx, ImageRole::LightboxFull);
            lightbox.reset_view();
        }
        return;
    };

    if lightbox.active_att_guid.as_deref() != Some(att_guid.as_str()) {
        if lightbox.active_att_guid.is_some() {
            // Free the previous full-resolution texture immediately when switching photos.
            textures.evict_role(ctx, ImageRole::LightboxFull);
        }
        lightbox.active_att_guid = Some(att_guid.clone());
        lightbox.reset_view();
    }

    let id = Id::new("messages_lightbox");
    let layer = ctx.layer(id, Order::Modal);

    let mut close_now = ctx.input.take_key(Key::Escape);
    if ctx.input.take_key(Key::Char('+')) || ctx.input.take_key(Key::Char('=')) {
        lightbox.zoom = (lightbox.zoom * 1.25).clamp(0.5, 6.0);
    }
    if ctx.input.take_key(Key::Char('-')) {
        lightbox.zoom = (lightbox.zoom / 1.25).clamp(0.5, 6.0);
        if lightbox.zoom <= 1.02 {
            lightbox.pan = Vec2::ZERO;
        }
    }
    if ctx.input.take_key(Key::Char('0')) {
        lightbox.reset_view();
    }

    // Request full-resolution texture, falling back smoothly to an already-cached TimelineThumb
    // without enqueuing a duplicate low-res decode while LightboxFull decodes.
    let full_state = textures.get_or_request(ctx, &path, ImageRole::LightboxFull);
    let texture_entry = match full_state {
        TextureState::Ready(entry) => Some(entry),
        _ => textures.get_cached(ctx, &path, ImageRole::TimelineThumb),
    };

    let (img_w, img_h) = texture_entry
        .map(|e| (e.width.max(1) as f32, e.height.max(1) as f32))
        .unwrap_or((640.0, 460.0));

    // Aspect-fit target frame inside viewport with top toolbar clearance.
    let max_fit_w = (viewport.width() - 88.0).max(160.0);
    let max_fit_h = (viewport.height() - 140.0).max(160.0);
    let fit_scale = (max_fit_w / img_w).min(max_fit_h / img_h).min(2.5);
    let fitted_size = vec2(img_w * fit_scale, img_h * fit_scale) * lightbox.zoom;
    let center = vec2(viewport.center().x, viewport.center().y + 18.0) + lightbox.pan;
    let target_rect = Rect::from_center_size(center, fitted_size);

    // Smoothly morph from the timeline inline photo using the exact shared morph key!
    let morph_key = Id::new(format!("media_photo_{att_guid}"));
    let shown_rect = ctx.morph(morph_key, Id::new("lightbox_view"), target_rect);

    // Dimmed backdrop (click outside image & toolbar dismisses Lightbox)
    let dim_k = ctx.animate_bool(id.with("dim_k"), true, Tuning::SMOOTH);
    let dim_resp = ctx.interact(id.with("backdrop"), viewport, Rect::EVERYTHING, layer, Sense::Click);

    // Interactive image drag/pan, double-click zoom, and scroll-wheel zoom
    let img_resp = ctx.interact(id.with("image"), shown_rect, viewport, layer, Sense::Drag);
    let wheel = ctx.scroll_area_axes(id.with("wheel"), viewport, layer, false, true);
    if wheel.y.abs() > 0.01 {
        let factor = (1.0 + wheel.y * 0.0022).clamp(0.75, 1.35);
        lightbox.zoom = (lightbox.zoom * factor).clamp(0.5, 6.0);
        if lightbox.zoom <= 1.02 {
            lightbox.pan = Vec2::ZERO;
        }
        ctx.request_repaint();
    }
    if img_resp.double_clicked {
        if lightbox.zoom > 1.15 {
            lightbox.reset_view();
        } else {
            lightbox.zoom = 2.2;
        }
    }
    if img_resp.held && lightbox.zoom > 1.01 {
        ctx.cursor = Cursor::Grab;
        lightbox.pan += img_resp.delta;
        let max_pan = fitted_size * 0.45;
        lightbox.pan = vec2(
            lightbox.pan.x.clamp(-max_pan.x, max_pan.x),
            lightbox.pan.y.clamp(-max_pan.y, max_pan.y),
        );
    } else if img_resp.hovered && lightbox.zoom > 1.01 {
        ctx.cursor = Cursor::Grab;
    }

    // Paint dimmed backdrop + lifted photo
    let corner_r = if lightbox.zoom <= 1.05 {
        tokens.card_radius
    } else {
        6.0
    };
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.74 * dim_k.max(0.55)));
        p.shadow(shown_rect, Corner::Radius(corner_r), 30.0, Color::black(0.48));
        if let Some(entry) = texture_entry {
            p.image(
                shown_rect,
                Corner::Radius(corner_r),
                entry.image_id,
                rect(0.0, 0.0, 1.0, 1.0),
                Color::WHITE,
            );
        } else {
            p.fill(shown_rect, Corner::Radius(corner_r), Color::hex(0x1C1C1E));
            p.icon(shown_rect.center(), 32.0, Icon::Photo, Color::white(0.55));
        }
    }

    // ---- Floating Top Toolbar ----
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Attachment");
    let toolbar_w = (viewport.width() - 32.0).clamp(280.0, 620.0);
    let toolbar_rect = Rect::from_min_size(
        vec2(viewport.center().x - toolbar_w * 0.5, viewport.min.y + 18.0),
        vec2(toolbar_w, 46.0),
    )
    .snap(ctx.pixels_per_point);

    let toolbar_corner = tokens.pill_corner();
    ctx.interact(id.with("toolbar_block"), toolbar_rect, Rect::EVERYTHING, layer, Sense::Hover);
    let ta = if tokens.is_flat() {
        let mut p = ctx.painter(layer, viewport.expand(32.0));
        p.fill(toolbar_rect, toolbar_corner, Color::rgba(0.14, 0.16, 0.18, 0.96));
        p.stroke(toolbar_rect, toolbar_corner, 1.0, Color::white(0.16));
        None
    } else {
        let mut tg = Glass::new(toolbar_rect, toolbar_corner, Material::CLEAR);
        let backdrop = ctx.prepare_glass(id.with("toolbar_glass"), &mut tg, true);
        ctx.painter(layer, viewport.expand(32.0)).glass(&tg);
        Some(backdrop)
    };

    let mut save_as_clicked = false;
    let mut ui = Ui::new(ctx, layer, id.with("toolbar_ui"), toolbar_rect.shrink2(vec2(14.0, 6.0)));
    if let Some(backdrop) = ta {
        ui.surface = backdrop.surface();
    }

    let bar = ui.available();

    // Right-aligned toolbar controls: [ - ] [ + ] [ Save As… ] [ × ]
    let close_r = Rect::from_min_size(
        vec2(bar.max.x - 30.0, bar.center().y - 15.0),
        Vec2::splat(30.0),
    );
    state.marks.set("lightbox_close_btn", close_r);

    let save_w = 88.0_f32;
    let save_r = Rect::from_min_size(
        vec2(close_r.min.x - 8.0 - save_w, bar.center().y - 14.0),
        vec2(save_w, 28.0),
    );
    let plus_r = Rect::from_min_size(
        vec2(save_r.min.x - 8.0 - 28.0, bar.center().y - 14.0),
        Vec2::splat(28.0),
    );
    let minus_r = Rect::from_min_size(
        vec2(plus_r.min.x - 6.0 - 28.0, bar.center().y - 14.0),
        Vec2::splat(28.0),
    );

    let text_max_w = (minus_r.min.x - bar.min.x - 10.0).max(0.0);
    if text_max_w > 12.0 {
        let max_title_chars = ((text_max_w / 7.5).floor() as usize).clamp(4, 28);
        let title_str = truncate_chars(filename, max_title_chars);
        let title_l = ui.layout_text(&title_str, &TextStyle::new(13.5).weight(Weight::Semibold));
        let dims_str = if let Some(entry) = texture_entry {
            format!(
                "{}×{} · {}%",
                entry.width,
                entry.height,
                (lightbox.zoom * 100.0).round() as u32
            )
        } else {
            format!("{}%", (lightbox.zoom * 100.0).round() as u32)
        };
        let dims_l = ui.layout_text(&dims_str, &TextStyle::new(11.0).weight(Weight::Medium));

        let old_clip = ui.clip;
        ui.clip = old_clip.intersect(Rect::from_min_size(
            bar.min,
            vec2(text_max_w, bar.height()),
        ));
        ui.painter()
            .text(vec2(bar.min.x + 2.0, bar.min.y + 1.0), &title_l, Color::WHITE);
        ui.painter().text(
            vec2(bar.min.x + 2.0, bar.min.y + 18.0),
            &dims_l,
            Color::white(0.76),
        );
        ui.clip = old_clip;
    }

    // Zoom Out (-)
    let m_resp = ui.interact(id.with("zoom_out"), minus_r, Sense::Click);
    if m_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    ui.painter().fill(
        minus_r,
        Corner::Capsule,
        Color::white(if m_resp.hovered { 0.24 } else { 0.14 }),
    );
    ui.painter().icon(minus_r.center(), 14.0, Icon::Minus, Color::WHITE);
    if m_resp.clicked {
        lightbox.zoom = (lightbox.zoom / 1.25).clamp(0.5, 6.0);
        if lightbox.zoom <= 1.02 {
            lightbox.pan = Vec2::ZERO;
        }
    }

    // Zoom In (+)
    let p_resp = ui.interact(id.with("zoom_in"), plus_r, Sense::Click);
    if p_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    ui.painter().fill(
        plus_r,
        Corner::Capsule,
        Color::white(if p_resp.hovered { 0.24 } else { 0.14 }),
    );
    ui.painter().icon(plus_r.center(), 14.0, Icon::Plus, Color::WHITE);
    if p_resp.clicked {
        lightbox.zoom = (lightbox.zoom * 1.25).clamp(0.5, 6.0);
    }

    // Save As…
    let s_resp = ui.interact(id.with("save_as"), save_r, Sense::Click);
    if s_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    ui.painter().fill(
        save_r,
        Corner::Capsule,
        tokens.imessage_blue_solid.alpha(if s_resp.hovered { 0.96 } else { 0.84 }),
    );
    let save_l = ui.layout_text("Save As…", &TextStyle::new(12.0).weight(Weight::Semibold));
    ui.painter().text_centered(save_r, &save_l, Color::WHITE, 1.0);
    if s_resp.clicked {
        save_as_clicked = true;
    }

    // Close (×)
    let c_resp = ui.interact(id.with("close"), close_r, Sense::Click);
    if c_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    ui.painter().fill(
        close_r,
        Corner::Capsule,
        Color::white(if c_resp.hovered { 0.26 } else { 0.15 }),
    );
    ui.painter().icon(close_r.center(), 14.0, Icon::Close, Color::WHITE);
    if c_resp.clicked {
        close_now = true;
    }

    if dim_resp.clicked {
        close_now = true;
    }

    if save_as_clicked {
        if let Some(dest) = rfd::FileDialog::new()
            .set_title("Save Attachment")
            .set_file_name(filename)
            .save_file()
        {
            match std::fs::copy(&path, &dest) {
                Ok(_) => ctx.toast(Some(Icon::Check), format!("Saved {filename}")),
                Err(err) => {
                    log::warn!("lightbox save failed: {err}");
                    ctx.toast(Some(Icon::Warning), format!("Save failed: {err}"));
                }
            }
        }
    }

    if close_now {
        state.lightbox_target = None;
    }
}
