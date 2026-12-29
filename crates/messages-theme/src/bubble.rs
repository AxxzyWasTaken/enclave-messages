//! Bubble, typing indicator, jumbo emoji, and contact avatar painting.

use messages_types::{ClusterPos, ThemeTokens};
use rust_glass::prelude::{Color, Corner, Icon, ImageId, Rect, TextStyle, Ui, Weight, rect, vec2};
use zeno::{Fill, Mask, Transform};

/// Logical point size of the cached Bezier tail sprite (`20 × 20 pt`).
const TAIL_SIZE_PT: f32 = 20.0;

/// Horizontal anchor inside the `20 × 20 pt` outgoing tail sprite where the bubble's right edge sits.
const TAIL_EDGE_X_PT: f32 = 14.0;

/// Vertical anchor inside the `20 × 20 pt` tail sprite where the bubble's bottom edge sits
/// (leaving `0.5 pt` bottom anti-aliasing clearance inside the `20 pt` texture).
const TAIL_BOTTOM_Y_PT: f32 = 19.5;

/// Visual fill style distinguishing outgoing iMessage blue, SMS/MMS green, and incoming bubbles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BubbleStyle {
    IMessage,
    Sms,
    Incoming,
}

/// Primary outer corner radius of Tahoe iMessage bubbles (`18.0 pt`).
pub const BUBBLE_RADIUS_OUTER: f32 = 18.0;

/// Tightened inner-spine corner radius on consecutive clustered bubbles (`5.0 pt`).
pub const BUBBLE_RADIUS_INNER: f32 = 5.0;

/// Continuous-curvature right-facing cubic-Bezier message tail on a `20 × 20 pt` local grid.
///
/// The bubble's right wall sits at `x = 14.0` and its bottom baseline sits at `y = 19.5`.
/// The tail descends smoothly tangentially from the right wall, sweeps outward to a softly
/// rounded tip at `(19.4, 19.2)`, and curves gracefully back underneath into the bottom edge
/// with zero clipping against `[0, 20]`.
pub const TAIL_RIGHT_SVG: &str = "M 3.5 4.0 \
     L 14.0 4.0 \
     L 14.0 10.6 \
     C 14.0 14.7, 15.7 17.6, 19.3 18.9 \
     C 19.75 19.08, 19.65 19.55, 19.15 19.60 \
     C 15.5 19.85, 12.1 18.95, 9.5 16.55 \
     C 7.8 18.45, 5.4 19.5, 2.5 19.5 \
     L 2.5 13.0 \
     Z";

/// Rasterize the cubic-Bezier iMessage tail into a white + coverage RGBA8 buffer of `px × px`.
///
/// When `outgoing` is `true`, the tail faces right (bottom-right of outgoing blue bubbles).
/// When `outgoing` is `false`, the exact same Bezier curve is mirrored horizontally to face left.
pub fn rasterize_tail_rgba(px: u32, outgoing: bool) -> Vec<u8> {
    let n = px.max(8);
    let mut alpha = vec![0u8; (n * n) as usize];
    let scale = n as f32 / TAIL_SIZE_PT;
    let xform = if outgoing {
        Transform::scale(scale, scale)
    } else {
        Transform::new(-scale, 0.0, 0.0, scale, n as f32, 0.0)
    };
    Mask::new(TAIL_RIGHT_SVG)
        .size(n, n)
        .transform(Some(xform))
        .style(Fill::NonZero)
        .render_into(&mut alpha, None);

    let mut rgba = Vec::with_capacity(alpha.len() * 4);
    for a in alpha {
        rgba.extend_from_slice(&[255, 255, 255, a]);
    }
    rgba
}

/// Viewport-anchored vertical linear gradient shared across outgoing iMessage bubbles.
#[derive(Clone, Copy, Debug)]
pub struct ViewportGradient {
    pub top: Color,
    pub bottom: Color,
    pub viewport_min_y: f32,
    pub viewport_height: f32,
}

impl ViewportGradient {
    /// Sample the viewport gradient at an arbitrary vertical point coordinate `y`.
    pub fn sample_y(&self, y: f32) -> Color {
        let t = ((y - self.viewport_min_y) / self.viewport_height.max(1.0)).clamp(0.0, 1.0);
        self.top.lerp(self.bottom, t)
    }

    /// Return the exact `(top, bottom)` gradient stops for a bubble occupying `bubble`.
    pub fn bubble_stops(&self, bubble: Rect) -> (Color, Color) {
        (self.sample_y(bubble.min.y), self.sample_y(bubble.max.y))
    }
}

/// Stateful painter for clustered iMessage bubbles, curved Bezier tails, typing bubbles, and jumbo emoji.
#[derive(Default)]
pub struct BubblePainter {
    cached_ppp_x100: u32,
    tail_out: Option<ImageId>,
    tail_in: Option<ImageId>,
}

impl BubblePainter {
    /// Create a new [`BubblePainter`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the outgoing blue [`ViewportGradient`] for the visible timeline viewport.
    pub fn viewport_blue_gradient(tokens: &ThemeTokens, viewport: Rect) -> ViewportGradient {
        ViewportGradient {
            top: tokens.imessage_grad_top,
            bottom: tokens.imessage_grad_bottom,
            viewport_min_y: viewport.min.y,
            viewport_height: viewport.height().max(1.0),
        }
    }

    /// Build the outgoing SMS/MMS green [`ViewportGradient`] for the visible timeline viewport.
    pub fn viewport_green_gradient(tokens: &ThemeTokens, viewport: Rect) -> ViewportGradient {
        ViewportGradient {
            top: tokens.sms_green_grad_top,
            bottom: tokens.sms_green_grad_bottom,
            viewport_min_y: viewport.min.y,
            viewport_height: viewport.height().max(1.0),
        }
    }

    /// Ensure the HiDPI `zeno` Bezier tail GPU sprites match the current `pixels_per_point`.
    fn ensure_tail_sprites(&mut self, ui: &mut Ui) -> (ImageId, ImageId) {
        let ppp = ui.ctx.pixels_per_point.clamp(0.5, 4.0);
        let ppp_x100 = (ppp * 100.0).round() as u32;
        if self.cached_ppp_x100 == ppp_x100
            && let (Some(out_id), Some(in_id)) = (self.tail_out, self.tail_in)
        {
            return (out_id, in_id);
        }

        if let Some(old) = self.tail_out.take() {
            ui.ctx.remove_image(old);
        }
        if let Some(old) = self.tail_in.take() {
            ui.ctx.remove_image(old);
        }

        let px = (TAIL_SIZE_PT * ppp).round().max(16.0) as u32;
        let out_rgba = rasterize_tail_rgba(px, true);
        let in_rgba = rasterize_tail_rgba(px, false);
        let out_id = ui.ctx.add_image(px, px, out_rgba);
        let in_id = ui.ctx.add_image(px, px, in_rgba);
        self.cached_ppp_x100 = ppp_x100;
        self.tail_out = Some(out_id);
        self.tail_in = Some(in_id);
        (out_id, in_id)
    }

    /// Paint an outgoing or incoming curved tail sprite aligned cleanly to the bottom-outer corner of `bubble_rect`.
    fn paint_tail(&mut self, ui: &mut Ui, bubble_rect: Rect, is_from_me: bool, tint: Color) {
        let (tail_out, tail_in) = self.ensure_tail_sprites(ui);
        let (tail_id, tail_origin) = if is_from_me {
            (
                tail_out,
                vec2(
                    bubble_rect.max.x - TAIL_EDGE_X_PT,
                    bubble_rect.max.y - TAIL_BOTTOM_Y_PT,
                ),
            )
        } else {
            (
                tail_in,
                vec2(
                    bubble_rect.min.x - (TAIL_SIZE_PT - TAIL_EDGE_X_PT),
                    bubble_rect.max.y - TAIL_BOTTOM_Y_PT,
                ),
            )
        };
        let tail_rect = Rect::from_min_size(tail_origin, vec2(TAIL_SIZE_PT, TAIL_SIZE_PT));
        ui.painter()
            .image(tail_rect, 0.0, tail_id, rect(0.0, 0.0, 1.0, 1.0), tint);
    }

    /// Paint an asymmetric inner-spine corner patch sampled from the exact same fill/gradient.
    #[allow(clippy::too_many_arguments)]
    fn paint_inner_corner_patch(
        ui: &mut Ui,
        bubble_rect: Rect,
        right_edge: bool,
        bottom_edge: bool,
        style: BubbleStyle,
        hovered: bool,
        inner_radius: f32,
        incoming_fill: Color,
        gradient: &ViewportGradient,
    ) {
        let is_from_me = !matches!(style, BubbleStyle::Incoming);
        let pw = (bubble_rect.width() * 0.5).min(25.0);
        let ph = (bubble_rect.height() * 0.5).min(25.0);
        if pw < 4.0 || ph < 4.0 {
            return;
        }
        let min_x = if right_edge {
            bubble_rect.max.x - pw
        } else {
            bubble_rect.min.x
        };
        let min_y = if bottom_edge {
            bubble_rect.max.y - ph
        } else {
            bubble_rect.min.y
        };
        let patch = Rect::from_min_size(vec2(min_x, min_y), vec2(pw, ph));
        if is_from_me {
            let (mut top, mut bot) = gradient.bubble_stops(patch);
            if hovered {
                let (target, amount) = if matches!(style, BubbleStyle::Sms) {
                    (Color::BLACK, 0.06)
                } else {
                    (Color::WHITE, 0.055)
                };
                top = top.lerp(target, amount);
                bot = bot.lerp(target, amount);
            }
            ui.painter().gradient(
                patch,
                Corner::Radius(inner_radius),
                top,
                bot,
                vec2(0.0, 1.0),
            );
        } else {
            ui.painter()
                .fill(patch, Corner::Radius(inner_radius), incoming_fill);
        }
    }

    /// Paint an asymmetric outer contour fill used to draw a seamless 1px outline around
    /// clustered flat incoming bubbles without any interior corner seams.
    fn paint_solid_clustered_contour(
        ui: &mut Ui,
        rect: Rect,
        outer_radius: f32,
        inner_radius: f32,
        is_from_me: bool,
        tight_top: bool,
        tight_bottom: bool,
        color: Color,
    ) {
        ui.painter().fill(rect, Corner::Radius(outer_radius), color);
        let pw = (rect.width() * 0.5).min(25.0);
        let ph = (rect.height() * 0.5).min(25.0);
        if pw < 4.0 || ph < 4.0 {
            return;
        }
        let min_x = if is_from_me { rect.max.x - pw } else { rect.min.x };
        if tight_top {
            let patch = Rect::from_min_size(vec2(min_x, rect.min.y), vec2(pw, ph));
            ui.painter().fill(patch, Corner::Radius(inner_radius), color);
        }
        if tight_bottom {
            let patch = Rect::from_min_size(vec2(min_x, rect.max.y - ph), vec2(pw, ph));
            ui.painter().fill(patch, Corner::Radius(inner_radius), color);
        }
    }

    /// Paint a single outgoing or incoming bubble using the default iMessage blue / incoming gray style.
    #[allow(clippy::too_many_arguments)]
    pub fn paint_bubble(
        &mut self,
        ui: &mut Ui,
        bubble_rect: Rect,
        is_from_me: bool,
        cluster: ClusterPos,
        hovered: bool,
        tokens: &ThemeTokens,
        gradient: &ViewportGradient,
    ) {
        let style = if is_from_me {
            BubbleStyle::IMessage
        } else {
            BubbleStyle::Incoming
        };
        self.paint_bubble_styled(ui, bubble_rect, style, cluster, hovered, tokens, gradient);
    }

    /// Paint a single bubble with explicit [`BubbleStyle`] (iMessage blue, SMS green, or incoming),
    /// asymmetric cluster radii, theme-driven corner geometry, and optional Bezier tail.
    #[allow(clippy::too_many_arguments)]
    pub fn paint_bubble_styled(
        &mut self,
        ui: &mut Ui,
        bubble_rect: Rect,
        style: BubbleStyle,
        cluster: ClusterPos,
        hovered: bool,
        tokens: &ThemeTokens,
        gradient: &ViewportGradient,
    ) {
        let is_from_me = !matches!(style, BubbleStyle::Incoming);
        let has_tail = tokens.bubble_has_tail && matches!(cluster, ClusterPos::Solo | ClusterPos::Last);
        let tight_top = matches!(cluster, ClusterPos::Middle | ClusterPos::Last);
        let tight_bottom = matches!(cluster, ClusterPos::First | ClusterPos::Middle);
        let outer_r = tokens.bubble_radius_outer;
        let inner_r = tokens.bubble_radius_inner;

        let active_gradient = match style {
            BubbleStyle::Sms => ViewportGradient {
                top: tokens.sms_green_grad_top,
                bottom: tokens.sms_green_grad_bottom,
                viewport_min_y: gradient.viewport_min_y,
                viewport_height: gradient.viewport_height,
            },
            BubbleStyle::IMessage | BubbleStyle::Incoming => *gradient,
        };

        let incoming_fill = if hovered {
            tokens.incoming_bubble_hover
        } else {
            tokens.incoming_bubble_fill
        };

        let opaque_fill = ui.opacity >= 0.99;

        // Paint the Bezier tail underneath the primary body so the interior overlap is covered
        // cleanly by the bubble's exact gradient squircle (zero seam or double-alpha edge).
        if has_tail && opaque_fill {
            let tail_tint = if is_from_me {
                let c = active_gradient.sample_y(bubble_rect.max.y - 5.0);
                if hovered {
                    if matches!(style, BubbleStyle::Sms) {
                        c.lerp(Color::BLACK, 0.06)
                    } else {
                        c.lerp(Color::WHITE, 0.055)
                    }
                } else {
                    c
                }
            } else {
                incoming_fill
            };
            self.paint_tail(ui, bubble_rect, is_from_me, tail_tint);
        }

        // In Native Flat mode, render a crisp 1px outer contour behind incoming bubbles so they
        // stay cleanly delineated on light and dark flat backgrounds with zero corner seams.
        if !is_from_me && tokens.incoming_bubble_stroke.a > 0.005 && opaque_fill {
            Self::paint_solid_clustered_contour(
                ui,
                bubble_rect.expand(0.75),
                outer_r + 0.75,
                inner_r + 0.75,
                false,
                tight_top,
                tight_bottom,
                tokens.incoming_bubble_stroke,
            );
        }

        // Paint primary rounded bubble body.
        if is_from_me {
            let (mut top, mut bot) = active_gradient.bubble_stops(bubble_rect);
            if hovered {
                let (target, amount) = if matches!(style, BubbleStyle::Sms) {
                    (Color::BLACK, 0.06)
                } else {
                    (Color::WHITE, 0.055)
                };
                top = top.lerp(target, amount);
                bot = bot.lerp(target, amount);
            }
            ui.painter().gradient(
                bubble_rect,
                Corner::Radius(outer_r),
                top,
                bot,
                vec2(0.0, 1.0),
            );
        } else {
            ui.painter()
                .fill(bubble_rect, Corner::Radius(outer_r), incoming_fill);
            if tokens.incoming_bubble_stroke.a > 0.005 && !opaque_fill {
                ui.painter().stroke(
                    bubble_rect,
                    Corner::Radius(outer_r),
                    0.75,
                    tokens.incoming_bubble_stroke,
                );
            }
        }

        // Patch clustered spine corners using the exact same vertical gradient function.
        // Skip overlapping corner patches on translucent bubbles (e.g. expanded edit history)
        // so alpha-over-alpha compositing never creates a darker rectangular seam.
        if opaque_fill && tight_top {
            Self::paint_inner_corner_patch(
                ui,
                bubble_rect,
                is_from_me,
                false,
                style,
                hovered,
                inner_r,
                incoming_fill,
                &active_gradient,
            );
        }
        if opaque_fill && tight_bottom {
            Self::paint_inner_corner_patch(
                ui,
                bubble_rect,
                is_from_me,
                true,
                style,
                hovered,
                inner_r,
                incoming_fill,
                &active_gradient,
            );
        }
    }

    /// Paint an animated 3-dot incoming typing indicator bubble (with curved tail in Tahoe Glass
    /// or crisp flat bordered pill in Native Flat).
    pub fn paint_typing_bubble(
        &mut self,
        ui: &mut Ui,
        bubble_rect: Rect,
        time_s: f64,
        tokens: &ThemeTokens,
    ) {
        let reduce_motion = ui.ctx.theme.reduce_motion;
        let animate = !reduce_motion && ui.ctx.input.focused && bubble_rect.intersects(&ui.clip);
        let t = if animate { time_s as f32 } else { 0.0 };
        let pulse = if !animate {
            1.0
        } else {
            1.0 + 0.014 * (t * 3.1).sin()
        };
        let animated_rect = bubble_rect.scale_from_center(pulse, pulse);
        let radius = tokens.bubble_radius_outer.min(17.0);

        if tokens.bubble_has_tail {
            self.paint_tail(ui, animated_rect, false, tokens.incoming_bubble_fill);
        }
        if tokens.incoming_bubble_stroke.a > 0.005 {
            ui.painter().fill(
                animated_rect.expand(0.75),
                Corner::Radius(radius + 0.75),
                tokens.incoming_bubble_stroke,
            );
        }
        ui.painter().fill(
            animated_rect,
            Corner::Radius(radius),
            tokens.incoming_bubble_fill,
        );

        let cy = animated_rect.center().y;
        let cx = animated_rect.center().x;
        for i in 0..3 {
            let offset_x = (i as f32 - 1.0) * 11.5;
            let wave = if !animate {
                0.55
            } else {
                ((t * 5.2 - i as f32 * 0.85).sin()).max(0.0)
            };
            let dot_diam = 7.2 + 0.9 * wave;
            let dot = Rect::from_center_size(
                vec2(cx + offset_x, cy - 3.4 * wave),
                vec2(dot_diam, dot_diam),
            );
            let alpha = 0.36 + 0.64 * wave;
            ui.painter()
                .fill(dot, Corner::Capsule, tokens.incoming_text_secondary.alpha(alpha));
        }

        // Pace typing dots at ~30fps ONLY while visible and focused (0 Hz when offscreen or unfocused).
        if animate {
            ui.ctx
                .request_repaint_after(std::time::Duration::from_millis(33));
        }
    }

    /// Paint borderless jumbo emoji (`1..=3` emoji at `38 pt`, `4..=5` emoji at `26 pt`).
    pub fn paint_jumbo_emoji(
        &mut self,
        ui: &mut Ui,
        bubble_rect: Rect,
        emoji: &str,
        count: usize,
        is_from_me: bool,
    ) {
        let size = if count <= 3 { 38.0 } else { 26.0 };
        let layout = ui.layout_text(emoji, &TextStyle::new(size));
        let y = bubble_rect.center().y - layout.size.y * 0.5;
        let x = if is_from_me {
            (bubble_rect.max.x - layout.size.x).max(bubble_rect.min.x)
        } else {
            bubble_rect.min.x
        };
        ui.painter().text(vec2(x, y), &layout, Color::WHITE);
    }
}

/// Deterministic monogram & photo avatar painter for 1:1 contacts and group collages.
pub struct AvatarPainter;

impl AvatarPainter {
    /// Deterministic contact monogram vertical gradient from Apple's 7-palette set.
    pub fn monogram_gradient(seed_key: &str) -> (Color, Color) {
        const PALETTE: [(u32, u32); 7] = [
            (0x8E8E93, 0x636366), // Slate Gray
            (0x5AC8FA, 0x007AFF), // Ocean Blue
            (0x4CD964, 0x28CD41), // Emerald
            (0x7D7AFF, 0x5856D6), // Indigo
            (0xFFB340, 0xFF9500), // Coral Orange
            (0xFF6482, 0xFF2D55), // Rose Pink
            (0xDA8FFF, 0xAF52DE), // Violet
        ];
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in seed_key.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let (top, bot) = PALETTE[(h as usize) % PALETTE.len()];
        (Color::hex(top), Color::hex(bot))
    }

    /// Write 1–2 uppercase monogram initials into a stack buffer with zero heap allocation.
    fn write_initials<'a>(display_name: &str, buf: &'a mut [u8; 16]) -> &'a str {
        let mut len = 0usize;
        let mut count = 0usize;
        for part in display_name.split_whitespace() {
            if let Some(ch) = part.chars().find(|c| c.is_alphabetic()) {
                for up in ch.to_uppercase() {
                    let needed = up.len_utf8();
                    if count >= 2 || len + needed > buf.len() {
                        break;
                    }
                    up.encode_utf8(&mut buf[len..]);
                    len += needed;
                    count += 1;
                }
                if count >= 2 {
                    break;
                }
            }
        }
        if len == 0 {
            "#"
        } else {
            std::str::from_utf8(&buf[..len]).unwrap_or("#")
        }
    }

    /// Extract 1–2 uppercase monogram initials from a contact display name.
    pub fn initials(display_name: &str) -> String {
        let mut buf = [0u8; 16];
        Self::write_initials(display_name, &mut buf).to_owned()
    }

    /// Paint a circular contact avatar (uploaded photo or deterministic monogram gradient)
    /// with a crisp `1.0 pt` specular rim.
    pub fn paint_avatar(
        ui: &mut Ui,
        avatar_rect: Rect,
        display_name: &str,
        handle_uri: &str,
        photo: Option<ImageId>,
        tokens: &ThemeTokens,
    ) {
        let rim = if tokens.dark {
            Color::white(0.20)
        } else {
            Color::black(0.08)
        };
        if let Some(img) = photo {
            ui.painter().image(
                avatar_rect,
                Corner::Capsule,
                img,
                rect(0.0, 0.0, 1.0, 1.0),
                Color::WHITE,
            );
            ui.painter()
                .stroke(avatar_rect.shrink(0.5), Corner::Capsule, 1.0, rim);
            return;
        }
        let (top, bot) = Self::monogram_gradient(handle_uri);
        ui.painter()
            .gradient(avatar_rect, Corner::Capsule, top, bot, vec2(0.0, 1.0));
        ui.painter().stroke(
            avatar_rect.shrink(0.5),
            Corner::Capsule,
            1.0,
            Color::white(if tokens.dark { 0.22 } else { 0.30 }),
        );

        let mut buf = [0u8; 16];
        let text = Self::write_initials(display_name, &mut buf);
        if text == "#" {
            let icon_sz = (avatar_rect.height() * 0.48).clamp(11.0, 28.0);
            ui.painter()
                .icon(avatar_rect.center(), icon_sz, Icon::Phone, Color::WHITE);
        } else {
            let font_size = (avatar_rect.height() * 0.40).clamp(9.0, 28.0);
            let layout = ui.layout_text(text, &TextStyle::new(font_size).weight(Weight::Semibold));
            ui.painter()
                .text_centered(avatar_rect, &layout, Color::WHITE, 1.0);
        }
    }

    fn paint_collage_member_ref(
        ui: &mut Ui,
        slot: Rect,
        member: (&str, &str, Option<ImageId>),
        cutout_px: f32,
        tokens: &ThemeTokens,
    ) {
        if cutout_px > 0.0 {
            ui.painter().fill(
                slot.expand(cutout_px),
                Corner::Capsule,
                tokens.canvas_backdrop,
            );
        }
        Self::paint_avatar(ui, slot, member.0, member.1, member.2, tokens);
    }

    /// Paint an overlapped 2-member, 3-circle cluster, or 2×2 group avatar collage from borrowed
    /// `(display_name, handle_uri, photo)` entries without heap allocation.
    pub fn paint_group_collage_refs(
        ui: &mut Ui,
        collage_rect: Rect,
        members: &[(&str, &str, Option<ImageId>)],
        tokens: &ThemeTokens,
    ) {
        match members.len() {
            0 => Self::paint_avatar(ui, collage_rect, "G", "group", None, tokens),
            1 => {
                let (name, uri, img) = members[0];
                Self::paint_avatar(ui, collage_rect, name, uri, img, tokens);
            }
            2 => {
                let d = collage_rect.width().min(collage_rect.height());
                let sub = d * 0.62;
                let first = Rect::from_min_size(collage_rect.min, vec2(sub, sub));
                let second = Rect::from_min_size(collage_rect.max - vec2(sub, sub), vec2(sub, sub));
                Self::paint_collage_member_ref(ui, first, members[0], 0.0, tokens);
                Self::paint_collage_member_ref(ui, second, members[1], 1.8, tokens);
            }
            3 => {
                let d = collage_rect.width().min(collage_rect.height());
                let top_d = d * 0.54;
                let bot_d = d * 0.48;
                let top = Rect::from_center_size(
                    vec2(collage_rect.center().x, collage_rect.min.y + top_d * 0.52),
                    vec2(top_d, top_d),
                );
                let bl = Rect::from_min_size(
                    vec2(collage_rect.min.x + d * 0.02, collage_rect.max.y - bot_d),
                    vec2(bot_d, bot_d),
                );
                let br = Rect::from_min_size(
                    vec2(collage_rect.max.x - bot_d - d * 0.02, collage_rect.max.y - bot_d),
                    vec2(bot_d, bot_d),
                );
                Self::paint_collage_member_ref(ui, bl, members[1], 0.0, tokens);
                Self::paint_collage_member_ref(ui, br, members[2], 1.5, tokens);
                Self::paint_collage_member_ref(ui, top, members[0], 1.6, tokens);
            }
            _ => {
                let d = collage_rect.width().min(collage_rect.height());
                let sub = d * 0.49;
                let inset = d * 0.01;
                let tl = Rect::from_min_size(collage_rect.min + vec2(inset, inset), vec2(sub, sub));
                let tr = Rect::from_min_size(
                    vec2(collage_rect.max.x - sub - inset, collage_rect.min.y + inset),
                    vec2(sub, sub),
                );
                let bl = Rect::from_min_size(
                    vec2(collage_rect.min.x + inset, collage_rect.max.y - sub - inset),
                    vec2(sub, sub),
                );
                let br = Rect::from_min_size(
                    collage_rect.max - vec2(sub + inset, sub + inset),
                    vec2(sub, sub),
                );
                Self::paint_collage_member_ref(ui, tl, members[0], 0.0, tokens);
                Self::paint_collage_member_ref(ui, tr, members[1], 1.3, tokens);
                Self::paint_collage_member_ref(ui, bl, members[2], 1.3, tokens);
                Self::paint_collage_member_ref(ui, br, members[3], 1.3, tokens);
            }
        }
    }

    /// Paint an overlapped 2-member, 3-circle cluster, or 2×2 group avatar collage inside `rect`.
    pub fn paint_group_collage(
        ui: &mut Ui,
        collage_rect: Rect,
        members: &[(String, String, Option<ImageId>)],
        tokens: &ThemeTokens,
    ) {
        let mut stack: [(&str, &str, Option<ImageId>); 4] = [("", "", None); 4];
        let count = members.len().min(4);
        for (dst, (name, uri, img)) in stack.iter_mut().zip(members.iter().take(count)) {
            *dst = (name.as_str(), uri.as_str(), *img);
        }
        Self::paint_group_collage_refs(ui, collage_rect, &stack[..count], tokens);
    }
}
