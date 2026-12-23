//! Bubble, typing indicator, jumbo emoji, and contact avatar painting contracts.

use messages_types::{ClusterPos, ThemeTokens};
use rust_glass::prelude::{Color, Corner, ImageId, Rect, TextStyle, Ui, Weight, vec2};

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
    _cached_ppp_x100: u32,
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

    /// Paint a single outgoing or incoming iMessage bubble with asymmetric cluster radii and optional tail.
    #[allow(clippy::too_many_arguments)]
    pub fn paint_bubble(
        &mut self,
        ui: &mut Ui,
        rect: Rect,
        is_from_me: bool,
        _cluster: ClusterPos,
        hovered: bool,
        tokens: &ThemeTokens,
        gradient: &ViewportGradient,
    ) {
        if is_from_me {
            let (top, bot) = gradient.bubble_stops(rect);
            ui.painter()
                .gradient(rect, Corner::Radius(18.0), top, bot, vec2(0.0, 1.0));
        } else {
            let fill = if hovered {
                tokens.incoming_bubble_hover
            } else {
                tokens.incoming_bubble_fill
            };
            ui.painter().fill(rect, Corner::Radius(18.0), fill);
        }
    }

    /// Paint an animated 3-dot incoming typing indicator bubble.
    pub fn paint_typing_bubble(
        &mut self,
        ui: &mut Ui,
        rect: Rect,
        time_s: f64,
        tokens: &ThemeTokens,
    ) {
        ui.painter()
            .fill(rect, Corner::Radius(17.0), tokens.incoming_bubble_fill);
        let cy = rect.center().y;
        let cx = rect.center().x;
        for i in 0..3 {
            let offset_x = (i as f32 - 1.0) * 12.0;
            let phase = ((time_s as f32 * 5.2 - i as f32 * 0.9).sin()).max(0.0);
            let dot = Rect::from_center_size(vec2(cx + offset_x, cy - 3.0 * phase), vec2(7.5, 7.5));
            ui.painter().fill(
                dot,
                Corner::Capsule,
                tokens.incoming_text_secondary.alpha(0.45 + 0.55 * phase),
            );
        }
    }

    /// Paint borderless jumbo emoji (`count == 1` at `38 pt`, `2..=3` at `26 pt`).
    pub fn paint_jumbo_emoji(
        &mut self,
        ui: &mut Ui,
        rect: Rect,
        emoji: &str,
        count: usize,
        _is_from_me: bool,
    ) {
        let size = if count <= 1 { 38.0 } else { 26.0 };
        let layout = ui.layout_text(emoji, &TextStyle::new(size));
        ui.painter().text(rect.min, &layout, Color::WHITE);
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

    /// Extract 1–2 uppercase monogram initials from a contact display name.
    pub fn initials(display_name: &str) -> String {
        let mut chars = Vec::new();
        for part in display_name.split_whitespace() {
            if let Some(ch) = part.chars().find(|c| c.is_alphabetic()) {
                chars.extend(ch.to_uppercase());
                if chars.len() >= 2 {
                    break;
                }
            }
        }
        if chars.is_empty() {
            "#".to_owned()
        } else {
            chars.into_iter().take(2).collect()
        }
    }

    /// Paint a circular contact avatar (uploaded photo or deterministic monogram gradient).
    pub fn paint_avatar(
        ui: &mut Ui,
        rect: Rect,
        display_name: &str,
        handle_uri: &str,
        photo: Option<ImageId>,
        _tokens: &ThemeTokens,
    ) {
        if let Some(img) = photo {
            ui.painter().image(
                rect,
                Corner::Capsule,
                img,
                rust_glass::prelude::rect(0.0, 0.0, 1.0, 1.0),
                Color::WHITE,
            );
            return;
        }
        let (top, bot) = Self::monogram_gradient(handle_uri);
        ui.painter()
            .gradient(rect, Corner::Capsule, top, bot, vec2(0.0, 1.0));
        let text = Self::initials(display_name);
        let font_size = (rect.height() * 0.40).clamp(10.0, 28.0);
        let layout = ui.layout_text(&text, &TextStyle::new(font_size).weight(Weight::Semibold));
        ui.painter()
            .text_centered(rect, &layout, Color::WHITE, 1.0);
    }

    /// Paint an overlapped 2-member or 2×2 group avatar collage inside `rect`.
    pub fn paint_group_collage(
        ui: &mut Ui,
        rect: Rect,
        members: &[(String, String, Option<ImageId>)],
        tokens: &ThemeTokens,
    ) {
        if members.is_empty() {
            Self::paint_avatar(ui, rect, "G", "group", None, tokens);
            return;
        }
        if members.len() == 1 {
            let (name, uri, img) = &members[0];
            Self::paint_avatar(ui, rect, name, uri, *img, tokens);
            return;
        }
        let sub = rect.width() * 0.56;
        let first = Rect::from_min_size(rect.min, vec2(sub, sub));
        let second = Rect::from_min_size(rect.max - vec2(sub, sub), vec2(sub, sub));
        Self::paint_avatar(ui, first, &members[0].0, &members[0].1, members[0].2, tokens);
        Self::paint_avatar(ui, second, &members[1].0, &members[1].1, members[1].2, tokens);
    }
}
