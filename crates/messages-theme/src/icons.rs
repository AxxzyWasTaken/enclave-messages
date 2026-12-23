//! Messages-specific vector icons, sculpted Apple Tapback glyphs, and emoji font bootstrap.

use messages_types::{Reaction, ThemeTokens};
use rust_glass::prelude::{Color, Context, Corner, Rect, TextStyle, Ui, Vec2, Weight};

/// Custom Messages vector icon set (6 classic Apple Tapbacks + 12 Messages chrome icons).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MsgIcon {
    TapbackHeart,
    TapbackThumbUp,
    TapbackThumbDown,
    TapbackHaha,
    TapbackExclaim,
    TapbackQuestion,
    SendArrow,
    ComposeSquarePencil,
    ReplyCurve,
    ShieldCheckPq3,
    Pin,
    BellSlash,
    Paperclip,
    Sparkles,
    TextFormatAa,
    EmojiFace,
    UnsendRotate,
    PollBars,
}

/// Paint a Messages vector icon centered at `center` with nominal `size` points and `color` tint.
pub fn paint_icon(ui: &mut Ui, center: Vec2, size: f32, icon: MsgIcon, color: Color) {
    let glyph = match icon {
        MsgIcon::TapbackHeart => "♥",
        MsgIcon::TapbackThumbUp => "👍",
        MsgIcon::TapbackThumbDown => "👎",
        MsgIcon::TapbackHaha => "HA",
        MsgIcon::TapbackExclaim => "!!",
        MsgIcon::TapbackQuestion => "?",
        MsgIcon::SendArrow => "↑",
        MsgIcon::ComposeSquarePencil => "✎",
        MsgIcon::ReplyCurve => "↩",
        MsgIcon::ShieldCheckPq3 => "✓",
        MsgIcon::Pin => "P",
        MsgIcon::BellSlash => "M",
        MsgIcon::Paperclip => "+",
        MsgIcon::Sparkles => "✦",
        MsgIcon::TextFormatAa => "Aa",
        MsgIcon::EmojiFace => "☺",
        MsgIcon::UnsendRotate => "↺",
        MsgIcon::PollBars => "≡",
    };
    let rect = Rect::from_center_size(center, Vec2::splat(size));
    let layout = ui.layout_text(glyph, &TextStyle::new((size * 0.72).max(8.0)).weight(Weight::Bold));
    ui.painter().text_centered(rect, &layout, color, 1.0);
}

/// Paint a Tapback reaction glyph (classic sculpted Apple vector or custom emoji) centered at `center`.
pub fn paint_tapback_glyph(
    ui: &mut Ui,
    center: Vec2,
    size: f32,
    reaction: &Reaction,
    is_mine: bool,
    tokens: &ThemeTokens,
) {
    let fg = if is_mine {
        Color::WHITE
    } else if matches!(reaction, Reaction::Heart) {
        tokens.tapback_heart_accent
    } else {
        tokens.incoming_text_primary
    };
    match reaction {
        Reaction::Heart => paint_icon(ui, center, size, MsgIcon::TapbackHeart, fg),
        Reaction::Like => paint_icon(ui, center, size, MsgIcon::TapbackThumbUp, fg),
        Reaction::Dislike => paint_icon(ui, center, size, MsgIcon::TapbackThumbDown, fg),
        Reaction::Laugh => paint_icon(ui, center, size, MsgIcon::TapbackHaha, fg),
        Reaction::Emphasize => paint_icon(ui, center, size, MsgIcon::TapbackExclaim, fg),
        Reaction::Question => paint_icon(ui, center, size, MsgIcon::TapbackQuestion, fg),
        Reaction::Emoji(s) => {
            let rect = Rect::from_center_size(center, Vec2::splat(size));
            let layout = ui.layout_text(s, &TextStyle::new((size * 0.78).max(9.0)));
            ui.painter().text_centered(rect, &layout, Color::WHITE, 1.0);
        }
        Reaction::Sticker => {
            let rect = Rect::from_center_size(center, Vec2::splat(size * 0.7));
            ui.painter().fill(rect, Corner::Capsule, fg);
        }
    }
}

/// Startup emoji and fallback font loader for `rust-glass`'s [`Context::text`].
pub struct FontBootstrap;

impl FontBootstrap {
    /// Discover and load a color emoji font into `ctx.text` if available on the host.
    /// Returns `true` if a font file was found and registered.
    pub fn install_fonts(ctx: &mut Context) -> bool {
        let mut candidates = vec![
            std::path::PathBuf::from("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
            std::path::PathBuf::from("/usr/share/fonts/noto/NotoColorEmoji.ttf"),
            std::path::PathBuf::from("/usr/share/fonts/google-noto-emoji/NotoColorEmoji.ttf"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            let h = std::path::PathBuf::from(home);
            candidates.push(h.join(".local/share/fonts/AppleColorEmoji.ttc"));
            candidates.push(h.join(".local/share/fonts/NotoColorEmoji.ttf"));
        }
        for path in candidates {
            if let Ok(bytes) = std::fs::read(&path) {
                ctx.text.add_font(bytes);
                return true;
            }
        }
        false
    }
}
