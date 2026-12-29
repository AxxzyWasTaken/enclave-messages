//! Visual theme, layout geometry, and material contract types.

use rust_glass::prelude::{Color, Corner, Material};

/// User-selected appearance preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AppearanceMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Top-level visual style preset driving chrome surfaces, split geometry, and bubble shapes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum VisualStyle {
    /// macOS 26 Tahoe Liquid Glass floating chrome with curved bubble tails.
    #[default]
    TahoeGlass,
    /// Clean native Linux flat theme (KDE Breeze / Adwaita-inspired) with solid surfaces,
    /// docked split dividers, zero refraction/dispersion, and crisp tailless bubbles.
    NativeFlat,
}

impl VisualStyle {
    /// Human-readable display name for Settings UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::TahoeGlass => "Tahoe Glass",
            Self::NativeFlat => "Native Flat",
        }
    }
}

/// Rendering quality & transparency preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QualityPreset {
    Ultra,
    #[default]
    Balanced,
    ReducedTransparency,
}

/// Complete semantic color and geometry token palette for one theme polarity & visual style.
#[derive(Clone, Copy, Debug)]
pub struct ThemeTokens {
    pub dark: bool,
    pub style: VisualStyle,
    pub canvas_backdrop: Color,
    pub stage_ambient_top: Color,
    pub stage_ambient_bottom: Color,
    pub sidebar_glass_tint: Color,
    pub header_glass_tint: Color,
    pub compose_glass_tint: Color,
    pub compose_well_fill: Color,
    pub compose_well_stroke: Color,
    pub imessage_blue_solid: Color,
    pub imessage_grad_top: Color,
    pub imessage_grad_bottom: Color,
    pub sms_green_solid: Color,
    pub sms_green_grad_top: Color,
    pub sms_green_grad_bottom: Color,
    pub outgoing_text_primary: Color,
    pub outgoing_text_secondary: Color,
    pub incoming_bubble_fill: Color,
    pub incoming_bubble_hover: Color,
    pub incoming_bubble_stroke: Color,
    pub incoming_text_primary: Color,
    pub incoming_text_secondary: Color,
    pub text_tertiary: Color,
    pub unread_dot: Color,
    pub sidebar_row_selected: Color,
    pub sidebar_row_hover: Color,
    pub reply_quote_out_bg: Color,
    pub reply_quote_in_bg: Color,
    pub reply_thread_line: Color,
    pub tapback_badge_mine_bg: Color,
    pub tapback_badge_peer_bg: Color,
    pub tapback_heart_accent: Color,
    pub pq3_verified_pill_bg: Color,
    pub pq3_verified_pill_fg: Color,
    pub status_warning: Color,
    pub destructive_red: Color,
    pub edited_link: Color,
    pub unsent_ghost_border: Color,
    pub selection_highlight: Color,
    pub chrome_divider: Color,
    pub timestamp_pill_bg: Color,
    pub card_fill: Color,
    pub card_stroke: Color,
    pub elevated_scrim: Color,
    pub bubble_radius_outer: f32,
    pub bubble_radius_inner: f32,
    pub bubble_has_tail: bool,
    pub panel_radius: f32,
    pub panel_inset: f32,
    pub stage_gap: f32,
    pub header_radius: f32,
    pub header_margin: f32,
    pub composer_radius: f32,
    pub composer_margin: f32,
    pub modal_radius: f32,
    pub card_radius: f32,
    pub row_radius: f32,
    pub pill_radius: f32,
}

impl ThemeTokens {
    /// Returns `true` when the active visual style is the non-glass Native Flat preset.
    #[inline]
    pub const fn is_flat(&self) -> bool {
        matches!(self.style, VisualStyle::NativeFlat)
    }

    /// Corner rounding for pill controls (capsule in Tahoe Glass, crisp radius in Native Flat).
    #[inline]
    pub const fn pill_corner(&self) -> Corner {
        if self.is_flat() {
            Corner::Radius(self.pill_radius)
        } else {
            Corner::Capsule
        }
    }

    /// Corner rounding for the conversation header bar (`expanded` when in-chat search is open).
    #[inline]
    pub const fn header_corner(&self, expanded: bool) -> Corner {
        if self.is_flat() {
            Corner::Radius(self.header_radius)
        } else if expanded {
            Corner::Radius(26.0)
        } else {
            Corner::Capsule
        }
    }

    /// Corner rounding for the sidebar container.
    #[inline]
    pub const fn panel_corner(&self) -> Corner {
        Corner::Radius(self.panel_radius)
    }

    /// Corner rounding for the composer bar/capsule.
    #[inline]
    pub const fn composer_corner(&self) -> Corner {
        Corner::Radius(self.composer_radius)
    }

    /// Corner rounding for modal dialogs and sheets.
    #[inline]
    pub const fn modal_corner(&self) -> Corner {
        Corner::Radius(self.modal_radius)
    }

    /// Corner rounding for inset cards and media previews.
    #[inline]
    pub const fn card_corner(&self) -> Corner {
        Corner::Radius(self.card_radius)
    }

    /// Corner rounding for sidebar conversation rows and list hover fills.
    #[inline]
    pub const fn row_corner(&self) -> Corner {
        Corner::Radius(self.row_radius)
    }
}

/// Pre-tuned `rust-glass` [`Material`] recipes for all chrome and overlay surfaces.
#[derive(Clone, Copy, Debug)]
pub struct GlassPresets {
    pub sidebar: Material,
    pub header_capsule: Material,
    pub compose_capsule: Material,
    pub tapback_bar: Material,
    pub modal_sheet: Material,
}
