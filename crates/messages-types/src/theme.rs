//! Visual theme and Liquid Glass material contract types.

use rust_glass::prelude::{Color, Material};

/// User-selected appearance preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AppearanceMode {
    #[default]
    Auto,
    Light,
    Dark,
}

/// Rendering quality & transparency preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum QualityPreset {
    Ultra,
    #[default]
    Balanced,
    ReducedTransparency,
}

/// Complete macOS 26 Tahoe Liquid Glass Messages color palette for one theme polarity.
#[derive(Clone, Copy, Debug)]
pub struct ThemeTokens {
    pub dark: bool,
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
    pub outgoing_text_primary: Color,
    pub outgoing_text_secondary: Color,
    pub incoming_bubble_fill: Color,
    pub incoming_bubble_hover: Color,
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
}

/// Pre-tuned `rust-glass` [`Material`] recipes for all floating chrome surfaces.
#[derive(Clone, Copy, Debug)]
pub struct GlassPresets {
    pub sidebar: Material,
    pub header_capsule: Material,
    pub compose_capsule: Material,
    pub tapback_bar: Material,
    pub modal_sheet: Material,
}
