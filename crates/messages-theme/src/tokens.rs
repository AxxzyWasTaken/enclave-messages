//! macOS 26 Tahoe Liquid Glass color tokens and material presets.

use messages_types::{GlassPresets, QualityPreset, ThemeTokens};
use rust_glass::prelude::{Color, Material};

/// Return the complete macOS 26 Tahoe color palette for light (`dark = false`) or dark (`dark = true`) mode.
pub fn tokens(dark: bool) -> ThemeTokens {
    if !dark {
        ThemeTokens {
            dark: false,
            canvas_backdrop: Color::hex(0xF2F3F7),
            stage_ambient_top: Color::hex(0xF7F8FC),
            stage_ambient_bottom: Color::hex(0xECEEF4),
            sidebar_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.14),
            header_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.10),
            compose_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.12),
            compose_well_fill: Color::rgba(0.0, 0.0, 0.0, 0.055),
            compose_well_stroke: Color::rgba(0.0, 0.0, 0.0, 0.08),
            imessage_blue_solid: Color::hex(0x007AFF),
            imessage_grad_top: Color::hex(0x2697FF),
            imessage_grad_bottom: Color::hex(0x006EE6),
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.78),
            incoming_bubble_fill: Color::hex(0xE5E5EA),
            incoming_bubble_hover: Color::hex(0xDCDCE2),
            incoming_text_primary: Color::BLACK,
            incoming_text_secondary: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.62),
            text_tertiary: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.36),
            unread_dot: Color::hex(0x007AFF),
            sidebar_row_selected: Color::hex(0x007AFF).alpha(0.90),
            sidebar_row_hover: Color::rgba(0.0, 0.0, 0.0, 0.055),
            reply_quote_out_bg: Color::rgba(0.0, 122.0 / 255.0, 1.0, 0.12),
            reply_quote_in_bg: Color::rgba(0.0, 0.0, 0.0, 0.045),
            reply_thread_line: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.24),
            tapback_badge_mine_bg: Color::hex(0x007AFF),
            tapback_badge_peer_bg: Color::hex(0xF4F4F8),
            tapback_heart_accent: Color::hex(0xFF2D55),
            pq3_verified_pill_bg: Color::rgba(52.0 / 255.0, 199.0 / 255.0, 89.0 / 255.0, 0.14),
            pq3_verified_pill_fg: Color::hex(0x248A3D),
            status_warning: Color::hex(0xFF9500),
            destructive_red: Color::hex(0xFF3B30),
            edited_link: Color::hex(0x007AFF),
            unsent_ghost_border: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.22),
            selection_highlight: Color::rgba(0.0, 122.0 / 255.0, 1.0, 0.26),
        }
    } else {
        ThemeTokens {
            dark: true,
            canvas_backdrop: Color::hex(0x0D0E11),
            stage_ambient_top: Color::hex(0x121318),
            stage_ambient_bottom: Color::hex(0x0B0C0F),
            sidebar_glass_tint: Color::rgba(24.0 / 255.0, 25.0 / 255.0, 30.0 / 255.0, 0.28),
            header_glass_tint: Color::rgba(28.0 / 255.0, 29.0 / 255.0, 34.0 / 255.0, 0.22),
            compose_glass_tint: Color::rgba(28.0 / 255.0, 29.0 / 255.0, 34.0 / 255.0, 0.24),
            compose_well_fill: Color::rgba(1.0, 1.0, 1.0, 0.095),
            compose_well_stroke: Color::rgba(1.0, 1.0, 1.0, 0.13),
            imessage_blue_solid: Color::hex(0x0A84FF),
            imessage_grad_top: Color::hex(0x2E9BFF),
            imessage_grad_bottom: Color::hex(0x006DF0),
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.80),
            incoming_bubble_fill: Color::hex(0x262629),
            incoming_bubble_hover: Color::hex(0x2E2E32),
            incoming_text_primary: Color::hex(0xF5F5F7),
            incoming_text_secondary: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.60),
            text_tertiary: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.36),
            unread_dot: Color::hex(0x0A84FF),
            sidebar_row_selected: Color::hex(0x0A84FF).alpha(0.86),
            sidebar_row_hover: Color::rgba(1.0, 1.0, 1.0, 0.08),
            reply_quote_out_bg: Color::rgba(10.0 / 255.0, 132.0 / 255.0, 1.0, 0.18),
            reply_quote_in_bg: Color::rgba(1.0, 1.0, 1.0, 0.07),
            reply_thread_line: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.24),
            tapback_badge_mine_bg: Color::hex(0x0A84FF),
            tapback_badge_peer_bg: Color::hex(0x343438),
            tapback_heart_accent: Color::hex(0xFF375F),
            pq3_verified_pill_bg: Color::rgba(48.0 / 255.0, 209.0 / 255.0, 88.0 / 255.0, 0.18),
            pq3_verified_pill_fg: Color::hex(0x30D158),
            status_warning: Color::hex(0xFF9F0A),
            destructive_red: Color::hex(0xFF453A),
            edited_link: Color::hex(0x0A84FF),
            unsent_ghost_border: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.22),
            selection_highlight: Color::rgba(10.0 / 255.0, 132.0 / 255.0, 1.0, 0.32),
        }
    }
}

/// Return tuned [`GlassPresets`] matching the requested polarity, quality tier, and frost tint (`0.0..=1.0`).
pub fn glass_presets(dark: bool, quality: QualityPreset, tint: f32) -> GlassPresets {
    let t = tokens(dark);
    let tint_scale = (0.65 + tint.clamp(0.0, 1.0)).clamp(0.5, 1.65);
    let disp_scale = match quality {
        QualityPreset::Ultra => 1.0,
        QualityPreset::Balanced => 0.85,
        QualityPreset::ReducedTransparency => 0.0,
    };

    let sidebar = Material {
        blur: 14.0,
        refraction: 26.0,
        depth: 22.0,
        dispersion: 0.08 * disp_scale,
        saturation: 1.55,
        shadow: 0.22,
        shadow_radius: 28.0,
        shadow_y: 10.0,
        tint: Some(t.sidebar_glass_tint.fade(tint_scale)),
        ..Material::THICK
    };

    let header_capsule = Material {
        blur: 9.5,
        refraction: 20.0,
        depth: 14.0,
        outer_refraction: 3.2,
        dispersion: 0.11 * disp_scale,
        saturation: 1.60,
        rim: 0.80,
        shadow: 0.16,
        shadow_radius: 18.0,
        shadow_y: 6.0,
        tint: Some(t.header_glass_tint.fade(tint_scale)),
        ..Material::REGULAR
    };

    let compose_capsule = Material {
        tint: Some(t.compose_glass_tint.fade(tint_scale)),
        ..header_capsule
    };

    let tapback_bar = Material {
        blur: 7.5,
        refraction: 23.0,
        depth: 12.0,
        dispersion: 0.16 * disp_scale,
        magnify: 1.03,
        saturation: 1.50,
        rim: 0.88,
        shadow: 0.22,
        shadow_radius: 20.0,
        shadow_y: 7.0,
        ..Material::REGULAR
    };

    let modal_sheet = Material {
        blur: 16.0,
        ..Material::THICK
    };

    GlassPresets {
        sidebar,
        header_capsule,
        compose_capsule,
        tapback_bar,
        modal_sheet,
    }
}
