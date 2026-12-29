//! macOS 26 Tahoe Liquid Glass and Native Flat (KDE Breeze / Adwaita-inspired) color tokens
//! and material presets.

use messages_types::theme::VisualStyle;
use messages_types::{GlassPresets, QualityPreset, ThemeTokens};
use rust_glass::prelude::{Color, Material};

/// Return the default macOS 26 Tahoe color palette for light (`dark = false`) or dark (`dark = true`) mode.
pub fn tokens(dark: bool) -> ThemeTokens {
    tokens_for(dark, VisualStyle::TahoeGlass)
}

/// Return the complete color and geometry palette for the given polarity and [`VisualStyle`].
pub fn tokens_for(dark: bool, style: VisualStyle) -> ThemeTokens {
    match style {
        VisualStyle::TahoeGlass => tahoe_tokens(dark),
        VisualStyle::NativeFlat => native_flat_tokens(dark),
    }
}

fn tahoe_tokens(dark: bool) -> ThemeTokens {
    if !dark {
        ThemeTokens {
            dark: false,
            style: VisualStyle::TahoeGlass,
            canvas_backdrop: Color::hex(0xF2F3F7),
            stage_ambient_top: Color::hex(0xF8F9FD),
            stage_ambient_bottom: Color::hex(0xECEFF6),
            sidebar_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.16),
            header_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.12),
            compose_glass_tint: Color::rgba(1.0, 1.0, 1.0, 0.14),
            compose_well_fill: Color::rgba(0.0, 0.0, 0.0, 0.052),
            compose_well_stroke: Color::rgba(0.0, 0.0, 0.0, 0.085),
            imessage_blue_solid: Color::hex(0x007AFF),
            imessage_grad_top: Color::hex(0x2898FF),
            imessage_grad_bottom: Color::hex(0x006CE6),
            sms_green_solid: Color::hex(0x187D3E),
            sms_green_grad_top: Color::hex(0x1B8443),
            sms_green_grad_bottom: Color::hex(0x146B34),
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.80),
            incoming_bubble_fill: Color::hex(0xE8E8ED),
            incoming_bubble_hover: Color::hex(0xDDDDE4),
            incoming_bubble_stroke: Color::TRANSPARENT,
            incoming_text_primary: Color::BLACK,
            incoming_text_secondary: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.62),
            text_tertiary: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.38),
            unread_dot: Color::hex(0x007AFF),
            sidebar_row_selected: Color::hex(0x007AFF).alpha(0.92),
            sidebar_row_hover: Color::rgba(0.0, 0.0, 0.0, 0.055),
            reply_quote_out_bg: Color::rgba(0.0, 122.0 / 255.0, 1.0, 0.11),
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
            chrome_divider: Color::rgba(0.0, 0.0, 0.0, 0.08),
            timestamp_pill_bg: Color::rgba(60.0 / 255.0, 60.0 / 255.0, 67.0 / 255.0, 0.065),
            card_fill: Color::rgba(0.0, 0.0, 0.0, 0.042),
            card_stroke: Color::rgba(0.0, 0.0, 0.0, 0.08),
            elevated_scrim: Color::rgba(1.0, 1.0, 1.0, 0.72),
            bubble_radius_outer: 18.0,
            bubble_radius_inner: 5.0,
            bubble_has_tail: true,
            panel_radius: 26.0,
            panel_inset: 10.0,
            stage_gap: 12.0,
            header_radius: 28.0,
            header_margin: 12.0,
            composer_radius: 26.0,
            composer_margin: 12.0,
            modal_radius: 30.0,
            card_radius: 16.0,
            row_radius: 14.0,
            pill_radius: 999.0,
        }
    } else {
        ThemeTokens {
            dark: true,
            style: VisualStyle::TahoeGlass,
            canvas_backdrop: Color::hex(0x0D0E11),
            stage_ambient_top: Color::hex(0x131419),
            stage_ambient_bottom: Color::hex(0x0B0C0F),
            sidebar_glass_tint: Color::rgba(24.0 / 255.0, 25.0 / 255.0, 30.0 / 255.0, 0.28),
            header_glass_tint: Color::rgba(28.0 / 255.0, 29.0 / 255.0, 34.0 / 255.0, 0.24),
            compose_glass_tint: Color::rgba(28.0 / 255.0, 29.0 / 255.0, 34.0 / 255.0, 0.25),
            compose_well_fill: Color::rgba(1.0, 1.0, 1.0, 0.092),
            compose_well_stroke: Color::rgba(1.0, 1.0, 1.0, 0.13),
            imessage_blue_solid: Color::hex(0x0A84FF),
            imessage_grad_top: Color::hex(0x2E9BFF),
            imessage_grad_bottom: Color::hex(0x006DF0),
            sms_green_solid: Color::hex(0x198040),
            sms_green_grad_top: Color::hex(0x1C8644),
            sms_green_grad_bottom: Color::hex(0x156E36),
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.82),
            incoming_bubble_fill: Color::hex(0x26262A),
            incoming_bubble_hover: Color::hex(0x303035),
            incoming_bubble_stroke: Color::TRANSPARENT,
            incoming_text_primary: Color::hex(0xF5F5F7),
            incoming_text_secondary: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.62),
            text_tertiary: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.38),
            unread_dot: Color::hex(0x0A84FF),
            sidebar_row_selected: Color::hex(0x0A84FF).alpha(0.88),
            sidebar_row_hover: Color::rgba(1.0, 1.0, 1.0, 0.08),
            reply_quote_out_bg: Color::rgba(10.0 / 255.0, 132.0 / 255.0, 1.0, 0.18),
            reply_quote_in_bg: Color::rgba(1.0, 1.0, 1.0, 0.07),
            reply_thread_line: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.25),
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
            chrome_divider: Color::rgba(1.0, 1.0, 1.0, 0.10),
            timestamp_pill_bg: Color::rgba(235.0 / 255.0, 235.0 / 255.0, 245.0 / 255.0, 0.075),
            card_fill: Color::rgba(1.0, 1.0, 1.0, 0.065),
            card_stroke: Color::rgba(1.0, 1.0, 1.0, 0.11),
            elevated_scrim: Color::rgba(26.0 / 255.0, 27.0 / 255.0, 32.0 / 255.0, 0.80),
            bubble_radius_outer: 18.0,
            bubble_radius_inner: 5.0,
            bubble_has_tail: true,
            panel_radius: 26.0,
            panel_inset: 10.0,
            stage_gap: 12.0,
            header_radius: 28.0,
            header_margin: 12.0,
            composer_radius: 26.0,
            composer_margin: 12.0,
            modal_radius: 30.0,
            card_radius: 16.0,
            row_radius: 14.0,
            pill_radius: 999.0,
        }
    }
}

/// Clean native Linux desktop flat palette inspired by KDE Breeze & Adwaita.
fn native_flat_tokens(dark: bool) -> ThemeTokens {
    if !dark {
        let accent = Color::hex(0x1E78C8);
        let sms_green = Color::hex(0x177A3D);
        ThemeTokens {
            dark: false,
            style: VisualStyle::NativeFlat,
            canvas_backdrop: Color::hex(0xFCFCFC),
            stage_ambient_top: Color::hex(0xFCFCFC),
            stage_ambient_bottom: Color::hex(0xFCFCFC),
            sidebar_glass_tint: Color::hex(0xEFF0F1),
            header_glass_tint: Color::hex(0xF6F7F8),
            compose_glass_tint: Color::hex(0xF6F7F8),
            compose_well_fill: Color::WHITE,
            compose_well_stroke: Color::hex(0xBDC3C7),
            imessage_blue_solid: accent,
            imessage_grad_top: accent,
            imessage_grad_bottom: accent,
            sms_green_solid: sms_green,
            sms_green_grad_top: sms_green,
            sms_green_grad_bottom: sms_green,
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.84),
            incoming_bubble_fill: Color::hex(0xEBEEF1),
            incoming_bubble_hover: Color::hex(0xE1E6EA),
            incoming_bubble_stroke: Color::hex(0xD2D8DE),
            incoming_text_primary: Color::hex(0x232629),
            incoming_text_secondary: Color::hex(0x5C646C),
            text_tertiary: Color::hex(0x596369),
            unread_dot: Color::hex(0x2980B9),
            sidebar_row_selected: Color::hex(0x2980B9),
            sidebar_row_hover: Color::rgba(41.0 / 255.0, 128.0 / 255.0, 185.0 / 255.0, 0.11),
            reply_quote_out_bg: Color::rgba(30.0 / 255.0, 120.0 / 255.0, 200.0 / 255.0, 0.10),
            reply_quote_in_bg: Color::hex(0xF3F5F7),
            reply_thread_line: Color::hex(0xBDC3C7),
            tapback_badge_mine_bg: accent,
            tapback_badge_peer_bg: Color::WHITE,
            tapback_heart_accent: Color::hex(0xDA4453),
            pq3_verified_pill_bg: Color::rgba(39.0 / 255.0, 174.0 / 255.0, 96.0 / 255.0, 0.14),
            pq3_verified_pill_fg: Color::hex(0x1E8449),
            status_warning: Color::hex(0x945700),
            destructive_red: Color::hex(0xDA4453),
            edited_link: accent,
            unsent_ghost_border: Color::hex(0xBDC3C7),
            selection_highlight: Color::rgba(41.0 / 255.0, 128.0 / 255.0, 185.0 / 255.0, 0.25),
            chrome_divider: Color::hex(0xCFD5DA),
            timestamp_pill_bg: Color::hex(0xEFF0F1),
            card_fill: Color::hex(0xF5F6F7),
            card_stroke: Color::hex(0xD5DADF),
            elevated_scrim: Color::WHITE,
            bubble_radius_outer: 8.0,
            bubble_radius_inner: 3.0,
            bubble_has_tail: false,
            panel_radius: 0.0,
            panel_inset: 0.0,
            stage_gap: 0.0,
            header_radius: 0.0,
            header_margin: 0.0,
            composer_radius: 0.0,
            composer_margin: 0.0,
            modal_radius: 10.0,
            card_radius: 8.0,
            row_radius: 6.0,
            pill_radius: 6.0,
        }
    } else {
        let accent = Color::hex(0x2980B9);
        let sms_green = Color::hex(0x1A8242);
        ThemeTokens {
            dark: true,
            style: VisualStyle::NativeFlat,
            canvas_backdrop: Color::hex(0x1B1E20),
            stage_ambient_top: Color::hex(0x1B1E20),
            stage_ambient_bottom: Color::hex(0x1B1E20),
            sidebar_glass_tint: Color::hex(0x232629),
            header_glass_tint: Color::hex(0x2A2E32),
            compose_glass_tint: Color::hex(0x2A2E32),
            compose_well_fill: Color::hex(0x1B1E20),
            compose_well_stroke: Color::hex(0x4D545C),
            imessage_blue_solid: accent,
            imessage_grad_top: accent,
            imessage_grad_bottom: accent,
            sms_green_solid: sms_green,
            sms_green_grad_top: sms_green,
            sms_green_grad_bottom: sms_green,
            outgoing_text_primary: Color::WHITE,
            outgoing_text_secondary: Color::rgba(1.0, 1.0, 1.0, 0.82),
            incoming_bubble_fill: Color::hex(0x31363B),
            incoming_bubble_hover: Color::hex(0x3A4046),
            incoming_bubble_stroke: Color::hex(0x454C54),
            incoming_text_primary: Color::hex(0xEFF0F1),
            incoming_text_secondary: Color::hex(0xA6AEB6),
            text_tertiary: Color::hex(0x7F8992),
            unread_dot: Color::hex(0x3DAEE9),
            sidebar_row_selected: Color::hex(0x2980B9),
            sidebar_row_hover: Color::rgba(61.0 / 255.0, 174.0 / 255.0, 233.0 / 255.0, 0.14),
            reply_quote_out_bg: Color::rgba(41.0 / 255.0, 128.0 / 255.0, 185.0 / 255.0, 0.22),
            reply_quote_in_bg: Color::hex(0x262A2E),
            reply_thread_line: Color::hex(0x4D545C),
            tapback_badge_mine_bg: accent,
            tapback_badge_peer_bg: Color::hex(0x31363B),
            tapback_heart_accent: Color::hex(0xF15B6C),
            pq3_verified_pill_bg: Color::rgba(39.0 / 255.0, 174.0 / 255.0, 96.0 / 255.0, 0.20),
            pq3_verified_pill_fg: Color::hex(0x2ECC71),
            status_warning: Color::hex(0xF67400),
            destructive_red: Color::hex(0xDA4453),
            edited_link: Color::hex(0x3DAEE9),
            unsent_ghost_border: Color::hex(0x4D545C),
            selection_highlight: Color::rgba(61.0 / 255.0, 174.0 / 255.0, 233.0 / 255.0, 0.30),
            chrome_divider: Color::hex(0x3C4248),
            timestamp_pill_bg: Color::hex(0x2A2E32),
            card_fill: Color::hex(0x2A2E32),
            card_stroke: Color::hex(0x3F464D),
            elevated_scrim: Color::hex(0x232629),
            bubble_radius_outer: 8.0,
            bubble_radius_inner: 3.0,
            bubble_has_tail: false,
            panel_radius: 0.0,
            panel_inset: 0.0,
            stage_gap: 0.0,
            header_radius: 0.0,
            header_margin: 0.0,
            composer_radius: 0.0,
            composer_margin: 0.0,
            modal_radius: 10.0,
            card_radius: 8.0,
            row_radius: 6.0,
            pill_radius: 6.0,
        }
    }
}

/// Solid sidebar fallback surface used when reduced transparency is enabled.
pub fn sidebar_solid_bg(dark: bool) -> Color {
    if dark {
        Color::hex(0x1C1C1E)
    } else {
        Color::hex(0xF5F5F7)
    }
}

fn scale_tint(base: Color, factor: f32) -> Color {
    base.alpha((base.a * factor).clamp(0.0, 0.96))
}

/// Return tuned [`GlassPresets`] for the default Tahoe Glass style.
pub fn glass_presets(dark: bool, quality: QualityPreset, tint: f32) -> GlassPresets {
    glass_presets_for(dark, quality, tint, VisualStyle::TahoeGlass)
}

/// Return tuned [`GlassPresets`] matching polarity, quality tier, frost tint (`0.0..=1.0`),
/// and [`VisualStyle`]. In [`VisualStyle::NativeFlat`], all refraction, dispersion, blur, and
/// optical rims are disabled in favor of crisp flat Breeze/Adwaita surfaces.
pub fn glass_presets_for(
    dark: bool,
    quality: QualityPreset,
    tint: f32,
    style: VisualStyle,
) -> GlassPresets {
    let t = tokens_for(dark, style);

    if matches!(style, VisualStyle::NativeFlat) {
        let flat_base = Material {
            refraction: 0.0,
            depth: 0.0,
            outer_refraction: 0.0,
            outer_depth: 0.0,
            pinch: 0.0,
            dispersion: 0.0,
            corner_dispersion: 0.0,
            blur: 0.0,
            magnify: 1.0,
            light_range: (0.96, 1.0),
            dark_range: (0.08, 0.14),
            saturation: 1.0,
            rim: 0.0,
            rim_width: 0.0,
            rim_base: 0.0,
            dark_edge: 0.0,
            light_spill: 0.0,
            inner_glow: 0.0,
            inner_shadow: 0.0,
            tint_follow: 0.0,
            shadow: 0.0,
            shadow_radius: 0.0,
            shadow_y: 0.0,
            ..Material::THICK
        };
        let popup_bg = if dark {
            Color::hex(0x2A2E32)
        } else {
            Color::WHITE
        };
        let modal_bg = if dark {
            Color::hex(0x232629)
        } else {
            Color::hex(0xEFF0F1)
        };
        return GlassPresets {
            sidebar: Material {
                tint: Some(t.sidebar_glass_tint),
                ..flat_base
            },
            header_capsule: Material {
                tint: Some(t.header_glass_tint),
                ..flat_base
            },
            compose_capsule: Material {
                tint: Some(t.compose_glass_tint),
                ..flat_base
            },
            tapback_bar: Material {
                shadow: if dark { 0.28 } else { 0.16 },
                shadow_radius: 12.0,
                shadow_y: 4.0,
                tint: Some(popup_bg),
                ..flat_base
            },
            modal_sheet: Material {
                shadow: if dark { 0.36 } else { 0.20 },
                shadow_radius: 18.0,
                shadow_y: 6.0,
                tint: Some(modal_bg),
                ..flat_base
            },
        };
    }

    let clamped_tint = tint.clamp(0.0, 1.0);
    // Centered around Theme::DEFAULT_GLASS_TINT (0.35 -> ~1.0x), spanning clear (0.60x) to frosted (1.75x).
    let tint_scale = (0.60 + clamped_tint * 1.15).clamp(0.55, 1.75);

    if matches!(quality, QualityPreset::ReducedTransparency) {
        let solid = sidebar_solid_bg(dark).alpha(0.95);
        let bar_solid = if dark {
            Color::hex(0x222327).alpha(0.94)
        } else {
            Color::hex(0xF8F9FC).alpha(0.94)
        };
        let popup_solid = if dark {
            Color::hex(0x2A2B30).alpha(0.96)
        } else {
            Color::hex(0xFFFFFF).alpha(0.96)
        };
        let reduced_base = Material {
            refraction: 0.0,
            depth: 1.0,
            outer_refraction: 0.0,
            outer_depth: 1.0,
            pinch: 0.0,
            dispersion: 0.0,
            corner_dispersion: 0.0,
            blur: 22.0,
            magnify: 1.0,
            light_range: (0.94, 1.0),
            dark_range: (0.10, 0.16),
            saturation: 1.0,
            rim: if dark { 0.42 } else { 0.55 },
            rim_width: 0.9,
            rim_base: 0.45,
            dark_edge: if dark { 0.28 } else { 0.18 },
            light_spill: 0.0,
            inner_glow: 0.04,
            inner_shadow: 0.0,
            tint_follow: 0.0,
            ..Material::THICK
        };
        return GlassPresets {
            sidebar: Material {
                shadow: 0.18,
                shadow_radius: 22.0,
                shadow_y: 8.0,
                tint: Some(solid),
                ..reduced_base
            },
            header_capsule: Material {
                shadow: 0.14,
                shadow_radius: 16.0,
                shadow_y: 5.0,
                tint: Some(bar_solid),
                ..reduced_base
            },
            compose_capsule: Material {
                shadow: 0.14,
                shadow_radius: 16.0,
                shadow_y: 5.0,
                tint: Some(bar_solid),
                ..reduced_base
            },
            tapback_bar: Material {
                shadow: 0.20,
                shadow_radius: 18.0,
                shadow_y: 6.0,
                tint: Some(popup_solid),
                ..reduced_base
            },
            modal_sheet: Material {
                shadow: 0.26,
                shadow_radius: 28.0,
                shadow_y: 12.0,
                tint: Some(popup_solid),
                ..reduced_base
            },
        };
    }

    let (disp_scale, refract_scale, blur_scale, sat_boost) = match quality {
        QualityPreset::Ultra => (1.0, 1.0, 1.0, 1.0),
        QualityPreset::Balanced => (0.85, 0.94, 0.96, 0.97),
        QualityPreset::ReducedTransparency => unreachable!(),
    };

    // Slightly lift dark-mode rim visibility and keep light-mode text contrast crisp over vibrant bubbles.
    let bar_light_range = (0.64, 1.0);
    let bar_dark_range = (0.07, 0.46);
    let panel_light_range = (0.70, 1.0);
    let panel_dark_range = (0.09, 0.40);
    let rim_polarity = if dark { 0.88 } else { 1.0 };

    let sidebar = Material {
        blur: 14.0 * blur_scale,
        refraction: 26.0 * refract_scale,
        depth: 22.0,
        outer_refraction: 3.6 * refract_scale,
        outer_depth: 4.5,
        dispersion: 0.08 * disp_scale,
        saturation: 1.55 * sat_boost,
        light_range: panel_light_range,
        dark_range: panel_dark_range,
        rim: 0.78 * rim_polarity,
        rim_width: 0.85,
        rim_base: 0.34,
        dark_edge: if dark { 0.24 } else { 0.18 },
        light_spill: 0.22,
        inner_glow: 0.12,
        shadow: if dark { 0.28 } else { 0.20 },
        shadow_radius: 28.0,
        shadow_y: 10.0,
        tint: Some(scale_tint(t.sidebar_glass_tint, tint_scale)),
        ..Material::THICK
    };

    let header_capsule = Material {
        blur: 9.5 * blur_scale,
        refraction: 20.0 * refract_scale,
        depth: 14.0,
        outer_refraction: 3.2 * refract_scale,
        outer_depth: 4.0,
        dispersion: 0.11 * disp_scale,
        saturation: 1.60 * sat_boost,
        light_range: bar_light_range,
        dark_range: bar_dark_range,
        rim: 0.82 * rim_polarity,
        rim_width: 0.85,
        rim_base: 0.36,
        dark_edge: if dark { 0.24 } else { 0.18 },
        light_spill: 0.20,
        inner_glow: 0.16,
        shadow: if dark { 0.22 } else { 0.15 },
        shadow_radius: 18.0,
        shadow_y: 6.0,
        tint: Some(scale_tint(t.header_glass_tint, tint_scale)),
        ..Material::REGULAR
    };

    let compose_capsule = Material {
        blur: 10.0 * blur_scale,
        tint: Some(scale_tint(t.compose_glass_tint, tint_scale)),
        ..header_capsule
    };

    let tapback_bar = Material {
        blur: 7.5 * blur_scale,
        refraction: 23.0 * refract_scale,
        depth: 12.0,
        outer_refraction: 3.4 * refract_scale,
        outer_depth: 3.8,
        dispersion: 0.16 * disp_scale,
        magnify: 1.03,
        saturation: 1.50 * sat_boost,
        light_range: (0.60, 1.0),
        dark_range: (0.06, 0.48),
        rim: 0.88 * rim_polarity,
        rim_width: 0.85,
        rim_base: 0.38,
        dark_edge: if dark { 0.24 } else { 0.20 },
        light_spill: 0.20,
        inner_glow: 0.18,
        shadow: if dark { 0.28 } else { 0.20 },
        shadow_radius: 20.0,
        shadow_y: 7.0,
        tint: None,
        ..Material::REGULAR
    };

    let modal_sheet = Material {
        blur: 16.0 * blur_scale,
        refraction: 30.0 * refract_scale,
        depth: 24.0,
        outer_refraction: 3.8 * refract_scale,
        outer_depth: 5.0,
        dispersion: 0.09 * disp_scale,
        saturation: 1.55 * sat_boost,
        light_range: panel_light_range,
        dark_range: panel_dark_range,
        rim: 0.80 * rim_polarity,
        rim_width: 0.9,
        rim_base: 0.34,
        shadow: if dark { 0.34 } else { 0.24 },
        shadow_radius: 34.0,
        shadow_y: 14.0,
        tint: Some(scale_tint(t.sidebar_glass_tint, tint_scale * 1.05)),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn relative_luminance(c: Color) -> f32 {
        fn lin(ch: f32) -> f32 {
            if ch <= 0.03928 {
                ch / 12.92
            } else {
                ((ch + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b)
    }

    fn contrast_ratio(a: Color, b: Color) -> f32 {
        let la = relative_luminance(a);
        let lb = relative_luminance(b);
        let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn sms_bubbles_and_flat_light_text_meet_wcag_aa() {
        for style in [VisualStyle::TahoeGlass, VisualStyle::NativeFlat] {
            for dark in [false, true] {
                let t = tokens_for(dark, style);
                for (name, bg) in [
                    ("sms_green_solid", t.sms_green_solid),
                    ("sms_green_grad_top", t.sms_green_grad_top),
                    ("sms_green_grad_bottom", t.sms_green_grad_bottom),
                ] {
                    let ratio = contrast_ratio(t.outgoing_text_primary, bg);
                    assert!(
                        ratio >= 4.5,
                        "{style:?} dark={dark} {name} contrast {ratio:.2}:1 < 4.5:1"
                    );
                }
            }
        }

        let flat_light = tokens_for(false, VisualStyle::NativeFlat);
        assert!(
            contrast_ratio(flat_light.status_warning, flat_light.canvas_backdrop) >= 4.5,
            "NativeFlat light status_warning must meet WCAG AA"
        );
        assert!(
            contrast_ratio(flat_light.status_warning, flat_light.sidebar_glass_tint) >= 4.5,
            "NativeFlat light status_warning on sidebar must meet WCAG AA"
        );
        assert!(
            contrast_ratio(flat_light.text_tertiary, flat_light.canvas_backdrop) >= 4.5,
            "NativeFlat light text_tertiary must meet WCAG AA"
        );
        assert!(
            contrast_ratio(flat_light.text_tertiary, flat_light.sidebar_glass_tint) >= 4.5,
            "NativeFlat light text_tertiary on sidebar must meet WCAG AA"
        );
    }
}
