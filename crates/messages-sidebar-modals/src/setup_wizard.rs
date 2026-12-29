//! 4-step guided Liquid Glass first-run setup wizard: ClearADI provisioning, Apple ID sign-in,
//! 6-digit 2FA verification, and handle selection + 1-click Apple Silicon SEP BAA registration.

use messages_theme::{MsgIcon, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, ConnectionState, GlassPresets, SetupStep, ThemeTokens, UiState,
    pretty_handle,
};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Align, Button, Color, Context, Corner, Glass, Icon, Id, Order, Rect, ScrollArea, Sense,
    TextEdit, TextStyle, Ui, Vec2, Weight, vec2,
};

use crate::helpers::{modal_card_fill, modal_card_stroke};

/// Persistent UI controller state for the 4-step Liquid Glass Setup Wizard.
#[derive(Clone, Debug, Default)]
pub struct SetupWizardState {
    /// Apple ID email entered in Step 2.
    pub email: String,
    /// Apple ID password entered in Step 2 (masked).
    pub password: String,
    /// 6-digit two-factor verification code entered in Step 3.
    pub two_fa_code: String,
    /// Selected handle index in Step 4.
    pub selected_handle_idx: usize,
    /// Optional remote BAA URL for non-SEP x86_64 hosts.
    pub baa_url: String,
    /// Optional external BAA helper command.
    pub baa_cmd: String,
    /// Whether the advanced remote BAA options section is expanded.
    pub show_advanced_baa: bool,
    /// Optional step override (useful when previewing steps or launching the wizard manually).
    pub step_override: Option<SetupStep>,
}

impl Drop for SetupWizardState {
    fn drop(&mut self) {
        self.clear_secrets();
    }
}

fn wipe_secret_buf(buf: &mut String) {
    // SAFETY: zeroing the entire allocated byte capacity before clearing preserves valid UTF-8
    // (length becomes 0 immediately) and prevents backspaced characters from lingering in spare
    // heap capacity.
    unsafe {
        let vec = buf.as_mut_vec();
        let cap = vec.capacity();
        let ptr = vec.as_mut_ptr();
        for i in 0..cap {
            std::ptr::write_volatile(ptr.add(i), 0);
        }
        vec.clear();
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl SetupWizardState {
    /// Create a fresh [`SetupWizardState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Overwrite and clear in-memory password & 2FA code buffers immediately.
    pub fn clear_secrets(&mut self) {
        wipe_secret_buf(&mut self.password);
        wipe_secret_buf(&mut self.two_fa_code);
    }

    /// Resolve the active [`SetupStep`] from `state.connection` or `self.step_override`.
    pub fn active_step(&self, state: &UiState) -> SetupStep {
        if let ConnectionState::NeedsSetup(step) = &state.connection {
            return step.clone();
        }
        if let Some(ov) = &self.step_override {
            return ov.clone();
        }
        SetupStep::WelcomeProvision
    }
}

/// Paint the centered 4-step Liquid Glass Setup Wizard in `Order::Modal`.
#[allow(clippy::too_many_arguments)]
pub fn paint_setup_wizard(
    ctx: &mut Context,
    wizard: &mut SetupWizardState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    if !state.setup_wizard_open {
        if !wizard.password.is_empty() || !wizard.two_fa_code.is_empty() {
            wizard.clear_secrets();
        }
        return;
    }

    let step = wizard.active_step(state);
    let step_idx: usize = match &step {
        SetupStep::WelcomeProvision => 0,
        SetupStep::AppleIdCredentials { .. } => 1,
        SetupStep::TwoFactorCode { .. } => 2,
        SetupStep::SelectHandleAndRegister { .. } => 3,
        SetupStep::Complete => 4,
    };

    let sep_detected = match &step {
        SetupStep::AppleIdCredentials { sep_detected, .. } => {
            *sep_detected || state.doctor.sep_available
        }
        _ => state.doctor.sep_available,
    };

    let id = Id::new("messages_setup_wizard");
    let layer = ctx.layer(id, Order::Modal);
    let preferred_card_h = match &step {
        SetupStep::SelectHandleAndRegister {
            candidate_handles,
            error,
        } if candidate_handles.len() >= 4 || error.is_some() => 580.0_f32,
        SetupStep::WelcomeProvision if wizard.show_advanced_baa => 560.0_f32,
        _ => 520.0_f32,
    };
    let card_w = 510.0_f32.min((viewport.width() - 32.0).max(320.0));
    let max_card_h = (viewport.height() - 48.0).max(380.0).min((viewport.height() - 16.0).max(320.0));
    let card_h = preferred_card_h.min(max_card_h);
    let card_rect = Rect::from_center_size(viewport.center(), vec2(card_w, card_h))
        .snap(ctx.pixels_per_point);

    let dim_resp = ctx.interact(id.with("dim"), viewport, Rect::EVERYTHING, layer, Sense::Click);
    ctx.interact(id.with("block"), card_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let modal_corner = tokens.modal_corner();
    let mut g = Glass::new(card_rect, modal_corner, glass.modal_sheet);
    let backdrop = ctx.prepare_glass(id, &mut g, false);
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.36));
        p.glass(&g);
        if tokens.is_flat() {
            p.stroke(card_rect, modal_corner, 1.0, tokens.card_stroke);
        }
    }

    state.marks.set("setup_wizard_card", card_rect);

    let can_dismiss = !matches!(state.connection, ConnectionState::NeedsSetup(_))
        || matches!(step, SetupStep::Complete);
    let mut close_now = can_dismiss && (dim_resp.clicked || ctx.input.take_key(Key::Escape));
    let mut dispatched_cmd: Option<BackendCommand> = None;

    let inner = card_rect.shrink(24.0);
    let mut ui = Ui::new(ctx, layer, id, inner);
    ui.surface = backdrop.surface();
    ui.clip = card_rect.shrink(2.0);
    ui.spacing = 12.0;

    // ---- Top Row: App Icon Badge + Title + Optional Close ----
    let top_w = ui.available_width();
    let top_r = ui.allocate(vec2(top_w, 42.0));
    let badge_r = Rect::from_min_size(top_r.min, Vec2::splat(40.0));
    ui.painter().gradient(
        badge_r,
        Corner::Radius(12.0),
        tokens.imessage_grad_top,
        tokens.imessage_grad_bottom,
        vec2(0.0, 1.0),
    );
    paint_icon(&mut ui, badge_r.center(), 20.0, MsgIcon::ShieldCheckPq3, Color::WHITE);

    let tc = ui.surface.text_color();
    let sc = ui.surface.secondary_color();
    let title_l = ui.layout_text("Enclave Setup", &TextStyle::new(19.0).weight(Weight::Bold));
    let sub_l = ui.layout_text(
        "Pure-Rust iMessage · PQ3 + Apple Silicon SEP",
        &TextStyle::new(12.0).weight(Weight::Medium),
    );
    ui.painter()
        .text(vec2(badge_r.max.x + 12.0, top_r.min.y + 1.0), &title_l, tc);
    ui.painter()
        .text(vec2(badge_r.max.x + 12.0, top_r.min.y + 24.0), &sub_l, sc);

    let close_r = Rect::from_min_size(vec2(top_r.max.x - 28.0, top_r.min.y + 4.0), Vec2::splat(28.0));
    let close_resp = ui.interact(id.with("wiz_close"), close_r, Sense::Click);
    if close_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let close_bg = ui
        .surface
        .fill_color()
        .fade(if close_resp.hovered { 1.1 } else { 0.65 });
    let close_fg = ui.surface.text_color();
    ui.painter().fill(close_r, Corner::Capsule, close_bg);
    ui.painter().icon(close_r.center(), 13.0, Icon::Close, close_fg);
    if close_resp.clicked {
        close_now = true;
    }

    // ---- 4-Step Horizontal Stepper ----
    paint_stepper(&mut ui, step_idx, tokens);

    // ---- Native Apple Silicon SEP Hardware Attestation Banner ----
    let sep_w = ui.available_width();
    let sep_r = ui.allocate(vec2(sep_w, 36.0));
    let (sep_bg, sep_fg, sep_msg) = if sep_detected {
        (
            tokens.pq3_verified_pill_bg,
            tokens.pq3_verified_pill_fg,
            "Apple Silicon SEP Hardware Attestation Detected",
        )
    } else {
        (
            tokens.status_warning.alpha(0.18),
            tokens.status_warning,
            "No Local SEP Socket — Configure Remote BAA Below",
        )
    };
    ui.painter().fill(sep_r, Corner::Capsule, sep_bg);
    ui.painter()
        .stroke(sep_r, Corner::Capsule, 1.0, sep_fg.alpha(0.32));
    paint_icon(
        &mut ui,
        vec2(sep_r.min.x + 18.0, sep_r.center().y),
        15.0,
        MsgIcon::ShieldCheckPq3,
        sep_fg,
    );
    let sl = ui.layout_text(sep_msg, &TextStyle::new(12.5).weight(Weight::Semibold));
    ui.painter().text(
        vec2(sep_r.min.x + 32.0, sep_r.center().y - sl.size.y * 0.5),
        &sl,
        sep_fg,
    );

    // ---- Step-Specific Card Body ----
    match step {
        SetupStep::WelcomeProvision => {
            ui.subheading("Step 1 · Device Provisioning (ClearADI)");
            ui.secondary(
                "Enclave provisions a native ClearADI device identity directly in Rust and uses the Apple Silicon Secure Enclave Processor (SEP) for hardware-backed 3-year APNs & IDS BAA certificates.",
            );

            if ui
                .add(Button::new(if wizard.show_advanced_baa {
                    "Hide Remote BAA Options"
                } else {
                    "Advanced: Remote BAA Override…"
                }).small().plain())
                .clicked
            {
                wizard.show_advanced_baa = !wizard.show_advanced_baa;
            }
            if wizard.show_advanced_baa {
                ui.add(
                    TextEdit::new(&mut wizard.baa_url)
                        .hint("Optional --baa-url (e.g. https://...)")
                        .width(ui.available_width()),
                );
                ui.add(
                    TextEdit::new(&mut wizard.baa_cmd)
                        .hint("Optional --baa-cmd helper path")
                        .width(ui.available_width()),
                );
            }

            ui.space(8.0);
            let prov_resp = ui.add(
                Button::new("Provision Device (ClearADI)")
                    .icon(Icon::Check)
                    .prominent()
                    .width(ui.available_width()),
            );
            if prov_resp.clicked {
                dispatched_cmd = Some(BackendCommand::SetupProvisionAdi);
            }
        }

        SetupStep::AppleIdCredentials {
            adi_ready,
            sep_detected: _,
            error,
        } => {
            ui.subheading("Step 2 · Sign In with Apple ID");
            if adi_ready {
                ui.caption("✓ ClearADI device identity provisioned and ready.");
            }
            if let Some(err) = error.as_deref() {
                paint_error_banner(&mut ui, err, tokens);
            }

            ui.label("Apple ID Email");
            ui.add(
                TextEdit::new(&mut wizard.email)
                    .hint("name@icloud.com")
                    .icon(Icon::Mail)
                    .width(ui.available_width()),
            );
            ui.label("Password");
            let pw_resp = ui.add(
                TextEdit::new(&mut wizard.password)
                    .hint("Apple ID Password")
                    .password()
                    .width(ui.available_width()),
            );

            let can_submit = !wizard.email.trim().is_empty() && !wizard.password.is_empty();
            let enter_submit = can_submit && pw_resp.focused && ui.ctx.input.take_key(Key::Enter);
            ui.space(6.0);
            let mut clicked = false;
            ui.add_enabled(can_submit, |ui| {
                clicked = ui
                    .add(
                        Button::new("Sign In with Apple ID")
                            .prominent()
                            .width(ui.available_width()),
                    )
                    .clicked;
            });
            if clicked || enter_submit {
                dispatched_cmd = Some(BackendCommand::SetupSignIn {
                    email: wizard.email.trim().to_owned(),
                    password: wizard.password.clone(),
                });
            }
        }

        SetupStep::TwoFactorCode { email, error } => {
            // Backend already owns `pending_2fa.password` for 2FA retry; wipe the UI copy immediately.
            if !wizard.password.is_empty() {
                wipe_secret_buf(&mut wizard.password);
            }
            ui.subheading("Step 3 · Two-Factor Verification");
            ui.secondary(&format!(
                "Enter the 6-digit verification code sent to your trusted Apple devices for {email}."
            ));
            if let Some(err) = error.as_deref() {
                paint_error_banner(&mut ui, err, tokens);
            }

            // Keep only up to 6 ASCII digits in two_fa_code
            wizard.two_fa_code.retain(|c| c.is_ascii_digit());
            if wizard.two_fa_code.len() > 6 {
                wizard.two_fa_code.truncate(6);
            }

            // 6 sculpted Liquid Glass digit cells (zero heap allocations — ASCII digits only).
            let box_row_w = ui.available_width();
            let box_row = ui.allocate(vec2(box_row_w, 54.0));
            let cell_w = 46.0_f32;
            let gap = 10.0_f32;
            let total_w = cell_w * 6.0 + gap * 5.0;
            let start_x = box_row.center().x - total_w * 0.5;
            let digits = wizard.two_fa_code.as_bytes();
            for i in 0..6 {
                let cr = Rect::from_min_size(
                    vec2(start_x + i as f32 * (cell_w + gap), box_row.min.y + 2.0),
                    vec2(cell_w, 50.0),
                );
                let active = i == digits.len();
                ui.painter()
                    .fill(cr, Corner::Radius(14.0), modal_card_fill(tokens));
                ui.painter().stroke(
                    cr,
                    Corner::Radius(14.0),
                    if active { 2.0 } else { 1.0 },
                    if active {
                        tokens.imessage_blue_solid
                    } else {
                        modal_card_stroke(tokens)
                    },
                );
                if let Some(&b) = digits.get(i) {
                    let buf = [b];
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        let dl =
                            ui.layout_text(s, &TextStyle::new(22.0).weight(Weight::Bold).mono());
                        let tc = ui.surface.text_color();
                        ui.painter().text_centered(cr, &dl, tc, 1.0);
                    }
                }
            }

            let code_resp = ui.add(
                TextEdit::new(&mut wizard.two_fa_code)
                    .hint("6-digit code")
                    .width(ui.available_width()),
            );
            state.marks.set("setup_wizard_2fa_input", code_resp.rect);
            let ready = wizard.two_fa_code.len() == 6;
            let enter_ok = ready && code_resp.focused && ui.ctx.input.take_key(Key::Enter);
            ui.space(4.0);
            let mut clicked = false;
            ui.add_enabled(ready, |ui| {
                clicked = ui
                    .add(
                        Button::new("Verify Code")
                            .icon(Icon::Check)
                            .prominent()
                            .width(ui.available_width()),
                    )
                    .clicked;
            });
            if clicked || enter_ok {
                dispatched_cmd = Some(BackendCommand::SetupSubmit2fa {
                    code: wizard.two_fa_code.clone(),
                });
            }
        }

        SetupStep::SelectHandleAndRegister {
            candidate_handles,
            error,
        } => {
            if !wizard.password.is_empty() || !wizard.two_fa_code.is_empty() {
                wizard.clear_secrets();
            }
            ui.subheading("Step 4 · Choose Handle & Activate SEP BAA");
            ui.secondary(
                "Select the iMessage handle to register with PQ3 ML-KEM prekeys and native SEP hardware attestation.",
            );
            if let Some(err) = error.as_deref() {
                paint_error_banner(&mut ui, err, tokens);
            }

            let handles: Vec<String> = if candidate_handles.is_empty() {
                if !wizard.email.trim().is_empty() {
                    vec![format!("mailto:{}", wizard.email.trim().to_ascii_lowercase())]
                } else {
                    vec!["mailto:me@icloud.com".to_owned()]
                }
            } else {
                candidate_handles
            };
            wizard.selected_handle_idx = wizard.selected_handle_idx.min(handles.len() - 1);

            const HANDLE_ROW_H: f32 = 40.0;
            const HANDLE_ROW_GAP: f32 = 8.0;
            // Reserve spacing + prominent Activate CTA button so it is never clipped off the
            // bottom of the modal card regardless of handle count, error banners, or viewport size.
            const ACTIVATE_BTN_RESERVE: f32 = 56.0;

            let natural_list_h = handles.len() as f32 * HANDLE_ROW_H
                + handles.len().saturating_sub(1) as f32 * HANDLE_ROW_GAP
                + 4.0;
            let initial_max_list_h = (ui.available_height() - ACTIVATE_BTN_RESERVE).max(HANDLE_ROW_H + 4.0);
            let needs_scroll = natural_list_h > initial_max_list_h;
            if needs_scroll {
                ui.caption(&format!(
                    "{} handles available — scroll list to choose",
                    handles.len()
                ));
            }
            let max_list_h = (ui.available_height() - ACTIVATE_BTN_RESERVE).max(HANDLE_ROW_H + 4.0);
            let list_h = natural_list_h.min(max_list_h);

            let mut scroll = ScrollArea::new()
                .id("setup_wizard_handles_scroll")
                .height(list_h);
            if needs_scroll {
                scroll = scroll.fade(6.0, 12.0);
            }
            let mut list_rect: Option<Rect> = None;
            scroll.show(&mut ui, |ui| {
                list_rect = Some(ui.clip);
                ui.spacing = HANDLE_ROW_GAP;
                for (i, h) in handles.iter().enumerate() {
                    let rw = ui.available_width();
                    let rr = ui.allocate(vec2(rw, HANDLE_ROW_H));
                    let resp = ui.interact(id.with(("wiz_handle", i)), rr, Sense::Click);
                    if resp.hovered {
                        ui.ctx.cursor = Cursor::Pointer;
                    }
                    let selected = i == wizard.selected_handle_idx;
                    let bg = if selected {
                        tokens.imessage_blue_solid.alpha(0.20)
                    } else {
                        modal_card_fill(tokens)
                    };
                    ui.painter().fill(rr, Corner::Radius(12.0), bg);
                    ui.painter().stroke(
                        rr,
                        Corner::Radius(12.0),
                        if selected { 1.6 } else { 1.0 },
                        if selected {
                            tokens.imessage_blue_solid
                        } else {
                            modal_card_stroke(tokens)
                        },
                    );
                    let hl = ui.layout_text(
                        &pretty_handle(h),
                        &TextStyle::new(13.5).weight(Weight::Semibold),
                    );
                    let tc = ui.surface.text_color();
                    ui.painter()
                        .text(vec2(rr.min.x + 14.0, rr.center().y - hl.size.y * 0.5), &hl, tc);
                    if selected {
                        ui.painter().icon(
                            vec2(rr.max.x - 18.0, rr.center().y),
                            16.0,
                            Icon::Check,
                            tokens.imessage_blue_solid,
                        );
                    }
                    if resp.clicked {
                        wizard.selected_handle_idx = i;
                    }
                }
            });
            if let Some(lr) = list_rect {
                state.marks.set("setup_wizard_handle_list", lr);
            }

            ui.space(4.0);
            let activate_resp = ui.add(
                Button::new("Activate iMessage (1-Click SEP BAA)")
                    .icon(Icon::Check)
                    .prominent()
                    .width(ui.available_width()),
            );
            state.marks.set("setup_wizard_activate_btn", activate_resp.rect);
            if activate_resp.clicked {
                let chosen = handles[wizard.selected_handle_idx].clone();
                let baa_url = {
                    let s = wizard.baa_url.trim();
                    (!s.is_empty()).then(|| s.to_owned())
                };
                let baa_cmd = {
                    let s = wizard.baa_cmd.trim();
                    (!s.is_empty()).then(|| s.to_owned())
                };
                dispatched_cmd = Some(BackendCommand::SetupCompleteRegistration {
                    handle: chosen,
                    baa_url,
                    baa_cmd,
                });
            }
        }

        SetupStep::Complete => {
            if !wizard.password.is_empty() || !wizard.two_fa_code.is_empty() {
                wizard.clear_secrets();
            }
            ui.align = Align::Center;
            ui.space(22.0);
            ui.subheading("iMessage Ready · PQ3 + SEP BAA Active");
            ui.secondary("Your Apple ID, SEP BAA certificate, and PQ3 keys are verified.");
            ui.space(14.0);
            if ui
                .add(Button::new("Start Messaging").prominent().width(220.0))
                .clicked
            {
                close_now = true;
            }
        }
    }

    if let Some(cmd) = dispatched_cmd {
        backend.send(cmd);
    }
    if close_now {
        wizard.clear_secrets();
        state.setup_wizard_open = false;
    }
}

fn paint_stepper(ui: &mut Ui, active_step: usize, tokens: &ThemeTokens) {
    const LABELS: [&str; 4] = ["Provision", "Sign In", "2FA Code", "Activate"];
    let w = ui.available_width();
    let r = ui.allocate(vec2(w, 38.0));
    let seg_w = w / 4.0;
    let cy = r.min.y + 11.0;

    for (i, label) in LABELS.iter().enumerate() {
        let cx = r.min.x + seg_w * (i as f32 + 0.5);
        if i + 1 < LABELS.len() {
            let next_cx = r.min.x + seg_w * (i as f32 + 1.5);
            let line_c = if i < active_step {
                tokens.imessage_blue_solid
            } else {
                ui.surface.separator_color()
            };
            ui.painter()
                .line(vec2(cx + 12.0, cy), vec2(next_cx - 12.0, cy), 2.0, line_c);
        }

        let done = i < active_step;
        let current = i == active_step;
        let dot_r = Rect::from_center_size(vec2(cx, cy), Vec2::splat(20.0));
        let dot_bg = if done || current {
            tokens.imessage_blue_solid
        } else {
            ui.surface.fill_color()
        };
        ui.painter().fill(dot_r, Corner::Capsule, dot_bg);

        if done {
            ui.painter().icon(dot_r.center(), 11.0, Icon::Check, Color::WHITE);
        } else {
            const STEP_NUMS: [&str; 4] = ["1", "2", "3", "4"];
            let nl = ui.layout_text(STEP_NUMS[i], &TextStyle::new(11.0).weight(Weight::Bold));
            let fg = if current {
                Color::WHITE
            } else {
                ui.surface.secondary_color()
            };
            ui.painter().text_centered(dot_r, &nl, fg, 1.0);
        }

        let ll = ui.layout_text(
            label,
            &TextStyle::new(10.5).weight(if current {
                Weight::Semibold
            } else {
                Weight::Medium
            }),
        );
        let lc = if current || done {
            ui.surface.text_color()
        } else {
            ui.surface.secondary_color()
        };
        ui.painter()
            .text(vec2(cx - ll.size.x * 0.5, r.min.y + 24.0), &ll, lc);
    }
}

fn paint_error_banner(ui: &mut Ui, message: &str, tokens: &ThemeTokens) {
    let w = ui.available_width();
    let l = ui.layout_text(
        message,
        &TextStyle::new(12.0)
            .weight(Weight::Medium)
            .wrap((w - 20.0).max(80.0)),
    );
    let h = (l.size.y + 16.0).max(34.0);
    let r = ui.allocate(vec2(w, h));
    ui.painter()
        .fill(r, Corner::Radius(10.0), tokens.destructive_red.alpha(0.16));
    ui.painter()
        .stroke(r, Corner::Radius(10.0), 1.0, tokens.destructive_red.alpha(0.35));
    ui.painter().text(
        vec2(r.min.x + 10.0, r.center().y - l.size.y * 0.5),
        &l,
        tokens.destructive_red,
    );
}
