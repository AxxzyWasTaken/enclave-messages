//! Liquid Glass "Sync Past Chats from iCloud" modal sheet for safe, one-shot
//! iCloud Keychain Escrow PCS (`pcs_messages3.bin`) unlock and past chat sync.

use messages_theme::{MsgIcon, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, EscrowDeviceSummary, GlassPresets, ThemeTokens, UiState,
};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Button, Color, Context, Corner, Glass, Icon, Id, Order, ProgressBar, Rect, Segmented, Sense,
    Spinner, TextEdit, TextStyle, Ui, Vec2, Weight, vec2,
};

use crate::helpers::{modal_card_fill, modal_card_stroke, truncate_chars};

/// Persistent UI controller state for the Liquid Glass iCloud Unlock modal.
#[derive(Clone, Debug, Default)]
pub struct IcloudUnlockState {
    /// Selected escrow device index from `state.escrow_devices`.
    pub selected_device_idx: usize,
    /// `0 = Device Passcode`, `1 = Recovery Key (28-char)`.
    pub secret_mode: usize,
    /// Masked secret buffer (wiped immediately upon submit or close).
    pub secret_input: String,
    /// Optional masked Apple ID password buffer for refreshing expired GSA PET (wiped immediately).
    pub apple_password_input: String,
    /// Inline 6-digit Apple 2FA verification code when PET refresh triggers 2FA.
    pub twofa_code_input: String,
    /// Tracks whether `ListEscrowDevices` has already been dispatched for the current open session.
    pub requested_devices: bool,
    /// Tracks whether recovery succeeded during this modal session so we auto-close once chats load.
    pub awaiting_sync_close: bool,
}

impl Drop for IcloudUnlockState {
    fn drop(&mut self) {
        self.clear_secret();
    }
}

fn wipe_buffer(buf: &mut String) {
    // SAFETY: zeroing UTF-8 buffer bytes before immediate `.clear()` preserves validity.
    unsafe {
        for b in buf.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    buf.clear();
}

impl IcloudUnlockState {
    /// Create a fresh [`IcloudUnlockState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Overwrite and clear all in-memory secret inputs immediately.
    pub fn clear_secret(&mut self) {
        wipe_buffer(&mut self.secret_input);
        wipe_buffer(&mut self.apple_password_input);
        wipe_buffer(&mut self.twofa_code_input);
    }

    /// Reset transient session flags and wipe secret buffers when closing.
    pub fn reset_on_close(&mut self) {
        self.clear_secret();
        self.requested_devices = false;
        self.awaiting_sync_close = false;
    }
}

/// Paint the centered Liquid Glass **"Sync Past Chats from iCloud"** modal in `Order::Modal`.
#[allow(clippy::too_many_arguments)]
pub fn paint_icloud_unlock_modal(
    ctx: &mut Context,
    modal: &mut IcloudUnlockState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    if !state.icloud_unlock_open {
        if modal.requested_devices
            || !modal.secret_input.is_empty()
            || !modal.apple_password_input.is_empty()
            || !modal.twofa_code_input.is_empty()
            || modal.awaiting_sync_close
        {
            if state.pcs_recovery_needs_twofa {
                backend.send(BackendCommand::CancelPcsRecoveryAuth);
                state.pcs_recovery_needs_twofa = false;
            }
            state.pcs_recovery_needs_apple_password = false;
            modal.reset_on_close();
        }
        return;
    }

    // Automatically issue safe read-only GETRECORDS once when the modal opens.
    if !modal.requested_devices {
        modal.requested_devices = true;
        state.pcs_recovery_needs_apple_password = false;
        state.pcs_recovery_needs_twofa = false;
        if !state.escrow_loading && state.escrow_devices.is_empty() {
            state.escrow_loading = true;
            state.escrow_error = None;
            state.pcs_recovery_result = None;
            backend.send(BackendCommand::ListEscrowDevices);
        }
    }

    // Clear sync-close flag if recovery stopped with an error or auth prompt.
    if modal.awaiting_sync_close
        && !state.pcs_recovery_running
        && matches!(state.pcs_recovery_result, Some((false, _)))
    {
        modal.awaiting_sync_close = false;
    }

    // Auto-close smoothly once PCS recovery succeeds and CloudKit sync finishes (or chats load).
    if modal.awaiting_sync_close {
        let unlocked_ok = matches!(state.pcs_recovery_result, Some((true, _)));
        let sync_running = state.cloudkit_sync_status.1;
        if unlocked_ok && (!sync_running || !state.chats.is_empty()) {
            modal.reset_on_close();
            state.icloud_unlock_open = false;
            state.pcs_recovery_needs_apple_password = false;
            state.pcs_recovery_needs_twofa = false;
            ctx.toast(Some(Icon::Check), "Messages in iCloud unlocked & synced");
            ctx.request_repaint();
            return;
        }
    }

    let id = Id::new("messages_icloud_unlock_modal");
    let layer = ctx.layer(id, Order::Modal);
    let modal_w = 520.0_f32.min((viewport.width() - 32.0).max(320.0));
    let modal_h = 620.0_f32.min((viewport.height() - 40.0).max(340.0));
    let modal_rect = Rect::from_center_size(viewport.center(), vec2(modal_w, modal_h))
        .snap(ctx.pixels_per_point);

    let dim_resp = ctx.interact(id.with("dim"), viewport, Rect::EVERYTHING, layer, Sense::Click);
    ctx.interact(id.with("block"), modal_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let modal_corner = tokens.modal_corner();
    let card_corner = tokens.card_corner();
    let pill_corner = tokens.pill_corner();
    let mut g = Glass::new(modal_rect, modal_corner, glass.modal_sheet);
    let backdrop = ctx.prepare_glass(id, &mut g, false);
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.36));
        p.glass(&g);
        if tokens.is_flat() {
            p.stroke(modal_rect, modal_corner, 1.0, tokens.card_stroke);
        }
    }

    state.marks.set("icloud_unlock_modal", modal_rect);

    let busy = state.pcs_recovery_running;
    let mut close_now = !busy && (dim_resp.clicked || ctx.input.take_key(Key::Escape));
    let mut retry_devices = false;
    let mut submit_unlock = false;
    let mut submit_twofa = false;
    let mut cancel_twofa = false;

    let inner = modal_rect.shrink(22.0);
    let mut ui = Ui::new(ctx, layer, id, inner);
    ui.surface = backdrop.surface();
    ui.clip = modal_rect.shrink(2.0);
    ui.spacing = 10.0;

    // ---- Top Header Row ----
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
    paint_icon(
        &mut ui,
        badge_r.center(),
        20.0,
        MsgIcon::ShieldCheckPq3,
        Color::WHITE,
    );

    let tc = ui.surface.text_color();
    let sc = ui.surface.secondary_color();
    let title_l = ui.layout_text(
        "Sync Past Chats from iCloud",
        &TextStyle::new(18.0).weight(Weight::Bold),
    );
    let sub_l = ui.layout_text(
        "Unlock encrypted Messages in iCloud via Keychain Escrow",
        &TextStyle::new(12.0).weight(Weight::Medium),
    );
    ui.painter()
        .text(vec2(badge_r.max.x + 12.0, top_r.min.y + 1.0), &title_l, tc);
    ui.painter()
        .text(vec2(badge_r.max.x + 12.0, top_r.min.y + 24.0), &sub_l, sc);

    let close_r = Rect::from_min_size(vec2(top_r.max.x - 28.0, top_r.min.y + 4.0), Vec2::splat(28.0));
    let close_resp = ui.interact(id.with("unlock_close"), close_r, Sense::Click);
    if close_resp.hovered && !busy {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let close_bg = ui
        .surface
        .fill_color()
        .fade(if close_resp.hovered && !busy { 1.1 } else { 0.65 });
    let close_fg = ui.surface.text_color();
    ui.painter().fill(close_r, pill_corner, close_bg);
    ui.painter().icon(close_r.center(), 13.0, Icon::Close, close_fg);
    if close_resp.clicked && !busy {
        close_now = true;
    }

    // ---- Step 1: Escrow Device Selector ----
    let dev_label = ui.layout_text(
        "iCloud Keychain Escrow Devices",
        &TextStyle::new(13.0).weight(Weight::Semibold),
    );
    let lbl_r = ui.allocate(vec2(ui.available_width(), 18.0));
    ui.painter().text(lbl_r.min, &dev_label, tc);

    if state.escrow_loading {
        let r = ui.allocate(vec2(ui.available_width(), 44.0));
        ui.painter().fill(r, card_corner, modal_card_fill(tokens));
        ui.painter()
            .stroke(r, card_corner, 1.0, modal_card_stroke(tokens));
        ui.in_rect("escrow_loading_row", r.shrink(10.0), |ui| {
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                ui.add(Spinner::new().size(16.0));
                ui.secondary("Checking iCloud Keychain Escrow devices…");
            });
        });
    } else if let Some(err) = state.escrow_error.as_deref() {
        paint_banner(&mut ui, err, tokens.destructive_red);
        if ui
            .add(Button::new("Retry Device Lookup").icon(Icon::Download).small())
            .clicked
        {
            retry_devices = true;
        }
    } else if state.escrow_devices.is_empty() {
        ui.caption(
            "No escrow device records listed yet. You can still enter a 28-character Apple Recovery Key or click Retry.",
        );
        if ui
            .add(Button::new("Refresh Escrow Devices").icon(Icon::Download).small())
            .clicked
        {
            retry_devices = true;
        }
    } else {
        let count = state.escrow_devices.len();
        modal.selected_device_idx = modal.selected_device_idx.min(count.saturating_sub(1));
        for (i, dev) in state.escrow_devices.iter().take(3).enumerate() {
            let selected = i == modal.selected_device_idx;
            let row_r = ui.allocate(vec2(ui.available_width(), 44.0));
            let resp = ui.interact(id.with(("escrow_dev", i)), row_r, Sense::Click);
            if resp.hovered && !busy {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let bg = if selected {
                tokens.imessage_blue_solid.alpha(0.18)
            } else {
                modal_card_fill(tokens)
            };
            ui.painter().fill(row_r, Corner::Radius(14.0), bg);
            ui.painter().stroke(
                row_r,
                Corner::Radius(14.0),
                if selected { 1.6 } else { 1.0 },
                if selected {
                    tokens.imessage_blue_solid
                } else {
                    modal_card_stroke(tokens)
                },
            );

            let name = dev
                .device_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("iCloud Keychain Backup");
            let meta_line = format_device_subtitle(dev);
            let nl = ui.layout_text(
                &truncate_chars(name, 34),
                &TextStyle::new(13.5).weight(Weight::Semibold),
            );
            let ml = ui.layout_text(&truncate_chars(&meta_line, 44), &TextStyle::new(11.5));
            ui.painter()
                .text(vec2(row_r.min.x + 12.0, row_r.min.y + 5.0), &nl, tc);
            ui.painter()
                .text(vec2(row_r.min.x + 12.0, row_r.min.y + 23.0), &ml, sc);

            if let Some(rem) = dev.remaining_attempts {
                let badge_txt = format!("{rem} left");
                let badge_c = if rem <= 3 {
                    tokens.status_warning
                } else {
                    tokens.pq3_verified_pill_fg
                };
                let bl = ui.layout_text(&badge_txt, &TextStyle::new(11.0).weight(Weight::Semibold));
                let bw = bl.size.x + 14.0;
                let br = Rect::from_min_size(
                    vec2(row_r.max.x - bw - 12.0, row_r.center().y - 11.0),
                    vec2(bw, 22.0),
                );
                ui.painter().fill(br, Corner::Capsule, badge_c.alpha(0.16));
                ui.painter().text_centered(br, &bl, badge_c, 1.0);
            }

            if resp.clicked && !busy {
                modal.selected_device_idx = i;
            }
        }
    }

    let is_recovery_key = modal.secret_mode == 1;

    // ---- Step 2: Inline 2FA Step OR Passcode + Apple ID Password Inputs ----
    if state.pcs_recovery_needs_twofa {
        let twofa_title = ui.layout_text(
            "Apple ID Two-Factor Verification",
            &TextStyle::new(13.0).weight(Weight::Semibold),
        );
        let twofa_lbl_r = ui.allocate(vec2(ui.available_width(), 18.0));
        ui.painter().text(twofa_lbl_r.min, &twofa_title, tc);

        let mut twofa_focused = false;
        ui.add_enabled(!busy, |ui| {
            let resp = ui.add(
                TextEdit::new(&mut modal.twofa_code_input)
                    .hint("6-digit verification code")
                    .width(ui.available_width()),
            );
            state.marks.set("icloud_unlock_twofa_input", resp.rect);
            twofa_focused = resp.focused;
        });

        ui.caption(
            "Enter the 6-digit code sent to your trusted Apple device to finish authorizing Keychain unlock (0 passcode attempts used).",
        );

        // ---- Status / Error / Live Sync Progress ----
        if state.pcs_recovery_running || (modal.awaiting_sync_close && state.cloudkit_sync_status.1) {
            let (_, _, ref sync_txt) = state.cloudkit_sync_status;
            let status = if state.pcs_recovery_running {
                "Verifying code & unlocking iCloud Keychain…"
            } else {
                sync_txt.as_str()
            };
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                ui.add(Spinner::new().size(16.0));
                ui.strong(status);
            });
            ui.add(
                ProgressBar::new(if state.pcs_recovery_running { 0.55 } else { 0.82 })
                    .height(6.0)
                    .tint(tokens.imessage_blue_solid),
            );
        } else if let Some((ok, msg)) = state.pcs_recovery_result.as_ref() {
            let c = if *ok {
                tokens.pq3_verified_pill_fg
            } else if msg.contains("sent a 6-digit") {
                tokens.imessage_blue_solid
            } else {
                tokens.destructive_red
            };
            paint_banner(&mut ui, msg, c);
        }

        let digits_count = modal
            .twofa_code_input
            .chars()
            .filter(|c| c.is_ascii_digit())
            .count();
        let can_submit_twofa = !busy && digits_count == 6;
        let enter_twofa = can_submit_twofa && twofa_focused && ui.ctx.input.take_key(Key::Enter);

        ui.space(2.0);
        ui.add_enabled(can_submit_twofa, |ui| {
            let btn = ui.add(
                Button::new("Verify Code & Unlock")
                    .icon(Icon::Check)
                    .prominent()
                    .width(ui.available_width()),
            );
            state.marks.set("icloud_unlock_submit_btn", btn.rect);
            if btn.clicked || enter_twofa {
                submit_twofa = true;
            }
        });

        ui.add_enabled(!busy, |ui| {
            if ui
                .add(
                    Button::new("Back")
                        .small()
                        .width(ui.available_width()),
                )
                .clicked
            {
                cancel_twofa = true;
            }
        });
    } else {
        ui.add_enabled(!busy, |ui| {
            ui.add(
                Segmented::new(
                    &mut modal.secret_mode,
                    &["Device Passcode", "Recovery Key (28-char)"],
                )
                .width(ui.available_width()),
            );
        });

        let hint = if is_recovery_key {
            "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
        } else {
            "Device Passcode or iCloud Security Code"
        };
        let mut input_focused = false;
        ui.add_enabled(!busy, |ui| {
            let resp = ui.add(
                TextEdit::new(&mut modal.secret_input)
                    .hint(hint)
                    .password()
                    .width(ui.available_width()),
            );
            state.marks.set("icloud_unlock_secret_input", resp.rect);
            input_focused = resp.focused;
        });

        let pw_hint = if state.pcs_recovery_needs_apple_password {
            "Apple ID Password (required to refresh sign-in token)"
        } else {
            "Apple ID Password (required if signed in >10 min ago)"
        };
        let mut pw_focused = false;
        ui.add_enabled(!busy, |ui| {
            let resp = ui.add(
                TextEdit::new(&mut modal.apple_password_input)
                    .hint(pw_hint)
                    .password()
                    .width(ui.available_width()),
            );
            state
                .marks
                .set("icloud_unlock_apple_password_input", resp.rect);
            pw_focused = resp.focused;
        });

        ui.caption(
            "Required by Apple to authorize Keychain unlock (0 attempts used if expired). Never logged, saved, or retried automatically.",
        );

        // ---- Status / Error / Live Sync Progress ----
        if state.pcs_recovery_running || (modal.awaiting_sync_close && state.cloudkit_sync_status.1) {
            let (_, _, ref sync_txt) = state.cloudkit_sync_status;
            let status = if state.pcs_recovery_running {
                "Unlocking iCloud Keychain Escrow…"
            } else {
                sync_txt.as_str()
            };
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                ui.add(Spinner::new().size(16.0));
                ui.strong(status);
            });
            ui.add(
                ProgressBar::new(if state.pcs_recovery_running { 0.45 } else { 0.78 })
                    .height(6.0)
                    .tint(tokens.imessage_blue_solid),
            );
        } else if let Some((ok, msg)) = state.pcs_recovery_result.as_ref() {
            let c = if *ok {
                tokens.pq3_verified_pill_fg
            } else if state.pcs_recovery_needs_apple_password {
                tokens.imessage_blue_solid
            } else {
                tokens.destructive_red
            };
            paint_banner(&mut ui, msg, c);
        }

        // ---- Action Row ----
        let pw_satisfied = !state.pcs_recovery_needs_apple_password
            || !modal.apple_password_input.trim().is_empty();
        let can_submit = !busy && !modal.secret_input.trim().is_empty() && pw_satisfied;
        let enter_submit =
            can_submit && (input_focused || pw_focused) && ui.ctx.input.take_key(Key::Enter);
        ui.space(2.0);
        ui.add_enabled(can_submit, |ui| {
            let btn = ui.add(
                Button::new("Unlock & Sync History")
                    .icon(Icon::Check)
                    .prominent()
                    .width(ui.available_width()),
            );
            state.marks.set("icloud_unlock_submit_btn", btn.rect);
            if btn.clicked || enter_submit {
                submit_unlock = true;
            }
        });
    }

    // ---- Side Effects ----
    if retry_devices {
        state.escrow_loading = true;
        state.escrow_error = None;
        backend.send(BackendCommand::ListEscrowDevices);
    }
    if cancel_twofa {
        wipe_buffer(&mut modal.twofa_code_input);
        state.pcs_recovery_needs_twofa = false;
        state.pcs_recovery_result = None;
        backend.send(BackendCommand::CancelPcsRecoveryAuth);
    }
    if submit_twofa {
        let code = modal.twofa_code_input.trim().to_owned();
        wipe_buffer(&mut modal.twofa_code_input);
        modal.awaiting_sync_close = true;
        state.pcs_recovery_running = true;
        state.pcs_recovery_result = None;
        backend.send(BackendCommand::RecoverPcsAndSync {
            record_id: None,
            secret: String::new(),
            is_recovery_key,
            apple_id_password: None,
            twofa_code: Some(code),
        });
    }
    if submit_unlock {
        let record_id = state
            .escrow_devices
            .get(modal.selected_device_idx)
            .map(|d| d.record_id.clone());
        let secret = modal.secret_input.clone();
        let apple_id_password = (!modal.apple_password_input.trim().is_empty())
            .then(|| modal.apple_password_input.clone());
        modal.clear_secret();
        modal.awaiting_sync_close = true;
        state.pcs_recovery_running = true;
        state.pcs_recovery_result = None;
        state.pcs_recovery_needs_apple_password = false;
        backend.send(BackendCommand::RecoverPcsAndSync {
            record_id,
            secret,
            is_recovery_key,
            apple_id_password,
            twofa_code: None,
        });
    }
    if close_now {
        if state.pcs_recovery_needs_twofa {
            backend.send(BackendCommand::CancelPcsRecoveryAuth);
        }
        modal.reset_on_close();
        state.icloud_unlock_open = false;
        state.pcs_recovery_needs_apple_password = false;
        state.pcs_recovery_needs_twofa = false;
    }
}

fn format_device_subtitle(dev: &EscrowDeviceSummary) -> String {
    let passcode_desc = match (dev.numeric_passcode, dev.passcode_length) {
        (Some(true), Some(len)) => format!("{len}-digit numeric passcode"),
        (Some(true), None) => "Numeric passcode".to_owned(),
        (Some(false), Some(len)) => format!("{len}-char passcode"),
        (Some(false), None) => "Alphanumeric passcode".to_owned(),
        (None, Some(len)) => format!("{len}-char passcode"),
        (None, None) => "Device passcode".to_owned(),
    };
    let short_id = truncate_chars(&dev.record_id, 14);
    format!("{passcode_desc} · {short_id}")
}

fn paint_banner(ui: &mut Ui, message: &str, color: Color) {
    let w = ui.available_width();
    let style = TextStyle::new(12.0).weight(Weight::Medium).wrap((w - 20.0).max(80.0));
    let l = ui.layout_text(message, &style);
    let h = (l.size.y + 16.0).max(34.0);
    let r = ui.allocate(vec2(w, h));
    ui.painter().fill(r, Corner::Radius(12.0), color.alpha(0.15));
    ui.painter()
        .stroke(r, Corner::Radius(12.0), 1.0, color.alpha(0.35));
    ui.painter()
        .text(vec2(r.min.x + 10.0, r.center().y - l.size.y * 0.5), &l, color);
}
