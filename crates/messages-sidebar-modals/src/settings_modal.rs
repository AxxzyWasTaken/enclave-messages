//! Liquid Glass Settings Modal with 4 segmented tabs: General, Contacts, iCloud & Sync,
//! and Account & Doctor diagnostics.

use std::path::PathBuf;

use messages_theme::{AvatarPainter, ImageRole, MsgIcon, TextureCache, VisualStyle, paint_icon};
use messages_types::{
    AppearanceMode, BackendCommand, BackendHandle, ContactEntry, GlassPresets, QualityPreset,
    ThemeTokens, UiState, normalize_handle, pretty_handle,
};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Button, Color, Context, Corner, Glass, Icon, Id, Order, ProgressBar, Rect, ScrollArea,
    Sense, SettingsRow, Slider, Spinner, TextEdit, TextStyle, Toggle, Ui, Vec2, Weight,
    vec2,
};

use crate::helpers::{
    color_seed_for, contains_ascii_ignore_case, modal_card_fill, modal_card_stroke,
    open_local_file, truncate_chars, try_texture,
};

/// Persistent UI controller state for the Liquid Glass Settings Modal.
#[derive(Clone, Debug, Default)]
pub struct SettingsModalState {
    /// Active tab index (`0 = General`, `1 = Contacts`, `2 = iCloud & Sync`, `3 = Account & Doctor`).
    pub active_tab: usize,
    /// Selected visual chrome preset (`TahoeGlass` default vs KDE/Adwaita-friendly `NativeFlat`).
    pub visual_style: VisualStyle,
    /// Filter query on the Contacts tab.
    pub contact_search: String,
    /// Whether the inline Add/Edit Contact form is expanded.
    pub show_contact_form: bool,
    /// Contact form fields.
    pub form_uri: String,
    pub form_display_name: String,
    pub form_nickname: String,
    pub form_avatar_path: Option<PathBuf>,
    /// Masked encrypted iPhone backup password (zeroized immediately on submit or close).
    pub apple_backup_password: String,
    /// One-shot flag set when the user clicks "Copy Recent Log" in Account & Doctor.
    pub copy_diagnostic_log_req: bool,
    /// Memoized sorted/filtered contact URIs keyed by `(contacts_rev, contacts_len, query)`.
    cached_contacts_key: Option<(u64, usize, String)>,
    cached_contact_uris: Vec<String>,
}

impl Drop for SettingsModalState {
    fn drop(&mut self) {
        self.clear_apple_backup_password();
    }
}

fn wipe_secret_buffer(buf: &mut String) {
    // SAFETY: overwriting UTF-8 bytes with 0x00 before immediate `.clear()` preserves validity.
    unsafe {
        for b in buf.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    buf.clear();
}

impl SettingsModalState {
    /// Create a fresh [`SettingsModalState`] starting on the General tab.
    pub fn new() -> Self {
        Self::default()
    }

    /// Open directly on the Account & Doctor diagnostics tab.
    pub fn select_doctor_tab(&mut self) {
        self.active_tab = 3;
    }

    /// Overwrite and clear the in-memory encrypted backup password buffer immediately.
    pub fn clear_apple_backup_password(&mut self) {
        wipe_secret_buffer(&mut self.apple_backup_password);
    }

    fn reset_contact_form(&mut self) {
        self.form_uri.clear();
        self.form_display_name.clear();
        self.form_nickname.clear();
        self.form_avatar_path = None;
    }
}

/// Paint the centered Liquid Glass Settings Modal in `Order::Modal`.
#[allow(clippy::too_many_arguments)]
pub fn paint_settings_modal(
    ctx: &mut Context,
    modal_state: &mut SettingsModalState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    if !state.settings_open {
        if !modal_state.apple_backup_password.is_empty() {
            modal_state.clear_apple_backup_password();
        }
        return;
    }

    let id = Id::new("messages_settings_modal");
    let layer = ctx.layer(id, Order::Modal);
    let modal_w = 590.0_f32.min((viewport.width() - 32.0).max(320.0));
    let modal_h = 560.0_f32.min((viewport.height() - 40.0).max(320.0));
    let modal_rect = Rect::from_center_size(viewport.center(), vec2(modal_w, modal_h))
        .snap(ctx.pixels_per_point);

    let dim_resp = ctx.interact(id.with("dim"), viewport, Rect::EVERYTHING, layer, Sense::Click);
    ctx.interact(id.with("block"), modal_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let modal_corner = tokens.modal_corner();
    let pill_corner = tokens.pill_corner();
    let is_flat = tokens.is_flat();

    let mut g = Glass::new(modal_rect, modal_corner, glass.modal_sheet);
    let backdrop = ctx.prepare_glass(id, &mut g, false);
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.32));
        p.glass(&g);
        if is_flat {
            p.stroke(modal_rect, modal_corner, 1.0, tokens.card_stroke);
        }
    }

    state.marks.set("settings_modal", modal_rect);

    let mut close_now = dim_resp.clicked || ctx.input.take_key(Key::Escape);
    let mut open_wizard = false;
    let mut open_icloud_unlock = false;
    let mut trigger_cloudkit = false;
    let mut pick_apple_chat_db = false;
    let mut pick_apple_backup_folder = false;
    let mut submit_apple_backup_password = false;
    let mut trigger_doctor = false;
    let mut trigger_register_all = false;
    let mut copy_diagnostic_log = false;
    let mut open_diagnostic_log = false;
    let mut sync_icloud_contacts = false;
    let mut import_vcard = false;
    let mut pick_contact_avatar = false;
    let mut save_contact_entry: Option<ContactEntry> = None;
    let mut delete_contact_uri: Option<String> = None;

    let inner = modal_rect.shrink(20.0);
    let mut ui = Ui::new(ctx, layer, id, inner);
    ui.surface = backdrop.surface();
    ui.clip = modal_rect.shrink(2.0);
    ui.spacing = 12.0;

    // ---- Top Title Bar ----
    let bar_w = ui.available_width();
    let bar_r = ui.allocate(vec2(bar_w, 30.0));
    let tl = ui.layout_text("Settings", &TextStyle::new(18.0).weight(Weight::Bold));
    let tc = ui.surface.text_color();
    ui.painter()
        .text(vec2(bar_r.min.x + 2.0, bar_r.center().y - tl.size.y * 0.5), &tl, tc);

    let close_r = Rect::from_min_size(vec2(bar_r.max.x - 28.0, bar_r.min.y + 1.0), Vec2::splat(28.0));
    let close_resp = ui.interact(id.with("close_btn"), close_r, Sense::Click);
    if close_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let close_bg = ui
        .surface
        .fill_color()
        .fade(if close_resp.hovered { 1.1 } else { 0.7 });
    let close_fg = ui.surface.text_color();
    ui.painter().fill(close_r, pill_corner, close_bg);
    ui.painter().icon(close_r.center(), 13.0, Icon::Close, close_fg);
    if close_resp.clicked {
        close_now = true;
    }

    // ---- Surface-Filled Tab Bar (avoiding Glass-on-Glass extra GPU pass) ----
    let tab_w = ui.available_width();
    let tab_bar_r = ui.allocate(vec2(tab_w, 34.0));
    let track_bg = ui.surface.fill_color();
    ui.painter().fill(tab_bar_r, pill_corner, track_bg);
    if is_flat {
        ui.painter()
            .stroke(tab_bar_r, pill_corner, 0.75, tokens.card_stroke);
    }
    let tab_labels = ["General", "Contacts", "iCloud & Sync", "Account & Doctor"];
    let seg_w = (tab_w - 6.0) / tab_labels.len() as f32;
    for (idx, label) in tab_labels.iter().enumerate() {
        let seg_r = Rect::from_min_size(
            vec2(tab_bar_r.min.x + 3.0 + idx as f32 * seg_w, tab_bar_r.min.y + 3.0),
            vec2(seg_w, 28.0),
        );
        let seg_resp = ui.interact(id.with(("tab", idx)), seg_r, Sense::Click);
        if seg_resp.hovered {
            ui.ctx.cursor = Cursor::Pointer;
        }
        let active = modal_state.active_tab == idx;
        if active {
            let pill_bg = if is_flat {
                if tokens.dark {
                    Color::hex(0x31363B)
                } else {
                    Color::WHITE
                }
            } else if tokens.dark {
                Color::white(0.22)
            } else {
                Color::WHITE
            };
            ui.painter().fill(seg_r, pill_corner, pill_bg);
            if is_flat {
                ui.painter()
                    .stroke(seg_r, pill_corner, 0.75, tokens.card_stroke);
            }
        } else if seg_resp.hovered {
            let hover_bg = ui.surface.fill_color().fade(0.65);
            ui.painter().fill(seg_r, pill_corner, hover_bg);
        }
        let fg = if active {
            ui.surface.text_color()
        } else {
            ui.surface.secondary_color()
        };
        let tl = ui.layout_text(
            label,
            &TextStyle::new(12.5).weight(if active { Weight::Semibold } else { Weight::Medium }),
        );
        ui.painter().text_centered(seg_r, &tl, fg, 1.0);
        if seg_resp.clicked {
            modal_state.active_tab = idx;
            ui.ctx.request_repaint();
        }
    }

    let body_h = ui.available_height().max(120.0);
    ScrollArea::new()
        .id("settings_modal_body")
        .height(body_h)
        .fade(8.0, 14.0)
        .show(&mut ui, |ui| {
            ui.spacing = 12.0;
            match modal_state.active_tab {
                0 => paint_general_tab(ui, modal_state, state, tokens),
                1 => paint_contacts_tab(
                    ui,
                    modal_state,
                    state,
                    textures,
                    tokens,
                    &mut sync_icloud_contacts,
                    &mut import_vcard,
                    &mut pick_contact_avatar,
                    &mut save_contact_entry,
                    &mut delete_contact_uri,
                ),
                2 => paint_icloud_tab(
                    ui,
                    modal_state,
                    state,
                    tokens,
                    &mut trigger_cloudkit,
                    &mut open_icloud_unlock,
                    &mut pick_apple_chat_db,
                    &mut pick_apple_backup_folder,
                    &mut submit_apple_backup_password,
                ),
                _ => paint_doctor_tab(
                    ui,
                    state,
                    tokens,
                    &mut trigger_doctor,
                    &mut trigger_register_all,
                    &mut open_wizard,
                    &mut copy_diagnostic_log,
                    &mut open_diagnostic_log,
                ),
            }
        });

    // Apply side effects cleanly
    if trigger_cloudkit {
        backend.send(BackendCommand::TriggerCloudKitSync);
    }
    if pick_apple_chat_db {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Select Apple chat.db or sms.db")
            .add_filter("SQLite DB", &["db", "sqlite", "sqlitedb"])
            .pick_file()
        {
            modal_state.clear_apple_backup_password();
            state.apple_import_running = true;
            state.apple_import_needs_password = false;
            state.apple_import_pending_path = Some(path.clone());
            state.apple_import_status = Some("Importing Apple Messages history…".to_owned());
            backend.send(BackendCommand::ImportAppleMessages {
                path,
                backup_password: None,
                copy_attachments: state.apple_import_copy_attachments,
            });
            ctx.toast(Some(Icon::Info), "Importing Apple Messages history…");
        }
    }
    if pick_apple_backup_folder {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Select Messages Folder or iPhone Backup")
            .pick_folder()
        {
            modal_state.clear_apple_backup_password();
            state.apple_import_running = true;
            state.apple_import_needs_password = false;
            state.apple_import_pending_path = Some(path.clone());
            state.apple_import_status = Some("Importing Apple Messages archive…".to_owned());
            backend.send(BackendCommand::ImportAppleMessages {
                path,
                backup_password: None,
                copy_attachments: state.apple_import_copy_attachments,
            });
            ctx.toast(Some(Icon::Info), "Importing Apple Messages archive…");
        }
    }
    if submit_apple_backup_password {
        if let Some(path) = state.apple_import_pending_path.clone() {
            let password = modal_state.apple_backup_password.clone();
            modal_state.clear_apple_backup_password();
            if !password.is_empty() {
                state.apple_import_running = true;
                state.apple_import_status =
                    Some("Unlocking encrypted backup & importing…".to_owned());
                backend.send(BackendCommand::ImportAppleMessages {
                    path,
                    backup_password: Some(password),
                    copy_attachments: state.apple_import_copy_attachments,
                });
                ctx.toast(Some(Icon::Info), "Unlocking encrypted iPhone backup…");
            }
        } else {
            modal_state.clear_apple_backup_password();
        }
    }
    if trigger_doctor {
        backend.send(BackendCommand::RunDoctorCheck {
            verify_live_ids: true,
        });
    }
    if trigger_register_all {
        backend.send(BackendCommand::RegisterAllHandles);
        ctx.toast(Some(Icon::Info), "Syncing all confirmed iMessage handles…");
    }
    if copy_diagnostic_log {
        modal_state.copy_diagnostic_log_req = true;
    }
    if open_diagnostic_log {
        if let Some(path) = state.diagnostic_log_path.as_deref() {
            if path.exists() {
                open_local_file(path);
            } else {
                ctx.toast(Some(Icon::Info), "Diagnostic log file not created yet");
            }
        }
    }
    if sync_icloud_contacts {
        backend.send(BackendCommand::SyncICloudContacts);
        ctx.toast(Some(Icon::Info), "Syncing iCloud Contacts…");
    }
    if open_wizard {
        state.settings_open = false;
        state.setup_wizard_open = true;
        return;
    }
    if open_icloud_unlock {
        state.settings_open = false;
        state.icloud_unlock_open = true;
        state.escrow_loading = true;
        state.escrow_error = None;
        state.pcs_recovery_result = None;
        backend.send(BackendCommand::ListEscrowDevices);
        return;
    }
    if import_vcard {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Import Contacts vCard (.vcf)")
            .add_filter("vCard", &["vcf"])
            .pick_file()
        {
            backend.send(BackendCommand::ImportVCard { path });
            ctx.toast(Some(Icon::Check), "Importing vCard contacts…");
        }
    }
    if pick_contact_avatar {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose Contact Avatar")
            .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
            .pick_file()
        {
            modal_state.form_avatar_path = Some(path);
        }
    }
    if let Some(entry) = save_contact_entry {
        let uri = entry.uri.clone();
        state.contacts.insert(uri.clone(), entry.clone());
        state.contacts_revision = state.contacts_revision.wrapping_add(1);
        let new_title = state.display_name_for(&uri);
        if let Some(chat) = state
            .chats
            .iter_mut()
            .find(|c| !c.is_group && c.participants.iter().any(|p| p == &uri))
        {
            chat.display_title = new_title;
        }
        state.chats_revision = state.chats_revision.wrapping_add(1);
        state.data_revision = state.data_revision.wrapping_add(1);
        backend.send(BackendCommand::UpsertContact(entry));
        modal_state.show_contact_form = false;
        modal_state.reset_contact_form();
        ctx.toast(Some(Icon::Check), "Contact saved");
    }
    if let Some(uri) = delete_contact_uri {
        state.contacts.remove(&uri);
        state.contacts_revision = state.contacts_revision.wrapping_add(1);
        let new_title = state.display_name_for(&uri);
        if let Some(chat) = state
            .chats
            .iter_mut()
            .find(|c| !c.is_group && c.participants.iter().any(|p| p == &uri))
        {
            chat.display_title = new_title;
        }
        state.chats_revision = state.chats_revision.wrapping_add(1);
        state.data_revision = state.data_revision.wrapping_add(1);
        backend.send(BackendCommand::DeleteContact { uri });
    }
    if close_now {
        modal_state.clear_apple_backup_password();
        state.settings_open = false;
    }
}

fn paint_inline_pill_segmented(
    ui: &mut Ui,
    id_salt: &str,
    selected: &mut usize,
    labels: &[&str],
    width: f32,
    tokens: &ThemeTokens,
    marks: Option<(&mut messages_types::Marks, &[&str])>,
) -> bool {
    let height = 28.0;
    let clamped_w = width.min(ui.available_width().max(80.0));
    let bar_rect = ui.allocate(vec2(clamped_w, height));
    let pill_corner = tokens.pill_corner();
    let is_flat = tokens.is_flat();
    let track_fill = if is_flat {
        tokens.card_fill
    } else if tokens.dark {
        Color::white(0.08)
    } else {
        Color::black(0.06)
    };
    ui.painter().fill(bar_rect, pill_corner, track_fill);
    ui.painter().stroke(
        bar_rect,
        pill_corner,
        if is_flat { 0.75 } else { 0.5 },
        tokens.card_stroke,
    );

    let pad = 2.0;
    let count = labels.len().max(1);
    let inner_w = (bar_rect.width() - pad * 2.0).max(1.0);
    let seg_w = inner_w / count as f32;
    let seg_h = (height - pad * 2.0).max(1.0);
    let mut changed = false;
    let mut marks = marks;
    if let Some((ref mut wm, _)) = marks {
        wm.set(id_salt, bar_rect);
    }

    for (idx, label) in labels.iter().enumerate() {
        let seg_rect = Rect::from_min_size(
            vec2(bar_rect.min.x + pad + idx as f32 * seg_w, bar_rect.min.y + pad),
            vec2(seg_w, seg_h),
        );
        if let Some((ref mut wm, item_marks)) = marks
            && let Some(key) = item_marks.get(idx)
        {
            wm.set(*key, seg_rect);
        }
        let id = ui.make_id((id_salt, idx));
        let resp = ui.interact(id, seg_rect, Sense::Click);
        if resp.hovered {
            ui.ctx.cursor = Cursor::Pointer;
        }
        let active = *selected == idx;
        if active {
            let thumb_fill = if is_flat {
                if tokens.dark {
                    Color::hex(0x31363B)
                } else {
                    Color::WHITE
                }
            } else if tokens.dark {
                Color::white(0.22)
            } else {
                Color::WHITE.fade(0.92)
            };
            ui.painter().fill(seg_rect, pill_corner, thumb_fill);
            ui.painter().stroke(
                seg_rect,
                pill_corner,
                if is_flat { 0.75 } else { 0.5 },
                if is_flat {
                    tokens.card_stroke
                } else if tokens.dark {
                    Color::white(0.18)
                } else {
                    Color::black(0.08)
                },
            );
        } else if resp.hovered {
            ui.painter().fill(
                seg_rect,
                pill_corner,
                if tokens.dark {
                    Color::white(0.06)
                } else {
                    Color::black(0.04)
                },
            );
        }
        let text_col = if active {
            tokens.incoming_text_primary
        } else {
            tokens.incoming_text_secondary
        };
        let style = TextStyle::new(12.5).weight(if active {
            Weight::Semibold
        } else {
            Weight::Medium
        });
        let tl = ui.layout_text(label, &style);
        ui.painter().text_centered(seg_rect, &tl, text_col, 1.0);
        if resp.clicked && !active {
            *selected = idx;
            changed = true;
            ui.ctx.request_repaint();
        }
    }
    changed
}

fn paint_general_tab(
    ui: &mut Ui,
    modal_state: &mut SettingsModalState,
    state: &mut UiState,
    tokens: &ThemeTokens,
) {
    // Appearance & Theme Card
    let card_title = if tokens.is_flat() {
        "Appearance & Theme"
    } else {
        "Appearance & Liquid Glass"
    };
    settings_card(ui, tokens, card_title, |ui| {
        let card_w = ui.available_width();
        let seg_w_2 = (card_w * 0.48).clamp(140.0, 216.0);
        let seg_w_3 = (card_w * 0.54).clamp(156.0, 246.0);
        let slider_w = (card_w * 0.40).clamp(110.0, 180.0);

        let mut app_idx = match state.appearance {
            AppearanceMode::Auto => 0,
            AppearanceMode::Light => 1,
            AppearanceMode::Dark => 2,
        };
        SettingsRow::new("Appearance")
            .icon(Icon::Palette, tokens.imessage_blue_solid)
            .show(ui, |ui| {
                if paint_inline_pill_segmented(
                    ui,
                    "settings_appearance_seg",
                    &mut app_idx,
                    &["Auto", "Light", "Dark"],
                    seg_w_2,
                    tokens,
                    None,
                ) {
                    state.appearance = match app_idx {
                        1 => AppearanceMode::Light,
                        2 => AppearanceMode::Dark,
                        _ => AppearanceMode::Auto,
                    };
                }
            });

        let mut style_idx = match modal_state.visual_style {
            VisualStyle::TahoeGlass => 0,
            VisualStyle::NativeFlat => 1,
        };
        SettingsRow::new("Visual Style")
            .icon(Icon::Layers, Color::INDIGO)
            .show(ui, |ui| {
                if paint_inline_pill_segmented(
                    ui,
                    "settings_style_seg",
                    &mut style_idx,
                    &["Tahoe Glass", "Native Flat"],
                    seg_w_2,
                    tokens,
                    Some((
                        &mut state.marks,
                        &["settings_style_tahoe", "settings_style_flat"],
                    )),
                ) {
                    modal_state.visual_style = match style_idx {
                        1 => VisualStyle::NativeFlat,
                        _ => VisualStyle::TahoeGlass,
                    };
                }
            });

        let glass_enabled = !tokens.is_flat();
        let prev_opacity = ui.opacity;
        if !glass_enabled {
            ui.opacity *= 0.45;
        }
        ui.add_enabled(glass_enabled, |ui| {
            let mut qual_idx = match state.quality_preset {
                QualityPreset::Ultra => 0,
                QualityPreset::Balanced => 1,
                QualityPreset::ReducedTransparency => 2,
            };
            SettingsRow::new("Glass Quality")
                .icon(Icon::Star, Color::PURPLE)
                .show(ui, |ui| {
                    if paint_inline_pill_segmented(
                        ui,
                        "settings_quality_seg",
                        &mut qual_idx,
                        &["Ultra", "Balanced", "Reduced"],
                        seg_w_3,
                        tokens,
                        None,
                    ) {
                        state.quality_preset = match qual_idx {
                            0 => QualityPreset::Ultra,
                            2 => QualityPreset::ReducedTransparency,
                            _ => QualityPreset::Balanced,
                        };
                    }
                });

            let tint_pct = (state.glass_tint * 100.0).round() as u32;
            SettingsRow::new(&format!("Glass Frost Tint ({tint_pct}%)"))
                .icon(Icon::Drop, Color::TEAL)
                .show(ui, |ui| {
                    ui.add(
                        Slider::new(&mut state.glass_tint, 0.0..=1.0)
                            .width(slider_w)
                            .tint(tokens.imessage_blue_solid),
                    );
                });
        });
        ui.opacity = prev_opacity;

        if !glass_enabled {
            let note_w = ui.available_width().max(80.0);
            let note = ui.layout_text(
                "Native Flat uses docked solid panels, 1px dividers, and tailless rounded cards.",
                &TextStyle::new(11.5).wrap(note_w),
            );
            let nr = ui.allocate(vec2(note_w, note.size.y + 2.0));
            ui.painter()
                .text(nr.min, &note, tokens.incoming_text_secondary);
        }
    });

    // Messaging & Notifications Card
    settings_card(ui, tokens, "Messaging & Privacy", |ui| {
        SettingsRow::new("Send Read Receipts")
            .icon(Icon::Check, tokens.pq3_verified_pill_fg)
            .show(ui, |ui| {
                ui.add(Toggle::new(&mut state.send_read_receipts));
            });

        SettingsRow::new("Desktop Notifications")
            .icon(Icon::Bell, tokens.status_warning)
            .show(ui, |ui| {
                ui.add(Toggle::new(&mut state.notifications_enabled));
            });

        SettingsRow::new("Show Notification Previews")
            .icon(Icon::Eye, Color::INDIGO)
            .show(ui, |ui| {
                ui.add_enabled(state.notifications_enabled, |ui| {
                    ui.add(Toggle::new(&mut state.show_notification_previews));
                });
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn paint_contacts_tab(
    ui: &mut Ui,
    modal_state: &mut SettingsModalState,
    state: &UiState,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    sync_icloud_contacts: &mut bool,
    import_vcard: &mut bool,
    pick_avatar: &mut bool,
    save_contact: &mut Option<ContactEntry>,
    delete_contact: &mut Option<String>,
) {
    ui.horizontal(|ui| {
        ui.spacing = 8.0;
        let search_w = (ui.available_width() - 84.0).max(140.0);
        ui.add(
            TextEdit::new(&mut modal_state.contact_search)
                .hint("Search contacts…")
                .search()
                .width(search_w),
        );
        if ui
            .add(Button::new("Add").icon(Icon::Plus).small().width(76.0))
            .clicked
        {
            modal_state.reset_contact_form();
            modal_state.show_contact_form = !modal_state.show_contact_form;
        }
    });
    ui.horizontal(|ui| {
        ui.spacing = 8.0;
        if ui
            .add(Button::new("Sync iCloud Contacts").icon(Icon::Download).small().prominent())
            .clicked
        {
            *sync_icloud_contacts = true;
        }
        if ui
            .add(Button::new("Import .vcf").icon(Icon::Download).small())
            .clicked
        {
            *import_vcard = true;
        }
    });

    if modal_state.show_contact_form {
        settings_card(ui, tokens, "Add / Edit Contact", |ui| {
            ui.add(
                TextEdit::new(&mut modal_state.form_uri)
                    .hint("Handle (alice@example.com or +14085550199)")
                    .width(ui.available_width()),
            );
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                let half = (ui.available_width() - 8.0) * 0.5;
                ui.add(
                    TextEdit::new(&mut modal_state.form_display_name)
                        .hint("Display Name")
                        .width(half),
                );
                ui.add(
                    TextEdit::new(&mut modal_state.form_nickname)
                        .hint("Nickname (optional)")
                        .width(half),
                );
            });
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                let av_lbl = modal_state
                    .form_avatar_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .map(|n| format!("Avatar: {}", truncate_chars(n, 16)))
                    .unwrap_or_else(|| "Choose Avatar…".to_owned());
                if ui.add(Button::new(&av_lbl).icon(Icon::Photo).small()).clicked {
                    *pick_avatar = true;
                }
                if ui.add(Button::new("Cancel").small().plain()).clicked {
                    modal_state.show_contact_form = false;
                }
                let can_save = !modal_state.form_uri.trim().is_empty()
                    && !modal_state.form_display_name.trim().is_empty();
                ui.add_enabled(can_save, |ui| {
                    if ui.add(Button::new("Save").small().prominent()).clicked {
                        let uri = normalize_handle(&modal_state.form_uri);
                        let nick = modal_state.form_nickname.trim();
                        *save_contact = Some(ContactEntry {
                            color_seed: color_seed_for(&uri),
                            uri,
                            display_name: modal_state.form_display_name.trim().to_owned(),
                            nickname: (!nick.is_empty()).then(|| nick.to_owned()),
                            avatar_path: modal_state.form_avatar_path.clone(),
                        });
                    }
                });
            });
        });
    }

    // Memoize filtered & sorted contact URIs so scrolling the Contacts tab at 120 Hz does not
    // re-filter, lowercase, and O(C log C) sort the entire address book every frame.
    let contacts_cache_hit = modal_state.cached_contacts_key.as_ref().is_some_and(
        |(rev, len, cached_q)| {
            *rev == state.contacts_revision
                && *len == state.contacts.len()
                && cached_q == &modal_state.contact_search
        },
    );
    if !contacts_cache_hit {
        let q = modal_state.contact_search.trim().to_ascii_lowercase();
        let mut matched: Vec<&ContactEntry> = state
            .contacts
            .values()
            .filter(|c| {
                q.is_empty()
                    || contains_ascii_ignore_case(&c.display_name, &q)
                    || c.nickname
                        .as_deref()
                        .is_some_and(|n| contains_ascii_ignore_case(n, &q))
                    || contains_ascii_ignore_case(&c.uri, &q)
                    || contains_ascii_ignore_case(&pretty_handle(&c.uri), &q)
            })
            .collect();
        matched.sort_by(|a, b| a.display_name.cmp(&b.display_name).then_with(|| a.uri.cmp(&b.uri)));
        modal_state.cached_contact_uris = matched.into_iter().map(|c| c.uri.clone()).collect();
        modal_state.cached_contacts_key = Some((
            state.contacts_revision,
            state.contacts.len(),
            modal_state.contact_search.clone(),
        ));
    }

    if modal_state.cached_contact_uris.is_empty() {
        ui.caption("No contacts match your filter. Click Add or Import .vcf to populate contacts.");
    } else {
        let mut clicked_edit: Option<(String, String, String, Option<PathBuf>)> = None;
        for uri in &modal_state.cached_contact_uris {
            let Some(c) = state.contacts.get(uri) else {
                continue;
            };
            let row_w = ui.available_width();
            let row_r = ui.allocate(vec2(row_w, 50.0));
            if !ui.clip.intersects(&row_r) {
                continue;
            }
            ui.painter()
                .fill(row_r, Corner::Radius(14.0), modal_card_fill(tokens));
            ui.painter()
                .stroke(row_r, Corner::Radius(14.0), 1.0, modal_card_stroke(tokens));

            let av_r = Rect::from_min_size(
                vec2(row_r.min.x + 10.0, row_r.center().y - 16.0),
                Vec2::splat(32.0),
            );
            let av_img = try_texture(ui.ctx, textures, c.avatar_path.as_deref(), ImageRole::Avatar);
            AvatarPainter::paint_avatar(ui, av_r, &c.display_name, &c.uri, av_img, tokens);

            let tc = ui.surface.text_color();
            let sc = ui.surface.secondary_color();
            let name_txt = match c.nickname.as_deref().filter(|s| !s.is_empty()) {
                Some(n) => format!("{} ({n})", c.display_name),
                None => c.display_name.clone(),
            };
            let nl = ui.layout_text(
                &truncate_chars(&name_txt, 32),
                &TextStyle::new(13.5).weight(Weight::Semibold),
            );
            let ul = ui.layout_text(
                &truncate_chars(&pretty_handle(&c.uri), 34),
                &TextStyle::new(11.5),
            );
            ui.painter()
                .text(vec2(av_r.max.x + 10.0, row_r.min.y + 7.0), &nl, tc);
            ui.painter()
                .text(vec2(av_r.max.x + 10.0, row_r.min.y + 26.0), &ul, sc);

            let del_r = Rect::from_min_size(
                vec2(row_r.max.x - 36.0, row_r.center().y - 14.0),
                Vec2::splat(28.0),
            );
            let edit_r = Rect::from_min_size(
                vec2(del_r.min.x - 34.0, row_r.center().y - 14.0),
                Vec2::splat(28.0),
            );
            let edit_resp = ui.interact(Id::new(("edit_contact", &c.uri)), edit_r, Sense::Click);
            if edit_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
                let bg = ui.surface.fill_color();
                ui.painter().fill(edit_r, Corner::Capsule, bg);
            }
            ui.painter()
                .icon(edit_r.center(), 14.0, Icon::Pencil, tokens.imessage_blue_solid);
            if edit_resp.clicked {
                clicked_edit = Some((
                    c.uri.clone(),
                    c.display_name.clone(),
                    c.nickname.clone().unwrap_or_default(),
                    c.avatar_path.clone(),
                ));
            }

            let del_resp = ui.interact(Id::new(("del_contact", &c.uri)), del_r, Sense::Click);
            if del_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
                ui.painter()
                    .fill(del_r, Corner::Capsule, tokens.destructive_red.alpha(0.18));
            }
            ui.painter()
                .icon(del_r.center(), 14.0, Icon::Trash, tokens.destructive_red);
            if del_resp.clicked {
                *delete_contact = Some(c.uri.clone());
            }
        }
        if let Some((uri, name, nick, avatar)) = clicked_edit {
            modal_state.form_uri = uri;
            modal_state.form_display_name = name;
            modal_state.form_nickname = nick;
            modal_state.form_avatar_path = avatar;
            modal_state.show_contact_form = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_icloud_tab(
    ui: &mut Ui,
    modal_state: &mut SettingsModalState,
    state: &mut UiState,
    tokens: &ThemeTokens,
    trigger_cloudkit: &mut bool,
    open_icloud_unlock: &mut bool,
    pick_apple_chat_db: &mut bool,
    pick_apple_backup_folder: &mut bool,
    submit_apple_backup_password: &mut bool,
) {
    let (synced_count, running, status_text) = state.cloudkit_sync_status.clone();
    let pcs_ready = state.doctor.pcs_messages3_present;

    settings_card(ui, tokens, "Messages in iCloud (CloudKit Manatee)", |ui| {
        SettingsRow::new("Automatically sync Messages from iCloud on startup")
            .icon(Icon::Download, tokens.imessage_blue_solid)
            .show(ui, |ui| {
                ui.add(Toggle::new(&mut state.auto_sync_icloud));
            });

        doctor_row(
            ui,
            "iCloud Messages PCS Key",
            if pcs_ready {
                "Unlocked (pcs_messages3.bin)"
            } else {
                "Locked — Unlock to sync history"
            },
            if pcs_ready {
                tokens.pq3_verified_pill_fg
            } else {
                tokens.status_warning
            },
        );

        ui.horizontal(|ui| {
            ui.spacing = 8.0;
            if running {
                ui.add(Spinner::new().size(16.0));
                ui.strong("Syncing Messages in iCloud…");
            } else if pcs_ready {
                let ic_pos = ui.next_pos() + vec2(8.0, 9.0);
                ui.painter()
                    .icon(ic_pos, 15.0, Icon::Check, tokens.pq3_verified_pill_fg);
                ui.space(22.0);
                ui.strong("CloudKit Sync Status");
            } else {
                let ic_pos = ui.next_pos() + vec2(8.0, 9.0);
                ui.painter()
                    .icon(ic_pos, 15.0, Icon::Warning, tokens.status_warning);
                ui.space(22.0);
                ui.strong("Unlock Past Chats from iCloud");
            }
        });

        ui.secondary(&status_text);
        ui.caption(&format!(
            "Synchronized messages in local encrypted store: {synced_count}"
        ));

        let progress = if running {
            0.55
        } else if synced_count > 0 {
            1.0
        } else {
            0.0
        };
        ui.add(
            ProgressBar::new(progress)
                .height(7.0)
                .tint(tokens.imessage_blue_solid),
        );

        ui.space(4.0);
        if pcs_ready {
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                ui.add_enabled(!running, |ui| {
                    if ui
                        .add(
                            Button::new("Sync Messages from iCloud Now")
                                .icon(Icon::Download)
                                .prominent(),
                        )
                        .clicked
                    {
                        *trigger_cloudkit = true;
                    }
                });
                if ui
                    .add(Button::new("Re-unlock Key…").icon(Icon::Sliders).small())
                    .clicked
                {
                    *open_icloud_unlock = true;
                }
            });
        } else {
            let unlock_resp = ui.add(
                Button::new("Sync Past Chats from iCloud")
                    .icon(Icon::Download)
                    .prominent(),
            );
            state.marks.set("settings_icloud_unlock_btn", unlock_resp.rect);
            if unlock_resp.clicked {
                *open_icloud_unlock = true;
            }
        }
    });

    // Local macOS chat.db / iPhone Backup Importer (shape-filled card, 0 extra GPU passes).
    settings_card(ui, tokens, "Import from Mac / iPhone", |ui| {
        ui.secondary("Merge history from macOS chat.db or an iPhone backup (deduplicated).");

        SettingsRow::new("Copy media attachments (skip for fast text-only import)")
            .icon(Icon::Photo, Color::TEAL)
            .show(ui, |ui| {
                ui.add_enabled(!state.apple_import_running, |ui| {
                    ui.add(Toggle::new(&mut state.apple_import_copy_attachments));
                });
            });

        ui.horizontal(|ui| {
            ui.spacing = 8.0;
            let btn_w = ((ui.available_width() - 8.0) * 0.5).max(120.0);
            ui.add_enabled(!state.apple_import_running, |ui| {
                let db_btn = ui.add(
                    Button::new("Import chat.db…")
                        .icon(Icon::Download)
                        .small()
                        .width(btn_w),
                );
                state.marks.set("settings_import_chat_db_btn", db_btn.rect);
                if db_btn.clicked {
                    *pick_apple_chat_db = true;
                }
                let dir_btn = ui.add(
                    Button::new("Import Folder / Backup…")
                        .icon(Icon::Folder)
                        .small()
                        .width(btn_w),
                );
                state
                    .marks
                    .set("settings_import_backup_folder_btn", dir_btn.rect);
                if dir_btn.clicked {
                    *pick_apple_backup_folder = true;
                }
            });
        });

        if state.apple_import_running {
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                ui.add(Spinner::new().size(15.0));
                ui.strong("Importing Apple Messages history…");
            });
        }

        if state.apple_import_needs_password {
            ui.caption("This iPhone backup is encrypted. Enter the backup password to unlock:");
            let mut pw_focused = false;
            ui.horizontal(|ui| {
                ui.spacing = 8.0;
                let pw_w = (ui.available_width() - 138.0).max(140.0);
                ui.add_enabled(!state.apple_import_running, |ui| {
                    let pw_resp = ui.add(
                        TextEdit::new(&mut modal_state.apple_backup_password)
                            .hint("Backup password")
                            .password()
                            .width(pw_w),
                    );
                    state.marks.set("settings_import_backup_pw", pw_resp.rect);
                    pw_focused = pw_resp.focused;
                });
                let can_unlock = !state.apple_import_running
                    && !modal_state.apple_backup_password.is_empty()
                    && state.apple_import_pending_path.is_some();
                let enter_unlock =
                    can_unlock && pw_focused && ui.ctx.input.take_key(Key::Enter);
                ui.add_enabled(can_unlock, |ui| {
                    let unlock_btn = ui.add(
                        Button::new("Unlock & Import")
                            .icon(Icon::Check)
                            .small()
                            .prominent()
                            .width(130.0),
                    );
                    if unlock_btn.clicked || enter_unlock {
                        *submit_apple_backup_password = true;
                    }
                });
            });
        }

        if let Some(status) = state.apple_import_status.as_deref() {
            ui.secondary(status);
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn paint_doctor_tab(
    ui: &mut Ui,
    state: &mut UiState,
    tokens: &ThemeTokens,
    trigger_doctor: &mut bool,
    trigger_register_all: &mut bool,
    open_wizard: &mut bool,
    copy_diagnostic_log: &mut bool,
    open_diagnostic_log: &mut bool,
) {
    let doc = &state.doctor;

    // Native Apple Silicon SEP BAA Hardware Status hero banner
    let banner_w = ui.available_width();
    let banner_r = ui.allocate(vec2(banner_w, 46.0));
    let (b_bg, b_fg, b_text) = if doc.sep_available {
        (
            tokens.pq3_verified_pill_bg,
            tokens.pq3_verified_pill_fg,
            "Native Apple Silicon SEP BAA Hardware Attestation Active",
        )
    } else {
        (
            tokens.status_warning.alpha(0.18),
            tokens.status_warning,
            "Apple Silicon SEP Socket Unavailable (Remote / Software BAA Mode)",
        )
    };
    ui.painter().fill(banner_r, Corner::Radius(14.0), b_bg);
    ui.painter()
        .stroke(banner_r, Corner::Radius(14.0), 1.0, b_fg.alpha(0.35));
    paint_icon(
        ui,
        vec2(banner_r.min.x + 22.0, banner_r.center().y),
        18.0,
        MsgIcon::ShieldCheckPq3,
        b_fg,
    );
    let bl = ui.layout_text(b_text, &TextStyle::new(13.0).weight(Weight::Semibold));
    ui.painter().text(
        vec2(banner_r.min.x + 38.0, banner_r.center().y - bl.size.y * 0.5),
        &bl,
        b_fg,
    );

    // Full 8-subsystem Doctor Report card
    settings_card(ui, tokens, "Account & Subsystem Doctor", |ui| {
        doctor_row(
            ui,
            "ClearADI Provisioning",
            if doc.adi_provisioned {
                "Provisioned"
            } else {
                "Missing"
            },
            if doc.adi_provisioned {
                tokens.pq3_verified_pill_fg
            } else {
                tokens.destructive_red
            },
        );
        doctor_row(
            ui,
            "Apple ID DSID",
            doc.login_dsid.as_deref().unwrap_or("Not signed in"),
            if doc.login_dsid.is_some() {
                tokens.pq3_verified_pill_fg
            } else {
                tokens.status_warning
            },
        );
        doctor_row(
            ui,
            "IDS Auth Certificate",
            &format_days_left(doc.ids_auth_valid_days),
            days_color(doc.ids_auth_valid_days, tokens),
        );
        let push_label = match (doc.push_mode.as_deref(), doc.push_valid_days) {
            (Some(mode), Some(days)) => format!("{mode} · {days}d left"),
            (Some(mode), None) => mode.to_owned(),
            (None, Some(days)) => format!("{days}d left"),
            (None, None) => "Not enrolled".to_owned(),
        };
        doctor_row(
            ui,
            "APNs 3-Year BAA Token",
            &push_label,
            days_color(doc.push_valid_days, tokens),
        );
        doctor_row(
            ui,
            "IDS Registration Cert",
            &format_days_left(doc.ids_cert_valid_days),
            days_color(doc.ids_cert_valid_days, tokens),
        );
        doctor_row(
            ui,
            "PQ3 / NGM Fingerprint",
            doc.pq3_fingerprint.as_deref().unwrap_or("Unavailable"),
            if doc.pq3_fingerprint.is_some() {
                tokens.pq3_verified_pill_fg
            } else {
                tokens.status_warning
            },
        );
        let (live_txt, live_c) = match doc.live_ids_verified {
            Some(true) => ("Verified (Self-Query OK)", tokens.pq3_verified_pill_fg),
            Some(false) => ("Unreachable", tokens.destructive_red),
            None => ("Not tested yet", ui.surface.secondary_color()),
        };
        doctor_row(ui, "Live IDS Verification", live_txt, live_c);
        doctor_row(
            ui,
            "Messages in iCloud PCS Key",
            if doc.pcs_messages3_present {
                "Unlocked"
            } else {
                "Locked (Unlock in iCloud & Sync)"
            },
            if doc.pcs_messages3_present {
                tokens.pq3_verified_pill_fg
            } else {
                tokens.status_warning
            },
        );
    });

    ui.horizontal(|ui| {
        ui.spacing = 10.0;
        let verify_resp = ui.add(Button::new("Run Live Verification").icon(Icon::Check).prominent());
        state.marks.set("doctor_verify_btn", verify_resp.rect);
        if verify_resp.clicked {
            *trigger_doctor = true;
        }
        let wiz_resp = ui.add(Button::new("Open Setup Wizard").icon(Icon::Sliders));
        state.marks.set("doctor_open_wizard_btn", wiz_resp.rect);
        if wiz_resp.clicked {
            *open_wizard = true;
        }
    });
    ui.horizontal(|ui| {
        ui.spacing = 10.0;
        let sync_handles_resp =
            ui.add(Button::new("Sync All Handles (Phone + Email)").icon(Icon::Link));
        state
            .marks
            .set("doctor_sync_all_handles_btn", sync_handles_resp.rect);
        if sync_handles_resp.clicked {
            *trigger_register_all = true;
        }
    });

    // Flat shape-filled Diagnostic Log card (0 nested glass, 0 extra GPU passes).
    settings_card(ui, tokens, "Diagnostic Log", |ui| {
        let display_path = state
            .diagnostic_log_path
            .as_deref()
            .map(format_compact_path)
            .unwrap_or_else(|| "In-memory only (mock mode)".to_owned());
        doctor_row(
            ui,
            "Log File",
            &display_path,
            ui.surface.secondary_color(),
        );

        let err_count = state.diagnostic_error_count;
        let err_label = if err_count == 1 {
            "1 warning/error this session".to_owned()
        } else {
            format!("{err_count} warnings/errors this session")
        };
        let err_color = if err_count == 0 {
            tokens.pq3_verified_pill_fg
        } else {
            tokens.status_warning
        };
        doctor_row(ui, "Session Status", &err_label, err_color);

        ui.horizontal(|ui| {
            ui.spacing = 8.0;
            let copy_resp = ui.add(Button::new("Copy Recent Log").icon(Icon::Copy).small());
            state.marks.set("doctor_copy_log_btn", copy_resp.rect);
            if copy_resp.clicked {
                *copy_diagnostic_log = true;
            }
            let can_open = state.diagnostic_log_path.is_some();
            ui.add_enabled(can_open, |ui| {
                let open_resp = ui.add(Button::new("Open Log").icon(Icon::Folder).small());
                state.marks.set("doctor_open_log_btn", open_resp.rect);
                if open_resp.clicked {
                    *open_diagnostic_log = true;
                }
            });
        });

        if state.diagnostic_recent_errors.is_empty() {
            ui.caption("No errors logged this session");
        } else {
            let preview_lines: Vec<&str> = state
                .diagnostic_recent_errors
                .iter()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(String::as_str)
                .collect();
            let line_h = 15.0;
            let box_h = preview_lines.len() as f32 * line_h + 12.0;
            let box_r = ui.allocate(vec2(ui.available_width(), box_h));
            let inset_bg = if tokens.dark {
                Color::black(0.24)
            } else {
                Color::black(0.045)
            };
            ui.painter().fill(box_r, Corner::Radius(10.0), inset_bg);
            ui.painter()
                .stroke(box_r, Corner::Radius(10.0), 0.75, modal_card_stroke(tokens));
            let style = TextStyle::new(10.5).mono();
            let sc = ui.surface.secondary_color();
            for (idx, line) in preview_lines.iter().enumerate() {
                let clipped = truncate_chars(line, 74);
                let tl = ui.layout_text(&clipped, &style);
                let y = box_r.min.y + 6.0 + idx as f32 * line_h;
                ui.painter().text(vec2(box_r.min.x + 8.0, y), &tl, sc);
            }
        }
    });
}

fn format_compact_path(path: &std::path::Path) -> String {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            if let Ok(rel) = path.strip_prefix(&home) {
                return format!("~/{}", rel.display());
            }
        }
    }
    path.display().to_string()
}

fn settings_card(ui: &mut Ui, tokens: &ThemeTokens, title: &str, f: impl FnOnce(&mut Ui)) {
    let w = ui.available_width();
    let card_id = ui.next_id();
    let est_h = ui
        .ctx
        .try_get::<CardMem>(card_id)
        .map(|m| m.0)
        .unwrap_or(140.0);
    let start = ui.next_pos();
    let bg_rect = Rect::from_min_size(start, vec2(w, est_h));
    let card_corner = tokens.card_corner();
    ui.painter().fill(bg_rect, card_corner, modal_card_fill(tokens));
    ui.painter()
        .stroke(bg_rect, card_corner, 1.0, modal_card_stroke(tokens));

    let inner = Rect::from_min_size(start + vec2(14.0, 12.0), vec2((w - 28.0).max(80.0), 2000.0));
    let (_, used) = ui.in_rect_sized(("settings_card_inner", card_id), inner, |ui| {
        ui.spacing = 8.0;
        let tl = TextStyle::new(13.5).weight(Weight::Semibold);
        let tc = ui.surface.text_color();
        ui.styled_text(title, tl, tc);
        f(ui);
    });
    let actual_h = used.y + 24.0;
    if (actual_h - est_h).abs() > 0.5 {
        ui.ctx.set(card_id, CardMem(actual_h));
        ui.ctx.request_relayout();
    }
    ui.allocate(vec2(w, actual_h));
}

#[derive(Clone, Copy, Default)]
struct CardMem(f32);

fn doctor_row(ui: &mut Ui, label: &str, value: &str, status_color: Color) {
    let w = ui.available_width();
    let r = ui.allocate(vec2(w, 26.0));
    let dot = Rect::from_center_size(vec2(r.min.x + 6.0, r.center().y), Vec2::splat(7.5));
    ui.painter().fill(dot, Corner::Capsule, status_color);

    let ll = ui.layout_text(label, &TextStyle::new(13.0).weight(Weight::Medium));
    let vl = ui.layout_text(
        &truncate_chars(value, 32),
        &TextStyle::new(12.0).mono(),
    );
    let tc = ui.surface.text_color();
    ui.painter()
        .text(vec2(r.min.x + 18.0, r.center().y - ll.size.y * 0.5), &ll, tc);
    ui.painter().text(
        vec2(r.max.x - vl.size.x, r.center().y - vl.size.y * 0.5),
        &vl,
        status_color,
    );
}

fn format_days_left(days: Option<i64>) -> String {
    match days {
        Some(d) if d > 0 => format!("{d} days left"),
        Some(_) => "Expired".to_owned(),
        None => "Missing".to_owned(),
    }
}

fn days_color(days: Option<i64>, tokens: &ThemeTokens) -> Color {
    match days {
        Some(d) if d > 14 => tokens.pq3_verified_pill_fg,
        Some(d) if d > 0 => tokens.status_warning,
        _ => tokens.destructive_red,
    }
}
