//! Floating Liquid Glass Group & Contact Info Sheet: avatar/group photo editor, quick actions,
//! PQ3/Tetra ML-KEM per-device security inspector, participant management, and shared media grid.

use std::collections::HashSet;
use std::path::PathBuf;

use messages_theme::{AvatarPainter, ImageRole, MsgIcon, TextureCache, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, ContactEntry, EncryptionTier, GlassPresets, ParsedBalloon,
    StoredPeerDevice, ThemeTokens, UiState, normalize_handle, pretty_handle,
};
use rust_glass::context::{Cursor, HostCommand};
use rust_glass::input::Key;
use rust_glass::prelude::{
    Align, Button, Color, Context, Corner, Glass, Icon, Id, Order, Rect, ScrollArea, Segmented,
    Sense, TextEdit, TextStyle, Ui, Vec2, Weight, rect, vec2,
};

use crate::helpers::{
    color_seed_for, find_contact, format_bytes, modal_card_fill, modal_card_stroke,
    paint_chat_avatar, truncate_chars, try_texture,
};

/// Persistent UI controller state for the Group & Contact Info Liquid Glass sheet.
#[derive(Clone, Debug, Default)]
pub struct GroupInfoState {
    /// Editable group title (or 1:1 contact display name).
    pub name_input: String,
    /// Editable 1:1 contact nickname.
    pub nickname_input: String,
    /// Input field for adding a new group participant URI / handle.
    pub add_participant_input: String,
    /// Chat ID currently synced into the edit fields.
    synced_chat_id: Option<String>,
    /// Set of participant URIs whose cryptographic device cards are expanded.
    pub expanded_participants: HashSet<String>,
    /// Shared gallery tab (`0 = Photos`, `1 = Files`, `2 = Links`).
    pub media_tab: usize,
}

impl GroupInfoState {
    /// Create a fresh [`GroupInfoState`].
    pub fn new() -> Self {
        Self::default()
    }
}

/// Paint the floating Liquid Glass Group & Contact Info sheet in `Order::Modal`.
#[allow(clippy::too_many_arguments)]
pub fn paint_group_info_sheet(
    ctx: &mut Context,
    sheet: &mut GroupInfoState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    if !state.group_info_open {
        sheet.synced_chat_id = None;
        return;
    }

    let Some(chat) = state.active_chat().cloned() else {
        state.group_info_open = false;
        return;
    };

    // Sync editable fields & default-expand first participant with devices whenever chat changes.
    if sheet.synced_chat_id.as_deref() != Some(chat.id.as_str()) {
        sheet.synced_chat_id = Some(chat.id.clone());
        sheet.add_participant_input.clear();
        sheet.expanded_participants.clear();
        if chat.is_group {
            sheet.name_input = chat.display_title.clone();
            sheet.nickname_input.clear();
        } else if let Some(uri) = chat.participants.first() {
            let contact = find_contact(state, uri);
            sheet.name_input = contact
                .map(|c| c.display_name.clone())
                .unwrap_or_else(|| chat.display_title.clone());
            sheet.nickname_input = contact.and_then(|c| c.nickname.clone()).unwrap_or_default();
        }
        if let Some(first_with_dev) = chat
            .participants
            .iter()
            .find(|p| chat.peer_devices.iter().any(|d| &d.participant == *p))
            .or_else(|| chat.participants.first())
        {
            sheet.expanded_participants.insert(first_with_dev.clone());
        }
    }

    let id = Id::new("messages_group_info_sheet");
    let layer = ctx.layer(id, Order::Modal);
    let sheet_w = 468.0_f32.min((viewport.width() - 32.0).max(320.0));
    let sheet_h = (viewport.height() - 52.0).clamp(400.0, 690.0);
    let sheet_rect = Rect::from_center_size(viewport.center(), vec2(sheet_w, sheet_h))
        .snap(ctx.pixels_per_point);

    // Backdrop dim & outside-click / Escape dismissal
    let dim_resp = ctx.interact(id.with("dim"), viewport, Rect::EVERYTHING, layer, Sense::Click);
    ctx.interact(id.with("block"), sheet_rect, Rect::EVERYTHING, layer, Sense::Hover);

    let mut g = Glass::new(sheet_rect, Corner::Radius(30.0), glass.modal_sheet);
    let backdrop = ctx.prepare_glass(id, &mut g, false);
    {
        let mut p = ctx.painter(layer, viewport.expand(64.0));
        p.fill(viewport.expand(64.0), 0.0, Color::black(0.32));
        p.glass(&g);
    }

    state.marks.set("group_info_sheet", sheet_rect);

    let mut close_sheet = dim_resp.clicked || ctx.input.take_key(Key::Escape);
    let mut open_search_in_chat = false;
    let mut open_lightbox: Option<(String, String, PathBuf)> = None;
    let mut remove_participant_uri: Option<String> = None;
    let mut add_participant_now = false;
    let mut refresh_pq3 = false;
    let mut save_group_name = false;
    let mut save_contact = false;
    let mut pick_group_photo = false;
    let mut clear_group_photo = false;
    let mut toggle_mute = false;
    let mut toggle_pin = false;

    // Collect shared media from active messages up front
    let active_msgs = state.active_messages().to_vec();
    let mut shared_photos: Vec<(String, String, PathBuf, String)> = Vec::new();
    let mut shared_files: Vec<(String, String, String, u64, Option<PathBuf>)> = Vec::new();
    let mut shared_links: Vec<(String, String)> = Vec::new();

    for m in &active_msgs {
        if m.unsent {
            continue;
        }
        for att in &m.attachments {
            let is_img = att
                .mime_type
                .as_deref()
                .is_some_and(|mt| mt.starts_with("image/"))
                || att.filename.as_deref().is_some_and(|n| {
                    let lower = n.to_ascii_lowercase();
                    lower.ends_with(".png")
                        || lower.ends_with(".jpg")
                        || lower.ends_with(".jpeg")
                        || lower.ends_with(".webp")
                        || lower.ends_with(".gif")
                });
            if is_img {
                if let Some(lp) = att.local_path.as_deref() {
                    shared_photos.push((
                        m.guid.clone(),
                        att.guid.clone(),
                        PathBuf::from(lp),
                        att.filename
                            .clone()
                            .unwrap_or_else(|| "Photo".to_owned()),
                    ));
                }
            } else {
                shared_files.push((
                    m.guid.clone(),
                    att.guid.clone(),
                    att.filename
                        .clone()
                        .unwrap_or_else(|| "Attachment".to_owned()),
                    att.size.unwrap_or(0),
                    att.local_path.as_deref().map(PathBuf::from),
                ));
            }
        }
        if let Some(ParsedBalloon::UrlPreview(url)) = &m.balloon {
            shared_links.push((
                url.title.clone().unwrap_or_else(|| url.url.clone()),
                url.url.clone(),
            ));
        }
    }

    let inner = sheet_rect.shrink(18.0);
    let mut ui = Ui::new(ctx, layer, id, inner);
    ui.surface = backdrop.surface();
    ui.clip = sheet_rect.shrink(2.0);
    ui.spacing = 10.0;

    // ---- Top Sheet Bar ----
    let bar_w = ui.available_width();
    let bar_r = ui.allocate(vec2(bar_w, 28.0));
    let header_title = if chat.is_group {
        "Group Info"
    } else {
        "Contact Info"
    };
    let hl = ui.layout_text(header_title, &TextStyle::new(16.0).weight(Weight::Semibold));
    let tc = ui.surface.text_color();
    ui.painter().text(
        vec2(bar_r.min.x + 2.0, bar_r.center().y - hl.size.y * 0.5),
        &hl,
        tc,
    );
    let close_r = Rect::from_min_size(vec2(bar_r.max.x - 28.0, bar_r.min.y), Vec2::splat(28.0));
    let close_resp = ui.interact(id.with("close_btn"), close_r, Sense::Click);
    if close_resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }
    let close_bg = ui.surface.fill_color().fade(if close_resp.hovered { 1.1 } else { 0.7 });
    let close_fg = ui.surface.text_color();
    ui.painter().fill(close_r, Corner::Capsule, close_bg);
    ui.painter().icon(close_r.center(), 13.0, Icon::Close, close_fg);
    if close_resp.clicked {
        close_sheet = true;
    }

    let scroll_h = (ui.available_height() - ui.spacing).max(120.0);
    ScrollArea::new()
        .id("group_info_scroll")
        .height(scroll_h)
        .insets(0.0, 14.0)
        .fade(8.0, 16.0)
        .show(&mut ui, |ui| {
            ui.spacing = 12.0;

            // ---- 1. Hero Avatar & Name / Photo Editor ----
            let hero_w = ui.available_width();
            let av_row = ui.allocate(vec2(hero_w, 80.0));
            let av_rect = Rect::from_center_size(av_row.center(), Vec2::splat(76.0));
            paint_chat_avatar(ui, textures, state, &chat, av_rect, tokens);

            if chat.is_group {
                ui.horizontal_centered(|ui| {
                    ui.spacing = 8.0;
                    if ui.add(Button::new("Change Photo…").icon(Icon::Photo).small()).clicked {
                        pick_group_photo = true;
                    }
                    if chat.group_photo_path.is_some()
                        && ui.add(Button::new("Remove Photo").small().plain()).clicked
                    {
                        clear_group_photo = true;
                    }
                });

                ui.horizontal(|ui| {
                    ui.spacing = 8.0;
                    let fw = (ui.available_width() - 78.0).max(140.0);
                    let r = ui.add(
                        TextEdit::new(&mut sheet.name_input)
                            .hint("Group Name")
                            .width(fw),
                    );
                    if r.focused && ui.ctx.input.take_key(Key::Enter) {
                        save_group_name = true;
                    }
                    if ui.add(Button::new("Save").prominent().width(70.0)).clicked {
                        save_group_name = true;
                    }
                });
            } else {
                let old_align = ui.align;
                ui.align = Align::Center;
                ui.subheading(&chat.display_title);
                if let Some(uri) = chat.participants.first() {
                    ui.caption(&pretty_handle(uri));
                }
                ui.align = old_align;

                // Inline 1:1 Contact Name / Nickname editor card
                let card_w = ui.available_width();
                let card_r = ui.allocate(vec2(card_w, 108.0));
                ui.painter().fill(card_r, Corner::Radius(16.0), modal_card_fill(tokens));
                ui.painter().stroke(card_r, Corner::Radius(16.0), 1.0, modal_card_stroke(tokens));
                ui.in_rect("contact_inline_editor", card_r.shrink(12.0), |ui| {
                    ui.spacing = 8.0;
                    ui.horizontal(|ui| {
                        ui.spacing = 8.0;
                        let half = (ui.available_width() - 8.0) * 0.5;
                        ui.add(TextEdit::new(&mut sheet.name_input).hint("Display Name").width(half));
                        ui.add(
                            TextEdit::new(&mut sheet.nickname_input)
                                .hint("Nickname")
                                .width(half),
                        );
                    });
                    ui.horizontal_right(|ui| {
                        if ui.add(Button::new("Save Contact").small().prominent()).clicked {
                            save_contact = true;
                        }
                    });
                });
            }

            // ---- 2. Quick Action Pill Buttons ----
            let is_muted = state.is_muted(&chat.id);
            let is_pinned = state.is_pinned(&chat.id);
            let qa_w = ui.available_width();
            let gap = 8.0_f32;
            let pill_w = ((qa_w - gap * 3.0) / 4.0).max(72.0);
            let qa_rect = ui.allocate(vec2(qa_w, 54.0));
            let quick_items = [
                (
                    "qa_mute",
                    if is_muted { "Alerts Off" } else { "Hide Alerts" },
                    is_muted,
                    QuickIcon::Bell,
                ),
                (
                    "qa_pin",
                    if is_pinned { "Pinned" } else { "Pin" },
                    is_pinned,
                    QuickIcon::Pin,
                ),
                ("qa_search", "Search", false, QuickIcon::Search),
                ("qa_pq3", "Refresh PQ3", false, QuickIcon::Pq3),
            ];
            for (idx, (key, label, active, icon_kind)) in quick_items.iter().enumerate() {
                let pr = Rect::from_min_size(
                    vec2(qa_rect.min.x + idx as f32 * (pill_w + gap), qa_rect.min.y),
                    vec2(pill_w, 52.0),
                );
                let resp = ui.interact(id.with(*key), pr, Sense::Click);
                if resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let bg = if *active {
                    tokens.imessage_blue_solid
                } else if resp.hovered {
                    ui.surface.strong_fill_color()
                } else {
                    modal_card_fill(tokens)
                };
                let fg = if *active {
                    Color::WHITE
                } else {
                    ui.surface.text_color()
                };
                let icon_c = if *active {
                    Color::WHITE
                } else {
                    tokens.imessage_blue_solid
                };
                ui.painter().fill(pr, Corner::Radius(14.0), bg);
                ui.painter().stroke(pr, Corner::Radius(14.0), 1.0, modal_card_stroke(tokens));
                let ic_center = vec2(pr.center().x, pr.min.y + 19.0);
                match icon_kind {
                    QuickIcon::Bell => {
                        if is_muted {
                            paint_icon(ui, ic_center, 16.0, MsgIcon::BellSlash, icon_c);
                        } else {
                            ui.painter().icon(ic_center, 16.0, Icon::Bell, icon_c);
                        }
                    }
                    QuickIcon::Pin => paint_icon(ui, ic_center, 15.0, MsgIcon::Pin, icon_c),
                    QuickIcon::Search => ui.painter().icon(ic_center, 16.0, Icon::Search, icon_c),
                    QuickIcon::Pq3 => {
                        paint_icon(ui, ic_center, 16.0, MsgIcon::ShieldCheckPq3, tokens.pq3_verified_pill_fg);
                    }
                }
                let ll = ui.layout_text(label, &TextStyle::new(11.0).weight(Weight::Medium));
                ui.painter().text(
                    vec2(pr.center().x - ll.size.x * 0.5, pr.max.y - 18.0),
                    &ll,
                    fg,
                );
                if resp.clicked {
                    match idx {
                        0 => toggle_mute = true,
                        1 => toggle_pin = true,
                        2 => open_search_in_chat = true,
                        3 => refresh_pq3 = true,
                        _ => {}
                    }
                }
            }

            // ---- 3. Participants & PQ3 / Tetra Device Security Inspector ----
            ui.horizontal(|ui| {
                ui.strong(&format!("Participants ({})", chat.participants.len()));
                let (enc_lbl, enc_bg, enc_fg) = match chat.encryption {
                    EncryptionTier::Pq3Tetra => (
                        "PQ3 / Tetra ML-KEM",
                        tokens.pq3_verified_pill_bg,
                        tokens.pq3_verified_pill_fg,
                    ),
                    EncryptionTier::NgmEc => (
                        "NGM-EC P-256",
                        tokens.imessage_blue_solid.alpha(0.16),
                        tokens.imessage_blue_solid,
                    ),
                    EncryptionTier::LegacyPair => (
                        "Legacy Pair",
                        tokens.status_warning.alpha(0.18),
                        tokens.status_warning,
                    ),
                    EncryptionTier::Unknown => (
                        "Unverified",
                        modal_card_fill(tokens),
                        ui.surface.secondary_color(),
                    ),
                };
                let el = ui.layout_text(enc_lbl, &TextStyle::new(10.5).weight(Weight::Semibold));
                let br = ui.allocate(vec2(el.size.x + 18.0, 20.0));
                ui.painter().fill(br, Corner::Capsule, enc_bg);
                ui.painter().text_centered(br, &el, enc_fg, 1.0);
            });

            for uri in &chat.participants {
                let devices: Vec<&StoredPeerDevice> = chat
                    .peer_devices
                    .iter()
                    .filter(|d| &d.participant == uri)
                    .collect();
                let expanded = sheet.expanded_participants.contains(uri);
                let name = state.display_name_for(uri);
                let pretty = pretty_handle(uri);
                let av_path = find_contact(state, uri).and_then(|c| c.avatar_path.as_deref());
                let av_img = try_texture(ui.ctx, textures, av_path, ImageRole::Avatar);

                let row_w = ui.available_width();
                let row_r = ui.allocate(vec2(row_w, 48.0));
                let row_resp = ui.interact(id.with(("part_row", uri)), row_r, Sense::Click);
                if row_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let card_bg = if row_resp.hovered {
                    ui.surface.fill_color()
                } else {
                    modal_card_fill(tokens)
                };
                ui.painter().fill(row_r, Corner::Radius(14.0), card_bg);
                ui.painter()
                    .stroke(row_r, Corner::Radius(14.0), 1.0, modal_card_stroke(tokens));

                let av_r = Rect::from_min_size(
                    vec2(row_r.min.x + 10.0, row_r.center().y - 16.0),
                    Vec2::splat(32.0),
                );
                AvatarPainter::paint_avatar(ui, av_r, &name, uri, av_img, tokens);

                let tc = ui.surface.text_color();
                let sc = ui.surface.secondary_color();
                let nl = ui.layout_text(
                    &truncate_chars(&name, 22),
                    &TextStyle::new(13.5).weight(Weight::Semibold),
                );
                let pl = ui.layout_text(&truncate_chars(&pretty, 26), &TextStyle::new(11.0));
                ui.painter().text(vec2(av_r.max.x + 10.0, row_r.min.y + 7.0), &nl, tc);
                ui.painter().text(vec2(av_r.max.x + 10.0, row_r.min.y + 25.0), &pl, sc);

                // Device count pill + expand chevron (+ Remove button for groups with >= 3)
                let mut rx = row_r.max.x - 10.0;
                let chev_icon = if expanded {
                    Icon::ChevronDown
                } else {
                    Icon::ChevronRight
                };
                ui.painter()
                    .icon(vec2(rx - 7.0, row_r.center().y), 13.0, chev_icon, sc);
                rx -= 22.0;

                if chat.is_group && chat.participants.len() >= 3 {
                    let rm_r = Rect::from_center_size(vec2(rx - 11.0, row_r.center().y), Vec2::splat(22.0));
                    let rm_resp = ui.interact(id.with(("rm_part", uri)), rm_r, Sense::Click);
                    if rm_resp.hovered {
                        ui.ctx.cursor = Cursor::Pointer;
                        ui.painter().fill(rm_r, Corner::Capsule, tokens.destructive_red.alpha(0.18));
                    }
                    ui.painter().icon(rm_r.center(), 12.0, Icon::Minus, tokens.destructive_red);
                    if rm_resp.clicked {
                        remove_participant_uri = Some(uri.clone());
                    }
                    rx -= 28.0;
                }

                let dev_badge = if devices.is_empty() {
                    "No keys".to_owned()
                } else if devices.len() == 1 {
                    "1 device".to_owned()
                } else {
                    format!("{} devices", devices.len())
                };
                let dl = ui.layout_text(&dev_badge, &TextStyle::new(11.0).weight(Weight::Medium));
                let has_pq3 = devices.iter().any(|d| d.supports_tetra);
                let d_bg = if has_pq3 {
                    tokens.pq3_verified_pill_bg
                } else {
                    ui.surface.fill_color()
                };
                let d_fg = if has_pq3 {
                    tokens.pq3_verified_pill_fg
                } else {
                    sc
                };
                let dr = Rect::from_min_size(
                    vec2(rx - dl.size.x - 14.0, row_r.center().y - 10.0),
                    vec2(dl.size.x + 14.0, 20.0),
                );
                ui.painter().fill(dr, Corner::Capsule, d_bg);
                ui.painter().text_centered(dr, &dl, d_fg, 1.0);

                if row_resp.clicked {
                    if expanded {
                        sheet.expanded_participants.remove(uri);
                    } else {
                        sheet.expanded_participants.insert(uri.clone());
                    }
                }

                // Expanded PQ3/Tetra per-device cryptographic inspection cards
                if expanded {
                    if devices.is_empty() {
                        ui.caption("  No cached IDS prekeys — click Refresh PQ3 to query.");
                    } else {
                        for (dev_idx, dev) in devices.iter().enumerate() {
                            paint_peer_device_card(ui, dev, dev_idx + 1, tokens);
                        }
                    }
                }
            }

            // Add participant bar for group chats
            if chat.is_group {
                ui.horizontal(|ui| {
                    ui.spacing = 8.0;
                    let fw = (ui.available_width() - 86.0).max(140.0);
                    let r = ui.add(
                        TextEdit::new(&mut sheet.add_participant_input)
                            .hint("Add email or phone…")
                            .width(fw),
                    );
                    if r.focused && ui.ctx.input.take_key(Key::Enter) {
                        add_participant_now = true;
                    }
                    if ui.add(Button::new("Add").icon(Icon::Plus).small().width(78.0)).clicked {
                        add_participant_now = true;
                    }
                });
            }

            ui.separator();

            // ---- 4. Shared Media / Files / Links Gallery ----
            let tab_w = ui.available_width();
            ui.add(Segmented::new(&mut sheet.media_tab, &["Photos", "Files", "Links"]).width(tab_w));

            match sheet.media_tab {
                0 => {
                    if shared_photos.is_empty() {
                        ui.caption("No shared photos in this conversation yet.");
                    } else {
                        let grid_w = ui.available_width();
                        let col_gap = 8.0_f32;
                        let cols = 3usize;
                        let cell_size = ((grid_w - col_gap * 2.0) / cols as f32).max(60.0);
                        let rows = shared_photos.len().div_ceil(cols);
                        let grid_h = rows as f32 * cell_size + (rows.saturating_sub(1)) as f32 * col_gap;
                        let grid_rect = ui.allocate(vec2(grid_w, grid_h));

                        for (idx, (msg_guid, att_guid, path, _fname)) in shared_photos.iter().enumerate() {
                            let c = idx % cols;
                            let r = idx / cols;
                            let cell = Rect::from_min_size(
                                vec2(
                                    grid_rect.min.x + c as f32 * (cell_size + col_gap),
                                    grid_rect.min.y + r as f32 * (cell_size + col_gap),
                                ),
                                Vec2::splat(cell_size),
                            );
                            let resp = ui.interact(
                                id.with(("shared_photo", att_guid)),
                                cell,
                                Sense::Click,
                            );
                            if resp.hovered {
                                ui.ctx.cursor = Cursor::Pointer;
                            }
                            let img = try_texture(ui.ctx, textures, Some(path.as_path()), ImageRole::TimelineThumb);
                            if let Some(img_id) = img {
                                ui.painter().image(
                                    cell,
                                    Corner::Radius(12.0),
                                    img_id,
                                    rect(0.0, 0.0, 1.0, 1.0),
                                    Color::WHITE,
                                );
                            } else {
                                let ph_c = ui.surface.secondary_color();
                                ui.painter().fill(cell, Corner::Radius(12.0), modal_card_fill(tokens));
                                ui.painter().icon(cell.center(), 22.0, Icon::Photo, ph_c);
                            }
                            if resp.hovered {
                                ui.painter().stroke(
                                    cell,
                                    Corner::Radius(12.0),
                                    2.0,
                                    tokens.imessage_blue_solid,
                                );
                            }
                            if resp.clicked {
                                open_lightbox = Some((msg_guid.clone(), att_guid.clone(), path.clone()));
                            }
                        }
                    }
                }
                1 => {
                    if shared_files.is_empty() {
                        ui.caption("No shared files in this conversation yet.");
                    } else {
                        for (msg_guid, att_guid, fname, size, local_path) in &shared_files {
                            let fw = ui.available_width();
                            let fr = ui.allocate(vec2(fw, 46.0));
                            let resp = ui.interact(id.with(("shared_file", att_guid)), fr, Sense::Click);
                            if resp.hovered {
                                ui.ctx.cursor = Cursor::Pointer;
                            }
                            ui.painter().fill(fr, Corner::Radius(12.0), modal_card_fill(tokens));
                            ui.painter().icon(
                                vec2(fr.min.x + 22.0, fr.center().y),
                                18.0,
                                Icon::Folder,
                                tokens.imessage_blue_solid,
                            );
                            let tc = ui.surface.text_color();
                            let sc = ui.surface.secondary_color();
                            let nl = ui.layout_text(
                                &truncate_chars(fname, 28),
                                &TextStyle::new(13.0).weight(Weight::Medium),
                            );
                            let sl = ui.layout_text(&format_bytes(*size), &TextStyle::new(11.0));
                            ui.painter().text(vec2(fr.min.x + 42.0, fr.min.y + 6.0), &nl, tc);
                            ui.painter().text(vec2(fr.min.x + 42.0, fr.min.y + 24.0), &sl, sc);
                            if local_path.is_none() {
                                ui.painter().icon(
                                    vec2(fr.max.x - 20.0, fr.center().y),
                                    16.0,
                                    Icon::Download,
                                    tokens.imessage_blue_solid,
                                );
                                if resp.clicked {
                                    backend.send(BackendCommand::DownloadAttachment {
                                        chat_id: chat.id.clone(),
                                        msg_guid: msg_guid.clone(),
                                        attachment_guid: att_guid.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {
                    if shared_links.is_empty() {
                        ui.caption("No shared links in this conversation yet.");
                    } else {
                        for (idx, (title, url)) in shared_links.iter().enumerate() {
                            let lw = ui.available_width();
                            let lr = ui.allocate(vec2(lw, 46.0));
                            let resp = ui.interact(id.with(("shared_link", idx)), lr, Sense::Click);
                            if resp.hovered {
                                ui.ctx.cursor = Cursor::Pointer;
                            }
                            ui.painter().fill(lr, Corner::Radius(12.0), modal_card_fill(tokens));
                            ui.painter().icon(
                                vec2(lr.min.x + 22.0, lr.center().y),
                                16.0,
                                Icon::Link,
                                tokens.imessage_blue_solid,
                            );
                            let tc = ui.surface.text_color();
                            let tl = ui.layout_text(
                                &truncate_chars(title, 34),
                                &TextStyle::new(13.0).weight(Weight::Medium),
                            );
                            let ul = ui.layout_text(&truncate_chars(url, 40), &TextStyle::new(11.0));
                            ui.painter().text(vec2(lr.min.x + 40.0, lr.min.y + 6.0), &tl, tc);
                            ui.painter().text(
                                vec2(lr.min.x + 40.0, lr.min.y + 24.0),
                                &ul,
                                tokens.imessage_blue_solid,
                            );
                            if resp.clicked {
                                ui.ctx.host_commands.push(HostCommand::OpenUrl(url.clone()));
                            }
                        }
                    }
                }
            }
        });

    // Apply deferred actions outside UI borrow
    if toggle_mute {
        state.toggle_mute(&chat.id);
    }
    if toggle_pin {
        state.toggle_pin(&chat.id);
    }
    if open_search_in_chat {
        state.in_chat_search_query = Some(String::new());
        close_sheet = true;
    }
    if refresh_pq3 {
        for uri in &chat.participants {
            backend.send(BackendCommand::QueryHandle { uri: uri.clone() });
        }
        ctx.toast(Some(Icon::Check), "Refreshing PQ3 prekeys…");
    }
    if save_group_name && chat.is_group {
        let new_name = sheet.name_input.trim().to_owned();
        if !new_name.is_empty() {
            backend.send(BackendCommand::RenameGroup {
                chat_id: chat.id.clone(),
                recipients: chat.participants.clone(),
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                new_name: new_name.clone(),
            });
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.display_title = new_name;
            }
        }
    }
    if save_contact && !chat.is_group {
        if let Some(uri) = chat.participants.first().cloned() {
            let existing = find_contact(state, &uri).cloned();
            let entry = ContactEntry {
                uri: uri.clone(),
                display_name: sheet.name_input.trim().to_owned(),
                nickname: {
                    let n = sheet.nickname_input.trim();
                    if n.is_empty() {
                        None
                    } else {
                        Some(n.to_owned())
                    }
                },
                avatar_path: existing.as_ref().and_then(|e| e.avatar_path.clone()),
                color_seed: existing
                    .map(|e| e.color_seed)
                    .unwrap_or_else(|| color_seed_for(&uri)),
            };
            state.contacts.insert(uri.clone(), entry.clone());
            let new_title = state.display_name_for(&uri);
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.display_title = new_title;
            }
            backend.send(BackendCommand::UpsertContact(entry));
            ctx.toast(Some(Icon::Check), "Contact saved");
        }
    }
    if pick_group_photo && chat.is_group {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose Group Photo")
            .add_filter("Images", &["png", "jpg", "jpeg", "webp"])
            .pick_file()
        {
            backend.send(BackendCommand::SetGroupPhoto {
                chat_id: chat.id.clone(),
                recipients: chat.participants.clone(),
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                group_version: chat.group_version,
                photo_path: Some(path.clone()),
            });
            if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
                c.group_photo_path = Some(path);
            }
        }
    }
    if clear_group_photo && chat.is_group {
        backend.send(BackendCommand::SetGroupPhoto {
            chat_id: chat.id.clone(),
            recipients: chat.participants.clone(),
            group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
            group_version: chat.group_version,
            photo_path: None,
        });
        if let Some(c) = state.chats.iter_mut().find(|c| c.id == chat.id) {
            c.group_photo_path = None;
        }
    }
    if let Some(rm_uri) = remove_participant_uri {
        let mut new_list = chat.participants.clone();
        new_list.retain(|p| p != &rm_uri);
        backend.send(BackendCommand::UpdateGroupParticipants {
            chat_id: chat.id.clone(),
            old_recipients: chat.participants.clone(),
            new_recipients: new_list,
            group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
            group_version: chat.group_version,
            group_name: Some(chat.display_title.clone()),
        });
    }
    if add_participant_now && chat.is_group {
        let norm = normalize_handle(&sheet.add_participant_input);
        if !norm.is_empty() && !chat.participants.iter().any(|p| p.eq_ignore_ascii_case(&norm)) {
            let mut new_list = chat.participants.clone();
            new_list.push(norm.clone());
            backend.send(BackendCommand::UpdateGroupParticipants {
                chat_id: chat.id.clone(),
                old_recipients: chat.participants.clone(),
                new_recipients: new_list,
                group_id: chat.group_id.clone().unwrap_or_else(|| chat.id.clone()),
                group_version: chat.group_version,
                group_name: Some(chat.display_title.clone()),
            });
            backend.send(BackendCommand::QueryHandle { uri: norm });
            sheet.add_participant_input.clear();
        }
    }
    if let Some(target) = open_lightbox {
        state.lightbox_target = Some(target);
        close_sheet = true;
    }
    if close_sheet {
        state.group_info_open = false;
    }
}

fn paint_peer_device_card(
    ui: &mut Ui,
    dev: &StoredPeerDevice,
    device_num: usize,
    tokens: &ThemeTokens,
) {
    let w = ui.available_width();
    let card_r = ui.allocate(vec2(w, 78.0));
    let inset_r = Rect {
        min: vec2(card_r.min.x + 14.0, card_r.min.y),
        max: card_r.max,
    };
    ui.painter()
        .fill(inset_r, Corner::Radius(12.0), modal_card_fill(tokens));
    ui.painter()
        .stroke(inset_r, Corner::Radius(12.0), 1.0, modal_card_stroke(tokens));

    let x0 = inset_r.min.x + 10.0;
    let y0 = inset_r.min.y + 8.0;

    // Row 1: Device # + PQ3 / Tetra ML-KEM badge
    let dev_lbl = format!("Apple Device #{device_num}");
    let dl = ui.layout_text(&dev_lbl, &TextStyle::new(12.0).weight(Weight::Semibold));
    let tc = ui.surface.text_color();
    let sc = ui.surface.secondary_color();
    ui.painter().text(vec2(x0, y0), &dl, tc);

    let (tier_lbl, tier_bg, tier_fg, show_shield) = if dev.supports_tetra {
        (
            "PQ3 / Tetra ML-KEM",
            tokens.pq3_verified_pill_bg,
            tokens.pq3_verified_pill_fg,
            true,
        )
    } else if dev.supports_ngm {
        (
            "NGM-EC P-256",
            tokens.imessage_blue_solid.alpha(0.16),
            tokens.imessage_blue_solid,
            false,
        )
    } else {
        (
            "Legacy Pair",
            tokens.status_warning.alpha(0.18),
            tokens.status_warning,
            false,
        )
    };
    let tl = ui.layout_text(tier_lbl, &TextStyle::new(10.5).weight(Weight::Semibold));
    let pad_l = if show_shield { 20.0 } else { 8.0 };
    let badge_w = tl.size.x + pad_l + 8.0;
    let badge_r = Rect::from_min_size(
        vec2(inset_r.max.x - 10.0 - badge_w, y0 - 2.0),
        vec2(badge_w, 18.0),
    );
    ui.painter().fill(badge_r, Corner::Capsule, tier_bg);
    if show_shield {
        paint_icon(
            ui,
            vec2(badge_r.min.x + 10.0, badge_r.center().y),
            10.5,
            MsgIcon::ShieldCheckPq3,
            tier_fg,
        );
    }
    ui.painter().text(
        vec2(badge_r.min.x + pad_l, badge_r.center().y - tl.size.y * 0.5),
        &tl,
        tier_fg,
    );

    // Row 2: NGM version · KT version · Push token prefix (monospace)
    let token_prefix: String = dev.push_token_hex.chars().take(12).collect();
    let ngm_str = dev
        .capabilities
        .ngm_version
        .map(|v| format!("NGM v{v}"))
        .unwrap_or_else(|| "NGM n/a".to_owned());
    let kt_str = dev
        .capabilities
        .kt_version
        .map(|v| format!("KT v{v}"))
        .unwrap_or_else(|| "KT n/a".to_owned());
    let meta = format!("{ngm_str} · {kt_str} · Push {token_prefix}…");
    let ml = ui.layout_text(&meta, &TextStyle::new(11.0).mono());
    ui.painter().text(vec2(x0, y0 + 21.0), &ml, sc);

    // Row 3: Capability pills
    let caps = &dev.capabilities;
    let mut cap_tags: Vec<&str> = Vec::new();
    if caps.supports_emoji_tapbacks {
        cap_tags.push("Emoji Tapbacks");
    }
    if caps.supports_typing {
        cap_tags.push("Typing");
    }
    if caps.supports_media_v2 {
        cap_tags.push("Media v2");
    }
    if caps.supports_balloons {
        cap_tags.push("Balloons");
    }
    if caps.supports_certified_delivery {
        cap_tags.push("Cert Delivery");
    }

    let mut cx = x0;
    let cy = y0 + 44.0;
    let cap_bg = ui.surface.fill_color();
    for tag in cap_tags {
        let cl = ui.layout_text(tag, &TextStyle::new(10.0).weight(Weight::Medium));
        let pw = cl.size.x + 12.0;
        if cx + pw > inset_r.max.x - 8.0 {
            break;
        }
        let pr = Rect::from_min_size(vec2(cx, cy), vec2(pw, 18.0));
        ui.painter().fill(pr, Corner::Capsule, cap_bg);
        ui.painter().text_centered(pr, &cl, sc, 1.0);
        cx += pw + 5.0;
    }
}

enum QuickIcon {
    Bell,
    Pin,
    Search,
    Pq3,
}
