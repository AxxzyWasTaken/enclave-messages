//! Floating macOS 26 Tahoe Liquid Glass left sidebar: top chrome, search + full-text results,
//! 3×3 pinned conversations grid with unread mini speech bubbles, and virtualized 64pt chat list.

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use messages_theme::{MsgIcon, TextureCache, format_relative_time, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, ChatSummary, ConnectionState, ContactEntry, GlassPresets,
    ReceiptKind, ThemeTokens, UiState, pretty_handle,
};
use rust_glass::context::Cursor;
use rust_glass::prelude::{
    Button, Color, Context, Corner, Icon, Id, MenuItem, Order, Panel, Rect, ScrollArea, Sense,
    TextEdit, TextStyle, Tuning, Ui, Vec2, Weight, alert, context_menu, modal, vec2,
};

use crate::helpers::{
    SearchResults, color_seed_for, compute_pinned_grid_layout, filter_chats_and_messages,
    find_contact, first_name_label, paint_chat_avatar, truncate_chars,
};

/// Conversation list filter mode for the left sidebar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SidebarFilter {
    #[default]
    All,
    Unread,
}

/// Count conversations with at least one unread message.
pub fn unread_chat_count(chats: &[ChatSummary]) -> usize {
    chats.iter().filter(|c| c.unread_count > 0).count()
}

/// Return indices into `chats` sorted newest-first and filtered by `filter`.
pub fn filtered_chat_indices(chats: &[ChatSummary], filter: SidebarFilter) -> Vec<usize> {
    let mut indices: Vec<usize> = chats
        .iter()
        .enumerate()
        .filter(|(_, c)| match filter {
            SidebarFilter::All => true,
            SidebarFilter::Unread => c.unread_count > 0,
        })
        .map(|(idx, _)| idx)
        .collect();
    indices.sort_by(|&a, &b| {
        chats[b]
            .last_message_ns
            .unwrap_or(0)
            .cmp(&chats[a].last_message_ns.unwrap_or(0))
            .then_with(|| chats[a].id.cmp(&chats[b].id))
    });
    indices
}

/// Single-pass zero-allocation summary of `chats` returning
/// `(unread_chat_count, order_and_unread_hash, newest_chat_unix_s)`.
fn chat_list_summary(chats: &[ChatSummary]) -> (usize, u64, u64) {
    let mut unread_chats = 0usize;
    let mut newest_ns = 0u64;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for c in chats {
        let ts = c.last_message_ns.unwrap_or(0);
        if ts > newest_ns {
            newest_ns = ts;
        }
        let has_unread = c.unread_count > 0;
        if has_unread {
            unread_chats += 1;
        }
        h ^= ts.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ u64::from(has_unread).wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ (c.id.len() as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
        h = h.rotate_left(17).wrapping_mul(0x0000_0100_0000_01b3);
    }
    (unread_chats, h, newest_ns / 1_000_000_000)
}

/// Persistent UI controller state for the floating Liquid Glass left sidebar.
#[derive(Clone, Debug, Default)]
pub struct SidebarState {
    /// Active conversation list filter (`All` vs `Unread`).
    pub filter: SidebarFilter,
    /// Optional deterministic Unix timestamp (seconds) for relative time labels in QA snapshots.
    pub now_unix_s: Option<u64>,
    /// Set to `true` by the app shell (e.g. `Ctrl+K` / `Ctrl+F`) to focus the sidebar search bar.
    pub focus_search_req: bool,
    /// When the user clicks the Doctor/status indicator, requests opening Settings on this tab index.
    pub requested_settings_tab: Option<usize>,
    /// Pending local-delete confirmation `(chat_id, display_title)`.
    pub pending_delete_chat: Option<(String, String)>,
    /// Quick inline Contact Editor modal target `(uri, display_name, nickname, avatar_path)`.
    pub editing_contact_uri: Option<String>,
    pub editing_contact_name: String,
    pub editing_contact_nickname: String,
    pub editing_contact_avatar: Option<std::path::PathBuf>,
    /// Active drag-reorder source index inside `state.pinned_chat_ids`.
    dragging_pin_index: Option<usize>,
    /// Cached widget id of the search `TextEdit` for keyboard focus routing.
    search_field_id: Option<Id>,
    /// Whether the sidebar search `TextEdit` currently holds focus.
    search_focused: bool,
    /// Memoized sidebar search results keyed by `(query, chats, loaded_msgs, contacts, data_rev)`.
    cached_search_key: Option<(String, usize, usize, usize, u64)>,
    cached_search_at_s: f64,
    cached_search_results: SearchResults,
    /// Memoized sorted conversation indices keyed by `(filter, chats_rev, chats_len, unread_total, summary_hash)`.
    cached_sorted_key: Option<(SidebarFilter, u64, usize, usize, u64)>,
    cached_sorted_indices: Vec<usize>,
    /// Memoized `(pin_slot, chat_idx)` pairs keyed by `(filter, chats_rev, chats_len, summary_hash, pins_hash)`.
    cached_pinned_key: Option<(SidebarFilter, u64, usize, u64, u64)>,
    cached_pinned_indices: Vec<(usize, usize)>,
}

impl SidebarState {
    /// Create a fresh [`SidebarState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Take any pending settings tab jump requested by clicking the connection/Doctor indicator.
    pub fn take_requested_settings_tab(&mut self) -> Option<usize> {
        self.requested_settings_tab.take()
    }

    /// Return the widget `Id` of the sidebar search input if it currently holds keyboard focus.
    pub fn focused_input_id(&self) -> Option<Id> {
        self.search_focused.then_some(self.search_field_id).flatten()
    }

    /// Clear cached focus flags when the sidebar is hidden (e.g. collapsed compact drawer).
    pub fn clear_focus_tracking(&mut self) {
        self.search_focused = false;
    }

    fn resolve_now_unix_s(&self, newest_chat_unix_s: u64) -> u64 {
        if let Some(ts) = self.now_unix_s {
            return ts;
        }
        let sys_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_798_062_120);
        sys_now.max(newest_chat_unix_s)
    }
}

/// Deferred sidebar actions collected during immutable borrows of `state.chats` and applied cleanly.
enum SidebarAction {
    SelectChat { chat_id: String, jump_guid: Option<String> },
    TogglePin(String),
    ToggleMute(String),
    MarkRead(String),
    OpenGroupInfo(String),
    OpenContactEditor(String),
    CopyHandle(String),
    PromptDelete(String, String),
    ReorderPin { from: usize, to: usize },
}

/// Paint the floating macOS 26 Tahoe Liquid Glass sidebar in `Order::Bar`.
#[allow(clippy::too_many_arguments)]
pub fn paint_sidebar(
    ctx: &mut Context,
    sidebar: &mut SidebarState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    rect: Rect,
) {
    let (unread_total, chats_order_hash, newest_chat_unix_s) = chat_list_summary(&state.chats);
    let now_unix_s = sidebar.resolve_now_unix_s(newest_chat_unix_s);

    // Invisible right-edge resize handle (`240..=380 pt`).
    let handle_rect = if tokens.is_flat() {
        Rect::from_min_size(
            vec2(rect.max.x - 3.0, rect.min.y),
            vec2(6.0, rect.height().max(20.0)),
        )
    } else {
        Rect::from_min_size(
            vec2(rect.max.x + 2.0, rect.min.y + 12.0),
            vec2(8.0, (rect.height() - 24.0).max(20.0)),
        )
    };
    let resize_layer = ctx.layer(Id::new("sidebar_resize_handle"), Order::Bar);
    let resize_resp = ctx.interact(
        Id::new("sidebar_resize_drag"),
        handle_rect,
        Rect::EVERYTHING,
        resize_layer,
        Sense::Drag,
    );
    if resize_resp.hovered || resize_resp.held {
        ctx.cursor = Cursor::ResizeHorizontal;
    }
    if resize_resp.held {
        if let Some(p) = resize_resp.pointer {
            let new_w = (p.x - rect.min.x).clamp(240.0, 380.0);
            if (new_w - state.sidebar_width).abs() > 0.5 {
                state.sidebar_width = new_w;
                ctx.request_repaint();
            }
        }
    }

    let mut actions: Vec<SidebarAction> = Vec::new();
    let mut open_settings_doctor = false;
    let mut open_settings_general = false;
    let mut start_new_chat = false;
    let mut open_setup = false;

    let panel_corner = tokens.panel_corner();
    let pill_corner = tokens.pill_corner();
    let row_corner = tokens.row_corner();
    let is_flat = tokens.is_flat();

    Panel::new("messages_sidebar", rect)
        .order(Order::Bar)
        .material(glass.sidebar)
        .corner(panel_corner)
        .padding(12.0)
        .show(ctx, |ui| {
            ui.spacing = 8.0;

            // ---- 1. Top Header Bar ("Messages" + Status Dot + Settings + Compose) ----
            let top_w = ui.available_width();
            let top_rect = ui.allocate(vec2(top_w, 32.0));
            let title_style = TextStyle::new(18.0).weight(Weight::Bold);
            let title_layout = ui.layout_text("Messages", &title_style);
            let title_color = ui.surface.text_color();
            ui.painter().text(
                vec2(top_rect.min.x + 4.0, top_rect.center().y - title_layout.size.y * 0.5),
                &title_layout,
                title_color,
            );

            // Right-side circular controls: [Status Dot] [Settings] [Compose]
            let btn_d = 28.0_f32;
            let gap = 6.0_f32;
            let compose_rect = Rect::from_min_size(
                vec2(top_rect.max.x - btn_d, top_rect.center().y - btn_d * 0.5),
                Vec2::splat(btn_d),
            );
            let settings_rect = Rect::from_min_size(
                vec2(compose_rect.min.x - gap - btn_d, top_rect.center().y - btn_d * 0.5),
                Vec2::splat(btn_d),
            );
            let dot_hit = Rect::from_min_size(
                vec2(settings_rect.min.x - gap - 22.0, top_rect.center().y - 11.0),
                Vec2::splat(22.0),
            );

            state.marks.set("sidebar_status_dot", dot_hit);
            state.marks.set("sidebar_settings_btn", settings_rect);
            state.marks.set("sidebar_compose_btn", compose_rect);

            // Status dot button
            let (dot_color, dot_tooltip) = connection_dot_style(&state.connection, tokens);
            let dot_resp = ui.interact(Id::new("sidebar_status_dot"), dot_hit, Sense::Click);
            if dot_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let dot_hov = ui.ctx.animate_bool(dot_resp.id.with("h"), dot_resp.hovered, Tuning::SNAP);
            if dot_hov > 0.01 {
                let bg = ui.surface.fill_color().fade(dot_hov);
                ui.painter().fill(dot_hit, Corner::Capsule, bg);
            }
            // Soft outer halo + crisp 8.5pt status dot
            let halo = Rect::from_center_size(dot_hit.center(), Vec2::splat(13.5));
            let core = Rect::from_center_size(dot_hit.center(), Vec2::splat(8.5));
            ui.painter().fill(halo, Corner::Capsule, dot_color.alpha(0.24));
            ui.painter().fill(core, Corner::Capsule, dot_color);
            if dot_resp.clicked {
                if matches!(state.connection, ConnectionState::NeedsSetup(_)) {
                    open_setup = true;
                } else {
                    open_settings_doctor = true;
                }
            }
            dot_resp.on_hover_text(ui, &dot_tooltip);

            // Settings icon button
            let set_resp = ui.interact(Id::new("sidebar_settings_btn"), settings_rect, Sense::Click);
            if set_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let set_hov = ui.ctx.animate_bool(set_resp.id.with("h"), set_resp.hovered, Tuning::SNAP);
            let set_bg = ui.surface.fill_color().fade(0.70 + 0.55 * set_hov);
            let set_fg = ui.surface.text_color();
            ui.painter().fill(settings_rect, pill_corner, set_bg);
            ui.painter().icon(settings_rect.center(), 15.5, Icon::Gear, set_fg);
            if set_resp.clicked {
                open_settings_general = true;
            }
            set_resp.on_hover_text(ui, "Settings (Ctrl+,)");

            // Compose icon button (MsgIcon::ComposeSquarePencil)
            let comp_resp = ui.interact(Id::new("sidebar_compose_btn"), compose_rect, Sense::Click);
            if comp_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let comp_hov = ui.ctx.animate_bool(comp_resp.id.with("h"), comp_resp.hovered, Tuning::SNAP);
            let comp_bg = if state.composing_new_chat {
                tokens.imessage_blue_solid
            } else {
                ui.surface.fill_color().fade(0.75 + 0.55 * comp_hov)
            };
            let comp_fg = if state.composing_new_chat {
                Color::WHITE
            } else {
                tokens.imessage_blue_solid
            };
            ui.painter().fill(compose_rect, pill_corner, comp_bg);
            paint_icon(ui, compose_rect.center(), 15.5, MsgIcon::ComposeSquarePencil, comp_fg);
            if comp_resp.clicked {
                start_new_chat = true;
            }
            comp_resp.on_hover_text(ui, "New Message (Ctrl+N)");

            // ---- 2. Liquid Glass Search Pill ----
            let search_w = ui.available_width();
            let search_resp = ui.add(
                TextEdit::new(&mut state.search_query)
                    .hint("Search")
                    .search()
                    .width(search_w),
            );
            sidebar.search_field_id = Some(search_resp.id);
            sidebar.search_focused = search_resp.focused;
            state.marks.set("sidebar_search", search_resp.rect);
            if sidebar.focus_search_req {
                ui.ctx.set_focus(Some(search_resp.id));
                sidebar.search_focused = true;
                sidebar.focus_search_req = false;
            }

            // Reserve 28pt at the bottom for the compact connection/Doctor status strip.
            let body_height = (ui.available_height() - 32.0).max(80.0);

            // ---- 3. Search Results OR Pinned Grid + Virtualized Conversation List ----
            if !state.search_query.trim().is_empty() {
                let loaded_msgs: usize =
                    state.messages_by_chat.values().map(Vec::len).sum();
                let query_changed = sidebar
                    .cached_search_key
                    .as_ref()
                    .is_none_or(|k| k.0 != state.search_query);
                let data_changed = sidebar.cached_search_key.as_ref().is_none_or(|k| {
                    k.0 != state.search_query
                        || k.1 != state.chats.len()
                        || k.2 != loaded_msgs
                        || k.3 != state.contacts.len()
                        || k.4 != state.data_revision
                });
                let now_s = ui.ctx.time;
                // Recompute immediately whenever the user edits the query; throttle background
                // data-driven refreshes to at most once per 0.35s so bursty incoming traffic
                // never rescans all loaded messages every frame.
                let throttle_elapsed =
                    (now_s - sidebar.cached_search_at_s) >= 0.35 || now_s < sidebar.cached_search_at_s;
                if query_changed || (data_changed && throttle_elapsed) {
                    sidebar.cached_search_results =
                        filter_chats_and_messages(state, &state.search_query, 50);
                    sidebar.cached_search_key = Some((
                        state.search_query.clone(),
                        state.chats.len(),
                        loaded_msgs,
                        state.contacts.len(),
                        state.data_revision,
                    ));
                    sidebar.cached_search_at_s = now_s;
                } else if data_changed {
                    // Schedule a single deferred refresh once the 0.35s throttle window expires
                    // so open search results never remain stale in an idle window.
                    let rem = (0.35 - (now_s - sidebar.cached_search_at_s)).clamp(0.02, 0.35);
                    ui.ctx
                        .request_repaint_after(std::time::Duration::from_secs_f64(rem));
                }
                let results = &sidebar.cached_search_results;
                ScrollArea::new()
                    .id("sidebar_search_scroll")
                    .height(body_height)
                    .fade(
                        if is_flat { 0.0 } else { 8.0 },
                        if is_flat { 0.0 } else { 14.0 },
                    )
                    .show(ui, |ui| {
                        ui.spacing = 4.0;
                        if results.matching_chat_ids.is_empty() && results.message_hits.is_empty() {
                            ui.space(28.0);
                            let c = ui.surface.secondary_color();
                            let st = TextStyle::new(13.0)
                                .weight(Weight::Medium)
                                .align(rust_glass::prelude::TextAlign::Center);
                            ui.styled_text("No matching conversations or messages", st, c);
                            return;
                        }

                        if !results.matching_chat_ids.is_empty() {
                            let hdr = TextStyle::new(11.0).weight(Weight::Semibold);
                            let hdr_c = ui.surface.secondary_color();
                            ui.styled_text("CONVERSATIONS", hdr, hdr_c);
                            for chat_id in &results.matching_chat_ids {
                                if let Some(chat) = state.chats.iter().find(|c| &c.id == chat_id) {
                                    let row_w = ui.available_width();
                                    let row_rect = ui.allocate(vec2(row_w, 52.0));
                                    let resp = ui.interact(
                                        Id::new(("search_chat_row", &chat.id)),
                                        row_rect,
                                        Sense::Press,
                                    );
                                    if resp.hovered {
                                        ui.ctx.cursor = Cursor::Pointer;
                                        ui.painter().fill(
                                            row_rect,
                                            row_corner,
                                            tokens.sidebar_row_hover,
                                        );
                                    }
                                    let av = Rect::from_min_size(
                                        vec2(row_rect.min.x + 8.0, row_rect.center().y - 18.0),
                                        Vec2::splat(36.0),
                                    );
                                    paint_chat_avatar(ui, textures, state, chat, av, tokens);
                                    let title = truncate_chars(&chat.display_title, 26);
                                    let tl = ui.layout_text(
                                        &title,
                                        &TextStyle::new(13.5).weight(Weight::Semibold),
                                    );
                                    let tc = ui.surface.text_color();
                                    let sc = ui.surface.secondary_color();
                                    ui.painter().text(
                                        vec2(av.max.x + 10.0, row_rect.min.y + 8.0),
                                        &tl,
                                        tc,
                                    );
                                    let clean_prev = chat.last_preview.replace('\u{FFFC}', "");
                                    let sub = truncate_chars(clean_prev.trim(), 32);
                                    let sl = ui.layout_text(&sub, &TextStyle::new(12.0));
                                    ui.painter().text(
                                        vec2(av.max.x + 10.0, row_rect.min.y + 27.0),
                                        &sl,
                                        sc,
                                    );
                                    if resp.clicked {
                                        actions.push(SidebarAction::SelectChat {
                                            chat_id: chat.id.clone(),
                                            jump_guid: None,
                                        });
                                    }
                                }
                            }
                            ui.space(6.0);
                        }

                        if !results.message_hits.is_empty() {
                            let hdr = TextStyle::new(11.0).weight(Weight::Semibold);
                            let hdr_c = ui.surface.secondary_color();
                            ui.styled_text(
                                &format!("MESSAGES ({})", results.message_hits.len()),
                                hdr,
                                hdr_c,
                            );
                            for hit in &results.message_hits {
                                let row_w = ui.available_width();
                                let row_rect = ui.allocate(vec2(row_w, 56.0));
                                let resp = ui.interact(
                                    Id::new(("search_msg_hit", &hit.msg_guid)),
                                    row_rect,
                                    Sense::Click,
                                );
                                if resp.hovered {
                                    ui.ctx.cursor = Cursor::Pointer;
                                    ui.painter().fill(
                                        row_rect,
                                        row_corner,
                                        tokens.sidebar_row_hover,
                                    );
                                }
                                let tc = ui.surface.text_color();
                                let sc = ui.surface.secondary_color();
                                let time_str = format_relative_time(hit.timestamp_ns, now_unix_s);
                                let time_l = ui.layout_text(&time_str, &TextStyle::new(11.0));
                                let title_str = truncate_chars(&hit.chat_title, 22);
                                let title_l = ui.layout_text(
                                    &title_str,
                                    &TextStyle::new(13.0).weight(Weight::Semibold),
                                );
                                ui.painter().text(
                                    vec2(row_rect.min.x + 10.0, row_rect.min.y + 7.0),
                                    &title_l,
                                    tc,
                                );
                                ui.painter().text(
                                    vec2(
                                        row_rect.max.x - 10.0 - time_l.size.x,
                                        row_rect.min.y + 8.0,
                                    ),
                                    &time_l,
                                    sc,
                                );

                                // Render snippet with highlighted match span in iMessage blue.
                                paint_highlighted_snippet(
                                    ui,
                                    vec2(row_rect.min.x + 10.0, row_rect.min.y + 26.0),
                                    row_rect.width() - 20.0,
                                    &hit.snippet,
                                    hit.match_range,
                                    sc,
                                    tokens.imessage_blue_solid,
                                );

                                if resp.clicked {
                                    actions.push(SidebarAction::SelectChat {
                                        chat_id: hit.chat_id.clone(),
                                        jump_guid: Some(hit.msg_guid.clone()),
                                    });
                                }
                            }
                        }
                    });
            } else {
                // ---- Normal Mode: Compact All / Unread Filter Switcher ----
                let filter_w = ui.available_width();
                let filter_r = ui.allocate(vec2(filter_w, 28.0));
                let track_bg = ui.surface.fill_color();
                ui.painter().fill(filter_r, pill_corner, track_bg);
                if is_flat {
                    ui.painter()
                        .stroke(filter_r, pill_corner, 0.75, tokens.card_stroke);
                }

                let unread_label = if unread_total > 0 {
                    format!("Unread ({unread_total})")
                } else {
                    "Unread".to_owned()
                };
                let filter_items = [
                    (SidebarFilter::All, "All".to_owned(), "sidebar_filter_all"),
                    (SidebarFilter::Unread, unread_label, "sidebar_filter_unread"),
                ];
                let seg_w = (filter_w - 4.0) * 0.5;
                for (idx, (mode, label, mark_name)) in filter_items.iter().enumerate() {
                    let seg_r = Rect::from_min_size(
                        vec2(filter_r.min.x + 2.0 + idx as f32 * seg_w, filter_r.min.y + 2.0),
                        vec2(seg_w, 24.0),
                    );
                    state.marks.set(*mark_name, seg_r);
                    let seg_resp =
                        ui.interact(Id::new(("sidebar_filter_pill", idx)), seg_r, Sense::Click);
                    if seg_resp.hovered {
                        ui.ctx.cursor = Cursor::Pointer;
                    }
                    let active = sidebar.filter == *mode;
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
                        &TextStyle::new(12.0).weight(if active {
                            Weight::Semibold
                        } else {
                            Weight::Medium
                        }),
                    );
                    ui.painter().text_centered(seg_r, &tl, fg, 1.0);
                    if seg_resp.clicked && sidebar.filter != *mode {
                        sidebar.filter = *mode;
                        ui.ctx.request_repaint();
                    }
                }

                // ---- Pinned 3×3 Grid (shown in All mode) + Virtualized 64pt Conversation List ----
                let mut pins_hash: u64 = 0xcbf2_9ce4_8422_2325;
                for pid in state.pinned_chat_ids.iter().take(9) {
                    for b in pid.bytes() {
                        pins_hash ^= u64::from(b);
                        pins_hash = pins_hash.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    pins_hash ^= 0xff;
                }
                let pinned_key = (
                    sidebar.filter,
                    state.chats_revision,
                    state.chats.len(),
                    chats_order_hash,
                    pins_hash,
                );
                if sidebar.cached_pinned_key != Some(pinned_key) {
                    sidebar.cached_pinned_indices.clear();
                    if sidebar.filter == SidebarFilter::All {
                        for (pin_idx, pid) in state.pinned_chat_ids.iter().take(9).enumerate() {
                            if let Some(chat_idx) = state.chats.iter().position(|c| &c.id == pid) {
                                sidebar.cached_pinned_indices.push((pin_idx, chat_idx));
                            }
                        }
                    }
                    sidebar.cached_pinned_key = Some(pinned_key);
                }
                let pinned_indices: &[(usize, usize)] = &sidebar.cached_pinned_indices;

                let mut deferred_marks: Vec<(String, Rect)> = Vec::new();
                if !pinned_indices.is_empty() {
                    let avail_w = ui.available_width();
                    let layout = compute_pinned_grid_layout(pinned_indices.len(), avail_w);
                    let grid_rect = ui.allocate(vec2(avail_w, layout.total_height));

                    let mut hovered_drop_slot: Option<usize> = None;

                    for (visual_idx, &(pin_idx, chat_idx)) in pinned_indices.iter().enumerate() {
                        let chat = &state.chats[chat_idx];
                        let cell = layout.cell_rect(grid_rect.min, visual_idx);
                        let is_selected = !state.composing_new_chat
                            && state.selected_chat_id.as_deref() == Some(chat.id.as_str());
                        let is_typing = state
                            .active_typers
                            .get(&chat.id)
                            .is_some_and(|v| !v.is_empty());

                        let tile_id = Id::new(("pinned_tile", &chat.id));
                        let resp = ui.interact(tile_id, cell, Sense::Drag);
                        deferred_marks.push((format!("pinned_tile_{}", chat.id), cell));

                        if resp.hovered {
                            ui.ctx.cursor = Cursor::Pointer;
                        }

                        // Drag-to-reorder detection (6pt slop so normal clicks select instantly)
                        if resp.held {
                            if let Some(p) = resp.pointer {
                                if (p - ui.ctx.input.press_origin).length() > 6.0 {
                                    sidebar.dragging_pin_index = Some(pin_idx);
                                }
                            }
                        }
                        if sidebar.dragging_pin_index.is_some()
                            && ui.ctx.input.pointer.is_some_and(|p| cell.contains(p))
                        {
                            hovered_drop_slot = Some(pin_idx);
                        }

                        // Avatar center at top of tile (extra 7pt top headroom for floating mini-bubble)
                        let av_center =
                            vec2(cell.center().x, cell.min.y + layout.avatar_size * 0.5 + 7.0);
                        let av_rect =
                            Rect::from_center_size(av_center, Vec2::splat(layout.avatar_size));

                        // Hover/drag highlight halo with crisp inner separation ring
                        let is_drop_target = hovered_drop_slot == Some(pin_idx)
                            && sidebar.dragging_pin_index.is_some_and(|src| src != pin_idx);
                        if is_selected || is_drop_target {
                            ui.painter().stroke(
                                av_rect.expand(1.4),
                                Corner::Capsule,
                                1.6,
                                tokens.canvas_backdrop,
                            );
                            ui.painter().stroke(
                                av_rect.expand(3.4),
                                Corner::Capsule,
                                2.2,
                                tokens.imessage_blue_solid,
                            );
                        } else if resp.hovered {
                            ui.painter().fill(
                                cell,
                                row_corner,
                                tokens.sidebar_row_hover,
                            );
                        }

                        paint_chat_avatar(ui, textures, state, chat, av_rect, tokens);

                        // Floating miniature speech-bubble snippet for latest unread / typing
                        if chat.unread_count > 0 || is_typing {
                            let snippet_text = if is_typing {
                                "•••".to_owned()
                            } else {
                                let clean_prev: Cow<'_, str> =
                                    if chat.last_preview.contains('\u{FFFC}') {
                                        Cow::Owned(chat.last_preview.replace('\u{FFFC}', ""))
                                    } else {
                                        Cow::Borrowed(&chat.last_preview)
                                    };
                                truncate_chars(clean_prev.trim(), 10)
                            };
                            if !snippet_text.is_empty() {
                                let bubble_style = TextStyle::new(10.0).weight(Weight::Semibold);
                                let bl = ui.layout_text(&snippet_text, &bubble_style);
                                let bw = (bl.size.x + 12.0).clamp(26.0, cell.width() - 2.0);
                                let bh = 17.0_f32;
                                let br = Rect::from_min_size(
                                    vec2(
                                        (av_rect.max.x - bw * 0.72)
                                            .clamp(cell.min.x, cell.max.x - bw),
                                        (av_rect.min.y - 7.0).max(cell.min.y - 2.0),
                                    ),
                                    vec2(bw, bh),
                                );
                                let pill_bg = if tokens.dark {
                                    if is_flat {
                                        Color::hex(0x31363B)
                                    } else {
                                        Color::hex(0x3A3A3C)
                                    }
                                } else {
                                    Color::WHITE
                                };
                                let pill_fg = if is_typing {
                                    tokens.imessage_blue_solid
                                } else if tokens.dark {
                                    Color::WHITE
                                } else {
                                    Color::BLACK
                                };
                                let mut p = ui.painter();
                                if !is_flat {
                                    p.shadow(br, Corner::Capsule, 6.0, Color::black(0.18));
                                }
                                p.fill(br, pill_corner, pill_bg);
                                if is_flat || !tokens.dark {
                                    p.stroke(br, pill_corner, 0.65, tokens.card_stroke);
                                }
                                p.text_centered(br, &bl, pill_fg, 1.0);
                            }
                        }

                        // Contact first name + optional unread blue dot below avatar (strictly clipped to tile)
                        let dot_space = if chat.unread_count > 0 { 10.0 } else { 0.0 };
                        let max_lbl_w = (cell.width() - 4.0 - dot_space).max(24.0);
                        let max_lbl_chars = ((max_lbl_w / 6.6).floor() as usize).max(3);
                        let label_text =
                            truncate_chars(&first_name_label(&chat.display_title), max_lbl_chars);
                        let lbl_style = TextStyle::new(11.5).weight(if is_selected {
                            Weight::Semibold
                        } else {
                            Weight::Medium
                        });
                        let ll = ui.layout_text(&label_text, &lbl_style);
                        let lbl_y = av_rect.max.y + 5.0;
                        let total_w = (ll.size.x + dot_space).min(cell.width() - 2.0);
                        let start_x = cell.center().x - total_w * 0.5;
                        let old_clip = ui.clip;
                        ui.clip = old_clip.intersect(Rect::from_min_size(
                            vec2(cell.min.x, lbl_y - 2.0),
                            vec2(cell.width(), 19.0),
                        ));
                        if chat.unread_count > 0 {
                            let dot_r = Rect::from_center_size(
                                vec2(start_x + 3.5, lbl_y + ll.size.y * 0.5),
                                Vec2::splat(7.0),
                            );
                            ui.painter().fill(dot_r, Corner::Capsule, tokens.unread_dot);
                        }
                        let lbl_color = if is_selected {
                            tokens.imessage_blue_solid
                        } else {
                            ui.surface.text_color()
                        };
                        ui.painter().text(vec2(start_x + dot_space, lbl_y), &ll, lbl_color);
                        ui.clip = old_clip;

                        // Select on click (if not dragging)
                        if resp.clicked && sidebar.dragging_pin_index.is_none() {
                            actions.push(SidebarAction::SelectChat {
                                chat_id: chat.id.clone(),
                                jump_guid: None,
                            });
                        }

                        // Right-click context menu for pinned tile
                        let is_muted = state.is_muted(&chat.id);
                        let has_unread = chat.unread_count > 0;
                        let is_group = chat.is_group;
                        context_menu(ui.ctx, &resp, 200.0, |ui| {
                            if ui.add(MenuItem::new("Unpin")).clicked {
                                actions.push(SidebarAction::TogglePin(chat.id.clone()));
                                ui.ctx.set_popup(resp.id.with("ctx"), false);
                            }
                            let mute_lbl = if is_muted { "Show Alerts" } else { "Hide Alerts" };
                            if ui.add(MenuItem::new(mute_lbl).icon(Icon::Bell)).clicked {
                                actions.push(SidebarAction::ToggleMute(chat.id.clone()));
                                ui.ctx.set_popup(resp.id.with("ctx"), false);
                            }
                            if has_unread && ui.add(MenuItem::new("Mark as Read").icon(Icon::Check)).clicked {
                                actions.push(SidebarAction::MarkRead(chat.id.clone()));
                                ui.ctx.set_popup(resp.id.with("ctx"), false);
                            }
                            if !is_group {
                                if let Some(uri) = chat.participants.first() {
                                    if ui.add(MenuItem::new("Edit Contact…").icon(Icon::User)).clicked {
                                        actions.push(SidebarAction::OpenContactEditor(uri.clone()));
                                        ui.ctx.set_popup(resp.id.with("ctx"), false);
                                    }
                                }
                            }
                            ui.separator();
                            if ui
                                .add(MenuItem::new("Delete Conversation").icon(Icon::Trash).destructive())
                                .clicked
                            {
                                actions.push(SidebarAction::PromptDelete(
                                    chat.id.clone(),
                                    chat.display_title.clone(),
                                ));
                                ui.ctx.set_popup(resp.id.with("ctx"), false);
                            }
                        });
                    }

                    // Complete drag-to-reorder on pointer release
                    if ui.ctx.input.released {
                        if let (Some(from), Some(to)) =
                            (sidebar.dragging_pin_index.take(), hovered_drop_slot)
                        {
                            if from != to {
                                actions.push(SidebarAction::ReorderPin { from, to });
                            }
                        } else {
                            sidebar.dragging_pin_index = None;
                        }
                    }

                    ui.separator();
                }

                // ---- Virtualized 64pt Conversation List ----
                let list_h = (ui.available_height() - 32.0).max(64.0);
                let sort_key = (
                    sidebar.filter,
                    state.chats_revision,
                    state.chats.len(),
                    unread_total,
                    chats_order_hash,
                );
                if sidebar.cached_sorted_key != Some(sort_key) {
                    sidebar.cached_sorted_indices =
                        filtered_chat_indices(&state.chats, sidebar.filter);
                    sidebar.cached_sorted_key = Some(sort_key);
                }
                let sorted_indices: &[usize] = &sidebar.cached_sorted_indices;

                if sidebar.filter == SidebarFilter::Unread && sorted_indices.is_empty() {
                    let empty_w = ui.available_width();
                    let empty_r = ui.allocate(vec2(empty_w, list_h));
                    deferred_marks.push(("sidebar_unread_empty".to_owned(), empty_r));
                    let center = vec2(
                        empty_r.center().x,
                        (empty_r.min.y + empty_r.height() * 0.36).max(empty_r.min.y + 42.0),
                    );
                    let badge_r = Rect::from_center_size(center - vec2(0.0, 22.0), Vec2::splat(36.0));
                    ui.painter().fill(
                        badge_r,
                        Corner::Capsule,
                        tokens.imessage_blue_solid.alpha(0.16),
                    );
                    ui.painter().icon(
                        badge_r.center(),
                        18.0,
                        Icon::Check,
                        tokens.imessage_blue_solid,
                    );
                    let title_l = ui.layout_text(
                        "You're all caught up",
                        &TextStyle::new(14.0).weight(Weight::Semibold),
                    );
                    let sub_l = ui.layout_text("No unread conversations.", &TextStyle::new(12.0));
                    let tc = ui.surface.text_color();
                    let sc = ui.surface.secondary_color();
                    ui.painter().text(
                        vec2(center.x - title_l.size.x * 0.5, center.y + 4.0),
                        &title_l,
                        tc,
                    );
                    ui.painter().text(
                        vec2(center.x - sub_l.size.x * 0.5, center.y + 24.0),
                        &sub_l,
                        sc,
                    );
                } else {
                let row_h = 64.0_f32;
                let prev_spacing = ui.spacing;
                ui.spacing = 2.0;
                ScrollArea::new()
                    .id("sidebar_chats")
                    .height(list_h)
                    .fade(
                        if is_flat { 0.0 } else { 10.0 },
                        if is_flat { 0.0 } else { 14.0 },
                    )
                    .show_rows(ui, row_h, sorted_indices.len(), |ui, range| {
                        for pos in range {
                            let chat = &state.chats[sorted_indices[pos]];
                            let is_selected = !state.composing_new_chat
                                && state.selected_chat_id.as_deref() == Some(chat.id.as_str());
                            let next_is_selected = pos + 1 < sorted_indices.len() && {
                                let next_chat = &state.chats[sorted_indices[pos + 1]];
                                !state.composing_new_chat
                                    && state.selected_chat_id.as_deref()
                                        == Some(next_chat.id.as_str())
                            };
                            let is_muted = state.is_muted(&chat.id);
                            let is_pinned = state.is_pinned(&chat.id);
                            let is_typing = state
                                .active_typers
                                .get(&chat.id)
                                .is_some_and(|v| !v.is_empty());
                            let draft_preview = if !is_selected {
                                state
                                    .drafts
                                    .get(&chat.id)
                                    .map(|d| d.text.trim())
                                    .filter(|s| !s.is_empty())
                            } else {
                                None
                            };

                            let row_w = ui.available_width();
                            let row_rect = ui.allocate(vec2(row_w, row_h));
                            let row_id = Id::new(("chat_row", &chat.id));
                            let resp = ui.interact(row_id, row_rect, Sense::Press);
                            deferred_marks.push((format!("chat_row_{}", chat.id), row_rect));

                            if resp.hovered {
                                ui.ctx.cursor = Cursor::Pointer;
                            }

                            // Selection / hover pill
                            if is_selected {
                                ui.painter().fill(
                                    row_rect,
                                    row_corner,
                                    tokens.sidebar_row_selected,
                                );
                            } else if resp.hovered {
                                ui.painter().fill(
                                    row_rect,
                                    row_corner,
                                    tokens.sidebar_row_hover,
                                );
                            }

                            // Left 8pt unread indicator dot (balanced gutter)
                            if chat.unread_count > 0 {
                                let dot_r = Rect::from_center_size(
                                    vec2(row_rect.min.x + 8.5, row_rect.center().y),
                                    Vec2::splat(7.5),
                                );
                                let dot_c = if is_selected {
                                    Color::WHITE
                                } else {
                                    tokens.unread_dot
                                };
                                ui.painter().fill(dot_r, Corner::Capsule, dot_c);
                            }

                            // 44pt circular avatar or 2×2 group collage
                            let av_rect = Rect::from_min_size(
                                vec2(row_rect.min.x + 17.5, row_rect.center().y - 22.0),
                                Vec2::splat(44.0),
                            );
                            paint_chat_avatar(ui, textures, state, chat, av_rect, tokens);

                            // Text column bounds
                            let text_x = av_rect.max.x + 10.0;
                            let text_max_x = row_rect.max.x - 10.0;
                            let text_w = (text_max_x - text_x).max(40.0);

                            let primary_c = if is_selected {
                                Color::WHITE
                            } else {
                                ui.surface.text_color()
                            };
                            let secondary_c = if is_selected {
                                Color::white(0.84)
                            } else {
                                ui.surface.secondary_color()
                            };

                            // Top row: Display name + muted bell-slash + relative timestamp + subtle disclosure chevron
                            let chev_reserve = 11.0_f32;
                            let time_str = format_relative_time(chat.last_message_ns, now_unix_s);
                            let time_l = ui.layout_text(&time_str, &TextStyle::new(11.5));
                            let time_x = text_max_x - chev_reserve - time_l.size.x;
                            ui.painter().text(
                                vec2(time_x, row_rect.min.y + 10.0),
                                &time_l,
                                secondary_c,
                            );
                            ui.painter().icon(
                                vec2(text_max_x - 3.5, row_rect.min.y + 10.0 + time_l.size.y * 0.5),
                                9.5,
                                Icon::ChevronRight,
                                secondary_c.fade(if is_selected { 0.85 } else { 0.55 }),
                            );

                            let mut title_limit_x = time_x - 6.0;
                            if is_muted {
                                title_limit_x -= 16.0;
                                paint_icon(
                                    ui,
                                    vec2(title_limit_x + 8.0, row_rect.min.y + 17.5),
                                    12.0,
                                    MsgIcon::BellSlash,
                                    secondary_c,
                                );
                            }

                            let title_avail = (title_limit_x - text_x).max(24.0);
                            let max_title_chars = ((title_avail / 7.8).floor() as usize).max(4);
                            let title_display = truncate_chars(&chat.display_title, max_title_chars);
                            let title_l = ui.layout_text(
                                &title_display,
                                &TextStyle::new(14.5).weight(Weight::Semibold),
                            );
                            let old_clip = ui.clip;
                            let title_clip = Rect::from_min_size(
                                vec2(text_x, row_rect.min.y + 6.0),
                                vec2(title_avail, 22.0),
                            );
                            ui.clip = old_clip.intersect(title_clip);
                            ui.painter().text(
                                vec2(text_x, row_rect.min.y + 8.0),
                                &title_l,
                                primary_c,
                            );
                            ui.clip = old_clip;

                            // Bottom 2-line preview (Typing… / Draft / Last message)
                            let preview_clip = Rect::from_min_size(
                                vec2(text_x, row_rect.min.y + 27.0),
                                vec2(text_w, 33.0),
                            );
                            ui.clip = old_clip.intersect(preview_clip);
                            if is_typing {
                                let typing_c = if is_selected {
                                    Color::WHITE
                                } else {
                                    tokens.imessage_blue_solid
                                };
                                let tl = ui.layout_text(
                                    "Typing…",
                                    &TextStyle::new(13.0).weight(Weight::Semibold),
                                );
                                ui.painter().text(
                                    vec2(text_x, row_rect.min.y + 28.0),
                                    &tl,
                                    typing_c,
                                );
                            } else if let Some(draft) = draft_preview {
                                let prefix_l = ui.layout_text(
                                    "Draft: ",
                                    &TextStyle::new(13.0).weight(Weight::Semibold),
                                );
                                let draft_c = if is_selected {
                                    Color::WHITE
                                } else {
                                    tokens.destructive_red
                                };
                                ui.painter().text(
                                    vec2(text_x, row_rect.min.y + 28.0),
                                    &prefix_l,
                                    draft_c,
                                );
                                let body_l = ui.layout_text(
                                    &truncate_chars(draft, 48),
                                    &TextStyle::new(13.0).wrap((text_w - prefix_l.size.x).max(20.0)),
                                );
                                ui.painter().text(
                                    vec2(text_x + prefix_l.size.x, row_rect.min.y + 28.0),
                                    &body_l,
                                    secondary_c,
                                );
                            } else {
                                let weight = if chat.unread_count > 0 {
                                    Weight::Medium
                                } else {
                                    Weight::Regular
                                };
                                let clean_prev: Cow<'_, str> =
                                    if chat.last_preview.contains('\u{FFFC}') {
                                        Cow::Owned(chat.last_preview.replace('\u{FFFC}', ""))
                                    } else {
                                        Cow::Borrowed(&chat.last_preview)
                                    };
                                let prev_l = ui.layout_text(
                                    &truncate_chars(clean_prev.trim(), 84),
                                    &TextStyle::new(13.0).weight(weight).wrap(text_w),
                                );
                                let prev_c = if chat.unread_count > 0 && !is_selected {
                                    primary_c.fade(0.86)
                                } else {
                                    secondary_c
                                };
                                ui.painter().text(
                                    vec2(text_x, row_rect.min.y + 28.0),
                                    &prev_l,
                                    prev_c,
                                );
                            }
                            ui.clip = old_clip;

                            // Subtle inset row divider (hidden above & below selected row and after last row)
                            if !is_selected && !next_is_selected && pos + 1 < sorted_indices.len() {
                                let sep = if is_flat {
                                    tokens.chrome_divider
                                } else {
                                    ui.surface.separator_color().fade(0.45)
                                };
                                ui.painter().fill(
                                    Rect::from_min_size(
                                        vec2(text_x, row_rect.max.y - 0.5),
                                        vec2(text_w, 0.5),
                                    ),
                                    0.0,
                                    sep,
                                );
                            }

                            if resp.clicked {
                                actions.push(SidebarAction::SelectChat {
                                    chat_id: chat.id.clone(),
                                    jump_guid: None,
                                });
                            }

                            // Right-click Context Menu
                            context_menu(ui.ctx, &resp, 212.0, |ui| {
                                let pin_lbl = if is_pinned { "Unpin" } else { "Pin" };
                                if ui.add(MenuItem::new(pin_lbl)).clicked {
                                    actions.push(SidebarAction::TogglePin(chat.id.clone()));
                                    ui.ctx.set_popup(resp.id.with("ctx"), false);
                                }
                                let mute_lbl = if is_muted { "Show Alerts" } else { "Hide Alerts" };
                                if ui.add(MenuItem::new(mute_lbl).icon(Icon::Bell)).clicked {
                                    actions.push(SidebarAction::ToggleMute(chat.id.clone()));
                                    ui.ctx.set_popup(resp.id.with("ctx"), false);
                                }
                                if chat.unread_count > 0
                                    && ui.add(MenuItem::new("Mark as Read").icon(Icon::Check)).clicked
                                {
                                    actions.push(SidebarAction::MarkRead(chat.id.clone()));
                                    ui.ctx.set_popup(resp.id.with("ctx"), false);
                                }
                                let info_lbl = if chat.is_group {
                                    "Group Info…"
                                } else {
                                    "Contact Info…"
                                };
                                if ui.add(MenuItem::new(info_lbl).icon(Icon::Info)).clicked {
                                    actions.push(SidebarAction::OpenGroupInfo(chat.id.clone()));
                                    ui.ctx.set_popup(resp.id.with("ctx"), false);
                                }
                                if !chat.is_group {
                                    if let Some(uri) = chat.participants.first() {
                                        if ui.add(MenuItem::new("Edit Contact…").icon(Icon::User)).clicked {
                                            actions.push(SidebarAction::OpenContactEditor(uri.clone()));
                                            ui.ctx.set_popup(resp.id.with("ctx"), false);
                                        }
                                        if ui.add(MenuItem::new("Copy Handle").icon(Icon::Copy)).clicked {
                                            actions.push(SidebarAction::CopyHandle(uri.clone()));
                                            ui.ctx.set_popup(resp.id.with("ctx"), false);
                                        }
                                    }
                                }
                                ui.separator();
                                if ui
                                    .add(
                                        MenuItem::new("Delete Conversation")
                                            .icon(Icon::Trash)
                                            .destructive(),
                                    )
                                    .clicked
                                {
                                    actions.push(SidebarAction::PromptDelete(
                                        chat.id.clone(),
                                        chat.display_title.clone(),
                                    ));
                                    ui.ctx.set_popup(resp.id.with("ctx"), false);
                                }
                            });
                        }
                    });
                ui.spacing = prev_spacing;
                }
                for (name, r) in deferred_marks {
                    state.marks.set(name, r);
                }
            }

            // ---- 4. Compact Bottom Connection / Doctor Status Pill ----
            let footer_w = ui.available_width();
            let footer_rect = ui.allocate(vec2(footer_w, 24.0));
            let footer_resp = ui.interact(
                Id::new("sidebar_footer_doctor_pill"),
                footer_rect,
                Sense::Click,
            );
            if footer_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
                ui.painter().fill(footer_rect, pill_corner, tokens.sidebar_row_hover);
            }
            let (status_color, status_text) = connection_footer_summary(&state.connection, tokens);
            let s_dot = Rect::from_center_size(
                vec2(footer_rect.min.x + 12.0, footer_rect.center().y),
                Vec2::splat(7.5),
            );
            ui.painter().fill(s_dot, Corner::Capsule, status_color);
            let sl = ui.layout_text(&status_text, &TextStyle::new(11.5).weight(Weight::Medium));
            let sc = ui.surface.secondary_color();
            ui.painter().text(
                vec2(s_dot.max.x + 7.0, footer_rect.center().y - sl.size.y * 0.5),
                &sl,
                sc,
            );
            if footer_resp.clicked {
                if matches!(state.connection, ConnectionState::NeedsSetup(_)) {
                    open_setup = true;
                } else {
                    open_settings_doctor = true;
                }
            }
        });

    // Crisp 1px vertical structural split divider in NativeFlat mode.
    if is_flat {
        let div_layer = ctx.layer(Id::new("sidebar_flat_divider"), Order::Bar);
        let mut p = ctx.painter(div_layer, rect.expand(2.0));
        p.fill(
            Rect::from_min_size(vec2(rect.max.x - 1.0, rect.min.y), vec2(1.0, rect.height())),
            0.0,
            tokens.chrome_divider,
        );
    }

    // Apply top-bar triggers cleanly outside Panel borrow
    if open_setup {
        state.setup_wizard_open = true;
    }
    if open_settings_doctor {
        state.settings_open = true;
        sidebar.requested_settings_tab = Some(3);
    } else if open_settings_general {
        state.settings_open = true;
    }
    if start_new_chat {
        state.composing_new_chat = true;
        state.new_chat_input.clear();
        state.group_info_open = false;
    }

    // Apply deferred row / pin actions
    for action in actions {
        match action {
            SidebarAction::SelectChat { chat_id, jump_guid } => {
                state.composing_new_chat = false;
                state.selected_chat_id = Some(chat_id.clone());
                if !state.messages_by_chat.contains_key(&chat_id) {
                    backend.request_chat_history(&chat_id);
                }
                mark_chat_read_if_needed(state, backend, &chat_id);
                if let Some(guid) = jump_guid {
                    state.scroll_to_guid_req = Some(guid.clone());
                    state.highlighted_guid = Some((guid, ctx.time));
                }
                ctx.request_relayout();
            }
            SidebarAction::TogglePin(chat_id) => {
                state.toggle_pin(&chat_id);
            }
            SidebarAction::ToggleMute(chat_id) => {
                state.toggle_mute(&chat_id);
            }
            SidebarAction::MarkRead(chat_id) => {
                mark_chat_read_if_needed(state, backend, &chat_id);
            }
            SidebarAction::OpenGroupInfo(chat_id) => {
                state.composing_new_chat = false;
                state.selected_chat_id = Some(chat_id.clone());
                if !state.messages_by_chat.contains_key(&chat_id) {
                    backend.request_chat_history(&chat_id);
                }
                state.group_info_open = true;
            }
            SidebarAction::OpenContactEditor(uri) => {
                let existing = find_contact(state, &uri);
                sidebar.editing_contact_name = existing
                    .map(|c| c.display_name.clone())
                    .unwrap_or_else(|| pretty_handle(&uri));
                sidebar.editing_contact_nickname =
                    existing.and_then(|c| c.nickname.clone()).unwrap_or_default();
                sidebar.editing_contact_avatar = existing.and_then(|c| c.avatar_path.clone());
                sidebar.editing_contact_uri = Some(uri);
            }
            SidebarAction::CopyHandle(uri) => {
                ctx.copy_text(pretty_handle(&uri));
                ctx.toast(Some(Icon::Check), "Copied handle");
            }
            SidebarAction::PromptDelete(chat_id, title) => {
                sidebar.pending_delete_chat = Some((chat_id, title));
            }
            SidebarAction::ReorderPin { from, to } => {
                if from < state.pinned_chat_ids.len() && to < state.pinned_chat_ids.len() {
                    let item = state.pinned_chat_ids.remove(from);
                    state.pinned_chat_ids.insert(to, item);
                    state.chats_revision = state.chats_revision.wrapping_add(1);
                }
            }
        }
    }

    // Confirmation alert for Delete Conversation
    if let Some((chat_id, title)) = sidebar.pending_delete_chat.clone() {
        let mut open = true;
        let msg = format!("Remove local message history for \"{title}\"?");
        if let Some(choice) = alert(
            ctx,
            Id::new("sidebar_delete_chat_alert"),
            &mut open,
            "Delete Conversation?",
            &msg,
            &["Cancel", "Delete"],
        ) {
            if choice == 1 {
                backend.send(BackendCommand::DeleteConversationLocal {
                    chat_id: chat_id.clone(),
                });
                state.chats.retain(|c| c.id != chat_id);
                state.pinned_chat_ids.retain(|id| id != &chat_id);
                state.muted_chat_ids.remove(&chat_id);
                state.messages_by_chat.remove(&chat_id);
                state.active_typers.remove(&chat_id);
                state.chat_revisions.remove(&chat_id);
                state.chats_revision = state.chats_revision.wrapping_add(1);
                state.data_revision = state.data_revision.wrapping_add(1);
                if state.selected_chat_id.as_deref() == Some(chat_id.as_str()) {
                    state.selected_chat_id = state.chats.first().map(|c| c.id.clone());
                    if let Some(ref next_id) = state.selected_chat_id
                        && !state.messages_by_chat.contains_key(next_id)
                    {
                        backend.request_chat_history(next_id);
                    }
                }
            }
            sidebar.pending_delete_chat = None;
        } else if !open {
            sidebar.pending_delete_chat = None;
        }
    }

    // Quick Contact Editor modal triggered from sidebar context menu
    if let Some(uri) = sidebar.editing_contact_uri.clone() {
        let mut open = true;
        let mut save_clicked = false;
        let mut cancel_clicked = false;
        modal(ctx, Id::new("sidebar_edit_contact_modal"), &mut open, 360.0, |ui| {
            ui.subheading("Edit Contact");
            ui.caption(&pretty_handle(&uri));
            ui.space(4.0);
            ui.label("Display Name");
            ui.add(
                TextEdit::new(&mut sidebar.editing_contact_name)
                    .hint("Full Name")
                    .width(ui.available_width()),
            );
            ui.label("Nickname (optional)");
            ui.add(
                TextEdit::new(&mut sidebar.editing_contact_nickname)
                    .hint("Short nickname")
                    .width(ui.available_width()),
            );
            ui.space(4.0);
            ui.label("Profile Photo");
            ui.horizontal(|ui| {
                if ui.add(Button::new("Choose Photo…")).clicked {
                    if let Some(picked) = rfd::FileDialog::new()
                        .set_title("Choose Contact Photo")
                        .add_filter("Images", &["png", "jpg", "jpeg", "webp", "gif"])
                        .pick_file()
                    {
                        sidebar.editing_contact_avatar = Some(picked);
                    }
                }
                if sidebar.editing_contact_avatar.is_some()
                    && ui.add(Button::new("Clear")).clicked
                {
                    sidebar.editing_contact_avatar = None;
                }
            });
            if let Some(ref p) = sidebar.editing_contact_avatar {
                if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                    ui.caption(fname);
                }
            }
            ui.space(6.0);
            ui.horizontal_right(|ui| {
                if ui.add(Button::new("Cancel")).clicked {
                    cancel_clicked = true;
                }
                if ui.add(Button::new("Save").prominent()).clicked {
                    save_clicked = true;
                }
            });
        });
        if save_clicked {
            let existing = find_contact(state, &uri).cloned();
            let entry = ContactEntry {
                uri: uri.clone(),
                display_name: sidebar.editing_contact_name.trim().to_owned(),
                nickname: {
                    let n = sidebar.editing_contact_nickname.trim();
                    if n.is_empty() {
                        None
                    } else {
                        Some(n.to_owned())
                    }
                },
                avatar_path: sidebar.editing_contact_avatar.clone(),
                color_seed: existing
                    .map(|e| e.color_seed)
                    .unwrap_or_else(|| color_seed_for(&uri)),
            };
            state.contacts.insert(uri.clone(), entry.clone());
            state.contacts_revision = state.contacts_revision.wrapping_add(1);
            // Update 1:1 chat title immediately for snappy UI feedback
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
            sidebar.editing_contact_uri = None;
        } else if cancel_clicked || !open {
            sidebar.editing_contact_uri = None;
        }
    }
}

fn mark_chat_read_if_needed(state: &mut UiState, backend: &dyn BackendHandle, chat_id: &str) {
    let info = state
        .chats
        .iter_mut()
        .find(|c| c.id == chat_id)
        .map(|chat| {
            let had_unread = chat.unread_count > 0;
            chat.unread_count = 0;
            (had_unread, chat.participants.clone())
        });
    if let Some((true, recipients)) = info {
        if let Some(latest_guid) = state
            .messages_by_chat
            .get(chat_id)
            .and_then(|msgs| msgs.last())
            .map(|m| m.guid.clone())
        {
            backend.send(BackendCommand::SendReceipt {
                chat_id: chat_id.to_owned(),
                recipients,
                latest_guid,
                kind: ReceiptKind::Read,
                emit_wire_receipt: state.send_read_receipts,
            });
        }
    }
}

fn connection_dot_style(conn: &ConnectionState, tokens: &ThemeTokens) -> (Color, String) {
    match conn {
        ConnectionState::Connected {
            pq3_active: true,
            sep_baa_active: true,
            ..
        } => (
            tokens.pq3_verified_pill_fg,
            "Connected · PQ3 + SEP BAA Active (Click for Doctor)".to_owned(),
        ),
        ConnectionState::Connected {
            pq3_active: true,
            sep_baa_active: false,
            ..
        } => (
            tokens.pq3_verified_pill_fg,
            "Connected · PQ3 Active (Click for Doctor)".to_owned(),
        ),
        ConnectionState::Connected { .. } => (
            tokens.imessage_blue_solid,
            "Connected to iMessage (Click for Doctor)".to_owned(),
        ),
        ConnectionState::Connecting => (
            tokens.status_warning,
            "Connecting to APNs courier…".to_owned(),
        ),
        ConnectionState::Reconnecting { attempt, .. } => (
            tokens.status_warning,
            format!("Reconnecting (attempt {attempt})…"),
        ),
        ConnectionState::NeedsSetup(_) => (
            tokens.destructive_red,
            "Account setup required (Click to open Setup Wizard)".to_owned(),
        ),
        ConnectionState::Error(err) => (
            tokens.destructive_red,
            format!("Connection error: {err}"),
        ),
    }
}

fn connection_footer_summary(conn: &ConnectionState, tokens: &ThemeTokens) -> (Color, String) {
    match conn {
        ConnectionState::Connected {
            pq3_active: true,
            sep_baa_active: true,
            ..
        } => (tokens.pq3_verified_pill_fg, "Connected · PQ3 · SEP BAA".to_owned()),
        ConnectionState::Connected {
            pq3_active: true,
            ..
        } => (tokens.pq3_verified_pill_fg, "Connected · PQ3 Verified".to_owned()),
        ConnectionState::Connected { .. } => (tokens.imessage_blue_solid, "Connected · iMessage".to_owned()),
        ConnectionState::Connecting => (tokens.status_warning, "Connecting…".to_owned()),
        ConnectionState::Reconnecting { attempt, .. } => (
            tokens.status_warning,
            format!("Reconnecting (#{attempt})…"),
        ),
        ConnectionState::NeedsSetup(_) => (tokens.destructive_red, "Setup Required…".to_owned()),
        ConnectionState::Error(_) => (tokens.destructive_red, "Connection Error · Doctor".to_owned()),
    }
}

fn paint_highlighted_snippet(
    ui: &mut Ui,
    origin: Vec2,
    max_width: f32,
    snippet: &str,
    match_range: (usize, usize),
    normal_color: Color,
    highlight_color: Color,
) {
    let (start, end) = match_range;
    let clip = Rect::from_min_size(origin, vec2(max_width, 20.0));
    let old_clip = ui.clip;
    ui.clip = old_clip.intersect(clip);

    let normal_style = TextStyle::new(12.0);
    let bold_style = TextStyle::new(12.0).weight(Weight::Semibold);
    if start < end && end <= snippet.len() && snippet.is_char_boundary(start) && snippet.is_char_boundary(end) {
        let before = &snippet[..start];
        let matched = &snippet[start..end];
        let after = &snippet[end..];
        let l_before = ui.layout_text(before, &normal_style);
        let l_match = ui.layout_text(matched, &bold_style);
        let l_after = ui.layout_text(after, &normal_style);
        let mut x = origin.x;
        if !before.is_empty() {
            ui.painter().text(vec2(x, origin.y), &l_before, normal_color);
            x += l_before.size.x;
        }
        ui.painter().text(vec2(x, origin.y), &l_match, highlight_color);
        x += l_match.size.x;
        if !after.is_empty() {
            ui.painter().text(vec2(x, origin.y), &l_after, normal_color);
        }
    } else {
        let l = ui.layout_text(snippet, &normal_style);
        ui.painter().text(origin, &l, normal_color);
    }

    ui.clip = old_clip;
}
