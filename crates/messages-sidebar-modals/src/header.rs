//! Floating Liquid Glass Header Capsule + inline `"To:"` PQ3 recipient token bar & autocomplete.

use std::collections::HashSet;

use messages_theme::{MsgIcon, TextureCache, paint_icon};
use messages_types::{
    BackendCommand, BackendHandle, EncryptionTier, FaceTimeCallKind, GlassPresets,
    ReachabilityState, ThemeTokens, UiState, normalize_handle, pretty_handle,
};
use rust_glass::context::Cursor;
use rust_glass::input::Key;
use rust_glass::prelude::{
    Button, Color, Context, Corner, Icon, Id, Order, Panel, Rect, Sense, Spinner, TextEdit,
    TextStyle, Tuning, Vec2, Weight, vec2,
};

use crate::helpers::{
    commit_recipient_tokens, contains_ascii_ignore_case, paint_chat_avatar, sync_new_chat_preview,
    truncate_chars,
};

/// Persistent UI controller state for the floating Liquid Glass header capsule and `"To:"` bar.
#[derive(Clone, Debug, Default)]
pub struct HeaderState {
    /// Current selected match index while in-chat search is active.
    pub in_chat_match_index: usize,
    /// Last in-chat search query string (used to reset match index when the query changes).
    last_in_chat_query: String,
    /// Set by app shell (`Ctrl+N`) to focus the `"To:"` input field on the next frame.
    pub focus_to_input_req: bool,
    /// Set by app shell (`Ctrl+Shift+F`) to open and focus the in-chat search field.
    pub focus_in_chat_search_req: bool,
    /// Compact single-column mode flag: show a leading `<` back button in the header capsule.
    pub compact_show_back: bool,
    /// Set to `true` on frames where the compact `<` back button was clicked.
    pub compact_back_clicked: bool,
    /// Cached widget ID for the `"To:"` text input.
    to_input_id: Option<Id>,
    /// Whether the `"To:"` text input currently holds focus.
    to_input_focused: bool,
    /// Cached widget ID for the in-chat search text input.
    in_chat_search_id: Option<Id>,
    /// Whether the in-chat search text input currently holds focus.
    in_chat_search_focused: bool,
    /// Memoized in-chat search cache key `(chat_id, msg_count, chat_rev, query)` and matching GUIDs.
    cached_in_chat_key: Option<(Option<String>, usize, u64, String)>,
    cached_in_chat_matches: Vec<String>,
    /// Memoized `"To:"` autocomplete results keyed by `(query, recipients, contacts_rev, chats_rev, contacts_len, chats_len)`.
    cached_autocomplete_key: Option<(String, Vec<String>, u64, u64, usize, usize)>,
    cached_autocomplete: Vec<AutocompleteCandidate>,
}

impl HeaderState {
    /// Create a fresh [`HeaderState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the widget `Id` of whichever header text input currently holds keyboard focus.
    pub fn focused_input_id(&self) -> Option<Id> {
        if self.in_chat_search_focused {
            self.in_chat_search_id
        } else if self.to_input_focused {
            self.to_input_id
        } else {
            None
        }
    }
}

/// A candidate entry shown in the `"To:"` autocomplete dropdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocompleteCandidate {
    pub uri: String,
    pub display_name: String,
    pub subtitle: String,
}

/// Build deduplicated `"To:"` autocomplete suggestions matching `query` from saved contacts and
/// recent chat participants, excluding handles already present in `existing_recipients`.
pub fn build_autocomplete_candidates(
    state: &UiState,
    raw_query: &str,
    existing_recipients: &[String],
    limit: usize,
) -> Vec<AutocompleteCandidate> {
    let q = raw_query.trim().to_ascii_lowercase();
    if q.is_empty() || limit == 0 {
        return Vec::new();
    }
    let excluded: HashSet<String> = existing_recipients
        .iter()
        .map(|u| normalize_handle(u).to_ascii_lowercase())
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    // 1. Saved contacts (sorted by display name for determinism)
    let mut contact_uris: Vec<&String> = state.contacts.keys().collect();
    contact_uris.sort();
    for uri in contact_uris {
        let norm = normalize_handle(uri).to_ascii_lowercase();
        if excluded.contains(&norm) || !seen.insert(norm) {
            continue;
        }
        let c = &state.contacts[uri];
        let pretty = pretty_handle(uri);
        let matches = contains_ascii_ignore_case(&c.display_name, &q)
            || c.nickname
                .as_deref()
                .is_some_and(|n| contains_ascii_ignore_case(n, &q))
            || contains_ascii_ignore_case(uri, &q)
            || contains_ascii_ignore_case(&pretty, &q);
        if matches {
            let label = state.display_name_for(uri);
            out.push(AutocompleteCandidate {
                uri: uri.clone(),
                display_name: label,
                subtitle: pretty,
            });
            if out.len() >= limit {
                return out;
            }
        }
    }

    // 2. Participants from recent chats
    for chat in &state.chats {
        for uri in &chat.participants {
            let norm = normalize_handle(uri).to_ascii_lowercase();
            if excluded.contains(&norm) || !seen.insert(norm) {
                continue;
            }
            let name = state.display_name_for(uri);
            let pretty = pretty_handle(uri);
            if contains_ascii_ignore_case(&name, &q)
                || contains_ascii_ignore_case(uri, &q)
                || contains_ascii_ignore_case(&pretty, &q)
            {
                out.push(AutocompleteCandidate {
                    uri: uri.clone(),
                    display_name: name,
                    subtitle: pretty,
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

/// Paint the floating macOS 26 Tahoe Liquid Glass Header Capsule (or docked flat header bar /
/// `"To:"` New Message Bar) in `Order::Bar`. Returns the rendered capsule [`Rect`] so timeline
/// insets can clear it cleanly.
#[allow(clippy::too_many_arguments)]
pub fn paint_header_capsule(
    ctx: &mut Context,
    header: &mut HeaderState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    stage_rect: Rect,
) -> Rect {
    header.compact_back_clicked = false;
    let (cap_x, cap_y, cap_w) = if tokens.is_flat() {
        (
            stage_rect.min.x,
            stage_rect.min.y,
            stage_rect.width().max(240.0),
        )
    } else {
        let margin_left = tokens.header_margin;
        let margin_right = tokens.header_margin + 4.0;
        let cap_w = (stage_rect.width() - margin_left - margin_right).max(240.0);
        (
            stage_rect.min.x + margin_left,
            stage_rect.min.y + tokens.header_margin,
            cap_w,
        )
    };

    if state.composing_new_chat {
        paint_new_chat_to_bar(ctx, header, state, backend, tokens, glass, cap_x, cap_y, cap_w)
    } else {
        paint_conversation_header(
            ctx, header, state, backend, textures, tokens, glass, cap_x, cap_y, cap_w,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_conversation_header(
    ctx: &mut Context,
    header: &mut HeaderState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    textures: &mut TextureCache,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    cap_x: f32,
    cap_y: f32,
    cap_w: f32,
) -> Rect {
    header.in_chat_search_focused = false;
    header.to_input_focused = false;
    if header.focus_in_chat_search_req && state.in_chat_search_query.is_none() {
        state.in_chat_search_query = Some(String::new());
    }
    let search_open = state.in_chat_search_query.is_some();
    let is_flat = tokens.is_flat();
    let cap_h = if search_open {
        104.0
    } else if is_flat {
        54.0
    } else {
        58.0
    };
    let cap_rect = Rect::from_min_size(vec2(cap_x, cap_y), vec2(cap_w, cap_h));
    let corner = tokens.header_corner(search_open);
    let pill_corner = tokens.pill_corner();

    // Index into `state.chats` rather than cloning `ChatSummary` (and its peer devices/participants)
    // every scroll frame.
    let active_chat_idx = state
        .selected_chat_id
        .as_deref()
        .and_then(|id| state.chats.iter().position(|c| c.id == id));
    let has_active_chat = active_chat_idx.is_some();
    let mut toggle_search = false;
    let mut toggle_info = false;
    let mut start_ft_call: Option<FaceTimeCallKind> = None;
    let mut create_ft_link = false;
    let mut jump_to_guid: Option<String> = None;

    // Clear cached in-chat matches when search strip is closed.
    if state.in_chat_search_query.is_none() && header.cached_in_chat_key.is_some() {
        header.cached_in_chat_key = None;
        header.cached_in_chat_matches.clear();
    }

    Panel::new("messages_header_capsule", cap_rect)
        .order(Order::Bar)
        .material(glass.header_capsule)
        .corner(corner)
        .padding(if is_flat { 9.0 } else { 10.0 })
        .show(ctx, |ui| {
            ui.spacing = 6.0;
            let row_w = ui.available_width();
            let top_row = ui.allocate(vec2(row_w, 36.0));
            let mut left_x = top_row.min.x + 2.0;

            // Optional compact-mode Back button
            if header.compact_show_back {
                let back_r = Rect::from_min_size(
                    vec2(left_x, top_row.center().y - 16.0),
                    Vec2::splat(32.0),
                );
                let br = ui.interact(Id::new("header_compact_back"), back_r, Sense::Click);
                if br.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                    let bg = ui.surface.fill_color();
                    ui.painter().fill(back_r, pill_corner, bg);
                }
                ui.painter()
                    .icon(back_r.center(), 16.0, Icon::ChevronLeft, tokens.imessage_blue_solid);
                if br.clicked {
                    header.compact_back_clicked = true;
                }
                left_x = back_r.max.x + 6.0;
            }

            // Right-aligned action buttons: [Video] [Audio] [Link] | [Search] [Info (i)]
            // Tighten slightly on narrow viewports (< 540pt) so identity never clips or overlaps.
            let tight = top_row.width() < 540.0;
            let btn_d = if tight { 30.0_f32 } else { 34.0_f32 };
            let btn_gap = if tight { 4.0_f32 } else { 6.0_f32 };
            let info_rect = Rect::from_min_size(
                vec2(top_row.max.x - btn_d, top_row.center().y - btn_d * 0.5),
                Vec2::splat(btn_d),
            );
            let search_rect = Rect::from_min_size(
                vec2(info_rect.min.x - btn_gap - btn_d, top_row.center().y - btn_d * 0.5),
                Vec2::splat(btn_d),
            );
            state.marks.set("header_info_btn", info_rect);
            state.marks.set("header_search_btn", search_rect);

            let ft_btn_d = if tight { 28.0_f32 } else { 32.0_f32 };
            let ft_gap = if tight { 2.0_f32 } else { 4.0_f32 };
            let ft_pill_pad = if tight { 2.0_f32 } else { 3.0_f32 };
            let ft_sep_gap = if tight { 10.0_f32 } else { 14.0_f32 };
            let ft_link_rect = Rect::from_min_size(
                vec2(
                    search_rect.min.x - ft_sep_gap - ft_pill_pad - ft_btn_d,
                    top_row.center().y - ft_btn_d * 0.5,
                ),
                Vec2::splat(ft_btn_d),
            );
            let ft_audio_rect = Rect::from_min_size(
                vec2(
                    ft_link_rect.min.x - ft_gap - ft_btn_d,
                    top_row.center().y - ft_btn_d * 0.5,
                ),
                Vec2::splat(ft_btn_d),
            );
            let ft_video_rect = Rect::from_min_size(
                vec2(
                    ft_audio_rect.min.x - ft_gap - ft_btn_d,
                    top_row.center().y - ft_btn_d * 0.5,
                ),
                Vec2::splat(ft_btn_d),
            );
            let ft_group_rect = Rect {
                min: vec2(
                    ft_video_rect.min.x - ft_pill_pad,
                    top_row.center().y - (ft_btn_d * 0.5 + 2.0),
                ),
                max: vec2(
                    ft_link_rect.max.x + ft_pill_pad,
                    top_row.center().y + (ft_btn_d * 0.5 + 2.0),
                ),
            };
            if has_active_chat {
                state.marks.set("header_facetime_video_btn", ft_video_rect);
                state.marks.set("header_facetime_audio_btn", ft_audio_rect);
                state.marks.set("header_facetime_link_btn", ft_link_rect);
            }

            // Avatar + Title + Subtle Chevron + PQ3 Status stack (clickable to toggle Contact/Group Info).
            // In macOS 26 Tahoe Glass mode, center the contact identity when symmetric room allows;
            // fall back smoothly to left-aligned layout on narrow/compact viewports and in NativeFlat.
            let identity_max_x = if has_active_chat {
                ft_group_rect.min.x - 10.0
            } else {
                search_rect.min.x - 10.0
            };

            if let Some(chat) = active_chat_idx.and_then(|i| state.chats.get(i)) {
                let group_people_count = {
                    let self_in_list = state.self_handle.as_deref().is_some_and(|me| {
                        let me_norm = normalize_handle(me);
                        chat.participants
                            .iter()
                            .any(|p| normalize_handle(p).eq_ignore_ascii_case(&me_norm))
                    });
                    if self_in_list {
                        chat.participants.len()
                    } else {
                        chat.participants.len() + 1
                    }
                };

                let symmetric_half =
                    (identity_max_x - top_row.center().x).min(top_row.center().x - left_x);
                let use_centered = !is_flat && symmetric_half >= 112.0;

                let av_size = if use_centered { 35.0_f32 } else { 34.0_f32 };
                let av_gap = 10.0_f32;
                let chev_w = 13.0_f32;

                let corridor_w = if use_centered {
                    (symmetric_half * 2.0).max(120.0)
                } else {
                    (identity_max_x - left_x).max(0.0)
                };
                let max_text_w = (corridor_w - av_size - av_gap - 12.0).max(0.0);

                let title_chars = (((max_text_w - chev_w).max(0.0) / 8.0).floor() as usize).max(1);
                let title_str = truncate_chars(&chat.display_title, title_chars);
                let title_l = ui.layout_text(
                    &title_str,
                    &TextStyle::new(15.0).weight(Weight::Semibold),
                );

                // Pre-layout subtitle / PQ3 badge so centered mode sizes the pill symmetrically.
                let is_sms = state.service_type_for_chat(&chat.id).is_sms();
                let (pq3_pill_opt, plain_sub_opt, plain_sub_color) = if is_sms {
                    let sub = if chat.is_group {
                        format!("Text Message · SMS · {group_people_count} people")
                    } else {
                        "Text Message · SMS".to_owned()
                    };
                    let sl = ui.layout_text(&sub, &TextStyle::new(11.0).weight(Weight::Medium));
                    let sms_sub_color = if tokens.dark {
                        tokens.pq3_verified_pill_fg
                    } else {
                        tokens.sms_green_solid
                    };
                    (None, Some(sl), sms_sub_color)
                } else {
                    match chat.encryption {
                        EncryptionTier::Pq3Tetra => {
                            let badge_label = if chat.is_group {
                                format!("iMessage · PQ3 · {group_people_count} people")
                            } else {
                                "iMessage · PQ3 Verified".to_owned()
                            };
                            let bl = ui.layout_text(
                                &badge_label,
                                &TextStyle::new(11.0).weight(Weight::Medium),
                            );
                            (Some(bl), None, tokens.pq3_verified_pill_fg)
                        }
                        EncryptionTier::NgmEc => {
                            let sub = if chat.is_group {
                                format!("iMessage · NGM-EC · {group_people_count} people")
                            } else {
                                "iMessage · NGM-EC".to_owned()
                            };
                            let sl =
                                ui.layout_text(&sub, &TextStyle::new(11.0).weight(Weight::Medium));
                            (None, Some(sl), ui.surface.secondary_color())
                        }
                        EncryptionTier::LegacyPair => {
                            let sl = ui.layout_text(
                                "iMessage · Legacy Pair",
                                &TextStyle::new(11.0).weight(Weight::Medium),
                            );
                            (None, Some(sl), tokens.status_warning)
                        }
                        EncryptionTier::Unknown => {
                            let sub = if chat.is_group {
                                format!("{group_people_count} people")
                            } else {
                                chat.participants
                                    .first()
                                    .map(|u| pretty_handle(u))
                                    .unwrap_or_else(|| "iMessage".to_owned())
                            };
                            let sl =
                                ui.layout_text(&sub, &TextStyle::new(11.0).weight(Weight::Medium));
                            (None, Some(sl), ui.surface.secondary_color())
                        }
                    }
                };

                let sub_natural_w = if let Some(ref bl) = pq3_pill_opt {
                    (bl.size.x + 24.0).min(max_text_w)
                } else if let Some(ref sl) = plain_sub_opt {
                    sl.size.x.min(max_text_w)
                } else {
                    0.0
                };
                let title_with_chev_w = (title_l.size.x + chev_w).min(max_text_w);
                let text_block_w = title_with_chev_w.max(sub_natural_w).min(max_text_w);

                let (identity_rect, av_rect, text_x, text_avail) = if use_centered {
                    let cluster_w = av_size + av_gap + text_block_w;
                    let pad_x = 8.0_f32;
                    let start_x = (top_row.center().x - cluster_w * 0.5)
                        .clamp(left_x + pad_x, (identity_max_x - cluster_w - pad_x).max(left_x));
                    let av_r = Rect::from_min_size(
                        vec2(start_x, top_row.center().y - av_size * 0.5),
                        Vec2::splat(av_size),
                    );
                    let id_r = Rect {
                        min: vec2((start_x - pad_x).max(left_x), top_row.min.y - 1.0),
                        max: vec2(
                            (start_x + cluster_w + pad_x)
                                .min(identity_max_x)
                                .max(left_x),
                            top_row.max.y + 1.0,
                        ),
                    };
                    let tx = av_r.max.x + av_gap;
                    let avail = (id_r.max.x - tx).clamp(0.0, text_block_w);
                    (id_r, av_r, tx, avail)
                } else {
                    let av_r = Rect::from_min_size(
                        vec2(left_x, top_row.center().y - av_size * 0.5),
                        Vec2::splat(av_size),
                    );
                    let clamped_max_x = identity_max_x.max(left_x);
                    let tx = av_r.max.x + av_gap;
                    let avail = (clamped_max_x - tx).max(0.0);
                    let id_r = Rect {
                        min: vec2(left_x, top_row.min.y),
                        max: vec2(clamped_max_x, top_row.max.y),
                    };
                    (id_r, av_r, tx, avail)
                };

                state.marks.set("header_identity_btn", identity_rect);
                let id_resp =
                    ui.interact(Id::new("header_identity_btn"), identity_rect, Sense::Click);
                if id_resp.hovered && identity_rect.width() > 0.0 {
                    ui.ctx.cursor = Cursor::Pointer;
                    ui.painter()
                        .fill(identity_rect, pill_corner, tokens.sidebar_row_hover);
                }
                if id_resp.clicked {
                    toggle_info = true;
                }

                let old_clip = ui.clip;
                if identity_rect.width() >= av_size * 0.5 {
                    ui.clip = old_clip.intersect(identity_rect.expand(1.0));
                    paint_chat_avatar(ui, textures, state, chat, av_rect, tokens);
                }

                let tc = ui.surface.text_color();
                let sc = ui.surface.secondary_color();
                if text_avail > 2.0 {
                    let text_clip = Rect::from_min_size(
                        vec2(text_x, top_row.min.y - 1.0),
                        vec2(text_avail, top_row.height() + 2.0),
                    );
                    ui.clip = old_clip.intersect(text_clip);
                    ui.painter().text(vec2(text_x, top_row.min.y + 0.5), &title_l, tc);
                    if text_avail >= 16.0 {
                        let chev_x =
                            (text_x + title_l.size.x + 6.5).min(text_x + text_avail - 5.5);
                        ui.painter().icon(
                            vec2(chev_x, top_row.min.y + 0.5 + title_l.size.y * 0.52),
                            10.5,
                            Icon::ChevronRight,
                            if id_resp.hovered { tc } else { sc.fade(0.75) },
                        );
                    }

                    // Subtitle / PQ3 Verified pill
                    let sub_y = top_row.min.y + 19.5;
                    if let Some(bl) = pq3_pill_opt {
                        let pill_w = (bl.size.x + 24.0).min(text_avail);
                        let pill_r =
                            Rect::from_min_size(vec2(text_x, sub_y - 1.5), vec2(pill_w, 17.5));
                        ui.painter()
                            .fill(pill_r, pill_corner, tokens.pq3_verified_pill_bg);
                        paint_icon(
                            ui,
                            vec2(pill_r.min.x + 10.0, pill_r.center().y),
                            11.0,
                            MsgIcon::ShieldCheckPq3,
                            tokens.pq3_verified_pill_fg,
                        );
                        ui.clip = ui.clip.intersect(pill_r);
                        ui.painter().text(
                            vec2(pill_r.min.x + 18.0, pill_r.center().y - bl.size.y * 0.5),
                            &bl,
                            tokens.pq3_verified_pill_fg,
                        );
                    } else if let Some(sl) = plain_sub_opt {
                        ui.painter().text(vec2(text_x, sub_y), &sl, plain_sub_color);
                    }
                }
                ui.clip = old_clip;
            } else {
                let identity_rect = Rect {
                    min: vec2(left_x, top_row.min.y),
                    max: vec2(identity_max_x.max(left_x), top_row.max.y),
                };
                state.marks.set("header_identity_btn", identity_rect);
                let _ = ui.interact(Id::new("header_identity_btn"), identity_rect, Sense::Click);
                let l = ui.layout_text(
                    "Select a Conversation",
                    &TextStyle::new(15.0).weight(Weight::Semibold),
                );
                let sc = ui.surface.secondary_color();
                ui.painter()
                    .text(vec2(left_x + 4.0, top_row.center().y - l.size.y * 0.5), &l, sc);
            }

            // FaceTime Video / Audio / Link grouped pill
            if let Some(chat) = active_chat_idx.and_then(|i| state.chats.get(i)) {
                let ft_green = if tokens.dark {
                    Color::hex(0x30D158)
                } else {
                    Color::hex(0x28CD41)
                };
                let active_call_matches = state.active_facetime_call.as_ref().is_some_and(|c| {
                    c.is_live() && c.chat_id.as_deref() == Some(chat.id.as_str())
                });
                let active_is_video = state.active_facetime_call.as_ref().is_some_and(|c| {
                    c.is_live()
                        && c.chat_id.as_deref() == Some(chat.id.as_str())
                        && c.kind == FaceTimeCallKind::Video
                });
                let active_is_audio = active_call_matches && !active_is_video;

                let group_fill = ui.surface.fill_color().fade(0.45);
                ui.painter().fill(ft_group_rect, pill_corner, group_fill);
                ui.painter().stroke(
                    ft_group_rect,
                    pill_corner,
                    0.75,
                    if is_flat {
                        tokens.card_stroke
                    } else if tokens.dark {
                        Color::white(0.10)
                    } else {
                        Color::black(0.07)
                    },
                );

                // 1. FaceTime Video
                let v_resp = ui.interact(
                    Id::new("header_facetime_video_btn"),
                    ft_video_rect,
                    Sense::Click,
                );
                if v_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let v_hov = ui.ctx.animate_bool(v_resp.id.with("h"), v_resp.hovered, Tuning::SNAP);
                let v_bg = if active_is_video {
                    ft_green
                } else {
                    ui.surface.fill_color().fade(0.15 + 0.90 * v_hov)
                };
                let v_fg = if active_is_video {
                    Color::WHITE
                } else if v_resp.hovered {
                    ft_green
                } else {
                    ui.surface.text_color()
                };
                ui.painter().fill(ft_video_rect, pill_corner, v_bg);
                paint_icon(ui, ft_video_rect.center(), 16.5, MsgIcon::Video, v_fg);
                if v_resp.clicked {
                    start_ft_call = Some(FaceTimeCallKind::Video);
                }
                v_resp.on_hover_text(ui, "FaceTime Video");

                // 2. FaceTime Audio
                let a_resp = ui.interact(
                    Id::new("header_facetime_audio_btn"),
                    ft_audio_rect,
                    Sense::Click,
                );
                if a_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let a_hov = ui.ctx.animate_bool(a_resp.id.with("h"), a_resp.hovered, Tuning::SNAP);
                let a_bg = if active_is_audio {
                    ft_green
                } else {
                    ui.surface.fill_color().fade(0.15 + 0.90 * a_hov)
                };
                let a_fg = if active_is_audio {
                    Color::WHITE
                } else if a_resp.hovered {
                    ft_green
                } else {
                    ui.surface.text_color()
                };
                ui.painter().fill(ft_audio_rect, pill_corner, a_bg);
                paint_icon(ui, ft_audio_rect.center(), 15.5, MsgIcon::Phone, a_fg);
                if a_resp.clicked {
                    start_ft_call = Some(FaceTimeCallKind::Audio);
                }
                a_resp.on_hover_text(ui, "FaceTime Audio");

                // 3. Create FaceTime Link
                let l_resp = ui.interact(
                    Id::new("header_facetime_link_btn"),
                    ft_link_rect,
                    Sense::Click,
                );
                if l_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let l_hov = ui.ctx.animate_bool(l_resp.id.with("h"), l_resp.hovered, Tuning::SNAP);
                let l_bg = ui.surface.fill_color().fade(0.15 + 0.90 * l_hov);
                let l_fg = if l_resp.hovered {
                    tokens.imessage_blue_solid
                } else {
                    ui.surface.text_color()
                };
                ui.painter().fill(ft_link_rect, pill_corner, l_bg);
                paint_icon(ui, ft_link_rect.center(), 15.0, MsgIcon::Link, l_fg);
                if l_resp.clicked {
                    create_ft_link = true;
                }
                l_resp.on_hover_text(ui, "Create FaceTime Link");

                // Hairline separator between FaceTime pill and Search/Info
                let sep_x = search_rect.min.x - (ft_sep_gap * 0.5);
                ui.painter().line(
                    vec2(sep_x, top_row.center().y - 10.0),
                    vec2(sep_x, top_row.center().y + 10.0),
                    1.0,
                    if is_flat {
                        tokens.chrome_divider
                    } else if tokens.dark {
                        Color::white(0.12)
                    } else {
                        Color::black(0.10)
                    },
                );
            }

            // In-chat Search button
            let s_resp = ui.interact(Id::new("header_search_btn"), search_rect, Sense::Click);
            if s_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let s_hov = ui.ctx.animate_bool(s_resp.id.with("h"), s_resp.hovered, Tuning::SNAP);
            let s_bg = if search_open {
                tokens.imessage_blue_solid
            } else {
                ui.surface.fill_color().fade(0.55 + 0.65 * s_hov)
            };
            let s_fg = if search_open {
                Color::WHITE
            } else {
                ui.surface.text_color()
            };
            ui.painter().fill(search_rect, pill_corner, s_bg);
            ui.painter().icon(search_rect.center(), 16.0, Icon::Search, s_fg);
            if s_resp.clicked {
                toggle_search = true;
            }
            s_resp.on_hover_text(ui, "Find in Conversation (Ctrl+Shift+F)");

            // Info (i) button
            let i_resp = ui.interact(Id::new("header_info_btn"), info_rect, Sense::Click);
            if i_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let i_hov = ui.ctx.animate_bool(i_resp.id.with("h"), i_resp.hovered, Tuning::SNAP);
            let i_bg = if state.group_info_open {
                tokens.imessage_blue_solid
            } else {
                ui.surface.fill_color().fade(0.55 + 0.65 * i_hov)
            };
            let i_fg = if state.group_info_open {
                Color::WHITE
            } else {
                tokens.imessage_blue_solid
            };
            ui.painter().fill(info_rect, pill_corner, i_bg);
            ui.painter().icon(info_rect.center(), 17.5, Icon::Info, i_fg);
            if i_resp.clicked && has_active_chat {
                toggle_info = true;
            }
            i_resp.on_hover_text(ui, "Conversation Info & PQ3 Keys (Ctrl+I)");

            // ---- Integrated In-Chat Search Strip ----
            if state.in_chat_search_query.is_some() {
                ui.horizontal(|ui| {
                    ui.spacing = 6.0;
                    let field_w = (ui.available_width() - 188.0).max(110.0);
                    let q_resp = {
                        let query = state.in_chat_search_query.as_mut().expect("checked Some above");
                        ui.add(
                            TextEdit::new(query)
                                .hint("Find in conversation…")
                                .search()
                                .width(field_w),
                        )
                    };
                    header.in_chat_search_id = Some(q_resp.id);
                    header.in_chat_search_focused = q_resp.focused;
                    if header.focus_in_chat_search_req {
                        ui.ctx.set_focus(Some(q_resp.id));
                        header.in_chat_search_focused = true;
                        header.focus_in_chat_search_req = false;
                    }

                    // Refresh memoized matches AFTER TextEdit mutates the query so a newly typed
                    // character immediately jumps to the matching message for the CURRENT query.
                    let q_str = state.in_chat_search_query.as_deref().unwrap_or("");
                    let msgs = state.active_messages();
                    let active_chat_rev = state
                        .selected_chat_id
                        .as_deref()
                        .map_or(0, |cid| state.chat_revision(cid));
                    let cache_hit = header.cached_in_chat_key.as_ref().is_some_and(
                        |(cid, len, rev, cached_q)| {
                            cid.as_deref() == state.selected_chat_id.as_deref()
                                && *len == msgs.len()
                                && *rev == active_chat_rev
                                && cached_q == q_str
                        },
                    );
                    if !cache_hit {
                        let needle = q_str.trim().to_ascii_lowercase();
                        header.cached_in_chat_matches = if needle.is_empty() {
                            Vec::new()
                        } else {
                            msgs.iter()
                                .filter(|m| {
                                    !m.unsent
                                        && m.text
                                            .as_deref()
                                            .is_some_and(|t| contains_ascii_ignore_case(t, &needle))
                                })
                                .map(|m| m.guid.clone())
                                .collect()
                        };
                        header.cached_in_chat_key = Some((
                            state.selected_chat_id.clone(),
                            msgs.len(),
                            active_chat_rev,
                            q_str.to_owned(),
                        ));
                    }

                    let in_chat_matches: &[String] = &header.cached_in_chat_matches;
                    let count = in_chat_matches.len();

                    if q_str != header.last_in_chat_query {
                        header.last_in_chat_query = q_str.to_owned();
                        header.in_chat_match_index = count.saturating_sub(1);
                        if let Some(newest) = in_chat_matches.last() {
                            jump_to_guid = Some(newest.clone());
                        }
                    }

                    if count > 0 {
                        header.in_chat_match_index %= count;
                    } else {
                        header.in_chat_match_index = 0;
                    }

                    let counter_text = if q_str.trim().is_empty() {
                        String::new()
                    } else if count == 0 {
                        "0 / 0".to_owned()
                    } else {
                        format!("{} / {}", header.in_chat_match_index + 1, count)
                    };
                    let cl = ui.layout_text(&counter_text, &TextStyle::new(12.0).weight(Weight::Medium));
                    let c_rect = ui.allocate(vec2(46.0, 30.0));
                    let sc = ui.surface.secondary_color();
                    ui.painter().text_centered(c_rect, &cl, sc, 1.0);

                    let prev_clicked = ui
                        .add(Button::icon_only(Icon::ChevronUp).small())
                        .clicked;
                    let next_clicked = ui
                        .add(Button::icon_only(Icon::ChevronDown).small())
                        .clicked;
                    if prev_clicked && count > 0 {
                        header.in_chat_match_index =
                            (header.in_chat_match_index + count - 1) % count;
                        jump_to_guid = in_chat_matches.get(header.in_chat_match_index).cloned();
                    }
                    if next_clicked && count > 0 {
                        header.in_chat_match_index = (header.in_chat_match_index + 1) % count;
                        jump_to_guid = in_chat_matches.get(header.in_chat_match_index).cloned();
                    }

                    if ui.add(Button::new("Done").small().plain()).clicked {
                        toggle_search = true;
                    }
                });
            }
        });

    if is_flat {
        let div_layer = ctx.layer(Id::new("header_flat_divider"), Order::Bar);
        let mut p = ctx.painter(div_layer, cap_rect.expand(2.0));
        p.fill(
            Rect::from_min_size(vec2(cap_rect.min.x, cap_rect.max.y - 1.0), vec2(cap_rect.width(), 1.0)),
            0.0,
            tokens.chrome_divider,
        );
    }

    if let Some(kind) = start_ft_call
        && let Some(chat) = active_chat_idx.and_then(|i| state.chats.get(i))
    {
        let recipients = if chat.participants.is_empty() {
            vec![chat.id.clone()]
        } else {
            chat.participants.clone()
        };
        backend.send(BackendCommand::StartFaceTimeCall {
            chat_id: Some(chat.id.clone()),
            recipients,
            kind,
        });
    }
    if create_ft_link
        && let Some(chat) = active_chat_idx.and_then(|i| state.chats.get(i))
    {
        backend.send(BackendCommand::CreateFaceTimeLink {
            chat_id: Some(chat.id.clone()),
            title: Some(chat.display_title.clone()),
        });
    }
    if toggle_search {
        if state.in_chat_search_query.is_some() {
            state.in_chat_search_query = None;
            header.last_in_chat_query.clear();
            header.in_chat_match_index = 0;
        } else {
            state.in_chat_search_query = Some(String::new());
            header.focus_in_chat_search_req = true;
        }
    }
    if toggle_info {
        state.group_info_open = !state.group_info_open;
    }
    if let Some(guid) = jump_to_guid {
        state.scroll_to_guid_req = Some(guid.clone());
        state.highlighted_guid = Some((guid, ctx.time));
    }

    cap_rect
}

#[allow(clippy::too_many_arguments)]
fn paint_new_chat_to_bar(
    ctx: &mut Context,
    header: &mut HeaderState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    cap_x: f32,
    cap_y: f32,
    cap_w: f32,
) -> Rect {
    header.in_chat_search_focused = false;
    header.to_input_focused = false;
    // Pre-estimate how many chip rows are needed so the glass capsule sizes smoothly.
    let inner_w = (cap_w - 24.0).max(180.0);
    let chip_h = 26.0_f32;
    let chip_gap = 6.0_f32;
    let mut row_x = 34.0_f32; // after "To:"
    let mut rows = 1usize;
    let mut chip_widths = Vec::with_capacity(state.new_chat_recipients.len());
    let pq3_label_w = ctx.measure("PQ3", 10.0, Weight::Bold).x;
    for uri in &state.new_chat_recipients {
        let name = state.display_name_for(uri);
        let reach = state.reachability_cache.get(uri);
        let extra = match reach {
            // 10 left pad + 5 gap + 13 shield->PQ3 + pq3_label_w + 6 gap->× + 16 × button + 4 right pad
            Some(ReachabilityState::ReachablePq3 { .. }) => 54.0 + pq3_label_w,
            Some(ReachabilityState::Unregistered) | Some(ReachabilityState::Error(_)) => 48.0,
            Some(ReachabilityState::Querying) | None => 44.0,
            Some(ReachabilityState::ReachableClassical { .. }) => 38.0,
        };
        let label_w = ctx.measure(&name, 12.5, Weight::Semibold).x;
        let cw = (label_w + extra).min((inner_w - 56.0).max(96.0));
        chip_widths.push(cw);
        if row_x + cw + chip_gap > inner_w - 36.0 && row_x > 34.0 {
            rows += 1;
            row_x = 0.0;
        }
        row_x += cw + chip_gap;
    }
    // Leave at least 150pt for the inline typing input on the last row, else wrap to a new row.
    if row_x + 150.0 > inner_w - 36.0 && !state.new_chat_recipients.is_empty() {
        rows += 1;
    }
    let cap_h = (20.0 + rows as f32 * 34.0).clamp(58.0, 148.0);
    let cap_rect = Rect::from_min_size(vec2(cap_x, cap_y), vec2(cap_w, cap_h));

    let mut remove_idx: Option<usize> = None;
    let mut cancel_new_chat = false;
    let mut commit_raw: Option<String> = None;
    let mut input_focused = false;

    let is_flat = tokens.is_flat();
    let pill_corner = tokens.pill_corner();
    let row_corner = tokens.row_corner();
    let card_corner = tokens.card_corner();

    Panel::new("messages_new_chat_to_bar", cap_rect)
        .order(Order::Bar)
        .material(glass.header_capsule)
        .corner(tokens.header_corner(true))
        .padding(12.0)
        .show(ctx, |ui| {
            let area = ui.available();
            let cancel_rect = Rect::from_min_size(
                vec2(area.max.x - 28.0, area.min.y + 3.0),
                Vec2::splat(28.0),
            );
            let cancel_resp = ui.interact(Id::new("new_chat_cancel_btn"), cancel_rect, Sense::Click);
            if cancel_resp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
            }
            let c_bg = ui.surface.fill_color().fade(if cancel_resp.hovered { 1.1 } else { 0.65 });
            let c_fg = ui.surface.secondary_color();
            ui.painter().fill(cancel_rect, pill_corner, c_bg);
            ui.painter().icon(cancel_rect.center(), 13.0, Icon::Close, c_fg);
            if cancel_resp.clicked {
                cancel_new_chat = true;
            }
            cancel_resp.on_hover_text(ui, "Cancel New Message (Esc)");

            // "To:" prefix label
            let to_l = ui.layout_text("To:", &TextStyle::new(14.0).weight(Weight::Medium));
            let to_c = ui.surface.secondary_color();
            ui.painter().text(vec2(area.min.x + 2.0, area.min.y + 7.0), &to_l, to_c);

            let content_max_x = cancel_rect.min.x - 8.0;
            let mut cur_x = area.min.x + to_l.size.x + 10.0;
            let mut cur_y = area.min.y + 3.0;

            // Render recipient chips with reachability color-coding
            let recipients = state.new_chat_recipients.clone();
            for (idx, uri) in recipients.iter().enumerate() {
                let cw = chip_widths.get(idx).copied().unwrap_or(110.0);
                if cur_x + cw > content_max_x && cur_x > area.min.x + 4.0 {
                    cur_x = area.min.x;
                    cur_y += 34.0;
                }
                let chip_rect = Rect::from_min_size(vec2(cur_x, cur_y), vec2(cw, chip_h));
                let reach = state.reachability_cache.get(uri);
                let name = state.display_name_for(uri);

                let (bg, fg, badge_kind, tooltip_text) = match reach {
                    Some(ReachabilityState::ReachablePq3 { device_count, .. }) => (
                        tokens.imessage_blue_solid,
                        Color::WHITE,
                        ChipBadge::Pq3,
                        format!("{} · PQ3 Verified ({device_count} devices)", pretty_handle(uri)),
                    ),
                    Some(ReachabilityState::ReachableClassical {
                        device_count,
                        is_ngm,
                        ..
                    }) => (
                        tokens.imessage_blue_solid.lerp(Color::gray(0.45), 0.38),
                        Color::WHITE,
                        ChipBadge::None,
                        format!(
                            "{} · {} ({device_count} devices)",
                            pretty_handle(uri),
                            if *is_ngm { "NGM-EC" } else { "Legacy Pair" }
                        ),
                    ),
                    Some(ReachabilityState::Unregistered) => (
                        tokens.status_warning.alpha(0.24),
                        if tokens.dark {
                            tokens.status_warning
                        } else {
                            Color::hex(0x9A5700)
                        },
                        ChipBadge::Warning,
                        format!("{} · Not registered with iMessage", pretty_handle(uri)),
                    ),
                    Some(ReachabilityState::Error(err)) => (
                        tokens.destructive_red.alpha(0.20),
                        tokens.destructive_red,
                        ChipBadge::Warning,
                        format!("{} · Lookup error: {err}", pretty_handle(uri)),
                    ),
                    Some(ReachabilityState::Querying) | None => (
                        ui.surface.strong_fill_color(),
                        ui.surface.text_color(),
                        ChipBadge::Querying,
                        format!("Checking iMessage reachability for {}…", pretty_handle(uri)),
                    ),
                };

                let chip_resp =
                    ui.interact(Id::new(("to_chip", uri)), chip_rect, Sense::Hover);
                ui.painter().fill(chip_rect, pill_corner, bg);
                if matches!(badge_kind, ChipBadge::Warning) {
                    ui.painter()
                        .stroke(chip_rect, pill_corner, 1.0, fg.alpha(0.42));
                }

                let mut lx = chip_rect.min.x + 10.0;
                let badge_reserve = match badge_kind {
                    ChipBadge::Pq3 => 44.0 + pq3_label_w,
                    ChipBadge::Warning => 38.0,
                    ChipBadge::Querying => 34.0,
                    ChipBadge::None => 28.0,
                };
                let max_lbl_w = (chip_rect.width() - 10.0 - badge_reserve).max(24.0);
                let name_style = TextStyle::new(12.5).weight(Weight::Semibold);
                let mut nl = ui.layout_text(&name, &name_style);
                if nl.size.x > max_lbl_w + 0.5 {
                    let chars: Vec<char> = name.chars().collect();
                    let mut lo = 1usize;
                    let mut hi = chars.len();
                    let mut best = ui.layout_text("…", &name_style);
                    while lo <= hi {
                        let mid = (lo + hi) / 2;
                        let disp = truncate_chars(&name, mid);
                        let cand = ui.layout_text(&disp, &name_style);
                        if cand.size.x <= max_lbl_w {
                            best = cand;
                            lo = mid + 1;
                        } else {
                            if mid == 0 {
                                break;
                            }
                            hi = mid - 1;
                        }
                    }
                    nl = best;
                }
                ui.painter()
                    .text(vec2(lx, chip_rect.center().y - nl.size.y * 0.5), &nl, fg);
                lx += nl.size.x + 5.0;

                match badge_kind {
                    ChipBadge::Pq3 => {
                        paint_icon(
                            ui,
                            vec2(lx + 5.0, chip_rect.center().y),
                            11.0,
                            MsgIcon::ShieldCheckPq3,
                            Color::WHITE,
                        );
                        let pq_l = ui.layout_text("PQ3", &TextStyle::new(10.0).weight(Weight::Bold));
                        ui.painter().text(
                            vec2(lx + 13.0, chip_rect.center().y - pq_l.size.y * 0.5),
                            &pq_l,
                            Color::white(0.92),
                        );
                    }
                    ChipBadge::Warning => {
                        ui.painter()
                            .icon(vec2(lx + 5.0, chip_rect.center().y), 12.0, Icon::Warning, fg);
                    }
                    ChipBadge::Querying => {
                        let spin_r = Rect::from_center_size(
                            vec2(lx + 6.0, chip_rect.center().y),
                            Vec2::splat(12.0),
                        );
                        ui.in_rect(("chip_spin", idx), spin_r, |ui| {
                            ui.add(Spinner::new().size(11.0));
                        });
                    }
                    ChipBadge::None => {}
                }

                // Trailing × remove hit target
                let x_rect = Rect::from_center_size(
                    vec2(chip_rect.max.x - 12.0, chip_rect.center().y),
                    Vec2::splat(16.0),
                );
                let x_resp = ui.interact(Id::new(("to_chip_rm", idx, uri)), x_rect, Sense::Click);
                if x_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                    ui.painter().fill(x_rect, Corner::Capsule, fg.alpha(0.20));
                }
                ui.painter().icon(x_rect.center(), 9.5, Icon::Close, fg.fade(0.88));
                if x_resp.clicked {
                    remove_idx = Some(idx);
                }

                chip_resp.on_hover_text(ui, &tooltip_text);
                cur_x += cw + chip_gap;
            }

            // Inline text input placed after the last chip (wrapping to next line if tight)
            if cur_x + 140.0 > content_max_x && cur_x > area.min.x + 4.0 {
                cur_x = area.min.x;
                cur_y += 34.0;
            }
            let input_w = (content_max_x - cur_x).max(120.0);
            let input_rect = Rect::from_min_size(vec2(cur_x, cur_y - 3.0), vec2(input_w, 32.0));
            let in_resp = ui.in_rect("new_chat_to_field_wrap", input_rect, |ui| {
                ui.add(
                    TextEdit::new(&mut state.new_chat_input)
                        .hint("Type a name, email, or phone…")
                        .width(input_w),
                )
            });
            header.to_input_id = Some(in_resp.id);
            state.marks.set("new_chat_to_input", in_resp.rect);
            input_focused = in_resp.focused;

            if header.focus_to_input_req {
                ui.ctx.set_focus(Some(in_resp.id));
                header.focus_to_input_req = false;
                input_focused = true;
            }
            header.to_input_focused = input_focused;

            // Commit on comma/semicolon typed directly into the field
            if state.new_chat_input.contains(',') || state.new_chat_input.contains(';') {
                commit_raw = Some(std::mem::take(&mut state.new_chat_input));
            }
        });

    // Memoize `"To:"` autocomplete suggestions so composing does not re-sort all contacts at 120 Hz.
    let ac_hit = header.cached_autocomplete_key.as_ref().is_some_and(
        |(q, recips, crev, chrev, clen, chlen)| {
            q == &state.new_chat_input
                && recips == &state.new_chat_recipients
                && *crev == state.contacts_revision
                && *chrev == state.chats_revision
                && *clen == state.contacts.len()
                && *chlen == state.chats.len()
        },
    );
    if !ac_hit {
        header.cached_autocomplete = build_autocomplete_candidates(
            state,
            &state.new_chat_input,
            &state.new_chat_recipients,
            6,
        );
        header.cached_autocomplete_key = Some((
            state.new_chat_input.clone(),
            state.new_chat_recipients.clone(),
            state.contacts_revision,
            state.chats_revision,
            state.contacts.len(),
            state.chats.len(),
        ));
    }
    let autocomplete = &header.cached_autocomplete;
    if input_focused {
        if ctx.input.take_key(Key::Enter) || ctx.input.take_key(Key::Tab) {
            let trimmed = state.new_chat_input.trim().to_owned();
            if !trimmed.is_empty() {
                if !trimmed.contains('@')
                    && !trimmed.chars().any(|c| c.is_ascii_digit())
                    && !autocomplete.is_empty()
                {
                    commit_raw = Some(autocomplete[0].uri.clone());
                } else {
                    commit_raw = Some(trimmed);
                }
                state.new_chat_input.clear();
            }
        } else if state.new_chat_input.is_empty()
            && !state.new_chat_recipients.is_empty()
            && ctx.input.take_key(Key::Backspace)
        {
            state.new_chat_recipients.pop();
            sync_new_chat_preview(state, backend);
        }
    }

    if let Some(idx) = remove_idx {
        if idx < state.new_chat_recipients.len() {
            state.new_chat_recipients.remove(idx);
            sync_new_chat_preview(state, backend);
        }
    }
    if let Some(raw) = commit_raw {
        commit_recipient_tokens(state, backend, &raw);
    }
    if cancel_new_chat {
        state.composing_new_chat = false;
        state.new_chat_input.clear();
    }

    if is_flat {
        let div_layer = ctx.layer(Id::new("new_chat_to_flat_divider"), Order::Bar);
        let mut p = ctx.painter(div_layer, cap_rect.expand(2.0));
        p.fill(
            Rect::from_min_size(
                vec2(cap_rect.min.x, cap_rect.max.y - 1.0),
                vec2(cap_rect.width(), 1.0),
            ),
            0.0,
            tokens.chrome_divider,
        );
    }

    // ---- Floating Autocomplete Dropdown (`Order::Popup`) ----
    if state.composing_new_chat && !autocomplete.is_empty() {
        let drop_w = cap_w.clamp(260.0, 420.0);
        let row_h = 44.0_f32;
        let drop_h = 16.0 + autocomplete.len() as f32 * row_h;
        let drop_rect = Rect::from_min_size(vec2(cap_rect.min.x + 28.0, cap_rect.max.y + 8.0), vec2(drop_w, drop_h));
        let mut chosen_uri: Option<String> = None;

        Panel::new("new_chat_autocomplete", drop_rect)
            .order(Order::Popup)
            .material(glass.modal_sheet)
            .corner(card_corner)
            .padding(8.0)
            .show(ctx, |ui| {
                // Legible frosted scrim backing inside dropdown so entries stay crisp over vibrant photos.
                ui.painter().fill(drop_rect, card_corner, tokens.elevated_scrim);
                ui.painter()
                    .stroke(drop_rect, card_corner, 0.75, tokens.card_stroke);
                ui.spacing = 2.0;
                for cand in autocomplete {
                    let rw = ui.available_width();
                    let r = ui.allocate(vec2(rw, row_h - 2.0));
                    let resp = ui.interact(
                        Id::new(("to_ac_item", &cand.uri)),
                        r,
                        Sense::Click,
                    );
                    if resp.hovered {
                        ui.ctx.cursor = Cursor::Pointer;
                        ui.painter()
                            .fill(r, row_corner, tokens.sidebar_row_hover);
                    }
                    let tc = ui.surface.text_color();
                    let sc = ui.surface.secondary_color();
                    let nl = ui.layout_text(
                        &cand.display_name,
                        &TextStyle::new(13.5).weight(Weight::Semibold),
                    );
                    let sl = ui.layout_text(&cand.subtitle, &TextStyle::new(11.5));
                    ui.painter().text(vec2(r.min.x + 10.0, r.min.y + 5.0), &nl, tc);
                    ui.painter().text(vec2(r.min.x + 10.0, r.min.y + 23.0), &sl, sc);

                    if matches!(
                        state.reachability_cache.get(&cand.uri),
                        Some(ReachabilityState::ReachablePq3 { .. })
                    ) {
                        let pq = ui.layout_text("PQ3", &TextStyle::new(10.5).weight(Weight::Semibold));
                        let badge_r = Rect::from_min_size(
                            vec2(r.max.x - pq.size.x - 22.0, r.center().y - 9.0),
                            vec2(pq.size.x + 14.0, 18.0),
                        );
                        ui.painter()
                            .fill(badge_r, pill_corner, tokens.pq3_verified_pill_bg);
                        ui.painter()
                            .text_centered(badge_r, &pq, tokens.pq3_verified_pill_fg, 1.0);
                    }

                    if resp.clicked {
                        chosen_uri = Some(cand.uri.clone());
                    }
                }
            });

        if let Some(uri) = chosen_uri {
            commit_recipient_tokens(state, backend, &uri);
            state.new_chat_input.clear();
            if let Some(id) = header.to_input_id {
                ctx.set_focus(Some(id));
            }
        }
    }

    cap_rect
}

enum ChipBadge {
    Pq3,
    Warning,
    Querying,
    None,
}
