//! Pixel-accurate Apple Messages timeline row renderer:
//! - Clustered outgoing viewport-gradient blue bubbles & incoming neutral bubbles
//! - Borderless jumbo emoji, bold Subject lines, rich text & iOS 18 text effects
//! - Inline Reply Quote cards + curved connector arc with click-to-jump
//! - Clickable `"Edited"` history expansion (prior `StoredEdit` bubbles at `0.58` opacity)
//! - Unsent tombstones, delivery/read/played/retry receipts, bubble effects & `"↻ Replay"`
//! - Hover reaction trigger pill, right-click Tapback overlay, and animated 3-dot typing bubble

use std::borrow::Cow;
use std::collections::HashMap;
use std::f32::consts::FRAC_PI_2;
use std::time::Duration;

use messages_theme::{
    AvatarPainter, BubblePainter, BubbleStyle, ImageRole, MsgIcon, RichTextPainter,
    ScreenEffectsEngine, TextureCache, TextureState, ViewportGradient, is_jumbo_emoji, paint_icon,
};
use messages_types::{
    BackendCommand, BackendHandle, ClusterPos, DeliveryStatus, EncryptionTier, MessageEffect,
    MessageItem, ParsedBalloon, ReachabilityState, ThemeTokens, TimelineRow, UiState,
    extract_core_guid,
};
use rust_glass::context::Cursor;
use rust_glass::prelude::{Color, Corner, Rect, Sense, TextStyle, Ui, Vec2, Weight, vec2};

use crate::clustering::{format_clock_time, vertical_gap_after_cluster};
use crate::media_cards::{
    AudioPlaybackState, PathStatusCache, fit_video_card_size, is_image_attachment,
    is_video_attachment, measure_file_card_width_cached, paint_audio_waveform_pill_cached,
    paint_balloon_card, paint_file_card_cached, paint_inline_photo, paint_video_card_cached,
    truncate_ellipsis,
};
use crate::tapback_ui::paint_bubble_tapback_badges;
use crate::video_player::InlineVideoState;
use crate::virtual_list::{
    DRAG_REPLY_SETTLE_EPS_PT, DRAG_REPLY_THRESHOLD_PT, DragReplyState, HIGHLIGHT_PULSE_DURATION_S,
    HeightIndex,
};

const ROW_PAD_X: f32 = 18.0;
const GROUP_AVATAR_SIZE: f32 = 28.0;
const GROUP_AVATAR_GUTTER: f32 = 36.0; // 28pt avatar + 8pt gap
const BUBBLE_PAD_X: f32 = 13.0;
const BUBBLE_PAD_Y: f32 = 8.0;
const BUBBLE_MIN_W: f32 = 38.0;
const BUBBLE_MIN_H: f32 = 34.0;

/// Shared mutable rendering context passed to each visible [`TimelineRow`].
pub struct MessageRowContext<'a> {
    pub state: &'a mut UiState,
    pub backend: &'a dyn BackendHandle,
    pub textures: &'a mut TextureCache,
    pub bubbles: &'a mut BubblePainter,
    pub effects: &'a mut ScreenEffectsEngine,
    pub tokens: &'a ThemeTokens,
    pub viewport_grad: ViewportGradient,
    pub viewport_sms_grad: ViewportGradient,
    pub is_group: bool,
    pub rows: &'a [TimelineRow],
    pub index: &'a HeightIndex,
    pub last_outgoing_guid: Option<&'a str>,
    pub editing_guid: Option<&'a str>,
    pub edited_counter: &'a mut usize,
    pub photo_counter: &'a mut usize,
    pub marked_first_photo_bubble: &'a mut bool,
    pub audio: &'a mut AudioPlaybackState,
    pub video: &'a mut InlineVideoState,
    pub path_cache: &'a mut PathStatusCache,
    pub local_poll_votes: &'a mut HashMap<String, String>,
    pub bubble_effect_replays: &'a mut HashMap<String, f64>,
    pub hover_since: &'a mut Option<(String, f64)>,
    pub last_effect_origin: &'a mut Option<Rect>,
    pub drag_reply: &'a mut DragReplyState,
    pub unoccluded_top_y: f32,
    pub unoccluded_bottom_y: f32,
}

/// Paint one [`TimelineRow`] inside the virtualized timeline `Ui`.
pub fn paint_timeline_row(
    ui: &mut Ui,
    _row_idx: usize,
    row: &TimelineRow,
    ctx: &mut MessageRowContext<'_>,
) {
    match row {
        TimelineRow::DateDivider {
            label_bold,
            label_time,
        } => paint_date_divider(ui, label_bold, label_time, ctx.tokens),

        TimelineRow::SystemEvent { text } => paint_system_event(ui, text, ctx.tokens),

        TimelineRow::TypingIndicator { senders } => paint_typing_row(ui, senders, ctx),

        TimelineRow::Message {
            item,
            cluster,
            show_sender_label,
            show_avatar,
        } => paint_message_item(
            ui,
            item,
            *cluster,
            *show_sender_label,
            *show_avatar,
            ctx,
        ),
    }
}

fn paint_date_divider(ui: &mut Ui, label_bold: &str, label_time: &str, tokens: &ThemeTokens) {
    let w = ui.available_width();
    let r = ui.allocate(vec2(w, 34.0));
    let bold_l = ui.layout_text(label_bold, &TextStyle::new(11.5).weight(Weight::Semibold));
    let space_w = if !label_bold.is_empty() && !label_time.is_empty() {
        4.5
    } else {
        0.0
    };
    let time_l = ui.layout_text(label_time, &TextStyle::new(11.5).weight(Weight::Regular));
    let total_w = bold_l.size.x + space_w + time_l.size.x;
    let pill_w = total_w + 18.0;
    let pill_h = 21.0_f32;
    let pill_rect = Rect::from_center_size(r.center(), vec2(pill_w, pill_h));
    let pill_corner = tokens.pill_corner();
    let x0 = r.center().x - total_w * 0.5;
    let y_bold = r.center().y - bold_l.size.y * 0.5;
    let y_time = r.center().y - time_l.size.y * 0.5;
    let mut p = ui.painter();
    p.fill(pill_rect, pill_corner, tokens.timestamp_pill_bg);
    if tokens.is_flat() {
        p.stroke(pill_rect, pill_corner, 0.5, tokens.card_stroke);
    }
    p.text(vec2(x0, y_bold), &bold_l, tokens.incoming_text_secondary);
    if !label_time.is_empty() {
        p.text(
            vec2(x0 + bold_l.size.x + space_w, y_time),
            &time_l,
            tokens.incoming_text_secondary,
        );
    }
}

fn resolve_bubble_style(item: &MessageItem, state: &UiState) -> BubbleStyle {
    if !item.is_from_me {
        return BubbleStyle::Incoming;
    }
    if state.service_type_for_chat(&item.chat_id).is_sms() {
        return BubbleStyle::Sms;
    }
    if !item.verified_pq3
        && let Some(chat) = state.chats.iter().find(|c| c.id == item.chat_id)
        && !chat.is_group
        && matches!(chat.encryption, EncryptionTier::Unknown)
    {
        let self_norm = state
            .self_handle
            .as_deref()
            .map(messages_types::normalize_handle);
        let peer = chat.participants.iter().find(|uri| {
            self_norm
                .as_deref()
                .is_none_or(|sh| messages_types::normalize_handle(uri) != sh)
        });
        if let Some(uri) = peer {
            let norm = messages_types::normalize_handle(uri);
            if norm.starts_with("tel:")
                && matches!(
                    state
                        .reachability_cache
                        .get(uri)
                        .or_else(|| state.reachability_cache.get(&norm)),
                    Some(ReachabilityState::Unregistered)
                )
            {
                return BubbleStyle::Sms;
            }
        }
    }
    BubbleStyle::IMessage
}

fn dispatch_retry_send(item: &MessageItem, ctx: &mut MessageRowContext<'_>) {
    ctx.state.mark_message_retrying(&item.chat_id, &item.guid);
    ctx.backend.send(BackendCommand::RetrySendMessage {
        chat_id: item.chat_id.clone(),
        guid: item.guid.clone(),
    });
}

fn truncate_error_for_footer(reason: &str, max_chars: usize) -> String {
    let stripped: String = reason
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{061C}'
                )
        })
        .collect();
    let clean: String = stripped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let prefix: String = clean.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{}…", prefix.trim_end())
}

fn paint_system_event(ui: &mut Ui, text: &str, tokens: &ThemeTokens) {
    let w = ui.available_width();
    let r = ui.allocate(vec2(w, 28.0));
    let l = ui.layout_text(text, &TextStyle::new(11.5).weight(Weight::Medium));
    ui.painter()
        .text_centered(r, &l, tokens.incoming_text_secondary, 1.0);
}

fn paint_typing_row(ui: &mut Ui, senders: &[String], ctx: &mut MessageRowContext<'_>) {
    let w = ui.available_width();
    let row_h = 46.0f32;
    let r = ui.allocate(vec2(w, row_h));

    let gutter = if ctx.is_group { GROUP_AVATAR_GUTTER } else { 0.0 };
    let bx = r.min.x + ROW_PAD_X + gutter;
    let by = r.min.y + 4.0;
    let bubble_rect = Rect::from_min_size(vec2(bx, by), vec2(62.0, 34.0));

    if ctx.is_group
        && let Some(first_sender) = senders.first()
    {
        let display = ctx.state.display_name_for(first_sender);
        let photo = lookup_contact_avatar(ui, ctx.state, ctx.textures, first_sender);
        let avatar_rect = Rect::from_min_size(
            vec2(r.min.x + ROW_PAD_X, bubble_rect.max.y - GROUP_AVATAR_SIZE),
            vec2(GROUP_AVATAR_SIZE, GROUP_AVATAR_SIZE),
        );
        AvatarPainter::paint_avatar(ui, avatar_rect, &display, first_sender, photo, ctx.tokens);
    }

    ctx.bubbles
        .paint_typing_bubble(ui, bubble_rect, ui.ctx.time, ctx.tokens);
}

#[allow(clippy::too_many_arguments)]
fn paint_message_item(
    ui: &mut Ui,
    item: &MessageItem,
    cluster: ClusterPos,
    show_sender_label: bool,
    show_avatar: bool,
    ctx: &mut MessageRowContext<'_>,
) {
    let avail_w = ui.available_width();
    let content_left = ROW_PAD_X;
    let content_right = (avail_w - ROW_PAD_X).max(content_left + 120.0);
    let content_w = (content_right - content_left).max(120.0);
    let group_indent = if ctx.is_group && !item.is_from_me {
        GROUP_AVATAR_GUTTER
    } else {
        0.0
    };
    let bubble_max_w = ((content_w - group_indent) * 0.66).clamp(220.0, 520.0);

    // Dim non-target bubbles subtly when Edit mode is spotlighting one message.
    let saved_opacity = ui.opacity;
    if let Some(editing) = ctx.editing_guid
        && !editing.eq_ignore_ascii_case(&item.guid)
    {
        ui.opacity *= 0.65;
    }

    // 1. Unsent tombstone ghost pill.
    if item.unsent {
        paint_unsent_tombstone(
            ui,
            item,
            avail_w,
            content_left + group_indent,
            content_right,
            ctx,
        );
        ui.space(vertical_gap_after_cluster(cluster));
        ui.opacity = saved_opacity;
        return;
    }

    // 2. Group incoming sender name label (`First`/`Solo`).
    let drag_offset_x = ctx.drag_reply.offset_for(&item.guid);
    let row_left = content_left + group_indent + drag_offset_x;
    let row_right = content_right + drag_offset_x;

    if show_sender_label {
        let sender_name = ctx.state.display_name_for(&item.sender);
        let l = ui.layout_text(&sender_name, &TextStyle::new(11.5).weight(Weight::Medium));
        let r = ui.allocate(vec2(avail_w, 17.0));
        ui.painter().text(
            vec2(r.min.x + content_left + group_indent + 10.0, r.min.y + 1.0),
            &l,
            ctx.tokens.incoming_text_secondary,
        );
    }

    // 3. Inline Reply Quote Card + curved connector spine (if `reply_to_guid` is set).
    let mut reply_quote_rect: Option<Rect> = None;
    if let Some(parent_guid) = item.reply_to_guid.as_deref() {
        reply_quote_rect = Some(paint_reply_quote_card(
            ui,
            item,
            parent_guid,
            avail_w,
            row_left,
            row_right,
            bubble_max_w,
            ctx,
        ));
    }

    // 4. Expanded Edit History bubbles stacked at `0.58` opacity above the edited bubble.
    if !item.edits.is_empty() && ctx.state.expanded_edit_guids.contains(&item.guid) {
        let prev_op = ui.opacity;
        ui.opacity = prev_op * 0.58;
        for (edit_idx, edit) in item.edits.iter().enumerate() {
            let text_w_cap = (bubble_max_w - BUBBLE_PAD_X * 2.0).max(60.0);
            let prepared =
                RichTextPainter::prepare_message_text(ui, &edit.text, &[], text_w_cap, 14.0);
            let measured = prepared.size();
            let bw = (measured.x + BUBBLE_PAD_X * 2.0).clamp(BUBBLE_MIN_W, bubble_max_w);
            let bh = (measured.y + BUBBLE_PAD_Y * 2.0).max(32.0);
            let row_rect = ui.allocate(vec2(avail_w, bh + 3.0));
            let bx = if item.is_from_me {
                row_rect.min.x + row_right - bw
            } else {
                row_rect.min.x + row_left
            };
            let brect = Rect::from_min_size(vec2(bx, row_rect.min.y), vec2(bw, bh));
            let edit_style = resolve_bubble_style(item, ctx.state);
            let edit_grad = match edit_style {
                BubbleStyle::Sms => &ctx.viewport_sms_grad,
                BubbleStyle::IMessage | BubbleStyle::Incoming => &ctx.viewport_grad,
            };
            ctx.bubbles.paint_bubble_styled(
                ui,
                brect,
                edit_style,
                if edit_idx == 0 {
                    ClusterPos::First
                } else {
                    ClusterPos::Middle
                },
                false,
                ctx.tokens,
                edit_grad,
            );
            let fg = if item.is_from_me {
                ctx.tokens.outgoing_text_primary
            } else {
                ctx.tokens.incoming_text_primary
            };
            prepared.paint(
                ui,
                brect.min + vec2(BUBBLE_PAD_X, BUBBLE_PAD_Y),
                fg,
                item.is_from_me,
                ctx.tokens,
                None,
            );
        }
        ui.opacity = prev_op;
    }

    // 5. Extra top clearance for overhanging Tapback corner badges.
    if !item.active_reactions.is_empty() {
        ui.space(12.0);
    }

    // 6. Primary message content (Audio pill, Jumbo Emoji, Inline Photos, File cards, Balloons, Text bubble).
    let bubble_id = ui.make_id(("msg_bubble", &item.guid));
    let mut main_bubble_rect: Option<Rect> = None;
    let mut tapback_anchor_rect: Option<Rect> = None;
    let mut secondary_clicked = false;
    let mut bubble_hovered = false;
    let mut bubble_pressed = false;
    let mut media_or_card_active = false;

    let mut image_atts: Vec<&messages_types::StoredAttachment> = Vec::new();
    let mut video_atts: Vec<&messages_types::StoredAttachment> = Vec::new();
    let mut file_atts: Vec<&messages_types::StoredAttachment> = Vec::new();
    if !item.attachments.is_empty() {
        for att in &item.attachments {
            if is_image_attachment(att) {
                image_atts.push(att);
            } else if is_video_attachment(att) {
                video_atts.push(att);
            } else {
                file_atts.push(att);
            }
        }
        let has_real_media = !image_atts.is_empty() || !video_atts.is_empty();
        if has_real_media && !file_atts.is_empty() {
            // Suppress unpopulated CloudKit `at_0_<guid>` placeholder ghosts when the message
            // already carries a real live APNs photo or video attachment.
            file_atts.retain(|a| {
                !(a.local_path.is_none()
                    && a.mmcs_url.is_none()
                    && a.filename.is_none()
                    && a.mime_type.is_none()
                    && a.uti.is_none()
                    && a.size.is_none())
            });
        }
    }

    // Check active bubble effect animation timing (`Slam`, `Loud`, `Gentle`, `InvisibleInk`).
    // Gate expressive transforms on window focus so unfocused bubbles paint at normal 1.0x size
    // rather than freezing mid-animation when background repaints are suppressed.
    let effect_elapsed_s = ctx
        .bubble_effect_replays
        .get(&item.guid)
        .map(|&started| (ui.ctx.time - started).max(0.0) as f32);
    let effect_transform = if ui.ctx.input.focused {
        item.effect
            .as_ref()
            .and_then(|fx| bubble_effect_transform(fx, effect_elapsed_s, ui.ctx.theme.reduce_motion))
    } else {
        None
    };
    if effect_transform.is_some() {
        ui.ctx.request_repaint();
    }

    if item.is_audio_message {
        let row_rect = ui.allocate(vec2(avail_w, 48.0));
        let bx = if item.is_from_me {
            row_rect.min.x + row_right - 252.0
        } else {
            row_rect.min.x + row_left
        };
        let (pill_rect, sec) = paint_audio_waveform_pill_cached(
            ui,
            item,
            vec2(bx, row_rect.min.y),
            ctx.audio,
            ctx.state,
            ctx.backend,
            ctx.tokens,
            ctx.path_cache,
        );
        main_bubble_rect = Some(pill_rect);
        tapback_anchor_rect = Some(pill_rect);
        secondary_clicked |= sec;
    } else {
        // 6a. Inline Photo attachments above caption bubble.
        let mut first_photo_rect: Option<Rect> = None;
        for att in &image_atts {
            *ctx.photo_counter += 1;
            let ord = *ctx.photo_counter;
            let photo_w_cap = bubble_max_w.min(280.0);
            // Pre-estimate allocated height based on cached texture aspect ratio when ready.
            let est_size = estimate_photo_size(ui, ctx.textures, att, photo_w_cap);
            let row_rect = ui.allocate(vec2(avail_w, est_size.y + 3.0));
            let px = if item.is_from_me {
                row_rect.min.x + row_right - est_size.x
            } else {
                row_rect.min.x + row_left
            };
            let (prect, sec) = paint_inline_photo(
                ui,
                item,
                att,
                vec2(px, row_rect.min.y),
                photo_w_cap,
                ord,
                ctx.state,
                ctx.backend,
                ctx.textures,
                ctx.tokens,
            );
            media_or_card_active |=
                ui.ctx.is_active(ui.make_id(("inline_photo", &item.guid, &att.guid)));
            if first_photo_rect.is_none() {
                first_photo_rect = Some(prect);
            }
            if tapback_anchor_rect.is_none() {
                tapback_anchor_rect = Some(prect);
            }
            main_bubble_rect = Some(match main_bubble_rect {
                Some(prev) => prev.union(prect),
                None => prect,
            });
            secondary_clicked |= sec;
        }

        // 6a-2. Inline Video cards (single-click inline playback, double-click external open).
        for att in &video_atts {
            let vid_w_cap = bubble_max_w.min(340.0);
            let est_size =
                estimate_video_size(ui, ctx.textures, ctx.video, ctx.path_cache, att, vid_w_cap);
            let row_rect = ui.allocate(vec2(avail_w, est_size.y + 3.0));
            let vx = if item.is_from_me {
                row_rect.min.x + row_right - est_size.x
            } else {
                row_rect.min.x + row_left
            };
            let dl_progress = ctx.state.downloading_attachments.get(&att.guid).copied();
            let (vrect, sec) = paint_video_card_cached(
                ui,
                item,
                att,
                vec2(vx, row_rect.min.y),
                vid_w_cap,
                dl_progress,
                ctx.video,
                ctx.state,
                ctx.backend,
                ctx.textures,
                ctx.tokens,
                ctx.path_cache,
            );
            media_or_card_active |=
                ui.ctx.is_active(ui.make_id(("video_card", &item.guid, &att.guid)));
            if tapback_anchor_rect.is_none() {
                tapback_anchor_rect = Some(vrect);
            }
            main_bubble_rect = Some(match main_bubble_rect {
                Some(prev) => prev.union(vrect),
                None => vrect,
            });
            secondary_clicked |= sec;
        }

        // 6b. Rich URL / Ecosystem Balloon card.
        if let Some(balloon) = &item.balloon {
            let card_w = bubble_max_w.clamp(240.0, 296.0);
            let bx_preview = if item.is_from_me {
                ui.max_rect.min.x + row_right - card_w
            } else {
                ui.max_rect.min.x + row_left
            };
            let y0 = ui.next_pos().y;
            let (crect, sec) = paint_balloon_card(
                ui,
                item,
                balloon,
                vec2(bx_preview, y0),
                card_w,
                ctx.local_poll_votes,
                ctx.textures,
                ctx.tokens,
            );
            media_or_card_active |= ui.ctx.is_active(ui.make_id(("url_card", &item.guid)))
                || ui.ctx.is_active(ui.make_id(("balloon_card", &item.guid)));
            ui.allocate(vec2(avail_w, crect.height() + 3.0));
            if tapback_anchor_rect.is_none() {
                tapback_anchor_rect = Some(crect);
            }
            main_bubble_rect = Some(match main_bubble_rect {
                Some(prev) => prev.union(crect),
                None => crect,
            });
            secondary_clicked |= sec;
        }

        // 6c. Text / Subject / File attachments bubble.
        let suppress_redundant_balloon_text = match (&item.balloon, item.text.as_deref()) {
            (Some(ParsedBalloon::UrlPreview(u)), Some(t)) => t.trim() == u.url.trim(),
            (Some(ParsedBalloon::Poll(p)), Some(t)) => t.trim() == p.question.trim(),
            _ => false,
        };
        let has_subject = item
            .subject
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_rich = !item.rich_runs.is_empty();
        let has_files = !file_atts.is_empty();
        let has_other_content = !item.attachments.is_empty()
            || item.balloon.is_some()
            || item.is_audio_message
            || has_subject
            || item.unsent;
        let (cleaned_text, is_unavailable_placeholder) = sanitize_display_text(
            if suppress_redundant_balloon_text {
                None
            } else {
                item.text.as_deref()
            },
            has_other_content,
        );
        let display_text = cleaned_text.as_deref().filter(|s| !s.is_empty());

        let jumbo = if !has_subject
            && !has_files
            && !has_rich
            && !is_unavailable_placeholder
            && image_atts.is_empty()
            && video_atts.is_empty()
            && item.balloon.is_none()
        {
            display_text.and_then(is_jumbo_emoji)
        } else {
            None
        };

        if let (Some(count), Some(emoji_str)) = (jumbo, display_text) {
            let font_sz = if count <= 1 { 38.0 } else { 26.0 };
            let layout = ui.layout_text(emoji_str, &TextStyle::new(font_sz));
            let row_rect = ui.allocate(vec2(avail_w, layout.size.y + 4.0));
            let ex = if item.is_from_me {
                row_rect.min.x + row_right - layout.size.x - 2.0
            } else {
                row_rect.min.x + row_left + 2.0
            };
            let erect = Rect::from_min_size(vec2(ex, row_rect.min.y + 2.0), layout.size);
            let resp = ui.interact(bubble_id, erect, Sense::Click);
            bubble_hovered |= resp.hovered;
            bubble_pressed |= resp.pressed;
            secondary_clicked |= resp.secondary_clicked || resp.double_clicked;
            ctx.bubbles
                .paint_jumbo_emoji(ui, erect, emoji_str, count, item.is_from_me);
            if tapback_anchor_rect.is_none() {
                tapback_anchor_rect = Some(erect);
            }
            main_bubble_rect = Some(erect);
        } else if display_text.is_some() || has_subject || has_rich || has_files {
            let text_w_cap = (bubble_max_w - BUBBLE_PAD_X * 2.0).max(60.0);

            let subj_layout = item
                .subject
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    ui.layout_text(
                        s,
                        &TextStyle::new(15.0).weight(Weight::Bold).wrap(text_w_cap),
                    )
                });
            let prepared_text = if display_text.is_some() || has_rich {
                Some(RichTextPainter::prepare_message_text(
                    ui,
                    display_text.unwrap_or(""),
                    &item.rich_runs,
                    text_w_cap,
                    15.0,
                ))
            } else {
                None
            };
            let text_size = prepared_text.as_ref().map_or(Vec2::ZERO, |p| p.size());

            let files_w = if has_files {
                file_atts
                    .iter()
                    .map(|att| {
                        let dl_progress = ctx.state.downloading_attachments.get(&att.guid).copied();
                        measure_file_card_width_cached(
                            ui,
                            att,
                            dl_progress,
                            text_w_cap,
                            ctx.path_cache,
                        )
                    })
                    .fold(220.0_f32, f32::max)
                    .min(text_w_cap)
            } else {
                0.0
            };
            let files_h = if has_files {
                file_atts.len() as f32 * 64.0
            } else {
                0.0
            };

            let subj_w = subj_layout.as_ref().map_or(0.0, |l| l.size.x);
            let subj_h = subj_layout.as_ref().map_or(0.0, |l| l.size.y + 4.0);
            let body_gap = if (subj_h > 0.0 || text_size.y > 0.0) && has_files {
                6.0
            } else {
                0.0
            };

            let inner_w = subj_w.max(text_size.x).max(files_w);
            let inner_h = subj_h + text_size.y + body_gap + files_h;
            let bw = (inner_w + BUBBLE_PAD_X * 2.0).clamp(BUBBLE_MIN_W, bubble_max_w);
            let bh = (inner_h + BUBBLE_PAD_Y * 2.0).max(BUBBLE_MIN_H);

            let row_rect = ui.allocate(vec2(avail_w, bh));
            let bx = if item.is_from_me {
                row_rect.min.x + row_right - bw
            } else {
                row_rect.min.x + row_left
            };
            let base_brect = Rect::from_min_size(vec2(bx, row_rect.min.y), vec2(bw, bh));

            // Apply expressive bubble effect scale/offset if active (`Slam`, `Loud`, `Gentle`).
            let brect = match effect_transform {
                Some((offset, scale)) => base_brect
                    .translate(offset)
                    .scale_from_center(scale, scale),
                None => base_brect,
            };

            let resp = ui.interact(bubble_id, brect, Sense::Click);
            bubble_hovered |= resp.hovered;
            bubble_pressed |= resp.pressed;
            secondary_clicked |= resp.secondary_clicked || resp.double_clicked;

            let bubble_style = resolve_bubble_style(item, ctx.state);
            let active_grad = match bubble_style {
                BubbleStyle::Sms => &ctx.viewport_sms_grad,
                BubbleStyle::IMessage | BubbleStyle::Incoming => &ctx.viewport_grad,
            };
            ctx.bubbles.paint_bubble_styled(
                ui,
                brect,
                bubble_style,
                cluster,
                resp.hovered,
                ctx.tokens,
                active_grad,
            );

            let fg = if is_unavailable_placeholder {
                if item.is_from_me {
                    ctx.tokens.outgoing_text_secondary
                } else {
                    ctx.tokens.incoming_text_secondary
                }
            } else if item.is_from_me {
                ctx.tokens.outgoing_text_primary
            } else {
                ctx.tokens.incoming_text_primary
            };
            let mut cur_y = brect.min.y + BUBBLE_PAD_Y;
            let text_x = brect.min.x + BUBBLE_PAD_X;

            if let Some(sl) = subj_layout {
                ui.painter().text(vec2(text_x, cur_y), &sl, fg);
                cur_y += sl.size.y + 4.0;
            }
            if let Some(prepared) = &prepared_text {
                let anim_elapsed = if item.rich_runs.iter().any(|r| r.effect.is_some())
                    && resp.hovered
                    && ui.ctx.input.focused
                {
                    Some(((ui.ctx.time % 2.4) as f32).max(0.0))
                } else {
                    None
                };
                prepared.paint(
                    ui,
                    vec2(text_x, cur_y),
                    fg,
                    item.is_from_me,
                    ctx.tokens,
                    anim_elapsed,
                );
                cur_y += text_size.y + body_gap;
            }
            let file_card_w = inner_w.min(text_w_cap).max(files_w);
            for att in &file_atts {
                let dl_progress = ctx.state.downloading_attachments.get(&att.guid).copied();
                let (_, sec) = paint_file_card_cached(
                    ui,
                    item,
                    att,
                    vec2(text_x, cur_y),
                    file_card_w,
                    dl_progress,
                    ctx.backend,
                    ctx.tokens,
                    ctx.path_cache,
                );
                media_or_card_active |=
                    ui.ctx.is_active(ui.make_id(("file_card", &item.guid, &att.guid)));
                secondary_clicked |= sec;
                cur_y += 64.0;
            }

            // Paint expressive bubble overlay (`InvisibleInk` shimmer/brush, `Slam` dust, etc.).
            if let Some(fx) = &item.effect {
                let elapsed = effect_elapsed_s.unwrap_or(0.0);
                if matches!(fx, MessageEffect::InvisibleInk) || effect_elapsed_s.is_some_and(|e| e < 2.6) {
                    ctx.effects.paint_bubble_effect_overlay(
                        ui,
                        brect,
                        fx,
                        elapsed,
                        ui.ctx.input.pointer,
                        ctx.tokens,
                    );
                }
            }

            if tapback_anchor_rect.is_none() {
                tapback_anchor_rect = Some(brect);
            }
            main_bubble_rect = Some(match main_bubble_rect {
                Some(prev) => prev.union(brect),
                None => brect,
            });
        }

        // Register `"bubble_photo"` mark on the first message containing an inline photo!
        if !*ctx.marked_first_photo_bubble
            && let Some(pr) = first_photo_rect
        {
            *ctx.marked_first_photo_bubble = true;
            ctx.state.marks.set("bubble_photo", main_bubble_rect.unwrap_or(pr));
        }
    }

    // 7. Connect inline Reply Quote Card down into the primary bubble shoulder with a curved arc.
    if let (Some(qrect), Some(brect)) = (reply_quote_rect, main_bubble_rect) {
        paint_reply_connector_arc(ui, qrect, brect, item.is_from_me, ctx.tokens);
    }

    // 8. Register deterministic `bubble_{guid}` mark, group avatar, highlight pulse, tapback badges & hover trigger.
    if let Some(brect) = main_bubble_rect {
        ctx.state.marks.set(format!("bubble_{}", item.guid), brect);

        // Group chat incoming avatar bottom-aligned to the last bubble in a cluster.
        if show_avatar {
            let sender_name = ctx.state.display_name_for(&item.sender);
            let photo = lookup_contact_avatar(ui, ctx.state, ctx.textures, &item.sender);
            let avatar_rect = Rect::from_min_size(
                vec2(
                    ui.max_rect.min.x + content_left,
                    brect.max.y - GROUP_AVATAR_SIZE,
                ),
                vec2(GROUP_AVATAR_SIZE, GROUP_AVATAR_SIZE),
            );
            AvatarPainter::paint_avatar(
                ui,
                avatar_rect,
                &sender_name,
                &item.sender,
                photo,
                ctx.tokens,
            );
        }

        // Highlight pulse halo after `scroll_to_guid` jump.
        if let Some((hguid, started)) = &ctx.state.highlighted_guid
            && extract_core_guid(hguid).eq_ignore_ascii_case(extract_core_guid(&item.guid))
        {
            let elapsed = (ui.ctx.time - *started).clamp(0.0, HIGHLIGHT_PULSE_DURATION_S) as f32;
            let fade = 1.0 - (elapsed / HIGHLIGHT_PULSE_DURATION_S as f32);
            let pulse = 0.5 + 0.5 * (elapsed * 7.5).sin();
            let halo_alpha = (0.35 + 0.45 * pulse) * fade;
            ui.painter().stroke(
                brect.expand(3.5),
                Corner::Radius(ctx.tokens.bubble_radius_outer + 3.0),
                2.5,
                ctx.tokens.selection_highlight.fade(halo_alpha * 2.2),
            );
        }

        // Crisp clickable red `!` badge directly beside failed outgoing messages.
        let show_failed_badge = item.is_from_me && item.delivery == DeliveryStatus::Failed;
        if show_failed_badge {
            let badge_r = Rect::from_center_size(
                vec2((brect.min.x - 16.0).max(ui.max_rect.min.x + 12.0), brect.center().y),
                vec2(20.0, 20.0),
            );
            ctx.state
                .marks
                .set(format!("failed_retry_badge_{}", item.guid), badge_r);
            let bid = ui.make_id(("failed_retry_badge", &item.guid));
            let bresp = ui.interact(bid, badge_r, Sense::Click);
            if bresp.hovered {
                ui.ctx.cursor = Cursor::Pointer;
                ui.painter().fill(
                    badge_r.expand(2.5),
                    Corner::Capsule,
                    ctx.tokens.destructive_red.alpha(0.18),
                );
            }
            paint_icon(
                ui,
                badge_r.center(),
                18.0,
                MsgIcon::AlertCircle,
                ctx.tokens.destructive_red,
            );
            if bresp.clicked {
                dispatch_retry_send(item, ctx);
                ui.ctx.request_repaint();
            }
        }

        // Sculpted bubble-corner Tapback badges anchored to the top rendered media/bubble rect.
        let badge_anchor = tapback_anchor_rect.unwrap_or(brect);
        let badge_consumed =
            paint_bubble_tapback_badges(ui, item, badge_anchor, ctx.state, ctx.backend, ctx.tokens);

        // Register horizontal drag-to-reply candidate on primary mouse press inside the bubble
        // (excluding tapback badges, interactive sub-controls like audio/video buttons, and modals).
        let drag_allowed_modal_free = ctx.state.active_tapback_target.is_none()
            && ctx.state.lightbox_target.is_none()
            && !ctx.state.group_info_open
            && !ctx.state.settings_open
            && !ctx.state.setup_wizard_open
            && !ctx.state.icloud_unlock_open;
        if ui.ctx.input.pressed
            && !ui.ctx.input.double_clicked
            && !badge_consumed
            && drag_allowed_modal_free
            && let Some(ptr) = ui.ctx.input.pointer
            && brect.intersect(ui.clip).contains(ptr)
        {
            let unoccluded = ptr.y >= ctx.unoccluded_top_y
                && ptr.y <= ctx.unoccluded_bottom_y
                && !ctx
                    .state
                    .marks
                    .get("composer_capsule")
                    .is_some_and(|r| r.contains(ptr));
            let bubble_owned =
                bubble_pressed || media_or_card_active || (!ui.ctx.any_active() && unoccluded);
            if bubble_owned {
                ctx.drag_reply
                    .begin_candidate(item.guid.clone(), item.is_from_me, ptr);
            }
        }

        // Reveal crisp 28×28 pt circular reply badge in the vacated margin while dragging/snapping back.
        if drag_offset_x.abs() > DRAG_REPLY_SETTLE_EPS_PT {
            paint_drag_reply_badge(ui, item, brect, drag_offset_x, ctx);
        }

        // Hover reaction trigger pill beside the bubble (`>= 0.20s` hover or pointer on pill).
        let trigger_cx = if item.is_from_me {
            if show_failed_badge {
                brect.min.x - 42.0
            } else {
                brect.min.x - 18.0
            }
        } else {
            brect.max.x + 18.0
        };
        let trigger_rect = Rect::from_center_size(vec2(trigger_cx, brect.center().y), vec2(24.0, 24.0));
        let ptr_near = ui
            .ctx
            .input
            .pointer
            .is_some_and(|p| brect.expand2(vec2(32.0, 6.0)).contains(p));
        if !ctx.drag_reply.is_engaged()
            && drag_offset_x.abs() <= DRAG_REPLY_SETTLE_EPS_PT
            && (bubble_hovered || ptr_near)
        {
            match ctx.hover_since {
                Some((g, _)) if g == &item.guid => {}
                _ => *ctx.hover_since = Some((item.guid.clone(), ui.ctx.time)),
            }
            let hovered_for = ctx
                .hover_since
                .as_ref()
                .map_or(0.0, |(_, t)| ui.ctx.time - *t);
            let trig_id = ui.make_id(("hover_react_btn", &item.guid));
            let trig_resp = ui.interact(trig_id, trigger_rect, Sense::Click);
            if hovered_for >= 0.16 || trig_resp.hovered {
                if trig_resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                let bg = if ctx.tokens.dark {
                    Color::white(if trig_resp.hovered { 0.18 } else { 0.10 })
                } else {
                    Color::black(if trig_resp.hovered { 0.10 } else { 0.055 })
                };
                ui.painter().fill(trigger_rect, Corner::Capsule, bg);
                paint_icon(
                    ui,
                    trigger_rect.center(),
                    13.5,
                    MsgIcon::EmojiFace,
                    ctx.tokens.incoming_text_secondary,
                );
                if trig_resp.clicked {
                    ctx.state.active_tapback_target = Some((item.guid.clone(), brect));
                    ui.ctx.request_repaint();
                }
            } else if ui.ctx.input.focused && brect.intersects(&ui.clip) {
                // Schedule a single one-shot reveal wakeup so stationary mouse hover over a
                // bubble reveals the reaction pill after 160ms without needing extra pointer jitter.
                let rem = (0.16 - hovered_for).clamp(0.01, 0.16);
                ui.ctx.request_repaint_after(Duration::from_secs_f64(rem));
            }
        } else if ctx
            .hover_since
            .as_ref()
            .is_some_and(|(g, _)| g == &item.guid)
        {
            *ctx.hover_since = None;
        }

        // Right-click or double-click opens the Floating Liquid Glass Tapback Pill Bar + Context Menu.
        if !badge_consumed && secondary_clicked {
            ctx.state.active_tapback_target = Some((item.guid.clone(), brect));
            ui.ctx.request_repaint();
        }

        // 9. Metadata footer row: `"Edited"`, `"↻ Replay"`, and Delivery / Read / Played / Retry receipts.
        paint_metadata_footer(
            ui,
            item,
            brect,
            avail_w,
            content_left + group_indent,
            content_right,
            ctx,
        );
    }

    // 10. Inter- or intra-cluster vertical spacing (`2pt` inside cluster, `12pt` across senders).
    ui.space(vertical_gap_after_cluster(cluster));
    ui.opacity = saved_opacity;
}

fn paint_drag_reply_badge(
    ui: &mut Ui,
    item: &MessageItem,
    brect: Rect,
    drag_offset_x: f32,
    ctx: &mut MessageRowContext<'_>,
) {
    let abs_off = drag_offset_x.abs();
    let progress = (abs_off / DRAG_REPLY_THRESHOLD_PT).clamp(0.0, 1.0);
    let armed = abs_off >= DRAG_REPLY_THRESHOLD_PT;
    let scale = 0.55 + 0.45 * progress;
    let diameter = 28.0 * scale;
    let alpha = progress;

    let badge_cx = if item.is_from_me {
        // Vacated margin on the right of the outgoing bubble.
        let rest_right = brect.max.x - drag_offset_x;
        rest_right - (abs_off * 0.5).min(22.0)
    } else {
        // Vacated margin on the left of the incoming bubble.
        let rest_left = brect.min.x - drag_offset_x;
        rest_left + (abs_off * 0.5).min(22.0)
    };
    let badge_rect =
        Rect::from_center_size(vec2(badge_cx, brect.center().y), Vec2::splat(diameter));
    ctx.state
        .marks
        .set(format!("drag_reply_badge_{}", item.guid), badge_rect);

    let (fill, stroke, icon_color) = if armed {
        (
            ctx.tokens.imessage_blue_solid.fade(alpha),
            Color::white(0.24 * alpha),
            Color::WHITE.fade(alpha),
        )
    } else {
        (
            ctx.tokens.tapback_badge_peer_bg.fade(alpha),
            if ctx.tokens.dark {
                Color::white(0.14 * alpha)
            } else {
                Color::black(0.08 * alpha)
            },
            ctx.tokens.incoming_text_secondary.fade(alpha),
        )
    };

    ui.painter().fill(badge_rect, Corner::Capsule, fill);
    ui.painter().stroke(badge_rect, Corner::Capsule, 0.75, stroke);
    paint_icon(
        ui,
        badge_rect.center(),
        14.0 * scale,
        MsgIcon::ReplyCurve,
        icon_color,
    );
}

fn paint_unsent_tombstone(
    ui: &mut Ui,
    item: &MessageItem,
    avail_w: f32,
    left_x: f32,
    right_x: f32,
    ctx: &mut MessageRowContext<'_>,
) {
    let text = if item.is_from_me {
        "You unsent a message".to_owned()
    } else {
        format!("{} unsent a message", ctx.state.display_name_for(&item.sender))
    };
    let layout = ui.layout_text(&text, &TextStyle::new(12.0).weight(Weight::Regular));
    let pw = layout.size.x + 24.0;
    let ph = 28.0;
    let row_rect = ui.allocate(vec2(avail_w, ph + 4.0));
    let px = if item.is_from_me {
        row_rect.min.x + right_x - pw
    } else {
        row_rect.min.x + left_x
    };
    let pill = Rect::from_min_size(vec2(px, row_rect.min.y + 2.0), vec2(pw, ph));
    ctx.state.marks.set(format!("bubble_{}", item.guid), pill);

    ui.painter().fill(
        pill,
        Corner::Capsule,
        ctx.tokens.unsent_ghost_border.fade(0.28),
    );
    ui.painter()
        .stroke(pill, Corner::Capsule, 1.0, ctx.tokens.unsent_ghost_border);
    ui.painter()
        .text_centered(pill, &layout, ctx.tokens.text_tertiary, 1.0);
}

#[allow(clippy::too_many_arguments)]
fn paint_reply_quote_card(
    ui: &mut Ui,
    item: &MessageItem,
    parent_guid: &str,
    avail_w: f32,
    left_x: f32,
    right_x: f32,
    bubble_max_w: f32,
    ctx: &mut MessageRowContext<'_>,
) -> Rect {
    // O(1) lookup via the timeline's `HeightIndex` GUID map with core-GUID verification
    // so equal-length reorders can never quote the wrong message.
    let target_core = extract_core_guid(parent_guid);
    let parent = ctx
        .index
        .index_of_guid(parent_guid)
        .and_then(|idx| ctx.rows.get(idx))
        .and_then(|row| match row {
            TimelineRow::Message { item, .. }
                if extract_core_guid(&item.guid).eq_ignore_ascii_case(target_core) =>
            {
                Some(item)
            }
            _ => None,
        })
        .or_else(|| ctx.state.message_by_guid(&item.chat_id, parent_guid));
    let author = match parent {
        Some(p) if p.is_from_me => "You".to_owned(),
        Some(p) => ctx.state.display_name_for(&p.sender),
        None => "Original message".to_owned(),
    };
    let snippet = match parent {
        Some(p) if p.unsent => "Message unsent".to_owned(),
        Some(p) => {
            let cleaned: Option<Cow<'_, str>> = p.text.as_deref().map(|s| {
                if s.contains('\u{FFFC}') {
                    Cow::Owned(s.replace('\u{FFFC}', ""))
                } else {
                    Cow::Borrowed(s)
                }
            });
            let raw = cleaned
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(if p.is_audio_message {
                    "Audio Message"
                } else if !p.attachments.is_empty() {
                    "Attachment"
                } else {
                    "Message"
                });
            truncate_ellipsis(raw, 72)
        }
        None => "Quoted message unavailable".to_owned(),
    };

    let quote_max_w = (bubble_max_w * 0.82).max(160.0);
    let inner_w = (quote_max_w - 22.0).max(80.0);
    let author_l = ui.layout_text(&author, &TextStyle::new(11.5).weight(Weight::Semibold));
    let body_l = ui.layout_text(&snippet, &TextStyle::new(12.5).wrap(inner_w));
    let card_w = (author_l.size.x.max(body_l.size.x) + 22.0).clamp(112.0, quote_max_w);
    let card_h = (author_l.size.y + body_l.size.y + 14.0).clamp(36.0, 60.0);

    let row_rect = ui.allocate(vec2(avail_w, card_h + 6.0));
    let qx = if item.is_from_me {
        row_rect.min.x + right_x - card_w - 14.0
    } else {
        row_rect.min.x + left_x + 14.0
    };
    let qrect = Rect::from_min_size(vec2(qx, row_rect.min.y), vec2(card_w, card_h));

    let qid = ui.make_id(("reply_quote", &item.guid));
    let resp = ui.interact(qid, qrect, Sense::Click);
    if resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let bg = if item.is_from_me {
        ctx.tokens.reply_quote_out_bg
    } else {
        ctx.tokens.reply_quote_in_bg
    };
    let quote_corner = Corner::Radius(ctx.tokens.card_radius.min(13.0));
    ui.painter().fill(qrect, quote_corner, bg);
    ui.painter().stroke(
        qrect,
        quote_corner,
        1.0,
        ctx.tokens.reply_thread_line.fade(if resp.hovered { 1.4 } else { 0.8 }),
    );
    ui.painter().text(
        vec2(qrect.min.x + 11.0, qrect.min.y + 6.0),
        &author_l,
        ctx.tokens.incoming_text_secondary,
    );
    ui.painter().text(
        vec2(qrect.min.x + 11.0, qrect.min.y + 6.0 + author_l.size.y + 1.0),
        &body_l,
        ctx.tokens.incoming_text_primary.fade(0.78),
    );

    if resp.clicked {
        ctx.state.scroll_to_guid_req = Some(parent_guid.to_owned());
        ui.ctx.request_repaint();
    }

    qrect
}

/// Draw a clean `1.5 pt` tangent-continuous curved thread connector linking the inline quote card
/// down to the reply bubble shoulder.
fn paint_reply_connector_arc(
    ui: &mut Ui,
    quote_rect: Rect,
    bubble_rect: Rect,
    is_from_me: bool,
    tokens: &ThemeTokens,
) {
    let r = 8.0_f32;
    let col = tokens.reply_thread_line;
    let mut p = ui.painter();
    if is_from_me {
        // Right spine: leave quote right edge horizontally, bend smoothly downward with exact
        // quarter-circle tangent into vertical spine terminating at the bubble top-right shoulder.
        let spine_x = (quote_rect.max.x + r + 2.0).min(bubble_rect.max.x - 6.0);
        let y0 = quote_rect.center().y;
        let y_end = (bubble_rect.min.y + 4.0).max(y0 + r + 2.0);
        if spine_x - r > quote_rect.max.x + 0.5 {
            p.line(vec2(quote_rect.max.x, y0), vec2(spine_x - r, y0), 1.5, col);
        }
        p.arc(
            vec2(spine_x - r, y0 + r),
            r,
            1.5,
            -FRAC_PI_2,
            FRAC_PI_2,
            col,
            col,
        );
        if y_end > y0 + r + 0.5 {
            p.line(vec2(spine_x, y0 + r), vec2(spine_x, y_end), 1.5, col);
        }
    } else {
        // Left spine: leave quote left edge horizontally, bend smoothly downward into bubble shoulder.
        let spine_x = (quote_rect.min.x - r - 2.0).max(bubble_rect.min.x + 6.0);
        let y0 = quote_rect.center().y;
        let y_end = (bubble_rect.min.y + 4.0).max(y0 + r + 2.0);
        if quote_rect.min.x > spine_x + r + 0.5 {
            p.line(vec2(spine_x + r, y0), vec2(quote_rect.min.x, y0), 1.5, col);
        }
        p.arc(
            vec2(spine_x + r, y0 + r),
            r,
            1.5,
            std::f32::consts::PI,
            FRAC_PI_2,
            col,
            col,
        );
        if y_end > y0 + r + 0.5 {
            p.line(vec2(spine_x, y0 + r), vec2(spine_x, y_end), 1.5, col);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_metadata_footer(
    ui: &mut Ui,
    item: &MessageItem,
    bubble_rect: Rect,
    avail_w: f32,
    left_x: f32,
    right_x: f32,
    ctx: &mut MessageRowContext<'_>,
) {
    let show_edited = !item.edits.is_empty();
    let show_replay = item.effect.is_some();
    let is_last_outgoing = ctx
        .last_outgoing_guid
        .is_some_and(|g| g.eq_ignore_ascii_case(&item.guid));
    let show_receipt = item.is_from_me && (is_last_outgoing || item.delivery == DeliveryStatus::Failed);

    if !show_edited && !show_replay && !show_receipt {
        return;
    }

    let row_rect = ui.allocate(vec2(avail_w, 18.0));
    let mut parts: Vec<FooterPart> = Vec::new();

    if show_receipt {
        let (label, color, is_retry): (Cow<'static, str>, Color, bool) = match item.delivery {
            DeliveryStatus::Sending => (Cow::Borrowed("Sending…"), ctx.tokens.text_tertiary, false),
            DeliveryStatus::Sent => (Cow::Borrowed("Sent"), ctx.tokens.incoming_text_secondary, false),
            DeliveryStatus::Delivered => (
                Cow::Borrowed("Delivered"),
                ctx.tokens.incoming_text_secondary,
                false,
            ),
            DeliveryStatus::Read { timestamp_ns } => {
                let txt = if ctx.is_group && !item.read_by.is_empty() {
                    let names: Vec<String> = item
                        .read_by
                        .iter()
                        .take(2)
                        .map(|u| ctx.state.display_name_for(u))
                        .collect();
                    Cow::Owned(format!("Read by {}", names.join(" & ")))
                } else if let Some(ns) = timestamp_ns {
                    Cow::Owned(format!("Read {}", format_clock_time(ns / 1_000_000_000)))
                } else {
                    Cow::Borrowed("Read")
                };
                (txt, ctx.tokens.incoming_text_secondary, false)
            }
            DeliveryStatus::Played { .. } => (
                Cow::Borrowed("Played"),
                ctx.tokens.incoming_text_secondary,
                false,
            ),
            DeliveryStatus::Failed => {
                let footer_avail_w = (right_x - left_x - 8.0).max(40.0);
                let max_reason_chars = if footer_avail_w < 240.0 {
                    0usize
                } else {
                    (((footer_avail_w - 205.0) / 6.2).floor() as usize).clamp(8, 44)
                };
                let label = match ctx
                    .state
                    .send_error_for(&item.guid)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && max_reason_chars >= 8)
                {
                    Some(reason) => {
                        let short = truncate_error_for_footer(reason, max_reason_chars);
                        if short.is_empty() {
                            Cow::Borrowed("Not Delivered — Click to Retry")
                        } else {
                            Cow::Owned(format!("Not Delivered ({short}) — Click to Retry"))
                        }
                    }
                    None => Cow::Borrowed("Not Delivered — Click to Retry"),
                };
                (label, ctx.tokens.destructive_red, true)
            }
        };
        parts.push(FooterPart {
            kind: if is_retry {
                FooterKind::Retry
            } else {
                FooterKind::Static
            },
            label,
            color,
        });
    }

    if show_edited {
        let expanded = ctx.state.expanded_edit_guids.contains(&item.guid);
        parts.push(FooterPart {
            kind: FooterKind::EditedToggle,
            label: Cow::Borrowed(if expanded { "Hide Edits" } else { "Edited" }),
            color: ctx.tokens.edited_link,
        });
    }

    if show_replay {
        let fx_name = item
            .effect
            .as_ref()
            .map(effect_display_name)
            .unwrap_or("Effect");
        let label = if ui.ctx.theme.reduce_motion {
            Cow::Owned(format!("Sent with {fx_name} · Replay"))
        } else {
            Cow::Borrowed("↻ Replay")
        };
        parts.push(FooterPart {
            kind: FooterKind::ReplayEffect,
            label,
            color: ctx.tokens.edited_link,
        });
    }

    // Measure all parts to align cleanly under the bubble's spine edge.
    let layouts: Vec<_> = parts
        .iter()
        .map(|p| ui.layout_text(&p.label, &TextStyle::new(11.0).weight(Weight::Semibold)))
        .collect();
    let sep_l = ui.layout_text(" · ", &TextStyle::new(11.0));
    let total_w: f32 = layouts.iter().map(|l| l.size.x).sum::<f32>()
        + sep_l.size.x * parts.len().saturating_sub(1) as f32;

    let mut cur_x = if item.is_from_me {
        (row_rect.min.x + right_x - total_w - 4.0).max(row_rect.min.x + left_x + 4.0)
    } else {
        row_rect.min.x + left_x + 4.0
    };
    let cy = row_rect.center().y;

    let footer_clip = Rect::from_min_size(
        vec2(row_rect.min.x + left_x, row_rect.min.y),
        vec2((right_x - left_x).max(0.0), row_rect.height()),
    );
    let old_clip = ui.clip;
    ui.clip = old_clip.intersect(footer_clip);

    for (i, (part, layout)) in parts.into_iter().zip(layouts).enumerate() {
        if i > 0 {
            ui.painter().text(
                vec2(cur_x, cy - sep_l.size.y * 0.5),
                &sep_l,
                ctx.tokens.text_tertiary,
            );
            cur_x += sep_l.size.x;
        }
        let prect = Rect::from_min_size(
            vec2(cur_x - 3.0, row_rect.min.y),
            vec2(layout.size.x + 6.0, row_rect.height()),
        )
        .intersect(footer_clip);
        ui.painter().text(
            vec2(cur_x, cy - layout.size.y * 0.5),
            &layout,
            part.color,
        );

        match part.kind {
            FooterKind::Static => {}
            FooterKind::EditedToggle => {
                *ctx.edited_counter += 1;
                let ord = *ctx.edited_counter;
                ctx.state
                    .marks
                    .set(format!("edited_toggle_{ord}"), prect);
                ctx.state
                    .marks
                    .set(format!("edited_toggle_{}", item.guid), prect);

                let tid = ui.make_id(("edited_toggle", &item.guid));
                let resp = ui.interact(tid, prect, Sense::Click);
                if resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                if resp.clicked {
                    if !ctx.state.expanded_edit_guids.remove(&item.guid) {
                        ctx.state.expanded_edit_guids.insert(item.guid.clone());
                    }
                    ui.ctx.request_repaint();
                }
            }
            FooterKind::ReplayEffect => {
                let rid = ui.make_id(("replay_effect", &item.guid));
                let resp = ui.interact(rid, prect, Sense::Click);
                if resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                if resp.clicked
                    && let Some(fx) = item.effect.clone()
                {
                    let now = ui.ctx.time;
                    *ctx.last_effect_origin = Some(bubble_rect);
                    if is_screen_effect(&fx) {
                        ctx.effects.trigger(fx.clone(), now);
                        ctx.state.active_screen_effect = Some((fx, now));
                    } else {
                        ctx.bubble_effect_replays.insert(item.guid.clone(), now);
                    }
                    ui.ctx.request_repaint();
                }
            }
            FooterKind::Retry => {
                ctx.state
                    .marks
                    .set(format!("failed_retry_footer_{}", item.guid), prect);
                let rid = ui.make_id(("retry_send", &item.guid));
                let resp = ui.interact(rid, prect, Sense::Click);
                if resp.hovered {
                    ui.ctx.cursor = Cursor::Pointer;
                }
                if resp.clicked {
                    dispatch_retry_send(item, ctx);
                    ui.ctx.request_repaint();
                }
            }
        }

        cur_x += layout.size.x;
    }
    ui.clip = old_clip;
}

struct FooterPart {
    kind: FooterKind,
    label: Cow<'static, str>,
    color: Color,
}

enum FooterKind {
    Static,
    EditedToggle,
    ReplayEffect,
    Retry,
}

fn lookup_contact_avatar(
    ui: &mut Ui,
    state: &UiState,
    textures: &mut TextureCache,
    handle: &str,
) -> Option<rust_glass::ImageId> {
    let path = state.find_contact(handle)?.avatar_path.as_deref()?;
    match textures.get_or_request(ui.ctx, path, ImageRole::Avatar) {
        TextureState::Ready(entry) => Some(entry.image_id),
        _ => None,
    }
}

fn estimate_video_size(
    ui: &mut Ui,
    textures: &mut TextureCache,
    video: &InlineVideoState,
    path_cache: &mut PathStatusCache,
    att: &messages_types::StoredAttachment,
    max_w: f32,
) -> Vec2 {
    if let Some(p) = att.local_path.as_deref() {
        let thumb = crate::media_cards::video_thumbnail_path(std::path::Path::new(p));
        if path_cache.exists(&thumb, ui.ctx.time)
            && let TextureState::Ready(entry) =
                textures.get_or_request(ui.ctx, &thumb, ImageRole::TimelineThumb)
            && entry.width > 0
            && entry.height > 0
        {
            return fit_video_card_size(Some((entry.width, entry.height)), max_w);
        }
    }
    fit_video_card_size(video.dimensions_for(&att.guid), max_w)
}

fn estimate_photo_size(
    ui: &mut Ui,
    textures: &mut TextureCache,
    att: &messages_types::StoredAttachment,
    max_w: f32,
) -> Vec2 {
    let max_h = 300.0f32;
    if let Some(p) = att.local_path.as_deref() {
        if let TextureState::Ready(entry) =
            textures.get_or_request(ui.ctx, std::path::Path::new(p), ImageRole::TimelineThumb)
        {
            if entry.width > 0 && entry.height > 0 {
                let aspect = entry.width as f32 / entry.height as f32;
                let mut w = max_w;
                let mut h = w / aspect;
                if h > max_h {
                    h = max_h;
                    w = h * aspect;
                }
                return vec2(w.clamp(110.0, max_w), h.clamp(90.0, max_h));
            }
        }
    }
    vec2(max_w.min(264.0), 186.0)
}

fn bubble_effect_transform(
    fx: &MessageEffect,
    elapsed_s: Option<f32>,
    reduce_motion: bool,
) -> Option<(Vec2, f32)> {
    if reduce_motion {
        return None;
    }
    let t = elapsed_s?;
    match fx {
        MessageEffect::Slam if t < 0.7 => {
            let k = (t / 0.16).clamp(0.0, 1.0);
            let scale = if t < 0.16 {
                1.85 - 0.85 * k * k
            } else {
                let dt = t - 0.16;
                1.0 + 0.08 * (-dt * 12.0).exp() * (dt * 34.0).sin()
            };
            Some((Vec2::ZERO, scale))
        }
        MessageEffect::Loud if t < 0.85 => {
            let decay = (-t * 4.5).exp();
            let scale = 1.0 + 0.34 * decay * (1.0 - (t * 2.5).min(1.0) * 0.4);
            let dx = (t * 18.0 * std::f32::consts::TAU).sin() * 5.0 * decay;
            Some((vec2(dx, 0.0), scale))
        }
        MessageEffect::Gentle if t < 1.1 => {
            let k = (t / 1.1).clamp(0.0, 1.0);
            let ease = k * k * (3.0 - 2.0 * k);
            Some((Vec2::ZERO, 0.72 + 0.28 * ease))
        }
        _ => None,
    }
}

pub fn is_screen_effect(fx: &MessageEffect) -> bool {
    matches!(
        fx,
        MessageEffect::Echo
            | MessageEffect::Spotlight
            | MessageEffect::Balloons
            | MessageEffect::Confetti
            | MessageEffect::Love
            | MessageEffect::Lasers
            | MessageEffect::Fireworks
            | MessageEffect::ShootingStar
            | MessageEffect::Celebration
    )
}

pub fn effect_display_name(fx: &MessageEffect) -> &'static str {
    match fx {
        MessageEffect::Slam => "Slam",
        MessageEffect::Loud => "Loud",
        MessageEffect::Gentle => "Gentle",
        MessageEffect::InvisibleInk => "Invisible Ink",
        MessageEffect::Echo => "Echo",
        MessageEffect::Spotlight => "Spotlight",
        MessageEffect::Balloons => "Balloons",
        MessageEffect::Confetti => "Confetti",
        MessageEffect::Love => "Love",
        MessageEffect::Lasers => "Lasers",
        MessageEffect::Fireworks => "Fireworks",
        MessageEffect::ShootingStar => "Shooting Star",
        MessageEffect::Celebration => "Celebration",
        MessageEffect::Custom(_) => "Effect",
    }
}

/// Strip Apple `U+FFFC` (`[OBJ]`) attachment placeholder codepoints before painting a message bubble.
///
/// Returns `(cleaned_text, is_unavailable_placeholder)`:
/// - When the raw text contained `U+FFFC` and becomes empty after stripping + trimming:
///   - returns `(None, false)` if the message already has attachments, a balloon, audio, subject, or is unsent
///   - returns `(Some("Attachment unavailable"), true)` otherwise so raw `[OBJ]` never renders.
pub(crate) fn sanitize_display_text<'a>(
    raw_text: Option<&'a str>,
    has_other_content: bool,
) -> (Option<Cow<'a, str>>, bool) {
    let Some(raw) = raw_text else {
        return (None, false);
    };
    if raw.contains('\u{FFFC}') {
        let stripped = raw.replace('\u{FFFC}', "");
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            if has_other_content {
                (None, false)
            } else {
                (Some(Cow::Borrowed("Attachment unavailable")), true)
            }
        } else {
            (Some(Cow::Owned(trimmed.to_owned())), false)
        }
    } else if raw.is_empty() {
        (None, false)
    } else {
        let is_placeholder = raw == "Attachment unavailable" && !has_other_content;
        (Some(Cow::Borrowed(raw)), is_placeholder)
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_display_text;
    use std::borrow::Cow;

    #[test]
    fn sanitize_display_text_eliminates_obj_placeholders() {
        assert_eq!(sanitize_display_text(Some("\u{FFFC}"), true), (None, false));
        assert_eq!(
            sanitize_display_text(Some("\u{FFFC}  "), false),
            (Some(Cow::Borrowed("Attachment unavailable")), true)
        );
        assert_eq!(
            sanitize_display_text(Some("\u{FFFC} Caption text"), true),
            (Some(Cow::Owned("Caption text".to_owned())), false)
        );
        assert_eq!(
            sanitize_display_text(Some("Normal message"), false),
            (Some(Cow::Borrowed("Normal message")), false)
        );
        assert_eq!(
            sanitize_display_text(Some("Attachment unavailable"), false),
            (Some(Cow::Borrowed("Attachment unavailable")), true)
        );
    }
}
