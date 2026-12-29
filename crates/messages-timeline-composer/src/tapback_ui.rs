//! Bubble-corner Tapback badges, reactor popover, and Floating Liquid Glass Tapback Pill Bar
//! + Message Context Menu (`Order::Popup`).

use messages_theme::{MsgIcon, paint_icon, paint_tapback_glyph};
use messages_types::{
    ActiveReaction, BackendCommand, BackendHandle, GlassPresets, MessageItem, Reaction,
    ThemeTokens, UiState,
};
use rust_glass::animation::Tuning;
use rust_glass::context::Cursor;
use rust_glass::prelude::{
    Color, Corner, Glass, Icon, Id, Order, Rect, Sense, TextStyle, Ui, Weight, vec2,
};

use crate::media_cards::truncate_ellipsis;

/// Sentinel prefix stored in `UiState::active_tapback_target` when the user clicks a bubble's
/// Tapback badge cluster to inspect reactors in the Tapback Details Popover (instead of opening
/// the full Tapback reaction bar + context menu).
pub(crate) const TAPBACK_DETAILS_PREFIX: &str = "__tapback_details__:";

/// Target state for the floating Liquid Glass Tapback Details Popover.
#[derive(Clone, Debug)]
pub struct TapbackDetailsTarget {
    pub chat_id: String,
    pub msg_guid: String,
    pub anchor_rect: Rect,
    pub reactions: Vec<ActiveReaction>,
    pub is_from_me: bool,
}

/// Returns `true` when `entry` belongs to the local user (either `is_from_me` or matching `self_handle`).
pub fn is_own_reaction(entry: &ActiveReaction, self_handle: Option<&str>) -> bool {
    if entry.is_from_me {
        return true;
    }
    if let Some(me) = self_handle {
        let norm_me = messages_types::normalize_handle(me);
        let norm_sender = messages_types::normalize_handle(&entry.sender);
        if !norm_me.is_empty() && norm_sender.eq_ignore_ascii_case(&norm_me) {
            return true;
        }
    }
    false
}

/// The 6 classic Apple Tapback reactions in canonical bar order.
pub const CLASSIC_TAPBACKS: [Reaction; 6] = [
    Reaction::Heart,
    Reaction::Like,
    Reaction::Dislike,
    Reaction::Laugh,
    Reaction::Emphasize,
    Reaction::Question,
];

/// Curated quick-picker grid of popular emoji for custom `Reaction::Emoji` Tapbacks.
pub const QUICK_EMOJI_GRID: [&str; 24] = [
    "🔥", "🚀", "✨", "🎉", "💯", "🙌", "👏", "🤯",
    "😍", "🥳", "😎", "🤔", "👀", "🫡", "🙏", "💪",
    "⚡", "💎", "🎯", "🧠", "💻", "🍎", "🌟", "🫶",
];

/// Grouped reaction summary for rendering bubble-corner Tapback badges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupedTapback {
    pub reaction: Reaction,
    pub count: usize,
    pub includes_me: bool,
    pub senders: Vec<String>,
}

/// Group raw [`ActiveReaction`]s by reaction kind, preserving first-seen order while sorting
/// the local user's reaction first so it is always visible on the corner badge.
pub fn group_reactions(reactions: &[ActiveReaction]) -> Vec<GroupedTapback> {
    let mut groups: Vec<GroupedTapback> = Vec::new();
    for entry in reactions {
        if let Some(existing) = groups.iter_mut().find(|g| g.reaction == entry.reaction) {
            existing.count += 1;
            existing.includes_me |= entry.is_from_me;
            if !existing.senders.iter().any(|s| s == &entry.sender) {
                existing.senders.push(entry.sender.clone());
            }
        } else {
            groups.push(GroupedTapback {
                reaction: entry.reaction.clone(),
                count: 1,
                includes_me: entry.is_from_me,
                senders: vec![entry.sender.clone()],
            });
        }
    }
    // Keep local user's reactions prominent at the front of the badge cluster.
    groups.sort_by_key(|g| !g.includes_me);
    groups
}

/// Returns `true` if the local user currently has `reaction` enabled on `msg`.
pub fn user_has_reaction(msg: &MessageItem, reaction: &Reaction) -> bool {
    msg.active_reactions
        .iter()
        .any(|r| r.is_from_me && &r.reaction == reaction)
}

/// Dispatch a `SendReaction` command toggling `reaction` for the local user on `msg`.
pub fn dispatch_toggle_reaction(
    state: &UiState,
    backend: &dyn BackendHandle,
    msg: &MessageItem,
    reaction: Reaction,
) {
    let already_mine = user_has_reaction(msg, &reaction);
    let (recipients, group_id) = state
        .active_chat()
        .map(|c| (c.participants.clone(), c.group_id.clone()))
        .unwrap_or_else(|| (vec![msg.chat_id.clone()], None));
    let target_text = msg.text.clone().unwrap_or_default();
    backend.send(BackendCommand::SendReaction {
        chat_id: msg.chat_id.clone(),
        recipients,
        group_id,
        target_guid: msg.guid.clone(),
        target_part: 0,
        target_text,
        reaction,
        enable: !already_mine,
    });
}

/// Paint sculpted bubble-corner Tapback badges overlapping the top corner of `bubble_rect`.
///
/// Clicking any badge opens the floating Liquid Glass Tapback Details Popover listing every
/// reactor on `msg` (or directly toggles the primary reaction on Shift+click).
/// Returns `true` when the badge cluster consumed a pointer interaction so the parent bubble
/// does not treat the click as a bubble interaction.
pub fn paint_bubble_tapback_badges(
    ui: &mut Ui,
    msg: &MessageItem,
    bubble_rect: Rect,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
) -> bool {
    if msg.active_reactions.is_empty() || msg.unsent {
        return false;
    }
    let groups = group_reactions(&msg.active_reactions);
    if groups.is_empty() {
        return false;
    }

    let badge_d = 22.0f32;
    let overlap = 16.0f32;
    let visible_groups = groups.len().min(3);
    let total_count: usize = groups.iter().map(|g| g.count).sum();
    let show_count_pill = total_count > 1;
    let count_text = total_count.to_string();
    let count_layout = show_count_pill
        .then(|| ui.layout_text(&count_text, &TextStyle::new(10.5).weight(Weight::Semibold)));
    let count_w = count_layout
        .as_ref()
        .map_or(0.0, |l| l.size.x + 8.0);

    let cluster_w = badge_d + (visible_groups.saturating_sub(1) as f32) * overlap + count_w;
    let cluster_y = bubble_rect.min.y - 12.0;

    // Anchor on the outer top corner so badges sit on the corner rim and fan into the margin
    // without ever overlapping message text or floating in empty space.
    let cluster_x = if msg.is_from_me {
        (bubble_rect.min.x - cluster_w + 8.0).max(ui.max_rect.min.x + 4.0)
    } else {
        (bubble_rect.max.x - 8.0).min(ui.max_rect.max.x - cluster_w - 4.0)
    };

    let cluster_rect = Rect::from_min_size(vec2(cluster_x, cluster_y), vec2(cluster_w, badge_d));
    state
        .marks
        .set(format!("tapback_badge_{}", msg.guid), cluster_rect);
    let badge_id = ui.make_id(("tapback_badge", &msg.guid));
    let resp = ui.interact(badge_id, cluster_rect, Sense::Click);
    if resp.hovered {
        ui.ctx.cursor = Cursor::Pointer;
    }

    let canvas_cutout = tokens.stage_ambient_top;
    let is_flat = tokens.is_flat();
    let badge_corner = if is_flat {
        tokens.pill_corner()
    } else {
        Corner::Capsule
    };

    // Draw overlapping Tapback badges back-to-front so the primary badge (`i == 0`)
    // sits on top nearest the bubble corner.
    for i in (0..visible_groups).rev() {
        let g = &groups[i];
        let bx = if msg.is_from_me {
            cluster_x + cluster_w - badge_d - i as f32 * overlap
        } else {
            cluster_x + i as f32 * overlap
        };
        let brect = Rect::from_min_size(vec2(bx, cluster_y), vec2(badge_d, badge_d));

        // Subtle teardrop pointer nib on the primary badge in Tahoe Glass mode (omitted in NativeFlat).
        if i == 0 && !is_flat {
            let nib_cx = if msg.is_from_me {
                brect.max.x - 4.0
            } else {
                brect.min.x + 4.0
            };
            let nib = Rect::from_center_size(vec2(nib_cx, brect.max.y - 1.5), vec2(6.5, 6.5));
            let bg = if g.includes_me {
                tokens.tapback_badge_mine_bg
            } else {
                tokens.tapback_badge_peer_bg
            };
            ui.painter().fill(nib.expand(1.5), Corner::Capsule, canvas_cutout);
            ui.painter().fill(nib, Corner::Capsule, bg);
        }

        // 2pt canvas cutout halo separates overlapping badges cleanly.
        ui.painter()
            .fill(brect.expand(2.0), badge_corner, canvas_cutout);
        let fill = if g.includes_me {
            tokens.tapback_badge_mine_bg
        } else {
            tokens.tapback_badge_peer_bg
        };
        ui.painter().fill(brect, badge_corner, fill);
        if !g.includes_me {
            ui.painter()
                .stroke(brect, badge_corner, 0.75, tokens.card_stroke);
        }
        paint_tapback_glyph(ui, brect.center(), 13.5, &g.reaction, g.includes_me, tokens);
    }

    // Trailing outer count pill when multiple reactions exist on this bubble.
    if let Some(cl) = count_layout {
        let cx = if msg.is_from_me {
            cluster_x
        } else {
            cluster_x + badge_d + (visible_groups.saturating_sub(1) as f32) * overlap - 3.0
        };
        let crect = Rect::from_min_size(vec2(cx, cluster_y + 2.0), vec2(count_w + 3.0, badge_d - 4.0));
        ui.painter()
            .fill(crect.expand(1.5), badge_corner, canvas_cutout);
        ui.painter()
            .fill(crect, badge_corner, tokens.tapback_badge_peer_bg);
        ui.painter()
            .stroke(crect, badge_corner, 0.75, tokens.card_stroke);
        ui.painter()
            .text_centered(crect, &cl, tokens.incoming_text_secondary, 1.0);
    }

    if resp.clicked {
        if ui.ctx.input.modifiers.shift {
            // Quick-toggle the primary reaction directly.
            dispatch_toggle_reaction(state, backend, msg, groups[0].reaction.clone());
        } else {
            // Open the floating Liquid Glass Tapback Details Popover for this message.
            state.active_tapback_target =
                Some((format!("{TAPBACK_DETAILS_PREFIX}{}", msg.guid), cluster_rect));
            ui.ctx.request_repaint();
        }
    }

    resp.clicked || resp.pressed || resp.secondary_clicked
}

/// Persistent UI state for the Floating Liquid Glass Tapback Pill Bar, Details Popover & Context Menu overlay.
#[derive(Default)]
pub struct TapbackOverlayState {
    last_target_guid: Option<String>,
    born_frame: u64,
    emoji_picker_open: bool,
    reactors_expanded: bool,
    /// Active Tapback Details popover target (listing every active reaction on a bubble).
    pub details_target: Option<TapbackDetailsTarget>,
    details_born_frame: u64,
    details_last_guid: Option<String>,
    /// Pending bubble effect replay trigger requested from context menu (`guid`).
    pub replay_effect_req: Option<String>,
}

impl TapbackOverlayState {
    /// Create a new [`TapbackOverlayState`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Close any open emoji sub-picker and Tapback Details popover when the overlay closes.
    pub fn reset(&mut self) {
        self.last_target_guid = None;
        self.emoji_picker_open = false;
        self.reactors_expanded = false;
        self.details_target = None;
        self.details_last_guid = None;
    }

    /// Render the floating Liquid Glass Tapback overlay or Details Popover if active.
    pub fn paint(
        &mut self,
        ui: &mut Ui,
        state: &mut UiState,
        backend: &dyn BackendHandle,
        tokens: &ThemeTokens,
        glass: &GlassPresets,
        viewport: Rect,
    ) {
        paint_tapback_overlay(ui, self, state, backend, tokens, glass, viewport);
    }
}

/// Render the Floating Liquid Glass Tapback Pill Bar, Tapback Details Popover, optional custom
/// emoji picker grid, and message context menu in `Order::Popup` above all other layers.
pub fn paint_tapback_overlay(
    ui: &mut Ui,
    overlay: &mut TapbackOverlayState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    // Handle Tapback Details Popover opened via clicking a bubble's Tapback badge cluster.
    if let Some((raw_target, anchor_rect)) = state.active_tapback_target.clone()
        && let Some(msg_guid) = raw_target.strip_prefix(TAPBACK_DETAILS_PREFIX)
    {
        let Some(chat_id) = state.selected_chat_id.clone() else {
            state.active_tapback_target = None;
            overlay.reset();
            return;
        };
        let Some(msg) = state.message_by_guid(&chat_id, msg_guid).cloned() else {
            state.active_tapback_target = None;
            overlay.reset();
            return;
        };
        if msg.active_reactions.is_empty() {
            state.active_tapback_target = None;
            overlay.reset();
            return;
        }
        if overlay.details_last_guid.as_deref() != Some(msg_guid) {
            overlay.details_last_guid = Some(msg_guid.to_owned());
            overlay.details_born_frame = ui.ctx.frame;
        }
        overlay.details_target = Some(TapbackDetailsTarget {
            chat_id,
            msg_guid: msg.guid,
            anchor_rect,
            reactions: msg.active_reactions,
            is_from_me: msg.is_from_me,
        });
        paint_tapback_details_popover(ui, overlay, state, backend, tokens, glass, viewport);
        return;
    }

    let Some((target_guid, anchor_rect)) = state.active_tapback_target.clone() else {
        // Also support programmatic opening directly via `overlay.details_target`.
        if overlay.details_target.is_some() {
            paint_tapback_details_popover(ui, overlay, state, backend, tokens, glass, viewport);
            return;
        }
        overlay.reset();
        return;
    };

    // Normal Tapback Pill Bar + Context Menu is active; close any separate details popover.
    overlay.details_target = None;
    overlay.details_last_guid = None;

    // Detect newly opened target so the opening click does not immediately dismiss it.
    if overlay.last_target_guid.as_deref() != Some(target_guid.as_str()) {
        overlay.last_target_guid = Some(target_guid.clone());
        overlay.born_frame = ui.ctx.frame;
        overlay.emoji_picker_open = false;
        overlay.reactors_expanded = false;
    }

    let Some(chat_id) = state.selected_chat_id.clone() else {
        state.active_tapback_target = None;
        return;
    };
    let Some(msg) = state.message_by_guid(&chat_id, &target_guid).cloned() else {
        state.active_tapback_target = None;
        return;
    };

    let overlay_id = Id::new(("tapback_overlay", &target_guid));
    let appear = ui.ctx.animate_bool(
        overlay_id.with("appear"),
        true,
        Tuning::new(0.28, 0.76),
    );
    let scale = 0.88 + 0.12 * appear;

    let layer = ui.ctx.layer(Id::new("tapback_popup_layer"), Order::Popup);

    // Subtle backdrop dim scrim that keeps focus on the floating Tapback capsule.
    let scrim_alpha = if tokens.dark { 0.18 } else { 0.08 } * appear;
    ui.ctx
        .painter(layer, Rect::EVERYTHING)
        .fill(viewport, 0.0, Color::black(scrim_alpha));

    // 1. Floating Liquid Glass Tapback Pill Bar (`296 x 46 pt`) anchored 8 pt above the bubble.
    let pill_w = 296.0f32;
    let pill_h = 46.0f32;
    let preferred_y = anchor_rect.min.y - pill_h - 14.0;
    let pill_y = if preferred_y < viewport.min.y + 12.0 {
        (anchor_rect.max.y + 8.0).min(viewport.max.y - pill_h - 12.0)
    } else {
        preferred_y
    };
    let preferred_x = if msg.is_from_me {
        anchor_rect.max.x - pill_w
    } else {
        anchor_rect.min.x
    };
    let pill_x = preferred_x.clamp(viewport.min.x + 12.0, (viewport.max.x - pill_w - 12.0).max(12.0));
    let pill_rect = Rect::from_min_size(vec2(pill_x, pill_y), vec2(pill_w, pill_h))
        .scale_from_center(scale, scale);

    state.marks.set("tapback_bar", pill_rect);

    // Register blocking hit area on the pill.
    ui.ctx.interact(
        overlay_id.with("pill_block"),
        pill_rect,
        Rect::EVERYTHING,
        layer,
        Sense::Hover,
    );

    let pill_corner = tokens.pill_corner();
    let card_corner = tokens.card_corner();
    let row_corner = tokens.row_corner();
    let is_flat = tokens.is_flat();

    let mut pill_glass = Glass::new(pill_rect, pill_corner, glass.tapback_bar).presence(appear);
    let pill_surface = ui.ctx.prepare_glass(overlay_id.with("pill_glass"), &mut pill_glass, true);
    {
        let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
        p.glass(&pill_glass);
        if is_flat {
            p.opacity = appear;
            p.fill(pill_rect, pill_corner, tokens.elevated_scrim);
            p.stroke(pill_rect, pill_corner, 1.0, tokens.card_stroke);
        }
    }

    // Paint the 6 classic Apple Tapbacks + trailing `+` custom emoji button.
    let slot_count = 7usize;
    let pad_x = 10.0f32;
    let slot_w = (pill_rect.width() - pad_x * 2.0) / slot_count as f32;
    let cy = pill_rect.center().y;
    let mut should_close = false;

    {
        let mut pop_ui = Ui::new(ui.ctx, layer, overlay_id.with("pill_ui"), pill_rect);
        pop_ui.surface = pill_surface.surface();

        const CLASSIC_MARK_KEYS: [&str; 6] = [
            "tapback_btn_heart",
            "tapback_btn_like",
            "tapback_btn_dislike",
            "tapback_btn_laugh",
            "tapback_btn_emphasize",
            "tapback_btn_question",
        ];
        for (i, reaction) in CLASSIC_TAPBACKS.iter().enumerate() {
            let cx = pill_rect.min.x + pad_x + (i as f32 + 0.5) * slot_w;
            let hit = Rect::from_center_size(vec2(cx, cy), vec2(36.0, 36.0));
            state.marks.set(CLASSIC_MARK_KEYS[i], hit);
            let btn_id = overlay_id.with(("classic", i));
            let resp = pop_ui.interact(btn_id, hit, Sense::Click);
            if resp.hovered {
                pop_ui.ctx.cursor = Cursor::Pointer;
            }
            let active = user_has_reaction(&msg, reaction);
            let hover_t = pop_ui
                .ctx
                .animate_bool(btn_id.with("hov"), resp.hovered, Tuning::SNAP);
            let pop_t = pop_ui.ctx.animate(
                btn_id.with("pop"),
                1.0,
                Tuning::new(0.32 + 0.03 * i as f32, 0.68),
            );
            let glyph_size = (21.0 + 3.0 * hover_t) * pop_t.clamp(0.6, 1.15);

            if active {
                pop_ui.painter().fill(
                    hit.shrink(2.0),
                    Corner::Capsule,
                    tokens.tapback_badge_mine_bg,
                );
            } else if hover_t > 0.01 {
                let hover_fill = pop_ui.surface.fill_color().fade(hover_t);
                pop_ui
                    .painter()
                    .fill(hit.shrink(2.0), Corner::Capsule, hover_fill);
            }

            paint_tapback_glyph(
                &mut pop_ui,
                hit.center(),
                glyph_size,
                reaction,
                active,
                tokens,
            );

            if resp.clicked {
                dispatch_toggle_reaction(state, backend, &msg, reaction.clone());
                should_close = true;
            }
        }

        // 7th button: `+` custom emoji quick-picker trigger.
        let plus_cx = pill_rect.min.x + pad_x + 6.5 * slot_w;
        let plus_rect = Rect::from_center_size(vec2(plus_cx, cy), vec2(34.0, 34.0));
        state.marks.set("tapback_btn_plus", plus_rect);
        let plus_id = overlay_id.with("custom_emoji_btn");
        let plus_resp = pop_ui.interact(plus_id, plus_rect, Sense::Click);
        if plus_resp.hovered {
            pop_ui.ctx.cursor = Cursor::Pointer;
        }
        let plus_bg = if overlay.emoji_picker_open {
            tokens.imessage_blue_solid
        } else {
            pop_ui
                .surface
                .fill_color()
                .fade(if plus_resp.hovered { 1.25 } else { 0.85 })
        };
        let plus_fg = if overlay.emoji_picker_open {
            Color::WHITE
        } else {
            pop_ui.surface.text_color()
        };
        pop_ui
            .painter()
            .fill(plus_rect.shrink(2.0), Corner::Capsule, plus_bg);
        pop_ui
            .painter()
            .icon(plus_rect.center(), 16.0, Icon::Plus, plus_fg);
        if plus_resp.clicked {
            overlay.emoji_picker_open = !overlay.emoji_picker_open;
            pop_ui.ctx.request_repaint();
        }
    }

    let mut interactive_union = pill_rect;

    // 2. Optional Custom Emoji Quick-Picker Popover Grid (when `+` is clicked).
    if overlay.emoji_picker_open {
        let grid_w = 276.0f32;
        let grid_h = 128.0f32;
        let grid_y = if pill_rect.min.y - grid_h - 8.0 >= viewport.min.y + 8.0 {
            pill_rect.min.y - grid_h - 8.0
        } else {
            pill_rect.max.y + 8.0
        };
        let grid_x = (pill_rect.max.x - grid_w)
            .clamp(viewport.min.x + 12.0, (viewport.max.x - grid_w - 12.0).max(12.0));
        let grid_rect = Rect::from_min_size(vec2(grid_x, grid_y), vec2(grid_w, grid_h));
        interactive_union = interactive_union.union(grid_rect);

        ui.ctx.interact(
            overlay_id.with("emoji_grid_block"),
            grid_rect,
            Rect::EVERYTHING,
            layer,
            Sense::Hover,
        );
        let mut eg = Glass::new(grid_rect, card_corner, glass.tapback_bar).presence(appear);
        let esurf = ui.ctx.prepare_glass(overlay_id.with("emoji_grid_glass"), &mut eg, true);
        {
            let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
            p.glass(&eg);
            if is_flat {
                p.opacity = appear;
                p.fill(grid_rect, card_corner, tokens.elevated_scrim);
                p.stroke(grid_rect, card_corner, 1.0, tokens.card_stroke);
            }
        }

        let mut eui = Ui::new(ui.ctx, layer, overlay_id.with("emoji_grid_ui"), grid_rect.shrink(10.0));
        eui.surface = esurf.surface();
        let cols = 8usize;
        let cell_w = eui.max_rect.width() / cols as f32;
        let cell_h = eui.max_rect.height() / 3.0;
        for (idx, emoji) in QUICK_EMOJI_GRID.iter().enumerate() {
            let col = idx % cols;
            let row = idx / cols;
            let cell = Rect::from_min_size(
                vec2(
                    eui.max_rect.min.x + col as f32 * cell_w,
                    eui.max_rect.min.y + row as f32 * cell_h,
                ),
                vec2(cell_w, cell_h),
            );
            let cid = overlay_id.with(("emoji_cell", idx));
            let resp = eui.interact(cid, cell, Sense::Click);
            if resp.hovered {
                eui.ctx.cursor = Cursor::Pointer;
                let fill = eui.surface.fill_color();
                eui.painter()
                    .fill(cell.shrink(2.0), Corner::Radius(8.0), fill);
            }
            let layout = eui.layout_text(emoji, &TextStyle::new(18.0));
            eui.painter().text_centered(cell, &layout, Color::WHITE, 1.0);
            if resp.clicked {
                dispatch_toggle_reaction(state, backend, &msg, Reaction::Emoji((*emoji).to_owned()));
                should_close = true;
            }
        }
    }

    // 3. Floating Liquid Glass Context Menu directly below the bubble (`Reply`, `Copy`, `Edit`, `Unsend`, `Replay Effect`).
    let mut actions: Vec<ContextAction> = Vec::new();
    actions.push(ContextAction::Reply);
    if msg.text.as_deref().is_some_and(|t| !t.is_empty()) {
        actions.push(ContextAction::CopyText);
    }
    if msg.is_from_me && !msg.unsent {
        actions.push(ContextAction::Edit);
        actions.push(ContextAction::Unsend);
    }
    if msg.effect.is_some() {
        actions.push(ContextAction::ReplayEffect);
    }
    let has_reactors = !msg.active_reactions.is_empty();
    let reactor_header_h = if has_reactors { 32.0 } else { 0.0 };

    let menu_w = 216.0f32;
    let row_h = 34.0f32;
    let menu_h = 14.0 + reactor_header_h + actions.len() as f32 * row_h;
    let menu_y_below = anchor_rect.max.y + 8.0;
    let menu_y = if menu_y_below + menu_h <= viewport.max.y - 12.0 {
        menu_y_below
    } else {
        (pill_rect.min.y - menu_h - 8.0).max(viewport.min.y + 12.0)
    };
    let menu_x = if msg.is_from_me {
        anchor_rect.max.x - menu_w
    } else {
        anchor_rect.min.x
    }
    .clamp(viewport.min.x + 12.0, (viewport.max.x - menu_w - 12.0).max(12.0));
    let menu_rect = Rect::from_min_size(vec2(menu_x, menu_y), vec2(menu_w, menu_h));
    interactive_union = interactive_union.union(menu_rect);

    state.marks.set("tapback_context_menu", menu_rect);

    ui.ctx.interact(
        overlay_id.with("menu_block"),
        menu_rect,
        Rect::EVERYTHING,
        layer,
        Sense::Hover,
    );
    let mut mg = Glass::new(menu_rect, card_corner, glass.modal_sheet).presence(appear);
    let msurf = ui.ctx.prepare_glass(overlay_id.with("menu_glass"), &mut mg, false);
    {
        let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
        p.glass(&mg);
        if is_flat {
            p.opacity = appear;
            p.fill(menu_rect, card_corner, tokens.elevated_scrim);
            p.stroke(menu_rect, card_corner, 1.0, tokens.card_stroke);
        }
    }

    {
        let mut mui = Ui::new(ui.ctx, layer, overlay_id.with("menu_ui"), menu_rect.shrink(7.0));
        mui.surface = msurf.surface();
        mui.spacing = 0.0;

        // Compact reactor summary row at top of context menu when reactions exist.
        if has_reactors {
            let names: Vec<String> = msg
                .active_reactions
                .iter()
                .take(3)
                .map(|r| {
                    if r.is_from_me {
                        "You".to_owned()
                    } else {
                        state.display_name_for(&r.sender)
                    }
                })
                .collect();
            let summary = format!(
                "{} reacted ({})",
                names.join(", "),
                msg.active_reactions.len()
            );
            let rrect = mui.allocate(vec2(mui.available_width(), reactor_header_h));
            let sl = mui.layout_text(&summary, &TextStyle::new(11.5).weight(Weight::Medium));
            let sec_col = mui.surface.secondary_color();
            let sep_col = mui.surface.separator_color();
            mui.painter().text(
                vec2(rrect.min.x + 10.0, rrect.center().y - sl.size.y * 0.5),
                &sl,
                sec_col,
            );
            mui.painter().line(
                vec2(rrect.min.x + 8.0, rrect.max.y - 1.0),
                vec2(rrect.max.x - 8.0, rrect.max.y - 1.0),
                1.0,
                sep_col,
            );
        }

        for (idx, action) in actions.iter().enumerate() {
            let rrect = mui.allocate(vec2(mui.available_width(), row_h));
            let aid = overlay_id.with(("action", idx));
            let resp = mui.interact(aid, rrect, Sense::Click);
            if resp.hovered {
                mui.ctx.cursor = Cursor::Pointer;
                let hover_fill = mui.surface.fill_color();
                mui.painter().fill(rrect, row_corner, hover_fill);
            }

            let (label, shortcut, destructive) = match action {
                ContextAction::Reply => ("Reply", "Ctrl+R", false),
                ContextAction::CopyText => ("Copy Text", "Ctrl+C", false),
                ContextAction::Edit => ("Edit", "", false),
                ContextAction::Unsend => ("Unsend", "", true),
                ContextAction::ReplayEffect => ("Replay Effect", "", false),
            };
            let fg = if destructive {
                tokens.destructive_red
            } else {
                mui.surface.text_color()
            };

            let icon_center = vec2(rrect.min.x + 18.0, rrect.center().y);
            match action {
                ContextAction::Reply => paint_icon(&mut mui, icon_center, 15.0, MsgIcon::ReplyCurve, fg),
                ContextAction::CopyText => mui.painter().icon(icon_center, 15.0, Icon::Copy, fg),
                ContextAction::Edit => mui.painter().icon(icon_center, 15.0, Icon::Pencil, fg),
                ContextAction::Unsend => paint_icon(&mut mui, icon_center, 15.0, MsgIcon::UnsendRotate, fg),
                ContextAction::ReplayEffect => paint_icon(&mut mui, icon_center, 15.0, MsgIcon::Sparkles, fg),
            }

            let ll = mui.layout_text(label, &TextStyle::new(13.5).weight(Weight::Medium));
            mui.painter().text(
                vec2(rrect.min.x + 34.0, rrect.center().y - ll.size.y * 0.5),
                &ll,
                fg,
            );
            if !shortcut.is_empty() {
                let sl = mui.layout_text(shortcut, &TextStyle::new(11.5));
                let sec_col = mui.surface.secondary_color();
                mui.painter().text(
                    vec2(rrect.max.x - sl.size.x - 10.0, rrect.center().y - sl.size.y * 0.5),
                    &sl,
                    sec_col,
                );
            }

            if resp.clicked {
                match action {
                    ContextAction::Reply => {
                        let draft = state.active_draft_mut();
                        draft.editing_guid = None;
                        draft.reply_to_guid = Some(msg.guid.clone());
                    }
                    ContextAction::CopyText => {
                        if let Some(txt) = &msg.text {
                            mui.ctx.copy_text(txt.clone());
                            mui.ctx.toast(Some(Icon::Copy), "Copied message");
                        }
                    }
                    ContextAction::Edit => {
                        let draft = state.active_draft_mut();
                        draft.reply_to_guid = None;
                        draft.editing_guid = Some(msg.guid.clone());
                        draft.text = msg.text.clone().unwrap_or_default();
                    }
                    ContextAction::Unsend => {
                        let recipients = state
                            .active_chat()
                            .map(|c| c.participants.clone())
                            .unwrap_or_else(|| vec![msg.chat_id.clone()]);
                        backend.send(BackendCommand::UnsendMessage {
                            chat_id: msg.chat_id.clone(),
                            recipients,
                            target_guid: msg.guid.clone(),
                        });
                    }
                    ContextAction::ReplayEffect => {
                        if let Some(fx) = msg.effect.clone() {
                            overlay.replay_effect_req = Some(msg.guid.clone());
                            if crate::message_row::is_screen_effect(&fx) {
                                state.active_screen_effect = Some((fx, mui.ctx.time));
                            }
                        }
                    }
                }
                should_close = true;
            }
        }
    }

    // Dismiss on Escape or clicking outside the pill/menu/emoji popover (ignoring the opening frame for pointer clicks).
    let young = ui.ctx.frame <= overlay.born_frame + 1;
    if ui.ctx.input.take_key(rust_glass::input::Key::Escape)
        || (!young && ui.ctx.pressed_outside(interactive_union))
    {
        should_close = true;
    }

    if should_close {
        state.active_tapback_target = None;
        overlay.reset();
        ui.ctx.request_repaint();
    }
}

/// Render the floating Liquid Glass Tapback Details Popover (`Order::Popup`, `glass.tapback_bar`)
/// listing every active reaction on the target message, its reactor's display name, and a compact
/// `"Remove"` button on the local user's own reaction(s).
#[allow(clippy::too_many_arguments)]
fn paint_tapback_details_popover(
    ui: &mut Ui,
    overlay: &mut TapbackOverlayState,
    state: &mut UiState,
    backend: &dyn BackendHandle,
    tokens: &ThemeTokens,
    glass: &GlassPresets,
    viewport: Rect,
) {
    let Some(details) = overlay.details_target.clone() else {
        return;
    };
    if details.reactions.is_empty() {
        overlay.details_target = None;
        overlay.details_last_guid = None;
        if state
            .active_tapback_target
            .as_ref()
            .is_some_and(|(g, _)| g.starts_with(TAPBACK_DETAILS_PREFIX))
        {
            state.active_tapback_target = None;
        }
        return;
    }

    if overlay.details_last_guid.as_deref() != Some(details.msg_guid.as_str()) {
        overlay.details_last_guid = Some(details.msg_guid.clone());
        overlay.details_born_frame = ui.ctx.frame;
    }

    let pop_id = Id::new(("tapback_details_popover", &details.msg_guid));
    let appear = ui.ctx.animate_bool(
        pop_id.with("appear"),
        true,
        Tuning::new(0.24, 0.80),
    );
    let scale = 0.92 + 0.08 * appear;

    // Sort own reactions first so the user's own reaction + Remove button sit prominently at the top.
    let self_handle = state.self_handle.as_deref();
    let mut entries: Vec<(ActiveReaction, bool)> = details
        .reactions
        .iter()
        .map(|r| (r.clone(), is_own_reaction(r, self_handle)))
        .collect();
    entries.sort_by_key(|(_, is_mine)| !*is_mine);

    let pop_w = 252.0f32;
    let header_h = 26.0f32;
    let row_h = 34.0f32;
    let max_visible_rows = entries.len().min(8);
    let pop_h = 16.0 + header_h + max_visible_rows as f32 * row_h;

    let preferred_y = details.anchor_rect.min.y - pop_h - 8.0;
    let pop_y = if preferred_y < viewport.min.y + 12.0 {
        (details.anchor_rect.max.y + 8.0).min((viewport.max.y - pop_h - 12.0).max(viewport.min.y + 12.0))
    } else {
        preferred_y
    };
    let preferred_x = if details.is_from_me {
        details.anchor_rect.max.x - pop_w
    } else {
        details.anchor_rect.min.x
    };
    let pop_x = preferred_x.clamp(viewport.min.x + 12.0, (viewport.max.x - pop_w - 12.0).max(12.0));
    let pop_rect = Rect::from_min_size(vec2(pop_x, pop_y), vec2(pop_w, pop_h))
        .scale_from_center(scale, scale);

    state.marks.set("tapback_details_popover", pop_rect);

    let layer = ui.ctx.layer(Id::new("tapback_details_popup_layer"), Order::Popup);
    ui.ctx.interact(
        pop_id.with("block"),
        pop_rect,
        Rect::EVERYTHING,
        layer,
        Sense::Hover,
    );

    let card_corner = tokens.card_corner();
    let mut g = Glass::new(pop_rect, card_corner, glass.tapback_bar).presence(appear);
    let surf = ui.ctx.prepare_glass(pop_id.with("glass"), &mut g, true);
    {
        let mut p = ui.ctx.painter(layer, Rect::EVERYTHING);
        p.glass(&g);
        if tokens.is_flat() {
            p.opacity = appear;
            p.fill(pop_rect, card_corner, tokens.elevated_scrim);
            p.stroke(pop_rect, card_corner, 1.0, tokens.card_stroke);
        }
    }

    let mut should_close = false;
    let mut remove_reaction: Option<Reaction> = None;
    {
        let mut pui = Ui::new(ui.ctx, layer, pop_id.with("ui"), pop_rect.shrink(8.0));
        pui.surface = surf.surface();
        pui.spacing = 0.0;

        // Header row (`Reactions` / `Reactions (N)`).
        let hdr_rect = pui.allocate(vec2(pui.available_width(), header_h));
        let hdr_text = if entries.len() == 1 {
            "Reactions".to_owned()
        } else {
            format!("Reactions ({})", entries.len())
        };
        let hdr_layout = pui.layout_text(&hdr_text, &TextStyle::new(11.5).weight(Weight::Semibold));
        let sec_col = pui.surface.secondary_color();
        let sep_col = pui.surface.separator_color();
        pui.painter().text(
            vec2(hdr_rect.min.x + 8.0, hdr_rect.center().y - hdr_layout.size.y * 0.5),
            &hdr_layout,
            sec_col,
        );
        pui.painter().line(
            vec2(hdr_rect.min.x + 6.0, hdr_rect.max.y - 1.0),
            vec2(hdr_rect.max.x - 6.0, hdr_rect.max.y - 1.0),
            1.0,
            sep_col,
        );

        let text_col = pui.surface.text_color();
        for (idx, (entry, is_mine)) in entries.iter().take(max_visible_rows).enumerate() {
            let rrect = pui.allocate(vec2(pui.available_width(), row_h));
            let icon_d = 24.0f32;
            let icon_rect = Rect::from_center_size(
                vec2(rrect.min.x + 18.0, rrect.center().y),
                vec2(icon_d, icon_d),
            );
            let badge_bg = if *is_mine {
                tokens.tapback_badge_mine_bg
            } else {
                tokens.tapback_badge_peer_bg
            };
            pui.painter().fill(icon_rect, Corner::Capsule, badge_bg);
            if !*is_mine {
                pui.painter().stroke(
                    icon_rect,
                    Corner::Capsule,
                    0.75,
                    if tokens.dark {
                        Color::white(0.12)
                    } else {
                        Color::black(0.08)
                    },
                );
            }
            paint_tapback_glyph(
                &mut pui,
                icon_rect.center(),
                14.0,
                &entry.reaction,
                *is_mine,
                tokens,
            );

            let mut right_edge = rrect.max.x - 8.0;
            if *is_mine {
                let rm_layout =
                    pui.layout_text("Remove", &TextStyle::new(11.5).weight(Weight::Semibold));
                let rm_w = rm_layout.size.x + 14.0;
                let rm_rect = Rect::from_min_size(
                    vec2(rrect.max.x - rm_w - 4.0, rrect.center().y - 11.0),
                    vec2(rm_w, 22.0),
                );
                state.marks.set("tapback_details_remove_btn", rm_rect);
                let rm_id = pop_id.with(("remove_reaction", idx));
                let rm_resp = pui.interact(rm_id, rm_rect, Sense::Click);
                if rm_resp.hovered {
                    pui.ctx.cursor = Cursor::Pointer;
                }
                pui.painter().fill(
                    rm_rect,
                    Corner::Capsule,
                    tokens
                        .destructive_red
                        .alpha(if rm_resp.hovered { 0.24 } else { 0.14 }),
                );
                pui.painter()
                    .text_centered(rm_rect, &rm_layout, tokens.destructive_red, 1.0);
                if rm_resp.clicked {
                    remove_reaction = Some(entry.reaction.clone());
                }
                right_edge = rm_rect.min.x - 8.0;
            }

            let display_name = if *is_mine {
                "You".to_owned()
            } else {
                state.display_name_for(&entry.sender)
            };
            let max_chars = ((right_edge - (icon_rect.max.x + 10.0)) / 7.5).max(6.0) as usize;
            let name_label = truncate_ellipsis(&display_name, max_chars);
            let nl = pui.layout_text(&name_label, &TextStyle::new(13.0).weight(Weight::Medium));
            pui.painter().text(
                vec2(icon_rect.max.x + 10.0, rrect.center().y - nl.size.y * 0.5),
                &nl,
                text_col,
            );
        }
    }

    if let Some(reaction) = remove_reaction {
        let (recipients, group_id) = state
            .chats
            .iter()
            .find(|c| c.id == details.chat_id)
            .map(|c| (c.participants.clone(), c.group_id.clone()))
            .unwrap_or_else(|| (vec![details.chat_id.clone()], None));
        let target_text = state
            .message_by_guid(&details.chat_id, &details.msg_guid)
            .and_then(|m| m.text.clone())
            .unwrap_or_default();
        backend.send(BackendCommand::SendReaction {
            chat_id: details.chat_id,
            recipients,
            group_id,
            target_guid: details.msg_guid,
            target_part: 0,
            target_text,
            reaction,
            enable: false,
        });
        should_close = true;
    }

    let young = ui.ctx.frame <= overlay.details_born_frame + 1;
    if ui.ctx.input.take_key(rust_glass::input::Key::Escape)
        || (!young && ui.ctx.pressed_outside(pop_rect))
    {
        should_close = true;
    }

    if should_close {
        overlay.details_target = None;
        overlay.details_last_guid = None;
        if state
            .active_tapback_target
            .as_ref()
            .is_some_and(|(g, _)| g.starts_with(TAPBACK_DETAILS_PREFIX))
        {
            state.active_tapback_target = None;
        }
        ui.ctx.request_repaint();
    }
}

#[derive(Clone, Copy)]
enum ContextAction {
    Reply,
    CopyText,
    Edit,
    Unsend,
    ReplayEffect,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_reactions_and_prioritizes_mine() {
        let reactions = vec![
            ActiveReaction {
                sender: "mailto:alice@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Like,
            },
            ActiveReaction {
                sender: "mailto:maya@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Like,
            },
            ActiveReaction {
                sender: "mailto:me@example.com".to_owned(),
                is_from_me: true,
                reaction: Reaction::Heart,
            },
            ActiveReaction {
                sender: "mailto:alice@example.com".to_owned(),
                is_from_me: false,
                reaction: Reaction::Emoji("🚀".to_owned()),
            },
        ];

        let grouped = group_reactions(&reactions);
        assert_eq!(grouped.len(), 3);
        // Local user's Heart comes first.
        assert_eq!(grouped[0].reaction, Reaction::Heart);
        assert!(grouped[0].includes_me);
        assert_eq!(grouped[0].count, 1);
        // Two Likes collapse into one group with count 2.
        assert_eq!(grouped[1].reaction, Reaction::Like);
        assert_eq!(grouped[1].count, 2);
        assert!(!grouped[1].includes_me);
        assert_eq!(grouped[1].senders.len(), 2);
        // Custom emoji preserved.
        assert_eq!(grouped[2].reaction, Reaction::Emoji("🚀".to_owned()));
        assert_eq!(grouped[2].count, 1);
    }
}
