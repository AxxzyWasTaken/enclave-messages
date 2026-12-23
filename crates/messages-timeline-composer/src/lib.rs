//! Virtualized chat timeline, message clustering, Tapback UI, media cards,
//! and floating Liquid Glass multiline composer for Aurora Messages.

pub mod clustering;
pub mod composer;
pub mod composer_edit;
pub mod media_cards;
pub mod message_row;
pub mod tapback_ui;
pub mod virtual_list;

pub use clustering::{
    CLUSTER_GAP_NS, DATE_DIVIDER_GAP_NS, INTER_CLUSTER_GAP_PT, INTRA_CLUSTER_GAP_PT,
    build_timeline_rows, build_timeline_rows_at, format_clock_time, format_divider_labels,
    needs_date_divider, same_cluster, vertical_gap_after_cluster,
};
pub use composer::{ComposerState, paint_composer_capsule};
pub use composer_edit::{ComposerEditOutput, ComposerEditState, selection_rects};
pub use media_cards::{AudioPlaybackState, format_bytes, is_image_attachment};
pub use message_row::{effect_display_name, is_screen_effect};
pub use messages_theme::{BubblePainter, RichTextPainter, ScreenEffectsEngine, TextureCache};
pub use messages_types::{BackendHandle, GlassPresets, ThemeTokens, UiState};
pub use tapback_ui::{
    CLASSIC_TAPBACKS, GroupedTapback, QUICK_EMOJI_GRID, TapbackOverlayState,
    dispatch_toggle_reaction, group_reactions, paint_bubble_tapback_badges, paint_tapback_overlay,
    user_has_reaction,
};
pub use virtual_list::{
    HeightIndex, HIGHLIGHT_PULSE_DURATION_S, TIMELINE_MAX_COLUMN_W, TIMELINE_SCROLL_ID,
    TimelineState, estimate_row_height, paint_timeline,
};

#[cfg(test)]
mod integration_tests {
    use super::*;
    use messages_theme::{glass_presets, tokens};
    use messages_types::{
        MOCK_ALICE_CHAT, MOCK_GROUP_CHAT, MockBackend, QualityPreset, Reaction,
    };
    use rust_glass::prelude::{Context, Order, Ui, rect, vec2};

    fn drain(backend: &MockBackend, state: &mut UiState) {
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
    }

    #[test]
    fn renders_mock_1on1_and_group_timelines_composer_and_tapback_overlay_without_panics() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain(&backend, &mut state);

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut composer = ComposerState::new();
        let mut overlay = TapbackOverlayState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();

        let tok = tokens(false);
        let glass = glass_presets(false, QualityPreset::Balanced, 0.35);
        let stage = rect(324.0, 0.0, 1180.0, 780.0);

        // Run 4 frames on Alice's 1:1 thread (verifies initial bottom-pin, marks, and composer).
        for frame in 0..4 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            let viewport = ctx.screen;
            let layer = ctx.layer(rust_glass::Id::new("stage"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("stage_ui"), stage);
            let ch = paint_composer_capsule(
                &mut ui,
                &mut composer,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &glass,
                stage,
            );
            paint_timeline(
                &mut ui,
                &mut timeline,
                &mut state,
                &backend,
                &mut textures,
                &mut bubbles,
                &mut effects,
                &tok,
                &glass,
                stage,
                80.0,
                ch + 24.0,
            );
            paint_tapback_overlay(
                &mut ui,
                &mut overlay,
                &mut state,
                &backend,
                &tok,
                &glass,
                viewport,
            );
            ctx.end_frame();
        }

        assert!(state.marks.get("composer_capsule").is_some());
        assert!(state.marks.get("composer_plus_btn").is_some());
        assert!(state.marks.get("composer_input").is_some());
        assert!(state.marks.get("send_button").is_some());
        assert!(state.marks.get("bubble_MSG-ME-LAST").is_some());
        assert!(state.marks.get("edited_toggle_1").is_some());
        assert!(timeline.is_pinned_to_bottom());

        // Open Tapback overlay on MSG-ALICE-PHOTO and toggle a reaction.
        let anchor = state
            .marks
            .get("bubble_MSG-ALICE-PHOTO")
            .unwrap_or(rect(360.0, 200.0, 620.0, 420.0));
        state.active_tapback_target = Some(("MSG-ALICE-PHOTO".to_owned(), anchor));
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.25, &[]);
        {
            let viewport = ctx.screen;
            let layer = ctx.layer(rust_glass::Id::new("stage"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("stage_ui"), stage);
            paint_tapback_overlay(
                &mut ui,
                &mut overlay,
                &mut state,
                &backend,
                &tok,
                &glass,
                viewport,
            );
        }
        ctx.end_frame();
        assert!(state.marks.get("tapback_bar").is_some());
        assert!(state.marks.get("tapback_context_menu").is_some());

        // Switch to Aurora Kernel Team group chat and render audio/PDF/URL/Poll/typing rows.
        state.active_tapback_target = None;
        state.selected_chat_id = Some(MOCK_GROUP_CHAT.to_owned());
        backend.request_chat_history(MOCK_GROUP_CHAT);
        drain(&backend, &mut state);
        for frame in 0..3 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.5 + frame as f64 / 60.0, &[]);
            let layer = ctx.layer(rust_glass::Id::new("stage"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("stage_ui"), stage);
            let ch = paint_composer_capsule(
                &mut ui,
                &mut composer,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &glass,
                stage,
            );
            paint_timeline(
                &mut ui,
                &mut timeline,
                &mut state,
                &backend,
                &mut textures,
                &mut bubbles,
                &mut effects,
                &tok,
                &glass,
                stage,
                80.0,
                ch + 24.0,
            );
            ctx.end_frame();
        }
        assert!(
            timeline
                .rows()
                .iter()
                .any(|r| matches!(r, messages_types::TimelineRow::TypingIndicator { .. }))
        );

        // Verify tapback toggle helper against MockBackend.
        state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
        let target = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ME-LAST")
            .cloned()
            .unwrap();
        dispatch_toggle_reaction(&state, &backend, &target, Reaction::Laugh);
        drain(&backend, &mut state);
        let updated = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ME-LAST")
            .unwrap();
        assert!(user_has_reaction(updated, &Reaction::Laugh));
        // Second toggle removes it.
        dispatch_toggle_reaction(&state, &backend, updated, Reaction::Laugh);
        drain(&backend, &mut state);
        let removed = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ME-LAST")
            .unwrap();
        assert!(!user_has_reaction(removed, &Reaction::Laugh));
    }

    #[test]
    fn static_timeline_and_composer_settle_to_zero_idle_repaints() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain(&backend, &mut state);

        let mut ctx = Context::new();
        let mut timeline = TimelineState::new();
        let mut composer = ComposerState::new();
        let mut overlay = TapbackOverlayState::new();
        let mut textures = TextureCache::new(None);
        let mut bubbles = BubblePainter::new();
        let mut effects = ScreenEffectsEngine::new();

        let tok = tokens(true);
        let glass = glass_presets(true, QualityPreset::Balanced, 0.35);
        let stage = rect(324.0, 0.0, 1180.0, 780.0);

        for frame in 0..120 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            let viewport = ctx.screen;
            let layer = ctx.layer(rust_glass::Id::new("stage"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("stage_ui"), stage);
            let ch = paint_composer_capsule(
                &mut ui,
                &mut composer,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &glass,
                stage,
            );
            paint_timeline(
                &mut ui,
                &mut timeline,
                &mut state,
                &backend,
                &mut textures,
                &mut bubbles,
                &mut effects,
                &tok,
                &glass,
                stage,
                80.0,
                ch + 24.0,
            );
            paint_tapback_overlay(
                &mut ui,
                &mut overlay,
                &mut state,
                &backend,
                &tok,
                &glass,
                viewport,
            );
            ctx.end_frame();
        }

        assert!(
            !ctx.wants_repaint(),
            "settled static 1:1 timeline + unfocused composer must reach 0% idle CPU"
        );
    }
}
