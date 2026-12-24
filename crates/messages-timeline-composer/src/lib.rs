//! Virtualized chat timeline, message clustering, Tapback UI, media cards,
//! and floating Liquid Glass multiline composer for Aurora Messages.

pub mod clustering;
pub mod composer;
pub mod composer_edit;
pub mod media_cards;
pub mod message_row;
pub mod tapback_ui;
pub mod video_player;
pub mod virtual_list;

pub use clustering::{
    CLUSTER_GAP_NS, DATE_DIVIDER_GAP_NS, INTER_CLUSTER_GAP_PT, INTRA_CLUSTER_GAP_PT,
    build_timeline_rows, build_timeline_rows_at, format_clock_time, format_divider_labels,
    needs_date_divider, same_cluster, vertical_gap_after_cluster,
};
pub use composer::{
    ComposerState, MAX_CLIPBOARD_IMAGE_BYTES, clipboard_staging_dir, paint_composer_capsule,
    select_clipboard_image_mime, stage_clipboard_image_bytes, try_paste_clipboard_image,
};
pub use composer_edit::{ComposerEditOutput, ComposerEditState, selection_rects};
pub use media_cards::{
    AudioPlaybackState, format_bytes, format_duration_secs, is_audio_attachment,
    is_image_attachment, parse_ffprobe_duration,
};
pub use message_row::{effect_display_name, is_screen_effect};
pub use messages_theme::{BubblePainter, RichTextPainter, ScreenEffectsEngine, TextureCache};
pub use messages_types::{BackendHandle, GlassPresets, ThemeTokens, UiState};
pub use tapback_ui::{
    CLASSIC_TAPBACKS, GroupedTapback, QUICK_EMOJI_GRID, TapbackDetailsTarget, TapbackOverlayState,
    dispatch_toggle_reaction, group_reactions, is_own_reaction, paint_bubble_tapback_badges,
    paint_tapback_overlay, user_has_reaction,
};
pub use video_player::{
    DEFAULT_VIDEO_FPS, InlineVideoState, MAX_VIDEO_DECODE_EDGE, VideoMeta, compute_target_dims,
    format_video_time, parse_ffprobe_video_meta, parse_fps, probe_video_meta,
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

    #[test]
    fn audio_playback_state_stop_drop_hygiene_and_duration_parsing() {
        // Duration parsing from ffprobe stdout.
        assert_eq!(parse_ffprobe_duration("14.250000\n"), Some(14.25));
        assert_eq!(parse_ffprobe_duration("  3.5 "), Some(3.5));
        assert_eq!(parse_ffprobe_duration(""), None);
        assert_eq!(parse_ffprobe_duration("N/A"), None);
        assert_eq!(parse_ffprobe_duration("0.0"), None);
        assert_eq!(parse_ffprobe_duration("-2.0"), None);
        assert_eq!(parse_ffprobe_duration("NaN"), None);
        assert_eq!(parse_ffprobe_duration("inf"), None);
        assert_eq!(format_duration_secs(14.2), "0:14");
        assert_eq!(format_duration_secs(75.0), "1:15");

        // Audio attachment detection across supported extensions and MIME types.
        for name in [
            "note.amr",
            "voice.caf",
            "memo.m4a",
            "clip.mp3",
            "track.ogg",
            "sample.wav",
        ] {
            let att = messages_types::StoredAttachment {
                guid: format!("ATT-{name}"),
                filename: Some(name.to_owned()),
                ..Default::default()
            };
            assert!(is_audio_attachment(&att), "expected {name} to be audio");
        }
        let non_audio = messages_types::StoredAttachment {
            guid: "ATT-PDF".to_owned(),
            filename: Some("report.pdf".to_owned()),
            mime_type: Some("application/pdf".to_owned()),
            ..Default::default()
        };
        assert!(!is_audio_attachment(&non_audio));

        // State transitions, stop, and Drop without ever spawning audio playback.
        {
            let mut audio = AudioPlaybackState::default();
            assert!(!audio.has_active_process());
            assert!(!audio.is_playing("MSG-A"));

            audio.toggle("MSG-A", 1.0);
            assert!(audio.is_playing("MSG-A"));
            assert!(!audio.has_active_process());
            assert!(audio.advance("MSG-A", 1.05, 10.0));
            assert!(audio.progress("MSG-A") > 0.0);

            // Switching to MSG-B stops MSG-A cleanly.
            audio.toggle("MSG-B", 2.0);
            assert!(!audio.is_playing("MSG-A"));
            assert!(audio.is_playing("MSG-B"));

            // Explicit stop clears active guid and leaves no active process.
            audio.stop();
            assert!(audio.playing_guid.is_none());
            assert!(!audio.has_active_process());
            assert!(!audio.advance("MSG-B", 2.1, 10.0));

            // Re-arm and let Drop clean up cleanly.
            audio.toggle("MSG-C", 3.0);
            assert!(audio.is_playing("MSG-C"));
        }
    }

    #[test]
    fn tapback_details_popover_open_remove_and_escape_close_with_zero_idle_repaints() {
        use messages_types::ActiveReaction;
        use rust_glass::input::{Event, Key, Modifiers};

        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain(&backend, &mut state);

        // Verify ownership helper matches both `is_from_me` and `self_handle`.
        let mine_by_flag = ActiveReaction {
            sender: "mailto:someone@example.com".to_owned(),
            is_from_me: true,
            reaction: Reaction::Heart,
        };
        assert!(is_own_reaction(&mine_by_flag, state.self_handle.as_deref()));
        let mine_by_handle = ActiveReaction {
            sender: state.self_handle.clone().unwrap_or_default(),
            is_from_me: false,
            reaction: Reaction::Like,
        };
        assert!(is_own_reaction(
            &mine_by_handle,
            state.self_handle.as_deref()
        ));
        let peer = ActiveReaction {
            sender: "mailto:alice@example.com".to_owned(),
            is_from_me: false,
            reaction: Reaction::Laugh,
        };
        assert!(!is_own_reaction(&peer, state.self_handle.as_deref()));

        // Add our own Heart reaction onto MSG-ALICE-PHOTO so it has both peer + own reactions.
        let target_msg = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ALICE-PHOTO")
            .cloned()
            .unwrap();
        if !user_has_reaction(&target_msg, &Reaction::Heart) {
            dispatch_toggle_reaction(&state, &backend, &target_msg, Reaction::Heart);
            drain(&backend, &mut state);
        }
        let target_msg = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ALICE-PHOTO")
            .cloned()
            .unwrap();
        assert!(user_has_reaction(&target_msg, &Reaction::Heart));

        let mut ctx = Context::new();
        let mut overlay = TapbackOverlayState::new();
        let tok = tokens(true);
        let glass = glass_presets(true, QualityPreset::Balanced, 0.35);
        let stage = rect(324.0, 0.0, 1180.0, 780.0);

        // 1. Open Tapback Details Popover directly via `details_target` and verify marks + Escape close.
        overlay.details_target = Some(TapbackDetailsTarget {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            msg_guid: target_msg.guid.clone(),
            anchor_rect: rect(420.0, 220.0, 480.0, 242.0),
            reactions: target_msg.active_reactions.clone(),
            is_from_me: target_msg.is_from_me,
        });

        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.1, &[]);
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
        assert!(state.marks.get("tapback_details_popover").is_some());
        assert!(state.marks.get("tapback_details_remove_btn").is_some());

        // Press Escape to close the popover cleanly.
        let esc_events = [Event::Modifiers(Modifiers::default()), Event::Key(Key::Escape)];
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.2, &esc_events);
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
        assert!(overlay.details_target.is_none());

        // Run a couple idle frames after closing and confirm 0 idle repaints.
        for frame in 0..4 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.3 + frame as f64 / 60.0, &[]);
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
        }
        assert!(
            !ctx.wants_repaint(),
            "closed Tapback Details Popover must produce 0 idle repaints"
        );

        // 2. Re-open and click the `"Remove"` button to verify SendReaction { enable: false } + close.
        overlay.details_target = Some(TapbackDetailsTarget {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            msg_guid: target_msg.guid.clone(),
            anchor_rect: rect(420.0, 220.0, 480.0, 242.0),
            reactions: target_msg.active_reactions.clone(),
            is_from_me: target_msg.is_from_me,
        });
        for frame in 0..30 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 1.0 + frame as f64 / 60.0, &[]);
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
        }
        let rm_center = state
            .marks
            .get("tapback_details_remove_btn")
            .expect("remove button mark")
            .center();
        for evs in [
            vec![Event::PointerMoved(rm_center)],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
            vec![],
        ] {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 2.0, &evs);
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
        }
        drain(&backend, &mut state);
        assert!(overlay.details_target.is_none());
        let after = state
            .message_by_guid(MOCK_ALICE_CHAT, "MSG-ALICE-PHOTO")
            .unwrap();
        assert!(
            !user_has_reaction(after, &Reaction::Heart),
            "clicking Remove must dispatch SendReaction {{ enable: false }}"
        );
    }

    #[test]
    fn clipboard_image_staging_writes_0600_png_and_builds_outgoing_attachment() {
        // MIME selection prefers PNG over JPEG/WebP and ignores text-only clipboards.
        assert_eq!(
            select_clipboard_image_mime("text/plain\nimage/jpeg\nimage/png\n"),
            Some("image/png")
        );
        assert_eq!(
            select_clipboard_image_mime("text/plain\nimage/webp\n"),
            Some("image/webp")
        );
        assert_eq!(
            select_clipboard_image_mime("text/plain;charset=utf-8\nUTF8_STRING\n"),
            None
        );

        // Minimal valid 1x1 PNG payload.
        let png_bytes: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
            0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08,
            0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D,
            0xB0, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ];

        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "aurora_messages_clip_test_{}_{uniq}",
            std::process::id()
        ));

        // Reject invalid payloads cleanly.
        assert!(stage_clipboard_image_bytes(&tmp_dir, "image/png", &[]).is_err());
        assert!(stage_clipboard_image_bytes(&tmp_dir, "image/png", b"not a png").is_err());

        // Stage valid PNG into temp dir and verify filename, metadata, contents, and Unix modes.
        let att = stage_clipboard_image_bytes(&tmp_dir, "image/png", png_bytes)
            .expect("stage valid PNG");
        assert!(att.filename.starts_with("pasted_"));
        assert!(att.filename.ends_with(".png"));
        assert_eq!(att.mime_type.as_deref(), Some("image/png"));
        assert_eq!(att.size_bytes, png_bytes.len() as u64);
        assert_eq!(std::fs::read(&att.path).unwrap(), png_bytes);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&att.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "staging directory must be 0700");
            assert_eq!(file_mode, 0o600, "staged clipboard image must be 0600");
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn clicking_tapback_badge_opens_details_popover_without_triggering_photo_lightbox() {
        use rust_glass::input::Event;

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

        let step = |evs: &[Event], t: f64,
                        ctx: &mut Context,
                        timeline: &mut TimelineState,
                        composer: &mut ComposerState,
                        overlay: &mut TapbackOverlayState,
                        state: &mut UiState,
                        textures: &mut TextureCache,
                        bubbles: &mut BubblePainter,
                        effects: &mut ScreenEffectsEngine| {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, t, evs);
            let viewport = ctx.screen;
            let layer = ctx.layer(rust_glass::Id::new("stage"), Order::Content);
            let mut ui = Ui::new(ctx, layer, rust_glass::Id::new("stage_ui"), stage);
            let ch = paint_composer_capsule(
                &mut ui, composer, state, &backend, textures, &tok, &glass, stage,
            );
            paint_timeline(
                &mut ui,
                timeline,
                state,
                &backend,
                textures,
                bubbles,
                effects,
                &tok,
                &glass,
                stage,
                80.0,
                ch + 24.0,
            );
            paint_tapback_overlay(&mut ui, overlay, state, &backend, &tok, &glass, viewport);
            ctx.end_frame();
        };

        // Settle initial timeline layout.
        for f in 0..8 {
            step(
                &[],
                f as f64 / 60.0,
                &mut ctx,
                &mut timeline,
                &mut composer,
                &mut overlay,
                &mut state,
                &mut textures,
                &mut bubbles,
                &mut effects,
            );
        }

        // Deterministically pick an on-screen (unclipped) tapback_badge mark inside the stage viewport.
        let mut visible_badges: Vec<(String, rust_glass::prelude::Rect)> = state
            .marks
            .0
            .iter()
            .filter(|(k, r)| {
                k.starts_with("tapback_badge_")
                    && r.center().y >= stage.min.y + 84.0
                    && r.center().y <= stage.max.y - 90.0
            })
            .map(|(k, &r)| (k.clone(), r))
            .collect();
        visible_badges.sort_by(|a, b| a.0.cmp(&b.0));
        let (badge_key, badge_rect) = visible_badges
            .into_iter()
            .next()
            .expect("expected at least one visible unclipped tapback badge mark in Alice's chat");
        let expected_guid = badge_key.strip_prefix("tapback_badge_").unwrap().to_owned();
        let center = badge_rect.center();

        // Click the badge cluster.
        for (i, evs) in [
            vec![Event::PointerMoved(center)],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
            vec![],
        ]
        .into_iter()
        .enumerate()
        {
            step(
                &evs,
                0.5 + i as f64 / 60.0,
                &mut ctx,
                &mut timeline,
                &mut composer,
                &mut overlay,
                &mut state,
                &mut textures,
                &mut bubbles,
                &mut effects,
            );
        }

        let details = overlay
            .details_target
            .as_ref()
            .expect("clicking Tapback badge cluster must open Tapback Details Popover");
        assert_eq!(details.msg_guid, expected_guid);
        assert!(state.marks.get("tapback_details_popover").is_some());
        assert!(
            state.lightbox_target.is_none(),
            "clicking Tapback badge must not trigger underlying photo Lightbox"
        );
    }

    #[test]
    fn undownloaded_audio_click_dispatches_download_without_spawning_audio() {
        use messages_types::{BackendCommand, BackendEvent, DeliveryStatus, MessageItem, StoredAttachment};
        use rust_glass::input::Event;
        use std::sync::Mutex;

        struct RecordingBackend {
            cmds: Mutex<Vec<BackendCommand>>,
        }
        impl BackendHandle for RecordingBackend {
            fn send(&self, cmd: BackendCommand) {
                self.cmds.lock().unwrap().push(cmd);
            }
            fn try_recv(&self) -> Option<BackendEvent> {
                None
            }
            fn request_chat_history(&self, _chat_id: &str) {}
        }

        let backend = RecordingBackend {
            cmds: Mutex::new(Vec::new()),
        };
        let mut state = UiState::new();
        let mut audio = AudioPlaybackState::default();
        let tok = tokens(true);
        let mut ctx = Context::new();
        let stage = rect(0.0, 0.0, 600.0, 200.0);

        let mut msg = MessageItem {
            guid: "MSG-AUDIO-DL".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("0:12".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(1_000),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: true,
            audio_peaks: None,
            attachments: vec![StoredAttachment {
                guid: "ATT-AUDIO-DL".to_owned(),
                filename: Some("memo.caf".to_owned()),
                mime_type: Some("audio/x-caf".to_owned()),
                local_path: None,
                has_cloud_asset: Some(true),
                ..Default::default()
            }],
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        };

        let origin = vec2(40.0, 40.0);
        let play_center = vec2(origin.x + 24.0, origin.y + 24.0);

        // 1. Click play on undownloaded audio -> dispatches DownloadAttachment, never spawns playback.
        for (i, evs) in [
            vec![Event::PointerMoved(play_center)],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
            vec![],
        ]
        .into_iter()
        .enumerate()
        {
            ctx.begin_frame(vec2(600.0, 200.0), 2.0, i as f64 / 60.0, &evs);
            let layer = ctx.layer(rust_glass::Id::new("audio_test"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("audio_ui"), stage);
            media_cards::paint_audio_waveform_pill(
                &mut ui, &msg, origin, &mut audio, &state, &backend, &tok,
            );
            ctx.end_frame();
        }
        assert!(!audio.has_active_process());
        assert!(audio.playing_guid.is_none());
        {
            let cmds = backend.cmds.lock().unwrap();
            assert_eq!(cmds.len(), 1);
            assert!(matches!(
                &cmds[0],
                BackendCommand::DownloadAttachment {
                    attachment_guid,
                    ..
                } if attachment_guid == "ATT-AUDIO-DL"
            ));
        }

        // 2. While downloading or when `has_cloud_asset == Some(false)`, clicking does not re-dispatch.
        state
            .downloading_attachments
            .insert("ATT-AUDIO-DL".to_owned(), 0.4);
        for (i, evs) in [
            vec![Event::PointerMoved(play_center)],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
        ]
        .into_iter()
        .enumerate()
        {
            ctx.begin_frame(vec2(600.0, 200.0), 2.0, 1.0 + i as f64 / 60.0, &evs);
            let layer = ctx.layer(rust_glass::Id::new("audio_test"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("audio_ui"), stage);
            media_cards::paint_audio_waveform_pill(
                &mut ui, &msg, origin, &mut audio, &state, &backend, &tok,
            );
            ctx.end_frame();
        }
        assert_eq!(backend.cmds.lock().unwrap().len(), 1);

        state.downloading_attachments.clear();
        msg.attachments[0].has_cloud_asset = Some(false);
        for (i, evs) in [
            vec![Event::PointerMoved(play_center)],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
            vec![],
        ]
        .into_iter()
        .enumerate()
        {
            ctx.begin_frame(vec2(600.0, 200.0), 2.0, 2.0 + i as f64 / 60.0, &evs);
            let layer = ctx.layer(rust_glass::Id::new("audio_test"), Order::Content);
            let mut ui = Ui::new(&mut ctx, layer, rust_glass::Id::new("audio_ui"), stage);
            media_cards::paint_audio_waveform_pill(
                &mut ui, &msg, origin, &mut audio, &state, &backend, &tok,
            );
            ctx.end_frame();
        }
        assert_eq!(backend.cmds.lock().unwrap().len(), 1);
        assert!(!ctx.wants_repaint());
    }
}
