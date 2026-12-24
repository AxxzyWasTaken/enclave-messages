//! Floating Liquid Glass sidebar, header & `"To:"` bar, Group Info inspector, Lightbox,
//! Settings modal, and 4-step Setup Wizard for Aurora Messages.

pub mod group_info;
pub mod header;
pub mod helpers;
pub mod icloud_unlock_modal;
pub mod lightbox;
pub mod settings_modal;
pub mod setup_wizard;
pub mod sidebar;

pub use group_info::{GroupInfoState, paint_group_info_sheet};
pub use header::{
    AutocompleteCandidate, HeaderState, build_autocomplete_candidates, paint_header_capsule,
};
pub use helpers::{
    MessageSearchHit, PinnedGridLayout, SearchResults, build_match_snippet,
    commit_recipient_tokens, compute_pinned_grid_layout, filter_chats_and_messages,
    parse_and_dedup_recipients,
};
pub use icloud_unlock_modal::{IcloudUnlockState, paint_icloud_unlock_modal};
pub use lightbox::{LightboxState, paint_lightbox};
pub use messages_theme::{AvatarPainter, MsgIcon, TextureCache};
pub use messages_types::{BackendHandle, GlassPresets, ThemeTokens, UiState};
pub use settings_modal::{SettingsModalState, paint_settings_modal};
pub use setup_wizard::{SetupWizardState, paint_setup_wizard};
pub use sidebar::{SidebarState, paint_sidebar};

/// Convenience state bundle owning all sidebar & modal controller states for the app shell.
#[derive(Clone, Debug, Default)]
pub struct SidebarModalsState {
    pub sidebar: SidebarState,
    pub header: HeaderState,
    pub group_info: GroupInfoState,
    pub lightbox: LightboxState,
    pub settings: SettingsModalState,
    pub setup_wizard: SetupWizardState,
    pub icloud_unlock: IcloudUnlockState,
}

impl SidebarModalsState {
    /// Create a fresh [`SidebarModalsState`].
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use messages_theme::{glass_presets, tokens};
    use messages_types::{
        MOCK_ALICE_CHAT, MOCK_GROUP_CHAT, MOCK_JORDAN_CHAT, MOCK_MAYA_CHAT, MockBackend,
        QualityPreset, ReachabilityState, SetupStep,
    };
    use rust_glass::prelude::{Context, rect, vec2};

    fn seeded_mock() -> (MockBackend, UiState) {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
        state.pinned_chat_ids = MockBackend::default_pinned_chat_ids();
        // Load group history too so cross-chat full-text search spans multiple chats
        backend.request_chat_history(MOCK_GROUP_CHAT);
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
        (backend, state)
    }

    #[test]
    fn search_filters_conversations_and_full_text_messages_newest_first() {
        let (_backend, state) = seeded_mock();

        // 1. Conversation title & handle matching
        let by_name = filter_chats_and_messages(&state, "alice", 50);
        assert!(by_name.matching_chat_ids.iter().any(|id| id == MOCK_ALICE_CHAT));

        let by_phone = filter_chats_and_messages(&state, "408", 50);
        assert!(by_phone.matching_chat_ids.iter().any(|id| id == MOCK_JORDAN_CHAT));

        // 2. Full-text message search across messages_by_chat
        let msg_res = filter_chats_and_messages(&state, "pq3", 50);
        assert!(
            !msg_res.message_hits.is_empty(),
            "expected full-text hits for 'pq3' in mock dataset"
        );
        // Verify newest-first ordering and valid UTF-8 match highlight ranges
        for win in msg_res.message_hits.windows(2) {
            assert!(win[0].timestamp_ns.unwrap_or(0) >= win[1].timestamp_ns.unwrap_or(0));
        }
        for hit in &msg_res.message_hits {
            let (s, e) = hit.match_range;
            assert!(s < e && e <= hit.snippet.len());
            assert!(hit.snippet.is_char_boundary(s) && hit.snippet.is_char_boundary(e));
            assert_eq!(hit.snippet[s..e].to_ascii_lowercase(), "pq3");
        }

        // 3. Respects max_msg_hits cap and empty query returns empty
        let capped = filter_chats_and_messages(&state, "a", 2);
        assert!(capped.message_hits.len() <= 2);
        assert!(filter_chats_and_messages(&state, "   ", 50).matching_chat_ids.is_empty());
    }

    #[test]
    fn pinned_grid_layout_math_handles_all_counts_and_bounds() {
        let empty = compute_pinned_grid_layout(0, 264.0);
        assert_eq!(empty.item_count, 0);
        assert_eq!(empty.rows, 0);
        assert_eq!(empty.total_height, 0.0);

        // 1..=3 pins -> 1 row
        for n in 1..=3 {
            let l = compute_pinned_grid_layout(n, 264.0);
            assert_eq!(l.rows, 1, "n={n}");
            assert_eq!(l.item_count, n);
            assert!(l.avatar_size >= 48.0 && l.avatar_size <= 54.0);
        }

        // 4..=6 pins -> 2 rows
        let four = compute_pinned_grid_layout(4, 264.0);
        assert_eq!(four.rows, 2);
        assert_eq!(four.item_count, 4);
        let origin = vec2(12.0, 96.0);
        let c0 = four.cell_rect(origin, 0);
        let c1 = four.cell_rect(origin, 1);
        let c2 = four.cell_rect(origin, 2);
        let c3 = four.cell_rect(origin, 3);
        assert!(c0.max.x < c1.min.x);
        assert!(c1.max.x < c2.min.x);
        assert!(c2.max.x <= origin.x + 264.0 + 0.5);
        assert!((c3.min.x - c0.min.x).abs() < 0.01);
        assert!(c3.min.y > c0.max.y);

        // 7..=9 pins -> 3 rows, and >9 clamps strictly to 9
        let nine = compute_pinned_grid_layout(9, 288.0);
        assert_eq!(nine.rows, 3);
        assert_eq!(nine.item_count, 9);

        let overflow = compute_pinned_grid_layout(14, 288.0);
        assert_eq!(overflow.item_count, 9);
        assert_eq!(overflow.rows, 3);
        assert!((overflow.total_height - nine.total_height).abs() < 0.01);
    }

    #[test]
    fn recipient_chip_parsing_normalization_and_deduplication() {
        let existing = vec!["mailto:alice@example.com".to_owned()];
        let parsed = parse_and_dedup_recipients(
            "Alice@Example.com, (408) 555-0199; +1 408-555-0199, bob@icloud.com\nBOB@ICLOUD.COM",
            &existing,
        );
        assert_eq!(
            parsed,
            vec![
                "tel:+14085550199".to_owned(),
                "mailto:bob@icloud.com".to_owned()
            ]
        );

        // Committing chips updates UiState, triggers QueryHandle, and resolves PQ3 reachability
        let (backend, mut state) = seeded_mock();
        state.composing_new_chat = true;
        let added = commit_recipient_tokens(
            &mut state,
            &backend,
            "alice@example.com, (408) 555-0199, legacy@example.org",
        );
        assert_eq!(added, 3);
        assert_eq!(state.new_chat_recipients.len(), 3);

        // Drain mock backend QueryHandle responses
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
        assert!(matches!(
            state.reachability_cache.get("mailto:alice@example.com"),
            Some(ReachabilityState::ReachablePq3 { .. })
        ));
        assert!(matches!(
            state.reachability_cache.get("tel:+14085550199"),
            Some(ReachabilityState::ReachablePq3 { .. })
        ));
        assert!(matches!(
            state.reachability_cache.get("mailto:legacy@example.org"),
            Some(ReachabilityState::Unregistered)
        ));

        // Re-committing duplicates adds 0 chips
        let dup = commit_recipient_tokens(&mut state, &backend, "ALICE@EXAMPLE.COM, +14085550199");
        assert_eq!(dup, 0);
        assert_eq!(state.new_chat_recipients.len(), 3);
    }

    #[test]
    fn autocomplete_matches_contacts_and_excludes_added_chips() {
        let (_backend, state) = seeded_mock();
        let all_a = build_autocomplete_candidates(&state, "maya", &[], 6);
        assert!(all_a.iter().any(|c| c.uri == MOCK_MAYA_CHAT));

        let excluded = build_autocomplete_candidates(
            &state,
            "maya",
            &[MOCK_MAYA_CHAT.to_owned()],
            6,
        );
        assert!(excluded.is_empty());
    }

    #[test]
    fn headless_context_renders_all_six_surfaces_and_populates_marks() {
        let (backend, mut state) = seeded_mock();
        let mut bundle = SidebarModalsState::new();
        bundle.sidebar.now_unix_s = Some(1_798_062_120);
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);

        let mut ctx = Context::new();
        ctx.theme.dark = true;
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let sidebar_rect = rect(12.0, 12.0, 300.0, 756.0);
        let stage_rect = rect(324.0, 0.0, 856.0, 780.0);

        // 1. Steady-state sidebar + header settle to wants_repaint() == false (0% idle CPU!)
        for frame in 0..90 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_sidebar(
                &mut ctx,
                &mut bundle.sidebar,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                sidebar_rect,
            );
            paint_header_capsule(
                &mut ctx,
                &mut bundle.header,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                stage_rect,
            );
            ctx.end_frame();
        }
        assert!(
            !ctx.wants_repaint(),
            "steady-state sidebar + header must stop repainting at idle"
        );
        assert!(state.marks.get("sidebar_compose_btn").is_some());
        assert!(state.marks.get("sidebar_settings_btn").is_some());
        assert!(state.marks.get("sidebar_search").is_some());
        assert!(state.marks.get(&format!("chat_row_{MOCK_ALICE_CHAT}")).is_some());
        assert!(state.marks.get("header_info_btn").is_some());

        // 2. "To:" bar + Group Info + Lightbox + Settings + Setup Wizard all paint cleanly
        state.composing_new_chat = true;
        commit_recipient_tokens(&mut state, &backend, "alice@example.com, legacy@example.org");
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
        state.group_info_open = true;
        state.lightbox_target = Some((
            "M-PHOTO".to_owned(),
            "ATT-PHOTO-1".to_owned(),
            backend.alice_photo_path(),
        ));
        state.settings_open = true;
        bundle.settings.select_doctor_tab();
        state.setup_wizard_open = true;
        bundle.setup_wizard.step_override = Some(SetupStep::TwoFactorCode {
            email: "me@example.com".to_owned(),
            error: None,
        });

        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 2.0, &[]);
        paint_header_capsule(
            &mut ctx,
            &mut bundle.header,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            stage_rect,
        );
        paint_group_info_sheet(
            &mut ctx,
            &mut bundle.group_info,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        paint_lightbox(
            &mut ctx,
            &mut bundle.lightbox,
            &mut state,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        paint_settings_modal(
            &mut ctx,
            &mut bundle.settings,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        paint_setup_wizard(
            &mut ctx,
            &mut bundle.setup_wizard,
            &mut state,
            &backend,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();

        assert!(state.marks.get("new_chat_to_input").is_some());
        assert!(state.marks.get("group_info_sheet").is_some());
        assert!(state.marks.get("lightbox_close_btn").is_some());
        assert!(state.marks.get("settings_modal").is_some());
        assert!(state.marks.get("setup_wizard_card").is_some());
    }

    #[test]
    fn snippet_extraction_preserves_utf8_boundaries_around_emoji() {
        let body = "Hey 🚀 testing Liquid Glass ✨ at 120 Hz on Apple Silicon M4 Max with PQ3 Tetra end-to-end encryption enabled!";
        let needle = "pq3";
        let pos = body.to_ascii_lowercase().find(needle).unwrap();
        let (snippet, (start, end)) = build_match_snippet(body, pos, needle.len(), 36);
        assert!(snippet.is_char_boundary(start));
        assert!(snippet.is_char_boundary(end));
        assert_eq!(snippet[start..end].to_ascii_lowercase(), "pq3");
        assert!(snippet.starts_with('…'));
    }

    #[test]
    fn modals_settle_to_zero_idle_repaints() {
        let (backend, mut state) = seeded_mock();
        let mut bundle = SidebarModalsState::new();
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);

        state.group_info_open = true;
        state.settings_open = true;
        bundle.settings.select_doctor_tab();
        state.setup_wizard_open = true;
        bundle.setup_wizard.step_override = Some(SetupStep::WelcomeProvision);

        let mut ctx = Context::new();
        ctx.theme.dark = true;
        for frame in 0..90 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_group_info_sheet(
                &mut ctx,
                &mut bundle.group_info,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                viewport,
            );
            paint_settings_modal(
                &mut ctx,
                &mut bundle.settings,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                viewport,
            );
            paint_setup_wizard(
                &mut ctx,
                &mut bundle.setup_wizard,
                &mut state,
                &backend,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(
            !ctx.wants_repaint(),
            "settled modals must not leak continuous repaints at idle"
        );
    }

    #[test]
    fn icloud_unlock_modal_lists_devices_and_settles_without_idle_leak() {
        let (backend, mut state) = seeded_mock();
        state.doctor.pcs_messages3_present = false;
        state.icloud_unlock_open = true;
        let mut bundle = SidebarModalsState::new();
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);

        let mut ctx = Context::new();
        ctx.theme.dark = true;
        // Frame 0 triggers automatic safe ListEscrowDevices
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.0, &[]);
        paint_icloud_unlock_modal(
            &mut ctx,
            &mut bundle.icloud_unlock,
            &mut state,
            &backend,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();

        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev);
        }
        assert_eq!(state.escrow_devices.len(), 2);
        assert!(!state.escrow_loading);

        // Settle modal with devices displayed and confirm 0 idle repaint leak.
        for frame in 1..90 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_icloud_unlock_modal(
                &mut ctx,
                &mut bundle.icloud_unlock,
                &mut state,
                &backend,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(state.marks.get("icloud_unlock_modal").is_some());
        assert!(state.marks.get("icloud_unlock_secret_input").is_some());
        assert!(state.marks.get("icloud_unlock_apple_password_input").is_some());
        assert!(state.marks.get("icloud_unlock_submit_btn").is_some());
        let modal_rect = state.marks.get("icloud_unlock_modal").unwrap();
        let submit_rect = state.marks.get("icloud_unlock_submit_btn").unwrap();
        assert!(
            submit_rect.max.y <= modal_rect.max.y - 8.0,
            "submit button ({:?}) must fit inside modal ({:?}) without clipping",
            submit_rect,
            modal_rect
        );
        assert!(
            !ctx.wants_repaint(),
            "settled iCloud Unlock modal must not leak continuous repaints at idle"
        );

        // Worst-case height: 3 devices + needs_apple_password banner must fit without clipping
        // and settle to 0 idle repaints.
        state.escrow_devices.push(messages_types::EscrowDeviceSummary {
            record_id: "SHA256:ipad-pro-test".to_owned(),
            label: "com.apple.icdp.record.SHA256:ipad-pro-test".to_owned(),
            device_name: Some("iPad Pro (M4)".to_owned()),
            numeric_passcode: Some(true),
            passcode_length: Some(6),
            remaining_attempts: Some(10),
            silent_attempt_allowed: false,
        });
        state.apply_backend_event(messages_types::BackendEvent::PcsRecoveryFinished {
            ok: false,
            message: "Apple requires a fresh Apple ID sign-in token to unlock Keychain Escrow (0 passcode attempts used). Enter your Apple ID password below and try again.".to_owned(),
            needs_apple_password: true,
            needs_twofa: false,
        });
        for frame in 90..140 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_icloud_unlock_modal(
                &mut ctx,
                &mut bundle.icloud_unlock,
                &mut state,
                &backend,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        let pw_submit = state.marks.get("icloud_unlock_submit_btn").unwrap();
        assert!(
            pw_submit.max.y <= modal_rect.max.y - 4.0,
            "3-device + banner submit button ({:?}) must fit inside modal ({:?})",
            pw_submit,
            modal_rect
        );
        assert!(
            !ctx.wants_repaint(),
            "3-device + needs_apple_password modal must not leak continuous repaints at idle"
        );

        // Transition to inline 2FA step and confirm 2FA input fits and settles to 0 idle repaints.
        state.apply_backend_event(messages_types::BackendEvent::PcsRecoveryFinished {
            ok: false,
            message: "Apple sent a 6-digit verification code to your trusted device (0 passcode attempts used).".to_owned(),
            needs_apple_password: false,
            needs_twofa: true,
        });
        assert!(state.pcs_recovery_needs_twofa);
        for frame in 140..200 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_icloud_unlock_modal(
                &mut ctx,
                &mut bundle.icloud_unlock,
                &mut state,
                &backend,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(state.marks.get("icloud_unlock_twofa_input").is_some());
        let twofa_submit = state.marks.get("icloud_unlock_submit_btn").unwrap();
        assert!(twofa_submit.max.y <= modal_rect.max.y - 8.0);
        assert!(
            !ctx.wants_repaint(),
            "settled iCloud Unlock 2FA step must not leak continuous repaints at idle"
        );
    }
}
