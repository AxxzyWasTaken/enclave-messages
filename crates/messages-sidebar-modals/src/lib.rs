//! Floating Liquid Glass sidebar, header & `"To:"` bar, Group Info inspector, Lightbox,
//! Settings modal, and 4-step Setup Wizard for Enclave.

pub mod facetime_ui;
pub mod group_info;
pub mod header;
pub mod helpers;
pub mod icloud_unlock_modal;
pub mod lightbox;
pub mod settings_modal;
pub mod setup_wizard;
pub mod sidebar;

pub use facetime_ui::{
    FaceTimeUiState, PipCorner, aspect_fit_rect, mirrored_uv, paint_facetime_ui,
    pip_corner_origin, snap_pip_corner,
};
pub use group_info::{
    GroupInfoState, GroupInfoTab, SharedDocumentItem, SharedGallery, SharedLinkItem,
    SharedMediaItem, SharedMediaKind, collect_shared_gallery, paint_group_info_sheet,
};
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
pub use sidebar::{
    SidebarFilter, SidebarState, filtered_chat_indices, paint_sidebar, unread_chat_count,
};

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
        let msg_res = filter_chats_and_messages(&state, "weekend", 50);
        assert!(
            !msg_res.message_hits.is_empty(),
            "expected full-text hits for 'weekend' in mock dataset"
        );
        // Verify newest-first ordering and valid UTF-8 match highlight ranges
        for win in msg_res.message_hits.windows(2) {
            assert!(win[0].timestamp_ns.unwrap_or(0) >= win[1].timestamp_ns.unwrap_or(0));
        }
        for hit in &msg_res.message_hits {
            let (s, e) = hit.match_range;
            assert!(s < e && e <= hit.snippet.len());
            assert!(hit.snippet.is_char_boundary(s) && hit.snippet.is_char_boundary(e));
            assert_eq!(hit.snippet[s..e].to_ascii_lowercase(), "weekend");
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

    #[test]
    fn shared_gallery_splits_media_links_docs_newest_first_and_excludes_audio() {
        use messages_types::{DeliveryStatus, MessageItem, ParsedBalloon, StoredAttachment};

        let make_msg = |guid: &str, ts: u64| MessageItem {
            guid: guid.to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: None,
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(ts),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        };

        let mut old_photo = make_msg("M-PHOTO-OLD", 1_000);
        old_photo.attachments.push(StoredAttachment {
            guid: "ATT-PHOTO-OLD".to_owned(),
            filename: Some("sunset.heic".to_owned()),
            mime_type: Some("image/heic".to_owned()),
            size: Some(420_000),
            ..Default::default()
        });

        let mut voice_note = make_msg("M-AUDIO-1", 2_000);
        voice_note.is_audio_message = true;
        voice_note.attachments.push(StoredAttachment {
            guid: "ATT-VOICE-1".to_owned(),
            filename: Some("Audio Message.caf".to_owned()),
            mime_type: None,
            uti: Some("com.apple.coreaudio-format".to_owned()),
            size: Some(32_000),
            ..Default::default()
        });

        let mut audio_file = make_msg("M-AUDIO-2", 2_500);
        audio_file.attachments.push(StoredAttachment {
            guid: "ATT-AUDIO-2".to_owned(),
            filename: Some("track.m4a".to_owned()),
            mime_type: Some("audio/mp4".to_owned()),
            uti: Some("public.mpeg-4-audio".to_owned()),
            size: Some(1_200_000),
            ..Default::default()
        });

        let mut doc_msg = make_msg("M-DOC-1", 3_000);
        doc_msg.attachments.push(StoredAttachment {
            guid: "ATT-PDF-1".to_owned(),
            filename: Some("specs.pdf".to_owned()),
            mime_type: Some("application/pdf".to_owned()),
            size: Some(850_000),
            mmcs_url: Some("cloudkit:pdf-1".to_owned()),
            ..Default::default()
        });

        let (_backend, mock_state) = seeded_mock();
        let mut preview_balloon = mock_state
            .messages_by_chat
            .get(MOCK_GROUP_CHAT)
            .and_then(|msgs| {
                msgs.iter()
                    .find_map(|m| match &m.balloon {
                        Some(ParsedBalloon::UrlPreview(p)) => Some(p.clone()),
                        _ => None,
                    })
            })
            .expect("mock group chat should include a UrlPreview balloon");
        preview_balloon.url = "https://enclave.example.org/docs/guide".to_owned();
        preview_balloon.title = Some("Enclave Guide".to_owned());
        preview_balloon.site_name = Some("Enclave".to_owned());

        let mut link_balloon_msg = make_msg("M-LINK-1", 4_000);
        link_balloon_msg.text = Some("Check out https://enclave.example.org/docs/guide".to_owned());
        link_balloon_msg.balloon = Some(ParsedBalloon::UrlPreview(preview_balloon));

        let mut text_link_msg = make_msg("M-LINK-2", 5_000);
        text_link_msg.text = Some("Also see (https://www.kernel.org/releases.html).".to_owned());

        let mut new_video = make_msg("M-VID-NEW", 6_000);
        new_video.attachments.push(StoredAttachment {
            guid: "ATT-VID-NEW".to_owned(),
            filename: Some("demo.mov".to_owned()),
            mime_type: Some("video/quicktime".to_owned()),
            size: Some(12_500_000),
            mmcs_url: Some("cloudkit:vid-1".to_owned()),
            ..Default::default()
        });

        let mut unsent_photo = make_msg("M-UNSENT", 7_000);
        unsent_photo.unsent = true;
        unsent_photo.attachments.push(StoredAttachment {
            guid: "ATT-UNSENT".to_owned(),
            filename: Some("deleted.png".to_owned()),
            mime_type: Some("image/png".to_owned()),
            ..Default::default()
        });

        let gallery = collect_shared_gallery(&[
            old_photo,
            voice_note,
            audio_file,
            doc_msg,
            link_balloon_msg,
            text_link_msg,
            new_video,
            unsent_photo,
        ]);

        // Media contains newest video then older photo; unsent & audio excluded.
        assert_eq!(gallery.media.len(), 2);
        assert_eq!(gallery.media[0].att_guid, "ATT-VID-NEW");
        assert_eq!(gallery.media[0].kind, SharedMediaKind::Video);
        assert_eq!(gallery.media[1].att_guid, "ATT-PHOTO-OLD");
        assert_eq!(gallery.media[1].kind, SharedMediaKind::Photo);

        // Documents contains only specs.pdf; audio attachments excluded.
        assert_eq!(gallery.documents.len(), 1);
        assert_eq!(gallery.documents[0].att_guid, "ATT-PDF-1");
        assert_eq!(gallery.documents[0].filename, "specs.pdf");

        // Links sorted newest-first, balloon + inline text URL deduplicated.
        assert_eq!(gallery.links.len(), 2);
        assert_eq!(gallery.links[0].url, "https://www.kernel.org/releases.html");
        assert_eq!(gallery.links[0].domain, "kernel.org");
        assert_eq!(gallery.links[1].url, "https://enclave.example.org/docs/guide");
        assert_eq!(gallery.links[1].title, "Enclave Guide");
        assert_eq!(gallery.links[1].domain, "enclave.example.org");
        assert_eq!(gallery.links_and_docs_count(), 3);
    }

    #[test]
    fn group_info_all_three_tabs_settle_and_auto_download_cloud_photos() {
        use messages_types::StoredAttachment;

        let (backend, mut state) = seeded_mock();
        state.selected_chat_id = Some(MOCK_GROUP_CHAT.to_owned());
        if let Some(msgs) = state.messages_by_chat.get_mut(MOCK_GROUP_CHAT) {
            if let Some(first) = msgs.first_mut() {
                first.attachments.push(StoredAttachment {
                    guid: "ATT-CLOUD-PHOTO".to_owned(),
                    filename: Some("cloud.jpg".to_owned()),
                    mime_type: Some("image/jpeg".to_owned()),
                    mmcs_url: Some("cloudkit:photo-record".to_owned()),
                    has_cloud_asset: Some(true),
                    ..Default::default()
                });
                first.attachments.push(StoredAttachment {
                    guid: "ATT-NO-CLOUD-PHOTO".to_owned(),
                    filename: Some("missing.jpg".to_owned()),
                    mime_type: Some("image/jpeg".to_owned()),
                    mmcs_url: Some("cloudkit:empty".to_owned()),
                    has_cloud_asset: Some(false),
                    ..Default::default()
                });
            }
        }
        state.group_info_open = true;

        let mut sheet = GroupInfoState::new();
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // First frame syncs chat_id on Info tab, then test Media and LinksAndDocs tabs too.
        for (tab_idx, tab) in [
            GroupInfoTab::Info,
            GroupInfoTab::Media,
            GroupInfoTab::LinksAndDocs,
        ]
        .into_iter()
        .enumerate()
        {
            // Render one frame after chat sync, then switch tab and settle.
            if tab_idx > 0 {
                sheet.active_tab = tab;
            }
            for step in 0..45 {
                let t = (tab_idx * 45 + step) as f64 / 60.0;
                ctx.begin_frame(vec2(1180.0, 780.0), 2.0, t, &[]);
                paint_group_info_sheet(
                    &mut ctx,
                    &mut sheet,
                    &mut state,
                    &backend,
                    &mut textures,
                    &tok,
                    &gl,
                    viewport,
                );
                ctx.end_frame();
            }
            assert!(
                !ctx.wants_repaint(),
                "group info tab {:?} must settle to zero idle repaints",
                tab
            );
        }

        assert!(state.marks.get("group_info_tab_info").is_some());
        assert!(state.marks.get("group_info_tab_media").is_some());
        assert!(state.marks.get("group_info_tab_links_docs").is_some());
        assert!(
            state.auto_download_requested.contains("ATT-CLOUD-PHOTO"),
            "cloud photo should be auto-requested once"
        );
        assert!(
            !state.auto_download_requested.contains("ATT-NO-CLOUD-PHOTO"),
            "photo with has_cloud_asset == Some(false) must not auto-download"
        );
    }

    #[test]
    fn sidebar_unread_filter_filters_chats_and_handles_empty_state() {
        let (backend, mut state) = seeded_mock();
        let mut sidebar = SidebarState::new();
        sidebar.now_unix_s = Some(1_798_062_120);
        assert_eq!(sidebar.filter, SidebarFilter::All);

        // Configure deterministic unread counts: exactly 2 unread chats.
        for chat in &mut state.chats {
            chat.unread_count = if chat.id == MOCK_ALICE_CHAT || chat.id == MOCK_GROUP_CHAT {
                2
            } else {
                0
            };
        }
        assert_eq!(unread_chat_count(&state.chats), 2);
        let all_ids = filtered_chat_indices(&state.chats, SidebarFilter::All);
        let unread_ids = filtered_chat_indices(&state.chats, SidebarFilter::Unread);
        assert_eq!(all_ids.len(), state.chats.len());
        assert_eq!(unread_ids.len(), 2);
        for &idx in &unread_ids {
            assert!(state.chats[idx].unread_count > 0);
        }

        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let sidebar_rect = rect(12.0, 12.0, 300.0, 756.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // Render in Unread mode with 2 unread chats
        sidebar.filter = SidebarFilter::Unread;
        state.marks.0.clear();
        for frame in 0..45 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_sidebar(
                &mut ctx,
                &mut sidebar,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                sidebar_rect,
            );
            ctx.end_frame();
        }
        assert!(state.marks.get("sidebar_filter_all").is_some());
        assert!(state.marks.get("sidebar_filter_unread").is_some());
        assert!(state.marks.get(&format!("chat_row_{MOCK_ALICE_CHAT}")).is_some());
        assert!(state.marks.get(&format!("chat_row_{MOCK_GROUP_CHAT}")).is_some());
        assert!(state.marks.get(&format!("chat_row_{MOCK_JORDAN_CHAT}")).is_none());
        assert!(state.marks.get("sidebar_unread_empty").is_none());
        assert!(!ctx.wants_repaint());

        // Clear all unread counts and confirm clean "You're all caught up" empty state
        for chat in &mut state.chats {
            chat.unread_count = 0;
        }
        assert_eq!(unread_chat_count(&state.chats), 0);
        assert!(filtered_chat_indices(&state.chats, SidebarFilter::Unread).is_empty());
        state.marks.0.clear();
        for frame in 45..90 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_sidebar(
                &mut ctx,
                &mut sidebar,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                sidebar_rect,
            );
            ctx.end_frame();
        }
        assert!(state.marks.get("sidebar_unread_empty").is_some());
        assert!(state.marks.get(&format!("chat_row_{MOCK_ALICE_CHAT}")).is_none());
        assert!(
            !ctx.wants_repaint(),
            "empty Unread filter state must settle to zero idle repaints"
        );
    }

    #[test]
    fn facetime_ui_streaming_textures_in_place_update_mirror_uv_and_zero_idle_repaints() {
        use messages_types::{BackendCommand, FaceTimeCallKind};

        let (backend, mut state) = seeded_mock();
        let mut ft = FaceTimeUiState::new();
        ft.now_unix_override = Some(1_798_062_200);
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // 1. Idle FaceTimeUiState emits strictly ZERO repaints.
        for frame in 0..10 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, frame as f64 / 60.0, &[]);
            paint_facetime_ui(
                &mut ctx,
                &mut ft,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(
            !ctx.wants_repaint(),
            "idle FaceTimeUiState must emit zero repaints"
        );

        // 2. Start a FaceTime Video call and verify initial streaming texture allocation.
        backend.send(BackendCommand::StartFaceTimeCall {
            chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            kind: FaceTimeCallKind::Video,
        });
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 1.0, &[]);
        paint_facetime_ui(
            &mut ctx,
            &mut ft,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();

        let remote_id_1 = ft.remote_video_tex.expect("remote streaming texture allocated");
        let local_id_1 = ft.local_video_tex.expect("local streaming texture allocated");
        assert!(state.marks.get("facetime_video_overlay").is_some());
        assert!(state.marks.get("facetime_local_pip").is_some());
        assert!(state.marks.get("facetime_video_dock").is_some());

        // 3. Push multiple frames before next paint (latest-frame coalescing + in-place update_image).
        assert!(backend.emit_mock_video_frames());
        assert!(backend.emit_mock_video_frames());
        assert!(backend.emit_mock_video_frames());
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 1.033, &[]);
        paint_facetime_ui(
            &mut ctx,
            &mut ft,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();
        assert_eq!(
            ft.remote_video_tex,
            Some(remote_id_1),
            "remote streaming texture must update in-place via update_image (same ImageId)"
        );
        assert_eq!(
            ft.local_video_tex,
            Some(local_id_1),
            "local streaming texture must update in-place via update_image (same ImageId)"
        );

        // 4. Camera off immediately frees local_video_tex while keeping remote_video_tex.
        let call_uuid = ft.active_call.as_ref().unwrap().call_uuid.clone();
        backend.send(BackendCommand::ToggleFaceTimeCamera {
            call_uuid: call_uuid.clone(),
        });
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        assert!(ft.local_video_tex.is_none());
        assert_eq!(ft.remote_video_tex, Some(remote_id_1));

        // 5. End call frees remote_video_tex and returns to ZERO idle repaints.
        backend.send(BackendCommand::EndFaceTimeCall { call_uuid });
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        assert!(ft.active_call.is_none());
        assert!(ft.remote_video_tex.is_none());
        assert!(ft.local_video_tex.is_none());

        for frame in 0..10 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 2.0 + frame as f64 / 60.0, &[]);
            paint_facetime_ui(
                &mut ctx,
                &mut ft,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(
            !ctx.wants_repaint(),
            "ended FaceTime call must return immediately to zero idle repaints"
        );

        // 6. Verify mirrored UV inversion and 4-corner PiP snapping math.
        let m_uv = mirrored_uv(Some((160, 90)), vec2(160.0, 90.0));
        assert!((m_uv.min.x - 1.0).abs() < 1e-4);
        assert!((m_uv.max.x - 0.0).abs() < 1e-4);
        assert!((m_uv.min.y - 0.0).abs() < 1e-4);
        assert!((m_uv.max.y - 1.0).abs() < 1e-4);

        let safe = rect(20.0, 60.0, 1000.0, 600.0);
        assert_eq!(snap_pip_corner(vec2(100.0, 100.0), safe), PipCorner::TopLeft);
        assert_eq!(snap_pip_corner(vec2(900.0, 100.0), safe), PipCorner::TopRight);
        assert_eq!(snap_pip_corner(vec2(100.0, 600.0), safe), PipCorner::BottomLeft);
        assert_eq!(snap_pip_corner(vec2(900.0, 600.0), safe), PipCorner::BottomRight);

        // 7. Verify FaceTime Link banner settles to zero idle repaints.
        backend.send(BackendCommand::CreateFaceTimeLink {
            chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
            title: Some("Alice Chen".to_owned()),
        });
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        assert!(ft.created_link_banner.is_some());
        for frame in 0..30 {
            ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 4.0 + frame as f64 / 60.0, &[]);
            paint_facetime_ui(
                &mut ctx,
                &mut ft,
                &mut state,
                &backend,
                &mut textures,
                &tok,
                &gl,
                viewport,
            );
            ctx.end_frame();
        }
        assert!(state.marks.get("facetime_link_banner").is_some());
        assert!(state.marks.get("facetime_link_insert_btn").is_some());
        assert!(state.marks.get("facetime_link_copy_btn").is_some());
        assert!(
            !ctx.wants_repaint(),
            "settled FaceTime Link banner must emit zero idle repaints"
        );
    }

    #[test]
    fn facetime_header_marks_and_audio_pill_modes_paint_cleanly() {
        use messages_types::{BackendCommand, FaceTimeCallKind};

        let (backend, mut state) = seeded_mock();
        let mut header = HeaderState::new();
        let mut ft = FaceTimeUiState::new();
        ft.now_unix_override = Some(1_798_062_200);
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let stage_rect = rect(324.0, 0.0, 856.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // Header marks present and non-overlapping
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.1, &[]);
        paint_header_capsule(
            &mut ctx,
            &mut header,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            stage_rect,
        );
        ctx.end_frame();
        let v_btn = state.marks.get("header_facetime_video_btn").expect("video btn mark");
        let a_btn = state.marks.get("header_facetime_audio_btn").expect("audio btn mark");
        let l_btn = state.marks.get("header_facetime_link_btn").expect("link btn mark");
        let s_btn = state.marks.get("header_search_btn").expect("search btn mark");
        assert!(v_btn.max.x < a_btn.min.x);
        assert!(a_btn.max.x < l_btn.min.x);
        assert!(l_btn.max.x < s_btn.min.x);

        // Active Audio call renders expanded card, then minimized top status pill
        backend.send(BackendCommand::StartFaceTimeCall {
            chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            kind: FaceTimeCallKind::Audio,
        });
        while let Some(ev) = backend.try_recv() {
            ft.apply_event(&ev, &mut ctx);
            state.apply_backend_event(ev);
        }
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.2, &[]);
        paint_facetime_ui(
            &mut ctx,
            &mut ft,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();
        assert!(state.marks.get("facetime_audio_card").is_some());
        assert!(state.marks.get("facetime_upgrade_video_btn").is_some());

        ft.minimized = true;
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.3, &[]);
        paint_facetime_ui(
            &mut ctx,
            &mut ft,
            &mut state,
            &backend,
            &mut textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();
        assert!(state.marks.get("facetime_minimized_pill").is_some());
    }

    #[test]
    fn in_chat_search_typing_jumps_immediately_to_current_query_not_stale_previous() {
        use rust_glass::input::Event;

        let (backend, mut state) = seeded_mock();
        state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
        // Seed two distinct searchable messages so we can prove typing jumps immediately to the
        // CURRENT query's newest match, never the previous frame's query.
        if let Some(msgs) = state.messages_by_chat.get_mut(MOCK_ALICE_CHAT)
            && let Some(template) = msgs.first().cloned()
        {
            let mut m1 = template.clone();
            m1.guid = "SEARCH-ALPHA-1".to_owned();
            m1.text = Some("Unique needle alpha first".to_owned());
            let mut m2 = template;
            m2.guid = "SEARCH-BETA-2".to_owned();
            m2.text = Some("Unique needle beta second".to_owned());
            msgs.push(m1);
            msgs.push(m2);
        }
        state.in_chat_search_query = Some(String::new());

        let mut header = HeaderState::new();
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let stage_rect = rect(324.0, 0.0, 856.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // Open search strip & request focus on the in-chat TextEdit.
        header.focus_in_chat_search_req = true;
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.016, &[]);
        paint_header_capsule(&mut ctx, &mut header, &mut state, &backend, &mut textures, &tok, &gl, stage_rect);
        ctx.end_frame();

        // Type "beta" in a single frame: matches AND scroll_to_guid_req MUST reflect "beta"
        // immediately on this exact frame (not stale empty previous query!).
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.10, &[Event::Text("beta".into())]);
        paint_header_capsule(&mut ctx, &mut header, &mut state, &backend, &mut textures, &tok, &gl, stage_rect);
        ctx.end_frame();

        assert_eq!(state.in_chat_search_query.as_deref(), Some("beta"));
        assert_eq!(header.in_chat_match_index, 0);
        assert_eq!(
            state.scroll_to_guid_req.as_deref(),
            Some("SEARCH-BETA-2"),
            "scroll_to_guid_req must jump immediately to the current query match"
        );

        // Replace query with "alpha" and type another character — must jump to SEARCH-ALPHA-1 immediately.
        state.in_chat_search_query = Some("alph".to_owned());
        state.scroll_to_guid_req = None;
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.15, &[Event::Text("a".into())]);
        paint_header_capsule(&mut ctx, &mut header, &mut state, &backend, &mut textures, &tok, &gl, stage_rect);
        ctx.end_frame();
        assert_eq!(state.in_chat_search_query.as_deref(), Some("alpha"));
        assert_eq!(state.scroll_to_guid_req.as_deref(), Some("SEARCH-ALPHA-1"));
    }

    #[test]
    fn group_info_media_grid_culls_offscreen_items_without_thrashing_texture_cache() {
        use messages_types::{DeliveryStatus, MessageItem, StoredAttachment};

        let (backend, mut state) = seeded_mock();
        state.selected_chat_id = Some(MOCK_GROUP_CHAT.to_owned());
        let photo_path = backend.alice_photo_path();
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "enclave-gi-cull-{}-{uniq}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // Populate 300 photo attachments where the newest 60 exist on disk as distinct paths,
        // proving visible tiles ARE decoded while off-screen tiles are strictly culled.
        let msgs = state.messages_by_chat.entry(MOCK_GROUP_CHAT.to_owned()).or_default();
        for i in 0..300usize {
            let local_path = if i >= 240 {
                let p = tmp_dir.join(format!("tile_{i}.png"));
                let _ = std::fs::hard_link(&photo_path, &p).or_else(|_| std::fs::copy(&photo_path, &p).map(|_| ()));
                p.to_string_lossy().into_owned()
            } else {
                format!("/nonexistent/media_grid_{i}.png")
            };
            msgs.push(MessageItem {
                guid: format!("MEDIA-STRESS-{i}"),
                chat_id: MOCK_GROUP_CHAT.to_owned(),
                sender: MOCK_ALICE_CHAT.to_owned(),
                is_from_me: false,
                text: None,
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(1_798_000_000_000_000_000 + i as u64 * 1_000_000_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: vec![StoredAttachment {
                    guid: format!("ATT-MEDIA-{i}"),
                    filename: Some(format!("img_{i}.png")),
                    mime_type: Some("image/png".to_owned()),
                    local_path: Some(local_path),
                    ..Default::default()
                }],
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            });
        }
        state.group_info_open = true;

        let mut sheet = GroupInfoState::new();
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        // Frame 0 syncs chat_id, then switch to Media tab and paint.
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.016, &[]);
        paint_group_info_sheet(&mut ctx, &mut sheet, &mut state, &backend, &mut textures, &tok, &gl, viewport);
        ctx.end_frame();
        sheet.active_tab = GroupInfoTab::Media;
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.032, &[]);
        paint_group_info_sheet(&mut ctx, &mut sheet, &mut state, &backend, &mut textures, &tok, &gl, viewport);
        ctx.end_frame();

        let st = textures.stats();
        let total = st.pending_jobs + st.entry_count;
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(
            (1..=24).contains(&total),
            "Media grid with 300 photos must decode visible rows while culling off-screen rows (got {} pending + {} cached)",
            st.pending_jobs,
            st.entry_count
        );
    }

    #[test]
    fn settings_contacts_tab_handles_2000_contacts_fast_and_culls_offscreen() {
        use messages_types::ContactEntry;

        let (backend, mut state) = seeded_mock();
        state.contacts.clear();
        for i in 0..2000usize {
            let uri = format!("mailto:user{i:04}@example.com");
            state.contacts.insert(
                uri.clone(),
                ContactEntry {
                    uri,
                    display_name: format!("Person {i:04}"),
                    nickname: (i == 1337).then(|| "NeedleNick".to_owned()),
                    avatar_path: Some(std::path::PathBuf::from(format!(
                        "/nonexistent/contact_avatar_{i}.png"
                    ))),
                    color_seed: (i % 7) as u8,
                },
            );
        }
        state.contacts_revision = state.contacts_revision.wrapping_add(1);
        state.settings_open = true;

        let mut settings = SettingsModalState::new();
        settings.active_tab = 1; // Contacts tab
        let mut textures = TextureCache::new(None);
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let mut ctx = Context::new();
        ctx.theme.dark = true;

        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.016, &[]);
        paint_settings_modal(&mut ctx, &mut settings, &mut state, &backend, &mut textures, &tok, &gl, viewport);
        ctx.end_frame();

        // Visible rows ARE requested while off-screen rows MUST be culled (not 2000 decodes!).
        let st_all = textures.stats();
        let all_requested = st_all.pending_jobs + st_all.entry_count;
        assert!(
            (1..=30).contains(&all_requested),
            "Contacts tab with 2000 entries must paint visible rows and cull off-screen rows (requested {all_requested} decodes)"
        );

        // Search by nickname must filter down to the single matching contact (user1337).
        let mut filtered_textures = TextureCache::new(None);
        settings.contact_search = "needlenick".to_owned();
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.032, &[]);
        paint_settings_modal(
            &mut ctx,
            &mut settings,
            &mut state,
            &backend,
            &mut filtered_textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();
        let st_match = filtered_textures.stats();
        assert_eq!(
            st_match.pending_jobs + st_match.entry_count,
            1,
            "nickname search 'needlenick' must match exactly 1 contact row"
        );

        // Non-matching query must yield 0 rows.
        let mut empty_textures = TextureCache::new(None);
        settings.contact_search = "no_such_contact_xyz".to_owned();
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.048, &[]);
        paint_settings_modal(
            &mut ctx,
            &mut settings,
            &mut state,
            &backend,
            &mut empty_textures,
            &tok,
            &gl,
            viewport,
        );
        ctx.end_frame();
        assert_eq!(
            empty_textures.stats().pending_jobs + empty_textures.stats().entry_count,
            0,
            "non-matching contact search must display 0 rows"
        );
    }

    #[test]
    fn zero_alloc_ascii_search_matches_lowercase_reference_on_utf8_and_emoji() {
        let cases = [
            ("Hello 🚀 World PQ3!", "pq3"),
            ("Hello 🚀 World PQ3!", "🚀"),
            ("日本語 AbCdEf テスト", "abcdef"),
            ("AAAAB", "aab"),
            ("short", "longerneedle"),
            ("exact", "EXACT"),
            ("Ümlaut Straße", "straße"),
            ("", ""),
            ("abc", ""),
        ];
        for (hay, needle) in cases {
            let expected = hay.to_ascii_lowercase().find(&needle.to_ascii_lowercase());
            let got = helpers::find_ascii_ignore_case(hay, needle);
            assert_eq!(got, expected, "mismatch for hay={hay:?} needle={needle:?}");
            assert_eq!(
                helpers::contains_ascii_ignore_case(hay, needle),
                expected.is_some()
            );
        }
    }

    #[test]
    fn setup_wizard_wipes_secrets_on_close_and_complete() {
        let (backend, mut state) = seeded_mock();
        let mut wizard = SetupWizardState::new();
        wizard.password = "super-secret-password".to_owned();
        wizard.two_fa_code = "123456".to_owned();

        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let viewport = rect(0.0, 0.0, 1180.0, 780.0);
        let mut ctx = Context::new();

        // Closing the wizard wipes secrets immediately.
        state.setup_wizard_open = false;
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.016, &[]);
        paint_setup_wizard(&mut ctx, &mut wizard, &mut state, &backend, &tok, &gl, viewport);
        ctx.end_frame();
        assert!(wizard.password.is_empty());
        assert!(wizard.two_fa_code.is_empty());

        // Reaching SetupStep::Complete also wipes secrets immediately.
        wizard.password = "another-secret".to_owned();
        wizard.two_fa_code = "654321".to_owned();
        state.setup_wizard_open = true;
        wizard.step_override = Some(SetupStep::Complete);
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.032, &[]);
        paint_setup_wizard(&mut ctx, &mut wizard, &mut state, &backend, &tok, &gl, viewport);
        ctx.end_frame();
        assert!(wizard.password.is_empty());
        assert!(wizard.two_fa_code.is_empty());

        // Advancing from AppleIdCredentials -> TwoFactorCode wipes password immediately while keeping 2FA input.
        wizard.password = "step2-password".to_owned();
        wizard.two_fa_code = "123".to_owned();
        wizard.step_override = Some(SetupStep::TwoFactorCode {
            email: "user@icloud.com".to_owned(),
            error: None,
        });
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.048, &[]);
        paint_setup_wizard(&mut ctx, &mut wizard, &mut state, &backend, &tok, &gl, viewport);
        ctx.end_frame();
        assert!(wizard.password.is_empty());
        assert_eq!(wizard.two_fa_code, "123");

        // Advancing to SelectHandleAndRegister wipes 2FA code as well.
        wizard.step_override = Some(SetupStep::SelectHandleAndRegister {
            candidate_handles: vec!["mailto:user@icloud.com".to_owned()],
            error: None,
        });
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.064, &[]);
        paint_setup_wizard(&mut ctx, &mut wizard, &mut state, &backend, &tok, &gl, viewport);
        ctx.end_frame();
        assert!(wizard.password.is_empty());
        assert!(wizard.two_fa_code.is_empty());
    }

    #[test]
    fn setup_wizard_step4_activate_button_never_clips_with_many_handles() {
        let (backend, mut state) = seeded_mock();
        let mut wizard = SetupWizardState::new();
        let tok = tokens(true);
        let gl = glass_presets(true, QualityPreset::Balanced, 0.35);
        let mut ctx = Context::new();
        state.setup_wizard_open = true;

        let handle_counts = [1usize, 3, 5, 10];
        let viewports = [
            (vec2(1180.0, 780.0), 2.0_f32),
            (vec2(960.0, 600.0), 2.0_f32),
            (vec2(800.0, 500.0), 1.0_f32),
        ];
        let errors = [
            None,
            Some("IDS registration failed: temporary network timeout, please retry".to_owned()),
        ];

        let mut frame = 1u32;
        for &count in &handle_counts {
            let handles: Vec<String> = (0..count)
                .map(|i| {
                    if i % 2 == 0 {
                        format!("tel:+141555501{:02}", i)
                    } else {
                        format!("mailto:handle{}@icloud.com", i)
                    }
                })
                .collect();
            for &(vp_size, ppp) in &viewports {
                let viewport = rect(0.0, 0.0, vp_size.x, vp_size.y);
                for err in &errors {
                    wizard.step_override = Some(SetupStep::SelectHandleAndRegister {
                        candidate_handles: handles.clone(),
                        error: err.clone(),
                    });
                    state.marks.0.clear();
                    ctx.begin_frame(vp_size, ppp, frame as f64 * 0.016, &[]);
                    paint_setup_wizard(
                        &mut ctx,
                        &mut wizard,
                        &mut state,
                        &backend,
                        &tok,
                        &gl,
                        viewport,
                    );
                    ctx.end_frame();
                    frame += 1;

                    let card = state
                        .marks
                        .get("setup_wizard_card")
                        .expect("setup_wizard_card mark missing");
                    let btn = state
                        .marks
                        .get("setup_wizard_activate_btn")
                        .expect("setup_wizard_activate_btn mark missing");

                    assert!(
                        btn.height() >= 28.0,
                        "Activate button too short ({:?}) for count={count}, vp={vp_size:?}, err={}",
                        btn,
                        err.is_some()
                    );
                    assert!(
                        btn.min.y >= card.min.y + 12.0 && btn.max.y <= card.max.y - 8.0,
                        "Activate button {:?} clipped outside card {:?} for count={count}, vp={vp_size:?}, err={}",
                        btn,
                        card,
                        err.is_some()
                    );
                    assert!(
                        btn.min.x >= card.min.x + 12.0 && btn.max.x <= card.max.x - 12.0,
                        "Activate button {:?} horizontally outside card {:?}",
                        btn,
                        card
                    );
                }
            }
        }
    }

    #[test]
    fn header_identity_centers_on_wide_tahoe_never_overlaps_on_compact_and_docks_in_native_flat() {
        use messages_theme::{VisualStyle, glass_presets_for, tokens_for};

        let (backend, mut state) = seeded_mock();
        let mut ctx = Context::new();
        let mut header = HeaderState::new();
        let mut textures = TextureCache::new(None);

        // 1. Wide Tahoe Glass stage (860pt wide): centered identity strictly clear of FaceTime pill.
        let tok_tahoe = tokens_for(false, VisualStyle::TahoeGlass);
        let gl_tahoe = glass_presets_for(false, QualityPreset::Balanced, 0.2, VisualStyle::TahoeGlass);
        let wide_stage = rect(312.0, 0.0, 868.0, 780.0);
        header.compact_show_back = false;
        state.marks.0.clear();
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.016, &[]);
        let wide_cap = paint_header_capsule(
            &mut ctx,
            &mut header,
            &mut state,
            &backend,
            &mut textures,
            &tok_tahoe,
            &gl_tahoe,
            wide_stage,
        );
        ctx.end_frame();
        assert!(wide_cap.min.x > wide_stage.min.x + 4.0, "Tahoe header must float inset");
        let id_wide = state.marks.get("header_identity_btn").expect("header_identity_btn");
        let ft_wide = state.marks.get("header_facetime_video_btn").expect("ft video btn");
        assert!(
            id_wide.max.x <= ft_wide.min.x - 4.0,
            "wide header identity {id_wide:?} must not overlap FaceTime buttons {ft_wide:?}"
        );
        assert!(
            (id_wide.center().x - wide_cap.center().x).abs() < 28.0,
            "wide Tahoe header identity should sit centered around capsule center (id={id_wide:?}, cap={wide_cap:?})"
        );

        // 2. Compact 520pt & 640pt viewports with back button: zero overlap with FaceTime controls.
        for width in [640.0_f32, 520.0_f32] {
            let compact_stage = rect(0.0, 0.0, width, 680.0);
            header.compact_show_back = true;
            state.marks.0.clear();
            ctx.begin_frame(vec2(width, 680.0), 2.0, 0.032, &[]);
            paint_header_capsule(
                &mut ctx,
                &mut header,
                &mut state,
                &backend,
                &mut textures,
                &tok_tahoe,
                &gl_tahoe,
                compact_stage,
            );
            ctx.end_frame();
            let id_c = state.marks.get("header_identity_btn").expect("compact identity");
            let ft_c = state.marks.get("header_facetime_video_btn").expect("compact ft video");
            assert!(
                id_c.max.x <= ft_c.min.x - 2.0,
                "compact width={width} identity {id_c:?} overlapped FaceTime {ft_c:?}"
            );
            assert!(id_c.width() >= 60.0, "compact width={width} identity too narrow: {id_c:?}");
        }

        // 3. NativeFlat mode: header docks flush edge-to-edge at stage top with zero floating inset.
        let tok_flat = tokens_for(false, VisualStyle::NativeFlat);
        let gl_flat = glass_presets_for(false, QualityPreset::Balanced, 0.2, VisualStyle::NativeFlat);
        let flat_stage = rect(296.0, 0.0, 884.0, 780.0);
        header.compact_show_back = false;
        state.marks.0.clear();
        ctx.begin_frame(vec2(1180.0, 780.0), 2.0, 0.048, &[]);
        let flat_cap = paint_header_capsule(
            &mut ctx,
            &mut header,
            &mut state,
            &backend,
            &mut textures,
            &tok_flat,
            &gl_flat,
            flat_stage,
        );
        ctx.end_frame();
        assert!((flat_cap.min.x - flat_stage.min.x).abs() < 0.1);
        assert!((flat_cap.min.y - flat_stage.min.y).abs() < 0.1);
        assert!((flat_cap.width() - flat_stage.width()).abs() < 0.1);
    }

    #[test]
    fn settings_visual_style_switcher_toggles_between_tahoe_glass_and_native_flat() {
        use messages_theme::{VisualStyle, glass_presets_for, tokens_for};
        use rust_glass::input::Event;

        let (backend, mut state) = seeded_mock();
        state.settings_open = true;
        let mut settings = SettingsModalState::new();
        assert_eq!(settings.visual_style, VisualStyle::TahoeGlass);

        let mut ctx = Context::new();
        let mut textures = TextureCache::new(None);
        let vp = rect(0.0, 0.0, 1180.0, 780.0);

        let mut t = 0.016;
        for _ in 0..4 {
            let tok = tokens_for(false, settings.visual_style);
            let gl = glass_presets_for(false, QualityPreset::Balanced, 0.2, settings.visual_style);
            state.marks.0.clear();
            ctx.begin_frame(vp.size(), 2.0, t, &[]);
            paint_settings_modal(&mut ctx, &mut settings, &mut state, &backend, &mut textures, &tok, &gl, vp);
            ctx.end_frame();
            t += 0.016;
        }

        let flat_btn = state
            .marks
            .get("settings_style_flat")
            .expect("settings_style_flat mark must exist");
        for evs in [
            vec![Event::PointerMoved(flat_btn.center())],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
        ] {
            t += 0.016;
            let tok = tokens_for(false, settings.visual_style);
            let gl = glass_presets_for(false, QualityPreset::Balanced, 0.2, settings.visual_style);
            ctx.begin_frame(vp.size(), 2.0, t, &evs);
            paint_settings_modal(&mut ctx, &mut settings, &mut state, &backend, &mut textures, &tok, &gl, vp);
            ctx.end_frame();
        }
        assert_eq!(settings.visual_style, VisualStyle::NativeFlat);

        // Render settled frames in NativeFlat and verify zero idle repaint leakage.
        for _ in 0..8 {
            t += 0.05;
            let tok = tokens_for(false, settings.visual_style);
            let gl = glass_presets_for(false, QualityPreset::Balanced, 0.2, settings.visual_style);
            ctx.begin_frame(vp.size(), 2.0, t, &[]);
            paint_settings_modal(&mut ctx, &mut settings, &mut state, &backend, &mut textures, &tok, &gl, vp);
            ctx.end_frame();
        }
        assert!(!ctx.wants_repaint(), "NativeFlat settings modal must settle to zero idle repaints");

        // Switch back to Tahoe Glass.
        let tahoe_btn = state
            .marks
            .get("settings_style_tahoe")
            .expect("settings_style_tahoe mark must exist");
        for evs in [
            vec![Event::PointerMoved(tahoe_btn.center())],
            vec![Event::PointerDown],
            vec![Event::PointerUp],
        ] {
            t += 0.016;
            let tok = tokens_for(false, settings.visual_style);
            let gl = glass_presets_for(false, QualityPreset::Balanced, 0.2, settings.visual_style);
            ctx.begin_frame(vp.size(), 2.0, t, &evs);
            paint_settings_modal(&mut ctx, &mut settings, &mut state, &backend, &mut textures, &tok, &gl, vp);
            ctx.end_frame();
        }
        assert_eq!(settings.visual_style, VisualStyle::TahoeGlass);
    }
}
