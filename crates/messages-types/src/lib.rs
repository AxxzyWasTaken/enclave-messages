//! Frozen shared type contracts and deterministic [`MockBackend`] for Aurora Messages.

pub mod mock;
pub mod protocol;
pub mod state;
pub mod theme;

pub use imsg::balloons::ParsedBalloon;
pub use imsg::message_ops::{MessageEffect, Reaction, RichTextRun, TextEffect};
pub use imsg::store::{StoredAttachment, StoredCapabilities, StoredEdit, StoredPeerDevice};

pub use mock::{
    MOCK_ALICE_CHAT, MOCK_ELENA_CHAT, MOCK_GROUP_CHAT, MOCK_JORDAN_CHAT, MOCK_MAYA_CHAT,
    MOCK_SAM_CHAT, MOCK_SELF_HANDLE, MockBackend,
};
pub use protocol::{
    BackendCommand, BackendEvent, BackendHandle, ConnectionState, EscrowDeviceSummary,
    OutgoingAttachment, ReachabilityState, ReceiptKind, SendMessageReq, SetupStep,
};
pub use state::{
    ActiveReaction, ChatSummary, ClusterPos, ContactEntry, DeliveryStatus, DoctorReport,
    DraftState, EncryptionTier, Marks, MessageItem, NEW_CHAT_DRAFT_KEY, TimelineRow, UiState,
    normalize_handle, pretty_handle, preview_for_message,
};
pub use theme::{AppearanceMode, GlassPresets, QualityPreset, ThemeTokens};

#[cfg(test)]
mod tests {
    use super::*;

    fn drain_events(backend: &MockBackend, state: &mut UiState) -> Vec<BackendEvent> {
        let mut drained = Vec::new();
        while let Some(ev) = backend.try_recv() {
            state.apply_backend_event(ev.clone());
            drained.push(ev);
        }
        drained
    }

    #[test]
    fn mock_backend_initial_snapshot_covers_qa_matrix() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        let events = drain_events(&backend, &mut state);
        assert!(events.len() >= 2, "expected initial snapshot + typing event");
        assert_eq!(state.chats.len(), 6);
        assert_eq!(state.selected_chat_id.as_deref(), Some(MOCK_ALICE_CHAT));

        let alice_msgs = state.active_messages();
        assert!(alice_msgs.len() >= 10);
        assert!(alice_msgs.iter().any(|m| m.reply_to_guid.is_some()));
        assert!(alice_msgs.iter().any(|m| m.edits.len() == 2));
        assert!(alice_msgs.iter().any(|m| m.unsent));
        assert!(alice_msgs.iter().any(|m| m.text.as_deref() == Some("🔥")));
        assert!(alice_msgs.iter().any(|m| !m.active_reactions.is_empty()));

        // Verify procedural PNG exists and has valid PNG header
        let photo_path = backend.alice_photo_path();
        let bytes = std::fs::read(&photo_path).expect("procedural PNG must exist");
        assert_eq!(&bytes[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

        // Load Aurora Kernel Team group history
        backend.request_chat_history(MOCK_GROUP_CHAT);
        drain_events(&backend, &mut state);
        let grp_msgs = state
            .messages_by_chat
            .get(MOCK_GROUP_CHAT)
            .expect("group messages loaded");
        assert!(grp_msgs.iter().any(|m| m.is_audio_message && m.audio_peaks.as_ref().is_some_and(|p| p.len() == 36)));
        assert!(grp_msgs.iter().any(|m| matches!(m.balloon, Some(ParsedBalloon::UrlPreview(_)))));
        assert!(grp_msgs.iter().any(|m| matches!(m.balloon, Some(ParsedBalloon::Poll(_)))));
        assert!(grp_msgs.iter().any(|m| m.attachments.iter().any(|a| a.mime_type.as_deref() == Some("application/pdf"))));
        assert!(state.active_typers.get(MOCK_GROUP_CHAT).is_some_and(|t| !t.is_empty()));
    }

    #[test]
    fn mock_backend_interactive_commands_work() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain_events(&backend, &mut state);

        // SendMessage
        backend.send(BackendCommand::SendMessage(SendMessageReq {
            client_temp_guid: "TEMP-1".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            group_id: None,
            group_name: None,
            text: "Hello from unit test".to_owned(),
            subject: None,
            reply_to_guid: None,
            reply_to_part: None,
            effect: None,
            rich_runs: Vec::new(),
            attachments: Vec::new(),
            url_preview: None,
        }));
        drain_events(&backend, &mut state);
        let sent_guid = state
            .active_messages()
            .last()
            .expect("new message present")
            .guid
            .clone();
        assert!(sent_guid.starts_with("MOCK-WIRE-"));

        // EditMessage
        backend.send(BackendCommand::EditMessage {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            target_guid: sent_guid.clone(),
            part_index: 0,
            new_text: "Edited from unit test".to_owned(),
        });
        drain_events(&backend, &mut state);
        let edited = state.message_by_guid(MOCK_ALICE_CHAT, &sent_guid).unwrap();
        assert_eq!(edited.text.as_deref(), Some("Edited from unit test"));
        assert_eq!(edited.edits.len(), 1);

        // SendReaction
        backend.send(BackendCommand::SendReaction {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            group_id: None,
            target_guid: sent_guid.clone(),
            target_part: 0,
            target_text: "Edited from unit test".to_owned(),
            reaction: Reaction::Heart,
            enable: true,
        });
        drain_events(&backend, &mut state);
        assert!(
            state
                .message_by_guid(MOCK_ALICE_CHAT, &sent_guid)
                .unwrap()
                .active_reactions
                .iter()
                .any(|r| r.is_from_me && r.reaction == Reaction::Heart)
        );

        // UnsendMessage
        backend.send(BackendCommand::UnsendMessage {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            target_guid: sent_guid.clone(),
        });
        drain_events(&backend, &mut state);
        assert!(state.message_by_guid(MOCK_ALICE_CHAT, &sent_guid).unwrap().unsent);

        // QueryHandle (PQ3 vs Unregistered)
        backend.send(BackendCommand::QueryHandle {
            uri: "mailto:alice@example.com".to_owned(),
        });
        backend.send(BackendCommand::QueryHandle {
            uri: "tel:+14085550199".to_owned(),
        });
        backend.send(BackendCommand::QueryHandle {
            uri: "mailto:legacy@example.org".to_owned(),
        });
        drain_events(&backend, &mut state);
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

        // Group rename & CloudKit sync & Doctor
        backend.send(BackendCommand::RenameGroup {
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            recipients: vec![],
            group_id: MOCK_GROUP_CHAT.to_owned(),
            new_name: "Aurora GPU & Kernel".to_owned(),
        });
        backend.send(BackendCommand::TriggerCloudKitSync);
        backend.send(BackendCommand::RunDoctorCheck {
            verify_live_ids: true,
        });
        drain_events(&backend, &mut state);
        assert_eq!(
            state
                .chats
                .iter()
                .find(|c| c.id == MOCK_GROUP_CHAT)
                .unwrap()
                .display_title,
            "Aurora GPU & Kernel"
        );
        assert_eq!(state.cloudkit_sync_status.0, 42);
        assert_eq!(state.doctor.live_ids_verified, Some(true));
        assert!(state.auto_sync_icloud);

        // Safe read-only escrow device enumeration & PCS recovery flow in MockBackend
        backend.send(BackendCommand::ListEscrowDevices);
        drain_events(&backend, &mut state);
        assert_eq!(state.escrow_devices.len(), 2);
        assert_eq!(
            state.escrow_devices[0].device_name.as_deref(),
            Some("iPhone 16 Pro")
        );

        state.doctor.pcs_messages3_present = false;
        backend.send(BackendCommand::RecoverPcsAndSync {
            record_id: Some(state.escrow_devices[0].record_id.clone()),
            secret: "123456".to_owned(),
            is_recovery_key: false,
            apple_id_password: None,
            twofa_code: None,
        });
        drain_events(&backend, &mut state);
        assert!(state.doctor.pcs_messages3_present);
        assert!(matches!(state.pcs_recovery_result, Some((true, _))));
    }

    #[test]
    fn ui_state_helpers_display_names_pins_and_drafts() {
        let mut state = UiState::new();
        state.contacts.insert(
            "mailto:alice@example.com".to_owned(),
            ContactEntry {
                uri: "mailto:alice@example.com".to_owned(),
                display_name: "Alice Chen".to_owned(),
                nickname: None,
                avatar_path: None,
                color_seed: 1,
            },
        );
        assert_eq!(state.display_name_for("mailto:alice@example.com"), "Alice Chen");
        assert_eq!(state.display_name_for("alice@example.com"), "Alice Chen");
        assert_eq!(state.display_name_for("tel:+14085550199"), "+1 (408) 555-0199");
        assert_eq!(normalize_handle("(408) 555-0199"), "tel:+14085550199");
        assert_eq!(normalize_handle("Alice@Example.com"), "mailto:alice@example.com");

        state.selected_chat_id = Some(MOCK_ALICE_CHAT.to_owned());
        state.active_draft_mut().text = "Testing draft".to_owned();
        assert_eq!(state.active_draft().unwrap().text, "Testing draft");

        state.toggle_pin(MOCK_ALICE_CHAT);
        assert!(state.is_pinned(MOCK_ALICE_CHAT));
        state.toggle_pin(MOCK_ALICE_CHAT);
        assert!(!state.is_pinned(MOCK_ALICE_CHAT));
    }
}
