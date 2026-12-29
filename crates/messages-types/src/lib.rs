//! Frozen shared type contracts and deterministic [`MockBackend`] for Enclave.

pub mod clipboard;
pub mod facetime;
pub mod mock;
pub mod protocol;
pub mod state;
pub mod theme;

pub use imsg::balloons::ParsedBalloon;
pub use imsg::message_ops::{MessageEffect, Reaction, RichTextRun, TextEffect};
pub use imsg::store::{StoredAttachment, StoredCapabilities, StoredEdit, StoredPeerDevice};

pub use clipboard::{
    CLIPBOARD_PASTE_TIMEOUT, MAX_CLIPBOARD_TEXT_BYTES, copy_text_to_system_clipboard,
    normalize_pasted_text, read_bounded_stdout_with_timeout, read_system_clipboard_text,
    run_copy_command, run_paste_command,
};
pub use facetime::{
    FaceTimeCallDirection, FaceTimeCallInfo, FaceTimeCallKind, FaceTimeCallPhase,
    FaceTimeVideoFrame,
};
pub use mock::{
    MOCK_ALICE_CHAT, MOCK_ELENA_CHAT, MOCK_GROUP_CHAT, MOCK_JORDAN_CHAT, MOCK_MAYA_CHAT,
    MOCK_SAM_CHAT, MOCK_SELF_HANDLE, MockBackend,
};
pub use protocol::{
    ATTACHMENT_PROGRESS_EVICTED, BackendCommand, BackendEvent, BackendHandle, ConnectionState,
    EscrowDeviceSummary, OutgoingAttachment, ReachabilityState, ReceiptKind, SendMessageReq,
    ServiceType, SetupStep, SmsForwardingStatus,
};
pub use state::{
    ActiveReaction, ChatSummary, ClusterPos, ContactEntry, DeliveryStatus, DoctorReport,
    DraftState, EncryptionTier, Marks, MessageItem, NEW_CHAT_DRAFT_KEY, TimelineRow, UiState,
    extract_core_guid, normalize_handle, pretty_handle, preview_for_message,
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

        // Load Silicon Linux Team group history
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
            new_name: "Silicon GPU & Kernel".to_owned(),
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
            "Silicon GPU & Kernel"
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

    #[test]
    fn extract_core_guid_and_message_lookup_handle_apple_prefixes() {
        let uuid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";
        assert_eq!(extract_core_guid(&format!("r:0:0:39:{uuid}")), uuid);
        assert_eq!(extract_core_guid(&format!("p:0/{uuid}")), uuid);
        assert_eq!(extract_core_guid(&format!("bp:{uuid}")), uuid);
        assert_eq!(extract_core_guid(uuid), uuid);
        assert_eq!(extract_core_guid("  MSG-ALICE-02  "), "MSG-ALICE-02");

        let mut state = UiState::new();
        state.messages_by_chat.insert(
            MOCK_ALICE_CHAT.to_owned(),
            vec![MessageItem {
                guid: uuid.to_owned(),
                chat_id: MOCK_ALICE_CHAT.to_owned(),
                sender: MOCK_ALICE_CHAT.to_owned(),
                is_from_me: false,
                text: Some("Parent message".to_owned()),
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(1_000),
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
            }],
        );
        assert!(
            state
                .message_by_guid(MOCK_ALICE_CHAT, &format!("r:0:0:39:{}", uuid.to_ascii_lowercase()))
                .is_some()
        );
        assert!(
            state
                .message_by_guid(MOCK_ALICE_CHAT, &format!("p:0/{uuid}"))
                .is_some()
        );
        assert!(
            state
                .message_by_guid(MOCK_ALICE_CHAT, &format!("bp:{uuid}"))
                .is_some()
        );
        assert!(state.message_by_guid(MOCK_ALICE_CHAT, uuid).is_some());
    }

    #[test]
    fn attachment_progress_and_ready_update_downloading_state() {
        let mut state = UiState::new();
        state.auto_download_requested.insert("ATT-VID-1".to_owned());
        state.messages_by_chat.insert(
            MOCK_ALICE_CHAT.to_owned(),
            vec![MessageItem {
                guid: "MSG-VID-1".to_owned(),
                chat_id: MOCK_ALICE_CHAT.to_owned(),
                sender: MOCK_ALICE_CHAT.to_owned(),
                is_from_me: false,
                text: None,
                subject: None,
                rich_runs: Vec::new(),
                timestamp_ns: Some(2_000),
                verified_pq3: true,
                reply_to_guid: None,
                effect: None,
                is_audio_message: false,
                audio_peaks: None,
                attachments: vec![StoredAttachment {
                    guid: "ATT-VID-1".to_owned(),
                    filename: Some("clip.mov".to_owned()),
                    mime_type: Some("video/quicktime".to_owned()),
                    size: Some(134_000_000),
                    ..Default::default()
                }],
                balloon: None,
                link_preview_image_path: None,
                active_reactions: Vec::new(),
                edits: Vec::new(),
                unsent: false,
                delivery: DeliveryStatus::Delivered,
                read_by: Vec::new(),
            }],
        );

        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-VID-1".to_owned(),
            attachment_guid: "ATT-VID-1".to_owned(),
            fraction: 0.35,
        });
        assert_eq!(state.downloading_attachments.get("ATT-VID-1"), Some(&0.35));

        // Failure sentinel (-1.0) clears progress without clearing auto_download_requested
        // (preventing visible cards from entering an infinite retry/toast loop).
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-VID-1".to_owned(),
            attachment_guid: "ATT-VID-1".to_owned(),
            fraction: -1.0,
        });
        assert!(!state.downloading_attachments.contains_key("ATT-VID-1"));
        assert!(state.auto_download_requested.contains("ATT-VID-1"));

        // Queue eviction sentinel (-2.0) clears both progress and auto_download_requested.
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-VID-1".to_owned(),
            attachment_guid: "ATT-VID-1".to_owned(),
            fraction: ATTACHMENT_PROGRESS_EVICTED,
        });
        assert!(!state.downloading_attachments.contains_key("ATT-VID-1"));
        assert!(!state.auto_download_requested.contains("ATT-VID-1"));
        state.auto_download_requested.insert("ATT-VID-1".to_owned());

        // Re-start and finish via AttachmentReady.
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-VID-1".to_owned(),
            attachment_guid: "ATT-VID-1".to_owned(),
            fraction: 0.5,
        });
        state.apply_backend_event(BackendEvent::AttachmentReady {
            msg_guid: "MSG-VID-1".to_owned(),
            attachment_guid: "ATT-VID-1".to_owned(),
            local_path: std::path::PathBuf::from("/tmp/clip.mov"),
        });
        assert!(!state.downloading_attachments.contains_key("ATT-VID-1"));
        assert!(!state.auto_download_requested.contains("ATT-VID-1"));
        assert_eq!(
            state.messages_by_chat[MOCK_ALICE_CHAT][0].attachments[0]
                .local_path
                .as_deref(),
            Some("/tmp/clip.mov")
        );
    }

    #[test]
    fn preview_for_message_strips_object_replacement_char() {
        let msg = MessageItem {
            guid: "MSG-OBJ-1".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("\u{FFFC}".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(3_000),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: vec![StoredAttachment {
                guid: "ATT-IMG-1".to_owned(),
                filename: Some("photo.jpg".to_owned()),
                mime_type: Some("image/jpeg".to_owned()),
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
        assert_eq!(preview_for_message(&msg), "Photo");
    }

    #[test]
    fn mock_backend_voice_message_and_played_receipt_idempotency() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain_events(&backend, &mut state);

        let peaks: Vec<f32> = (0..36).map(|i| 0.2 + (i as f32 / 36.0) * 0.7).collect();
        backend.send(BackendCommand::SendVoiceMessage {
            client_temp_guid: "TEMP-VOICE-1".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            group_id: None,
            group_name: None,
            caf_bytes: b"caff\x00\x01\x00\x00mock-opus-caf".to_vec(),
            duration_secs: 4.2,
            waveform_peaks: peaks.clone(),
            reply_to_guid: Some("MSG-ALICE-02".to_owned()),
        });
        drain_events(&backend, &mut state);

        let sent = state
            .active_messages()
            .last()
            .expect("outgoing voice message present");
        assert!(sent.guid.starts_with("MOCK-WIRE-"));
        assert!(sent.is_audio_message);
        assert_eq!(sent.reply_to_guid.as_deref(), Some("MSG-ALICE-02"));
        assert_eq!(sent.audio_peaks.as_ref().map(Vec::len), Some(36));
        assert_eq!(sent.text.as_deref(), Some("0:04"));
        assert_eq!(preview_for_message(sent), "Audio Message");
        assert_eq!(sent.attachments.len(), 1);
        assert_eq!(sent.attachments[0].mime_type.as_deref(), Some("audio/x-caf"));
        let local_path = sent.attachments[0]
            .local_path
            .as_deref()
            .expect("mock voice message should cache local .caf");
        assert!(std::path::Path::new(local_path).exists());
        let outgoing_voice_guid = sent.guid.clone();

        // Load group chat containing incoming audio message MSG-GRP-AUDIO.
        backend.request_chat_history(MOCK_GROUP_CHAT);
        drain_events(&backend, &mut state);

        // Sending Played receipt for incoming audio message succeeds once and marks Played.
        backend.send(BackendCommand::SendPlayedReceipt {
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            recipients: vec![MOCK_JORDAN_CHAT.to_owned()],
            guid: "MSG-GRP-AUDIO".to_owned(),
        });
        drain_events(&backend, &mut state);
        assert_eq!(backend.played_receipts_sent().len(), 1);
        let audio_msg = state
            .message_by_guid(MOCK_GROUP_CHAT, "MSG-GRP-AUDIO")
            .expect("incoming audio message present");
        assert!(matches!(audio_msg.delivery, DeliveryStatus::Played { .. }));

        // Second Played receipt for same GUID is idempotent (ignored).
        backend.send(BackendCommand::SendPlayedReceipt {
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            recipients: vec![MOCK_JORDAN_CHAT.to_owned()],
            guid: "MSG-GRP-AUDIO".to_owned(),
        });
        drain_events(&backend, &mut state);
        assert_eq!(backend.played_receipts_sent().len(), 1);

        // Played receipt for our own outgoing voice message is ignored.
        backend.send(BackendCommand::SendPlayedReceipt {
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            guid: outgoing_voice_guid,
        });
        drain_events(&backend, &mut state);
        assert_eq!(backend.played_receipts_sent().len(), 1);
    }

    #[test]
    fn mock_backend_facetime_audio_video_and_incoming_lifecycle() {
        let backend = MockBackend::with_base_unix_s(1_798_062_120);
        let mut state = UiState::new();
        drain_events(&backend, &mut state);

        // 1. Outgoing FaceTime Audio call: Ringing -> Connecting -> Active
        backend.send(BackendCommand::StartFaceTimeCall {
            chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
            recipients: vec![MOCK_ALICE_CHAT.to_owned()],
            kind: FaceTimeCallKind::Audio,
        });
        let events = drain_events(&backend, &mut state);
        let phases: Vec<FaceTimeCallPhase> = events
            .iter()
            .filter_map(|e| match e {
                BackendEvent::FaceTimeCallUpdated(info) => Some(info.phase),
                _ => None,
            })
            .collect();
        assert_eq!(
            phases,
            vec![
                FaceTimeCallPhase::Ringing,
                FaceTimeCallPhase::Connecting,
                FaceTimeCallPhase::Active,
            ]
        );
        let call = state
            .active_facetime_call
            .clone()
            .expect("active audio call set");
        assert_eq!(call.kind, FaceTimeCallKind::Audio);
        assert_eq!(call.direction, FaceTimeCallDirection::Outgoing);
        assert!(!call.is_muted);
        assert!(!call.is_camera_on);
        assert!(call.started_at_unix.is_some());

        // 2. Toggle Mute on & off
        backend.send(BackendCommand::ToggleFaceTimeMute {
            call_uuid: call.call_uuid.clone(),
        });
        drain_events(&backend, &mut state);
        assert!(state.active_facetime_call.as_ref().unwrap().is_muted);

        // 3. Upgrade Audio -> Video produces synthetic remote & local RGBA frames
        backend.send(BackendCommand::UpgradeFaceTimeToVideo {
            call_uuid: call.call_uuid.clone(),
        });
        let upgrade_events = drain_events(&backend, &mut state);
        assert!(upgrade_events.iter().any(|e| matches!(
            e,
            BackendEvent::FaceTimeRemoteVideoFrame { frame, .. } if frame.is_valid()
        )));
        assert!(upgrade_events.iter().any(|e| matches!(
            e,
            BackendEvent::FaceTimeLocalVideoFrame { frame, .. } if frame.is_valid()
        )));
        let upgraded = state.active_facetime_call.as_ref().unwrap();
        assert_eq!(upgraded.kind, FaceTimeCallKind::Video);
        assert!(upgraded.is_camera_on);
        assert!(upgraded.is_remote_video_active);

        // 4. Toggle Camera off then back on
        backend.send(BackendCommand::ToggleFaceTimeCamera {
            call_uuid: call.call_uuid.clone(),
        });
        drain_events(&backend, &mut state);
        assert!(!state.active_facetime_call.as_ref().unwrap().is_camera_on);

        backend.send(BackendCommand::ToggleFaceTimeCamera {
            call_uuid: call.call_uuid.clone(),
        });
        let cam_on_events = drain_events(&backend, &mut state);
        assert!(state.active_facetime_call.as_ref().unwrap().is_camera_on);
        assert!(cam_on_events
            .iter()
            .any(|e| matches!(e, BackendEvent::FaceTimeLocalVideoFrame { .. })));

        // 5. Create FaceTime Link
        backend.send(BackendCommand::CreateFaceTimeLink {
            chat_id: Some(MOCK_ALICE_CHAT.to_owned()),
            title: Some("Alice Chen".to_owned()),
        });
        drain_events(&backend, &mut state);
        let (link_url, _) = state
            .last_facetime_link
            .as_ref()
            .expect("FaceTime link created");
        assert!(link_url.starts_with("https://facetime.apple.com/join#"));
        assert_eq!(
            state.active_facetime_call.as_ref().unwrap().link_url.as_deref(),
            Some(link_url.as_str())
        );

        // 6. Clean hangup
        backend.send(BackendCommand::EndFaceTimeCall {
            call_uuid: call.call_uuid.clone(),
        });
        drain_events(&backend, &mut state);
        assert!(state.active_facetime_call.is_none());

        // 7. Incoming Video call -> Decline
        let inc1 = backend.simulate_incoming_facetime_call(
            Some(MOCK_MAYA_CHAT),
            MOCK_MAYA_CHAT,
            FaceTimeCallKind::Video,
        );
        drain_events(&backend, &mut state);
        assert_eq!(
            state.incoming_facetime_call.as_ref().map(|c| c.call_uuid.as_str()),
            Some(inc1.as_str())
        );
        backend.send(BackendCommand::DeclineFaceTimeCall { call_uuid: inc1 });
        drain_events(&backend, &mut state);
        assert!(state.incoming_facetime_call.is_none());
        assert!(state.active_facetime_call.is_none());

        // 8. Incoming Video call -> Accept with Audio only -> End
        let inc2 = backend.simulate_incoming_facetime_call(
            Some(MOCK_ALICE_CHAT),
            MOCK_ALICE_CHAT,
            FaceTimeCallKind::Video,
        );
        drain_events(&backend, &mut state);
        backend.send(BackendCommand::AcceptFaceTimeCall {
            call_uuid: inc2.clone(),
            with_video: false,
        });
        drain_events(&backend, &mut state);
        assert!(state.incoming_facetime_call.is_none());
        let accepted = state
            .active_facetime_call
            .as_ref()
            .expect("accepted call active");
        assert_eq!(accepted.call_uuid, inc2);
        assert_eq!(accepted.kind, FaceTimeCallKind::Audio);
        assert_eq!(accepted.phase, FaceTimeCallPhase::Active);
        assert!(!accepted.is_camera_on);

        backend.send(BackendCommand::EndFaceTimeCall { call_uuid: inc2 });
        drain_events(&backend, &mut state);
        assert!(state.active_facetime_call.is_none());

        // Format duration helper checks
        assert_eq!(FaceTimeCallInfo::format_duration(0), "00:00");
        assert_eq!(FaceTimeCallInfo::format_duration(65), "01:05");
        assert_eq!(FaceTimeCallInfo::format_duration(3661), "1:01:01");
    }

    #[test]
    fn contact_index_matches_linear_lookup_for_hits_misses_and_ambiguous_suffixes() {
        let mut state = UiState::new();
        let mut map = std::collections::HashMap::new();
        map.insert(
            "mailto:Alice@Example.COM".to_owned(),
            ContactEntry {
                uri: "mailto:Alice@Example.COM".to_owned(),
                display_name: "Alice".to_owned(),
                nickname: None,
                avatar_path: None,
                color_seed: 1,
            },
        );
        map.insert(
            "tel:+14155550100".to_owned(),
            ContactEntry {
                uri: "tel:+14155550100".to_owned(),
                display_name: "Bob".to_owned(),
                nickname: Some("Bobby".to_owned()),
                avatar_path: None,
                color_seed: 2,
            },
        );
        // Two different country codes sharing the exact same last 10 digits -> ambiguous suffix.
        map.insert(
            "tel:+12125559999".to_owned(),
            ContactEntry {
                uri: "tel:+12125559999".to_owned(),
                display_name: "US Dup".to_owned(),
                nickname: None,
                avatar_path: None,
                color_seed: 3,
            },
        );
        map.insert(
            "tel:+442125559999".to_owned(),
            ContactEntry {
                uri: "tel:+442125559999".to_owned(),
                display_name: "UK Dup".to_owned(),
                nickname: None,
                avatar_path: None,
                color_seed: 4,
            },
        );

        state.apply_backend_event(BackendEvent::ContactsUpdated(map));
        assert_eq!(
            state.find_contact("alice@example.com").map(|c| c.display_name.as_str()),
            Some("Alice")
        );
        assert_eq!(
            state.find_contact("(415) 555-0100").map(|c| c.display_name.as_str()),
            Some("Bob")
        );
        assert_eq!(state.display_name_for("+1 (415) 555-0100"), "Bobby");
        // Ambiguous suffix (only matches exact URI, rejects different-prefix suffix lookup)
        assert_eq!(
            state.find_contact("tel:+12125559999").map(|c| c.display_name.as_str()),
            Some("US Dup")
        );
        assert!(state.find_contact("tel:+332125559999").is_none());
        // Unsaved miss returns None cleanly
        assert!(state.find_contact("mailto:nobody@example.org").is_none());
        assert!(state.find_contact("tel:+19995550000").is_none());

        // Direct mutation without event falls back and still finds new contact after sync_contact_index.
        state.contacts.insert(
            "tel:+16505550123".to_owned(),
            ContactEntry {
                uri: "tel:+16505550123".to_owned(),
                display_name: "Direct".to_owned(),
                nickname: None,
                avatar_path: None,
                color_seed: 5,
            },
        );
        assert_eq!(
            state.find_contact("650-555-0123").map(|c| c.display_name.as_str()),
            Some("Direct")
        );
        state.sync_contact_index();
        assert_eq!(
            state.find_contact("650-555-0123").map(|c| c.display_name.as_str()),
            Some("Direct")
        );
    }

    #[test]
    fn ui_state_message_index_older_edit_preview_typing_cleanup_and_nan_progress() {
        let mut state = UiState::new();
        let chat_id = "mailto:alice@example.com";
        let mk_msg = |guid: &str, ts: u64, text: &str, att: Option<&str>| MessageItem {
            guid: guid.to_owned(),
            chat_id: chat_id.to_owned(),
            sender: chat_id.to_owned(),
            is_from_me: false,
            text: Some(text.to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(ts),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: att
                .map(|a| {
                    vec![StoredAttachment {
                        guid: a.to_owned(),
                        filename: Some("pic.jpg".to_owned()),
                        mime_type: Some("image/jpeg".to_owned()),
                        ..Default::default()
                    }]
                })
                .unwrap_or_default(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        };

        state.apply_backend_event(BackendEvent::InitialSnapshot {
            self_handle: Some("mailto:me@example.com".to_owned()),
            chats: vec![ChatSummary {
                id: chat_id.to_owned(),
                display_title: "Alice".to_owned(),
                participants: vec![chat_id.to_owned()],
                is_group: false,
                group_id: None,
                group_version: 0,
                group_photo_path: None,
                last_message_ns: Some(200),
                last_preview: "Newest message".to_owned(),
                unread_count: 0,
                encryption: EncryptionTier::Pq3Tetra,
                peer_devices: Vec::new(),
            }],
            active_chat_messages: Some((
                chat_id.to_owned(),
                vec![
                    mk_msg("MSG-100", 100, "Older message", Some("ATT-100")),
                    mk_msg("MSG-200", 200, "Newest message", None),
                ],
            )),
            contacts: std::collections::HashMap::new(),
            connection: ConnectionState::Connecting,
            doctor: DoctorReport::default(),
        });

        // 1. O(1) lookup works for direct and Apple-prefixed GUIDs.
        assert_eq!(
            state
                .message_by_guid(chat_id, "r:0:0:12:msg-100")
                .and_then(|m| m.text.as_deref()),
            Some("Older message")
        );

        // 2. Editing an older message must NOT overwrite chat.last_preview!
        state.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: chat_id.to_owned(),
            message: mk_msg("MSG-100", 100, "Older message (edited)", Some("ATT-100")),
            is_new_incoming: false,
        });
        assert_eq!(state.chats[0].last_preview, "Newest message");
        assert_eq!(
            state
                .message_by_guid(chat_id, "MSG-100")
                .and_then(|m| m.text.as_deref()),
            Some("Older message (edited)")
        );

        // 3. Direct optimistic append (as done by composer.rs) stays O(1)-searchable and confirms cleanly.
        let mut optimistic = mk_msg("TEMP-OPT-1", 300, "Optimistic", None);
        optimistic.delivery = DeliveryStatus::Sending;
        state
            .messages_by_chat
            .get_mut(chat_id)
            .unwrap()
            .push(optimistic);
        assert_eq!(
            state
                .message_by_guid(chat_id, "TEMP-OPT-1")
                .and_then(|m| m.text.as_deref()),
            Some("Optimistic")
        );
        state.apply_backend_event(BackendEvent::MessageSendConfirmed {
            chat_id: chat_id.to_owned(),
            client_temp_guid: "TEMP-OPT-1".to_owned(),
            wire_guid: "WIRE-300".to_owned(),
        });
        assert!(state.message_by_guid(chat_id, "TEMP-OPT-1").is_none());
        assert_eq!(
            state
                .message_by_guid(chat_id, "WIRE-300")
                .and_then(|m| m.text.as_deref()),
            Some("Optimistic")
        );
        assert_eq!(
            state.message_by_guid(chat_id, "WIRE-300").map(|m| m.delivery),
            Some(DeliveryStatus::Sent)
        );

        // 4. Case-insensitive MessageSendFailed marks a Sent message Failed,
        //    but must NOT downgrade an already-Delivered message (MSG-200).
        state.apply_backend_event(BackendEvent::MessageSendFailed {
            chat_id: chat_id.to_owned(),
            guid: "wire-300".to_owned(),
            error: "network error".to_owned(),
        });
        assert_eq!(
            state.message_by_guid(chat_id, "WIRE-300").map(|m| m.delivery),
            Some(DeliveryStatus::Failed)
        );
        state.apply_backend_event(BackendEvent::MessageSendFailed {
            chat_id: chat_id.to_owned(),
            guid: "MSG-200".to_owned(),
            error: "stale late error".to_owned(),
        });
        assert_eq!(
            state.message_by_guid(chat_id, "MSG-200").map(|m| m.delivery),
            Some(DeliveryStatus::Delivered)
        );

        // 5. AttachmentReady updates the indexed message via global_chat_hint.
        state.apply_backend_event(BackendEvent::AttachmentReady {
            msg_guid: "MSG-100".to_owned(),
            attachment_guid: "ATT-100".to_owned(),
            local_path: std::path::PathBuf::from("/tmp/pic.jpg"),
        });
        assert_eq!(
            state
                .message_by_guid(chat_id, "MSG-100")
                .and_then(|m| m.attachments.first())
                .and_then(|a| a.local_path.as_deref()),
            Some("/tmp/pic.jpg")
        );

        // 6. PeerTyping removes empty chat key when typer stops typing (zero idle repaint polling).
        state.apply_backend_event(BackendEvent::PeerTyping {
            chat_id: chat_id.to_owned(),
            sender: chat_id.to_owned(),
            is_typing: true,
            expires_at_unix_ms: u64::MAX,
        });
        assert!(state.active_typers.contains_key(chat_id));
        state.apply_backend_event(BackendEvent::PeerTyping {
            chat_id: chat_id.to_owned(),
            sender: chat_id.to_owned(),
            is_typing: false,
            expires_at_unix_ms: u64::MAX,
        });
        assert!(!state.active_typers.contains_key(chat_id));

        // 7. AttachmentProgress handles NaN/Inf safely without storing NaN into state.
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-100".to_owned(),
            attachment_guid: "ATT-100".to_owned(),
            fraction: 0.5,
        });
        assert_eq!(state.downloading_attachments.get("ATT-100"), Some(&0.5));
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-100".to_owned(),
            attachment_guid: "ATT-100".to_owned(),
            fraction: f32::NAN,
        });
        assert!(!state.downloading_attachments.contains_key("ATT-100"));
        state.apply_backend_event(BackendEvent::AttachmentProgress {
            msg_guid: "MSG-100".to_owned(),
            attachment_guid: "ATT-100".to_owned(),
            fraction: f32::INFINITY,
        });
        assert!(!state.downloading_attachments.contains_key("ATT-100"));
        // 8. ChatMessagesLoaded preserves local optimistic Sending/Failed bubbles across CloudKit reloads.
        let mut failed_local = mk_msg("LOCAL-FAILED-1", 4_000, "retry me", None);
        failed_local.delivery = DeliveryStatus::Failed;
        state
            .messages_by_chat
            .get_mut(chat_id)
            .unwrap()
            .push(failed_local);
        state.apply_backend_event(BackendEvent::ChatMessagesLoaded {
            chat_id: chat_id.to_owned(),
            messages: vec![mk_msg("MSG-100", 1_000, "reloaded", None)],
        });
        assert!(
            state.message_by_guid(chat_id, "LOCAL-FAILED-1").is_some(),
            "ChatMessagesLoaded must preserve local Failed/Sending optimistic bubbles"
        );
    }

    #[test]
    fn ui_state_honest_delivery_retry_service_type_sms_and_link_metadata() {
        let mut state = UiState::new();
        let imsg_chat = "mailto:alice@example.com";
        let sms_chat = "tel:+14155550199";
        let mk_msg = |guid: &str, chat: &str, text: &str, delivery: DeliveryStatus| MessageItem {
            guid: guid.to_owned(),
            chat_id: chat.to_owned(),
            sender: "mailto:me@example.com".to_owned(),
            is_from_me: true,
            text: Some(text.to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: Some(1_798_062_500_000_000_000),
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
            delivery,
            read_by: Vec::new(),
        };

        state.apply_backend_event(BackendEvent::InitialSnapshot {
            self_handle: Some("mailto:me@example.com".to_owned()),
            chats: vec![
                ChatSummary {
                    id: imsg_chat.to_owned(),
                    display_title: "Alice".to_owned(),
                    participants: vec![imsg_chat.to_owned()],
                    is_group: false,
                    group_id: None,
                    group_version: 0,
                    group_photo_path: None,
                    last_message_ns: Some(1_798_062_500_000_000_000),
                    last_preview: "https://example.org/post".to_owned(),
                    unread_count: 0,
                    encryption: EncryptionTier::Pq3Tetra,
                    peer_devices: Vec::new(),
                },
                ChatSummary {
                    id: sms_chat.to_owned(),
                    display_title: "+1 (415) 555-0199".to_owned(),
                    participants: vec![sms_chat.to_owned()],
                    is_group: false,
                    group_id: None,
                    group_version: 0,
                    group_photo_path: None,
                    last_message_ns: Some(1_798_062_400_000_000_000),
                    last_preview: "Green bubble".to_owned(),
                    unread_count: 0,
                    encryption: EncryptionTier::LegacyPair,
                    peer_devices: Vec::new(),
                },
            ],
            active_chat_messages: Some((
                imsg_chat.to_owned(),
                vec![mk_msg(
                    "TEMP-SEND-1",
                    imsg_chat,
                    "https://example.org/post",
                    DeliveryStatus::Sending,
                )],
            )),
            contacts: std::collections::HashMap::new(),
            connection: ConnectionState::Connected {
                handle: "mailto:me@example.com".to_owned(),
                pq3_active: true,
                sep_baa_active: false,
            },
            doctor: DoctorReport::default(),
        });

        // 1. MessageDeliveryUpdated marks Failed + records human-readable failure reason & retryability.
        state.apply_backend_event(BackendEvent::MessageDeliveryUpdated {
            chat_id: imsg_chat.to_owned(),
            guid: "TEMP-SEND-1".to_owned(),
            delivery: DeliveryStatus::Failed,
            error: Some("APNs socket dropped before confirmation".to_owned()),
            delivered_by: Vec::new(),
            read_by: Vec::new(),
            played_by: Vec::new(),
        });
        assert!(state.can_retry_message(imsg_chat, "TEMP-SEND-1"));
        assert_eq!(
            state.send_error_for("temp-send-1"),
            Some("APNs socket dropped before confirmation")
        );

        // 2. mark_message_retrying transitions Failed -> Sending and clears error cleanly.
        state.mark_message_retrying(imsg_chat, "TEMP-SEND-1");
        assert_eq!(
            state.message_by_guid(imsg_chat, "TEMP-SEND-1").map(|m| m.delivery),
            Some(DeliveryStatus::Sending)
        );
        assert!(state.send_error_for("TEMP-SEND-1").is_none());

        // 3. MessageSendConfirmed renames TEMP-SEND-1 -> WIRE-SEND-1 with zero duplicates.
        state.apply_backend_event(BackendEvent::MessageSendConfirmed {
            chat_id: imsg_chat.to_owned(),
            client_temp_guid: "TEMP-SEND-1".to_owned(),
            wire_guid: "WIRE-SEND-1".to_owned(),
        });
        assert_eq!(state.messages_by_chat[imsg_chat].len(), 1);
        assert!(state.message_by_guid(imsg_chat, "TEMP-SEND-1").is_none());
        assert!(state.message_by_guid(imsg_chat, "WIRE-SEND-1").is_some());

        // 4. Delivery/Read/Played receipts populate receipt lists and transition delivery state.
        let read_ts = 1_798_062_510_000_000_000u64;
        state.apply_backend_event(BackendEvent::MessageDeliveryUpdated {
            chat_id: imsg_chat.to_owned(),
            guid: "WIRE-SEND-1".to_owned(),
            delivery: DeliveryStatus::Read {
                timestamp_ns: Some(read_ts),
            },
            error: None,
            delivered_by: vec![imsg_chat.to_owned()],
            read_by: vec![imsg_chat.to_owned()],
            played_by: vec![imsg_chat.to_owned()],
        });
        assert_eq!(
            state.message_by_guid(imsg_chat, "WIRE-SEND-1").map(|m| m.delivery),
            Some(DeliveryStatus::Read {
                timestamp_ns: Some(read_ts)
            })
        );
        assert_eq!(
            state.delivered_by_for("WIRE-SEND-1"),
            &[imsg_chat.to_owned()]
        );
        assert_eq!(state.played_by_for("WIRE-SEND-1"), &[imsg_chat.to_owned()]);

        // 5. HandleReachability(Unregistered) infers ServiceType::Sms for tel: handles, and
        //    SmsForwardingStatusUpdated tracks honest SMS forwarding availability.
        state.apply_backend_event(BackendEvent::HandleReachability {
            uri: sms_chat.to_owned(),
            state: ReachabilityState::Unregistered,
            devices: Vec::new(),
        });
        assert_eq!(state.service_type_for_chat(sms_chat), ServiceType::Sms);
        assert_eq!(
            state.service_type_for_chat(imsg_chat),
            ServiceType::IMessage
        );
        state.apply_backend_event(BackendEvent::SmsForwardingStatusUpdated(
            SmsForwardingStatus::Unavailable {
                reason: "SMS relay unavailable".to_owned(),
            },
        ));
        assert!(matches!(
            state.sms_forwarding,
            SmsForwardingStatus::Unavailable { .. }
        ));

        // 6. LinkMetadataResolved creates/enriches UrlPreview balloon and attaches preview image.
        let prev_rev = state.chat_revision(imsg_chat);
        state.apply_backend_event(BackendEvent::LinkMetadataResolved {
            chat_id: imsg_chat.to_owned(),
            msg_guid: "WIRE-SEND-1".to_owned(),
            url: "https://example.org/post".to_owned(),
            title: Some("Example Engineering Post".to_owned()),
            summary: Some("Deep dive into real-time sync.".to_owned()),
            site_name: Some("Example".to_owned()),
            image_path: Some(std::path::PathBuf::from("/tmp/preview.jpg")),
        });
        assert_ne!(state.chat_revision(imsg_chat), prev_rev);
        let enriched = state.message_by_guid(imsg_chat, "WIRE-SEND-1").unwrap();
        assert_eq!(
            enriched.link_preview_image_path.as_deref(),
            Some(std::path::Path::new("/tmp/preview.jpg"))
        );
        match enriched.balloon.as_ref() {
            Some(ParsedBalloon::UrlPreview(u)) => {
                assert_eq!(u.title.as_deref(), Some("Example Engineering Post"));
                assert_eq!(u.summary.as_deref(), Some("Deep dive into real-time sync."));
                assert_eq!(u.site_name.as_deref(), Some("Example"));
            }
            other => panic!("expected UrlPreview balloon, got {other:?}"),
        }
    }
}
