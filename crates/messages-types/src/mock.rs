//! Deterministic offline [`MockBackend`] with rich demo data covering all 12 QA scenarios.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, Sender, unbounded};
use imsg::balloons::{ParsedBalloon, PollOption, PollPayload};
use imsg::message_ops::{MessageEffect, Reaction, RichTextRun, TextEffect, UrlPreviewPayload};
use imsg::store::{StoredAttachment, StoredCapabilities, StoredEdit, StoredPeerDevice};

use crate::facetime::{
    FaceTimeCallDirection, FaceTimeCallInfo, FaceTimeCallKind, FaceTimeCallPhase,
    FaceTimeVideoFrame,
};
use crate::protocol::{
    BackendCommand, BackendEvent, BackendHandle, ConnectionState, EscrowDeviceSummary,
    ReachabilityState, SetupStep,
};
use crate::state::{
    ActiveReaction, ChatSummary, ContactEntry, DeliveryStatus, DoctorReport, EncryptionTier,
    MessageItem, extract_core_guid, normalize_handle, pretty_handle, preview_for_message,
};

pub const MOCK_SELF_HANDLE: &str = "mailto:me@example.com";
pub const MOCK_ALICE_CHAT: &str = "mailto:alice@example.com";
pub const MOCK_GROUP_CHAT: &str = "group:weekend-plans";
pub const MOCK_MAYA_CHAT: &str = "mailto:maya@example.com";
pub const MOCK_JORDAN_CHAT: &str = "tel:+14085550199";
pub const MOCK_SAM_CHAT: &str = "mailto:sam@example.com";
pub const MOCK_ELENA_CHAT: &str = "mailto:elena@example.com";

struct MockInner {
    base_unix_s: u64,
    next_seq: u64,
    chats: Vec<ChatSummary>,
    messages: HashMap<String, Vec<MessageItem>>,
    contacts: HashMap<String, ContactEntry>,
    doctor: DoctorReport,
    alice_photo_path: PathBuf,
    group_photo_path: PathBuf,
    asset_dir: PathBuf,
    played_receipts_sent: Vec<(String, String)>,
    active_facetime_call: Option<FaceTimeCallInfo>,
    incoming_facetime_call: Option<FaceTimeCallInfo>,
    facetime_frame_seq: u32,
    sms_forwarding_status: crate::protocol::SmsForwardingStatus,
}

/// Offline in-memory [`BackendHandle`] for `--mock`, `--qa-capture`, and unit tests.
pub struct MockBackend {
    inner: Mutex<MockInner>,
    tx: Sender<BackendEvent>,
    rx: Receiver<BackendEvent>,
}

impl MockBackend {
    /// Create a [`MockBackend`] anchored near the current wall-clock time.
    pub fn new() -> Self {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_798_062_120);
        Self::with_base_unix_s(now_s)
    }

    /// Create a [`MockBackend`] with a fixed deterministic timestamp anchor (ideal for QA snapshots).
    pub fn with_base_unix_s(base_unix_s: u64) -> Self {
        let (tx, rx) = unbounded();
        let asset_dir = resolve_mock_asset_dir();
        let alice_photo_path = asset_dir.join("sunset_sky.png");
        let group_photo_path = asset_dir.join("coast_overlook.png");

        let _ = write_demo_png(&alice_photo_path, 280, 200, false);
        let _ = write_demo_png(&group_photo_path, 280, 180, true);

        let contacts = build_mock_contacts();
        let (chats, messages) = build_mock_chats_and_messages(
            base_unix_s,
            &alice_photo_path,
            &group_photo_path,
        );
        let doctor = build_mock_doctor(&asset_dir);

        let initial_msgs = messages
            .get(MOCK_ALICE_CHAT)
            .cloned()
            .unwrap_or_default();

        let _ = tx.send(BackendEvent::InitialSnapshot {
            self_handle: Some(MOCK_SELF_HANDLE.to_owned()),
            chats: chats.clone(),
            active_chat_messages: Some((MOCK_ALICE_CHAT.to_owned(), initial_msgs)),
            contacts: contacts.clone(),
            connection: ConnectionState::Connected {
                handle: MOCK_SELF_HANDLE.to_owned(),
                pq3_active: true,
                sep_baa_active: true,
            },
            doctor: doctor.clone(),
        });

        // Pre-seed live typing indicator in the Silicon Linux Team group chat for QA scenario 04.
        let _ = tx.send(BackendEvent::PeerTyping {
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_JORDAN_CHAT.to_owned(),
            is_typing: true,
            expires_at_unix_ms: base_unix_s.saturating_add(3600).saturating_mul(1000),
        });

        Self {
            inner: Mutex::new(MockInner {
                base_unix_s,
                next_seq: 100,
                chats,
                messages,
                contacts,
                doctor,
                alice_photo_path,
                group_photo_path,
                asset_dir,
                played_receipts_sent: Vec::new(),
                active_facetime_call: None,
                incoming_facetime_call: None,
                facetime_frame_seq: 0,
                sms_forwarding_status: crate::protocol::SmsForwardingStatus::Available {
                    relay_devices: 1,
                },
            }),
            tx,
            rx,
        }
    }

    /// Configure the [`crate::protocol::SmsForwardingStatus`] returned by
    /// [`BackendCommand::CheckSmsForwarding`] in offline tests and QA harnesses.
    pub fn set_sms_forwarding_status(&self, status: crate::protocol::SmsForwardingStatus) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sms_forwarding_status = status;
    }

    /// Default 4 pinned conversation IDs matching the QA matrix.
    pub fn default_pinned_chat_ids() -> Vec<String> {
        vec![
            MOCK_ALICE_CHAT.to_owned(),
            MOCK_GROUP_CHAT.to_owned(),
            MOCK_MAYA_CHAT.to_owned(),
            MOCK_JORDAN_CHAT.to_owned(),
        ]
    }

    /// Path to the procedural PNG asset used in the Alice Chen 1:1 thread.
    pub fn alice_photo_path(&self) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .alice_photo_path
            .clone()
    }

    /// Path to the procedural PNG asset used in the Silicon Linux Team group thread.
    pub fn group_photo_path(&self) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .group_photo_path
            .clone()
    }

    /// Snapshot of `(chat_id, guid)` pairs for which `SendPlayedReceipt` was accepted.
    pub fn played_receipts_sent(&self) -> Vec<(String, String)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .played_receipts_sent
            .clone()
    }

    /// Inject a simulated incoming FaceTime Audio or Video call event (useful for tests & QA).
    pub fn simulate_incoming_facetime_call(
        &self,
        chat_id: Option<&str>,
        peer_handle: &str,
        kind: FaceTimeCallKind,
    ) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.next_seq += 1;
        let call_uuid = format!("MOCK-FT-IN-{:06}", inner.next_seq);
        let norm_peer = normalize_handle(peer_handle);
        let display_name = resolve_mock_display_name(&inner, chat_id, &[norm_peer.clone()]);
        let info = FaceTimeCallInfo {
            call_uuid: call_uuid.clone(),
            peer_handles: vec![norm_peer],
            display_name,
            chat_id: chat_id.map(str::to_owned),
            kind,
            direction: FaceTimeCallDirection::Incoming,
            phase: FaceTimeCallPhase::Ringing,
            started_at_unix: None,
            is_muted: false,
            is_camera_on: kind == FaceTimeCallKind::Video,
            is_remote_video_active: kind == FaceTimeCallKind::Video,
            status_detail: Some(match kind {
                FaceTimeCallKind::Audio => "FaceTime Audio".to_owned(),
                FaceTimeCallKind::Video => "FaceTime Video".to_owned(),
            }),
            link_url: None,
        };
        inner.incoming_facetime_call = Some(info.clone());
        drop(inner);
        self.emit(BackendEvent::IncomingFaceTimeCall(info));
        call_uuid
    }

    /// Push a fresh pair of synthetic RGBA8 video frames if a mock FaceTime video call is active.
    pub fn emit_mock_video_frames(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(call) = inner.active_facetime_call.clone() else {
            return false;
        };
        if call.kind != FaceTimeCallKind::Video || call.phase != FaceTimeCallPhase::Active {
            return false;
        }
        inner.facetime_frame_seq = inner.facetime_frame_seq.wrapping_add(1);
        let seq = inner.facetime_frame_seq;
        let send_local = call.is_camera_on;
        let send_remote = call.is_remote_video_active;
        drop(inner);

        if send_remote {
            self.emit(BackendEvent::FaceTimeRemoteVideoFrame {
                call_uuid: call.call_uuid.clone(),
                frame: synthesize_mock_video_frame(320, 180, seq, false),
            });
        }
        if send_local {
            self.emit(BackendEvent::FaceTimeLocalVideoFrame {
                call_uuid: call.call_uuid,
                frame: synthesize_mock_video_frame(160, 90, seq, true),
            });
        }
        true
    }

    fn emit(&self, event: BackendEvent) {
        let _ = self.tx.send(event);
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendHandle for MockBackend {
    fn send(&self, cmd: BackendCommand) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match cmd {
            BackendCommand::SetActivityHint { .. } | BackendCommand::Shutdown => {}

            BackendCommand::SendMessage(req) => {
                inner.next_seq += 1;
                let seq = inner.next_seq;
                let wire_guid = format!("MOCK-WIRE-{seq:06}");
                let ts_ns = inner.base_unix_s.saturating_add(seq).saturating_mul(1_000_000_000);

                let attachments = req
                    .attachments
                    .iter()
                    .enumerate()
                    .map(|(idx, att)| StoredAttachment {
                        guid: format!("ATT-{seq}-{idx}"),
                        filename: Some(att.filename.clone()),
                        mime_type: att.mime_type.clone(),
                        uti: None,
                        mmcs_url: None,
                        mmcs_owner: None,
                        size: Some(att.size_bytes),
                        local_path: Some(att.path.to_string_lossy().into_owned()),
                        ..Default::default()
                    })
                    .collect();

                let balloon = req.url_preview.as_ref().map(|url| {
                    ParsedBalloon::UrlPreview(UrlPreviewPayload {
                        url: url.clone(),
                        original_url: Some(url.clone()),
                        title: Some(format!("Link: {url}")),
                        summary: Some("Preview generated in offline mock mode.".to_owned()),
                        site_name: url
                            .strip_prefix("https://")
                            .or_else(|| url.strip_prefix("http://"))
                            .and_then(|s| s.split('/').next())
                            .map(str::to_owned),
                        image_data: None,
                        participants: req.recipients.clone(),
                        group_id: req.group_id.clone(),
                        group_name: req.group_name.clone(),
                    })
                });

                let msg = MessageItem {
                    guid: wire_guid.clone(),
                    chat_id: req.chat_id.clone(),
                    sender: MOCK_SELF_HANDLE.to_owned(),
                    is_from_me: true,
                    text: if req.text.is_empty() {
                        None
                    } else {
                        Some(req.text.clone())
                    },
                    subject: req.subject.clone(),
                    rich_runs: req.rich_runs.clone(),
                    timestamp_ns: Some(ts_ns),
                    verified_pq3: true,
                    reply_to_guid: req.reply_to_guid.clone(),
                    effect: req.effect.clone(),
                    is_audio_message: false,
                    audio_peaks: None,
                    attachments,
                    balloon,
                    link_preview_image_path: None,
                    active_reactions: Vec::new(),
                    edits: Vec::new(),
                    unsent: false,
                    delivery: DeliveryStatus::Delivered,
                    read_by: Vec::new(),
                };

                let preview = preview_for_message(&msg);
                inner
                    .messages
                    .entry(req.chat_id.clone())
                    .or_default()
                    .push(msg.clone());

                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == req.chat_id) {
                    chat.last_message_ns = Some(ts_ns);
                    chat.last_preview = preview;
                } else {
                    let display_title = req.group_name.clone().unwrap_or_else(|| {
                        req.recipients
                            .first()
                            .cloned()
                            .unwrap_or_else(|| req.chat_id.clone())
                    });
                    let is_group = req.recipients.len() > 1 || req.group_id.is_some();
                    let chat = ChatSummary {
                        id: req.chat_id.clone(),
                        display_title,
                        participants: req.recipients.clone(),
                        is_group,
                        group_id: req.group_id.clone(),
                        group_version: 1,
                        group_photo_path: None,
                        last_message_ns: Some(ts_ns),
                        last_preview: preview,
                        unread_count: 0,
                        encryption: EncryptionTier::Pq3Tetra,
                        peer_devices: Vec::new(),
                    };
                    inner.chats.insert(0, chat.clone());
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }

                self.emit(BackendEvent::MessageSendConfirmed {
                    chat_id: req.chat_id.clone(),
                    client_temp_guid: req.client_temp_guid,
                    wire_guid,
                });
                self.emit(BackendEvent::MessageUpserted {
                    chat_id: req.chat_id,
                    message: msg,
                    is_new_incoming: false,
                });
            }

            BackendCommand::SendVoiceMessage {
                client_temp_guid,
                chat_id,
                recipients,
                group_id,
                group_name,
                caf_bytes,
                duration_secs,
                waveform_peaks,
                reply_to_guid,
            } => {
                inner.next_seq += 1;
                let seq = inner.next_seq;
                let wire_guid = format!("MOCK-WIRE-{seq:06}");
                let ts_ns = inner
                    .base_unix_s
                    .saturating_add(seq)
                    .saturating_mul(1_000_000_000);

                let local_path = if !caf_bytes.is_empty() {
                    let p = inner.asset_dir.join(format!("voice_{seq:06}.caf"));
                    std::fs::write(&p, &caf_bytes)
                        .ok()
                        .map(|()| p.to_string_lossy().into_owned())
                } else {
                    None
                };

                let peaks = if waveform_peaks.is_empty() {
                    (0..36)
                        .map(|i| {
                            let phase = (i as f32 + seq as f32) * 0.42;
                            (0.24 + 0.56 * phase.sin().abs()).clamp(0.15, 0.96)
                        })
                        .collect()
                } else {
                    waveform_peaks
                };

                let dur_total = duration_secs.max(0.0).round() as u64;
                let dur_label = format!("{}:{:02}", dur_total / 60, dur_total % 60);

                let msg = MessageItem {
                    guid: wire_guid.clone(),
                    chat_id: chat_id.clone(),
                    sender: MOCK_SELF_HANDLE.to_owned(),
                    is_from_me: true,
                    text: Some(dur_label),
                    subject: None,
                    rich_runs: Vec::new(),
                    timestamp_ns: Some(ts_ns),
                    verified_pq3: true,
                    reply_to_guid,
                    effect: None,
                    is_audio_message: true,
                    audio_peaks: Some(peaks),
                    attachments: vec![StoredAttachment {
                        guid: format!("ATT-{seq}-0"),
                        filename: Some(imsg::messages::AUDIO_MESSAGE_FILENAME.to_owned()),
                        mime_type: Some(imsg::messages::AUDIO_MESSAGE_MIME.to_owned()),
                        uti: Some(imsg::messages::AUDIO_MESSAGE_UTI.to_owned()),
                        mmcs_url: None,
                        mmcs_owner: None,
                        size: Some(caf_bytes.len() as u64),
                        local_path,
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

                let preview = preview_for_message(&msg);
                inner
                    .messages
                    .entry(chat_id.clone())
                    .or_default()
                    .push(msg.clone());

                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id) {
                    chat.last_message_ns = Some(ts_ns);
                    chat.last_preview = preview;
                } else {
                    let display_title = group_name.unwrap_or_else(|| {
                        recipients
                            .first()
                            .cloned()
                            .unwrap_or_else(|| chat_id.clone())
                    });
                    let is_group = recipients.len() > 1 || group_id.is_some();
                    let chat = ChatSummary {
                        id: chat_id.clone(),
                        display_title,
                        participants: recipients,
                        is_group,
                        group_id,
                        group_version: 1,
                        group_photo_path: None,
                        last_message_ns: Some(ts_ns),
                        last_preview: preview,
                        unread_count: 0,
                        encryption: EncryptionTier::Pq3Tetra,
                        peer_devices: Vec::new(),
                    };
                    inner.chats.insert(0, chat.clone());
                    self.emit(BackendEvent::GroupMetadataUpdated { chat });
                }

                self.emit(BackendEvent::MessageSendConfirmed {
                    chat_id: chat_id.clone(),
                    client_temp_guid,
                    wire_guid,
                });
                self.emit(BackendEvent::MessageUpserted {
                    chat_id,
                    message: msg,
                    is_new_incoming: false,
                });
            }

            BackendCommand::SendPlayedReceipt { chat_id, guid, .. } => {
                let norm_guid = extract_core_guid(&guid).to_ascii_uppercase();
                if norm_guid.is_empty() {
                    return;
                }
                if inner
                    .played_receipts_sent
                    .iter()
                    .any(|(_, g)| extract_core_guid(g).eq_ignore_ascii_case(&norm_guid))
                {
                    return;
                }
                inner.next_seq += 1;
                let ts_ns = inner
                    .base_unix_s
                    .saturating_add(inner.next_seq)
                    .saturating_mul(1_000_000_000);
                let updated = inner.messages.get_mut(&chat_id).and_then(|list| {
                    let msg = list
                        .iter_mut()
                        .find(|m| extract_core_guid(&m.guid).eq_ignore_ascii_case(&norm_guid))?;
                    if msg.is_from_me {
                        return None;
                    }
                    msg.delivery = DeliveryStatus::Played {
                        timestamp_ns: Some(ts_ns),
                    };
                    Some(msg.clone())
                });
                if let Some(msg) = updated {
                    inner
                        .played_receipts_sent
                        .push((chat_id.clone(), norm_guid));
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id,
                        message: msg,
                        is_new_incoming: false,
                    });
                }
            }

            BackendCommand::SendReaction {
                chat_id,
                target_guid,
                reaction,
                enable,
                ..
            } => {
                if let Some(list) = inner.messages.get_mut(&chat_id) {
                    if let Some(msg) = list
                        .iter_mut()
                        .find(|m| m.guid.eq_ignore_ascii_case(&target_guid))
                    {
                        msg.active_reactions
                            .retain(|r| !(r.is_from_me && r.reaction == reaction));
                        if enable {
                            msg.active_reactions.push(ActiveReaction {
                                sender: MOCK_SELF_HANDLE.to_owned(),
                                is_from_me: true,
                                reaction,
                            });
                        }
                        let updated = msg.clone();
                        self.emit(BackendEvent::MessageUpserted {
                            chat_id,
                            message: updated,
                            is_new_incoming: false,
                        });
                    }
                }
            }

            BackendCommand::EditMessage {
                chat_id,
                target_guid,
                part_index,
                new_text,
                ..
            } => {
                inner.next_seq += 1;
                let ts_ns = inner
                    .base_unix_s
                    .saturating_add(inner.next_seq)
                    .saturating_mul(1_000_000_000);
                if let Some(list) = inner.messages.get_mut(&chat_id) {
                    if let Some(msg) = list
                        .iter_mut()
                        .find(|m| m.guid.eq_ignore_ascii_case(&target_guid))
                    {
                        if let Some(prev_text) = msg.text.clone() {
                            msg.edits.push(StoredEdit {
                                text: prev_text,
                                part_index,
                                timestamp_ns: Some(ts_ns),
                            });
                        }
                        msg.text = Some(new_text);
                        let updated = msg.clone();
                        let is_latest = list
                            .last()
                            .is_some_and(|last| last.guid.eq_ignore_ascii_case(&target_guid));
                        if is_latest
                            && let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id)
                        {
                            chat.last_preview = preview_for_message(&updated);
                            let chat_clone = chat.clone();
                            self.emit(BackendEvent::GroupMetadataUpdated { chat: chat_clone });
                        }
                        self.emit(BackendEvent::MessageUpserted {
                            chat_id,
                            message: updated,
                            is_new_incoming: false,
                        });
                    }
                }
            }

            BackendCommand::UnsendMessage {
                chat_id,
                target_guid,
                ..
            } => {
                if let Some(list) = inner.messages.get_mut(&chat_id) {
                    if let Some(msg) = list
                        .iter_mut()
                        .find(|m| m.guid.eq_ignore_ascii_case(&target_guid))
                    {
                        msg.unsent = true;
                        msg.text = None;
                        msg.attachments.clear();
                        msg.balloon = None;
                        msg.link_preview_image_path = None;
                        msg.subject = None;
                        msg.edits.clear();
                        msg.audio_peaks = None;
                        msg.rich_runs.clear();
                        msg.active_reactions.clear();
                        let updated = msg.clone();
                        let is_latest = list
                            .last()
                            .is_some_and(|last| last.guid.eq_ignore_ascii_case(&target_guid));
                        if is_latest
                            && let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id)
                        {
                            chat.last_preview = preview_for_message(&updated);
                            let chat_clone = chat.clone();
                            self.emit(BackendEvent::GroupMetadataUpdated { chat: chat_clone });
                        }
                        self.emit(BackendEvent::MessageUpserted {
                            chat_id,
                            message: updated,
                            is_new_incoming: false,
                        });
                    }
                }
            }

            BackendCommand::SetTyping { .. } => {}

            BackendCommand::SendReceipt { chat_id, .. } => {
                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id) {
                    if chat.unread_count > 0 {
                        chat.unread_count = 0;
                        let updated = chat.clone();
                        self.emit(BackendEvent::GroupMetadataUpdated { chat: updated });
                    }
                }
            }

            BackendCommand::QueryHandle { uri } => {
                let norm = normalize_handle(&uri);
                let lower = norm.to_ascii_lowercase();
                let (state, devices) = if lower.contains("legacy@example.org")
                    || lower.contains("unregistered")
                {
                    (ReachabilityState::Unregistered, Vec::new())
                } else if lower == MOCK_SAM_CHAT {
                    let caps = mock_capabilities(false);
                    let dev = make_peer_device(&norm, "c8104a99", false, true, caps.clone());
                    (
                        ReachabilityState::ReachableClassical {
                            device_count: 1,
                            is_ngm: true,
                            capabilities: caps,
                        },
                        vec![dev],
                    )
                } else if lower == MOCK_ALICE_CHAT
                    || lower == MOCK_MAYA_CHAT
                    || lower == MOCK_JORDAN_CHAT
                    || lower == MOCK_ELENA_CHAT
                    || lower.ends_with("@example.com")
                    || lower.starts_with("tel:+1")
                {
                    let caps = mock_capabilities(true);
                    let devs = vec![
                        make_peer_device(&norm, "a4f91c20", true, true, caps.clone()),
                        make_peer_device(&norm, "d7e23b08", true, true, caps.clone()),
                    ];
                    (
                        ReachabilityState::ReachablePq3 {
                            device_count: devs.len(),
                            capabilities: caps,
                        },
                        devs,
                    )
                } else {
                    (ReachabilityState::Unregistered, Vec::new())
                };
                self.emit(BackendEvent::HandleReachability {
                    uri,
                    state,
                    devices,
                });
            }

            BackendCommand::DownloadAttachment {
                chat_id,
                msg_guid,
                attachment_guid,
            } => {
                let fallback = inner.alice_photo_path.clone();
                let local_path = inner
                    .messages
                    .get(&chat_id)
                    .and_then(|list| {
                        list.iter()
                            .find(|m| m.guid.eq_ignore_ascii_case(&msg_guid))
                    })
                    .and_then(|m| {
                        m.attachments
                            .iter()
                            .find(|a| a.guid == attachment_guid)
                    })
                    .and_then(|a| a.local_path.as_deref())
                    .map(PathBuf::from)
                    .unwrap_or(fallback);

                self.emit(BackendEvent::AttachmentProgress {
                    msg_guid: msg_guid.clone(),
                    attachment_guid: attachment_guid.clone(),
                    fraction: 1.0,
                });
                self.emit(BackendEvent::AttachmentReady {
                    msg_guid,
                    attachment_guid,
                    local_path,
                });
            }

            BackendCommand::RenameGroup {
                chat_id, new_name, ..
            } => {
                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id) {
                    chat.display_title = new_name;
                    chat.group_version = chat.group_version.saturating_add(1);
                    let updated = chat.clone();
                    self.emit(BackendEvent::GroupMetadataUpdated { chat: updated });
                }
            }

            BackendCommand::UpdateGroupParticipants {
                chat_id,
                new_recipients,
                group_version,
                group_name,
                ..
            } => {
                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id) {
                    chat.participants = new_recipients;
                    chat.group_version = group_version.max(chat.group_version + 1);
                    if let Some(name) = group_name {
                        chat.display_title = name;
                    }
                    let updated = chat.clone();
                    self.emit(BackendEvent::GroupMetadataUpdated { chat: updated });
                }
            }

            BackendCommand::SetGroupPhoto {
                chat_id,
                group_version,
                photo_path,
                ..
            } => {
                if let Some(chat) = inner.chats.iter_mut().find(|c| c.id == chat_id) {
                    chat.group_photo_path = photo_path;
                    chat.group_version = group_version.max(chat.group_version + 1);
                    let updated = chat.clone();
                    self.emit(BackendEvent::GroupMetadataUpdated { chat: updated });
                }
            }

            BackendCommand::UpsertContact(entry) => {
                let key = normalize_handle(&entry.uri);
                let mut stored = entry;
                stored.uri = key.clone();
                inner.contacts.insert(key, stored);
                self.emit(BackendEvent::ContactsUpdated(inner.contacts.clone()));
            }

            BackendCommand::DeleteContact { uri } => {
                inner.contacts.remove(&uri);
                inner.contacts.remove(&normalize_handle(&uri));
                self.emit(BackendEvent::ContactsUpdated(inner.contacts.clone()));
            }

            BackendCommand::ImportVCard { path } => {
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: format!("Imported contacts from {}", path.display()),
                });
            }

            BackendCommand::SyncICloudContacts => {
                self.emit(BackendEvent::ContactsUpdated(inner.contacts.clone()));
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: format!("Synced {} iCloud contact(s)", inner.contacts.len()),
                });
            }

            BackendCommand::RegisterAllHandles => {
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: "Registered all confirmed iMessage handles (mock)".to_owned(),
                });
            }

            BackendCommand::DeleteConversationLocal { chat_id } => {
                inner.chats.retain(|c| c.id != chat_id);
                inner.messages.remove(&chat_id);
            }

            BackendCommand::TriggerCloudKitSync => {
                self.emit(BackendEvent::CloudKitSyncProgress {
                    synced_messages: 42,
                    running: false,
                    status_text: "Up to date (42 messages synced)".to_owned(),
                });
            }

            BackendCommand::ListEscrowDevices => {
                self.emit(BackendEvent::EscrowDevicesListed {
                    devices: vec![
                        EscrowDeviceSummary {
                            record_id: "MOCK-ESCROW-IPHONE-01".to_owned(),
                            label: "com.apple.protectedcloudstorage.record".to_owned(),
                            device_name: Some("iPhone 16 Pro".to_owned()),
                            numeric_passcode: Some(true),
                            passcode_length: Some(6),
                            remaining_attempts: Some(9),
                            silent_attempt_allowed: false,
                        },
                        EscrowDeviceSummary {
                            record_id: "MOCK-ESCROW-MAC-02".to_owned(),
                            label: "com.apple.protectedcloudstorage.record".to_owned(),
                            device_name: Some("MacBook Pro (M4 Max)".to_owned()),
                            numeric_passcode: Some(false),
                            passcode_length: None,
                            remaining_attempts: Some(10),
                            silent_attempt_allowed: false,
                        },
                    ],
                    error: None,
                });
            }

            BackendCommand::RecoverPcsAndSync {
                secret,
                twofa_code,
                ..
            } => {
                let has_twofa = twofa_code
                    .as_deref()
                    .is_some_and(|c| !c.trim().is_empty());
                if !has_twofa && secret.trim().is_empty() {
                    self.emit(BackendEvent::PcsRecoveryFinished {
                        ok: false,
                        message: "Passcode or recovery key cannot be empty".to_owned(),
                        needs_apple_password: false,
                        needs_twofa: false,
                    });
                } else {
                    inner.doctor.pcs_messages3_present = true;
                    self.emit(BackendEvent::DoctorUpdated(inner.doctor.clone()));
                    self.emit(BackendEvent::PcsRecoveryFinished {
                        ok: true,
                        message: "iCloud Keychain unlocked — syncing past chats".to_owned(),
                        needs_apple_password: false,
                        needs_twofa: false,
                    });
                    self.emit(BackendEvent::CloudKitSyncProgress {
                        synced_messages: 42,
                        running: false,
                        status_text: "Up to date (42 messages synced)".to_owned(),
                    });
                }
            }

            BackendCommand::ImportAppleMessages {
                path,
                backup_password,
                copy_attachments,
            } => {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("archive");
                let att_note = if copy_attachments {
                    "with attachments"
                } else {
                    "text-only"
                };
                let pw_note = if backup_password.is_some() {
                    " (unlocked)"
                } else {
                    ""
                };
                let summary = format!("Imported mock archive {name}{pw_note} ({att_note})");
                self.emit(BackendEvent::AppleImportFinished {
                    ok: true,
                    summary: summary.clone(),
                    needs_backup_password: false,
                });
                self.emit(BackendEvent::Toast {
                    is_warning: false,
                    message: summary,
                });
            }

            BackendCommand::CancelPcsRecoveryAuth => {}

            BackendCommand::RunDoctorCheck { verify_live_ids } => {
                if verify_live_ids {
                    inner.doctor.live_ids_verified = Some(true);
                }
                self.emit(BackendEvent::DoctorUpdated(inner.doctor.clone()));
            }

            BackendCommand::SetupProvisionAdi => {
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::AppleIdCredentials {
                        adi_ready: true,
                        sep_detected: true,
                        error: None,
                    },
                ));
            }

            BackendCommand::SetupSignIn { email, .. } => {
                self.emit(BackendEvent::SetupStepChanged(SetupStep::TwoFactorCode {
                    email,
                    error: None,
                }));
            }

            BackendCommand::SetupSubmit2fa { .. } => {
                self.emit(BackendEvent::SetupStepChanged(
                    SetupStep::SelectHandleAndRegister {
                        candidate_handles: vec![
                            MOCK_SELF_HANDLE.to_owned(),
                            "tel:+14085550100".to_owned(),
                        ],
                        error: None,
                    },
                ));
            }

            BackendCommand::SetupCompleteRegistration { handle, .. } => {
                self.emit(BackendEvent::SetupStepChanged(SetupStep::Complete));
                self.emit(BackendEvent::ConnectionChanged(
                    ConnectionState::Connected {
                        handle,
                        pq3_active: true,
                        sep_baa_active: true,
                    },
                ));
            }

            BackendCommand::StartFaceTimeCall {
                chat_id,
                recipients,
                kind,
            } => {
                if let Some(prev) = inner.active_facetime_call.take() {
                    self.emit(BackendEvent::FaceTimeCallEnded {
                        call_uuid: prev.call_uuid,
                        reason: "Replaced by new call".to_owned(),
                    });
                }
                inner.next_seq += 1;
                let seq = inner.next_seq;
                let call_uuid = format!("MOCK-FT-{seq:06}");
                let peer_handles: Vec<String> = recipients
                    .into_iter()
                    .map(|r| normalize_handle(&r))
                    .filter(|r| !r.is_empty())
                    .collect();
                let display_name =
                    resolve_mock_display_name(&inner, chat_id.as_deref(), &peer_handles);
                let is_video = kind == FaceTimeCallKind::Video;
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(inner.base_unix_s as i64);

                let mut info = FaceTimeCallInfo {
                    call_uuid: call_uuid.clone(),
                    peer_handles,
                    display_name,
                    chat_id,
                    kind,
                    direction: FaceTimeCallDirection::Outgoing,
                    phase: FaceTimeCallPhase::Ringing,
                    started_at_unix: None,
                    is_muted: false,
                    is_camera_on: is_video,
                    is_remote_video_active: false,
                    status_detail: Some("Ringing…".to_owned()),
                    link_url: None,
                };
                self.emit(BackendEvent::FaceTimeCallUpdated(info.clone()));

                info.phase = FaceTimeCallPhase::Connecting;
                info.status_detail = Some("Connecting…".to_owned());
                self.emit(BackendEvent::FaceTimeCallUpdated(info.clone()));

                info.phase = FaceTimeCallPhase::Active;
                info.started_at_unix = Some(now_unix);
                info.is_remote_video_active = is_video;
                info.status_detail = Some("Connected (Mock)".to_owned());
                inner.active_facetime_call = Some(info.clone());
                self.emit(BackendEvent::FaceTimeCallUpdated(info));

                if is_video {
                    inner.facetime_frame_seq = inner.facetime_frame_seq.wrapping_add(1);
                    let fseq = inner.facetime_frame_seq;
                    self.emit(BackendEvent::FaceTimeRemoteVideoFrame {
                        call_uuid: call_uuid.clone(),
                        frame: synthesize_mock_video_frame(320, 180, fseq, false),
                    });
                    self.emit(BackendEvent::FaceTimeLocalVideoFrame {
                        call_uuid,
                        frame: synthesize_mock_video_frame(160, 90, fseq, true),
                    });
                }
            }

            BackendCommand::AcceptFaceTimeCall {
                call_uuid,
                with_video,
            } => {
                let pending = inner
                    .incoming_facetime_call
                    .take_if(|c| c.call_uuid == call_uuid)
                    .or_else(|| {
                        inner
                            .active_facetime_call
                            .take_if(|c| c.call_uuid == call_uuid)
                    });
                if let Some(mut info) = pending {
                    if let Some(prev) = inner.active_facetime_call.take() {
                        self.emit(BackendEvent::FaceTimeCallEnded {
                            call_uuid: prev.call_uuid,
                            reason: "Replaced by accepted call".to_owned(),
                        });
                    }
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(inner.base_unix_s as i64);
                    info.kind = if with_video {
                        FaceTimeCallKind::Video
                    } else {
                        FaceTimeCallKind::Audio
                    };
                    info.is_camera_on = with_video;
                    info.phase = FaceTimeCallPhase::Connecting;
                    info.status_detail = Some("Connecting…".to_owned());
                    self.emit(BackendEvent::FaceTimeCallUpdated(info.clone()));

                    info.phase = FaceTimeCallPhase::Active;
                    info.started_at_unix = Some(now_unix);
                    info.is_remote_video_active = with_video;
                    info.status_detail = Some("Connected (Mock)".to_owned());
                    inner.active_facetime_call = Some(info.clone());
                    self.emit(BackendEvent::FaceTimeCallUpdated(info));

                    if with_video {
                        inner.facetime_frame_seq = inner.facetime_frame_seq.wrapping_add(1);
                        let fseq = inner.facetime_frame_seq;
                        self.emit(BackendEvent::FaceTimeRemoteVideoFrame {
                            call_uuid: call_uuid.clone(),
                            frame: synthesize_mock_video_frame(320, 180, fseq, false),
                        });
                        self.emit(BackendEvent::FaceTimeLocalVideoFrame {
                            call_uuid,
                            frame: synthesize_mock_video_frame(160, 90, fseq, true),
                        });
                    }
                }
            }

            BackendCommand::DeclineFaceTimeCall { call_uuid } => {
                if inner
                    .incoming_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    inner.incoming_facetime_call = None;
                }
                if inner
                    .active_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    inner.active_facetime_call = None;
                }
                self.emit(BackendEvent::FaceTimeCallEnded {
                    call_uuid,
                    reason: "Declined".to_owned(),
                });
            }

            BackendCommand::EndFaceTimeCall { call_uuid } => {
                if inner
                    .active_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    inner.active_facetime_call = None;
                }
                if inner
                    .incoming_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    inner.incoming_facetime_call = None;
                }
                self.emit(BackendEvent::FaceTimeCallEnded {
                    call_uuid,
                    reason: "Call Ended".to_owned(),
                });
            }

            BackendCommand::ToggleFaceTimeMute { call_uuid } => {
                if let Some(call) = inner.active_facetime_call.as_mut()
                    && call.call_uuid == call_uuid
                {
                    call.is_muted = !call.is_muted;
                    let updated = call.clone();
                    self.emit(BackendEvent::FaceTimeCallUpdated(updated));
                }
            }

            BackendCommand::ToggleFaceTimeCamera { call_uuid } => {
                let mut emit_local_frame = None;
                if let Some(call) = inner.active_facetime_call.as_mut()
                    && call.call_uuid == call_uuid
                {
                    call.is_camera_on = !call.is_camera_on;
                    let updated = call.clone();
                    if updated.is_camera_on && updated.kind == FaceTimeCallKind::Video {
                        emit_local_frame = Some(updated.call_uuid.clone());
                    }
                    self.emit(BackendEvent::FaceTimeCallUpdated(updated));
                }
                if let Some(uuid) = emit_local_frame {
                    inner.facetime_frame_seq = inner.facetime_frame_seq.wrapping_add(1);
                    let fseq = inner.facetime_frame_seq;
                    self.emit(BackendEvent::FaceTimeLocalVideoFrame {
                        call_uuid: uuid,
                        frame: synthesize_mock_video_frame(160, 90, fseq, true),
                    });
                }
            }

            BackendCommand::UpgradeFaceTimeToVideo { call_uuid } => {
                let mut upgraded_uuid = None;
                if let Some(call) = inner.active_facetime_call.as_mut()
                    && call.call_uuid == call_uuid
                {
                    call.kind = FaceTimeCallKind::Video;
                    call.is_camera_on = true;
                    call.is_remote_video_active = true;
                    call.status_detail = Some("FaceTime Video".to_owned());
                    let updated = call.clone();
                    upgraded_uuid = Some(updated.call_uuid.clone());
                    self.emit(BackendEvent::FaceTimeCallUpdated(updated));
                }
                if let Some(uuid) = upgraded_uuid {
                    inner.facetime_frame_seq = inner.facetime_frame_seq.wrapping_add(1);
                    let fseq = inner.facetime_frame_seq;
                    self.emit(BackendEvent::FaceTimeRemoteVideoFrame {
                        call_uuid: uuid.clone(),
                        frame: synthesize_mock_video_frame(320, 180, fseq, false),
                    });
                    self.emit(BackendEvent::FaceTimeLocalVideoFrame {
                        call_uuid: uuid,
                        frame: synthesize_mock_video_frame(160, 90, fseq, true),
                    });
                }
            }

            BackendCommand::CreateFaceTimeLink { chat_id, title } => {
                inner.next_seq += 1;
                let seq = inner.next_seq;
                let slug = title
                    .as_deref()
                    .map(|t| {
                        t.chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(12)
                            .collect::<String>()
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Enclave".to_owned());
                let url = format!("https://facetime.apple.com/join#v=1&p=MOCK{seq:06X}&k={slug}");
                if let Some(call) = inner.active_facetime_call.as_mut()
                    && (chat_id.is_none() || call.chat_id == chat_id)
                {
                    call.link_url = Some(url.clone());
                    let updated = call.clone();
                    self.emit(BackendEvent::FaceTimeCallUpdated(updated));
                }
                self.emit(BackendEvent::FaceTimeLinkCreated { url, chat_id });
            }

            BackendCommand::RetrySendMessage { chat_id, guid } => {
                let recipient_handle = inner
                    .chats
                    .iter()
                    .find(|c| c.id == chat_id)
                    .and_then(|c| {
                        c.participants
                            .iter()
                            .find(|p| p.as_str() != MOCK_SELF_HANDLE)
                            .cloned()
                    })
                    .unwrap_or_else(|| chat_id.clone());
                let next_seq = inner.next_seq + 1;
                let updated_payload = if let Some(list) = inner.messages.get_mut(&chat_id)
                    && let Some(msg) = list.iter_mut().find(|m| {
                        m.guid.eq_ignore_ascii_case(&guid)
                            && m.is_from_me
                            && m.delivery == DeliveryStatus::Failed
                    }) {
                    let wire_guid = format!("MOCK-WIRE-{:06}", next_seq);
                    let old_guid = msg.guid.clone();
                    msg.guid = wire_guid.clone();
                    msg.delivery = DeliveryStatus::Delivered;
                    Some((old_guid, wire_guid, msg.clone()))
                } else {
                    None
                };
                if let Some((old_guid, wire_guid, updated)) = updated_payload {
                    inner.next_seq = next_seq;
                    self.emit(BackendEvent::MessageSendConfirmed {
                        chat_id: chat_id.clone(),
                        client_temp_guid: old_guid,
                        wire_guid: wire_guid.clone(),
                    });
                    self.emit(BackendEvent::MessageDeliveryUpdated {
                        chat_id: chat_id.clone(),
                        guid: wire_guid,
                        delivery: DeliveryStatus::Delivered,
                        error: None,
                        delivered_by: vec![recipient_handle],
                        read_by: Vec::new(),
                        played_by: Vec::new(),
                    });
                    self.emit(BackendEvent::MessageUpserted {
                        chat_id,
                        message: updated,
                        is_new_incoming: false,
                    });
                }
            }

            BackendCommand::FetchLinkMetadata {
                chat_id,
                msg_guid,
                url,
            } => {
                let trimmed = url.trim();
                let Some(rest) = trimmed
                    .strip_prefix("https://")
                    .or_else(|| trimmed.strip_prefix("http://"))
                else {
                    return;
                };
                if trimmed.chars().any(char::is_control) {
                    return;
                }
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if authority.is_empty() || authority.contains('@') {
                    return;
                }
                let host = if authority.starts_with('[') {
                    authority
                        .find(']')
                        .map(|idx| &authority[1..idx])
                        .unwrap_or("")
                } else {
                    authority.split(':').next().unwrap_or("")
                };
                let host = host.trim_end_matches('.');
                if host.is_empty() {
                    return;
                }
                let site_name = Some(host.strip_prefix("www.").unwrap_or(host).to_owned());
                self.emit(BackendEvent::LinkMetadataResolved {
                    chat_id,
                    msg_guid,
                    url: trimmed.to_owned(),
                    title: Some(format!("Preview: {host}")),
                    summary: Some("Rich link metadata resolved in mock mode.".to_owned()),
                    site_name,
                    image_path: None,
                });
            }

            BackendCommand::CheckSmsForwarding => {
                let status = inner.sms_forwarding_status.clone();
                self.emit(BackendEvent::SmsForwardingStatusUpdated(status));
            }
        }
    }

    fn try_recv(&self) -> Option<BackendEvent> {
        self.rx.try_recv().ok()
    }

    fn request_chat_history(&self, chat_id: &str) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let messages = inner.messages.get(chat_id).cloned().unwrap_or_default();
        self.emit(BackendEvent::ChatMessagesLoaded {
            chat_id: chat_id.to_owned(),
            messages,
        });
    }
}

fn resolve_mock_display_name(
    inner: &MockInner,
    chat_id: Option<&str>,
    recipients: &[String],
) -> String {
    if let Some(cid) = chat_id
        && let Some(chat) = inner.chats.iter().find(|c| c.id == cid)
        && !chat.display_title.trim().is_empty()
    {
        return chat.display_title.clone();
    }
    if let Some(first) = recipients.first() {
        if let Some(contact) = inner.contacts.get(first)
            && !contact.display_name.trim().is_empty()
        {
            return contact.display_name.clone();
        }
        return pretty_handle(first);
    }
    chat_id
        .map(pretty_handle)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "FaceTime".to_owned())
}

/// Generate a crisp procedural RGBA8 test video frame for mock FaceTime video preview.
pub fn synthesize_mock_video_frame(
    width: u32,
    height: u32,
    frame_seq: u32,
    is_local: bool,
) -> FaceTimeVideoFrame {
    let w = width.max(2);
    let h = height.max(2);
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let phase = (frame_seq as f32) * 0.35;
    let cx = w as f32 * (0.5 + 0.14 * phase.sin());
    let cy = h as f32 * (0.46 + 0.10 * (phase * 0.7).cos());
    let inv_w = 1.0 / (w as f32);
    let inv_h = 1.0 / (h as f32);

    for y in 0..h {
        let fy = y as f32 * inv_h;
        for x in 0..w {
            let fx = x as f32 * inv_w;
            let dx = (x as f32 - cx) * inv_w;
            let dy = (y as f32 - cy) * inv_h;
            let glow = (1.0 - (dx * dx + dy * dy).sqrt() * 2.1).clamp(0.0, 1.0);
            let (r, g, b) = if is_local {
                // Warm studio slate + soft asymmetric highlight on the left so mirroring is obvious.
                let left_accent = ((1.0 - fx) * 0.35).clamp(0.0, 0.35);
                let r = (36.0 + 70.0 * fx + 95.0 * glow + 75.0 * left_accent).clamp(0.0, 255.0);
                let g = (42.0 + 52.0 * (1.0 - fy) + 80.0 * glow).clamp(0.0, 255.0);
                let b = (58.0 + 68.0 * fy + 60.0 * glow).clamp(0.0, 255.0);
                (r as u8, g as u8, b as u8)
            } else {
                // Cool Tahoe aurora studio backdrop for remote participant preview.
                let wave = 0.5 + 0.5 * ((fx * 4.5 + phase).sin() * (fy * 3.0).cos());
                let r = (18.0 + 36.0 * fy + 64.0 * glow + 26.0 * wave).clamp(0.0, 255.0);
                let g = (34.0 + 78.0 * (1.0 - fy) + 92.0 * glow + 34.0 * wave).clamp(0.0, 255.0);
                let b = (68.0 + 110.0 * fx + 78.0 * glow + 28.0 * wave).clamp(0.0, 255.0);
                (r as u8, g as u8, b as u8)
            };
            let idx = ((y as usize) * (w as usize) + (x as usize)) * 4;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 255;
        }
    }
    FaceTimeVideoFrame::new(w, h, rgba)
}

fn mock_capabilities(pq3: bool) -> StoredCapabilities {
    StoredCapabilities {
        ngm_version: Some(if pq3 { 16 } else { 10 }),
        ec_version: Some(3),
        kt_version: if pq3 { Some(3) } else { None },
        supports_ack_v1: true,
        supports_emoji_tapbacks: pq3,
        supports_typing: true,
        supports_certified_delivery: true,
        supports_media_v2: true,
        supports_balloons: true,
        supports_send_later: pq3,
    }
}

fn make_peer_device(
    participant: &str,
    token_prefix: &str,
    tetra: bool,
    ngm: bool,
    capabilities: StoredCapabilities,
) -> StoredPeerDevice {
    StoredPeerDevice {
        participant: participant.to_owned(),
        push_token_hex: format!("{token_prefix}00112233445566778899aabb"),
        session_token_hex: format!("ff{token_prefix}9988776655443322"),
        supports_tetra: tetra,
        supports_ngm: ngm,
        capabilities,
        linked_uris: vec![participant.to_owned()],
        updated_at_s: 1_798_062_000,
    }
}

fn build_mock_contacts() -> HashMap<String, ContactEntry> {
    let entries = [
        ContactEntry {
            uri: MOCK_ALICE_CHAT.to_owned(),
            display_name: "Alice Chen".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 1,
        },
        ContactEntry {
            uri: MOCK_MAYA_CHAT.to_owned(),
            display_name: "Maya Lin".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 2,
        },
        ContactEntry {
            uri: MOCK_JORDAN_CHAT.to_owned(),
            display_name: "Jordan Park".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 4,
        },
        ContactEntry {
            uri: MOCK_SAM_CHAT.to_owned(),
            display_name: "Sam Patel".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 3,
        },
        ContactEntry {
            uri: MOCK_ELENA_CHAT.to_owned(),
            display_name: "Elena Rostova".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 5,
        },
        ContactEntry {
            uri: MOCK_SELF_HANDLE.to_owned(),
            display_name: "Me".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 1,
        },
    ];
    entries.into_iter().map(|c| (c.uri.clone(), c)).collect()
}

fn build_mock_doctor(asset_dir: &Path) -> DoctorReport {
    DoctorReport {
        state_dir: asset_dir.to_path_buf(),
        adi_provisioned: true,
        login_dsid: Some("1009842155".to_owned()),
        mme_present: true,
        ids_auth_valid_days: Some(342),
        push_mode: Some("apple-sep-baa".to_owned()),
        push_valid_days: Some(361),
        ids_cert_valid_days: Some(88),
        pq3_fingerprint: Some("PQ3-MLKEM768-4F9A:8B2C:1E70:9D44".to_owned()),
        sep_available: true,
        live_ids_verified: Some(true),
        pcs_messages3_present: true,
    }
}

fn ns(unix_s: u64) -> Option<u64> {
    Some(unix_s.saturating_mul(1_000_000_000))
}

fn build_mock_chats_and_messages(
    now_s: u64,
    alice_photo_path: &Path,
    group_photo_path: &Path,
) -> (Vec<ChatSummary>, HashMap<String, Vec<MessageItem>>) {
    let pq3_caps = mock_capabilities(true);
    let ngm_caps = mock_capabilities(false);

    let alice_photo_size = std::fs::metadata(alice_photo_path)
        .map(|m| m.len())
        .unwrap_or(168_100);
    let group_photo_size = std::fs::metadata(group_photo_path)
        .map(|m| m.len())
        .unwrap_or(151_300);

    // 1. Alice Chen (1:1 PQ3 thread covering QA scenarios 01, 02, 03, 05, 06, 11)
    let alice_msgs = vec![
        MessageItem {
            guid: "MSG-ALICE-01".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Hey! Are we still on for coffee later?".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(1320)),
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
        },
        MessageItem {
            guid: "MSG-ALICE-02".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("That sunset from the rooftop looked unreal 🔥".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(1290)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: vec![
                ActiveReaction {
                    sender: MOCK_SELF_HANDLE.to_owned(),
                    is_from_me: true,
                    reaction: Reaction::Heart,
                },
                ActiveReaction {
                    sender: MOCK_ALICE_CHAT.to_owned(),
                    is_from_me: false,
                    reaction: Reaction::Like,
                },
                ActiveReaction {
                    sender: MOCK_MAYA_CHAT.to_owned(),
                    is_from_me: false,
                    reaction: Reaction::Like,
                },
                ActiveReaction {
                    sender: MOCK_ALICE_CHAT.to_owned(),
                    is_from_me: false,
                    reaction: Reaction::Emoji("🚀".to_owned()),
                },
            ],
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        // Clustered outgoing blue messages (First, Middle, Last -> 2pt gaps, tail on last)
        MessageItem {
            guid: "MSG-ME-01".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Just wrapped up early, heading over now!".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(900)),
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
        },
        MessageItem {
            guid: "MSG-ME-02".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Grabbing a table by the window before it fills up.".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(875)),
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
        },
        MessageItem {
            guid: "MSG-ME-03".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Let me know if you want an iced matcha or a cortado.".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(850)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: vec![
                ActiveReaction {
                    sender: MOCK_ALICE_CHAT.to_owned(),
                    is_from_me: false,
                    reaction: Reaction::Heart,
                },
                ActiveReaction {
                    sender: MOCK_ALICE_CHAT.to_owned(),
                    is_from_me: false,
                    reaction: Reaction::Emoji("✨".to_owned()),
                },
            ],
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Read {
                timestamp_ns: ns(now_s.saturating_sub(800)),
            },
            read_by: vec![MOCK_ALICE_CHAT.to_owned()],
        },
        // Inline procedural PNG photo (for Lightbox & refraction tests)
        MessageItem {
            guid: "MSG-ALICE-PHOTO".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Took this on the walk over — the sky went crazy tonight!".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(620)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: vec![StoredAttachment {
                guid: "ATT-ALICE-PHOTO-1".to_owned(),
                filename: Some("sunset_sky.png".to_owned()),
                mime_type: Some("image/png".to_owned()),
                uti: Some("public.png".to_owned()),
                mmcs_url: None,
                mmcs_owner: None,
                size: Some(alice_photo_size),
                local_path: Some(alice_photo_path.to_string_lossy().into_owned()),
                ..Default::default()
            }],
            balloon: None,
            link_preview_image_path: None,
            active_reactions: vec![ActiveReaction {
                sender: MOCK_SELF_HANDLE.to_owned(),
                is_from_me: true,
                reaction: Reaction::Heart,
            }],
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        // Inline reply referencing MSG-ALICE-02
        MessageItem {
            guid: "MSG-ME-REPLY".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Wait till you see the view from the east side too!".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(540)),
            verified_pq3: true,
            reply_to_guid: Some("MSG-ALICE-02".to_owned()),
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
        },
        // Edited message with 2 prior StoredEdit versions
        MessageItem {
            guid: "MSG-ME-EDITED".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Just parked right around the corner, see you in 5.".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(360)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: vec![
                StoredEdit {
                    text: "Leaving the apartment now, see you in 15.".to_owned(),
                    part_index: 0,
                    timestamp_ns: ns(now_s.saturating_sub(350)),
                },
                StoredEdit {
                    text: "Almost there, stuck at the light.".to_owned(),
                    part_index: 0,
                    timestamp_ns: ns(now_s.saturating_sub(320)),
                },
            ],
            unsent: false,
            delivery: DeliveryStatus::Read {
                timestamp_ns: ns(now_s.saturating_sub(300)),
            },
            read_by: vec![MOCK_ALICE_CHAT.to_owned()],
        },
        // Unsent message tombstone
        MessageItem {
            guid: "MSG-ALICE-UNSENT".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: None,
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(240)),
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
            unsent: true,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        // Jumbo single-emoji message
        MessageItem {
            guid: "MSG-ME-JUMBO".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("🔥".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(150)),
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
            delivery: DeliveryStatus::Read {
                timestamp_ns: ns(now_s.saturating_sub(120)),
            },
            read_by: vec![MOCK_ALICE_CHAT.to_owned()],
        },
        // Latest outgoing message with Delivered receipt
        MessageItem {
            guid: "MSG-ME-LAST".to_owned(),
            chat_id: MOCK_ALICE_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Order's in — grabbed us two croissants too!".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(45)),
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
        },
    ];

    // 2. Silicon Linux Team (4-person Group Chat covering QA scenarios 04 & 10)
    let group_participants = vec![
        MOCK_ALICE_CHAT.to_owned(),
        MOCK_MAYA_CHAT.to_owned(),
        MOCK_JORDAN_CHAT.to_owned(),
        MOCK_SELF_HANDLE.to_owned(),
    ];
    let audio_peaks: Vec<f32> = (0..36)
        .map(|i| {
            let phase = i as f32 * 0.42;
            (0.24 + 0.36 * phase.sin().abs() + 0.30 * (phase * 1.9 + 0.7).cos().abs())
                .clamp(0.15, 0.98)
        })
        .collect();

    let group_msgs = vec![
        MessageItem {
            guid: "MSG-GRP-01".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Morning everyone! Still down for the coast drive on Saturday?".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(1600)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: None,
            link_preview_image_path: None,
            active_reactions: vec![ActiveReaction {
                sender: MOCK_JORDAN_CHAT.to_owned(),
                is_from_me: false,
                reaction: Reaction::Like,
            }],
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        MessageItem {
            guid: "MSG-GRP-PHOTO".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_MAYA_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Found this trail overlook about 20 mins past the beach:".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(1420)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: vec![StoredAttachment {
                guid: "ATT-GRP-PHOTO-1".to_owned(),
                filename: Some("coast_overlook.png".to_owned()),
                mime_type: Some("image/png".to_owned()),
                uti: Some("public.png".to_owned()),
                mmcs_url: None,
                mmcs_owner: None,
                size: Some(group_photo_size),
                local_path: Some(group_photo_path.to_string_lossy().into_owned()),
                ..Default::default()
            }],
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        MessageItem {
            guid: "MSG-GRP-AUDIO".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_JORDAN_CHAT.to_owned(),
            is_from_me: false,
            text: Some("0:14".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(1100)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: true,
            audio_peaks: Some(audio_peaks),
            attachments: vec![StoredAttachment {
                guid: "ATT-GRP-AUDIO-1".to_owned(),
                filename: Some("voice_note_014.caf".to_owned()),
                mime_type: Some("audio/x-caf".to_owned()),
                uti: Some("com.apple.coreaudio-format".to_owned()),
                mmcs_url: None,
                mmcs_owner: None,
                size: Some(48_320),
                local_path: None,
                ..Default::default()
            }],
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        MessageItem {
            guid: "MSG-GRP-PDF".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Uploaded the weekend itinerary and trail map.".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(820)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: vec![StoredAttachment {
                guid: "ATT-GRP-PDF-1".to_owned(),
                filename: Some("weekend_itinerary.pdf".to_owned()),
                mime_type: Some("application/pdf".to_owned()),
                uti: Some("com.adobe.pdf".to_owned()),
                mmcs_url: None,
                mmcs_owner: None,
                size: Some(2_480_128),
                local_path: None,
                ..Default::default()
            }],
            balloon: None,
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: vec![MOCK_ALICE_CHAT.to_owned(), MOCK_MAYA_CHAT.to_owned()],
        },
        MessageItem {
            guid: "MSG-GRP-URL".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_ALICE_CHAT.to_owned(),
            is_from_me: false,
            text: Some("https://coastline.example/big-sur-guide".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(480)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: Some(ParsedBalloon::UrlPreview(UrlPreviewPayload {
                url: "https://coastline.example/big-sur-guide".to_owned(),
                original_url: Some("https://coastline.example/big-sur-guide".to_owned()),
                title: Some("Big Sur Weekend Guide — Best Stops & Coffee".to_owned()),
                summary: Some(
                    "Scenic overlooks, bakery stops, and sunset spots along Highway 1."
                        .to_owned(),
                ),
                site_name: Some("coastline.example".to_owned()),
                image_data: None,
                participants: group_participants.clone(),
                group_id: Some(MOCK_GROUP_CHAT.to_owned()),
                group_name: Some("Weekend Plans".to_owned()),
            })),
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
        MessageItem {
            guid: "MSG-GRP-POLL".to_owned(),
            chat_id: MOCK_GROUP_CHAT.to_owned(),
            sender: MOCK_MAYA_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Where should we grab dinner?".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(180)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: None,
            is_audio_message: false,
            audio_peaks: None,
            attachments: Vec::new(),
            balloon: Some(ParsedBalloon::Poll(PollPayload {
                poll_id: "poll-weekend-01".to_owned(),
                question: "Where should we grab dinner?".to_owned(),
                options: vec![
                    PollOption {
                        id: "opt-1".to_owned(),
                        label: "Wood-fired pizza".to_owned(),
                        voters: vec![MOCK_ALICE_CHAT.to_owned(), MOCK_MAYA_CHAT.to_owned()],
                    },
                    PollOption {
                        id: "opt-2".to_owned(),
                        label: "Ramen bar downtown".to_owned(),
                        voters: vec![MOCK_JORDAN_CHAT.to_owned()],
                    },
                    PollOption {
                        id: "opt-3".to_owned(),
                        label: "Tacos by the pier".to_owned(),
                        voters: vec![MOCK_SELF_HANDLE.to_owned()],
                    },
                ],
                allow_multiple: false,
            })),
            link_preview_image_path: None,
            active_reactions: Vec::new(),
            edits: Vec::new(),
            unsent: false,
            delivery: DeliveryStatus::Delivered,
            read_by: Vec::new(),
        },
    ];

    // 3. Maya Lin (Pinned #3 — rich text + Confetti screen effect)
    let maya_msgs = vec![
        MessageItem {
            guid: "MSG-MAYA-01".to_owned(),
            chat_id: MOCK_MAYA_CHAT.to_owned(),
            sender: MOCK_MAYA_CHAT.to_owned(),
            is_from_me: false,
            text: Some("Got the cabin booked and the weather looks perfect!".to_owned()),
            subject: Some("Saturday Trip".to_owned()),
            rich_runs: vec![
                RichTextRun {
                    text: "Got the cabin booked and the weather looks ".to_owned(),
                    bold: false,
                    ..Default::default()
                },
                RichTextRun {
                    text: "perfect".to_owned(),
                    bold: true,
                    effect: Some(TextEffect::Bloom),
                    ..Default::default()
                },
                RichTextRun {
                    text: "!".to_owned(),
                    italic: true,
                    ..Default::default()
                },
            ],
            timestamp_ns: ns(now_s.saturating_sub(4200)),
            verified_pq3: true,
            reply_to_guid: None,
            effect: Some(MessageEffect::Confetti),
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
        },
        MessageItem {
            guid: "MSG-MAYA-02".to_owned(),
            chat_id: MOCK_MAYA_CHAT.to_owned(),
            sender: MOCK_SELF_HANDLE.to_owned(),
            is_from_me: true,
            text: Some("Awesome — bringing the camera and snacks.".to_owned()),
            subject: None,
            rich_runs: Vec::new(),
            timestamp_ns: ns(now_s.saturating_sub(4000)),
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
            delivery: DeliveryStatus::Read {
                timestamp_ns: ns(now_s.saturating_sub(3950)),
            },
            read_by: vec![MOCK_MAYA_CHAT.to_owned()],
        },
    ];

    // 4. Jordan Park (Pinned #4)
    let jordan_msgs = vec![MessageItem {
        guid: "MSG-JORDAN-01".to_owned(),
        chat_id: MOCK_JORDAN_CHAT.to_owned(),
        sender: MOCK_JORDAN_CHAT.to_owned(),
        is_from_me: false,
        text: Some("Did you end up trying that new bakery on 4th?".to_owned()),
        subject: None,
        rich_runs: Vec::new(),
        timestamp_ns: ns(now_s.saturating_sub(7200)),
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
    }];

    // 5. Sam Patel (Unpinned #5 — NGM-EC classical encryption tier)
    let sam_msgs = vec![MessageItem {
        guid: "MSG-SAM-01".to_owned(),
        chat_id: MOCK_SAM_CHAT.to_owned(),
        sender: MOCK_SAM_CHAT.to_owned(),
        is_from_me: false,
        text: Some("Just landed! Text me whenever you're free to catch up.".to_owned()),
        subject: None,
        rich_runs: Vec::new(),
        timestamp_ns: ns(now_s.saturating_sub(86_400)),
        verified_pq3: false,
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
    }];

    // 6. Elena Rostova (Unpinned #6)
    let elena_msgs = vec![MessageItem {
        guid: "MSG-ELENA-01".to_owned(),
        chat_id: MOCK_ELENA_CHAT.to_owned(),
        sender: MOCK_ELENA_CHAT.to_owned(),
        is_from_me: false,
        text: Some("Are we still on for bouldering tomorrow evening?".to_owned()),
        subject: None,
        rich_runs: Vec::new(),
        timestamp_ns: ns(now_s.saturating_sub(172_800)),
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
    }];

    let chats = vec![
        ChatSummary {
            id: MOCK_ALICE_CHAT.to_owned(),
            display_title: "Alice Chen".to_owned(),
            participants: vec![MOCK_ALICE_CHAT.to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: alice_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: alice_msgs.last().map(preview_for_message).unwrap_or_default(),
            unread_count: 1,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: vec![
                make_peer_device(MOCK_ALICE_CHAT, "a4f91c20", true, true, pq3_caps.clone()),
                make_peer_device(MOCK_ALICE_CHAT, "b82d44ef", true, true, pq3_caps.clone()),
            ],
        },
        ChatSummary {
            id: MOCK_GROUP_CHAT.to_owned(),
            display_title: "Weekend Plans".to_owned(),
            participants: group_participants,
            is_group: true,
            group_id: Some(MOCK_GROUP_CHAT.to_owned()),
            group_version: 3,
            group_photo_path: None,
            last_message_ns: group_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: "Maya: Poll: Where should we grab dinner?".to_owned(),
            unread_count: 2,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: vec![
                make_peer_device(MOCK_ALICE_CHAT, "a4f91c20", true, true, pq3_caps.clone()),
                make_peer_device(MOCK_MAYA_CHAT, "91c3de04", true, true, pq3_caps.clone()),
                make_peer_device(MOCK_JORDAN_CHAT, "7f02aa81", true, true, pq3_caps.clone()),
            ],
        },
        ChatSummary {
            id: MOCK_MAYA_CHAT.to_owned(),
            display_title: "Maya Lin".to_owned(),
            participants: vec![MOCK_MAYA_CHAT.to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: maya_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: maya_msgs.last().map(preview_for_message).unwrap_or_default(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: vec![make_peer_device(
                MOCK_MAYA_CHAT,
                "91c3de04",
                true,
                true,
                pq3_caps.clone(),
            )],
        },
        ChatSummary {
            id: MOCK_JORDAN_CHAT.to_owned(),
            display_title: "Jordan Park".to_owned(),
            participants: vec![MOCK_JORDAN_CHAT.to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: jordan_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: jordan_msgs.last().map(preview_for_message).unwrap_or_default(),
            unread_count: 1,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: vec![make_peer_device(
                MOCK_JORDAN_CHAT,
                "7f02aa81",
                true,
                true,
                pq3_caps.clone(),
            )],
        },
        ChatSummary {
            id: MOCK_SAM_CHAT.to_owned(),
            display_title: "Sam Patel".to_owned(),
            participants: vec![MOCK_SAM_CHAT.to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: sam_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: sam_msgs.last().map(preview_for_message).unwrap_or_default(),
            unread_count: 0,
            encryption: EncryptionTier::NgmEc,
            peer_devices: vec![make_peer_device(
                MOCK_SAM_CHAT,
                "c8104a99",
                false,
                true,
                ngm_caps,
            )],
        },
        ChatSummary {
            id: MOCK_ELENA_CHAT.to_owned(),
            display_title: "Elena Rostova".to_owned(),
            participants: vec![MOCK_ELENA_CHAT.to_owned()],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: elena_msgs.last().and_then(|m| m.timestamp_ns),
            last_preview: elena_msgs.last().map(preview_for_message).unwrap_or_default(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: vec![make_peer_device(
                MOCK_ELENA_CHAT,
                "4418ce72",
                true,
                true,
                pq3_caps,
            )],
        },
    ];

    let mut messages = HashMap::new();
    messages.insert(MOCK_ALICE_CHAT.to_owned(), alice_msgs);
    messages.insert(MOCK_GROUP_CHAT.to_owned(), group_msgs);
    messages.insert(MOCK_MAYA_CHAT.to_owned(), maya_msgs);
    messages.insert(MOCK_JORDAN_CHAT.to_owned(), jordan_msgs);
    messages.insert(MOCK_SAM_CHAT.to_owned(), sam_msgs);
    messages.insert(MOCK_ELENA_CHAT.to_owned(), elena_msgs);

    (chats, messages)
}

fn resolve_mock_asset_dir() -> PathBuf {
    let dir = std::env::var_os("XDG_CACHE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir)
        .join("enclave-messages-mock");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Generate a valid, vivid procedural RGBA PNG on disk using pure Rust (zero extra dependencies).
pub fn write_demo_png(
    path: &Path,
    width: u32,
    height: u32,
    trace_variant: bool,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut raw_scanlines = Vec::with_capacity((width as usize * 4 + 1) * height as usize);
    for y in 0..height {
        raw_scanlines.push(0u8); // Filter type 0 (None)
        let fy = y as f32 / height.max(1) as f32;
        for x in 0..width {
            let fx = x as f32 / width.max(1) as f32;
            let (r, g, b) = if !trace_variant {
                // Northern lights sunset & crystalline glass ribbon
                let wave =
                    ((fx * std::f32::consts::TAU * 1.4 + fy * 2.5).sin() * 0.5 + 0.5).powf(1.6);
                let glow = (1.0 - ((fx - 0.65).powi(2) + (fy - 0.35).powi(2)).sqrt() * 1.6)
                    .clamp(0.0, 1.0);
                let r = (24.0 + 185.0 * glow + 75.0 * fy * (1.0 - fx) + 45.0 * wave).clamp(0.0, 255.0);
                let g = (48.0 + 170.0 * wave + 65.0 * glow * (1.0 - fy)).clamp(0.0, 255.0);
                let b = (115.0 + 135.0 * (1.0 - fy * 0.4) + 30.0 * wave).clamp(0.0, 255.0);
                (r as u8, g as u8, b as u8)
            } else {
                // Dark GPU trace plot with neon cyan/emerald/amber bars
                let bar_band = ((fx * 16.0).floor() as u32) % 3;
                let bar_h = 0.25 + 0.55 * ((fx * 19.0).sin().abs());
                let in_bar = (1.0 - fy) < bar_h && ((fx * 16.0).fract() > 0.18);
                if in_bar {
                    match bar_band {
                        0 => (42, 168, 255),
                        1 => (48, 214, 118),
                        _ => (255, 164, 52),
                    }
                } else {
                    let bg = (18.0 + 20.0 * fy) as u8;
                    (bg, bg.saturating_add(4), bg.saturating_add(14))
                }
            };
            raw_scanlines.extend_from_slice(&[r, g, b, 255]);
        }
    }

    let png = encode_png_rgba(width, height, &raw_scanlines);
    std::fs::write(path, png)
}

fn encode_png_rgba(width: u32, height: u32, scanlines: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(scanlines.len() + 128);
    // PNG signature
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    // IHDR chunk
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type: RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT chunk (zlib stream with uncompressed DEFLATE stored blocks)
    let mut zlib = Vec::with_capacity(scanlines.len() + (scanlines.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: FCHECK so (0x78*256 + 0x01) % 31 == 0
    let mut offset = 0usize;
    while offset < scanlines.len() {
        let chunk_len = (scanlines.len() - offset).min(65_535);
        let is_final = offset + chunk_len >= scanlines.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&scanlines[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    let adler = adler32(scanlines);
    zlib.extend_from_slice(&adler.to_be_bytes());
    write_png_chunk(&mut out, b"IDAT", &zlib);

    // IEND chunk
    write_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}
