//! Normalized UI view-models and root [`UiState`] container.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use imsg::balloons::ParsedBalloon;
use imsg::message_ops::{MessageEffect, Reaction, RichTextRun, UrlPreviewPayload};
use imsg::store::{StoredAttachment, StoredEdit, StoredPeerDevice};
use rust_glass::prelude::Rect;

use crate::facetime::{FaceTimeCallInfo, FaceTimeCallPhase};
use crate::protocol::{
    BackendEvent, ConnectionState, EscrowDeviceSummary, ReachabilityState, ServiceType,
    SmsForwardingStatus,
};
use crate::theme::{AppearanceMode, QualityPreset};

/// Key used in `UiState::drafts` while composing a brand-new conversation.
pub const NEW_CHAT_DRAFT_KEY: &str = "__new_chat__";

/// Local contact metadata persisted in `$IMSG_STATE_DIR/contacts.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContactEntry {
    pub uri: String,
    pub display_name: String,
    pub nickname: Option<String>,
    pub avatar_path: Option<PathBuf>,
    pub color_seed: u8,
}

/// Highest verified end-to-end encryption tier for a conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionTier {
    Pq3Tetra,
    NgmEc,
    LegacyPair,
    Unknown,
}

/// Sidebar & header summary view-model for a single conversation.
#[derive(Clone, Debug)]
pub struct ChatSummary {
    pub id: String,
    pub display_title: String,
    pub participants: Vec<String>,
    pub is_group: bool,
    pub group_id: Option<String>,
    pub group_version: u64,
    pub group_photo_path: Option<PathBuf>,
    pub last_message_ns: Option<u64>,
    pub last_preview: String,
    pub unread_count: u64,
    pub encryption: EncryptionTier,
    pub peer_devices: Vec<StoredPeerDevice>,
}

/// Visual position of a message inside a consecutive same-sender cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterPos {
    Solo,
    First,
    Middle,
    Last,
}

/// Delivery & receipt status for an outgoing message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStatus {
    Sending,
    Sent,
    Delivered,
    Read { timestamp_ns: Option<u64> },
    Played { timestamp_ns: Option<u64> },
    Failed,
}

/// Reduced active Tapback reaction on a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveReaction {
    pub sender: String,
    pub is_from_me: bool,
    pub reaction: Reaction,
}

/// Normalized timeline message item ready for painting.
#[derive(Clone, Debug)]
pub struct MessageItem {
    pub guid: String,
    pub chat_id: String,
    pub sender: String,
    pub is_from_me: bool,
    pub text: Option<String>,
    pub subject: Option<String>,
    pub rich_runs: Vec<RichTextRun>,
    pub timestamp_ns: Option<u64>,
    pub verified_pq3: bool,
    pub reply_to_guid: Option<String>,
    pub effect: Option<MessageEffect>,
    pub is_audio_message: bool,
    pub audio_peaks: Option<Vec<f32>>, // 36 normalized 0.0..=1.0 waveform bars
    pub attachments: Vec<StoredAttachment>,
    pub balloon: Option<ParsedBalloon>,
    pub link_preview_image_path: Option<PathBuf>,
    pub active_reactions: Vec<ActiveReaction>,
    pub edits: Vec<StoredEdit>,
    pub unsent: bool,
    pub delivery: DeliveryStatus,
    pub read_by: Vec<String>,
}

/// Flattened row inside the virtualized chat timeline.
#[derive(Clone, Debug)]
pub enum TimelineRow {
    DateDivider {
        label_bold: String,
        label_time: String,
    },
    SystemEvent {
        text: String,
    },
    Message {
        item: MessageItem,
        cluster: ClusterPos,
        show_sender_label: bool,
        show_avatar: bool,
    },
    TypingIndicator {
        senders: Vec<String>,
    },
}

/// Per-conversation composer draft state (persisted in `ui_state.json`).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct DraftState {
    pub text: String,
    pub subject: Option<String>,
    pub show_subject: bool,
    pub reply_to_guid: Option<String>,
    pub editing_guid: Option<String>,
    pub staged_files: Vec<PathBuf>,
    pub pending_effect: Option<String>,
    pub show_rich_toolbar: bool,
    pub active_bold: bool,
    pub active_italic: bool,
    pub active_underline: bool,
    pub active_strikethrough: bool,
    pub active_text_effect: Option<String>,
}

impl DraftState {
    /// Returns `true` when the draft has no text, subject, or staged attachments.
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && self.subject.as_deref().is_none_or(|s| s.trim().is_empty())
            && self.staged_files.is_empty()
    }

    /// Clear text, banners, staged attachments, and pending effect after send.
    pub fn clear_after_send(&mut self) {
        self.text.clear();
        self.subject = None;
        self.reply_to_guid = None;
        self.editing_guid = None;
        self.staged_files.clear();
        self.pending_effect = None;
    }
}

/// Diagnostic snapshot of all 8 `imsg` subsystems.
#[derive(Clone, Debug, Default)]
pub struct DoctorReport {
    pub state_dir: PathBuf,
    pub adi_provisioned: bool,
    pub login_dsid: Option<String>,
    pub mme_present: bool,
    pub ids_auth_valid_days: Option<i64>,
    pub push_mode: Option<String>,
    pub push_valid_days: Option<i64>,
    pub ids_cert_valid_days: Option<i64>,
    pub pq3_fingerprint: Option<String>,
    pub sep_available: bool,
    pub live_ids_verified: Option<bool>,
    pub pcs_messages3_present: bool,
}

/// Widget rectangle registry for deterministic Headless Visual QA interaction & assertions.
#[derive(Clone, Debug, Default)]
pub struct Marks(pub HashMap<String, Rect>);

impl Marks {
    pub fn set(&mut self, name: impl Into<String>, rect: Rect) {
        self.0.insert(name.into(), rect);
    }

    pub fn get(&self, name: &str) -> Option<Rect> {
        self.0.get(name).copied()
    }
}

/// Cached normalized lookup tables over `UiState::contacts` for O(1) hit & miss queries.
#[derive(Clone, Debug, Default)]
struct ContactLookupIndex {
    built: bool,
    built_len: usize,
    built_revision: u64,
    norm_lower: HashMap<String, String>,
    phone_suffix: HashMap<([u8; 10], usize), Option<String>>,
}

/// Per-chat O(1) GUID -> Vec index map validated cheaply against `(len, first_guid, last_guid)`
/// so direct test/composer mutations to `UiState::messages_by_chat` never read stale positions.
#[derive(Clone, Debug, Default)]
struct ChatMessageIndex {
    len: usize,
    first_guid: Option<String>,
    last_guid: Option<String>,
    by_core_guid: HashMap<String, usize>,
}

impl ChatMessageIndex {
    fn from_list(list: &[MessageItem]) -> Self {
        let mut by_core_guid = HashMap::with_capacity(list.len());
        for (idx, msg) in list.iter().enumerate() {
            by_core_guid.insert(core_guid_upper(&msg.guid), idx);
        }
        Self {
            len: list.len(),
            first_guid: list.first().map(|m| m.guid.clone()),
            last_guid: list.last().map(|m| m.guid.clone()),
            by_core_guid,
        }
    }

    fn is_fresh(&self, list: &[MessageItem]) -> bool {
        self.len == list.len()
            && self.first_guid.as_deref() == list.first().map(|m| m.guid.as_str())
            && self.last_guid.as_deref() == list.last().map(|m| m.guid.as_str())
    }

    /// Detect the common optimistic-send case where a single message was pushed directly
    /// onto `messages_by_chat` outside `apply_backend_event`, allowing O(1) incremental catch-up.
    fn is_single_append(&self, list: &[MessageItem]) -> bool {
        if list.len() != self.len.saturating_add(1) {
            return false;
        }
        if self.len == 0 {
            return true;
        }
        self.first_guid.as_deref() == list.first().map(|m| m.guid.as_str())
            && self.last_guid.as_deref() == list.get(self.len - 1).map(|m| m.guid.as_str())
    }

    fn record_push(&mut self, guid: &str, new_pos: usize) {
        if self.len == 0 {
            self.first_guid = Some(guid.to_owned());
        }
        self.last_guid = Some(guid.to_owned());
        self.len = new_pos + 1;
        self.by_core_guid.insert(core_guid_upper(guid), new_pos);
    }
}

/// Cached O(1) per-chat and cross-chat GUID lookup index over `UiState::messages_by_chat`.
#[derive(Clone, Debug, Default)]
struct MessageLookupIndex {
    per_chat: HashMap<String, ChatMessageIndex>,
    global_chat_hint: HashMap<String, String>,
}

impl MessageLookupIndex {
    fn clear(&mut self) {
        self.per_chat.clear();
        self.global_chat_hint.clear();
    }

    fn rebuild_chat(&mut self, chat_id: &str, list: &[MessageItem]) {
        let idx = ChatMessageIndex::from_list(list);
        for key in idx.by_core_guid.keys() {
            self.global_chat_hint
                .insert(key.clone(), chat_id.to_owned());
        }
        self.per_chat.insert(chat_id.to_owned(), idx);
    }

    fn sync_chat(&mut self, chat_id: &str, list: &[MessageItem]) {
        if let Some(existing) = self.per_chat.get_mut(chat_id) {
            if existing.is_fresh(list) {
                return;
            }
            if existing.is_single_append(list)
                && let Some(last) = list.last()
            {
                let pos = list.len() - 1;
                let key = core_guid_upper(&last.guid);
                existing.record_push(&last.guid, pos);
                self.global_chat_hint.insert(key, chat_id.to_owned());
                return;
            }
        }
        self.rebuild_chat(chat_id, list);
    }
}

fn core_guid_upper(raw: &str) -> String {
    extract_core_guid(raw).to_ascii_uppercase()
}

fn cmp_chat_order(a: &ChatSummary, b: &ChatSummary) -> std::cmp::Ordering {
    b.last_message_ns
        .cmp(&a.last_message_ns)
        .then_with(|| a.id.cmp(&b.id))
}

fn reposition_chat_sorted(chats: &mut [ChatSummary], mut idx: usize) {
    while idx > 0 && cmp_chat_order(&chats[idx], &chats[idx - 1]).is_lt() {
        chats.swap(idx, idx - 1);
        idx -= 1;
    }
    while idx + 1 < chats.len() && cmp_chat_order(&chats[idx + 1], &chats[idx]).is_lt() {
        chats.swap(idx, idx + 1);
        idx += 1;
    }
}

/// Extract trailing 9..=10 ASCII digits of a phone-like handle without heap allocation.
fn phone_suffix10(raw_uri: &str) -> Option<([u8; 10], usize)> {
    let raw = raw_uri.strip_prefix("tel:").unwrap_or(raw_uri);
    if raw.contains('@') {
        return None;
    }
    let mut ring = [0u8; 10];
    let mut total = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_digit() {
            ring[total % 10] = b;
            total += 1;
        }
    }
    if total < 9 {
        return None;
    }
    let len = total.min(10);
    let mut out = [0u8; 10];
    if total <= 10 {
        out[..len].copy_from_slice(&ring[..len]);
    } else {
        let start = total % 10;
        let first = 10 - start;
        out[..first].copy_from_slice(&ring[start..10]);
        out[first..10].copy_from_slice(&ring[..start]);
    }
    Some((out, len))
}

/// Shared UI state consumed by sidebar, timeline, composer, modals, and app shell.
pub struct UiState {
    pub self_handle: Option<String>,
    pub connection: ConnectionState,
    pub doctor: DoctorReport,
    pub chats: Vec<ChatSummary>,
    pub messages_by_chat: HashMap<String, Vec<MessageItem>>,
    pub contacts: HashMap<String, ContactEntry>,
    pub reachability_cache: HashMap<String, ReachabilityState>,
    pub selected_chat_id: Option<String>,
    pub composing_new_chat: bool,
    pub new_chat_recipients: Vec<String>,
    pub new_chat_input: String,
    pub pinned_chat_ids: Vec<String>,
    pub muted_chat_ids: HashSet<String>,
    pub search_query: String,
    pub in_chat_search_query: Option<String>,
    pub drafts: HashMap<String, DraftState>,
    pub active_typers: HashMap<String, Vec<(String, u64)>>, // chat_id -> [(sender, expires_ms)]
    pub expanded_edit_guids: HashSet<String>,
    pub active_tapback_target: Option<(String, Rect)>,
    pub lightbox_target: Option<(String, String, PathBuf)>, // (msg_guid, att_guid, path)
    pub group_info_open: bool,
    pub settings_open: bool,
    pub setup_wizard_open: bool,
    pub icloud_unlock_open: bool,
    pub sidebar_width: f32,
    pub appearance: AppearanceMode,
    pub quality_preset: QualityPreset,
    pub glass_tint: f32,
    pub send_read_receipts: bool,
    pub notifications_enabled: bool,
    pub show_notification_previews: bool,
    pub auto_sync_icloud: bool,
    pub active_screen_effect: Option<(MessageEffect, f64)>, // (effect, started_at_ctx_time)
    pub highlighted_guid: Option<(String, f64)>,
    pub scroll_to_guid_req: Option<String>,
    pub cloudkit_sync_status: (usize, bool, String),
    pub escrow_devices: Vec<EscrowDeviceSummary>,
    pub escrow_loading: bool,
    pub escrow_error: Option<String>,
    pub pcs_recovery_running: bool,
    pub pcs_recovery_result: Option<(bool, String)>,
    pub pcs_recovery_needs_apple_password: bool,
    pub pcs_recovery_needs_twofa: bool,
    pub auto_download_requested: HashSet<String>,
    pub downloading_attachments: HashMap<String, f32>,
    pub apple_import_running: bool,
    pub apple_import_status: Option<String>,
    pub apple_import_needs_password: bool,
    pub apple_import_copy_attachments: bool,
    pub apple_import_pending_path: Option<PathBuf>,
    pub diagnostic_log_path: Option<PathBuf>,
    pub diagnostic_recent_errors: Vec<String>,
    pub diagnostic_error_count: usize,
    pub active_facetime_call: Option<FaceTimeCallInfo>,
    pub incoming_facetime_call: Option<FaceTimeCallInfo>,
    pub last_facetime_link: Option<(String, Option<String>)>,
    pub marks: Marks,
    /// Monotonic revision bumped whenever messages, attachments, chats, or contacts mutate
    /// (excludes ephemeral typing indicators so background typing never invalidates caches).
    pub data_revision: u64,
    /// Monotonic revision bumped on full snapshot reloads (`InitialSnapshot`).
    pub global_snapshot_revision: u64,
    /// Per-chat monotonic revision so background-chat events never rebuild the active timeline.
    pub chat_revisions: HashMap<String, u64>,
    /// Monotonic revision bumped whenever `chats`, pins, mutes, or contacts mutate.
    pub chats_revision: u64,
    /// Human-readable send failure reasons keyed by uppercase core GUID.
    pub failed_send_reasons: HashMap<String, String>,
    /// Remote recipients that confirmed delivery (`c = 101`) per uppercase core GUID.
    pub delivered_by_by_guid: HashMap<String, Vec<String>>,
    /// Remote recipients that confirmed audio playback (`c = 103`) per uppercase core GUID.
    pub played_by_by_guid: HashMap<String, Vec<String>>,
    /// Transport service (`IMessage` vs `Sms`) per `chat_id`.
    pub chat_service_types: HashMap<String, ServiceType>,
    /// Current Text Message Forwarding (SMS relay) availability on the active Apple ID.
    pub sms_forwarding: SmsForwardingStatus,
    /// Monotonic revision bumped whenever `contacts` mutate.
    pub contacts_revision: u64,
    contact_index: ContactLookupIndex,
    msg_index: MessageLookupIndex,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            self_handle: None,
            connection: ConnectionState::Connecting,
            doctor: DoctorReport::default(),
            chats: Vec::new(),
            messages_by_chat: HashMap::new(),
            contacts: HashMap::new(),
            reachability_cache: HashMap::new(),
            selected_chat_id: None,
            composing_new_chat: false,
            new_chat_recipients: Vec::new(),
            new_chat_input: String::new(),
            pinned_chat_ids: Vec::new(),
            muted_chat_ids: HashSet::new(),
            search_query: String::new(),
            in_chat_search_query: None,
            drafts: HashMap::new(),
            active_typers: HashMap::new(),
            expanded_edit_guids: HashSet::new(),
            active_tapback_target: None,
            lightbox_target: None,
            group_info_open: false,
            settings_open: false,
            setup_wizard_open: false,
            icloud_unlock_open: false,
            sidebar_width: 300.0,
            appearance: AppearanceMode::Auto,
            quality_preset: QualityPreset::Balanced,
            glass_tint: 0.35,
            send_read_receipts: true,
            notifications_enabled: true,
            show_notification_previews: true,
            auto_sync_icloud: true,
            active_screen_effect: None,
            highlighted_guid: None,
            scroll_to_guid_req: None,
            cloudkit_sync_status: (0, false, "Idle".to_owned()),
            escrow_devices: Vec::new(),
            escrow_loading: false,
            escrow_error: None,
            pcs_recovery_running: false,
            pcs_recovery_result: None,
            pcs_recovery_needs_apple_password: false,
            pcs_recovery_needs_twofa: false,
            auto_download_requested: HashSet::new(),
            downloading_attachments: HashMap::new(),
            apple_import_running: false,
            apple_import_status: None,
            apple_import_needs_password: false,
            apple_import_copy_attachments: false,
            apple_import_pending_path: None,
            diagnostic_log_path: None,
            diagnostic_recent_errors: Vec::new(),
            diagnostic_error_count: 0,
            active_facetime_call: None,
            incoming_facetime_call: None,
            last_facetime_link: None,
            marks: Marks::default(),
            data_revision: 0,
            global_snapshot_revision: 0,
            chat_revisions: HashMap::new(),
            chats_revision: 0,
            failed_send_reasons: HashMap::new(),
            delivered_by_by_guid: HashMap::new(),
            played_by_by_guid: HashMap::new(),
            chat_service_types: HashMap::new(),
            sms_forwarding: SmsForwardingStatus::Unknown,
            contacts_revision: 0,
            contact_index: ContactLookupIndex::default(),
            msg_index: MessageLookupIndex::default(),
        }
    }
}

impl UiState {
    /// Create a fresh [`UiState`] with macOS 26 Tahoe defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the human-readable failure reason recorded for a failed outgoing message, if any.
    pub fn send_error_for(&self, guid: &str) -> Option<&str> {
        let key = core_guid_upper(guid);
        self.failed_send_reasons.get(&key).map(String::as_str)
    }

    /// True if `guid` in `chat_id` is currently in [`DeliveryStatus::Failed`] and can be retried.
    pub fn can_retry_message(&self, chat_id: &str, guid: &str) -> bool {
        self.message_by_guid(chat_id, guid)
            .is_some_and(|m| m.is_from_me && m.delivery == DeliveryStatus::Failed)
    }

    /// Remote handles that confirmed delivery (`c = 101`) for `guid`.
    pub fn delivered_by_for(&self, guid: &str) -> &[String] {
        let key = core_guid_upper(guid);
        self.delivered_by_by_guid
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Remote handles that confirmed audio playback (`c = 103`) for `guid`.
    pub fn played_by_for(&self, guid: &str) -> &[String] {
        let key = core_guid_upper(guid);
        self.played_by_by_guid
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Return the resolved messaging transport ([`ServiceType::IMessage`] or [`ServiceType::Sms`])
    /// for `chat_id`, defaulting to [`ServiceType::IMessage`].
    pub fn service_type_for_chat(&self, chat_id: &str) -> ServiceType {
        let key = canonical_service_key(chat_id);
        if let Some(&svc) = self.chat_service_types.get(&key) {
            return svc;
        }
        if let Some(&svc) = self.chat_service_types.get(chat_id) {
            return svc;
        }
        ServiceType::IMessage
    }

    /// Optimistically mark a failed message as [`DeliveryStatus::Sending`] right when the user
    /// triggers [`crate::BackendCommand::RetrySendMessage`].
    pub fn mark_message_retrying(&mut self, chat_id: &str, guid: &str) {
        let key = core_guid_upper(guid);
        let Some(list) = self.messages_by_chat.get_mut(chat_id) else {
            return;
        };
        self.msg_index.sync_chat(chat_id, list);
        let Some(pos) = find_message_pos_exact_or_unique_core(
            list,
            self.msg_index.per_chat.get(chat_id),
            guid,
            &key,
        ) else {
            return;
        };
        if !list[pos].is_from_me || list[pos].delivery != DeliveryStatus::Failed {
            return;
        }
        let target_key = core_guid_upper(&list[pos].guid);
        self.failed_send_reasons.remove(&key);
        self.failed_send_reasons.remove(&target_key);
        list[pos].delivery = DeliveryStatus::Sending;
        self.bump_chat_revision(chat_id);
        self.data_revision = self.data_revision.wrapping_add(1);
    }

    /// Return a monotonic revision token scoped to `chat_id` (plus full-snapshot reloads).
    /// Unrelated background-chat activity does not change this token.
    pub fn chat_revision(&self, chat_id: &str) -> u64 {
        let per_chat = self.chat_revisions.get(chat_id).copied().unwrap_or(0);
        per_chat ^ self.global_snapshot_revision.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    fn bump_chat_revision(&mut self, chat_id: &str) {
        if let Some(rev) = self.chat_revisions.get_mut(chat_id) {
            *rev = rev.wrapping_add(1);
        } else {
            self.chat_revisions.insert(chat_id.to_owned(), 1);
        }
    }

    /// Rebuild the O(1) normalized contact lookup index if `contacts` has changed.
    pub fn sync_contact_index(&mut self) {
        if self.contact_index.built
            && self.contact_index.built_revision == self.contacts_revision
            && self.contact_index.built_len == self.contacts.len()
        {
            return;
        }
        self.rebuild_contact_index();
    }

    fn rebuild_contact_index(&mut self) {
        let mut norm_lower = HashMap::with_capacity(self.contacts.len());
        let mut phone_suffix: HashMap<([u8; 10], usize), Option<String>> =
            HashMap::with_capacity(self.contacts.len());
        for k in self.contacts.keys() {
            let nl = normalize_handle(k).to_ascii_lowercase();
            norm_lower.entry(nl).or_insert_with(|| k.clone());
            if let Some(suf) = phone_suffix10(k) {
                phone_suffix
                    .entry(suf)
                    .and_modify(|slot| *slot = None) // ambiguous suffix
                    .or_insert_with(|| Some(k.clone()));
            }
        }
        self.contact_index = ContactLookupIndex {
            built: true,
            built_len: self.contacts.len(),
            built_revision: self.contacts_revision,
            norm_lower,
            phone_suffix,
        };
    }

    /// Look up a [`ContactEntry`] by exact URI, normalized URI, case-insensitive match,
    /// or unambiguous last-10-digit phone suffix (bridging national vs E.164 CardDAV numbers).
    pub fn find_contact(&self, uri: &str) -> Option<&ContactEntry> {
        if self.contacts.is_empty() {
            return None;
        }
        if let Some(entry) = self.contacts.get(uri) {
            return Some(entry);
        }
        let normalized = normalize_handle(uri);
        if let Some(entry) = self.contacts.get(&normalized) {
            return Some(entry);
        }

        // Fast O(1) path via cached contact index (zero linear scan even on misses).
        let index_fresh = self.contact_index.built
            && self.contact_index.built_revision == self.contacts_revision
            && self.contact_index.built_len == self.contacts.len();
        if index_fresh {
            let nl = normalized.to_ascii_lowercase();
            if let Some(orig_key) = self.contact_index.norm_lower.get(&nl)
                && let Some(entry) = self.contacts.get(orig_key)
            {
                return Some(entry);
            }
            if let Some(suf) = phone_suffix10(&normalized)
                && let Some(Some(orig_key)) = self.contact_index.phone_suffix.get(&suf)
                && let Some(entry) = self.contacts.get(orig_key)
            {
                return Some(entry);
            }
            return None;
        }

        // Fallback linear scan if `contacts` was directly mutated without syncing.
        if let Some((_, entry)) = self
            .contacts
            .iter()
            .find(|(k, _)| normalize_handle(k).eq_ignore_ascii_case(&normalized))
        {
            return Some(entry);
        }
        if let Some(suffix) = phone_suffix10(&normalized) {
            let mut found: Option<&ContactEntry> = None;
            for (k, entry) in &self.contacts {
                if phone_suffix10(k) == Some(suffix) {
                    if found.is_some() {
                        return None; // ambiguous suffix
                    }
                    found = Some(entry);
                }
            }
            return found;
        }
        None
    }

    /// Prune expired typing indicators (`expires_at_unix_ms <= now_unix_ms`).
    /// Returns `(changed, earliest_remaining_expiry_ms)`.
    pub fn prune_expired_typers(&mut self, now_unix_ms: u64) -> (bool, Option<u64>) {
        let mut changed = false;
        let mut earliest: Option<u64> = None;
        self.active_typers.retain(|_, list| {
            let before = list.len();
            list.retain(|(_, exp)| *exp > now_unix_ms);
            if list.len() != before {
                changed = true;
            }
            for (_, exp) in list.iter() {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(*exp),
                    None => *exp,
                });
            }
            !list.is_empty()
        });
        (changed, earliest)
    }

    /// Resolve a user-friendly display name for an IDS URI (`mailto:...`, `tel:...`, or raw handle).
    pub fn display_name_for(&self, uri: &str) -> String {
        if let Some(entry) = self.find_contact(uri) {
            if let Some(nick) = entry.nickname.as_deref().filter(|s| !s.trim().is_empty()) {
                return nick.to_owned();
            }
            if !entry.display_name.trim().is_empty() {
                return entry.display_name.clone();
            }
        }
        pretty_handle(uri)
    }

    /// Return the currently selected conversation summary, if any.
    pub fn active_chat(&self) -> Option<&ChatSummary> {
        let id = self.selected_chat_id.as_deref()?;
        self.chats.iter().find(|c| c.id == id)
    }

    /// Return a mutable reference to the currently selected conversation summary, if any.
    pub fn active_chat_mut(&mut self) -> Option<&mut ChatSummary> {
        let id = self.selected_chat_id.as_deref()?;
        self.chats.iter_mut().find(|c| c.id == id)
    }

    /// Return the chronological message list for the currently selected conversation.
    pub fn active_messages(&self) -> &[MessageItem] {
        self.selected_chat_id
            .as_deref()
            .and_then(|id| self.messages_by_chat.get(id))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Key used to store the current composer draft.
    pub fn active_draft_key(&self) -> String {
        if self.composing_new_chat {
            NEW_CHAT_DRAFT_KEY.to_owned()
        } else {
            self.selected_chat_id
                .clone()
                .unwrap_or_else(|| NEW_CHAT_DRAFT_KEY.to_owned())
        }
    }

    /// Return a mutable reference to the active chat's [`DraftState`], inserting a default if absent.
    pub fn active_draft_mut(&mut self) -> &mut DraftState {
        let key = self.active_draft_key();
        self.drafts.entry(key).or_default()
    }

    /// Return an immutable reference to the active chat's [`DraftState`], if any.
    pub fn active_draft(&self) -> Option<&DraftState> {
        let key = self.active_draft_key();
        self.drafts.get(&key)
    }

    /// Look up a message by GUID within a chat (normalizing Apple reply prefixes like `r:0:0:39:<UUID>`).
    /// Uses an O(1) per-chat index when fresh (with automatic fallback if `messages_by_chat`
    /// was mutated directly outside [`Self::apply_backend_event`]).
    pub fn message_by_guid(&self, chat_id: &str, guid: &str) -> Option<&MessageItem> {
        let list = self.messages_by_chat.get(chat_id)?;
        let target = extract_core_guid(guid);
        if let Some(idx) = self.msg_index.per_chat.get(chat_id) {
            if idx.is_fresh(list) {
                let key = target.to_ascii_uppercase();
                let pos = *idx.by_core_guid.get(&key)?;
                let item = list.get(pos)?;
                if extract_core_guid(&item.guid).eq_ignore_ascii_case(target) {
                    return Some(item);
                }
            } else if idx.is_single_append(list) {
                if let Some(last) = list.last()
                    && extract_core_guid(&last.guid).eq_ignore_ascii_case(target)
                {
                    return Some(last);
                }
                let key = target.to_ascii_uppercase();
                if let Some(&pos) = idx.by_core_guid.get(&key)
                    && let Some(item) = list.get(pos)
                    && extract_core_guid(&item.guid).eq_ignore_ascii_case(target)
                {
                    return Some(item);
                }
                return None;
            }
        }
        list.iter()
            .rev()
            .find(|m| extract_core_guid(&m.guid).eq_ignore_ascii_case(target))
    }

    /// Returns `true` if `chat_id` is pinned in the sidebar grid.
    pub fn is_pinned(&self, chat_id: &str) -> bool {
        self.pinned_chat_ids.iter().any(|id| id == chat_id)
    }

    /// Toggle pin state for `chat_id` (capped at 9 pinned chats to fit the 3×3 grid).
    pub fn toggle_pin(&mut self, chat_id: &str) {
        if let Some(pos) = self.pinned_chat_ids.iter().position(|id| id == chat_id) {
            self.pinned_chat_ids.remove(pos);
            self.chats_revision = self.chats_revision.wrapping_add(1);
        } else if self.pinned_chat_ids.len() < 9 {
            self.pinned_chat_ids.push(chat_id.to_owned());
            self.chats_revision = self.chats_revision.wrapping_add(1);
        }
    }

    /// Returns `true` if notifications are hidden (muted) for `chat_id`.
    pub fn is_muted(&self, chat_id: &str) -> bool {
        self.muted_chat_ids.contains(chat_id)
    }

    /// Toggle muted (Hide Alerts) state for `chat_id`.
    pub fn toggle_mute(&mut self, chat_id: &str) {
        if !self.muted_chat_ids.remove(chat_id) {
            self.muted_chat_ids.insert(chat_id.to_owned());
        }
        self.chats_revision = self.chats_revision.wrapping_add(1);
    }

    /// Apply a [`BackendEvent`] to mutate [`UiState`] cleanly.
    pub fn apply_backend_event(&mut self, event: BackendEvent) {
        match event {
            BackendEvent::InitialSnapshot {
                self_handle,
                chats,
                active_chat_messages,
                contacts,
                connection,
                doctor,
            } => {
                self.self_handle = self_handle;
                self.chats = chats;
                self.contacts = contacts;
                self.connection = connection;
                self.doctor = doctor;
                self.contacts_revision = self.contacts_revision.wrapping_add(1);
                self.chats_revision = self.chats_revision.wrapping_add(1);
                self.data_revision = self.data_revision.wrapping_add(1);
                self.global_snapshot_revision = self.global_snapshot_revision.wrapping_add(1);
                self.chat_revisions.clear();
                self.failed_send_reasons.clear();
                self.delivered_by_by_guid.clear();
                self.played_by_by_guid.clear();
                self.chat_service_types.clear();
                self.sms_forwarding = SmsForwardingStatus::Unknown;
                self.msg_index.clear();
                self.rebuild_contact_index();
                if let Some((chat_id, msgs)) = active_chat_messages {
                    if self.selected_chat_id.is_none() {
                        self.selected_chat_id = Some(chat_id.clone());
                    }
                    self.msg_index.rebuild_chat(&chat_id, &msgs);
                    self.messages_by_chat.insert(chat_id, msgs);
                } else if self.selected_chat_id.is_none() {
                    self.selected_chat_id = self.chats.first().map(|c| c.id.clone());
                }
            }
            BackendEvent::ConnectionChanged(conn) => {
                self.setup_wizard_open = matches!(conn, ConnectionState::NeedsSetup(_));
                self.connection = conn;
            }
            BackendEvent::ChatMessagesLoaded {
                chat_id,
                mut messages,
            } => {
                // Preserve any local optimistic Sending/Failed bubbles not yet reflected in the
                // reloaded backend history (e.g. when a background CloudKit merge lands mid-send).
                if let Some(existing) = self.messages_by_chat.get(&chat_id) {
                    let pending_local: Vec<MessageItem> = existing
                        .iter()
                        .filter(|m| {
                            matches!(m.delivery, DeliveryStatus::Sending | DeliveryStatus::Failed)
                                && !messages
                                    .iter()
                                    .any(|loaded| loaded.guid.eq_ignore_ascii_case(&m.guid))
                        })
                        .cloned()
                        .collect();
                    for item in pending_local {
                        let ts = item.timestamp_ns.unwrap_or(u64::MAX);
                        let pos = messages
                            .partition_point(|m| m.timestamp_ns.unwrap_or(0) <= ts);
                        messages.insert(pos, item);
                    }
                }
                self.bump_chat_revision(&chat_id);
                self.msg_index.rebuild_chat(&chat_id, &messages);
                self.messages_by_chat.insert(chat_id, messages);
                self.data_revision = self.data_revision.wrapping_add(1);
            }
            BackendEvent::MessageUpserted {
                chat_id,
                message,
                is_new_incoming,
            } => {
                let preview = preview_for_message(&message);
                let ts = message.timestamp_ns;
                let msg_core_key = core_guid_upper(&message.guid);
                if message.delivery != DeliveryStatus::Failed {
                    self.failed_send_reasons.remove(&msg_core_key);
                }
                if message.unsent {
                    self.failed_send_reasons.remove(&msg_core_key);
                    self.delivered_by_by_guid.remove(&msg_core_key);
                    self.played_by_by_guid.remove(&msg_core_key);
                }
                let list = self.messages_by_chat.entry(chat_id.clone()).or_default();
                self.msg_index.sync_chat(&chat_id, list);

                let existing_pos = self
                    .msg_index
                    .per_chat
                    .get(&chat_id)
                    .and_then(|idx| idx.by_core_guid.get(&msg_core_key).copied())
                    .filter(|&pos| {
                        list.get(pos)
                            .is_some_and(|m| m.guid.eq_ignore_ascii_case(&message.guid))
                    })
                    .or_else(|| {
                        // Fallback only if a distinct raw GUID shares the same core key.
                        if self
                            .msg_index
                            .per_chat
                            .get(&chat_id)
                            .is_some_and(|idx| idx.by_core_guid.contains_key(&msg_core_key))
                        {
                            list.iter()
                                .rposition(|m| m.guid.eq_ignore_ascii_case(&message.guid))
                        } else {
                            None
                        }
                    });

                let updated_idx = if let Some(pos) = existing_pos {
                    let old_guid_changed = list[pos].guid != message.guid;
                    list[pos] = message;
                    if old_guid_changed
                        && let Some(idx) = self.msg_index.per_chat.get_mut(&chat_id)
                    {
                        if pos == 0 {
                            idx.first_guid = Some(list[0].guid.clone());
                        }
                        if pos + 1 == list.len() {
                            idx.last_guid = Some(list[pos].guid.clone());
                        }
                    }
                    pos
                } else {
                    let append_fast = match (ts, list.last().and_then(|m| m.timestamp_ns)) {
                        (Some(new_t), Some(last_t)) => new_t >= last_t,
                        _ => true,
                    };
                    if append_fast {
                        let new_pos = list.len();
                        let new_guid = message.guid.clone();
                        list.push(message);
                        if let Some(idx) = self.msg_index.per_chat.get_mut(&chat_id) {
                            idx.record_push(&new_guid, new_pos);
                        }
                        self.msg_index
                            .global_chat_hint
                            .insert(msg_core_key, chat_id.clone());
                        new_pos
                    } else {
                        let new_t = ts.unwrap_or(0);
                        let pos = list.partition_point(|m| m.timestamp_ns.unwrap_or(0) <= new_t);
                        list.insert(pos, message);
                        self.msg_index.rebuild_chat(&chat_id, list);
                        pos
                    }
                };
                let is_last_in_list = updated_idx + 1 == list.len();

                if let Some(chat_idx) = self.chats.iter().position(|c| c.id == chat_id) {
                    let prev_ts = self.chats[chat_idx].last_message_ns;
                    let is_latest_by_ts = match (ts, prev_ts) {
                        (Some(t), Some(prev)) => t >= prev,
                        (Some(_), None) => true,
                        (None, None) => is_last_in_list,
                        (None, Some(_)) => false,
                    };
                    if is_latest_by_ts {
                        self.chats[chat_idx].last_preview = preview;
                    }
                    if is_new_incoming && self.selected_chat_id.as_deref() != Some(chat_id.as_str())
                    {
                        self.chats[chat_idx].unread_count =
                            self.chats[chat_idx].unread_count.saturating_add(1);
                    }
                    if let Some(t) = ts
                        && prev_ts.is_none_or(|prev| t > prev)
                    {
                        self.chats[chat_idx].last_message_ns = Some(t);
                        reposition_chat_sorted(&mut self.chats, chat_idx);
                    }
                }
                self.bump_chat_revision(&chat_id);
                self.chats_revision = self.chats_revision.wrapping_add(1);
                self.data_revision = self.data_revision.wrapping_add(1);
            }
            BackendEvent::MessageSendConfirmed {
                chat_id,
                client_temp_guid,
                wire_guid,
            } => {
                let temp_key = core_guid_upper(&client_temp_guid);
                let wire_key = core_guid_upper(&wire_guid);
                self.failed_send_reasons.remove(&temp_key);
                self.failed_send_reasons.remove(&wire_key);
                if let Some(list) = self.messages_by_chat.get_mut(&chat_id) {
                    self.msg_index.sync_chat(&chat_id, list);
                    let wire_already_present = !client_temp_guid.eq_ignore_ascii_case(&wire_guid)
                        && self
                            .msg_index
                            .per_chat
                            .get(&chat_id)
                            .and_then(|idx| idx.by_core_guid.get(&wire_key).copied())
                            .is_some_and(|pos| {
                                list.get(pos)
                                    .is_some_and(|m| m.guid.eq_ignore_ascii_case(&wire_guid))
                            });
                    if wire_already_present {
                        list.retain(|m| !m.guid.eq_ignore_ascii_case(&client_temp_guid));
                        if let Some(wire_msg) = list
                            .iter_mut()
                            .rev()
                            .find(|m| m.guid.eq_ignore_ascii_case(&wire_guid))
                            && matches!(
                                wire_msg.delivery,
                                DeliveryStatus::Sending | DeliveryStatus::Failed
                            )
                        {
                            wire_msg.delivery = DeliveryStatus::Sent;
                        }
                        self.msg_index.rebuild_chat(&chat_id, list);
                    } else {
                        let found_pos = self
                            .msg_index
                            .per_chat
                            .get(&chat_id)
                            .and_then(|idx| {
                                idx.by_core_guid
                                    .get(&temp_key)
                                    .or_else(|| idx.by_core_guid.get(&wire_key))
                                    .copied()
                            })
                            .filter(|&pos| {
                                list.get(pos).is_some_and(|m| {
                                    m.guid.eq_ignore_ascii_case(&client_temp_guid)
                                        || m.guid.eq_ignore_ascii_case(&wire_guid)
                                })
                            })
                            .or_else(|| {
                                list.iter().rposition(|m| {
                                    m.guid.eq_ignore_ascii_case(&client_temp_guid)
                                        || m.guid.eq_ignore_ascii_case(&wire_guid)
                                })
                            });
                        if let Some(pos) = found_pos {
                            list[pos].guid = wire_guid.clone();
                            if matches!(
                                list[pos].delivery,
                                DeliveryStatus::Sending | DeliveryStatus::Failed
                            ) {
                                list[pos].delivery = DeliveryStatus::Sent;
                            }
                            if let Some(idx) = self.msg_index.per_chat.get_mut(&chat_id) {
                                if temp_key != wire_key {
                                    idx.by_core_guid.remove(&temp_key);
                                }
                                idx.by_core_guid.insert(wire_key.clone(), pos);
                                if pos == 0 {
                                    idx.first_guid = Some(wire_guid.clone());
                                }
                                if pos + 1 == list.len() {
                                    idx.last_guid = Some(wire_guid);
                                }
                            }
                            if temp_key != wire_key {
                                self.msg_index.global_chat_hint.remove(&temp_key);
                            }
                            self.msg_index
                                .global_chat_hint
                                .insert(wire_key, chat_id.clone());
                        }
                    }
                    self.bump_chat_revision(&chat_id);
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
            }
            BackendEvent::MessageSendFailed {
                chat_id,
                guid,
                error,
            } => {
                let key = core_guid_upper(&guid);
                let sanitized = sanitize_ui_error_text(&error);
                let mut mutated = false;
                if let Some(list) = self.messages_by_chat.get_mut(&chat_id) {
                    self.msg_index.sync_chat(&chat_id, list);
                    if let Some(pos) = find_message_pos_exact_or_unique_core(
                        list,
                        self.msg_index.per_chat.get(&chat_id),
                        &guid,
                        &key,
                    ) {
                        if delivery_rank(list[pos].delivery) <= 1 {
                            if list[pos].delivery != DeliveryStatus::Failed {
                                list[pos].delivery = DeliveryStatus::Failed;
                                mutated = true;
                            }
                            if !sanitized.is_empty() {
                                let target_key = core_guid_upper(&list[pos].guid);
                                if self.failed_send_reasons.get(&target_key) != Some(&sanitized) {
                                    bounded_meta_insert(
                                        &mut self.failed_send_reasons,
                                        target_key,
                                        sanitized,
                                    );
                                    mutated = true;
                                }
                            }
                        }
                    }
                }
                if mutated {
                    self.bump_chat_revision(&chat_id);
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
            }
            BackendEvent::PeerTyping {
                chat_id,
                sender,
                is_typing,
                expires_at_unix_ms,
            } => {
                if is_typing {
                    let entry = self.active_typers.entry(chat_id).or_default();
                    entry.retain(|(s, _)| s != &sender);
                    entry.push((sender, expires_at_unix_ms));
                } else if let Some(entry) = self.active_typers.get_mut(&chat_id) {
                    entry.retain(|(s, _)| s != &sender);
                    if entry.is_empty() {
                        self.active_typers.remove(&chat_id);
                    }
                }
            }
            BackendEvent::AttachmentProgress {
                attachment_guid,
                fraction,
                ..
            } => {
                if !fraction.is_finite() {
                    self.downloading_attachments.remove(&attachment_guid);
                } else if fraction <= crate::protocol::ATTACHMENT_PROGRESS_EVICTED {
                    // Pending-queue eviction before attempt: allow future auto-download if the
                    // user scrolls back to this attachment later.
                    self.downloading_attachments.remove(&attachment_guid);
                    self.auto_download_requested.remove(&attachment_guid);
                } else if fraction < 0.0 {
                    // Actual download failure (`-1.0`): stop showing progress, but keep the
                    // `auto_download_requested` suppression marker so visible cards never enter
                    // an infinite auto-retry + error-toast loop (manual clicks still retry).
                    self.downloading_attachments.remove(&attachment_guid);
                } else if fraction >= 1.0 {
                    self.downloading_attachments.remove(&attachment_guid);
                } else {
                    self.downloading_attachments
                        .insert(attachment_guid, fraction);
                }
            }
            BackendEvent::AttachmentReady {
                msg_guid,
                attachment_guid,
                local_path,
            } => {
                self.downloading_attachments.remove(&attachment_guid);
                self.auto_download_requested.remove(&attachment_guid);
                let path_str = local_path.to_string_lossy().into_owned();
                let target_msg = extract_core_guid(&msg_guid);
                let target_key = target_msg.to_ascii_uppercase();
                let mut touched_chats: Vec<String> = Vec::new();
                let mut checked_hint: Option<String> = None;

                // Fast O(1) path via global message -> chat hint + per-chat index.
                if let Some(hint_cid) = self.msg_index.global_chat_hint.get(&target_key).cloned() {
                    if let Some(list) = self.messages_by_chat.get_mut(&hint_cid) {
                        self.msg_index.sync_chat(&hint_cid, list);
                        if let Some(pos) = self
                            .msg_index
                            .per_chat
                            .get(&hint_cid)
                            .and_then(|idx| idx.by_core_guid.get(&target_key).copied())
                            && let Some(msg) = list.get_mut(pos)
                            && extract_core_guid(&msg.guid).eq_ignore_ascii_case(target_msg)
                        {
                            if let Some(att) = msg
                                .attachments
                                .iter_mut()
                                .find(|a| a.guid == attachment_guid)
                            {
                                att.local_path = Some(path_str.clone());
                                touched_chats.push(hint_cid.clone());
                            }
                            checked_hint = Some(hint_cid);
                        }
                    } else {
                        self.msg_index.global_chat_hint.remove(&target_key);
                    }
                }

                // Only scan chats that were directly mutated outside apply_backend_event
                // (or all chats if the hint missed).
                for (cid, list) in self.messages_by_chat.iter_mut() {
                    if checked_hint.as_deref() == Some(cid.as_str()) {
                        continue;
                    }
                    let index_fresh = self
                        .msg_index
                        .per_chat
                        .get(cid)
                        .is_some_and(|idx| idx.is_fresh(list));
                    if index_fresh && checked_hint.is_some() {
                        continue;
                    }
                    if index_fresh {
                        let Some(pos) = self
                            .msg_index
                            .per_chat
                            .get(cid)
                            .and_then(|idx| idx.by_core_guid.get(&target_key).copied())
                        else {
                            continue;
                        };
                        if let Some(msg) = list.get_mut(pos)
                            && extract_core_guid(&msg.guid).eq_ignore_ascii_case(target_msg)
                            && let Some(att) = msg
                                .attachments
                                .iter_mut()
                                .find(|a| a.guid == attachment_guid)
                        {
                            att.local_path = Some(path_str.clone());
                            touched_chats.push(cid.clone());
                        }
                    } else if let Some(msg) = list
                        .iter_mut()
                        .rev()
                        .find(|m| extract_core_guid(&m.guid).eq_ignore_ascii_case(target_msg))
                        && let Some(att) = msg
                            .attachments
                            .iter_mut()
                            .find(|a| a.guid == attachment_guid)
                    {
                        att.local_path = Some(path_str.clone());
                        touched_chats.push(cid.clone());
                    }
                }
                for cid in touched_chats {
                    self.bump_chat_revision(&cid);
                }
                self.data_revision = self.data_revision.wrapping_add(1);
            }
            BackendEvent::HandleReachability {
                uri,
                state,
                devices,
            } => {
                let key = canonical_service_key(&uri);
                let new_svc = match &state {
                    ReachabilityState::ReachablePq3 { .. }
                    | ReachabilityState::ReachableClassical { .. }
                        if !key.is_empty() =>
                    {
                        Some(ServiceType::IMessage)
                    }
                    ReachabilityState::Unregistered if key.starts_with("tel:") => {
                        Some(ServiceType::Sms)
                    }
                    _ => None,
                };
                let mut service_changed = false;
                if let Some(svc) = new_svc {
                    if uri != key {
                        self.chat_service_types.remove(&uri);
                    }
                    if self.chat_service_types.insert(key.clone(), svc) != Some(svc) {
                        service_changed = true;
                    }
                }
                self.reachability_cache.insert(uri.clone(), state);
                let mut affected_chats = Vec::new();
                for chat in &mut self.chats {
                    let matches_chat = canonical_service_key(&chat.id) == key
                        || chat.participants.iter().any(|p| p == &uri || canonical_service_key(p) == key);
                    if chat.participants.iter().any(|p| p == &uri) {
                        chat.peer_devices.retain(|d| d.participant != uri);
                        chat.peer_devices.extend(devices.clone());
                    }
                    if service_changed && matches_chat {
                        affected_chats.push(chat.id.clone());
                    }
                }
                for cid in affected_chats {
                    self.bump_chat_revision(&cid);
                }
                if service_changed {
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
                self.chats_revision = self.chats_revision.wrapping_add(1);
            }
            BackendEvent::GroupMetadataUpdated { chat } => {
                let chat_id = chat.id.clone();
                if let Some(idx) = self.chats.iter().position(|c| c.id == chat.id) {
                    let ts_changed = self.chats[idx].last_message_ns != chat.last_message_ns;
                    self.chats[idx] = chat;
                    if ts_changed {
                        reposition_chat_sorted(&mut self.chats, idx);
                    }
                } else {
                    let pos = self
                        .chats
                        .partition_point(|existing| cmp_chat_order(existing, &chat).is_le());
                    self.chats.insert(pos, chat);
                }
                if self.selected_chat_id.is_none() && !self.composing_new_chat {
                    self.selected_chat_id = Some(chat_id.clone());
                }
                self.bump_chat_revision(&chat_id);
                self.chats_revision = self.chats_revision.wrapping_add(1);
                self.data_revision = self.data_revision.wrapping_add(1);
            }
            BackendEvent::ContactsUpdated(contacts) => {
                self.contacts = contacts;
                self.contacts_revision = self.contacts_revision.wrapping_add(1);
                self.rebuild_contact_index();
                // Refresh 1:1 conversation titles immediately when CardDAV/Nickname contacts sync.
                let updates: Vec<(usize, String)> = self
                    .chats
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| !c.is_group)
                    .filter_map(|(idx, c)| {
                        let uri = c.participants.first().map(String::as_str).unwrap_or(&c.id);
                        let name = self.display_name_for(uri);
                        (name != c.display_title).then_some((idx, name))
                    })
                    .collect();
                for (idx, name) in updates {
                    self.chats[idx].display_title = name;
                }
                self.chats_revision = self.chats_revision.wrapping_add(1);
                self.data_revision = self.data_revision.wrapping_add(1);
            }
            BackendEvent::CloudKitSyncProgress {
                synced_messages,
                running,
                status_text,
            } => {
                self.cloudkit_sync_status = (synced_messages, running, status_text);
            }
            BackendEvent::EscrowDevicesListed { devices, error } => {
                self.escrow_loading = false;
                self.escrow_devices = devices;
                self.escrow_error = error;
            }
            BackendEvent::PcsRecoveryFinished {
                ok,
                message,
                needs_apple_password,
                needs_twofa,
            } => {
                self.pcs_recovery_running = false;
                self.pcs_recovery_needs_apple_password = needs_apple_password;
                self.pcs_recovery_needs_twofa = needs_twofa;
                if ok {
                    self.doctor.pcs_messages3_present = true;
                }
                self.pcs_recovery_result = Some((ok, message));
            }
            BackendEvent::AppleImportFinished {
                ok,
                summary,
                needs_backup_password,
            } => {
                self.apple_import_running = false;
                self.apple_import_status = Some(summary);
                self.apple_import_needs_password = needs_backup_password;
                if ok || !needs_backup_password {
                    self.apple_import_pending_path = None;
                }
            }
            BackendEvent::DoctorUpdated(report) => {
                self.doctor = report;
            }
            BackendEvent::SetupStepChanged(step) => {
                if step == crate::protocol::SetupStep::Complete {
                    self.setup_wizard_open = false;
                } else {
                    self.connection = ConnectionState::NeedsSetup(step);
                }
            }
            BackendEvent::Toast { .. } => {}
            BackendEvent::FocusChatFromNotification { chat_id } => {
                self.composing_new_chat = false;
                self.selected_chat_id = Some(chat_id);
            }
            BackendEvent::IncomingFaceTimeCall(info) => {
                if info.phase != FaceTimeCallPhase::Ended {
                    self.incoming_facetime_call = Some(info);
                }
            }
            BackendEvent::FaceTimeCallUpdated(info) => {
                if self
                    .incoming_facetime_call
                    .as_ref()
                    .is_some_and(|inc| inc.call_uuid == info.call_uuid)
                    && info.phase != FaceTimeCallPhase::Ringing
                {
                    self.incoming_facetime_call = None;
                }
                if info.phase == FaceTimeCallPhase::Ended {
                    if self
                        .active_facetime_call
                        .as_ref()
                        .is_some_and(|c| c.call_uuid == info.call_uuid)
                    {
                        self.active_facetime_call = None;
                    }
                } else {
                    self.active_facetime_call = Some(info);
                }
            }
            BackendEvent::FaceTimeCallEnded { call_uuid, .. } => {
                if self
                    .active_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    self.active_facetime_call = None;
                }
                if self
                    .incoming_facetime_call
                    .as_ref()
                    .is_some_and(|c| c.call_uuid == call_uuid)
                {
                    self.incoming_facetime_call = None;
                }
            }
            BackendEvent::FaceTimeLinkCreated { url, chat_id } => {
                self.last_facetime_link = Some((url.clone(), chat_id.clone()));
                if let Some(call) = self.active_facetime_call.as_mut()
                    && (chat_id.is_none() || call.chat_id == chat_id)
                {
                    call.link_url = Some(url);
                }
            }
            BackendEvent::FaceTimeRemoteVideoFrame { .. }
            | BackendEvent::FaceTimeLocalVideoFrame { .. } => {}
            BackendEvent::MessageDeliveryUpdated {
                chat_id,
                guid,
                delivery,
                error,
                delivered_by,
                read_by,
                played_by,
            } => {
                let key = core_guid_upper(&guid);
                let mut mutated = false;
                let mut target_key = key.clone();
                let mut effective_delivery = delivery;

                if let Some(list) = self.messages_by_chat.get_mut(&chat_id) {
                    self.msg_index.sync_chat(&chat_id, list);
                    if let Some(pos) = find_message_pos_exact_or_unique_core(
                        list,
                        self.msg_index.per_chat.get(&chat_id),
                        &guid,
                        &key,
                    ) {
                        target_key = core_guid_upper(&list[pos].guid);
                        let old_delivery = list[pos].delivery;
                        if should_apply_delivery_transition(old_delivery, delivery) {
                            if old_delivery != delivery {
                                list[pos].delivery = delivery;
                                mutated = true;
                            }
                            effective_delivery = delivery;
                        } else {
                            effective_delivery = old_delivery;
                        }
                        if !read_by.is_empty() && merge_receipt_handles(&mut list[pos].read_by, &read_by) {
                            mutated = true;
                        }
                    }
                }

                if effective_delivery != DeliveryStatus::Failed {
                    if self.failed_send_reasons.remove(&target_key).is_some()
                        || (target_key != key && self.failed_send_reasons.remove(&key).is_some())
                    {
                        mutated = true;
                    }
                } else if let Some(err) = error {
                    let sanitized = sanitize_ui_error_text(&err);
                    if !sanitized.is_empty()
                        && self.failed_send_reasons.get(&target_key) != Some(&sanitized)
                    {
                        bounded_meta_insert(
                            &mut self.failed_send_reasons,
                            target_key.clone(),
                            sanitized,
                        );
                        mutated = true;
                    }
                }

                if !delivered_by.is_empty() {
                    let mut merged = self
                        .delivered_by_by_guid
                        .get(&target_key)
                        .cloned()
                        .unwrap_or_default();
                    if merge_receipt_handles(&mut merged, &delivered_by) {
                        bounded_meta_insert(
                            &mut self.delivered_by_by_guid,
                            target_key.clone(),
                            merged,
                        );
                        mutated = true;
                    }
                }
                if !played_by.is_empty() {
                    let mut merged = self
                        .played_by_by_guid
                        .get(&target_key)
                        .cloned()
                        .unwrap_or_default();
                    if merge_receipt_handles(&mut merged, &played_by) {
                        bounded_meta_insert(
                            &mut self.played_by_by_guid,
                            target_key.clone(),
                            merged,
                        );
                        mutated = true;
                    }
                }

                if mutated {
                    self.bump_chat_revision(&chat_id);
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
            }
            BackendEvent::ChatServiceTypeUpdated { chat_id, service } => {
                let key = canonical_service_key(&chat_id);
                if key != chat_id {
                    self.chat_service_types.remove(&chat_id);
                }
                if self.chat_service_types.insert(key, service) != Some(service) {
                    self.bump_chat_revision(&chat_id);
                    self.chats_revision = self.chats_revision.wrapping_add(1);
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
            }
            BackendEvent::SmsForwardingStatusUpdated(status) => {
                if self.sms_forwarding != status {
                    self.sms_forwarding = status;
                    self.data_revision = self.data_revision.wrapping_add(1);
                }
            }
            BackendEvent::LinkMetadataResolved {
                chat_id,
                msg_guid,
                url,
                title,
                summary,
                site_name,
                image_path,
            } => {
                let trimmed_url = url.trim();
                let valid_scheme = (trimmed_url.starts_with("https://")
                    || trimmed_url.starts_with("http://"))
                    && !trimmed_url.chars().any(is_control_or_bidi);
                let title = title.and_then(|s| non_empty_clean_meta(&s, 240));
                let summary = summary.and_then(|s| non_empty_clean_meta(&s, 400));
                let site_name = site_name.and_then(|s| non_empty_clean_meta(&s, 96));
                if !valid_scheme
                    || (title.is_none()
                        && summary.is_none()
                        && site_name.is_none()
                        && image_path.is_none())
                {
                    return;
                }
                let key = core_guid_upper(&msg_guid);
                if let Some(list) = self.messages_by_chat.get_mut(&chat_id) {
                    self.msg_index.sync_chat(&chat_id, list);
                    if let Some(pos) = find_message_pos_exact_or_unique_core(
                        list,
                        self.msg_index.per_chat.get(&chat_id),
                        &msg_guid,
                        &key,
                    ) {
                        let msg = &mut list[pos];
                        if msg.unsent {
                            return;
                        }
                        let mut mutated = false;
                        match &mut msg.balloon {
                            Some(ParsedBalloon::UrlPreview(existing)) => {
                                if title.is_some() && existing.title != title {
                                    existing.title = title;
                                    mutated = true;
                                }
                                if summary.is_some() && existing.summary != summary {
                                    existing.summary = summary;
                                    mutated = true;
                                }
                                if site_name.is_some() && existing.site_name != site_name {
                                    existing.site_name = site_name;
                                    mutated = true;
                                }
                                if image_path.is_some() && msg.link_preview_image_path != image_path
                                {
                                    msg.link_preview_image_path = image_path;
                                    mutated = true;
                                }
                            }
                            None => {
                                msg.balloon = Some(ParsedBalloon::UrlPreview(UrlPreviewPayload {
                                    url: trimmed_url.to_owned(),
                                    original_url: Some(trimmed_url.to_owned()),
                                    title,
                                    summary,
                                    site_name,
                                    image_data: None,
                                    participants: Vec::new(),
                                    group_id: None,
                                    group_name: None,
                                }));
                                if image_path.is_some() {
                                    msg.link_preview_image_path = image_path;
                                }
                                mutated = true;
                            }
                            _ => {}
                        }
                        if mutated {
                            self.bump_chat_revision(&chat_id);
                            self.data_revision = self.data_revision.wrapping_add(1);
                        }
                    }
                }
            }
        }
    }
}

/// Maximum number of per-GUID metadata entries retained in `UiState` auxiliary maps.
const MAX_TRACKED_GUID_META: usize = 4096;

fn bounded_meta_insert<V>(map: &mut HashMap<String, V>, key: String, val: V) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_GUID_META {
        if let Some(evict_key) = map.keys().next().cloned() {
            map.remove(&evict_key);
        }
    }
    map.insert(key, val);
}

fn is_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn sanitize_ui_error_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !is_control_or_bidi(c))
        .collect();
    let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(200).collect()
}

fn non_empty_clean_meta(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !is_control_or_bidi(c))
        .collect();
    let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed.chars().take(max_chars).collect())
    }
}

fn delivery_rank(d: DeliveryStatus) -> u8 {
    match d {
        DeliveryStatus::Sending | DeliveryStatus::Failed => 0,
        DeliveryStatus::Sent => 1,
        DeliveryStatus::Delivered => 2,
        DeliveryStatus::Read { .. } => 3,
        DeliveryStatus::Played { .. } => 4,
    }
}

fn should_apply_delivery_transition(old: DeliveryStatus, new: DeliveryStatus) -> bool {
    if matches!((old, new), (DeliveryStatus::Sent, DeliveryStatus::Failed)) {
        // Allow async carrier/relay failure (e.g. SMS SendFailed) after initial handoff.
        return true;
    }
    let old_r = delivery_rank(old);
    let new_r = delivery_rank(new);
    if new_r > old_r {
        return true;
    }
    if new_r == old_r {
        // Allow Sending <-> Failed and enriching Read/Played timestamps without losing existing ones.
        return match (old, new) {
            (
                DeliveryStatus::Read { timestamp_ns: Some(_) },
                DeliveryStatus::Read { timestamp_ns: None },
            )
            | (
                DeliveryStatus::Played { timestamp_ns: Some(_) },
                DeliveryStatus::Played { timestamp_ns: None },
            ) => false,
            _ => true,
        };
    }
    false
}

fn merge_receipt_handles(dst: &mut Vec<String>, incoming: &[String]) -> bool {
    let mut changed = false;
    for handle in incoming {
        let trimmed = handle.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !dst.iter().any(|existing| existing.eq_ignore_ascii_case(trimmed)) {
            dst.push(trimmed.to_owned());
            changed = true;
        }
    }
    changed
}

fn find_message_pos_exact_or_unique_core(
    list: &[MessageItem],
    chat_idx: Option<&ChatMessageIndex>,
    raw_guid: &str,
    core_key: &str,
) -> Option<usize> {
    if let Some(pos) = chat_idx
        .and_then(|idx| idx.by_core_guid.get(core_key).copied())
        .filter(|&pos| list.get(pos).is_some_and(|m| m.guid.eq_ignore_ascii_case(raw_guid)))
    {
        return Some(pos);
    }
    if let Some(pos) = list.iter().rposition(|m| m.guid.eq_ignore_ascii_case(raw_guid)) {
        return Some(pos);
    }
    // Fallback to core GUID only when unambiguous (exactly one matching part in this chat).
    let mut matched = None;
    for (idx, msg) in list.iter().enumerate() {
        if core_guid_upper(&msg.guid) == core_key {
            if matched.is_some() {
                return None;
            }
            matched = Some(idx);
        }
    }
    matched
}

/// Canonical lookup key for `chat_service_types` so raw and normalized 1:1 handles never shadow
/// each other while preserving group chat IDs verbatim.
fn canonical_service_key(chat_id: &str) -> String {
    let trimmed = chat_id.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("mailto:") {
        return format!("mailto:{}", trimmed["mailto:".len()..].to_ascii_lowercase());
    }
    if trimmed.starts_with("tel:") || trimmed.contains('@') {
        return normalize_handle(trimmed);
    }
    let phone_chars = trimmed.chars().all(|c| {
        c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | ' ' | '.')
    });
    let digit_count = trimmed.chars().filter(char::is_ascii_digit).count();
    if phone_chars && digit_count >= 3 {
        return normalize_handle(trimmed);
    }
    trimmed.to_owned()
}

/// Strip Apple CloudKit/APNs reply/part prefixes (`r:<part>:<start>:<len>:<UUID>`,
/// `p:<part>/<UUID>`, `bp:<UUID>`) and return the core message GUID token.
pub fn extract_core_guid(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some((_, tail)) = trimmed.rsplit_once([':', '/']) {
        if !tail.is_empty()
            && !tail.chars().any(char::is_whitespace)
            && (tail.len() >= 16
                || trimmed.starts_with("p:")
                || trimmed.starts_with("bp:")
                || trimmed.starts_with("r:"))
        {
            return tail;
        }
    }
    trimmed
}

/// Normalize a raw user-typed email or phone number into an Apple IDS URI (`mailto:` or `tel:`).
pub fn normalize_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("mailto:") || trimmed.starts_with("tel:") {
        return trimmed.to_owned();
    }
    if trimmed.contains('@') {
        return format!("mailto:{}", trimmed.to_ascii_lowercase());
    }
    let mut digits = String::with_capacity(trimmed.len() + 2);
    let has_plus = trimmed.starts_with('+');
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        }
    }
    if digits.is_empty() {
        return trimmed.to_owned();
    }
    if has_plus {
        format!("tel:+{digits}")
    } else if digits.len() == 10 {
        format!("tel:+1{digits}")
    } else if digits.len() == 11 && digits.starts_with('1') {
        format!("tel:+{digits}")
    } else {
        format!("tel:+{digits}")
    }
}

/// Format an IDS URI (`mailto:...` or `tel:...`) into a clean display label.
pub fn pretty_handle(uri: &str) -> String {
    if let Some(email) = uri.strip_prefix("mailto:") {
        return email.to_owned();
    }
    if let Some(tel) = uri.strip_prefix("tel:") {
        let digits: String = tel.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 11 && digits.starts_with('1') {
            return format!(
                "+1 ({}) {}-{}",
                &digits[1..4],
                &digits[4..7],
                &digits[7..11]
            );
        }
        return tel.to_owned();
    }
    uri.to_owned()
}

/// Build a concise sidebar preview string for a [`MessageItem`].
pub fn preview_for_message(msg: &MessageItem) -> String {
    if msg.unsent {
        return "Message unsent".to_owned();
    }
    if msg.is_audio_message {
        return "Audio Message".to_owned();
    }
    if let Some(ParsedBalloon::UrlPreview(u)) = &msg.balloon {
        if let Some(title) = u.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let text_is_just_url = msg.text.as_deref().map(str::trim).is_none_or(|t| {
                t.is_empty()
                    || t == u.url.trim()
                    || u.original_url.as_deref().is_some_and(|o| t == o.trim())
            });
            if text_is_just_url {
                return title.to_owned();
            }
        }
    }
    if let Some(text) = msg.text.as_deref() {
        if text.contains('\u{FFFC}') {
            let cleaned = text.replace('\u{FFFC}', "");
            let trimmed = cleaned.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        } else {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    if let Some(att) = msg.attachments.first() {
        let mime = att.mime_type.as_deref().unwrap_or("");
        if mime.starts_with("image/") {
            return "Photo".to_owned();
        }
        if let Some(name) = att.filename.as_deref() {
            return name.to_owned();
        }
        return "Attachment".to_owned();
    }
    if let Some(balloon) = &msg.balloon {
        return match balloon {
            ParsedBalloon::UrlPreview(u) => u
                .title
                .clone()
                .unwrap_or_else(|| u.url.clone()),
            ParsedBalloon::Poll(p) => format!("Poll: {}", p.question),
            ParsedBalloon::CheckIn(c) => c.caption.clone(),
            ParsedBalloon::FindMy(f) => f
                .label
                .clone()
                .unwrap_or_else(|| "Shared Location".to_owned()),
            ParsedBalloon::Collaboration(c) => c.title.clone(),
            ParsedBalloon::BusinessChat(b) => b.title.clone(),
            ParsedBalloon::AskToBuy(a) => a.title.clone(),
            ParsedBalloon::AppleCash(a) => a
                .amount
                .clone()
                .map(|amt| format!("Apple Cash {amt}"))
                .unwrap_or_else(|| "Apple Cash".to_owned()),
            ParsedBalloon::Drawing(d) => d.caption.clone(),
            ParsedBalloon::Unknown(b) => b.text.clone(),
        };
    }
    String::new()
}
