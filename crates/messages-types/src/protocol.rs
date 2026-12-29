//! Backend command/event protocol and [`BackendHandle`] trait contract.

use std::collections::HashMap;
use std::path::PathBuf;

use imsg::message_ops::{MessageEffect, Reaction, RichTextRun};
use imsg::store::{StoredCapabilities, StoredPeerDevice};

use crate::facetime::{FaceTimeCallInfo, FaceTimeCallKind, FaceTimeVideoFrame};
use crate::state::{ChatSummary, ContactEntry, DeliveryStatus, DoctorReport, MessageItem};

/// Messaging transport service for a conversation or message (blue iMessage vs green SMS).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum ServiceType {
    #[default]
    IMessage,
    Sms,
}

impl ServiceType {
    /// True when the conversation routes over SMS / Text Message Forwarding.
    pub fn is_sms(self) -> bool {
        matches!(self, Self::Sms)
    }

    /// True when the conversation routes over end-to-end encrypted iMessage.
    pub fn is_imessage(self) -> bool {
        matches!(self, Self::IMessage)
    }

    /// Human-readable service label for badges, composer placeholders, and headers.
    pub fn label(self) -> &'static str {
        match self {
            Self::IMessage => "iMessage",
            Self::Sms => "Text Message · SMS",
        }
    }
}

/// Availability of Apple Text Message Forwarding (SMS relay via a paired iPhone).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SmsForwardingStatus {
    #[default]
    Unknown,
    Available {
        relay_devices: usize,
    },
    Unavailable {
        reason: String,
    },
}

impl SmsForwardingStatus {
    /// True when at least one SMS relay device is registered on the active Apple ID.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { relay_devices } if *relay_devices > 0)
    }
}

/// Safe, secret-free summary of an iCloud Keychain Escrow device record.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EscrowDeviceSummary {
    pub record_id: String,
    pub label: String,
    pub device_name: Option<String>,
    pub numeric_passcode: Option<bool>,
    pub passcode_length: Option<u64>,
    pub remaining_attempts: Option<u64>,
    pub silent_attempt_allowed: bool,
}

/// Attachment queued on disk for outgoing MMCS upload (`c = 150`).
#[derive(Clone, Debug)]
pub struct OutgoingAttachment {
    pub path: PathBuf,
    pub filename: String,
    pub mime_type: Option<String>,
    pub size_bytes: u64,
}

/// Request payload for sending a message, reply, effect, rich text, or attachment.
#[derive(Clone, Debug)]
pub struct SendMessageReq {
    pub client_temp_guid: String,
    pub chat_id: String,
    pub recipients: Vec<String>,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub text: String,
    pub subject: Option<String>,
    pub reply_to_guid: Option<String>,
    pub reply_to_part: Option<u64>,
    pub effect: Option<MessageEffect>,
    pub rich_runs: Vec<RichTextRun>,
    pub attachments: Vec<OutgoingAttachment>,
    pub url_preview: Option<String>,
}

/// Commands dispatched from the UI thread to the backend worker.
#[derive(Clone, Debug)]
pub enum BackendCommand {
    /// Inform worker of window focus / typing state for adaptive poll sleep (`150ms` vs `2.5s` vs `5s`).
    SetActivityHint { window_focused: bool, user_typing: bool },
    /// Send text, rich text, reply, effect, URL preview, or attachments (with auto 5032 retry).
    SendMessage(SendMessageReq),
    /// Upload and send a recorded Voice Message (`.caf` Opus, `c = 100, am = true`).
    SendVoiceMessage {
        client_temp_guid: String,
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        group_name: Option<String>,
        caf_bytes: Vec<u8>,
        duration_secs: f32,
        waveform_peaks: Vec<f32>,
        reply_to_guid: Option<String>,
    },
    /// Send an unencrypted `c = 103` Played receipt for an incoming Audio Message (idempotent).
    SendPlayedReceipt {
        chat_id: String,
        recipients: Vec<String>,
        guid: String,
    },
    /// Toggle or set a Tapback reaction (`enable = true` -> 2000..2006, `false` -> 3000..3006).
    SendReaction {
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        target_guid: String,
        target_part: u64,
        target_text: String,
        reaction: Reaction,
        enable: bool,
    },
    /// Edit an outgoing message (`c = 118, et = 1`).
    EditMessage {
        chat_id: String,
        recipients: Vec<String>,
        target_guid: String,
        part_index: u64,
        new_text: String,
    },
    /// Retract / unsend an outgoing message (`c = 118, et = 2`).
    UnsendMessage {
        chat_id: String,
        recipients: Vec<String>,
        target_guid: String,
    },
    /// Start or stop outgoing typing indicator (`c = 100`).
    SetTyping {
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        is_typing: bool,
    },
    /// Mark chat read locally and optionally send `c = 102` Read / `c = 103` Played receipt.
    SendReceipt {
        chat_id: String,
        recipients: Vec<String>,
        latest_guid: String,
        kind: ReceiptKind,
        emit_wire_receipt: bool,
    },
    /// Live `c = 96` IDS `id-query` reachability & PQ3 prekey check for `"To:"` chips or inspector.
    QueryHandle { uri: String },
    /// Trigger on-demand MMCS `c = 151` download of an attachment if not yet cached on disk.
    DownloadAttachment {
        chat_id: String,
        msg_guid: String,
        attachment_guid: String,
    },
    /// Group operations (`c = 190`).
    RenameGroup {
        chat_id: String,
        recipients: Vec<String>,
        group_id: String,
        new_name: String,
    },
    UpdateGroupParticipants {
        chat_id: String,
        old_recipients: Vec<String>,
        new_recipients: Vec<String>,
        group_id: String,
        group_version: u64,
        group_name: Option<String>,
    },
    SetGroupPhoto {
        chat_id: String,
        recipients: Vec<String>,
        group_id: String,
        group_version: u64,
        photo_path: Option<PathBuf>,
    },
    /// Contacts & local metadata mutations.
    UpsertContact(ContactEntry),
    DeleteContact { uri: String },
    ImportVCard { path: PathBuf },
    /// Trigger an immediate non-blocking iCloud Contacts (CardDAV) sync.
    SyncICloudContacts,
    /// Re-register ALL confirmed Apple ID handles (phone + email) via IDS `id-register`.
    RegisterAllHandles,
    DeleteConversationLocal { chat_id: String },
    /// CloudKit Messages-in-iCloud sync, Escrow PCS recovery & Doctor / Guided Setup commands.
    TriggerCloudKitSync,
    /// Safely list iCloud Keychain Escrow devices via read-only `GETRECORDS` (0 attempts used).
    ListEscrowDevices,
    /// Single-shot iCloud Keychain Escrow unlock (`pcs_messages3.bin`) followed by full CloudKit sync.
    RecoverPcsAndSync {
        record_id: Option<String>,
        secret: String,
        is_recovery_key: bool,
        /// Optional Apple ID password to mint a fresh GSA PET token when the cached PET expired (~10 min).
        apple_id_password: Option<String>,
        /// Optional 6-digit Apple 2FA verification code to finish an in-progress PET refresh.
        twofa_code: Option<String>,
    },
    /// Import message history (and optional attachments/contacts) from a macOS `chat.db`
    /// or an iPhone backup directory (unencrypted or encrypted).
    ImportAppleMessages {
        path: PathBuf,
        backup_password: Option<String>,
        copy_attachments: bool,
    },
    /// Clear any pending in-RAM PCS recovery re-auth / 2FA state immediately when the modal closes.
    CancelPcsRecoveryAuth,
    RunDoctorCheck { verify_live_ids: bool },
    SetupProvisionAdi,
    SetupSignIn { email: String, password: String },
    SetupSubmit2fa { code: String },
    SetupCompleteRegistration {
        handle: String,
        baa_url: Option<String>,
        baa_cmd: Option<String>,
    },
    /// Start an outgoing FaceTime Audio or Video call.
    StartFaceTimeCall {
        chat_id: Option<String>,
        recipients: Vec<String>,
        kind: FaceTimeCallKind,
    },
    /// Accept an incoming FaceTime call (audio-only or with video).
    AcceptFaceTimeCall {
        call_uuid: String,
        with_video: bool,
    },
    /// Decline an incoming FaceTime call.
    DeclineFaceTimeCall { call_uuid: String },
    /// Hang up an active or ringing FaceTime call.
    EndFaceTimeCall { call_uuid: String },
    /// Toggle local microphone mute for an active FaceTime call.
    ToggleFaceTimeMute { call_uuid: String },
    /// Toggle local camera capture for an active FaceTime call.
    ToggleFaceTimeCamera { call_uuid: String },
    /// Upgrade an active FaceTime Audio call to FaceTime Video.
    UpgradeFaceTimeToVideo { call_uuid: String },
    /// Generate a shareable `https://facetime.apple.com/join#...` FaceTime Link.
    CreateFaceTimeLink {
        chat_id: Option<String>,
        title: Option<String>,
    },
    /// Retry a previously failed outgoing message (`guid`) in-place without duplicating rows.
    RetrySendMessage {
        chat_id: String,
        guid: String,
    },
    /// Fetch rich OpenGraph / HTML link metadata and optional thumbnail for a URL message.
    FetchLinkMetadata {
        chat_id: String,
        msg_guid: String,
        url: String,
    },
    /// Probe IDS for Text Message Forwarding (SMS relay) device availability.
    CheckSmsForwarding,
    Shutdown,
}

/// Receipt type for wire commands `c = 101..=103`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptKind {
    Delivered,
    Read,
    Played,
}

/// IDS reachability and cryptographic tier for a recipient handle.
#[derive(Clone, Debug)]
pub enum ReachabilityState {
    Querying,
    ReachablePq3 {
        device_count: usize,
        capabilities: StoredCapabilities,
    },
    ReachableClassical {
        device_count: usize,
        is_ngm: bool,
        capabilities: StoredCapabilities,
    },
    Unregistered,
    Error(String),
}

/// Overall connection / account provisioning state.
#[derive(Clone, Debug)]
pub enum ConnectionState {
    NeedsSetup(SetupStep),
    Connecting,
    Connected {
        handle: String,
        pq3_active: bool,
        sep_baa_active: bool,
    },
    Reconnecting {
        attempt: u32,
        last_error: String,
    },
    Error(String),
}

/// Step in the guided first-run Liquid Glass setup wizard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupStep {
    WelcomeProvision,
    AppleIdCredentials {
        adi_ready: bool,
        sep_detected: bool,
        error: Option<String>,
    },
    TwoFactorCode {
        email: String,
        error: Option<String>,
    },
    SelectHandleAndRegister {
        candidate_handles: Vec<String>,
        error: Option<String>,
    },
    Complete,
}

/// Sentinel [`BackendEvent::AttachmentProgress`] fraction indicating a pending download was
/// evicted from a bounded overflow queue before ever being attempted (clears both progress
/// and `auto_download_requested` so scrolling back later can retry cleanly).
///
/// Distinct from `-1.0` (actual download failure), which clears progress without clearing
/// `auto_download_requested` so visible cards cannot enter an infinite auto-retry/toast loop.
pub const ATTACHMENT_PROGRESS_EVICTED: f32 = -2.0;

/// Events emitted by the backend worker to update [`crate::UiState`].
#[derive(Clone, Debug)]
pub enum BackendEvent {
    /// Full initial snapshot on startup (from `LocalStore` + `contacts.json`).
    InitialSnapshot {
        self_handle: Option<String>,
        chats: Vec<ChatSummary>,
        active_chat_messages: Option<(String, Vec<MessageItem>)>,
        contacts: HashMap<String, ContactEntry>,
        connection: ConnectionState,
        doctor: DoctorReport,
    },
    ConnectionChanged(ConnectionState),
    ChatMessagesLoaded {
        chat_id: String,
        messages: Vec<MessageItem>,
    },
    MessageUpserted {
        chat_id: String,
        message: MessageItem,
        is_new_incoming: bool,
    },
    MessageSendConfirmed {
        chat_id: String,
        client_temp_guid: String,
        wire_guid: String,
    },
    MessageSendFailed {
        chat_id: String,
        guid: String,
        error: String,
    },
    PeerTyping {
        chat_id: String,
        sender: String,
        is_typing: bool,
        expires_at_unix_ms: u64,
    },
    AttachmentProgress {
        msg_guid: String,
        attachment_guid: String,
        fraction: f32,
    },
    AttachmentReady {
        msg_guid: String,
        attachment_guid: String,
        local_path: PathBuf,
    },
    HandleReachability {
        uri: String,
        state: ReachabilityState,
        devices: Vec<StoredPeerDevice>,
    },
    GroupMetadataUpdated {
        chat: ChatSummary,
    },
    ContactsUpdated(HashMap<String, ContactEntry>),
    CloudKitSyncProgress {
        synced_messages: usize,
        running: bool,
        status_text: String,
    },
    EscrowDevicesListed {
        devices: Vec<EscrowDeviceSummary>,
        error: Option<String>,
    },
    PcsRecoveryFinished {
        ok: bool,
        message: String,
        /// True when Apple rejected `SRP_INIT` with 401 / -3001 (expired PET, 0 passcode attempts used)
        /// and an Apple ID password is needed to mint a fresh PET.
        needs_apple_password: bool,
        /// True when refreshing the GSA PET triggered Apple trusted-device 2FA (0 attempts used);
        /// the modal should collect the 6-digit code and resubmit with `twofa_code`.
        needs_twofa: bool,
    },
    AppleImportFinished {
        ok: bool,
        summary: String,
        needs_backup_password: bool,
    },
    DoctorUpdated(DoctorReport),
    SetupStepChanged(SetupStep),
    Toast {
        is_warning: bool,
        message: String,
    },
    FocusChatFromNotification {
        chat_id: String,
    },
    /// Incoming FaceTime Audio or Video call invitation arrived.
    IncomingFaceTimeCall(FaceTimeCallInfo),
    /// State update for an active or outgoing FaceTime call.
    FaceTimeCallUpdated(FaceTimeCallInfo),
    /// FaceTime call terminated (local hangup, decline, remote hangup, or failure).
    FaceTimeCallEnded {
        call_uuid: String,
        reason: String,
    },
    /// Shareable FaceTime Link created by the backend.
    FaceTimeLinkCreated {
        url: String,
        chat_id: Option<String>,
    },
    /// Decoded remote participant RGBA8 video frame for an active FaceTime call.
    FaceTimeRemoteVideoFrame {
        call_uuid: String,
        frame: FaceTimeVideoFrame,
    },
    /// Captured local camera preview RGBA8 video frame for an active FaceTime call.
    FaceTimeLocalVideoFrame {
        call_uuid: String,
        frame: FaceTimeVideoFrame,
    },
    /// Granular delivery, failure reason, and 1:1 / group receipt update for an outgoing message.
    MessageDeliveryUpdated {
        chat_id: String,
        guid: String,
        delivery: DeliveryStatus,
        error: Option<String>,
        delivered_by: Vec<String>,
        read_by: Vec<String>,
        played_by: Vec<String>,
    },
    /// Updated messaging service classification (`IMessage` vs `Sms`) for a chat.
    ChatServiceTypeUpdated {
        chat_id: String,
        service: ServiceType,
    },
    /// Updated Text Message Forwarding (SMS relay) availability for the active Apple ID.
    SmsForwardingStatusUpdated(SmsForwardingStatus),
    /// Resolved rich link preview metadata and optional cached thumbnail path.
    LinkMetadataResolved {
        chat_id: String,
        msg_guid: String,
        url: String,
        title: Option<String>,
        summary: Option<String>,
        site_name: Option<String>,
        image_path: Option<PathBuf>,
    },
}

/// Non-blocking handle linking the UI thread to either a live `imsg` backend or [`crate::MockBackend`].
pub trait BackendHandle: Send {
    fn send(&self, cmd: BackendCommand);
    fn try_recv(&self) -> Option<BackendEvent>;
    fn request_chat_history(&self, chat_id: &str);
}
