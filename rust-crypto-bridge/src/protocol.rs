//! Typed NDJSON v1 framing strictly compatible with `enclave-blood/crypto_bridge.blood`.
//!
//! Security & Compatibility Invariants:
//! - Protocol version is pinned to `v = 1` (`BRIDGE_PROTOCOL_VERSION`).
//! - Hard frame size ceiling is `1_048_576` bytes (`BRIDGE_MAX_FRAME_BYTES`) on BOTH
//!   decode and encode, failing closed with `BridgeError::FrameTooLarge`.
//! - Every command and event from `crypto_bridge.blood` uses identical field names
//!   and string tags (`imessage`/`sms`/`rcs`, `pq3`/`ngm`/`rcs`/`sms`/`unreachable`/`unknown`,
//!   `verified`/`not_verified`/`turned_off`/`issue`/`unavailable`, `classic:heart`..`emoji:*`).
//! - Extended daemon requests/events for `enclave-imagent` share the same versioned
//!   NDJSON v1 framing while never emitting raw cryptographic key material across IPC.

use crate::error::{scrub_secrets, BridgeError, BridgeResult};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

/// Wire protocol version matching `crypto_bridge.blood::BRIDGE_PROTOCOL_VERSION`.
pub const BRIDGE_PROTOCOL_VERSION: u64 = 1;

/// Maximum accepted/emitted NDJSON IPC frame size (`1 MiB`), matching
/// `crypto_bridge.blood::BRIDGE_MAX_FRAME_BYTES`.
pub const BRIDGE_MAX_FRAME_BYTES: usize = 1_048_576;

/// Maximum number of MMS media parts accepted in a single `sms_relay_send` request.
pub const MAX_SMS_MEDIA_PARTS: usize = 16;

/// Maximum decoded byte length per MMS media part (`512 KiB`).
pub const MAX_SMS_MEDIA_PART_BYTES: usize = 512 * 1024;

/// Messaging transport service matching `model.blood::ServiceKind` and
/// `crypto_bridge.blood::service_tag` / `parse_service_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceKind {
    #[serde(rename = "imessage")]
    IMessage,
    #[serde(rename = "sms")]
    Sms,
    #[serde(rename = "rcs")]
    Rcs,
}

impl ServiceKind {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::IMessage => "imessage",
            Self::Sms => "sms",
            Self::Rcs => "rcs",
        }
    }

    pub fn from_tag(tag: &str) -> BridgeResult<Self> {
        match tag {
            "imessage" => Ok(Self::IMessage),
            "sms" => Ok(Self::Sms),
            "rcs" => Ok(Self::Rcs),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid service tag '{other}'"
            ))),
        }
    }
}

/// Peer reachability classification matching `crypto_bridge.blood::parse_reachability_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerReachability {
    #[serde(rename = "pq3")]
    ReachablePq3,
    #[serde(rename = "ngm")]
    ReachableNgm,
    #[serde(rename = "rcs")]
    ReachableRcs,
    #[serde(rename = "sms")]
    SmsOnly,
    #[serde(rename = "unreachable")]
    Unreachable,
    #[serde(rename = "unknown")]
    Unknown,
}

impl PeerReachability {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::ReachablePq3 => "pq3",
            Self::ReachableNgm => "ngm",
            Self::ReachableRcs => "rcs",
            Self::SmsOnly => "sms",
            Self::Unreachable => "unreachable",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_tag(tag: &str) -> BridgeResult<Self> {
        match tag {
            "pq3" => Ok(Self::ReachablePq3),
            "ngm" => Ok(Self::ReachableNgm),
            "rcs" => Ok(Self::ReachableRcs),
            "sms" => Ok(Self::SmsOnly),
            "unreachable" => Ok(Self::Unreachable),
            "unknown" => Ok(Self::Unknown),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid reachability tag '{other}'"
            ))),
        }
    }
}

/// Contact Key Verification status matching `crypto_bridge.blood::parse_key_verification_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyVerificationState {
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "not_verified")]
    NotVerified,
    #[serde(rename = "turned_off")]
    TurnedOff,
    #[serde(rename = "issue")]
    Issue,
    #[serde(rename = "unavailable")]
    Unavailable,
}

impl KeyVerificationState {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NotVerified => "not_verified",
            Self::TurnedOff => "turned_off",
            Self::Issue => "issue",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn from_tag(tag: &str) -> BridgeResult<Self> {
        match tag {
            "verified" => Ok(Self::Verified),
            "not_verified" => Ok(Self::NotVerified),
            "turned_off" => Ok(Self::TurnedOff),
            "issue" => Ok(Self::Issue),
            "unavailable" => Ok(Self::Unavailable),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid key verification state '{other}'"
            ))),
        }
    }
}

/// Encryption tier matching `crypto_bridge.blood::encryption_tag` / `parse_encryption_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncryptionTier {
    #[serde(rename = "pq3_tetra")]
    Pq3Tetra,
    #[serde(rename = "ngm_ec")]
    NgmEc,
    #[serde(rename = "legacy_pair")]
    LegacyPair,
    #[serde(rename = "unencrypted_sms")]
    UnencryptedSms,
    #[serde(rename = "unknown")]
    Unknown,
}

impl EncryptionTier {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Pq3Tetra => "pq3_tetra",
            Self::NgmEc => "ngm_ec",
            Self::LegacyPair => "legacy_pair",
            Self::UnencryptedSms => "unencrypted_sms",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_tag(tag: &str) -> BridgeResult<Self> {
        match tag {
            "pq3_tetra" => Ok(Self::Pq3Tetra),
            "ngm_ec" => Ok(Self::NgmEc),
            "legacy_pair" => Ok(Self::LegacyPair),
            "unencrypted_sms" => Ok(Self::UnencryptedSms),
            "unknown" => Ok(Self::Unknown),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid encryption tier '{other}'"
            ))),
        }
    }
}

/// Delivery receipt status tags matching `crypto_bridge.blood::apply_bridge_event`
/// plus macOS 27.2 `c=104` audio `"saved"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeliveryStatusTag {
    #[serde(rename = "sent")]
    Sent,
    #[serde(rename = "delivered")]
    Delivered,
    #[serde(rename = "read")]
    Read,
    #[serde(rename = "played")]
    Played,
    #[serde(rename = "saved")]
    Saved,
    #[serde(rename = "failed")]
    Failed,
}

impl DeliveryStatusTag {
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Read => "read",
            Self::Played => "played",
            Self::Saved => "saved",
            Self::Failed => "failed",
        }
    }

    pub fn from_tag(tag: &str) -> BridgeResult<Self> {
        match tag {
            "sent" => Ok(Self::Sent),
            "delivered" => Ok(Self::Delivered),
            "read" => Ok(Self::Read),
            "played" => Ok(Self::Played),
            "saved" => Ok(Self::Saved),
            "failed" => Ok(Self::Failed),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid delivery status tag '{other}'"
            ))),
        }
    }
}

/// Parsed tapback reaction wire tag compatible with `crypto_bridge.blood::reaction_wire_tag`
/// plus macOS 27.2 Sticker Tapbacks (`amt = 2007` / `3007`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReactionWireTag {
    Heart,
    Like,
    Dislike,
    Laugh,
    Emphasize,
    Question,
    Emoji(String),
    Sticker { attachment_guid: Option<String> },
}

impl ReactionWireTag {
    pub fn parse(raw: &str) -> BridgeResult<Self> {
        match raw {
            "classic:heart" => Ok(Self::Heart),
            "classic:like" => Ok(Self::Like),
            "classic:dislike" => Ok(Self::Dislike),
            "classic:laugh" => Ok(Self::Laugh),
            "classic:emphasize" => Ok(Self::Emphasize),
            "classic:question" => Ok(Self::Question),
            "sticker" => Ok(Self::Sticker {
                attachment_guid: None,
            }),
            other => {
                if let Some(emoji) = other.strip_prefix("emoji:") {
                    if emoji.trim().is_empty() {
                        return Err(BridgeError::InvalidFieldValue(
                            "emoji reaction tag cannot be empty".into(),
                        ));
                    }
                    Ok(Self::Emoji(emoji.to_owned()))
                } else if let Some(att_guid) = other.strip_prefix("sticker:") {
                    let trimmed = att_guid.trim();
                    if trimmed.is_empty() {
                        return Err(BridgeError::InvalidFieldValue(
                            "sticker reaction tag 'sticker:' requires a non-empty attachment guid"
                                .into(),
                        ));
                    }
                    Ok(Self::Sticker {
                        attachment_guid: Some(trimmed.to_owned()),
                    })
                } else {
                    Err(BridgeError::InvalidFieldValue(format!(
                        "unsupported reaction tag '{other}'"
                    )))
                }
            }
        }
    }

    pub fn to_wire_tag(&self) -> String {
        match self {
            Self::Heart => "classic:heart".into(),
            Self::Like => "classic:like".into(),
            Self::Dislike => "classic:dislike".into(),
            Self::Laugh => "classic:laugh".into(),
            Self::Emphasize => "classic:emphasize".into(),
            Self::Question => "classic:question".into(),
            Self::Emoji(s) => format!("emoji:{s}"),
            Self::Sticker {
                attachment_guid: Some(g),
            } => format!("sticker:{g}"),
            Self::Sticker {
                attachment_guid: None,
            } => "sticker".into(),
        }
    }

    pub fn to_imsg_reaction(&self) -> imsg::message_ops::Reaction {
        match self {
            Self::Heart => imsg::message_ops::Reaction::Heart,
            Self::Like => imsg::message_ops::Reaction::Like,
            Self::Dislike => imsg::message_ops::Reaction::Dislike,
            Self::Laugh => imsg::message_ops::Reaction::Laugh,
            Self::Emphasize => imsg::message_ops::Reaction::Emphasize,
            Self::Question => imsg::message_ops::Reaction::Question,
            Self::Emoji(e) => imsg::message_ops::Reaction::Emoji(e.clone()),
            Self::Sticker { .. } => imsg::message_ops::Reaction::Sticker,
        }
    }

    pub fn from_imsg_reaction(
        r: &imsg::message_ops::Reaction,
        sticker_guid: Option<String>,
    ) -> Self {
        match r {
            imsg::message_ops::Reaction::Heart => Self::Heart,
            imsg::message_ops::Reaction::Like => Self::Like,
            imsg::message_ops::Reaction::Dislike => Self::Dislike,
            imsg::message_ops::Reaction::Laugh => Self::Laugh,
            imsg::message_ops::Reaction::Emphasize => Self::Emphasize,
            imsg::message_ops::Reaction::Question => Self::Question,
            imsg::message_ops::Reaction::Emoji(e) => Self::Emoji(e.clone()),
            imsg::message_ops::Reaction::Sticker => Self::Sticker {
                attachment_guid: sticker_guid,
            },
        }
    }
}

/// Optional sticker layout metadata for macOS 27.2 sticker tapbacks (`amt=2007/3007`)
/// and free-positioned stickers (`amt=1000`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StickerDescriptor {
    pub attachment_guid: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uti_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmcs_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmcs_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmcs_signature_hex: Option<String>,
    /// Opaque key handle managed inside Rust; raw key bytes never leave Rust logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_handle: Option<String>,
    #[serde(default)]
    pub file_size: u64,
    #[serde(default)]
    pub scale: Option<f64>,
    #[serde(default)]
    pub rotation_deg: Option<f64>,
    #[serde(default)]
    pub offset_x: Option<f64>,
    #[serde(default)]
    pub offset_y: Option<f64>,
}

impl StickerDescriptor {
    /// Enforce finite, bounded sticker transform floats fail-closed.
    pub fn validate_transforms(&self) -> BridgeResult<()> {
        if let Some(scale) = self.scale {
            if !scale.is_finite() || scale <= 0.0 || scale > 16.0 {
                return Err(BridgeError::InvalidFieldValue(
                    "sticker transform 'scale' must be finite and in (0, 16]".into(),
                ));
            }
        }
        if let Some(rot) = self.rotation_deg {
            if !rot.is_finite() || !(-3_600.0..=3_600.0).contains(&rot) {
                return Err(BridgeError::InvalidFieldValue(
                    "sticker transform 'rotation_deg' must be finite and in [-3600, 3600]".into(),
                ));
            }
        }
        for (name, val) in [("offset_x", self.offset_x), ("offset_y", self.offset_y)] {
            if let Some(v) = val {
                if !v.is_finite() || !(-1_000.0..=1_000.0).contains(&v) {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "sticker transform '{name}' must be finite and in [-1000, 1000]"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Real MMS media attachment part passed over NDJSON v1 (`sms_relay_send`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsMediaPartInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    pub mime_type: String,
    pub data_b64: String,
}

/// Serialized `SignedTreeHead` input for Key Transparency IPC commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtTreeHeadInput {
    pub tree_id: u64,
    pub tree_size: u64,
    pub timestamp_ms: u64,
    pub root_hash_hex: String,
    pub signature_b64: String,
}

/// Inbound Blood (`enclave-imagent` / UI) -> Rust crypto worker request envelope.
#[derive(Clone, PartialEq)]
pub enum BridgeRequest {
    // --- Core commands from `crypto_bridge.blood` (100% wire compatible) ---
    SendMessage {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        service: ServiceKind,
        text: String,
        reply_to_guid: Option<String>,
        recipients: Vec<String>,
        group_id: Option<String>,
        use_sender_key: bool,
        notify_anyway: bool,
    },
    SendAttachment {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        service: ServiceKind,
        file_path: String,
        caption: Option<String>,
        reply_to_guid: Option<String>,
        recipients: Vec<String>,
        group_id: Option<String>,
    },
    SendAudioMessage {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        service: ServiceKind,
        audio_path: String,
        duration_ms: u64,
        peaks: Vec<u8>,
        reply_to_guid: Option<String>,
        recipients: Vec<String>,
        group_id: Option<String>,
    },
    ScheduleSendLater {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        service: ServiceKind,
        text: String,
        send_at_unix_s: u64,
        recipients: Vec<String>,
        group_id: Option<String>,
    },
    EditMessage {
        request_id: u64,
        chat_id: String,
        target_guid: String,
        new_text: String,
        part_index: u64,
        recipients: Vec<String>,
    },
    UnsendMessage {
        request_id: u64,
        chat_id: String,
        target_guid: String,
        part_index: u64,
        recipients: Vec<String>,
    },
    ToggleTapback {
        request_id: u64,
        chat_id: String,
        target_guid: String,
        reaction_tag: String,
        enable: bool,
        target_part: Option<u64>,
        target_text: Option<String>,
        recipients: Vec<String>,
        group_id: Option<String>,
        sticker: Option<StickerDescriptor>,
    },
    RetryMessage {
        request_id: u64,
        chat_id: String,
        guid: String,
        fallback_to_sms: bool,
        recipients: Vec<String>,
        group_id: Option<String>,
        reply_to_guid: Option<String>,
        text: Option<String>,
    },
    QueryReachability {
        request_id: u64,
        handle_uri: String,
    },
    SetReadReceiptPolicy {
        request_id: u64,
        chat_id: String,
        send_receipts: bool,
    },
    VerifyContactKey {
        request_id: u64,
        handle_uri: String,
        kt_gossip_b64: Option<String>,
    },

    // --- APNs / IDS Session Lifecycle ---
    SessionConnect {
        request_id: u64,
        self_handle: Option<String>,
        state_dir: Option<String>,
    },
    SessionKeepalive {
        request_id: u64,
    },
    SessionHealthCheck {
        request_id: u64,
        boottime_jump_ms: Option<u64>,
    },
    SessionReconnect {
        request_id: u64,
        reason: Option<String>,
    },
    SetSelfAliases {
        request_id: u64,
        aliases: Vec<String>,
    },
    PollEvents {
        request_id: u64,
        timeout_ms: u64,
    },

    // --- Apple ID Account Auth & Handle Management ---
    AuthStatus {
        request_id: u64,
    },
    AuthSignIn {
        request_id: u64,
        apple_id: String,
        password: Zeroizing<String>,
    },
    AuthSubmit2fa {
        request_id: u64,
        code: Zeroizing<String>,
    },
    AuthSetDefaultHandle {
        request_id: u64,
        handle: String,
    },
    AuthSignOut {
        request_id: u64,
    },

    // --- Wired O(1) Group Sender Keys (`imsg::sender_key`) ---
    SenderKeyDistribute {
        request_id: u64,
        group_id: String,
        participant_id: u64,
        device_tokens_hex: Vec<String>,
    },
    SenderKeyIngest {
        request_id: u64,
        material_bplist_b64: Zeroizing<String>,
    },
    SenderKeySeal {
        request_id: u64,
        group_id: String,
        plaintext_b64: String,
    },
    SenderKeyOpen {
        request_id: u64,
        ciphertext_bplist_b64: String,
    },
    SenderKeyRotate {
        request_id: u64,
        group_id: String,
        participant_id: u64,
        device_tokens_hex: Vec<String>,
    },

    // --- macOS 27.2 Cross-Device Sync & Madrid Commands ---
    SyncPeerMessage {
        request_id: u64,
        chat_id: String,
        guid: String,
        sender: String,
        participants: Vec<String>,
        text: String,
        service: ServiceKind,
        is_outbound: bool,
        timestamp_ns: u64,
        group_id: Option<String>,
    },
    SyncReadState {
        request_id: u64,
        chat_id: String,
        last_read_guid: String,
        participants: Vec<String>,
        timestamp_ns: u64,
        /// Also tell the sender (`c = 102`), not only this account's devices.
        send_read_receipt: bool,
    },
    /// Broadcast a typing indicator to `recipients`.
    SendTyping {
        request_id: u64,
        chat_id: String,
        recipients: Vec<String>,
        group_id: Option<String>,
        is_typing: bool,
    },
    /// Download a previously announced attachment into `<state_dir>/attachments/`.
    /// Completion arrives later as `attachment_downloaded`.
    FetchAttachment {
        request_id: u64,
        msg_guid: String,
        attachment_guid: String,
        sender: Option<String>,
    },
    /// Confirm that a live `IncomingWire` message passed BlastDoor and was
    /// committed, authorizing the bridge to emit its `c=101` Delivered receipt.
    SendDeliveredReceipt {
        request_id: u64,
        guid: String,
    },
    SyncDelete {
        request_id: u64,
        chat_id: String,
        message_guids: Vec<String>,
        recoverable: bool,
        deleted_at_unix_s: u64,
    },
    SyncMarkUnread {
        request_id: u64,
        chat_id: String,
        guid: Option<String>,
        unread: bool,
        muted: Option<bool>,
        pinned: Option<bool>,
        pin_order: Option<u64>,
        read_receipts: Option<bool>,
        timestamp_ns: u64,
    },
    SyncNickname {
        request_id: u64,
        nickname_record_id: String,
        action: String,
        first_name: Option<String>,
        last_name: Option<String>,
        audience_handles: Vec<String>,
        poster_sha256_hex: Option<String>,
    },
    ReportSpam {
        request_id: u64,
        chat_id: String,
        message_guid: String,
        reported_sender: String,
        reason: String,
        block_sender: bool,
    },
    FlushStorageAck {
        request_id: u64,
        committed_count: u64,
    },
    SendAudioSavedReceipt {
        request_id: u64,
        chat_id: String,
        guid: String,
        recipients: Vec<String>,
    },
    SendPlayedReceipt {
        request_id: u64,
        chat_id: String,
        guid: String,
        recipients: Vec<String>,
    },
    CancelSendLater {
        request_id: u64,
        chat_id: String,
        guid: String,
    },
    RescheduleSendLater {
        request_id: u64,
        chat_id: String,
        guid: String,
        new_send_at_unix_s: u64,
    },

    // --- StatusKit Focus ("Notifications Silenced" / "Notify Anyway") ---
    StatusKitSubscribe {
        request_id: u64,
        handle_uri: String,
        channel_id: String,
        channel_key_b64: Option<Zeroizing<String>>,
    },
    StatusKitPublish {
        request_id: u64,
        channel_id: String,
        is_available: bool,
        focus_mode_id: Option<String>,
        expires_at_unix_s: Option<u64>,
    },
    StatusKitIngest {
        request_id: u64,
        handle_uri: String,
        update_bplist_b64: String,
    },
    StatusKitQuery {
        request_id: u64,
        handle_uri: String,
    },

    // --- Contact Key Verification (Key Transparency) ---
    KtConfigureKeys {
        request_id: u64,
        vrf_public_key_hex: String,
        log_signing_key_b64: String,
    },
    KtAcceptLogHead {
        request_id: u64,
        tree_id: u64,
        tree_size: u64,
        timestamp_ms: u64,
        root_hash_hex: String,
        signature_b64: String,
        consistency_proof_hex: Vec<String>,
    },
    KtVerifyPeerInclusion {
        request_id: u64,
        handle_uri: String,
        vrf_proof_b64: String,
        map_tree_id: u64,
        leaf_value_b64: String,
        map_siblings_hex: Vec<Option<String>>,
        map_head: KtTreeHeadInput,
        pat_leaf_index: u64,
        pat_proof_hex: Vec<String>,
        pat_head: KtTreeHeadInput,
    },
    KtCheckGossip {
        request_id: u64,
        handle_uri: String,
        gossip_b64: String,
    },

    // --- Bidirectional 6-Zone CloudKit MiC ---
    CloudKitSyncZone {
        request_id: u64,
        zone_name: String,
        change_token_b64: Option<String>,
        max_records: u32,
    },
    CloudKitSaveRecord {
        request_id: u64,
        zone_name: String,
        record_name: String,
        record_type: String,
        fields_b64: Vec<(String, String)>,
        unencrypted_strings: Vec<(String, String)>,
        expected_etag: Option<String>,
    },
    CloudKitDeleteRecord {
        request_id: u64,
        zone_name: String,
        record_name: String,
    },
    CloudKitSoftDelete {
        request_id: u64,
        chat_id: String,
        message_guids: Vec<String>,
        deleted_at_unix_s: u64,
    },
    CloudKitRecoverDeleted {
        request_id: u64,
        record_name: String,
        now_unix_s: u64,
    },

    // --- Authenticated SMS/MMS Text Message Forwarding (`alloy.sms`) ---
    SmsRelayProbe {
        request_id: u64,
    },
    SmsRelayRequestPairing {
        request_id: u64,
        device_name: Option<String>,
    },
    /// Intentionally rejected fail-closed over IPC: `c=145` SMS relay confirmation
    /// can ONLY be applied when arriving over authenticated `alloy.sms` transport.
    SmsRelayApplyConfirm {
        request_id: u64,
    },
    SmsRelaySend {
        request_id: u64,
        chat_id: String,
        recipients: Vec<String>,
        text: String,
        subject: Option<String>,
        media_parts: Vec<SmsMediaPartInput>,
    },

    // --- MMCS Upload / Download / Multi-Gen PCS + Refresh Token ---
    MmcsUpload {
        request_id: u64,
        plaintext_b64: String,
        filename: String,
        use_v2: bool,
    },
    MmcsDownload {
        request_id: u64,
        mmcs_url: String,
        mmcs_owner: String,
        signature_hex: String,
        key_handle: String,
        expected_size: Option<u64>,
        ciphertext_b64: Option<String>,
    },
    MmcsRefreshToken {
        request_id: u64,
        mmcs_url: String,
        mmcs_owner: String,
        signature_hex: String,
    },
}

impl BridgeRequest {
    pub fn request_id(&self) -> u64 {
        match self {
            Self::SendMessage { request_id, .. }
            | Self::SendAttachment { request_id, .. }
            | Self::SendAudioMessage { request_id, .. }
            | Self::ScheduleSendLater { request_id, .. }
            | Self::EditMessage { request_id, .. }
            | Self::UnsendMessage { request_id, .. }
            | Self::ToggleTapback { request_id, .. }
            | Self::RetryMessage { request_id, .. }
            | Self::QueryReachability { request_id, .. }
            | Self::SetReadReceiptPolicy { request_id, .. }
            | Self::VerifyContactKey { request_id, .. }
            | Self::SessionConnect { request_id, .. }
            | Self::SessionKeepalive { request_id, .. }
            | Self::SessionHealthCheck { request_id, .. }
            | Self::SessionReconnect { request_id, .. }
            | Self::SetSelfAliases { request_id, .. }
            | Self::PollEvents { request_id, .. }
            | Self::AuthStatus { request_id, .. }
            | Self::AuthSignIn { request_id, .. }
            | Self::AuthSubmit2fa { request_id, .. }
            | Self::AuthSetDefaultHandle { request_id, .. }
            | Self::AuthSignOut { request_id, .. }
            | Self::SenderKeyDistribute { request_id, .. }
            | Self::SenderKeyIngest { request_id, .. }
            | Self::SenderKeySeal { request_id, .. }
            | Self::SenderKeyOpen { request_id, .. }
            | Self::SenderKeyRotate { request_id, .. }
            | Self::SyncPeerMessage { request_id, .. }
            | Self::SyncReadState { request_id, .. }
            | Self::SendTyping { request_id, .. }
            | Self::FetchAttachment { request_id, .. }
            | Self::SendDeliveredReceipt { request_id, .. }
            | Self::SyncDelete { request_id, .. }
            | Self::SyncMarkUnread { request_id, .. }
            | Self::SyncNickname { request_id, .. }
            | Self::ReportSpam { request_id, .. }
            | Self::FlushStorageAck { request_id, .. }
            | Self::SendAudioSavedReceipt { request_id, .. }
            | Self::SendPlayedReceipt { request_id, .. }
            | Self::CancelSendLater { request_id, .. }
            | Self::RescheduleSendLater { request_id, .. }
            | Self::StatusKitSubscribe { request_id, .. }
            | Self::StatusKitPublish { request_id, .. }
            | Self::StatusKitIngest { request_id, .. }
            | Self::StatusKitQuery { request_id, .. }
            | Self::KtConfigureKeys { request_id, .. }
            | Self::KtAcceptLogHead { request_id, .. }
            | Self::KtVerifyPeerInclusion { request_id, .. }
            | Self::KtCheckGossip { request_id, .. }
            | Self::CloudKitSyncZone { request_id, .. }
            | Self::CloudKitSaveRecord { request_id, .. }
            | Self::CloudKitDeleteRecord { request_id, .. }
            | Self::CloudKitSoftDelete { request_id, .. }
            | Self::CloudKitRecoverDeleted { request_id, .. }
            | Self::SmsRelayProbe { request_id, .. }
            | Self::SmsRelayRequestPairing { request_id, .. }
            | Self::SmsRelayApplyConfirm { request_id, .. }
            | Self::SmsRelaySend { request_id, .. }
            | Self::MmcsUpload { request_id, .. }
            | Self::MmcsDownload { request_id, .. }
            | Self::MmcsRefreshToken { request_id, .. } => *request_id,
        }
    }
}

impl std::fmt::Debug for BridgeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthSignIn {
                request_id,
                apple_id,
                ..
            } => f
                .debug_struct("AuthSignIn")
                .field("request_id", request_id)
                .field("apple_id", apple_id)
                .field("password", &"<redacted>")
                .finish(),
            Self::AuthSubmit2fa { request_id, .. } => f
                .debug_struct("AuthSubmit2fa")
                .field("request_id", request_id)
                .field("code", &"<redacted>")
                .finish(),
            Self::SenderKeyIngest { request_id, .. } => f
                .debug_struct("SenderKeyIngest")
                .field("request_id", request_id)
                .field("material_bplist_b64", &"<redacted>")
                .finish(),
            Self::StatusKitSubscribe {
                request_id,
                handle_uri,
                channel_id,
                ..
            } => f
                .debug_struct("StatusKitSubscribe")
                .field("request_id", request_id)
                .field("handle_uri", handle_uri)
                .field("channel_id", channel_id)
                .field("channel_key_b64", &"<redacted>")
                .finish(),
            Self::AuthStatus { request_id } => f
                .debug_struct("AuthStatus")
                .field("request_id", request_id)
                .finish(),
            Self::AuthSetDefaultHandle { request_id, handle } => f
                .debug_struct("AuthSetDefaultHandle")
                .field("request_id", request_id)
                .field("handle", handle)
                .finish(),
            Self::AuthSignOut { request_id } => f
                .debug_struct("AuthSignOut")
                .field("request_id", request_id)
                .finish(),
            other => f
                .debug_struct("BridgeRequest")
                .field("request_id", &other.request_id())
                .finish_non_exhaustive(),
        }
    }
}

/// Outbound Rust -> Blood event envelope.
///
/// The first 7 variants are 100% byte-for-byte wire-compatible with
/// `enclave-blood/crypto_bridge.blood::decode_bridge_event`.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeEvent {
    // --- Core 7 `crypto_bridge.blood` events ---
    EngineReady {
        self_handle: String,
        pq3_active: bool,
        sep_baa_active: bool,
        sms_relay_available: bool,
        /// State of a managed iMessage connection; empty when there is none.
        connection: String,
    },
    SendConfirmed {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        wire_guid: String,
        service: ServiceKind,
    },
    SendFailed {
        request_id: u64,
        chat_id: String,
        guid: String,
        reason: String,
        can_fallback_sms: bool,
    },
    DeliveryUpdated {
        chat_id: String,
        guid: String,
        status: DeliveryStatusTag,
        timestamp_ns: u64,
    },
    ReachabilityResult {
        request_id: u64,
        handle_uri: String,
        reachability: PeerReachability,
    },
    KeyVerificationUpdated {
        handle_uri: String,
        state: KeyVerificationState,
        fingerprint_prefix: String,
    },
    PeerTyping {
        chat_id: String,
        sender: String,
        is_typing: bool,
    },

    // --- Extended `enclave-imagent` events ---
    SessionLifecycle {
        state: String,
        token_rotated: bool,
        re_registration_required: bool,
        detail: String,
    },
    FocusStatusUpdated {
        handle_uri: String,
        is_available: bool,
        focus_mode_id: Option<String>,
        expires_at_unix_s: Option<u64>,
    },
    SyncCommandReceived {
        command: u64,
        summary: Value,
    },
    SmsRelayEvent {
        summary: Value,
    },
    CloudKitRecordsStaged {
        zone_name: String,
        record_count: usize,
        deleted_count: usize,
        next_token_b64: Option<String>,
    },
    /// Per-record two-stage CloudKit MiC staging event matching `crypto_bridge.blood::BridgeEvent::CloudKitRecordStaged`.
    CloudKitRecordStaged {
        zone_name: String,
        record_name: String,
        guid: String,
        record_type: String,
        parent_id: String,
        change_tag: String,
        modified_by_device: String,
        decrypt_ok: bool,
        payload_json: String,
        next_change_token: String,
    },
    /// Inbound decrypted wire payload routed to Blood's BlastDoor (`crypto_bridge.blood::BridgeEvent::IncomingWire`).
    IncomingWire {
        guid: String,
        chat_id: String,
        sender: String,
        is_from_me: bool,
        service: ServiceKind,
        timestamp_ns: u64,
        encryption: EncryptionTier,
        signature_verified: bool,
        replay_sender_key: String,
        replay_counter: u64,
        payload_json: String,
        /// Every participant except this account (empty when unknown).
        participants: Vec<String>,
        group_name: Option<String>,
        /// Whether the sender requested a `c=101` Delivered receipt (only sent
        /// after BlastDoor accepts and the daemon replies with `send_delivered_receipt`).
        wants_delivered: bool,
    },
    /// Result of a `fetch_attachment` request. `file_name` is a bare name inside
    /// `<state_dir>/attachments/`; empty when `ok` is false.
    AttachmentDownloaded {
        msg_guid: String,
        attachment_guid: String,
        file_name: String,
        ok: bool,
    },
    /// Metadata for an outbound attachment persisted into `<state_dir>/attachments/`
    /// and uploaded via MMCS (emitted immediately before `send_confirmed`).
    AttachmentSent {
        request_id: u64,
        chat_id: String,
        client_temp_guid: String,
        wire_guid: String,
        attachment_guid: String,
        local_name: String,
        filename: String,
        mime_type: String,
        kind: String,
        size_bytes: u64,
        width_px: u32,
        height_px: u32,
    },
    /// End-of-catchup storage marker emitted prior to Blood issuing `flush_storage_ack` (`c=160`).
    StorageBatchComplete {
        batch_id: String,
        highest_token: String,
        message_count: u64,
    },
    /// Secret-free Apple ID account authentication & live APNs connection snapshot.
    AuthStatusUpdated {
        state: String,
        apple_id: String,
        confirmed_handles: Vec<String>,
        default_handle: String,
        apns_connected: bool,
        connection: String,
        error: Option<String>,
    },
}

impl BridgeEvent {
    /// Returns `true` for every event kind accepted by `crypto_bridge.blood::decode_bridge_event`.
    pub fn is_core_ui_event(&self) -> bool {
        matches!(
            self,
            Self::EngineReady { .. }
                | Self::SendConfirmed { .. }
                | Self::SendFailed { .. }
                | Self::DeliveryUpdated { .. }
                | Self::ReachabilityResult { .. }
                | Self::KeyVerificationUpdated { .. }
                | Self::PeerTyping { .. }
                | Self::SessionLifecycle { .. }
                | Self::FocusStatusUpdated { .. }
                | Self::CloudKitRecordsStaged { .. }
                | Self::CloudKitRecordStaged { .. }
                | Self::IncomingWire { .. }
                | Self::AttachmentDownloaded { .. }
                | Self::AttachmentSent { .. }
                | Self::StorageBatchComplete { .. }
                | Self::AuthStatusUpdated { .. }
        )
    }

    pub fn to_json_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), Value::from(BRIDGE_PROTOCOL_VERSION));
        match self {
            Self::EngineReady {
                self_handle,
                pq3_active,
                sep_baa_active,
                sms_relay_available,
                connection,
            } => {
                m.insert("kind".into(), Value::from("engine_ready"));
                m.insert("self_handle".into(), Value::from(self_handle.as_str()));
                m.insert("pq3_active".into(), Value::from(*pq3_active));
                m.insert("sep_baa_active".into(), Value::from(*sep_baa_active));
                m.insert(
                    "sms_relay_available".into(),
                    Value::from(*sms_relay_available),
                );
                if !connection.is_empty() {
                    m.insert("connection".into(), Value::from(connection.as_str()));
                }
            }
            Self::SendConfirmed {
                request_id,
                chat_id,
                client_temp_guid,
                wire_guid,
                service,
            } => {
                m.insert("id".into(), Value::from(*request_id));
                m.insert("kind".into(), Value::from("send_confirmed"));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert(
                    "client_temp_guid".into(),
                    Value::from(client_temp_guid.as_str()),
                );
                m.insert("wire_guid".into(), Value::from(wire_guid.as_str()));
                m.insert("service".into(), Value::from(service.as_tag()));
            }
            Self::SendFailed {
                request_id,
                chat_id,
                guid,
                reason,
                can_fallback_sms,
            } => {
                m.insert("id".into(), Value::from(*request_id));
                m.insert("kind".into(), Value::from("send_failed"));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert("guid".into(), Value::from(guid.as_str()));
                m.insert("reason".into(), Value::from(scrub_secrets(reason)));
                m.insert("can_fallback_sms".into(), Value::from(*can_fallback_sms));
            }
            Self::DeliveryUpdated {
                chat_id,
                guid,
                status,
                timestamp_ns,
            } => {
                m.insert("kind".into(), Value::from("delivery_updated"));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert("guid".into(), Value::from(guid.as_str()));
                m.insert("status".into(), Value::from(status.as_tag()));
                m.insert("timestamp_ns".into(), Value::from(*timestamp_ns));
            }
            Self::ReachabilityResult {
                request_id,
                handle_uri,
                reachability,
            } => {
                m.insert("id".into(), Value::from(*request_id));
                m.insert("kind".into(), Value::from("reachability_result"));
                m.insert("handle_uri".into(), Value::from(handle_uri.as_str()));
                m.insert("reachability".into(), Value::from(reachability.as_tag()));
            }
            Self::KeyVerificationUpdated {
                handle_uri,
                state,
                fingerprint_prefix,
            } => {
                m.insert("kind".into(), Value::from("key_verification_updated"));
                m.insert("handle_uri".into(), Value::from(handle_uri.as_str()));
                m.insert("state".into(), Value::from(state.as_tag()));
                m.insert(
                    "fingerprint_prefix".into(),
                    Value::from(fingerprint_prefix.as_str()),
                );
            }
            Self::PeerTyping {
                chat_id,
                sender,
                is_typing,
            } => {
                m.insert("kind".into(), Value::from("peer_typing"));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert("sender".into(), Value::from(sender.as_str()));
                m.insert("is_typing".into(), Value::from(*is_typing));
            }
            Self::SessionLifecycle {
                state,
                token_rotated,
                re_registration_required,
                detail,
            } => {
                m.insert("kind".into(), Value::from("session_lifecycle"));
                m.insert("state".into(), Value::from(state.as_str()));
                m.insert("token_rotated".into(), Value::from(*token_rotated));
                m.insert(
                    "re_registration_required".into(),
                    Value::from(*re_registration_required),
                );
                m.insert("detail".into(), Value::from(scrub_secrets(detail)));
            }
            Self::FocusStatusUpdated {
                handle_uri,
                is_available,
                focus_mode_id,
                expires_at_unix_s,
            } => {
                m.insert("kind".into(), Value::from("focus_status_updated"));
                m.insert("handle_uri".into(), Value::from(handle_uri.as_str()));
                m.insert("is_available".into(), Value::from(*is_available));
                if let Some(mode) = focus_mode_id {
                    m.insert("focus_mode_id".into(), Value::from(mode.as_str()));
                }
                if let Some(exp) = expires_at_unix_s {
                    m.insert("expires_at_unix_s".into(), Value::from(*exp));
                }
            }
            Self::SyncCommandReceived { command, summary } => {
                m.insert("kind".into(), Value::from("sync_command_received"));
                m.insert("command".into(), Value::from(*command));
                m.insert("summary".into(), summary.clone());
            }
            Self::SmsRelayEvent { summary } => {
                m.insert("kind".into(), Value::from("sms_relay_event"));
                m.insert("summary".into(), summary.clone());
            }
            Self::CloudKitRecordsStaged {
                zone_name,
                record_count,
                deleted_count,
                next_token_b64,
            } => {
                m.insert("kind".into(), Value::from("cloudkit_records_staged"));
                m.insert("zone_name".into(), Value::from(zone_name.as_str()));
                m.insert("record_count".into(), Value::from(*record_count as u64));
                m.insert("deleted_count".into(), Value::from(*deleted_count as u64));
                if let Some(tok) = next_token_b64 {
                    m.insert("next_token_b64".into(), Value::from(tok.as_str()));
                }
            }
            Self::CloudKitRecordStaged {
                zone_name,
                record_name,
                guid,
                record_type,
                parent_id,
                change_tag,
                modified_by_device,
                decrypt_ok,
                payload_json,
                next_change_token,
            } => {
                m.insert("kind".into(), Value::from("cloudkit_record_staged"));
                m.insert("zone_name".into(), Value::from(zone_name.as_str()));
                m.insert("record_name".into(), Value::from(record_name.as_str()));
                m.insert("guid".into(), Value::from(guid.as_str()));
                m.insert("record_type".into(), Value::from(record_type.as_str()));
                m.insert("parent_id".into(), Value::from(parent_id.as_str()));
                m.insert("change_tag".into(), Value::from(change_tag.as_str()));
                m.insert(
                    "modified_by_device".into(),
                    Value::from(modified_by_device.as_str()),
                );
                m.insert("decrypt_ok".into(), Value::from(*decrypt_ok));
                m.insert("payload_json".into(), Value::from(payload_json.as_str()));
                m.insert(
                    "next_change_token".into(),
                    Value::from(next_change_token.as_str()),
                );
            }
            Self::IncomingWire {
                guid,
                chat_id,
                sender,
                is_from_me,
                service,
                timestamp_ns,
                encryption,
                signature_verified,
                replay_sender_key,
                replay_counter,
                payload_json,
                participants,
                group_name,
                wants_delivered,
            } => {
                m.insert("kind".into(), Value::from("incoming_wire"));
                m.insert("guid".into(), Value::from(guid.as_str()));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert("sender".into(), Value::from(sender.as_str()));
                m.insert("is_from_me".into(), Value::from(*is_from_me));
                m.insert("service".into(), Value::from(service.as_tag()));
                m.insert("timestamp_ns".into(), Value::from(*timestamp_ns));
                m.insert("encryption".into(), Value::from(encryption.as_tag()));
                m.insert(
                    "signature_verified".into(),
                    Value::from(*signature_verified),
                );
                m.insert(
                    "replay_sender_key".into(),
                    Value::from(replay_sender_key.as_str()),
                );
                m.insert("replay_counter".into(), Value::from(*replay_counter));
                m.insert("payload_json".into(), Value::from(payload_json.as_str()));
                if !participants.is_empty() {
                    m.insert("participants".into(), Value::from(participants.clone()));
                }
                if let Some(name) = group_name {
                    m.insert("group_name".into(), Value::from(name.as_str()));
                }
                if *wants_delivered {
                    m.insert("wants_delivered".into(), Value::from(true));
                }
            }
            Self::AttachmentDownloaded {
                msg_guid,
                attachment_guid,
                file_name,
                ok,
            } => {
                m.insert("kind".into(), Value::from("attachment_downloaded"));
                m.insert("msg_guid".into(), Value::from(msg_guid.as_str()));
                m.insert(
                    "attachment_guid".into(),
                    Value::from(attachment_guid.as_str()),
                );
                m.insert("file_name".into(), Value::from(file_name.as_str()));
                m.insert("ok".into(), Value::from(*ok));
            }
            Self::AttachmentSent {
                request_id,
                chat_id,
                client_temp_guid,
                wire_guid,
                attachment_guid,
                local_name,
                filename,
                mime_type,
                kind,
                size_bytes,
                width_px,
                height_px,
            } => {
                m.insert("id".into(), Value::from(*request_id));
                m.insert("kind".into(), Value::from("attachment_sent"));
                m.insert("chat_id".into(), Value::from(chat_id.as_str()));
                m.insert(
                    "client_temp_guid".into(),
                    Value::from(client_temp_guid.as_str()),
                );
                m.insert("wire_guid".into(), Value::from(wire_guid.as_str()));
                m.insert(
                    "attachment_guid".into(),
                    Value::from(attachment_guid.as_str()),
                );
                m.insert("local_name".into(), Value::from(local_name.as_str()));
                m.insert("filename".into(), Value::from(filename.as_str()));
                m.insert("mime_type".into(), Value::from(mime_type.as_str()));
                m.insert("attachment_kind".into(), Value::from(kind.as_str()));
                m.insert("size_bytes".into(), Value::from(*size_bytes));
                m.insert("width_px".into(), Value::from(*width_px));
                m.insert("height_px".into(), Value::from(*height_px));
            }
            Self::StorageBatchComplete {
                batch_id,
                highest_token,
                message_count,
            } => {
                m.insert("kind".into(), Value::from("storage_batch_complete"));
                m.insert("batch_id".into(), Value::from(batch_id.as_str()));
                m.insert("highest_token".into(), Value::from(highest_token.as_str()));
                m.insert("message_count".into(), Value::from(*message_count));
            }
            Self::AuthStatusUpdated {
                state,
                apple_id,
                confirmed_handles,
                default_handle,
                apns_connected,
                connection,
                error,
            } => {
                m.insert("kind".into(), Value::from("auth_status_updated"));
                m.insert("state".into(), Value::from(state.as_str()));
                m.insert("apple_id".into(), Value::from(apple_id.as_str()));
                m.insert(
                    "confirmed_handles".into(),
                    Value::from(confirmed_handles.clone()),
                );
                m.insert("default_handle".into(), Value::from(default_handle.as_str()));
                m.insert("apns_connected".into(), Value::from(*apns_connected));
                m.insert("connection".into(), Value::from(connection.as_str()));
                if let Some(err) = error {
                    if !err.is_empty() {
                        m.insert("error".into(), Value::from(scrub_secrets(err)));
                    }
                }
            }
        }
        Value::Object(m)
    }

    pub fn encode_ndjson(&self) -> BridgeResult<String> {
        encode_json_frame(&self.to_json_value())
    }
}

/// Typed RPC response for extended daemon requests or parse/dispatch errors.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeResponse {
    Ok {
        request_id: u64,
        result: Value,
    },
    Error {
        request_id: Option<u64>,
        code: String,
        message: String,
    },
}

impl BridgeResponse {
    pub fn ok(request_id: u64, result: Value) -> Self {
        Self::Ok { request_id, result }
    }

    pub fn from_error(request_id: Option<u64>, err: &BridgeError) -> Self {
        Self::Error {
            request_id,
            code: err.code().to_owned(),
            message: err.safe_message(),
        }
    }

    pub fn to_json_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("v".into(), Value::from(BRIDGE_PROTOCOL_VERSION));
        match self {
            Self::Ok { request_id, result } => {
                m.insert("id".into(), Value::from(*request_id));
                m.insert("kind".into(), Value::from("response"));
                m.insert("ok".into(), Value::from(true));
                m.insert("result".into(), result.clone());
            }
            Self::Error {
                request_id,
                code,
                message,
            } => {
                if let Some(id) = request_id {
                    m.insert("id".into(), Value::from(*id));
                }
                m.insert("kind".into(), Value::from("error"));
                m.insert("ok".into(), Value::from(false));
                m.insert("code".into(), Value::from(code.as_str()));
                m.insert("message".into(), Value::from(scrub_secrets(message)));
            }
        }
        Value::Object(m)
    }

    pub fn encode_ndjson(&self) -> BridgeResult<String> {
        encode_json_frame(&self.to_json_value())
    }
}

/// Unified outbound NDJSON v1 frame emitted by the worker.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeOutbound {
    Event(BridgeEvent),
    Response(BridgeResponse),
}

impl BridgeOutbound {
    pub fn request_id(&self) -> Option<u64> {
        match self {
            Self::Event(
                BridgeEvent::SendConfirmed { request_id, .. }
                | BridgeEvent::SendFailed { request_id, .. }
                | BridgeEvent::ReachabilityResult { request_id, .. },
            ) => Some(*request_id),
            Self::Event(_) => None,
            Self::Response(BridgeResponse::Ok { request_id, .. }) => Some(*request_id),
            Self::Response(BridgeResponse::Error { request_id, .. }) => *request_id,
        }
    }

    pub fn encode_ndjson(&self) -> BridgeResult<String> {
        match self {
            Self::Event(ev) => ev.encode_ndjson(),
            Self::Response(resp) => resp.encode_ndjson(),
        }
    }

    pub fn is_core_ui_compatible(&self) -> bool {
        match self {
            Self::Event(ev) => ev.is_core_ui_event(),
            Self::Response(_) => true,
        }
    }
}

/// Encode a JSON value as a single `\n`-terminated NDJSON line enforcing
/// `BRIDGE_MAX_FRAME_BYTES`.
pub fn encode_json_frame(value: &Value) -> BridgeResult<String> {
    let mut line = serde_json::to_string(value)
        .map_err(|e| BridgeError::InvalidJson(scrub_secrets(&e.to_string())))?;
    line.push('\n');
    if line.len() > BRIDGE_MAX_FRAME_BYTES {
        return Err(BridgeError::FrameTooLarge {
            len: line.len(),
            max: BRIDGE_MAX_FRAME_BYTES,
        });
    }
    Ok(line)
}

// ---------------------------------------------------------------------------
// Strict fail-closed NDJSON v1 request parser
// ---------------------------------------------------------------------------

fn req_u64(obj: &Map<String, Value>, key: &str) -> BridgeResult<u64> {
    let val = obj
        .get(key)
        .ok_or_else(|| BridgeError::MissingField(key.to_owned()))?;
    val.as_u64()
        .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be u64")))
}

fn opt_u64(obj: &Map<String, Value>, key: &str) -> BridgeResult<Option<u64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be u64"))),
    }
}

fn req_str(obj: &Map<String, Value>, key: &str) -> BridgeResult<String> {
    let val = obj
        .get(key)
        .ok_or_else(|| BridgeError::MissingField(key.to_owned()))?;
    val.as_str()
        .map(str::to_owned)
        .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be string")))
}

fn opt_str(obj: &Map<String, Value>, key: &str) -> BridgeResult<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be string"))),
    }
}

fn req_bool(obj: &Map<String, Value>, key: &str) -> BridgeResult<bool> {
    let val = obj
        .get(key)
        .ok_or_else(|| BridgeError::MissingField(key.to_owned()))?;
    val.as_bool()
        .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be bool")))
}

fn opt_bool(obj: &Map<String, Value>, key: &str) -> BridgeResult<Option<bool>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| BridgeError::InvalidFieldValue(format!("field '{key}' must be bool"))),
    }
}

fn opt_u8_vec(obj: &Map<String, Value>, key: &str) -> BridgeResult<Vec<u8>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            if arr.len() > 128 {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "field '{key}' exceeds max length 128"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item.as_u64().ok_or_else(|| {
                    BridgeError::InvalidFieldValue(format!("field '{key}' items must be integers"))
                })?;
                if n > 255 {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "field '{key}' items must be in 0..=255"
                    )));
                }
                out.push(n as u8);
            }
            Ok(out)
        }
        Some(_) => Err(BridgeError::InvalidFieldValue(format!(
            "field '{key}' must be array of integers"
        ))),
    }
}

fn opt_str_vec(obj: &Map<String, Value>, key: &str) -> BridgeResult<Vec<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    BridgeError::InvalidFieldValue(format!("field '{key}' items must be strings"))
                })?;
                out.push(s.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(BridgeError::InvalidFieldValue(format!(
            "field '{key}' must be array of strings"
        ))),
    }
}

fn opt_str_pair_vec(obj: &Map<String, Value>, key: &str) -> BridgeResult<Vec<(String, String)>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                let s = v.as_str().ok_or_else(|| {
                    BridgeError::InvalidFieldValue(format!(
                        "field '{key}.{k}' value must be string"
                    ))
                })?;
                out.push((k.clone(), s.to_owned()));
            }
            Ok(out)
        }
        Some(_) => Err(BridgeError::InvalidFieldValue(format!(
            "field '{key}' must be string-to-string object"
        ))),
    }
}

fn take_req_secret_str(obj: &mut Map<String, Value>, key: &str) -> BridgeResult<Zeroizing<String>> {
    match obj.remove(key) {
        None => Err(BridgeError::MissingField(key.to_owned())),
        Some(Value::String(s)) => Ok(Zeroizing::new(s)),
        Some(_) => Err(BridgeError::InvalidFieldValue(format!(
            "field '{key}' must be string"
        ))),
    }
}

fn take_opt_secret_str(
    obj: &mut Map<String, Value>,
    key: &str,
) -> BridgeResult<Option<Zeroizing<String>>> {
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(Zeroizing::new(s))),
        Some(_) => Err(BridgeError::InvalidFieldValue(format!(
            "field '{key}' must be string"
        ))),
    }
}

/// Strictly parse an NDJSON v1 [`BridgeRequest`] line in a single JSON pass,
/// returning `(optional_request_id, result)` so error replies stay correlated
/// without re-parsing malformed or oversized frames.
pub fn parse_bridge_request_with_id(raw_frame: &str) -> (Option<u64>, BridgeResult<BridgeRequest>) {
    if raw_frame.len() > BRIDGE_MAX_FRAME_BYTES {
        return (
            None,
            Err(BridgeError::FrameTooLarge {
                len: raw_frame.len(),
                max: BRIDGE_MAX_FRAME_BYTES,
            }),
        );
    }
    let trimmed = raw_frame.trim();
    if trimmed.is_empty() {
        return (None, Err(BridgeError::EmptyFrame));
    }
    let mut val: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return (
                None,
                Err(BridgeError::InvalidJson(scrub_secrets(&e.to_string()))),
            );
        }
    };
    let Some(obj) = val.as_object_mut() else {
        return (
            None,
            Err(BridgeError::InvalidJson(
                "frame root must be a JSON object".into(),
            )),
        );
    };
    let maybe_id = obj.get("id").and_then(Value::as_u64);
    (maybe_id, parse_bridge_request_obj(obj))
}

/// Strictly parse an NDJSON v1 [`BridgeRequest`] line, failing closed on oversized
/// frames, bad protocol versions, unknown kinds, missing fields, or invalid values.
pub fn parse_bridge_request(raw_frame: &str) -> BridgeResult<BridgeRequest> {
    parse_bridge_request_with_id(raw_frame).1
}

fn parse_bridge_request_obj(obj: &mut Map<String, Value>) -> BridgeResult<BridgeRequest> {
    let version = req_u64(obj, "v")?;
    if version != BRIDGE_PROTOCOL_VERSION {
        return Err(BridgeError::UnsupportedVersion(version));
    }
    let kind = req_str(obj, "kind")?;

    match kind.as_str() {
        // --- Core 9 `crypto_bridge.blood` commands ---
        "send_message" => Ok(BridgeRequest::SendMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
            text: req_str(obj, "text")?,
            reply_to_guid: opt_str(obj, "reply_to_guid")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
            use_sender_key: opt_bool(obj, "use_sender_key")?.unwrap_or(false),
            notify_anyway: opt_bool(obj, "notify_anyway")?.unwrap_or(false),
        }),
        "send_attachment" => Ok(BridgeRequest::SendAttachment {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
            file_path: req_str(obj, "file_path")?,
            caption: opt_str(obj, "caption")?,
            reply_to_guid: opt_str(obj, "reply_to_guid")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
        }),
        "send_audio_message" => Ok(BridgeRequest::SendAudioMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
            audio_path: req_str(obj, "audio_path")?,
            duration_ms: opt_u64(obj, "duration_ms")?.unwrap_or(0),
            peaks: opt_u8_vec(obj, "peaks")?,
            reply_to_guid: opt_str(obj, "reply_to_guid")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
        }),
        "schedule_send_later" => Ok(BridgeRequest::ScheduleSendLater {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
            text: req_str(obj, "text")?,
            send_at_unix_s: req_u64(obj, "send_at_unix_s")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
        }),
        "edit_message" => Ok(BridgeRequest::EditMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            target_guid: req_str(obj, "target_guid")?,
            new_text: req_str(obj, "new_text")?,
            part_index: opt_u64(obj, "part_index")?.unwrap_or(0),
            recipients: opt_str_vec(obj, "recipients")?,
        }),
        "unsend_message" => Ok(BridgeRequest::UnsendMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            target_guid: req_str(obj, "target_guid")?,
            part_index: opt_u64(obj, "part_index")?.unwrap_or(0),
            recipients: opt_str_vec(obj, "recipients")?,
        }),
        "toggle_tapback" => {
            let sticker = match obj.get("sticker") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let desc =
                        serde_json::from_value::<StickerDescriptor>(v.clone()).map_err(|e| {
                            BridgeError::InvalidFieldValue(format!("sticker descriptor: {e}"))
                        })?;
                    desc.validate_transforms()?;
                    Some(desc)
                }
            };
            Ok(BridgeRequest::ToggleTapback {
                request_id: req_u64(obj, "id")?,
                chat_id: req_str(obj, "chat_id")?,
                target_guid: req_str(obj, "target_guid")?,
                reaction_tag: req_str(obj, "reaction")?,
                enable: req_bool(obj, "enable")?,
                target_part: opt_u64(obj, "target_part")?,
                target_text: opt_str(obj, "target_text")?,
                recipients: opt_str_vec(obj, "recipients")?,
                group_id: opt_str(obj, "group_id")?,
                sticker,
            })
        }
        "retry_message" => Ok(BridgeRequest::RetryMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            fallback_to_sms: req_bool(obj, "fallback_to_sms")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
            reply_to_guid: opt_str(obj, "reply_to_guid")?,
            text: opt_str(obj, "text")?,
        }),
        "query_reachability" => Ok(BridgeRequest::QueryReachability {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
        }),
        "set_read_receipt_policy" => Ok(BridgeRequest::SetReadReceiptPolicy {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            send_receipts: req_bool(obj, "send_receipts")?,
        }),
        "verify_contact_key" => Ok(BridgeRequest::VerifyContactKey {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
            kt_gossip_b64: opt_str(obj, "kt_gossip_b64")?,
        }),

        // --- Session Lifecycle ---
        "session_connect" => Ok(BridgeRequest::SessionConnect {
            request_id: req_u64(obj, "id")?,
            self_handle: opt_str(obj, "self_handle")?,
            state_dir: opt_str(obj, "state_dir")?,
        }),
        "session_keepalive" => Ok(BridgeRequest::SessionKeepalive {
            request_id: req_u64(obj, "id")?,
        }),
        "session_health_check" => Ok(BridgeRequest::SessionHealthCheck {
            request_id: req_u64(obj, "id")?,
            boottime_jump_ms: opt_u64(obj, "boottime_jump_ms")?,
        }),
        "session_reconnect" => Ok(BridgeRequest::SessionReconnect {
            request_id: req_u64(obj, "id")?,
            reason: opt_str(obj, "reason")?,
        }),
        "set_self_aliases" => Ok(BridgeRequest::SetSelfAliases {
            request_id: req_u64(obj, "id")?,
            aliases: opt_str_vec(obj, "aliases")?,
        }),
        "poll_events" => Ok(BridgeRequest::PollEvents {
            request_id: req_u64(obj, "id")?,
            timeout_ms: opt_u64(obj, "timeout_ms")?.unwrap_or(50),
        }),

        // --- Apple ID Account Auth & Handle Management ---
        "auth_status" => Ok(BridgeRequest::AuthStatus {
            request_id: req_u64(obj, "id")?,
        }),
        "auth_sign_in" => Ok(BridgeRequest::AuthSignIn {
            request_id: req_u64(obj, "id")?,
            apple_id: req_str(obj, "apple_id")?,
            password: take_req_secret_str(obj, "password")?,
        }),
        "auth_submit_2fa" => Ok(BridgeRequest::AuthSubmit2fa {
            request_id: req_u64(obj, "id")?,
            code: take_req_secret_str(obj, "code")?,
        }),
        "auth_set_default_handle" => Ok(BridgeRequest::AuthSetDefaultHandle {
            request_id: req_u64(obj, "id")?,
            handle: req_str(obj, "handle")?,
        }),
        "auth_sign_out" => Ok(BridgeRequest::AuthSignOut {
            request_id: req_u64(obj, "id")?,
        }),

        // --- Group Sender Keys ---
        "sender_key_distribute" => Ok(BridgeRequest::SenderKeyDistribute {
            request_id: req_u64(obj, "id")?,
            group_id: req_str(obj, "group_id")?,
            participant_id: opt_u64(obj, "participant_id")?.unwrap_or(1),
            device_tokens_hex: opt_str_vec(obj, "device_tokens_hex")?,
        }),
        "sender_key_ingest" => Ok(BridgeRequest::SenderKeyIngest {
            request_id: req_u64(obj, "id")?,
            material_bplist_b64: take_req_secret_str(obj, "material_bplist_b64")?,
        }),
        "sender_key_seal" => Ok(BridgeRequest::SenderKeySeal {
            request_id: req_u64(obj, "id")?,
            group_id: req_str(obj, "group_id")?,
            plaintext_b64: req_str(obj, "plaintext_b64")?,
        }),
        "sender_key_open" => Ok(BridgeRequest::SenderKeyOpen {
            request_id: req_u64(obj, "id")?,
            ciphertext_bplist_b64: req_str(obj, "ciphertext_bplist_b64")?,
        }),
        "sender_key_rotate" => Ok(BridgeRequest::SenderKeyRotate {
            request_id: req_u64(obj, "id")?,
            group_id: req_str(obj, "group_id")?,
            participant_id: opt_u64(obj, "participant_id")?.unwrap_or(1),
            device_tokens_hex: opt_str_vec(obj, "device_tokens_hex")?,
        }),

        // --- macOS 27.2 Cross-Device Sync & Madrid Commands ---
        "sync_peer_message" => Ok(BridgeRequest::SyncPeerMessage {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            sender: req_str(obj, "sender")?,
            participants: opt_str_vec(obj, "participants")?,
            text: req_str(obj, "text")?,
            service: ServiceKind::from_tag(
                &opt_str(obj, "service")?.unwrap_or_else(|| "imessage".into()),
            )?,
            is_outbound: opt_bool(obj, "is_outbound")?.unwrap_or(true),
            timestamp_ns: opt_u64(obj, "timestamp_ns")?.unwrap_or(0),
            group_id: opt_str(obj, "group_id")?,
        }),
        "sync_read_state" => Ok(BridgeRequest::SyncReadState {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            last_read_guid: req_str(obj, "last_read_guid")?,
            participants: opt_str_vec(obj, "participants")?,
            timestamp_ns: opt_u64(obj, "timestamp_ns")?.unwrap_or(0),
            send_read_receipt: opt_bool(obj, "send_read_receipt")?.unwrap_or(false),
        }),
        "send_typing" => Ok(BridgeRequest::SendTyping {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            recipients: opt_str_vec(obj, "recipients")?,
            group_id: opt_str(obj, "group_id")?,
            is_typing: req_bool(obj, "is_typing")?,
        }),
        "fetch_attachment" => Ok(BridgeRequest::FetchAttachment {
            request_id: req_u64(obj, "id")?,
            msg_guid: req_str(obj, "msg_guid")?,
            attachment_guid: req_str(obj, "attachment_guid")?,
            sender: opt_str(obj, "sender")?,
        }),
        "send_delivered_receipt" => Ok(BridgeRequest::SendDeliveredReceipt {
            request_id: req_u64(obj, "id")?,
            guid: req_str(obj, "guid")?,
        }),
        "sync_delete" => Ok(BridgeRequest::SyncDelete {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            message_guids: opt_str_vec(obj, "message_guids")?,
            recoverable: opt_bool(obj, "recoverable")?.unwrap_or(true),
            deleted_at_unix_s: opt_u64(obj, "deleted_at_unix_s")?.unwrap_or(0),
        }),
        "sync_mark_unread" => Ok(BridgeRequest::SyncMarkUnread {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: opt_str(obj, "guid")?,
            unread: req_bool(obj, "unread")?,
            muted: opt_bool(obj, "muted")?,
            pinned: opt_bool(obj, "pinned")?,
            pin_order: opt_u64(obj, "pin_order")?,
            read_receipts: opt_bool(obj, "read_receipts")?,
            timestamp_ns: opt_u64(obj, "timestamp_ns")?.unwrap_or(0),
        }),
        "sync_nickname" => Ok(BridgeRequest::SyncNickname {
            request_id: req_u64(obj, "id")?,
            nickname_record_id: req_str(obj, "nickname_record_id")?,
            action: opt_str(obj, "action")?.unwrap_or_else(|| "share".into()),
            first_name: opt_str(obj, "first_name")?,
            last_name: opt_str(obj, "last_name")?,
            audience_handles: opt_str_vec(obj, "audience_handles")?,
            poster_sha256_hex: opt_str(obj, "poster_sha256_hex")?,
        }),
        "report_spam" => Ok(BridgeRequest::ReportSpam {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            message_guid: req_str(obj, "message_guid")?,
            reported_sender: req_str(obj, "reported_sender")?,
            reason: opt_str(obj, "reason")?.unwrap_or_else(|| "junk".into()),
            block_sender: opt_bool(obj, "block_sender")?.unwrap_or(true),
        }),
        "flush_storage_ack" => Ok(BridgeRequest::FlushStorageAck {
            request_id: req_u64(obj, "id")?,
            committed_count: opt_u64(obj, "committed_count")?.unwrap_or(0),
        }),
        "send_audio_saved_receipt" => Ok(BridgeRequest::SendAudioSavedReceipt {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            recipients: opt_str_vec(obj, "recipients")?,
        }),
        "send_played_receipt" => Ok(BridgeRequest::SendPlayedReceipt {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            recipients: opt_str_vec(obj, "recipients")?,
        }),
        "cancel_send_later" => Ok(BridgeRequest::CancelSendLater {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
        }),
        "reschedule_send_later" => Ok(BridgeRequest::RescheduleSendLater {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            new_send_at_unix_s: req_u64(obj, "new_send_at_unix_s")?,
        }),

        // --- StatusKit Focus ---
        "statuskit_subscribe" => Ok(BridgeRequest::StatusKitSubscribe {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
            channel_id: req_str(obj, "channel_id")?,
            channel_key_b64: take_opt_secret_str(obj, "channel_key_b64")?,
        }),
        "statuskit_publish" => Ok(BridgeRequest::StatusKitPublish {
            request_id: req_u64(obj, "id")?,
            channel_id: req_str(obj, "channel_id")?,
            is_available: req_bool(obj, "is_available")?,
            focus_mode_id: opt_str(obj, "focus_mode_id")?,
            expires_at_unix_s: opt_u64(obj, "expires_at_unix_s")?,
        }),
        "statuskit_ingest" => Ok(BridgeRequest::StatusKitIngest {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
            update_bplist_b64: req_str(obj, "update_bplist_b64")?,
        }),
        "statuskit_query" => Ok(BridgeRequest::StatusKitQuery {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
        }),

        // --- Key Transparency ---
        "kt_configure_keys" => Ok(BridgeRequest::KtConfigureKeys {
            request_id: req_u64(obj, "id")?,
            vrf_public_key_hex: req_str(obj, "vrf_public_key_hex")?,
            log_signing_key_b64: req_str(obj, "log_signing_key_b64")?,
        }),
        "kt_accept_log_head" => {
            let sig = req_str(obj, "signature_b64")?;
            if sig.trim().is_empty() {
                return Err(BridgeError::SecurityViolation(
                    "kt_accept_log_head requires non-empty signature_b64".into(),
                ));
            }
            Ok(BridgeRequest::KtAcceptLogHead {
                request_id: req_u64(obj, "id")?,
                tree_id: req_u64(obj, "tree_id")?,
                tree_size: req_u64(obj, "tree_size")?,
                timestamp_ms: req_u64(obj, "timestamp_ms")?,
                root_hash_hex: req_str(obj, "root_hash_hex")?,
                signature_b64: sig,
                consistency_proof_hex: opt_str_vec(obj, "consistency_proof_hex")?,
            })
        }
        "kt_verify_peer_inclusion" => {
            let map_siblings_hex = match obj.get("map_siblings_hex") {
                Some(Value::Array(arr)) => {
                    if arr.len() != 256 {
                        return Err(BridgeError::InvalidFieldValue(format!(
                            "map_siblings_hex must have exactly 256 entries, got {}",
                            arr.len()
                        )));
                    }
                    let mut out = Vec::with_capacity(256);
                    for item in arr {
                        match item {
                            Value::Null => out.push(None),
                            Value::String(s) => out.push(Some(s.clone())),
                            _ => {
                                return Err(BridgeError::InvalidFieldValue(
                                    "map_siblings_hex entries must be null or 64-char hex string"
                                        .into(),
                                ));
                            }
                        }
                    }
                    out
                }
                _ => return Err(BridgeError::MissingField("map_siblings_hex".into())),
            };
            let map_head: KtTreeHeadInput = serde_json::from_value(
                obj.get("map_head")
                    .cloned()
                    .ok_or_else(|| BridgeError::MissingField("map_head".into()))?,
            )
            .map_err(|e| BridgeError::InvalidFieldValue(format!("map_head: {e}")))?;
            let pat_head: KtTreeHeadInput = serde_json::from_value(
                obj.get("pat_head")
                    .cloned()
                    .ok_or_else(|| BridgeError::MissingField("pat_head".into()))?,
            )
            .map_err(|e| BridgeError::InvalidFieldValue(format!("pat_head: {e}")))?;
            Ok(BridgeRequest::KtVerifyPeerInclusion {
                request_id: req_u64(obj, "id")?,
                handle_uri: req_str(obj, "handle_uri")?,
                vrf_proof_b64: req_str(obj, "vrf_proof_b64")?,
                map_tree_id: req_u64(obj, "map_tree_id")?,
                leaf_value_b64: req_str(obj, "leaf_value_b64")?,
                map_siblings_hex,
                map_head,
                pat_leaf_index: req_u64(obj, "pat_leaf_index")?,
                pat_proof_hex: opt_str_vec(obj, "pat_proof_hex")?,
                pat_head,
            })
        }
        "kt_check_gossip" => Ok(BridgeRequest::KtCheckGossip {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
            gossip_b64: req_str(obj, "gossip_b64")?,
        }),

        // --- CloudKit 6-Zone MiC ---
        "cloudkit_sync_zone" => {
            let max_rec = opt_u64(obj, "max_records")?.unwrap_or(200);
            if max_rec > 1000 {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "max_records {max_rec} exceeds maximum 1000"
                )));
            }
            Ok(BridgeRequest::CloudKitSyncZone {
                request_id: req_u64(obj, "id")?,
                zone_name: req_str(obj, "zone_name")?,
                change_token_b64: opt_str(obj, "change_token_b64")?,
                max_records: max_rec as u32,
            })
        }
        "cloudkit_save_record" => Ok(BridgeRequest::CloudKitSaveRecord {
            request_id: req_u64(obj, "id")?,
            zone_name: req_str(obj, "zone_name")?,
            record_name: req_str(obj, "record_name")?,
            record_type: req_str(obj, "record_type")?,
            fields_b64: opt_str_pair_vec(obj, "fields_b64")?,
            unencrypted_strings: opt_str_pair_vec(obj, "unencrypted_strings")?,
            expected_etag: opt_str(obj, "expected_etag")?,
        }),
        "cloudkit_delete_record" => Ok(BridgeRequest::CloudKitDeleteRecord {
            request_id: req_u64(obj, "id")?,
            zone_name: req_str(obj, "zone_name")?,
            record_name: req_str(obj, "record_name")?,
        }),
        "cloudkit_soft_delete" => Ok(BridgeRequest::CloudKitSoftDelete {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            message_guids: opt_str_vec(obj, "message_guids")?,
            deleted_at_unix_s: opt_u64(obj, "deleted_at_unix_s")?.unwrap_or(0),
        }),
        "cloudkit_recover_deleted" => Ok(BridgeRequest::CloudKitRecoverDeleted {
            request_id: req_u64(obj, "id")?,
            record_name: req_str(obj, "record_name")?,
            now_unix_s: req_u64(obj, "now_unix_s")?,
        }),

        // --- SMS/MMS Relay ---
        "sms_relay_probe" => Ok(BridgeRequest::SmsRelayProbe {
            request_id: req_u64(obj, "id")?,
        }),
        "sms_relay_request_pairing" => Ok(BridgeRequest::SmsRelayRequestPairing {
            request_id: req_u64(obj, "id")?,
            device_name: opt_str(obj, "device_name")?,
        }),
        "sms_relay_apply_confirm" => Ok(BridgeRequest::SmsRelayApplyConfirm {
            request_id: req_u64(obj, "id")?,
        }),
        "sms_relay_send" => {
            let legacy_count_opt = opt_u64(obj, "media_parts_count")?;
            if let Some(legacy_count) = legacy_count_opt {
                if legacy_count > MAX_SMS_MEDIA_PARTS as u64 {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "media_parts_count {legacy_count} exceeds max {MAX_SMS_MEDIA_PARTS}"
                    )));
                }
                if legacy_count > 0 && obj.get("media_parts").is_none() {
                    return Err(BridgeError::InvalidFieldValue(
                        "sms_relay_send with media attachments requires explicit 'media_parts' payloads".into(),
                    ));
                }
            }
            let media_parts = match obj.get("media_parts") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    if arr.len() > MAX_SMS_MEDIA_PARTS {
                        return Err(BridgeError::InvalidFieldValue(format!(
                            "media_parts length {} exceeds max {MAX_SMS_MEDIA_PARTS}",
                            arr.len()
                        )));
                    }
                    let mut parts = Vec::with_capacity(arr.len());
                    for item in arr {
                        let parsed: SmsMediaPartInput = serde_json::from_value(item.clone())
                            .map_err(|e| {
                                BridgeError::InvalidFieldValue(format!("media_parts item: {e}"))
                            })?;
                        parts.push(parsed);
                    }
                    parts
                }
                Some(_) => {
                    return Err(BridgeError::InvalidFieldValue(
                        "field 'media_parts' must be an array".into(),
                    ));
                }
            };
            if let Some(legacy_count) = legacy_count_opt {
                if legacy_count != media_parts.len() as u64 {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "media_parts_count ({legacy_count}) does not match media_parts length ({})",
                        media_parts.len()
                    )));
                }
            }
            Ok(BridgeRequest::SmsRelaySend {
                request_id: req_u64(obj, "id")?,
                chat_id: req_str(obj, "chat_id")?,
                recipients: opt_str_vec(obj, "recipients")?,
                text: req_str(obj, "text")?,
                subject: opt_str(obj, "subject")?,
                media_parts,
            })
        }

        // --- MMCS ---
        "mmcs_upload" => Ok(BridgeRequest::MmcsUpload {
            request_id: req_u64(obj, "id")?,
            plaintext_b64: req_str(obj, "plaintext_b64")?,
            filename: req_str(obj, "filename")?,
            use_v2: opt_bool(obj, "use_v2")?.unwrap_or(false),
        }),
        "mmcs_download" => Ok(BridgeRequest::MmcsDownload {
            request_id: req_u64(obj, "id")?,
            mmcs_url: req_str(obj, "mmcs_url")?,
            mmcs_owner: req_str(obj, "mmcs_owner")?,
            signature_hex: req_str(obj, "signature_hex")?,
            key_handle: req_str(obj, "key_handle")?,
            expected_size: opt_u64(obj, "expected_size")?,
            ciphertext_b64: opt_str(obj, "ciphertext_b64")?,
        }),
        "mmcs_refresh_token" => Ok(BridgeRequest::MmcsRefreshToken {
            request_id: req_u64(obj, "id")?,
            mmcs_url: req_str(obj, "mmcs_url")?,
            mmcs_owner: req_str(obj, "mmcs_owner")?,
            signature_hex: req_str(obj, "signature_hex")?,
        }),

        other => Err(BridgeError::UnknownKind(other.to_owned())),
    }
}

/// Strictly decode a core `crypto_bridge.blood` [`BridgeEvent`] (useful for
/// round-trip verification and testing).
pub fn decode_core_bridge_event(raw_frame: &str) -> BridgeResult<BridgeEvent> {
    if raw_frame.len() > BRIDGE_MAX_FRAME_BYTES {
        return Err(BridgeError::FrameTooLarge {
            len: raw_frame.len(),
            max: BRIDGE_MAX_FRAME_BYTES,
        });
    }
    let trimmed = raw_frame.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::EmptyFrame);
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| BridgeError::InvalidJson(scrub_secrets(&e.to_string())))?;
    let obj = val
        .as_object()
        .ok_or_else(|| BridgeError::InvalidJson("event root must be a JSON object".into()))?;
    let version = req_u64(obj, "v")?;
    if version != BRIDGE_PROTOCOL_VERSION {
        return Err(BridgeError::UnsupportedVersion(version));
    }
    let kind = req_str(obj, "kind")?;
    match kind.as_str() {
        "engine_ready" => Ok(BridgeEvent::EngineReady {
            self_handle: req_str(obj, "self_handle")?,
            pq3_active: req_bool(obj, "pq3_active")?,
            sep_baa_active: req_bool(obj, "sep_baa_active")?,
            sms_relay_available: req_bool(obj, "sms_relay_available")?,
            connection: opt_str(obj, "connection")?.unwrap_or_default(),
        }),
        "send_confirmed" => Ok(BridgeEvent::SendConfirmed {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            wire_guid: req_str(obj, "wire_guid")?,
            service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
        }),
        "send_failed" => Ok(BridgeEvent::SendFailed {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            reason: req_str(obj, "reason")?,
            can_fallback_sms: req_bool(obj, "can_fallback_sms")?,
        }),
        "delivery_updated" => Ok(BridgeEvent::DeliveryUpdated {
            chat_id: req_str(obj, "chat_id")?,
            guid: req_str(obj, "guid")?,
            status: DeliveryStatusTag::from_tag(&req_str(obj, "status")?)?,
            timestamp_ns: req_u64(obj, "timestamp_ns")?,
        }),
        "reachability_result" => Ok(BridgeEvent::ReachabilityResult {
            request_id: req_u64(obj, "id")?,
            handle_uri: req_str(obj, "handle_uri")?,
            reachability: PeerReachability::from_tag(&req_str(obj, "reachability")?)?,
        }),
        "key_verification_updated" => Ok(BridgeEvent::KeyVerificationUpdated {
            handle_uri: req_str(obj, "handle_uri")?,
            state: KeyVerificationState::from_tag(&req_str(obj, "state")?)?,
            fingerprint_prefix: req_str(obj, "fingerprint_prefix")?,
        }),
        "peer_typing" => Ok(BridgeEvent::PeerTyping {
            chat_id: req_str(obj, "chat_id")?,
            sender: req_str(obj, "sender")?,
            is_typing: req_bool(obj, "is_typing")?,
        }),
        "session_lifecycle" => Ok(BridgeEvent::SessionLifecycle {
            state: req_str(obj, "state")?,
            token_rotated: req_bool(obj, "token_rotated")?,
            re_registration_required: req_bool(obj, "re_registration_required")?,
            detail: req_str(obj, "detail")?,
        }),
        "focus_status_updated" => Ok(BridgeEvent::FocusStatusUpdated {
            handle_uri: req_str(obj, "handle_uri")?,
            is_available: req_bool(obj, "is_available")?,
            focus_mode_id: opt_str(obj, "focus_mode_id")?,
            expires_at_unix_s: opt_u64(obj, "expires_at_unix_s")?,
        }),
        "cloudkit_records_staged" => Ok(BridgeEvent::CloudKitRecordsStaged {
            zone_name: req_str(obj, "zone_name")?,
            record_count: req_u64(obj, "record_count")? as usize,
            deleted_count: req_u64(obj, "deleted_count")? as usize,
            next_token_b64: opt_str(obj, "next_token_b64")?,
        }),
        "cloudkit_record_staged" => Ok(BridgeEvent::CloudKitRecordStaged {
            zone_name: req_str(obj, "zone_name")?,
            record_name: req_str(obj, "record_name")?,
            guid: req_str(obj, "guid")?,
            record_type: req_str(obj, "record_type")?,
            parent_id: req_str(obj, "parent_id")?,
            change_tag: req_str(obj, "change_tag")?,
            modified_by_device: req_str(obj, "modified_by_device")?,
            decrypt_ok: req_bool(obj, "decrypt_ok")?,
            payload_json: req_str(obj, "payload_json")?,
            next_change_token: req_str(obj, "next_change_token")?,
        }),
        "incoming_wire" => {
            let signature_verified = req_bool(obj, "signature_verified")?;
            let replay_sender_key = req_str(obj, "replay_sender_key")?;
            let replay_counter = req_u64(obj, "replay_counter")?;
            let key_empty = replay_sender_key.trim().is_empty();
            if (!key_empty && replay_counter == 0)
                || (key_empty && replay_counter > 0)
                || (signature_verified && (key_empty || replay_counter == 0))
            {
                return Err(BridgeError::InvalidFieldValue(
                    "incoming_wire requires paired non-empty replay_sender_key and replay_counter > 0 (mandatory when signature_verified=true)"
                        .into(),
                ));
            }
            Ok(BridgeEvent::IncomingWire {
                guid: req_str(obj, "guid")?,
                chat_id: req_str(obj, "chat_id")?,
                sender: req_str(obj, "sender")?,
                is_from_me: req_bool(obj, "is_from_me")?,
                service: ServiceKind::from_tag(&req_str(obj, "service")?)?,
                timestamp_ns: req_u64(obj, "timestamp_ns")?,
                encryption: EncryptionTier::from_tag(&req_str(obj, "encryption")?)?,
                signature_verified,
                replay_sender_key,
                replay_counter,
                payload_json: req_str(obj, "payload_json")?,
                participants: opt_str_vec(obj, "participants")?,
                group_name: opt_str(obj, "group_name")?,
                wants_delivered: opt_bool(obj, "wants_delivered")?.unwrap_or(false),
            })
        }
        "attachment_downloaded" => Ok(BridgeEvent::AttachmentDownloaded {
            msg_guid: req_str(obj, "msg_guid")?,
            attachment_guid: req_str(obj, "attachment_guid")?,
            file_name: req_str(obj, "file_name")?,
            ok: req_bool(obj, "ok")?,
        }),
        "attachment_sent" => Ok(BridgeEvent::AttachmentSent {
            request_id: req_u64(obj, "id")?,
            chat_id: req_str(obj, "chat_id")?,
            client_temp_guid: req_str(obj, "client_temp_guid")?,
            wire_guid: req_str(obj, "wire_guid")?,
            attachment_guid: req_str(obj, "attachment_guid")?,
            local_name: req_str(obj, "local_name")?,
            filename: req_str(obj, "filename")?,
            mime_type: req_str(obj, "mime_type")?,
            kind: req_str(obj, "attachment_kind")?,
            size_bytes: req_u64(obj, "size_bytes")?,
            width_px: opt_u64(obj, "width_px")?.unwrap_or(0).min(100_000) as u32,
            height_px: opt_u64(obj, "height_px")?.unwrap_or(0).min(100_000) as u32,
        }),
        "storage_batch_complete" => Ok(BridgeEvent::StorageBatchComplete {
            batch_id: req_str(obj, "batch_id")?,
            highest_token: req_str(obj, "highest_token")?,
            message_count: req_u64(obj, "message_count")?,
        }),
        "auth_status_updated" => Ok(BridgeEvent::AuthStatusUpdated {
            state: req_str(obj, "state")?,
            apple_id: req_str(obj, "apple_id")?,
            confirmed_handles: opt_str_vec(obj, "confirmed_handles")?,
            default_handle: req_str(obj, "default_handle")?,
            apns_connected: req_bool(obj, "apns_connected")?,
            connection: opt_str(obj, "connection")?.unwrap_or_default(),
            error: opt_str(obj, "error")?,
        }),
        other => Err(BridgeError::UnknownKind(other.to_owned())),
    }
}
