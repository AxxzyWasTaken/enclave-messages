//! Live-courier behaviour of [`BridgeSession`]: identity routing, outbound
//! iMessage sends, inbound event translation, receipts, and attachment fetches.
//!
//! Everything here requires a [`LiveContext`]; local-loopback sessions and
//! sessions holding a bare `Messenger` never reach this code.

use super::{
    guess_attachment_mime_and_uti, insert_bounded_map, now_unix_ns, now_unix_s, BridgeSession,
    OutboundMessageRecord, ZeroizeAttachmentGuard, ZeroizeReactionGuard,
};
use crate::error::{scrub_secrets, BridgeError, BridgeResult};
use crate::live_courier::{
    handle_key, handles_match, ids_certificate_due, is_handle_uri, is_peer_key_verification_error,
    is_placeholder_handle, normalize_handle, normalize_inbound_attachment_name, open_live_courier,
    persist_push_token, reregister_allowed, reregister_ids, sanitize_filename, save_attachment,
    write_atomic_0600, DeviceRetryPlan, LiveIdentity, OpenedCourier, SessionLock,
};
use crate::protocol::{
    BridgeEvent, DeliveryStatusTag, EncryptionTier, PeerReachability, ServiceKind,
};
use crate::sync_commands::{ReadSyncPayload, CMD_STORAGE_FLUSH_ACK};
use base64::Engine as _;
use imsg::apns::{Courier, CourierLifecycle, RsaPrivateKey};
use imsg::balloons::parse_url_preview_with_fallback;
use imsg::cloud_records::{
    decrypt_record_fields_with_context, parse_service_private_keys, unwrap_zone_context,
    DecryptedRecord, UnencryptedFieldValue, ATTACHMENT_MANATEE_ZONE,
};
use imsg::ids::MultiHandleRegistration;
use imsg::message_ops::{
    AttachmentXml, BalloonPayload, ExtensionApp, MessageEffect, Reaction, TypingPayload,
};
use imsg::messages::{
    finish_attachment_download, merge_device_target, parse_uuid_bytes, random_uuid, write_bplist,
    BValue, DeviceTarget, EventMeta, IMMessage, IdSigningKey, MmcsDownloadAuth, ReceivedEvent,
    TOPIC_MADRID,
};
use imsg::mmcs::{download_record_asset_with_keys, mmcs_agent};
use imsg::mmcs_upload::{parse_image_dimensions, prepare_attachment, MmcsConfig};
use imsg::msgtext::decode_attachment_record;
use imsg::sms_reg::{IncomingSmsMessage, SmsRelayEvent};
use imsg::IMessageError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Time allowed for Apple to acknowledge a send before it is reported as sent.
const SEND_CONFIRM_WAIT: Duration = Duration::from_secs(3);
/// Device lists kept in memory for inbound verification.
const MAX_CACHED_TARGETS: usize = 1_024;
/// Attachment descriptors (keys included) remembered for `fetch_attachment`.
const MAX_VAULTED_ATTACHMENTS: usize = 512;
/// Maximum retry attempts allowed per vaulted attachment after transient fetch failure.
const MAX_VAULT_FETCH_RETRIES: u8 = 5;
/// Maximum lifetime of an unconsumed attachment vault entry.
const VAULT_ENTRY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Largest attachment downloaded automatically.
const MAX_FETCH_BYTES: u64 = 100 * 1024 * 1024;
/// Bridge-private persistent vault of pending/failed V1 MMCS attachment descriptors (`0600`).
pub(crate) const ATTACHMENT_VAULT_FILENAME: &str = "attachment_vault.json";
const ATTACHMENT_VAULT_VERSION: u32 = 1;
const MAX_ATTACHMENT_VAULT_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Bridge-private cached CloudKit `attachmentManateeZone` locator index (`0600`).
pub(crate) const CLOUD_ATTACHMENT_INDEX_FILENAME: &str = "cloud_attachment_index.json";
const CLOUD_ATTACHMENT_INDEX_VERSION: u32 = 1;
const MAX_CLOUD_ATTACHMENT_INDEX_ENTRIES: usize = 32_768;
const MAX_CLOUD_ATTACHMENT_INDEX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_STORE_JSON_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CLOUD_SYNC_INCREMENTAL_PAGES: usize = 20;
const MAX_CLOUD_SYNC_NEWEST_PAGES: usize = 10;
const MAX_CLOUD_RECORD_NAME_BYTES: usize = 256;
/// Largest outbound voice/audio message allowed (25 MiB).
pub(crate) const MAX_AUDIO_UPLOAD_BYTES: usize = 25 * 1024 * 1024;
/// Maximum participants accepted in a single conversation route (M-4).
pub(crate) const MAX_PARTICIPANTS: usize = 64;
/// Minimum interval between `c=120`/`c=130` peer cache evictions for the same peer (L-5).
pub(crate) const PEER_EVICT_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_TRACKED_EVICT_COOLDOWNS: usize = 512;
const MAX_PENDING_RECEIPTS: usize = 256;
const URL_BALLOON_BUNDLE_ID: &str = "com.apple.messages.URLBalloonProvider";

/// Connection state reported to clients through `session_lifecycle`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum LiveStatus {
    /// No live credentials were configured.
    #[default]
    Off,
    Connecting,
    Connected,
    Reconnecting,
}

impl LiveStatus {
    pub fn as_state(self) -> &'static str {
        match self {
            Self::Off => "awaiting_transport",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
        }
    }
}

/// Vault key binding each attachment descriptor to `(authenticated_sender, msg_guid, index)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct VaultKey {
    pub sender: String,
    pub msg_guid: String,
    pub index: usize,
}

pub(crate) struct VaultedAttachment {
    pub(crate) att: ZeroizeAttachmentGuard,
    pub(crate) msg_guid: String,
    pub(crate) index: usize,
    pub(crate) inserted_at_unix_s: u64,
    pub(crate) failed_attempts: u8,
}

/// Validated CloudKit `attachmentManateeZone` record locator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudAttachmentLocator {
    pub zone_name: String,
    pub record_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default)]
    pub has_asset: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QueuedAttachmentFetch {
    V1 {
        vault_key: VaultKey,
        attachment_guid: String,
    },
    CloudKit {
        msg_guid: String,
        attachment_guid: String,
        index: usize,
        state_dir: PathBuf,
        locator: Option<CloudAttachmentLocator>,
    },
    #[cfg(test)]
    TestDelay {
        msg_guid: String,
        attachment_guid: String,
        delay: Duration,
        file_name: String,
    },
}

struct LiveBootstrap {
    state_dir: PathBuf,
    identity: LiveIdentity,
    lock: Arc<SessionLock>,
}

/// A Madrid queue indication can arrive before there is a batch for the daemon
/// to commit. Only handle that control-only case here, once per courier.
#[derive(Default, PartialEq, Eq)]
enum StorageReplay {
    #[default]
    Waiting,
    Pending,
    Closed,
}

/// Whether `raw` is a server-sent `c=160` storage-check signal
/// (e.g. `{"c": 160, "e": <uint>}`). Ignores unknown server metadata keys
/// (matching `rustpush` and `beeper/imessage`) while still rejecting
/// peer-forwarded, content-bearing, MMCS-offload, or client flush-ACK envelopes.
pub(super) fn is_storage_replay_signal(raw: &plist::Dictionary) -> bool {
    raw.get("c").and_then(plist::Value::as_unsigned_integer) == Some(CMD_STORAGE_FLUSH_ACK)
        && !raw.keys().any(|key| {
            matches!(
                key.as_str(),
                "sP" | "tP"
                    | "t"
                    | "sT"
                    | "P"
                    | "p"
                    | "E"
                    | "dtl"
                    | "mR"
                    | "mO"
                    | "mS"
                    | "mA"
                    | "mU"
                    | "ua"
                    | "sc"
            )
        })
}

impl StorageReplay {
    /// Called after an empty poll. A zero-time poll only drains imsg's buffer.
    fn take_request(&mut self, slice: Duration, buffered: usize) -> Option<Vec<u8>> {
        if *self != Self::Pending || slice.is_zero() || buffered != 0 {
            return None;
        }
        // Consume before I/O: a failed write can have reached the server.
        *self = Self::Closed;
        Some(write_bplist(&BValue::Dict(vec![
            ("c".into(), BValue::UInt(CMD_STORAGE_FLUSH_ACK)),
            ("e".into(), BValue::UInt(now_unix_ns())),
        ])))
    }
}

/// Live bookkeeping that outlives individual courier connections.
#[derive(Default)]
pub(crate) struct LiveSide {
    bootstrap: Option<LiveBootstrap>,
    pub(crate) status: LiveStatus,
    /// Delivered receipts (`c=101`) authorized by the daemon after BlastDoor acceptance.
    receipts: Vec<(String, String)>,
    /// Delivered receipts awaiting daemon BlastDoor confirmation (`guid_upper -> sender`).
    pending_delivered: HashMap<String, String>,
    pending_delivered_order: VecDeque<String>,
    retries: Vec<DeviceRetryPlan>,
    needs_registration: bool,
    /// Bumped whenever the courier socket is replaced.
    generation: u64,
    storage_replay: StorageReplay,
    vault_loaded: bool,
    vault: HashMap<VaultKey, VaultedAttachment>,
    vault_order: VecDeque<VaultKey>,
    fetches: VecDeque<QueuedAttachmentFetch>,
    /// Per-peer cooldown for `c=120`/`c=130` peer-cache evictions (L-5).
    peer_evict_cooldowns: HashMap<String, Instant>,
    /// Ratchet snapshot to save in place of a messenger's (tests have no courier).
    #[cfg(test)]
    unsaved_test_state: Option<crate::live_courier::PersistedMessengerState>,
}

impl LiveSide {
    pub(super) fn courier_replaced(&mut self, buffered: usize) {
        self.generation = self.generation.wrapping_add(1);
        // imsg retains transport-ACKed notifications across reconnects. They
        // must still be ingested, but cannot authorize a new socket's request.
        self.storage_replay = if buffered == 0 {
            StorageReplay::Waiting
        } else {
            StorageReplay::Closed
        };
    }
}

/// Work needed to (re)establish the courier. Runs without the session mutex.
pub(crate) enum LiveConnectPlan {
    Open {
        state_dir: PathBuf,
        identity: LiveIdentity,
        lock: Arc<SessionLock>,
    },
    Reconnect(Box<CourierLifecycle>),
}

pub(crate) enum LiveConnected {
    Opened(Box<OpenedCourier>),
    Reconnected {
        courier: Box<Courier>,
        lifecycle: Box<CourierLifecycle>,
        rotated: bool,
    },
}

impl LiveConnectPlan {
    pub fn run(self) -> BridgeResult<LiveConnected> {
        match self {
            Self::Open {
                state_dir,
                identity,
                lock,
            } => open_live_courier(&state_dir, &identity, &lock)
                .map(|o| LiveConnected::Opened(Box::new(o))),
            Self::Reconnect(mut lifecycle) => {
                let (courier, rotated) = lifecycle.connect_tracking_rotation()?;
                Ok(LiveConnected::Reconnected {
                    courier: Box::new(courier),
                    lifecycle,
                    rotated,
                })
            }
        }
    }
}

/// IDS registration refresh. Runs without the session mutex.
pub(crate) struct RegistrationPlan {
    state_dir: PathBuf,
    handle: String,
}

impl RegistrationPlan {
    pub fn run(self) -> BridgeResult<MultiHandleRegistration> {
        reregister_ids(&self.state_dir, &self.handle)
    }
}

/// An authorised attachment download. The transfer runs without the session mutex.
pub(crate) enum AttachmentFetch {
    V1 {
        vault_key: VaultKey,
        attachment_guid: String,
        msg_guid: String,
        index: usize,
        name: String,
        state_dir: PathBuf,
        att: ZeroizeAttachmentGuard,
        inserted_at_unix_s: u64,
        failed_attempts: u8,
        cfg: MmcsConfig,
        auth: BridgeResult<MmcsDownloadAuth>,
    },
    CloudKit {
        attachment_guid: String,
        msg_guid: String,
        index: usize,
        state_dir: PathBuf,
        locator: Option<CloudAttachmentLocator>,
    },
    #[cfg(test)]
    TestDelay {
        attachment_guid: String,
        msg_guid: String,
        delay: Duration,
        file_name: String,
    },
}

impl AttachmentFetch {
    pub(crate) fn guids(&self) -> (String, String) {
        match self {
            Self::V1 {
                msg_guid,
                attachment_guid,
                ..
            }
            | Self::CloudKit {
                msg_guid,
                attachment_guid,
                ..
            } => (msg_guid.clone(), attachment_guid.clone()),
            #[cfg(test)]
            Self::TestDelay {
                msg_guid,
                attachment_guid,
                ..
            } => (msg_guid.clone(), attachment_guid.clone()),
        }
    }

    pub fn run(self) -> (BridgeEvent, Option<(VaultKey, VaultedAttachment)>) {
        match self {
            Self::V1 {
                vault_key,
                attachment_guid,
                msg_guid,
                index,
                name,
                state_dir,
                att,
                inserted_at_unix_s,
                failed_attempts,
                cfg,
                auth,
            } => {
                let mut saved: BridgeResult<String> = auth.and_then(|auth| {
                    let data = Zeroizing::new(finish_attachment_download(&att.0, &cfg, &auth)?);
                    if data.len() as u64 > MAX_FETCH_BYTES {
                        return Err(BridgeError::Mmcs(
                            "downloaded attachment exceeds maximum allowed size".into(),
                        ));
                    }
                    let safe_name = normalize_inbound_attachment_name(&name, &data);
                    save_attachment(&state_dir, &msg_guid, index, &safe_name, &data)
                });
                if let Err(ref e) = saved {
                    let is_permanent = matches!(e, BridgeError::SecurityViolation(_))
                        || matches!(e, BridgeError::Mmcs(msg) if msg.contains("exceeds maximum allowed size"));
                    if !is_permanent && has_cloudkit_attachment_credentials(&state_dir) {
                        log::warn!(
                            "V1 attachment download failed ({}): {}; trying CloudKit attachmentManateeZone fallback",
                            e.code(),
                            e.safe_message()
                        );
                        match run_cloudkit_attachment_download(
                            &state_dir,
                            &msg_guid,
                            &attachment_guid,
                            index,
                            None,
                            Some(&name),
                        ) {
                            Ok(file_name) => {
                                saved = Ok(file_name);
                            }
                            Err(ck_err) => {
                                log::warn!(
                                    "CloudKit attachment fallback failed ({}): {}",
                                    ck_err.code(),
                                    ck_err.safe_message()
                                );
                            }
                        }
                    }
                }
                let retry_entry = match &saved {
                    Ok(_) => None,
                    Err(e) => {
                        log::warn!(
                            "attachment download failed ({}): {}",
                            e.code(),
                            e.safe_message()
                        );
                        let next_attempts = failed_attempts.saturating_add(1);
                        let is_permanent = matches!(e, BridgeError::SecurityViolation(_))
                            || matches!(e, BridgeError::Mmcs(msg) if msg.contains("exceeds maximum allowed size"));
                        if !is_permanent
                            && next_attempts < MAX_VAULT_FETCH_RETRIES
                            && !vault_entry_expired(inserted_at_unix_s, now_unix_s())
                        {
                            Some((
                                vault_key,
                                VaultedAttachment {
                                    att,
                                    msg_guid: msg_guid.clone(),
                                    index,
                                    inserted_at_unix_s,
                                    failed_attempts: next_attempts,
                                },
                            ))
                        } else {
                            None
                        }
                    }
                };
                (
                    BridgeEvent::AttachmentDownloaded {
                        msg_guid,
                        attachment_guid,
                        ok: saved.is_ok(),
                        file_name: saved.unwrap_or_default(),
                    },
                    retry_entry,
                )
            }
            Self::CloudKit {
                attachment_guid,
                msg_guid,
                index,
                state_dir,
                locator,
            } => {
                let saved = run_cloudkit_attachment_download(
                    &state_dir,
                    &msg_guid,
                    &attachment_guid,
                    index,
                    locator,
                    None,
                );
                if let Err(ref e) = saved {
                    log::warn!(
                        "CloudKit attachment download failed ({}): {}",
                        e.code(),
                        e.safe_message()
                    );
                }
                (
                    BridgeEvent::AttachmentDownloaded {
                        msg_guid,
                        attachment_guid,
                        ok: saved.is_ok(),
                        file_name: saved.unwrap_or_default(),
                    },
                    None,
                )
            }
            #[cfg(test)]
            Self::TestDelay {
                attachment_guid,
                msg_guid,
                delay,
                file_name,
            } => {
                std::thread::sleep(delay);
                (
                    BridgeEvent::AttachmentDownloaded {
                        msg_guid,
                        attachment_guid,
                        ok: true,
                        file_name,
                    },
                    None,
                )
            }
        }
    }
}

/// Conversation an inbound event belongs to.
pub(super) struct Route {
    pub(super) chat_id: String,
    /// Everyone in the conversation except this account.
    pub(super) others: Vec<String>,
}

fn is_transport_error(err: &IMessageError) -> bool {
    matches!(
        err,
        IMessageError::Apns(_) | IMessageError::Network(_) | IMessageError::Io(_)
    )
}

/// Cryptographically random RFC 4122 UUIDv4 (`OsRng`).
pub(crate) fn random_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode_upper(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Strict canonical UUID check (`8-4-4-4-12` ASCII hex). Rejects URI-shaped strings
/// such as `tel:+...` or `mailto:...`.
pub(crate) fn is_valid_uuid(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    parse_uuid_bytes(raw).is_ok()
}

/// Strip an optional `group:` prefix (case-insensitive) to recover the bare wire UUID.
pub(crate) fn strip_group_prefix(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 6 && t[..6].eq_ignore_ascii_case("group:") {
        &t[6..]
    } else {
        t
    }
}

/// Validate a sender-supplied group ID as a UUID and namespace it under `group:<UUID>`.
pub(crate) fn format_group_chat_id(raw_gid: &str) -> Option<String> {
    let inner = strip_group_prefix(raw_gid).trim();
    if !is_valid_uuid(inner) {
        return None;
    }
    Some(format!("group:{}", inner.to_ascii_uppercase()))
}

/// UUID that depends only on `parts` (used only as a fallback group identifier when
/// an inbound group frame omits or supplies a non-UUID `gid`).
fn stable_uuid(parts: &[&str]) -> String {
    let digest = Sha256::digest(format!("enclave-{}", parts.join("\n")));
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode_upper(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Conversation UUID for participants without a known group id.
fn derived_group_id(participants: &[String]) -> String {
    let mut parts: Vec<String> = participants
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    parts.sort();
    parts.dedup();
    let mut seed = vec!["group"];
    seed.extend(parts.iter().map(String::as_str));
    stable_uuid(&seed)
}

fn effect_tag(id: &str) -> Option<&'static str> {
    Some(match MessageEffect::from_id(id) {
        MessageEffect::Slam => "bubble:slam",
        MessageEffect::Loud => "bubble:loud",
        MessageEffect::Gentle => "bubble:gentle",
        MessageEffect::InvisibleInk => "bubble:invisible_ink",
        MessageEffect::Echo => "screen:echo",
        MessageEffect::Spotlight => "screen:spotlight",
        MessageEffect::Balloons => "screen:balloons",
        MessageEffect::Confetti => "screen:confetti",
        MessageEffect::Love => "screen:love",
        MessageEffect::Lasers => "screen:lasers",
        MessageEffect::Fireworks => "screen:fireworks",
        MessageEffect::ShootingStar => "screen:shooting_star",
        MessageEffect::Celebration => "screen:celebration",
        _ => return None,
    })
}

fn attachment_kind(att: &AttachmentXml) -> &'static str {
    let mime = att.mime_type.as_deref().unwrap_or("").to_ascii_lowercase();
    let uti = att.uti_type.as_deref().unwrap_or("").to_ascii_lowercase();
    let ext = att
        .name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let is_ext = |list: &[&str]| list.contains(&ext.as_str());
    if mime.starts_with("image/")
        || matches!(
            uti.as_str(),
            "public.jpeg" | "public.png" | "public.heic" | "public.heif"
        )
        || is_ext(&["jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "tiff"])
    {
        "photo"
    } else if mime.starts_with("video/") || is_ext(&["mov", "mp4", "m4v"]) {
        "video"
    } else if mime.starts_with("audio/")
        || matches!(
            uti.as_str(),
            "com.apple.coreaudio-format"
                | "public.mpeg-4-audio"
                | "public.audio"
                | "public.mp3"
                | "org.3gpp.adaptive-multi-rate-audio"
                | "com.apple.m4a-audio"
                | "public.aac-audio"
                | "com.microsoft.waveform-audio"
        )
        || is_ext(&["caf", "m4a", "mp3", "amr", "wav", "ogg", "opus", "aac"])
    {
        "audio"
    } else {
        "document"
    }
}

/// Canonical outbound `(filename, mime_type, uti_type)` metadata for supported audio extensions.
pub(crate) fn audio_mime_and_uti_for_ext(ext: &str) -> (&'static str, &'static str, &'static str) {
    match ext.to_ascii_lowercase().as_str() {
        "caf" => ("Audio Message.caf", "audio/x-caf", "com.apple.coreaudio-format"),
        "m4a" => ("Audio Message.m4a", "audio/mp4", "public.mpeg-4-audio"),
        "opus" => ("Audio Message.opus", "audio/ogg", "org.xiph.opus"),
        "ogg" => ("Audio Message.ogg", "audio/ogg", "org.xiph.ogg"),
        "mp3" => ("Audio Message.mp3", "audio/mpeg", "public.mp3"),
        "wav" => ("Audio Message.wav", "audio/wav", "com.microsoft.waveform-audio"),
        "aac" => ("Audio Message.aac", "audio/aac", "public.aac-audio"),
        "amr" => (
            "Audio Message.amr",
            "audio/amr",
            "org.3gpp.adaptive-multi-rate-audio",
        ),
        _ => ("Audio Message.caf", "audio/x-caf", "com.apple.coreaudio-format"),
    }
}

pub(crate) fn validate_and_read_audio_file(
    raw_path: &str,
) -> std::result::Result<(Vec<u8>, &'static str, String), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("audio_path must not be empty".into());
    }
    let path = Path::new(trimmed);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !matches!(
        ext.as_str(),
        "caf" | "m4a" | "opus" | "ogg" | "mp3" | "wav" | "aac" | "amr"
    ) {
        return Err(format!("unsupported audio file extension '.{ext}'"));
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect audio file: {}", e.kind()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("audio_path must refer to a regular non-symlink file".into());
    }
    let len = meta.len();
    if len == 0 || len > MAX_AUDIO_UPLOAD_BYTES as u64 {
        return Err(format!(
            "audio file size ({len} bytes) out of allowed 1..={MAX_AUDIO_UPLOAD_BYTES} range"
        ));
    }
    let bytes =
        std::fs::read(path).map_err(|e| format!("cannot read audio file: {}", e.kind()))?;
    if bytes.is_empty() || bytes.len() > MAX_AUDIO_UPLOAD_BYTES {
        return Err("audio file size out of range".into());
    }
    let leak_ext: &'static str = match ext.as_str() {
        "caf" => "caf",
        "m4a" => "m4a",
        "opus" => "opus",
        "ogg" => "ogg",
        "mp3" => "mp3",
        "wav" => "wav",
        "aac" => "aac",
        "amr" => "amr",
        _ => "caf",
    };
    let clean_name = sanitize_filename(
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Audio Message.caf"),
    );
    Ok((bytes, leak_ext, clean_name))
}

/// Message text without attachment placeholders.
fn visible_text(raw: &str) -> String {
    raw.replace(['\u{fffc}', '\u{fffd}'], "").trim().to_owned()
}

impl BridgeSession {
    /// Take ownership of `state_dir` for a live connection. The courier itself is
    /// opened by the connection pump, so startup never blocks on the network.
    pub fn configure_live(&mut self, state_dir: &Path, identity: LiveIdentity, lock: SessionLock) {
        self.configure_live_with_arc_lock(state_dir, identity, Arc::new(lock));
    }

    pub(crate) fn configure_live_with_arc_lock(
        &mut self,
        state_dir: &Path,
        identity: LiveIdentity,
        lock: Arc<SessionLock>,
    ) {
        self.self_handle = identity.self_handle.clone();
        self.self_aliases = identity.self_aliases.clone();
        self.state_dir = Some(state_dir.to_string_lossy().into_owned());
        self.connected = false;
        self.live_side.status = LiveStatus::Connecting;
        self.live_side.bootstrap = Some(LiveBootstrap {
            state_dir: state_dir.to_path_buf(),
            identity,
            lock,
        });
        self.load_persisted_vault_for(state_dir);
    }

    pub(crate) fn clone_live_lock_for(&self, state_dir: &Path) -> Option<Arc<SessionLock>> {
        self.live_side
            .bootstrap
            .as_ref()
            .filter(|b| b.state_dir == state_dir)
            .map(|b| Arc::clone(&b.lock))
    }

    /// Whether a live connection was requested (it may still be connecting).
    pub fn is_live_configured(&self) -> bool {
        self.live_side.bootstrap.is_some()
    }

    pub(crate) fn has_live_context(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.context.is_some())
    }

    /// Exact normalized URI equality against registered account aliases (M-6).
    pub(super) fn is_own_handle(&self, uri: &str) -> bool {
        let n = normalize_handle(uri);
        if n.is_empty() {
            return false;
        }
        n == normalize_handle(&self.self_handle)
            || self.self_aliases.iter().any(|a| n == normalize_handle(a))
    }

    fn courier_usable(&self) -> bool {
        self.connected
            && self
                .live
                .as_ref()
                .is_some_and(|l| !l.messenger.courier.is_poisoned())
    }

    /// Courier socket identity: a generation counter plus its descriptor number.
    pub(crate) fn live_socket(&self) -> Option<(u64, std::os::fd::RawFd)> {
        if !self.courier_usable() {
            return None;
        }
        let fd = self.live.as_ref()?.messenger.courier.raw_fd();
        Some((self.live_side.generation, fd))
    }

    /// Buffered notifications or a pending signal that needs a quiet read
    /// before the pump goes back to waiting on the socket.
    pub(crate) fn has_pending_live_input(&self) -> bool {
        self.live_side.storage_replay == StorageReplay::Pending
            || self
                .live
                .as_ref()
                .is_some_and(|l| l.messenger.pending_notification_count() > 0)
    }

    pub(crate) fn take_queued_events(&mut self) -> Vec<BridgeEvent> {
        self.queued_events.drain(..).collect()
    }

    /// Record a failed connection attempt.
    pub(crate) fn note_live_connect_failure(&mut self, err: &BridgeError) {
        log::warn!("connecting to iMessage failed: {}", err.code());
        if self.live_side.status != LiveStatus::Reconnecting {
            self.live_side.status = LiveStatus::Reconnecting;
            self.push_live_status("could not reach iMessage; retrying", false);
        }
    }

    pub(crate) fn has_queued_fetches(&self) -> bool {
        !self.live_side.fetches.is_empty()
    }

    /// Work required to get a usable courier, or `None` when already connected.
    pub(crate) fn live_connect_plan(&mut self) -> Option<LiveConnectPlan> {
        let boot = self.live_side.bootstrap.as_ref()?;
        if self.courier_usable() {
            return None;
        }
        match &self.live {
            Some(live) => Some(LiveConnectPlan::Reconnect(Box::new(live.lifecycle.clone()))),
            None => Some(LiveConnectPlan::Open {
                state_dir: boot.state_dir.clone(),
                identity: boot.identity.clone(),
                lock: Arc::clone(&boot.lock),
            }),
        }
    }

    /// Mark the courier as lost so the pump reconnects it.
    pub(crate) fn note_live_disconnect(&mut self) {
        self.connected = false;
        if self.live_side.status == LiveStatus::Connected {
            self.live_side.status = LiveStatus::Reconnecting;
            self.push_live_status("connection to iMessage was lost; reconnecting", false);
        }
    }

    fn push_live_status(&mut self, detail: &str, token_rotated: bool) {
        self.push_event(BridgeEvent::SessionLifecycle {
            state: self.live_side.status.as_state().into(),
            token_rotated,
            re_registration_required: false,
            detail: detail.into(),
        });
    }

    pub(crate) fn complete_live_connect(&mut self, done: LiveConnected) {
        let rotated = match done {
            LiveConnected::Opened(opened) => {
                let OpenedCourier {
                    messenger,
                    lifecycle,
                    context,
                    warm_targets,
                    token_rotated,
                    pq3_ready,
                    sep_baa_active,
                } = *opened;
                self.mmcs
                    .set_config(messenger_mmcs_config(&context.state_dir));
                let due = ids_certificate_due(&context.ids_cert, now_unix_s());
                let mut messenger = messenger;
                messenger
                    .courier
                    .set_idle_keepalive_interval(Some(Duration::from_secs(120)));
                let mut known: HashMap<Vec<u8>, DeviceTarget> =
                    HashMap::with_capacity(warm_targets.len());
                for t in &warm_targets {
                    match known.entry(t.push_token.clone()) {
                        std::collections::hash_map::Entry::Occupied(mut occ) => {
                            let merged = merge_device_target(occ.get(), t);
                            occ.insert(merged);
                        }
                        std::collections::hash_map::Entry::Vacant(vac) => {
                            vac.insert(t.clone());
                        }
                    }
                }
                // A zero timeout only seeds the peer cache; nothing is read.
                let _ = messenger.poll_messages_with_signer(Duration::ZERO, &known, None);
                self.attach_live_messenger(messenger, lifecycle, warm_targets);
                self.live_side.courier_replaced(0);
                if let Some(live) = &mut self.live {
                    live.context = Some(Box::new(context));
                }
                if !self.live_side.vault_loaded {
                    if let Some(dir) = self.live_state_dir() {
                        self.load_persisted_vault_for(&dir);
                    }
                }
                self.pq3_active = pq3_ready;
                self.sep_baa_active |= sep_baa_active;
                self.live_side.needs_registration |= token_rotated || due;
                token_rotated
            }
            LiveConnected::Reconnected {
                mut courier,
                lifecycle,
                rotated,
            } => {
                courier.set_idle_keepalive_interval(Some(Duration::from_secs(120)));
                if let Some(live) = &mut self.live {
                    live.messenger.courier = *courier;
                    live.lifecycle = *lifecycle;
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                    if let Some(ctx) = &live.context {
                        persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    }
                }
                self.connected = true;
                self.reconnect_count = self.reconnect_count.saturating_add(1);
                self.live_side.needs_registration |= rotated;
                rotated
            }
        };
        self.token_rotated_last_reconnect = rotated;
        self.last_keepalive_unix_s = now_unix_s();
        self.live_side.status = LiveStatus::Connected;
        let ready = self.engine_ready_event();
        self.push_event(ready);
        self.push_live_status("connected to iMessage", rotated);
    }

    /// Atomically save ratchet state if it changed. No-op without a live courier.
    pub fn flush_live_state(&mut self) -> BridgeResult<bool> {
        #[cfg(test)]
        if let (Some(state), Some(b)) = (
            self.live_side.unsaved_test_state.take(),
            &self.live_side.bootstrap,
        ) {
            return Ok(state.save_if_changed(&b.state_dir, &mut None)?);
        }
        let Some(live) = &mut self.live else {
            return Ok(false);
        };
        match &mut live.context {
            Some(ctx) => ctx.persist_ratchets(&live.messenger),
            None => Ok(false),
        }
    }

    /// Final step of a clean shutdown: save ratchets, close the courier, then
    /// release `session.lock`, in that order.
    pub fn shutdown_live(&mut self) -> BridgeResult<()> {
        let saved = self.flush_live_state();
        self.live = None;
        self.connected = false;
        self.live_side = LiveSide::default();
        saved.map(|_| ())
    }

    // -- recipients and device lookup --------------------------------------

    /// Normalised recipients for a live operation. Falls back to the chat id for
    /// a one-to-one chat; never returns this account's own handles unless the
    /// conversation is with oneself.
    pub(super) fn live_recipients(&self, chat_id: &str, recipients: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut own = Vec::new();
        let chat = [chat_id.to_owned()];
        let source = if recipients.is_empty() {
            &chat[..]
        } else {
            recipients
        };
        for r in source {
            if out.len() >= MAX_PARTICIPANTS {
                break;
            }
            let n = normalize_handle(r);
            if !is_handle_uri(&n) || is_placeholder_handle(&n) {
                continue;
            }
            if self.is_own_handle(&n) {
                own.push(n);
            } else if seen_keys.insert(handle_key(&n)) {
                out.push(n);
            }
        }
        if out.is_empty() && !own.is_empty() {
            return vec![self.self_handle.clone()];
        }
        out
    }

    /// `recipients` plus this account, as carried inside a Madrid payload.
    pub(super) fn live_participants(&self, recipients: &[String]) -> Vec<String> {
        let mut parts = recipients.to_vec();
        parts.sort();
        parts.dedup();
        parts.retain(|p| !self.is_own_handle(p));
        parts.push(self.self_handle.clone());
        parts
    }

    /// Refresh missing or expired device lists for `recipients` and this account.
    pub(super) fn ensure_live_targets(
        &mut self,
        recipients: &[String],
        force: bool,
    ) -> BridgeResult<()> {
        let mut uris = recipients.to_vec();
        uris.push(self.self_handle.clone());
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        let Some(ctx) = &mut live.context else {
            return Ok(());
        };
        let fresh = ctx.query_targets(&mut live.messenger, &uris, force)?;
        live.cached_targets
            .retain(|t| !uris.iter().any(|u| handles_match(&t.participant, u)));
        live.cached_targets.extend(fresh);
        let excess = live.cached_targets.len().saturating_sub(MAX_CACHED_TARGETS);
        live.cached_targets.drain(..excess);
        Ok(())
    }

    // -- outbound ----------------------------------------------------------

    /// Send one iMessage. Always asks IDS for current devices, retries stale keys,
    /// and reconnects once if the courier drops mid-send.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_message_live(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        text: &str,
        reply_to_guid: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
    ) -> (BridgeEvent, Value) {
        let failed = |reason: String, can_fallback_sms: bool| {
            (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason,
                    can_fallback_sms,
                },
                json!({ "ok": false }),
            )
        };
        let recips = self.live_recipients(chat_id, recipients);
        if recips.is_empty() {
            return failed("this conversation has no iMessage address".into(), false);
        }
        let participants = self.live_participants(&recips);
        let mut msg = IMMessage::new_text(text, participants.clone(), self.self_handle.clone());
        // Reuse the id of an earlier attempt so a retry can never show up twice;
        // otherwise mint a cryptographically random UUIDv4 (H-1).
        if let Some(prev) = self
            .outbound_messages
            .get(client_temp_guid)
            .and_then(|r| r.wire_guid.clone())
        {
            msg.id = prev;
        } else if is_valid_uuid(client_temp_guid) {
            msg.id = client_temp_guid.to_ascii_uppercase();
        } else {
            msg.id = random_uuid_v4();
        }
        msg.group_id = group_id
            .map(strip_group_prefix)
            .map(str::trim)
            .filter(|g| recips.len() > 1 && is_valid_uuid(g))
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| derived_group_id(&participants));
        msg.reply_to_guid = reply_to_guid
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(str::to_owned);

        let mut record = OutboundMessageRecord {
            chat_id: chat_id.to_owned(),
            service: ServiceKind::IMessage,
            text: text.to_owned(),
            recipients: recips.clone(),
            group_id: group_id.map(str::to_owned),
            encryption: EncryptionTier::Unknown,
            wire_guid: Some(msg.id.clone()),
        };
        let remember = |s: &mut Self, rec: &OutboundMessageRecord| {
            for key in [msg.id.as_str(), client_temp_guid] {
                insert_bounded_map(
                    &mut s.outbound_messages,
                    &mut s.outbound_order,
                    key.to_owned(),
                    rec.clone(),
                );
            }
        };
        remember(self, &record);

        let mut attempt = 0;
        let report = loop {
            let Some(live) = &mut self.live else {
                return failed("not connected to iMessage".into(), false);
            };
            let Some(ctx) = &mut live.context else {
                return failed("not connected to iMessage".into(), false);
            };
            let signer = IdSigningKey::Rsa {
                key: &ctx.ids_key,
                cert_der: &ctx.ids_cert,
            };
            let res = live.messenger.send_with_5032_retry_report(
                &msg,
                &recips,
                &signer,
                SEND_CONFIRM_WAIT,
            );
            // Sealing advanced the send chain even when the send itself failed.
            if let Err(e) = ctx.persist_ratchets(&live.messenger) {
                log::error!("ratchet state not saved: {}", e.code());
            }
            match res {
                Ok(report) => break report,
                Err(err) if attempt == 0 && is_transport_error(&err) => {
                    attempt += 1;
                    if live.messenger.reconnect(&mut live.lifecycle).is_err() {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    if err.is_no_recipient_devices() {
                        return failed(
                            "this address is not registered with iMessage".into(),
                            self.sms_relay.is_ready(),
                        );
                    }
                    return failed(BridgeError::from(err).safe_message(), false);
                }
            }
        };

        let protocols = &report.protocols_used;
        record.encryption = if protocols.contains(&"pair") {
            EncryptionTier::LegacyPair
        } else if protocols.contains(&"pair-ec") {
            EncryptionTier::NgmEc
        } else if protocols.is_empty() {
            EncryptionTier::Unknown
        } else {
            EncryptionTier::Pq3Tetra
        };
        remember(self, &record);
        let _ = self.ensure_live_targets(&recips, report.retried_stale_tokens);
        let allowed_handles = self.allowed_retry_handles(&recips);
        let allowed_tokens: Vec<Vec<u8>> = self
            .targets_for(&recips, true)
            .into_iter()
            .map(|t| t.push_token)
            .collect();
        if let Some(ctx) = self.live.as_mut().and_then(|l| l.context.as_mut()) {
            ctx.retry_cache
                .record(&msg, &allowed_handles, &allowed_tokens);
        }
        (
            BridgeEvent::SendConfirmed {
                request_id,
                chat_id: chat_id.to_owned(),
                client_temp_guid: client_temp_guid.to_owned(),
                wire_guid: msg.id.clone(),
                service: ServiceKind::IMessage,
            },
            json!({
                "wire_guid": msg.id,
                "encryption": record.encryption.as_tag(),
                "peer_devices": report.peer_devices_sent,
                "self_devices": report.self_devices_sent,
            }),
        )
    }

    /// Encrypt and upload an attachment via MMCS, then send the iMessage with
    /// optional caption and inline reply, persisting a `0600` local copy into
    /// `<state_dir>/attachments/`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_attachment_live(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        filename: &str,
        data: &[u8],
        caption: Option<&str>,
        reply_to_guid: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
    ) -> (Option<BridgeEvent>, BridgeEvent, Value) {
        struct ZeroizeMessageAttachments(IMMessage);
        impl Drop for ZeroizeMessageAttachments {
            fn drop(&mut self) {
                for att in &mut self.0.attachments {
                    att.decryption_key.zeroize();
                }
            }
        }

        let failed = |reason: String, can_fallback_sms: bool| {
            (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason,
                    can_fallback_sms,
                },
                json!({ "ok": false }),
            )
        };
        let recips = self.live_recipients(chat_id, recipients);
        if recips.is_empty() {
            return failed("this conversation has no iMessage address".into(), false);
        }
        let participants = self.live_participants(&recips);
        let wire_guid = if let Some(prev) = self
            .outbound_messages
            .get(client_temp_guid)
            .and_then(|r| r.wire_guid.clone())
        {
            prev
        } else if is_valid_uuid(client_temp_guid) {
            client_temp_guid.to_ascii_uppercase()
        } else {
            random_uuid_v4()
        };

        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);
        let prepared = prepare_attachment(data, *key);
        let agent = mmcs_agent();
        let mmcs_cfg = self.mmcs.config().clone();

        let mut upload_attempt = 0;
        let uploaded = loop {
            self.next_msg_id = self.next_msg_id.saturating_add(1);
            let apns_msg_id = ((self.next_msg_id & 0x7FFF_FFFF) as i32).max(1);
            let Some(live) = &mut self.live else {
                return failed("not connected to iMessage".into(), false);
            };
            let Some(ctx) = &mut live.context else {
                return failed("not connected to iMessage".into(), false);
            };
            match live.messenger.upload_attachment_v1(
                &agent,
                &mmcs_cfg,
                &prepared,
                apns_msg_id,
            ) {
                Ok(u) => break u,
                Err(err) if upload_attempt == 0 && is_transport_error(&err) => {
                    upload_attempt += 1;
                    if live.messenger.reconnect(&mut live.lifecycle).is_err() {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    return failed(BridgeError::from(err).safe_message(), false);
                }
            }
        };

        let (mime_type, uti_type, kind) = guess_attachment_mime_and_uti(filename, data);
        let dims = parse_image_dimensions(data);
        let (width_px, height_px) = dims
            .map(|(w, h)| (w.min(100_000), h.min(100_000)))
            .unwrap_or((0, 0));

        let xml = AttachmentXml {
            name: filename.to_owned(),
            mmcs_url: uploaded.url,
            mmcs_owner: uploaded.object,
            signature: uploaded.signature,
            decryption_key: *key,
            file_size: uploaded.size as u64,
            uti_type: Some(uti_type.to_owned()),
            mime_type: Some(mime_type.to_owned()),
            width: dims.map(|(w, _)| u64::from(w.min(100_000))),
            height: dims.map(|(_, h)| u64::from(h.min(100_000))),
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        };

        let mut msg_guard = ZeroizeMessageAttachments(IMMessage::new_attachments(
            vec![xml],
            caption,
            participants.clone(),
            self.self_handle.clone(),
        ));
        msg_guard.0.id = wire_guid.clone();
        msg_guard.0.group_id = group_id
            .map(strip_group_prefix)
            .map(str::trim)
            .filter(|g| recips.len() > 1 && is_valid_uuid(g))
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| derived_group_id(&participants));
        msg_guard.0.reply_to_guid = reply_to_guid
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(str::to_owned);

        let mut record = OutboundMessageRecord {
            chat_id: chat_id.to_owned(),
            service: ServiceKind::IMessage,
            text: caption.unwrap_or_default().to_owned(),
            recipients: recips.clone(),
            group_id: group_id.map(str::to_owned),
            encryption: EncryptionTier::Unknown,
            wire_guid: Some(wire_guid.clone()),
        };
        let remember = |s: &mut Self, rec: &OutboundMessageRecord| {
            for k in [wire_guid.as_str(), client_temp_guid] {
                insert_bounded_map(
                    &mut s.outbound_messages,
                    &mut s.outbound_order,
                    k.to_owned(),
                    rec.clone(),
                );
            }
        };
        remember(self, &record);

        let mut attempt = 0;
        let report = loop {
            let Some(live) = &mut self.live else {
                return failed("not connected to iMessage".into(), false);
            };
            let Some(ctx) = &mut live.context else {
                return failed("not connected to iMessage".into(), false);
            };
            let signer = IdSigningKey::Rsa {
                key: &ctx.ids_key,
                cert_der: &ctx.ids_cert,
            };
            let res = live.messenger.send_with_5032_retry_report(
                &msg_guard.0,
                &recips,
                &signer,
                SEND_CONFIRM_WAIT,
            );
            if let Err(e) = ctx.persist_ratchets(&live.messenger) {
                log::error!("ratchet state not saved: {}", e.code());
            }
            match res {
                Ok(report) => break report,
                Err(err) if attempt == 0 && is_transport_error(&err) => {
                    attempt += 1;
                    if live.messenger.reconnect(&mut live.lifecycle).is_err() {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    if err.is_no_recipient_devices() {
                        return failed(
                            "this address is not registered with iMessage".into(),
                            self.sms_relay.is_ready(),
                        );
                    }
                    return failed(BridgeError::from(err).safe_message(), false);
                }
            }
        };

        let protocols = &report.protocols_used;
        record.encryption = if protocols.contains(&"pair") {
            EncryptionTier::LegacyPair
        } else if protocols.contains(&"pair-ec") {
            EncryptionTier::NgmEc
        } else if protocols.is_empty() {
            EncryptionTier::Unknown
        } else {
            EncryptionTier::Pq3Tetra
        };
        remember(self, &record);

        let state_dir = self
            .live
            .as_ref()
            .and_then(|l| l.context.as_ref().map(|c| c.state_dir.clone()))
            .or_else(|| self.state_dir.as_deref().map(PathBuf::from));
        let local_name = match state_dir {
            Some(dir) => save_attachment(&dir, &wire_guid, 0, filename, data).unwrap_or_default(),
            None => String::new(),
        };
        let attachment_guid = format!("{wire_guid}:0");
        let att_event = BridgeEvent::AttachmentSent {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: wire_guid.clone(),
            attachment_guid: attachment_guid.clone(),
            local_name: local_name.clone(),
            filename: filename.to_owned(),
            mime_type: mime_type.to_owned(),
            kind: kind.to_owned(),
            size_bytes: data.len() as u64,
            width_px,
            height_px,
        };
        let confirmed = BridgeEvent::SendConfirmed {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: wire_guid.clone(),
            service: ServiceKind::IMessage,
        };
        (
            Some(att_event),
            confirmed,
            json!({
                "wire_guid": wire_guid,
                "attachment_guid": attachment_guid,
                "local_name": local_name,
                "encryption": record.encryption.as_tag(),
                "peer_devices": report.peer_devices_sent,
                "self_devices": report.self_devices_sent,
            }),
        )
    }

    /// Send an audio/voice message over live MMCS upload + APNs courier.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_audio_message_live(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        audio_bytes: Vec<u8>,
        ext: &str,
        duration_ms: u64,
        peaks: &[u8],
        reply_to_guid: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
    ) -> (Option<BridgeEvent>, BridgeEvent, Value) {
        let failed = |reason: String, can_fallback_sms: bool| {
            (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason,
                    can_fallback_sms,
                },
                json!({ "ok": false }),
            )
        };
        let recips = self.live_recipients(chat_id, recipients);
        if recips.is_empty() {
            return failed("this conversation has no iMessage address".into(), false);
        }
        let participants = self.live_participants(&recips);
        let wire_guid = if let Some(prev) = self
            .outbound_messages
            .get(client_temp_guid)
            .and_then(|r| r.wire_guid.clone())
        {
            prev
        } else if is_valid_uuid(client_temp_guid) {
            client_temp_guid.to_ascii_uppercase()
        } else {
            random_uuid_v4()
        };

        let mut mmcs_key = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *mmcs_key);
        let prepared = prepare_attachment(&audio_bytes, *mmcs_key);
        let agent = mmcs_agent();

        let mut upload_attempt = 0;
        let uploaded = loop {
            let msg_id_num = (self.next_msg_id_u32() & 0x7FFF_FFFF).max(1) as i32;
            let Some(live) = &mut self.live else {
                return failed("not connected to iMessage".into(), false);
            };
            let Some(ctx) = &mut live.context else {
                return failed("not connected to iMessage".into(), false);
            };
            let mmcs_cfg = messenger_mmcs_config(&ctx.state_dir);
            let res = live.messenger.upload_attachment_v1(
                &agent,
                &mmcs_cfg,
                &prepared,
                msg_id_num,
            );
            match res {
                Ok(up) => break up,
                Err(err) if upload_attempt == 0 && is_transport_error(&err) => {
                    upload_attempt += 1;
                    if live.messenger.reconnect(&mut live.lifecycle).is_err() {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    return failed(BridgeError::from(err).safe_message(), false);
                }
            }
        };

        let (default_name, mime_type, uti_type) = audio_mime_and_uti_for_ext(ext);
        let mut att = AttachmentXml::audio_message(
            uploaded.url,
            uploaded.object,
            uploaded.signature,
            *mmcs_key,
            uploaded.size as u64,
        );
        att.name = default_name.to_owned();
        att.mime_type = Some(mime_type.to_owned());
        att.uti_type = Some(uti_type.to_owned());
        let att_name = att.name.clone();
        let mut msg =
            IMMessage::new_audio_message(att, participants.clone(), self.self_handle.clone());
        msg.id = wire_guid.clone();
        msg.group_id = group_id
            .map(strip_group_prefix)
            .map(str::trim)
            .filter(|g| recips.len() > 1 && is_valid_uuid(g))
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| derived_group_id(&participants));
        msg.reply_to_guid = reply_to_guid
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(str::to_owned);
        msg.reply_to_part = msg.reply_to_guid.as_ref().map(|_| 0);

        let mut record = OutboundMessageRecord {
            chat_id: chat_id.to_owned(),
            service: ServiceKind::IMessage,
            text: String::new(),
            recipients: recips.clone(),
            group_id: group_id.map(str::to_owned),
            encryption: EncryptionTier::Unknown,
            wire_guid: Some(msg.id.clone()),
        };
        let remember = |s: &mut Self, rec: &OutboundMessageRecord| {
            for key in [msg.id.as_str(), client_temp_guid] {
                insert_bounded_map(
                    &mut s.outbound_messages,
                    &mut s.outbound_order,
                    key.to_owned(),
                    rec.clone(),
                );
            }
        };
        remember(self, &record);

        let mut attempt = 0;
        let report = loop {
            let Some(live) = &mut self.live else {
                return failed("not connected to iMessage".into(), false);
            };
            let Some(ctx) = &mut live.context else {
                return failed("not connected to iMessage".into(), false);
            };
            let signer = IdSigningKey::Rsa {
                key: &ctx.ids_key,
                cert_der: &ctx.ids_cert,
            };
            let res = live.messenger.send_with_5032_retry_report(
                &msg,
                &recips,
                &signer,
                SEND_CONFIRM_WAIT,
            );
            if let Err(e) = ctx.persist_ratchets(&live.messenger) {
                log::error!("ratchet state not saved: {}", e.code());
            }
            match res {
                Ok(report) => break report,
                Err(err) if attempt == 0 && is_transport_error(&err) => {
                    attempt += 1;
                    if live.messenger.reconnect(&mut live.lifecycle).is_err() {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    persist_push_token(&ctx.state_dir, live.messenger.courier.token());
                    self.live_side
                        .courier_replaced(live.messenger.pending_notification_count());
                }
                Err(err) => {
                    if is_transport_error(&err) {
                        self.note_live_disconnect();
                        return failed("the connection to iMessage was lost".into(), false);
                    }
                    if err.is_no_recipient_devices() {
                        return failed(
                            "this address is not registered with iMessage".into(),
                            self.sms_relay.is_ready(),
                        );
                    }
                    return failed(BridgeError::from(err).safe_message(), false);
                }
            }
        };

        let protocols = &report.protocols_used;
        record.encryption = if protocols.contains(&"pair") {
            EncryptionTier::LegacyPair
        } else if protocols.contains(&"pair-ec") {
            EncryptionTier::NgmEc
        } else if protocols.is_empty() {
            EncryptionTier::Unknown
        } else {
            EncryptionTier::Pq3Tetra
        };
        remember(self, &record);
        let _ = self.ensure_live_targets(&recips, report.retried_stale_tokens);
        let allowed_handles = self.allowed_retry_handles(&recips);
        let allowed_tokens: Vec<Vec<u8>> = self
            .targets_for(&recips, true)
            .into_iter()
            .map(|t| t.push_token)
            .collect();
        let local_name = if let Some(ctx) = self.live.as_mut().and_then(|l| l.context.as_mut()) {
            ctx.retry_cache
                .record(&msg, &allowed_handles, &allowed_tokens);
            save_attachment(&ctx.state_dir, &msg.id, 0, &att_name, &audio_bytes).unwrap_or_default()
        } else {
            String::new()
        };
        let attachment_guid = format!("{}:0", msg.id);
        let att_event = BridgeEvent::AttachmentSent {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: msg.id.clone(),
            attachment_guid: attachment_guid.clone(),
            local_name: local_name.clone(),
            filename: att_name,
            mime_type: mime_type.to_owned(),
            kind: "audio".to_owned(),
            size_bytes: audio_bytes.len() as u64,
            width_px: 0,
            height_px: 0,
        };
        (
            Some(att_event),
            BridgeEvent::SendConfirmed {
                request_id,
                chat_id: chat_id.to_owned(),
                client_temp_guid: client_temp_guid.to_owned(),
                wire_guid: msg.id.clone(),
                service: ServiceKind::IMessage,
            },
            json!({
                "wire_guid": msg.id,
                "attachment_guid": attachment_guid,
                "local_name": local_name,
                "duration_ms": duration_ms,
                "peaks_len": peaks.len(),
                "encryption": record.encryption.as_tag(),
                "peer_devices": report.peer_devices_sent,
                "self_devices": report.self_devices_sent,
            }),
        )
    }

    /// Mark a conversation read: always on this account's other devices, and for
    /// the sender too when `send_read_receipt` is set.
    pub(super) fn send_read_live(
        &mut self,
        payload: &ReadSyncPayload,
        send_read_receipt: bool,
    ) -> BridgeResult<Value> {
        let recips = self.live_recipients(&payload.chat_id, &payload.participants);
        let notify: &[String] = if send_read_receipt { &recips } else { &[] };
        self.ensure_live_targets(notify, false)?;
        let targets = self.targets_for(notify, true);
        if let Some(live) = self.live.as_mut().filter(|_| !targets.is_empty()) {
            live.messenger.send_receipt_with_self_sync(
                102,
                &payload.last_read_guid.trim().to_ascii_uppercase(),
                &targets,
            )?;
        }
        Ok(json!({ "devices": targets.len(), "receipt_sent": send_read_receipt }))
    }

    pub fn send_typing(
        &mut self,
        chat_id: &str,
        recipients: &[String],
        group_id: Option<&str>,
        is_typing: bool,
    ) -> BridgeResult<Value> {
        self.require_transport("send_typing")?;
        if !self.has_live_context() {
            return Ok(json!({ "devices": 0 }));
        }
        let recips = self.live_recipients(chat_id, recipients);
        if recips.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "send_typing requires a recipient".into(),
            ));
        }
        self.ensure_live_targets(&recips, false)?;
        let targets = self.targets_for(&recips, false);
        let payload = TypingPayload {
            is_typing,
            participants: self.live_participants(&recips),
            group_id: group_id
                .map(strip_group_prefix)
                .map(str::trim)
                .filter(|g| recips.len() > 1 && is_valid_uuid(g))
                .map(str::to_ascii_uppercase),
            guid: None,
        };
        if let Some(live) = self.live.as_mut().filter(|_| !targets.is_empty()) {
            live.messenger.send_typing(&payload, &targets)?;
        }
        Ok(json!({ "devices": targets.len() }))
    }

    pub(super) fn query_reachability_live(
        &mut self,
        request_id: u64,
        handle_uri: &str,
    ) -> BridgeEvent {
        let handle = normalize_handle(handle_uri);
        let reachability = if !is_handle_uri(&handle) {
            PeerReachability::Unreachable
        } else {
            let handles = [handle];
            match self.ensure_live_targets(&handles, false) {
                Err(_) => PeerReachability::Unknown,
                Ok(()) => {
                    let devs = self.targets_for(&handles, false);
                    if devs.iter().any(|t| t.tetra.is_some()) {
                        PeerReachability::ReachablePq3
                    } else if !devs.is_empty() {
                        PeerReachability::ReachableNgm
                    } else {
                        PeerReachability::Unreachable
                    }
                }
            }
        };
        BridgeEvent::ReachabilityResult {
            request_id,
            handle_uri: handle_uri.trim().to_owned(),
            reachability,
        }
    }

    /// Cached devices of exactly `handles`, plus this account's when `with_self`.
    fn targets_for(&self, handles: &[String], with_self: bool) -> Vec<DeviceTarget> {
        let Some(live) = &self.live else {
            return Vec::new();
        };
        select_targets_for(
            &live.cached_targets,
            live.messenger.courier.token(),
            &self.self_handle,
            handles,
            with_self,
        )
    }

    // -- inbound -----------------------------------------------------------

    /// Read from APNs for up to `slice`, queue translated events, and save ratchets.
    pub(crate) fn poll_live(&mut self, slice: Duration) -> BridgeResult<()> {
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        let Some(ctx) = &mut live.context else {
            return Ok(());
        };
        // Devices are already seeded into the messenger on connect and by queries.
        let known = HashMap::new();
        let signer = IdSigningKey::Rsa {
            key: &ctx.ids_key,
            cert_der: &ctx.ids_cert,
        };
        let polled = live
            .messenger
            .poll_messages_with_signer(slice, &known, Some(&signer));
        if polled.as_ref().is_ok_and(Vec::is_empty) {
            if self.connected && !live.messenger.courier.is_poisoned() {
                if let Some(request) = self
                    .live_side
                    .storage_replay
                    .take_request(slice, live.messenger.pending_notification_count())
                {
                    // A synchronous operation may have advanced keys since the signal.
                    ctx.persist_ratchets(&live.messenger)?;
                    if let Err(err) = live
                        .messenger
                        .courier
                        .send_message_auto(TOPIC_MADRID, &request)
                    {
                        self.note_live_disconnect();
                        return Err(BridgeError::from(err));
                    }
                }
            }
            return Ok(());
        }

        // Save consumed keys before anything can act on the messages.
        let saved = ctx.persist_ratchets(&live.messenger);
        if saved.is_err() {
            self.live_side.storage_replay = StorageReplay::Closed;
        }
        match polled {
            Ok(received) => {
                self.ingest_live_events(received);
                saved.map(|_| ())
            }
            Err(err) => {
                self.note_live_disconnect();
                Err(BridgeError::from(err))
            }
        }
    }

    /// Normalized handles authorized to request `c=120` resend for a send to `recips`:
    /// original recipients plus this account's own handle and aliases.
    fn allowed_retry_handles(&self, recips: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(recips.len() + 1 + self.self_aliases.len());
        for r in recips {
            let n = normalize_handle(r);
            if !n.is_empty() {
                out.push(n);
            }
        }
        let own = normalize_handle(&self.self_handle);
        if !own.is_empty() {
            out.push(own);
        }
        for a in &self.self_aliases {
            let n = normalize_handle(a);
            if !n.is_empty() {
                out.push(n);
            }
        }
        out
    }

    /// Authorize the queued `c=101` Delivered receipt for `guid` after BlastDoor
    /// has accepted and committed the message (L-2).
    pub fn confirm_delivered_receipt(&mut self, guid: &str) -> bool {
        let key = guid.trim().to_ascii_uppercase();
        if key.is_empty() {
            return false;
        }
        let Some(sender) = self.live_side.pending_delivered.remove(&key) else {
            return false;
        };
        self.live_side.pending_delivered_order.retain(|g| g != &key);
        if self.live_side.receipts.len() < MAX_PENDING_RECEIPTS {
            self.live_side.receipts.push((sender, key));
            true
        } else {
            false
        }
    }

    fn route(
        &self,
        participants: &[String],
        sender: &str,
        group_id: &str,
        target_uri: Option<&str>,
    ) -> Route {
        let mut others: Vec<String> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        // Always process the authenticated sender FIRST so a large participant list
        // can never evict the real sender past `MAX_PARTICIPANTS` (M-4).
        let candidates = std::iter::once(sender).chain(participants.iter().map(String::as_str));
        for raw in candidates {
            if others.len() >= MAX_PARTICIPANTS {
                break;
            }
            let n = normalize_handle(raw);
            if is_handle_uri(&n) && !self.is_own_handle(&n) && seen_keys.insert(handle_key(&n)) {
                others.push(n);
            }
        }
        if others.is_empty() {
            let peer = target_uri
                .map(normalize_handle)
                .filter(|t| is_handle_uri(t) && !self.is_own_handle(t))
                .unwrap_or_else(|| self.self_handle.clone());
            others.push(peer);
        }
        // Strict namespace separation (H-2 / H-3): group chats ALWAYS use `group:<UUID>`,
        // rejecting any non-UUID or URI-shaped `gid` (`tel:+...`, `mailto:...`).
        let chat_id = if others.len() > 1 {
            format_group_chat_id(group_id).unwrap_or_else(|| {
                format!(
                    "group:{}",
                    derived_group_id(&self.live_participants(&others))
                )
            })
        } else {
            others[0].clone()
        };
        Route { chat_id, others }
    }

    /// Queue one verified inbound payload. Returns `false` when it was dropped.
    fn queue_live_wire(
        &mut self,
        guid: String,
        route: Route,
        meta: &EventMeta,
        group_name: Option<String>,
        payload: &Value,
        wants_delivered: bool,
    ) -> bool {
        let raw_sender = meta.sender.as_deref().unwrap_or_default();
        if meta.verified != Some(true) || raw_sender.trim().is_empty() {
            return false;
        }
        let is_from_me = self.is_own_handle(raw_sender);
        let sender = if is_from_me {
            self.self_handle.clone()
        } else {
            normalize_handle(raw_sender)
        };
        let replay_sender_key = format!("imessage:{}", sender.to_ascii_lowercase());
        let replay_counter = self.next_inbound_replay_counter(&replay_sender_key);
        self.try_queue_incoming_wire(BridgeEvent::IncomingWire {
            guid,
            chat_id: route.chat_id,
            sender,
            is_from_me,
            service: ServiceKind::IMessage,
            timestamp_ns: meta.timestamp_ns.unwrap_or_else(now_unix_ns),
            // `imsg` does not report which cipher opened a packet, so claim the
            // weaker of the two modern ones.
            encryption: EncryptionTier::NgmEc,
            signature_verified: true,
            replay_sender_key,
            replay_counter,
            payload_json: payload.to_string(),
            participants: route.others,
            group_name,
            wants_delivered: wants_delivered && !is_from_me,
        })
        .is_ok()
    }

    fn vault_attachment(
        &mut self,
        sender: &str,
        msg_guid: &str,
        index: usize,
        att: AttachmentXml,
    ) {
        let norm_sender = if self.is_own_handle(sender) {
            normalize_handle(&self.self_handle)
        } else {
            normalize_handle(sender)
        };
        let key = VaultKey {
            sender: norm_sender,
            msg_guid: msg_guid.trim().to_ascii_uppercase(),
            index,
        };
        let side = &mut self.live_side;
        // M-9: Attachment vault entries are immutable — NEVER overwrite an existing entry!
        if side.vault.contains_key(&key) {
            return;
        }
        while side.vault.len() >= MAX_VAULTED_ATTACHMENTS {
            match side.vault_order.pop_front() {
                Some(old) => side.vault.remove(&old),
                None => break,
            };
        }
        side.vault_order.push_back(key.clone());
        side.vault.insert(
            key,
            VaultedAttachment {
                att: ZeroizeAttachmentGuard(att),
                msg_guid: msg_guid.trim().to_ascii_uppercase(),
                index,
                inserted_at_unix_s: now_unix_s(),
                failed_attempts: 0,
            },
        );
        self.persist_attachment_vault();
    }

    pub(super) fn ingest_sms_relay_message(
        &mut self,
        sms: IncomingSmsMessage,
        explicit_outgoing: bool,
        fallback_ts: u64,
    ) -> bool {
        let raw_sender = sms.sender.trim();
        let norm_sender = if raw_sender.is_empty() {
            String::new()
        } else {
            normalize_handle(raw_sender)
        };
        let is_from_me =
            explicit_outgoing || (!norm_sender.is_empty() && self.is_own_handle(&norm_sender));
        let sig_verified = sms.verified == Some(true) && (is_from_me || !norm_sender.is_empty());
        if !sig_verified {
            log::warn!(
                "sms relay message missing verification or sender: explicit_outgoing={} verified={:?} sender_empty={}",
                explicit_outgoing,
                sms.verified,
                norm_sender.is_empty(),
            );
        }
        let eff_sender = if is_from_me {
            self.self_handle.clone()
        } else {
            norm_sender.clone()
        };

        let mut others: Vec<String> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut push_remote = |raw: &str| {
            if others.len() >= MAX_PARTICIPANTS {
                return;
            }
            let n = normalize_handle(raw);
            if n.is_empty() || self.is_own_handle(&n) {
                return;
            }
            let dedup_key = {
                let k = handle_key(&n);
                if k.is_empty() {
                    n.to_ascii_lowercase()
                } else {
                    k
                }
            };
            if seen_keys.insert(dedup_key) {
                others.push(n);
            }
        };
        if !is_from_me && !norm_sender.is_empty() {
            push_remote(&norm_sender);
        }
        for p in &sms.participants {
            push_remote(p);
        }
        if let Some(ref recv) = sms.receiver {
            push_remote(recv);
        }
        if others.is_empty() {
            others.push(self.self_handle.clone());
        }
        let chat_id = if others.len() > 1 {
            format!(
                "group:{}",
                derived_group_id(&self.live_participants(&others))
            )
        } else {
            others[0].clone()
        };

        let guid = {
            let trimmed = sms.guid.trim();
            if trimmed.is_empty() {
                random_uuid().1
            } else {
                trimmed.to_ascii_uppercase()
            }
        };
        let (replay_sender_key, replay_counter) = if sig_verified {
            let rk = format!("sms:{}", eff_sender.to_ascii_lowercase());
            let rc = self.next_inbound_replay_counter(&rk);
            (rk, rc)
        } else {
            (String::new(), 0)
        };
        let has_subject = sms.subject.as_deref().is_some_and(|s| !s.trim().is_empty());
        let display_text = if sms.text.trim().is_empty() && !has_subject && !sms.parts.is_empty() {
            if sms.parts.len() == 1 {
                "[MMS attachment]".to_owned()
            } else {
                format!("[MMS: {} attachments]", sms.parts.len())
            }
        } else {
            sms.text.clone()
        };
        let mut payload_obj = json!({
            "v": 1,
            "kind": "text",
            "body": { "text": display_text },
            "participants": others,
            "parts_count": sms.parts.len(),
            "signature_verified": sig_verified,
        });
        if let Some(ref subj) = sms.subject.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            payload_obj["subject"] = json!(subj);
        }
        let wire_ev = BridgeEvent::IncomingWire {
            guid,
            chat_id,
            sender: eff_sender,
            is_from_me,
            service: ServiceKind::Sms,
            timestamp_ns: sms.timestamp_ns.unwrap_or(fallback_ts),
            encryption: EncryptionTier::UnencryptedSms,
            signature_verified: sig_verified,
            replay_sender_key,
            replay_counter,
            payload_json: payload_obj.to_string(),
            participants: others,
            group_name: None,
            wants_delivered: false,
        };
        let queued = self.try_queue_incoming_wire(wire_ev).is_ok();
        if !queued {
            log::warn!(
                "sms relay message could not be queued: is_from_me={} is_mms={}",
                is_from_me,
                sms.is_mms,
            );
        }
        queued
    }

    fn message_payload(
        &mut self,
        msg: &mut IMMessage,
        guid: &str,
        authenticated_sender: &str,
    ) -> Option<Value> {
        let mut text = visible_text(&msg.text);
        if text.is_empty() && !msg.rich_text.is_empty() {
            let rich_concat: String = msg.rich_text.iter().map(|r| r.text.as_str()).collect();
            text = visible_text(&rich_concat);
        }
        let balloon_bid = msg
            .balloon_bundle_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut rich_link_json: Option<Value> = None;
        if let Some(ref bid) = balloon_bid {
            let (b_text, b_link) =
                extract_balloon_text_and_link(bid, &text, msg.balloon_payload.as_deref());
            if text.is_empty() && !b_text.is_empty() {
                text = b_text;
            }
            rich_link_json = b_link;
        }

        let mut atts = Vec::new();
        let mut has_audio_att = false;
        let mut audio_mime = String::new();
        let mut audio_transcript: Option<String> = None;
        for (i, att) in std::mem::take(&mut msg.attachments).into_iter().enumerate() {
            let att_guid = format!("{guid}:{i}");
            let kind = attachment_kind(&att);
            if kind == "audio" && !has_audio_att {
                has_audio_att = true;
                audio_mime = att
                    .mime_type
                    .clone()
                    .unwrap_or_else(|| "audio/x-caf".to_owned());
                audio_transcript = att
                    .audio_transcription
                    .clone()
                    .filter(|t| !t.trim().is_empty());
            }
            atts.push(json!({
                "guid": att_guid,
                "part_index": i,
                "filename": sanitize_filename(&att.name),
                "mime_type": att.mime_type.as_deref().unwrap_or("application/octet-stream"),
                "uti": att.uti_type.as_deref().unwrap_or(""),
                "kind": kind,
                "size_bytes": att.file_size,
                "width_px": att.width.unwrap_or(0).min(100_000),
                "height_px": att.height.unwrap_or(0).min(100_000),
                "mmcs_state": "pending",
            }));
            self.vault_attachment(authenticated_sender, guid, i, att);
        }
        let is_audio = msg.is_audio_message || has_audio_att;
        let has_subject = msg.subject.as_deref().is_some_and(|s| !s.trim().is_empty());
        if text.is_empty()
            && atts.is_empty()
            && !is_audio
            && !has_subject
            && balloon_bid.is_none()
            && rich_link_json.is_none()
        {
            return None;
        }
        if text.is_empty() && atts.is_empty() && !is_audio && !has_subject && balloon_bid.is_some()
        {
            text = "Sent from an iMessage app".into();
        }
        let mut payload = json!({ "v": 1, "kind": "text", "body": { "text": text } });
        if is_audio {
            let eff_mime = if audio_mime.is_empty() {
                "audio/x-caf".to_owned()
            } else {
                audio_mime
            };
            let codec = if eff_mime.contains("caf") || eff_mime.contains("opus") {
                "opus"
            } else if eff_mime.contains("mp4") || eff_mime.contains("m4a") || eff_mime.contains("aac") {
                "aac"
            } else {
                "audio"
            };
            let mut aud_obj = json!({
                "duration_ms": 0,
                "mime_type": eff_mime,
                "codec": codec,
                "peaks": [],
                "expire_after_play_s": 120,
                "kept": false,
            });
            if let Some(tr) = audio_transcript {
                aud_obj["transcript"] = json!(tr);
            }
            payload["audio"] = aud_obj;
        }
        if !atts.is_empty() {
            payload["attachments"] = Value::from(atts);
        }
        if let Some(s) = msg.subject.as_deref().filter(|s| !s.is_empty()) {
            payload["subject"] = json!(s);
        }
        if let Some(r) = msg.reply_to_guid.as_deref().filter(|r| !r.is_empty()) {
            payload["reply_to_guid"] = json!(r.to_ascii_uppercase());
            payload["reply_to_part"] = json!(msg.reply_to_part.unwrap_or(0));
        }
        if let Some(tag) = msg.effect.as_deref().and_then(effect_tag) {
            payload["effect"] = json!(tag);
        }
        if let Some(rl) = rich_link_json {
            payload["rich_link"] = rl;
        }
        if let Some(ref bid) = balloon_bid {
            if bid != URL_BALLOON_BUNDLE_ID {
                payload["plugin_bundle_id"] = json!(bid);
            }
        }
        Some(payload)
    }

    fn evict_live_peer(&mut self, sender: Option<&str>, token: Option<&[u8]>) {
        if let Some(live) = &mut self.live {
            live.cached_targets.retain(|t| {
                token.is_none_or(|tok| t.push_token.as_slice() != tok)
                    && sender.is_none_or(|s| !handles_match(&t.participant, s))
            });
            if let Some(ctx) = &mut live.context {
                ctx.evict_peer(sender, token);
            }
        }
    }

    /// Gate `c=120`/`c=130` peer-cache eviction behind recent-sent GUID/recipient
    /// correlation and a per-peer cooldown (L-5). Returns `true` if eviction ran.
    pub(crate) fn try_evict_live_peer_gated(
        &mut self,
        sender: Option<&str>,
        token: Option<&[u8]>,
        for_uuid: Option<&str>,
        now: Instant,
    ) -> bool {
        let Some(raw_sender) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let norm_sender = normalize_handle(raw_sender);
        if norm_sender.is_empty() {
            return false;
        }
        let is_own = self.is_own_handle(&norm_sender);
        let correlated = match for_uuid.map(str::trim).filter(|g| !g.is_empty()) {
            Some(guid) => {
                let g_up = guid.to_ascii_uppercase();
                let in_retry = self
                    .live
                    .as_mut()
                    .and_then(|l| l.context.as_mut())
                    .is_some_and(|ctx| {
                        ctx.retry_cache
                            .has_recent_guid_for_sender(&g_up, &norm_sender, now)
                    });
                let in_outbound = self.outbound_messages.get(&g_up).is_some_and(|rec| {
                    is_own
                        || rec
                            .recipients
                            .iter()
                            .any(|r| normalize_handle(r) == norm_sender)
                });
                in_retry || in_outbound
            }
            None => {
                let in_retry = self
                    .live
                    .as_mut()
                    .and_then(|l| l.context.as_mut())
                    .is_some_and(|ctx| ctx.retry_cache.has_recent_recipient(&norm_sender, now));
                let in_outbound = self.outbound_messages.values().any(|rec| {
                    is_own
                        || rec
                            .recipients
                            .iter()
                            .any(|r| normalize_handle(r) == norm_sender)
                });
                in_retry || in_outbound
            }
        };
        if !correlated {
            return false;
        }
        if let Some(&last) = self.live_side.peer_evict_cooldowns.get(&norm_sender) {
            if now.saturating_duration_since(last) < PEER_EVICT_COOLDOWN {
                return false;
            }
        }
        if self.live_side.peer_evict_cooldowns.len() >= MAX_TRACKED_EVICT_COOLDOWNS
            && !self
                .live_side
                .peer_evict_cooldowns
                .contains_key(&norm_sender)
        {
            if let Some(oldest) = self
                .live_side
                .peer_evict_cooldowns
                .iter()
                .min_by_key(|(_, t)| *t)
                .map(|(k, _)| k.clone())
            {
                self.live_side.peer_evict_cooldowns.remove(&oldest);
            }
        }
        self.live_side
            .peer_evict_cooldowns
            .insert(norm_sender, now);
        self.evict_live_peer(sender, token);
        true
    }

    /// Report a message Apple or a peer rejected after it was already confirmed.
    fn fail_outbound(&mut self, guid: &str, reason: &str) {
        if let Some(rec) = self.outbound_messages.get(guid) {
            let ev = BridgeEvent::SendFailed {
                request_id: 0,
                chat_id: rec.chat_id.clone(),
                guid: guid.to_owned(),
                reason: reason.to_owned(),
                can_fallback_sms: false,
            };
            self.push_event(ev);
        }
    }

    fn push_receipt(
        &mut self,
        uuid: Option<String>,
        sender: Option<String>,
        ts: Option<u64>,
        status: DeliveryStatusTag,
    ) {
        let (Some(guid), Some(sender)) = (uuid, sender) else {
            return;
        };
        let own = self.is_own_handle(&sender);
        // "Delivered to my own phone" says nothing about the recipient, while
        // "read on my own phone" clears the unread badge here.
        if own && status != DeliveryStatusTag::Read {
            return;
        }
        self.push_event(BridgeEvent::DeliveryUpdated {
            chat_id: if own {
                self.self_handle.clone()
            } else {
                normalize_handle(&sender)
            },
            guid: guid.trim().to_ascii_uppercase(),
            status,
            timestamp_ns: ts.unwrap_or_else(now_unix_ns),
        });
    }

    fn ingest_live_events(&mut self, received: Vec<ReceivedEvent>) {
        let mut queued = 0u64;
        let mut rest = Vec::new();
        for item in received {
            // Once Madrid content arrives (even if rejected), leave storage
            // handling to the normal daemon commit path. Check before any early
            // drops. Unrelated SMS-relay topic traffic must not close Madrid's
            // replay gate (Apple sends c=160 on alloy.sms before madrid).
            if matches!(
                item,
                ReceivedEvent::Message { .. }
                    | ReceivedEvent::Reaction { .. }
                    | ReceivedEvent::Edit { .. }
                    | ReceivedEvent::Unsend { .. }
                    | ReceivedEvent::Balloon { .. }
                    | ReceivedEvent::Rename { .. }
                    | ReceivedEvent::Participants { .. }
                    | ReceivedEvent::GroupPhoto { .. }
                    | ReceivedEvent::DecodeError { .. }
            ) {
                self.live_side.storage_replay = StorageReplay::Closed;
            }
            match item {
                ReceivedEvent::Message {
                    mut msg,
                    sender,
                    verified,
                    wants_delivered,
                    timestamp_ns,
                    target_uri,
                } => {
                    let guid = msg.id.trim().to_ascii_uppercase();
                    if guid.is_empty() || verified != Some(true) || sender.trim().is_empty() {
                        log::warn!(
                            "dropping inbound c=100 message: guid_empty={} verified={:?} sender_empty={} is_from_me={}",
                            guid.is_empty(),
                            verified,
                            sender.trim().is_empty(),
                            !sender.trim().is_empty() && self.is_own_handle(&sender),
                        );
                        continue;
                    }
                    let meta = EventMeta {
                        sender: Some(sender.clone()),
                        uuid: Some(guid.clone()),
                        timestamp_ns,
                        verified,
                    };
                    let route = self.route(
                        &msg.participants,
                        &sender,
                        &msg.group_id,
                        target_uri.as_deref(),
                    );
                    let need_delivered = wants_delivered && !self.is_own_handle(&sender);
                    if let Some(payload) = self.message_payload(&mut msg, &guid, &sender) {
                        let name = msg.group_name.take().filter(|n| !n.trim().is_empty());
                        if self.queue_live_wire(
                            guid.clone(),
                            route,
                            &meta,
                            name,
                            &payload,
                            need_delivered,
                        ) {
                            queued += 1;
                            // L-2: Park the Delivered receipt until the daemon confirms
                            // BlastDoor accepted and committed this message.
                            if need_delivered {
                                let side = &mut self.live_side;
                                while side.pending_delivered.len() >= MAX_PENDING_RECEIPTS {
                                    match side.pending_delivered_order.pop_front() {
                                        Some(old) => side.pending_delivered.remove(&old),
                                        None => break,
                                    };
                                }
                                if !side.pending_delivered.contains_key(&guid) {
                                    side.pending_delivered_order.push_back(guid.clone());
                                    side.pending_delivered
                                        .insert(guid, normalize_handle(&sender));
                                }
                            }
                        } else {
                            log::warn!(
                                "inbound c=100 message could not be queued: is_from_me={}",
                                self.is_own_handle(&sender),
                            );
                            continue;
                        }
                    } else {
                        log::warn!(
                            "dropping inbound c=100 message with empty payload: is_from_me={} has_xml={} has_ati={} has_subject={} has_balloon={}",
                            self.is_own_handle(&sender),
                            msg.xml.is_some(),
                            msg.ati_blob.is_some(),
                            msg.subject.as_deref().is_some_and(|s| !s.trim().is_empty()),
                            msg.balloon_bundle_id.as_deref().is_some_and(|s| !s.trim().is_empty()),
                        );
                    }
                }
                ReceivedEvent::Reaction { payload, meta } => {
                    let guard = ZeroizeReactionGuard(payload);
                    let p = &guard.0;
                    // `p.sender_guid` carries bplist `"gid"` (group UUID), NOT an event GUID.
                    let guid = event_guid(&meta, None);
                    let route = self.route(
                        &p.participants,
                        meta.sender.as_deref().unwrap_or_default(),
                        p.sender_guid.as_deref().unwrap_or(""),
                        None,
                    );
                    let mut body = json!({
                        "v": 1,
                        "kind": "tapback",
                        "amt": p.reaction.amt(p.enable),
                        "target_guid": p.target_guid.to_ascii_uppercase(),
                        "part_index": p.target_part.unwrap_or(0),
                        "summary_text": p.target_text.chars().take(120).collect::<String>(),
                        "is_remove": !p.enable,
                    });
                    match &p.reaction {
                        Reaction::Emoji(em) => body["emoji"] = json!(em),
                        Reaction::Sticker => {
                            let att = p.sticker_attachment.as_ref();
                            body["sticker_guid"] = json!(guid);
                            body["sticker_hash"] =
                                json!(att.map(|a| hex::encode(&a.signature)).unwrap_or_default());
                        }
                        _ => {}
                    }
                    if self.queue_live_wire(guid, route, &meta, None, &body, false) {
                        queued += 1;
                    } else {
                        log::warn!(
                            "dropping inbound reaction: verified={:?} sender_empty={}",
                            meta.verified,
                            meta.sender.as_deref().is_none_or(|s| s.trim().is_empty()),
                        );
                    }
                }
                ReceivedEvent::Edit { payload, meta } => {
                    let guid = event_guid(&meta, None);
                    let route =
                        self.route(&[], meta.sender.as_deref().unwrap_or_default(), "", None);
                    let body = json!({
                        "v": 1,
                        "kind": "edit",
                        "target_guid": payload.target_guid.to_ascii_uppercase(),
                        "part_index": payload.part_index,
                        "new_body": { "text": visible_text(&payload.new_text) },
                        "edited_at_ns": meta.timestamp_ns.unwrap_or_else(now_unix_ns),
                    });
                    if self.queue_live_wire(guid, route, &meta, None, &body, false) {
                        queued += 1;
                    } else {
                        log::warn!(
                            "dropping inbound edit: verified={:?} sender_empty={}",
                            meta.verified,
                            meta.sender.as_deref().is_none_or(|s| s.trim().is_empty()),
                        );
                    }
                }
                ReceivedEvent::Unsend { payload, meta } => {
                    let guid = event_guid(&meta, None);
                    let route =
                        self.route(&[], meta.sender.as_deref().unwrap_or_default(), "", None);
                    let body = json!({
                        "v": 1,
                        "kind": "unsend",
                        "target_guid": payload.target_guid.to_ascii_uppercase(),
                        "part_index": payload.part_index,
                        "retracted_at_ns": meta.timestamp_ns.unwrap_or_else(now_unix_ns),
                    });
                    if self.queue_live_wire(guid, route, &meta, None, &body, false) {
                        queued += 1;
                    } else {
                        log::warn!(
                            "dropping inbound unsend: verified={:?} sender_empty={}",
                            meta.verified,
                            meta.sender.as_deref().is_none_or(|s| s.trim().is_empty()),
                        );
                    }
                }
                ReceivedEvent::Balloon { payload, meta } => {
                    // `payload.sender_guid` carries bplist `"gid"` (group UUID), NOT an event GUID.
                    let guid = event_guid(&meta, None);
                    let route = self.route(
                        &payload.participants,
                        meta.sender.as_deref().unwrap_or_default(),
                        payload.sender_guid.as_deref().unwrap_or(""),
                        None,
                    );
                    let (mut text, rich_link) = extract_balloon_text_and_link(
                        &payload.app.bundle_id,
                        &payload.text,
                        payload.balloon_part.as_deref(),
                    );
                    if text.is_empty() {
                        text = "Sent from an iMessage app".into();
                    }
                    let mut body = json!({ "v": 1, "kind": "text", "body": { "text": text } });
                    if let Some(rl) = rich_link {
                        body["rich_link"] = rl;
                    }
                    if payload.app.bundle_id != URL_BALLOON_BUNDLE_ID {
                        body["plugin_bundle_id"] = json!(payload.app.bundle_id);
                    }
                    let name = payload.group_name.filter(|n| !n.trim().is_empty());
                    if self.queue_live_wire(guid, route, &meta, name, &body, false) {
                        queued += 1;
                    } else {
                        log::warn!(
                            "dropping inbound balloon: verified={:?} sender_empty={} is_url={}",
                            meta.verified,
                            meta.sender.as_deref().is_none_or(|s| s.trim().is_empty()),
                            payload.app.bundle_id == URL_BALLOON_BUNDLE_ID,
                        );
                    }
                }
                ReceivedEvent::Delivered {
                    uuid,
                    sender,
                    timestamp_ns,
                } => self.push_receipt(uuid, sender, timestamp_ns, DeliveryStatusTag::Delivered),
                ReceivedEvent::Read {
                    uuid,
                    sender,
                    timestamp_ns,
                } => self.push_receipt(uuid, sender, timestamp_ns, DeliveryStatusTag::Read),
                ReceivedEvent::Played {
                    uuid,
                    sender,
                    timestamp_ns,
                } => self.push_receipt(uuid, sender, timestamp_ns, DeliveryStatusTag::Played),
                ReceivedEvent::Saved {
                    uuid,
                    sender,
                    timestamp_ns,
                } => self.push_receipt(uuid, sender, timestamp_ns, DeliveryStatusTag::Saved),
                ReceivedEvent::Typing { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    if meta.verified == Some(true) && !self.is_own_handle(&sender) {
                        let route = self.route(
                            &payload.participants,
                            &sender,
                            payload.group_id.as_deref().unwrap_or(""),
                            None,
                        );
                        self.push_event(BridgeEvent::PeerTyping {
                            chat_id: route.chat_id,
                            sender: normalize_handle(&sender),
                            is_typing: payload.is_typing,
                        });
                    }
                }
                ReceivedEvent::SendConfirm { uuid, status } => {
                    if status != 0 {
                        self.evict_all_live_peers();
                        if let Some(guid) = uuid {
                            let guid = guid.to_ascii_uppercase();
                            self.fail_outbound(
                                &guid,
                                &format!("Apple rejected the message (status {status})"),
                            );
                        }
                    }
                }
                ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    sender,
                    sender_token,
                } => {
                    let now = Instant::now();
                    self.try_evict_live_peer_gated(
                        sender.as_deref(),
                        sender_token.as_deref(),
                        for_uuid.as_deref(),
                        now,
                    );
                    if let Some(ctx) = self.live.as_mut().and_then(|l| l.context.as_mut()) {
                        let plan = ctx.retry_cache.plan(
                            for_uuid.as_deref(),
                            status,
                            error.as_deref(),
                            sender.as_deref(),
                            sender_token.as_deref(),
                        );
                        self.live_side.retries.extend(plan);
                    }
                }
                ReceivedEvent::KeyMismatch { sender, token } => {
                    let now = Instant::now();
                    self.try_evict_live_peer_gated(
                        sender.as_deref(),
                        token.as_deref(),
                        None,
                        now,
                    );
                }
                ReceivedEvent::RegistrationRefreshRequired { .. } => {
                    self.live_side.needs_registration = true;
                }
                ReceivedEvent::DecodeError {
                    command,
                    error,
                    outer_keys: _,
                } => {
                    if matches!(command, 100 | 118 | 190) && is_peer_key_verification_error(&error)
                    {
                        self.evict_all_live_peers();
                    }
                    log::warn!(
                        "inbound command {command} could not be decoded: {}",
                        scrub_secrets(&error)
                    );
                }
                other @ (ReceivedEvent::Rename { .. }
                | ReceivedEvent::Participants { .. }
                | ReceivedEvent::GroupPhoto { .. }) => rest.push(other),
                ReceivedEvent::SmsRelay(SmsRelayEvent::Unknown { command: 160, raw })
                    if is_storage_replay_signal(&raw) => {}
                other @ ReceivedEvent::SmsRelay(_) => rest.push(other),
                ReceivedEvent::FaceTime(ft) => {
                    self.push_facetime_event(
                        crate::facetime_bridge::FaceTimeBridgeEvent::from_imsg(ft),
                    );
                }
                ReceivedEvent::Unknown { command: 160, raw } if is_storage_replay_signal(&raw) => {
                    if self.live_side.storage_replay == StorageReplay::Waiting {
                        self.live_side.storage_replay = StorageReplay::Pending;
                    }
                }
                ReceivedEvent::Unknown { command, raw } => {
                    log::warn!(
                        "dropping unknown inbound courier event: command={command} key_count={}",
                        raw.len(),
                    );
                }
            }
        }
        if !rest.is_empty() {
            let _ = self.ingest_received_events(rest);
        }
        if queued > 0 {
            self.storage_batch_seq = self.storage_batch_seq.saturating_add(1);
            self.push_event(BridgeEvent::StorageBatchComplete {
                batch_id: format!("batch-{}", self.storage_batch_seq),
                highest_token: format!("seq-{}", self.storage_batch_seq),
                message_count: queued,
            });
        }
    }

    fn evict_all_live_peers(&mut self) {
        if let Some(live) = &mut self.live {
            live.cached_targets.clear();
            live.messenger.clear_peer_cache();
            if let Some(ctx) = &mut live.context {
                ctx.peer_targets = Default::default();
                ctx.save_peer_targets();
            }
        }
    }

    // -- deferred work -----------------------------------------------------

    /// Send queued delivery receipts and per-device resends. Call after events
    /// were handed to clients so network lookups never delay the UI.
    pub(crate) fn run_live_followups(&mut self) -> BridgeResult<()> {
        if !self.courier_usable() {
            return Ok(());
        }
        let receipts = std::mem::take(&mut self.live_side.receipts);
        let mut by_sender: Vec<(String, Vec<String>)> = Vec::new();
        for (sender, guid) in receipts {
            match by_sender.iter_mut().find(|(s, _)| *s == sender) {
                Some((_, guids)) => guids.push(guid),
                None => by_sender.push((sender, vec![guid])),
            }
        }
        for (sender, guids) in by_sender {
            let handles = [normalize_handle(&sender)];
            if self.ensure_live_targets(&handles, false).is_err() {
                continue;
            }
            let targets = self.targets_for(&handles, true);
            let Some(live) = self.live.as_mut().filter(|_| !targets.is_empty()) else {
                continue;
            };
            for guid in &guids {
                live.messenger
                    .send_receipt_with_self_sync(101, guid, &targets)?;
            }
        }
        for plan in std::mem::take(&mut self.live_side.retries) {
            let Some(sender) = plan.sender.as_deref().map(normalize_handle) else {
                continue;
            };
            let Some(live) = &mut self.live else { break };
            let Some(ctx) = &mut live.context else { break };
            let signer = IdSigningKey::Rsa {
                key: &ctx.ids_key,
                cert_der: &ctx.ids_cert,
            };
            let res =
                live.messenger
                    .retry_message_for_device(&plan.msg, &sender, &plan.token, &signer);
            ctx.persist_ratchets(&live.messenger)?;
            if let Err(e) = res {
                log::warn!(
                    "resend to one device failed: {}",
                    BridgeError::from(e).code()
                );
            }
        }
        Ok(())
    }

    pub(crate) fn has_live_followups(&self) -> bool {
        !self.live_side.receipts.is_empty() || !self.live_side.retries.is_empty()
    }

    /// A due IDS registration refresh, at most once per persisted exponential backoff cooldown.
    pub(crate) fn take_registration_plan(&mut self) -> Option<RegistrationPlan> {
        if !self.live_side.needs_registration || !self.courier_usable() {
            return None;
        }
        let now_s = now_unix_s();
        let ctx = self.live.as_mut()?.context.as_mut()?;
        if !reregister_allowed(&ctx.reregister_backoff, now_s) {
            return None;
        }
        ctx.reregister_backoff.note_attempt(now_s);
        let _ = ctx.reregister_backoff.save(&ctx.state_dir);
        Some(RegistrationPlan {
            state_dir: ctx.state_dir.clone(),
            handle: self.self_handle.clone(),
        })
    }

    pub(crate) fn finish_registration(&mut self, res: BridgeResult<MultiHandleRegistration>) {
        let now_s = now_unix_s();
        match res {
            Ok(reg) => {
                self.live_side.needs_registration = false;
                let aliases = reg
                    .registered_uris
                    .iter()
                    .map(|u| normalize_handle(u))
                    .collect();
                if let Some(ctx) = self.live.as_mut().and_then(|l| l.context.as_mut()) {
                    ctx.reregister_backoff.note_success(now_s);
                    let _ = ctx.reregister_backoff.save(&ctx.state_dir);
                    ctx.ids_cert = reg.cert_der;
                    let key = std::fs::read(ctx.state_dir.join("ids_key.der"))
                        .map(Zeroizing::new)
                        .ok()
                        .and_then(|der| RsaPrivateKey::from_pkcs1_der(&der).ok());
                    if let Some(key) = key {
                        ctx.ids_key = key;
                    }
                }
                self.set_self_aliases(aliases);
                log::info!("IDS registration refreshed");
            }
            Err(e) => {
                if let Some(ctx) = self.live.as_mut().and_then(|l| l.context.as_mut()) {
                    ctx.reregister_backoff.note_failure(now_s);
                    let _ = ctx.reregister_backoff.save(&ctx.state_dir);
                }
                log::warn!("IDS registration refresh failed: {}", e.code());
                self.push_event(BridgeEvent::SessionLifecycle {
                    state: "re_registration_required".into(),
                    token_rotated: false,
                    re_registration_required: true,
                    detail: e.safe_message(),
                });
            }
        }
    }

    // -- attachments -------------------------------------------------------

    fn live_state_dir(&self) -> Option<PathBuf> {
        self.live
            .as_ref()
            .and_then(|l| l.context.as_ref().map(|c| c.state_dir.clone()))
            .or_else(|| self.live_side.bootstrap.as_ref().map(|b| b.state_dir.clone()))
            .or_else(|| {
                self.state_dir
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
    }

    pub(crate) fn load_persisted_vault_for(&mut self, state_dir: &Path) {
        let now_s = now_unix_s();
        let (loaded, order, pruned) = load_attachment_vault_at(state_dir, now_s);
        let mut merged_any = false;
        for key in order {
            if self.live_side.vault.contains_key(&key) {
                continue;
            }
            if let Some(entry) = loaded.get(&key) {
                while self.live_side.vault.len() >= MAX_VAULTED_ATTACHMENTS {
                    match self.live_side.vault_order.pop_front() {
                        Some(old) => {
                            self.live_side.vault.remove(&old);
                        }
                        None => break,
                    }
                }
                let cloned = VaultedAttachment {
                    att: ZeroizeAttachmentGuard(entry.att.0.clone()),
                    msg_guid: entry.msg_guid.clone(),
                    index: entry.index,
                    inserted_at_unix_s: entry.inserted_at_unix_s,
                    failed_attempts: entry.failed_attempts,
                };
                self.live_side.vault_order.push_back(key.clone());
                self.live_side.vault.insert(key, cloned);
                merged_any = true;
            }
        }
        self.live_side.vault_loaded = true;
        if pruned || (merged_any && self.live_side.vault.len() > MAX_VAULTED_ATTACHMENTS) {
            self.persist_attachment_vault();
        }
    }

    fn persist_attachment_vault(&mut self) {
        self.prune_expired_vault_entries();
        let Some(dir) = self.live_state_dir() else {
            return;
        };
        if let Err(e) = save_attachment_vault_at(
            &dir,
            &self.live_side.vault,
            &self.live_side.vault_order,
            now_unix_s(),
        ) {
            log::warn!(
                "attachment vault persist failed ({}): {}",
                e.code(),
                e.safe_message()
            );
        }
    }

    fn prune_expired_vault_entries(&mut self) -> bool {
        let now_s = now_unix_s();
        let expired: Vec<VaultKey> = self
            .live_side
            .vault
            .iter()
            .filter(|(_, v)| {
                v.failed_attempts >= MAX_VAULT_FETCH_RETRIES
                    || vault_entry_expired(v.inserted_at_unix_s, now_s)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let removed = !expired.is_empty();
        for k in expired {
            self.live_side.vault.remove(&k);
            self.live_side.vault_order.retain(|existing| existing != &k);
        }
        removed
    }

    /// Re-insert a vaulted attachment after a transient download failure so the user
    /// can retry via `fetch_attachment` within the bounded retry count and TTL.
    pub(crate) fn restore_vault_entry(&mut self, key: VaultKey, entry: VaultedAttachment) {
        if entry.failed_attempts >= MAX_VAULT_FETCH_RETRIES
            || vault_entry_expired(entry.inserted_at_unix_s, now_unix_s())
        {
            self.persist_attachment_vault();
            return;
        }
        if self.live_side.vault.contains_key(&key) {
            return;
        }
        while self.live_side.vault.len() >= MAX_VAULTED_ATTACHMENTS {
            match self.live_side.vault_order.pop_front() {
                Some(old) => {
                    self.live_side.vault.remove(&old);
                }
                None => break,
            }
        }
        self.live_side.vault_order.push_back(key.clone());
        self.live_side.vault.insert(key, entry);
        self.persist_attachment_vault();
    }

    /// Queue an attachment announced by an earlier message, imported from Stage 1
    /// `store.json`, or resolvable via CloudKit `attachmentManateeZone` for download.
    /// Decryption keys stay strictly inside this process.
    ///
    /// M-9: V1 vault entries are bound to `(authenticated_sender, msg_guid, index)`.
    pub fn queue_attachment_fetch(
        &mut self,
        msg_guid: &str,
        attachment_guid: &str,
        expected_sender: Option<&str>,
    ) -> BridgeResult<()> {
        if !self.live_side.vault_loaded {
            if let Some(dir) = self.live_state_dir() {
                self.load_persisted_vault_for(&dir);
            }
        }
        let pruned = self.prune_expired_vault_entries();
        if pruned {
            self.persist_attachment_vault();
        }
        let msg_guid_up = msg_guid.trim().to_ascii_uppercase();
        if msg_guid_up.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "attachment msg_guid must not be empty".into(),
            ));
        }
        let part_index = attachment_guid
            .rsplit_once(':')
            .and_then(|(_, idx)| idx.parse::<usize>().ok())
            .unwrap_or(0);
        let norm_expected = expected_sender
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                if self.is_own_handle(s) {
                    normalize_handle(&self.self_handle)
                } else {
                    normalize_handle(s)
                }
            });

        let found_key = if let Some(ref s) = norm_expected {
            let k = VaultKey {
                sender: s.clone(),
                msg_guid: msg_guid_up.clone(),
                index: part_index,
            };
            self.live_side.vault.contains_key(&k).then_some(k)
        } else {
            let mut matches = self
                .live_side
                .vault
                .keys()
                .filter(|k| k.msg_guid == msg_guid_up && k.index == part_index);
            let first = matches.next().cloned();
            if matches.next().is_some() {
                return Err(BridgeError::SecurityViolation(
                    "ambiguous attachment vault entry requires explicit sender".into(),
                ));
            }
            first
        };

        let key = match found_key {
            Some(k) => Some(k),
            None => {
                if let Some(dir) = self.live_state_dir() {
                    if let Some((stage1_sender, vaulted)) =
                        load_stage1_attachment_from_store(&dir, msg_guid, attachment_guid)
                    {
                        let effective_sender = norm_expected.unwrap_or(stage1_sender);
                        let k = VaultKey {
                            sender: effective_sender,
                            msg_guid: msg_guid_up.clone(),
                            index: vaulted.index,
                        };
                        if !self.live_side.vault.contains_key(&k) {
                            while self.live_side.vault.len() >= MAX_VAULTED_ATTACHMENTS {
                                match self.live_side.vault_order.pop_front() {
                                    Some(oldest) => {
                                        self.live_side.vault.remove(&oldest);
                                    }
                                    None => break,
                                }
                            }
                            self.live_side.vault.insert(k.clone(), vaulted);
                            self.live_side.vault_order.push_back(k.clone());
                            self.persist_attachment_vault();
                        }
                        Some(k)
                    } else if has_cloudkit_attachment_credentials(&dir) {
                        let locator = load_cloud_attachment_locator_from_store(
                            &dir,
                            msg_guid,
                            attachment_guid,
                            part_index,
                        )
                        .or_else(|| {
                            load_cloud_attachment_index(&dir).lookup(
                                &msg_guid_up,
                                part_index,
                                attachment_guid,
                            )
                        });
                        let already_queued = self.live_side.fetches.iter().any(|q| {
                            matches!(
                                q,
                                QueuedAttachmentFetch::CloudKit {
                                    msg_guid: qm,
                                    index: qi,
                                    ..
                                } if qm == &msg_guid_up && *qi == part_index
                            )
                        });
                        if !already_queued {
                            self.live_side.fetches.push_back(QueuedAttachmentFetch::CloudKit {
                                msg_guid: msg_guid_up,
                                attachment_guid: attachment_guid.to_owned(),
                                index: part_index,
                                state_dir: dir,
                                locator,
                            });
                        }
                        return Ok(());
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        let key = key.ok_or_else(|| {
            BridgeError::Mmcs("attachment is no longer available for download".into())
        })?;
        let entry = self.live_side.vault.get(&key).ok_or_else(|| {
            BridgeError::Mmcs("attachment is no longer available for download".into())
        })?;
        if entry.att.0.file_size > MAX_FETCH_BYTES {
            return Err(BridgeError::Mmcs("attachment is too large".into()));
        }
        let already_queued = self.live_side.fetches.iter().any(|q| {
            matches!(
                q,
                QueuedAttachmentFetch::V1 { vault_key, .. } if vault_key == &key
            )
        });
        if !already_queued {
            self.live_side.fetches.push_back(QueuedAttachmentFetch::V1 {
                vault_key: key,
                attachment_guid: attachment_guid.to_owned(),
            });
        }
        Ok(())
    }

    /// Test-only helper to enqueue a synthetic slow attachment fetch that sleeps
    /// off-lock in `AttachmentFetch::run` to verify non-blocking pump concurrency.
    #[cfg(test)]
    pub(crate) fn enqueue_test_slow_fetch(
        &mut self,
        msg_guid: &str,
        attachment_guid: &str,
        delay: Duration,
        file_name: &str,
    ) {
        self.live_side
            .fetches
            .push_back(QueuedAttachmentFetch::TestDelay {
                msg_guid: msg_guid.to_owned(),
                attachment_guid: attachment_guid.to_owned(),
                delay,
                file_name: file_name.to_owned(),
            });
    }

    /// Pop the next runnable queued download.
    ///
    /// CloudKit `attachmentManateeZone` downloads run independently over HTTPS and do
    /// NOT require APNs courier auth (`c=151`). V1 MMCS downloads require a usable
    /// courier so `request_attachment_download_auth` can complete.
    pub(crate) fn next_attachment_fetch(&mut self) -> Option<AttachmentFetch> {
        let v1_ready =
            self.courier_usable() && self.live.as_ref().and_then(|l| l.context.as_ref()).is_some();
        let pos = self.live_side.fetches.iter().position(|q| match q {
            QueuedAttachmentFetch::CloudKit { .. } => true,
            QueuedAttachmentFetch::V1 { .. } => v1_ready,
            #[cfg(test)]
            QueuedAttachmentFetch::TestDelay { .. } => true,
        })?;
        let queued = self.live_side.fetches.remove(pos)?;
        match queued {
            QueuedAttachmentFetch::CloudKit {
                msg_guid,
                attachment_guid,
                index,
                state_dir,
                locator,
            } => Some(AttachmentFetch::CloudKit {
                attachment_guid,
                msg_guid,
                index,
                state_dir,
                locator,
            }),
            #[cfg(test)]
            QueuedAttachmentFetch::TestDelay {
                msg_guid,
                attachment_guid,
                delay,
                file_name,
            } => Some(AttachmentFetch::TestDelay {
                attachment_guid,
                msg_guid,
                delay,
                file_name,
            }),
            QueuedAttachmentFetch::V1 {
                vault_key: key,
                attachment_guid: guid,
            } => {
                let entry = self.live_side.vault.remove(&key)?;
                self.live_side.vault_order.retain(|k| k != &key);
                self.persist_attachment_vault();
                let cfg = self.mmcs.config().clone();
                let (state_dir, auth) = {
                    let live = self.live.as_mut()?;
                    let ctx = live.context.as_ref()?;
                    let state_dir = ctx.state_dir.clone();
                    let auth = live
                        .messenger
                        .request_attachment_download_auth(&entry.att.0, &cfg)
                        .map_err(BridgeError::from);
                    (state_dir, auth)
                };
                if auth.is_err() && !self.courier_usable() {
                    self.note_live_disconnect();
                }
                Some(AttachmentFetch::V1 {
                    vault_key: key,
                    attachment_guid: guid,
                    msg_guid: entry.msg_guid,
                    index: entry.index,
                    name: entry.att.0.name.clone(),
                    state_dir,
                    att: entry.att,
                    inserted_at_unix_s: entry.inserted_at_unix_s,
                    failed_attempts: entry.failed_attempts,
                    cfg,
                    auth,
                })
            }
        }
    }
}

fn event_guid(meta: &EventMeta, fallback: Option<&str>) -> String {
    meta.uuid
        .as_deref()
        .or(fallback)
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| random_uuid().1)
}

fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))?;
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    (!host.is_empty() && !host.chars().any(char::is_whitespace)).then_some(host)
}

fn extract_balloon_text_and_link(
    bundle_id: &str,
    raw_text: &str,
    balloon_part: Option<&[u8]>,
) -> (String, Option<Value>) {
    let mut text = visible_text(raw_text);
    if bundle_id != URL_BALLOON_BUNDLE_ID {
        return (text, None);
    }
    let probe = BalloonPayload {
        app: ExtensionApp {
            name: "URL".into(),
            adam_id: None,
            bundle_id: bundle_id.to_owned(),
        },
        text: raw_text.to_owned(),
        xml: None,
        participants: Vec::new(),
        sender_guid: None,
        group_name: None,
        balloon_part: balloon_part.map(<[u8]>::to_vec),
    };
    let preview = parse_url_preview_with_fallback(&probe);
    let url = preview.url.trim();
    let title_opt = preview
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let site_opt = preview
        .site_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let summary_opt = preview
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if text.is_empty() {
        if !url.is_empty() {
            text = url.to_owned();
        } else if let Some(t) = title_opt {
            text = t.to_owned();
        }
    }
    let rich_link = extract_url_host(url).map(|host| {
        let title = title_opt
            .or(site_opt)
            .unwrap_or(host.as_str())
            .to_owned();
        let mut obj = json!({
            "url": url,
            "domain": host,
            "title": title,
            "has_hero_image": preview.image_data.as_ref().is_some_and(|b| !b.is_empty()),
        });
        if let Some(summary) = summary_opt {
            obj["summary"] = json!(summary);
        }
        if let Some(site_name) = site_opt {
            obj["site_name"] = json!(site_name);
        }
        obj
    });
    (text, rich_link)
}

fn messenger_mmcs_config(state_dir: &Path) -> MmcsConfig {
    crate::live_courier::build_mmcs_config(state_dir)
}

fn vault_entry_expired(inserted_at_unix_s: u64, now_s: u64) -> bool {
    inserted_at_unix_s == 0 || now_s.saturating_sub(inserted_at_unix_s) >= VAULT_ENTRY_TTL.as_secs()
}

/// Read a non-symlink regular file into a zeroizing buffer up to `max_bytes`.
fn read_regular_file_capped(path: &Path, max_bytes: u64) -> Option<Zeroizing<Vec<u8>>> {
    use std::fs::OpenOptions;
    use std::io::Read as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    let f = opts.open(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len().min(1024 * 1024) as usize));
    let mut limited = f.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(buf)
}

#[derive(Serialize, Deserialize)]
struct PersistedVaultFile {
    version: u32,
    entries: Vec<PersistedVaultEntry>,
}

#[derive(Serialize, Deserialize)]
struct PersistedVaultEntry {
    key: VaultKey,
    msg_guid: String,
    index: usize,
    inserted_at_unix_s: u64,
    failed_attempts: u8,
    name: String,
    mmcs_url: String,
    mmcs_owner: String,
    signature_hex: String,
    decryption_key_hex: String,
    file_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uti_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    width: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    height: Option<u64>,
    #[serde(default)]
    is_inline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audio_transcription: Option<String>,
}

impl Drop for PersistedVaultEntry {
    fn drop(&mut self) {
        self.decryption_key_hex.zeroize();
    }
}

fn load_attachment_vault_at(
    state_dir: &Path,
    now_s: u64,
) -> (
    HashMap<VaultKey, VaultedAttachment>,
    VecDeque<VaultKey>,
    bool,
) {
    let path = state_dir.join(ATTACHMENT_VAULT_FILENAME);
    let Some(raw) = read_regular_file_capped(&path, MAX_ATTACHMENT_VAULT_FILE_BYTES) else {
        return (HashMap::new(), VecDeque::new(), false);
    };
    let parsed: PersistedVaultFile = match serde_json::from_slice(&raw) {
        Ok(p) => p,
        Err(e) => {
            log::warn!(
                "attachment vault unreadable; starting empty: {}",
                scrub_secrets(&e.to_string())
            );
            return (HashMap::new(), VecDeque::new(), false);
        }
    };
    if parsed.version != ATTACHMENT_VAULT_VERSION {
        return (HashMap::new(), VecDeque::new(), true);
    }

    let mut vault = HashMap::new();
    let mut order = VecDeque::new();
    let mut pruned = false;
    for entry in parsed.entries {
        if entry.failed_attempts >= MAX_VAULT_FETCH_RETRIES
            || vault_entry_expired(entry.inserted_at_unix_s, now_s)
        {
            pruned = true;
            continue;
        }
        let mmcs_url = entry.mmcs_url.trim().to_owned();
        let mmcs_owner = entry.mmcs_owner.trim().to_owned();
        let msg_guid = entry.msg_guid.trim().to_ascii_uppercase();
        if mmcs_url.is_empty() || mmcs_owner.is_empty() || msg_guid.is_empty() {
            pruned = true;
            continue;
        }
        let Ok(signature) = hex::decode(entry.signature_hex.trim()) else {
            pruned = true;
            continue;
        };
        let Ok(key_bytes) = hex::decode(entry.decryption_key_hex.trim()).map(Zeroizing::new) else {
            pruned = true;
            continue;
        };
        if key_bytes.len() != 32 {
            pruned = true;
            continue;
        }
        let mut decryption_key = [0u8; 32];
        decryption_key.copy_from_slice(&key_bytes);

        let key = VaultKey {
            sender: normalize_handle(&entry.key.sender),
            msg_guid: entry.key.msg_guid.trim().to_ascii_uppercase(),
            index: entry.key.index,
        };
        if key.msg_guid.is_empty() || vault.contains_key(&key) {
            pruned = true;
            continue;
        }
        while vault.len() >= MAX_VAULTED_ATTACHMENTS {
            if let Some(old) = order.pop_front() {
                vault.remove(&old);
                pruned = true;
            } else {
                break;
            }
        }
        let xml = AttachmentXml {
            name: entry.name.clone(),
            mmcs_url,
            mmcs_owner,
            signature,
            decryption_key,
            file_size: entry.file_size,
            uti_type: entry.uti_type.clone(),
            mime_type: entry.mime_type.clone(),
            width: entry.width,
            height: entry.height,
            is_inline: entry.is_inline,
            audio_transcription: entry.audio_transcription.clone(),
            iris: None,
            genmoji: None,
            sticker: None,
        };
        let clamped_ts = entry.inserted_at_unix_s.min(now_s);
        order.push_back(key.clone());
        vault.insert(
            key,
            VaultedAttachment {
                att: ZeroizeAttachmentGuard(xml),
                msg_guid,
                index: entry.index,
                inserted_at_unix_s: clamped_ts,
                failed_attempts: entry.failed_attempts,
            },
        );
    }
    (vault, order, pruned)
}

fn save_attachment_vault_at(
    state_dir: &Path,
    vault: &HashMap<VaultKey, VaultedAttachment>,
    order: &VecDeque<VaultKey>,
    now_s: u64,
) -> BridgeResult<()> {
    let mut entries = Vec::with_capacity(vault.len().min(MAX_VAULTED_ATTACHMENTS));
    for key in order {
        if entries.len() >= MAX_VAULTED_ATTACHMENTS {
            break;
        }
        let Some(v) = vault.get(key) else {
            continue;
        };
        if v.failed_attempts >= MAX_VAULT_FETCH_RETRIES
            || vault_entry_expired(v.inserted_at_unix_s, now_s)
        {
            continue;
        }
        entries.push(PersistedVaultEntry {
            key: key.clone(),
            msg_guid: v.msg_guid.clone(),
            index: v.index,
            inserted_at_unix_s: v.inserted_at_unix_s,
            failed_attempts: v.failed_attempts,
            name: v.att.0.name.clone(),
            mmcs_url: v.att.0.mmcs_url.clone(),
            mmcs_owner: v.att.0.mmcs_owner.clone(),
            signature_hex: hex::encode(&v.att.0.signature),
            decryption_key_hex: hex::encode(v.att.0.decryption_key),
            file_size: v.att.0.file_size,
            uti_type: v.att.0.uti_type.clone(),
            mime_type: v.att.0.mime_type.clone(),
            width: v.att.0.width,
            height: v.att.0.height,
            is_inline: v.att.0.is_inline,
            audio_transcription: v.att.0.audio_transcription.clone(),
        });
    }
    let payload = PersistedVaultFile {
        version: ATTACHMENT_VAULT_VERSION,
        entries,
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| BridgeError::Protocol(format!("encode attachment vault: {e}")))?,
    );
    write_atomic_0600(&state_dir.join(ATTACHMENT_VAULT_FILENAME), &bytes)?;
    Ok(())
}

// -- CloudKit attachmentManateeZone locator index & download ---------------

pub(crate) fn has_cloudkit_attachment_credentials(state_dir: &Path) -> bool {
    state_dir.join("pcs_messages3.bin").is_file() && state_dir.join("client.json").is_file()
}

/// Validate a CloudKit attachment zone & record name (fail-closed against path
/// traversal, control characters, whitespace, or unexpected zones).
pub(crate) fn validate_cloud_attachment_locator(
    zone_name: &str,
    record_name: &str,
) -> BridgeResult<()> {
    let z = zone_name.trim();
    if z != ATTACHMENT_MANATEE_ZONE {
        return Err(BridgeError::SecurityViolation(
            "invalid CloudKit attachment zone name".into(),
        ));
    }
    let r = record_name.trim();
    if r.is_empty()
        || r.len() > MAX_CLOUD_RECORD_NAME_BYTES
        || r == "."
        || r == ".."
        || r.contains("..")
        || r.contains('/')
        || r.contains('\\')
        || !r
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(BridgeError::SecurityViolation(
            "invalid CloudKit attachment record name".into(),
        ));
    }
    Ok(())
}

/// Parse a `cloudkit:<zone>:<record_name>` locator string if valid.
pub(crate) fn parse_cloudkit_locator(
    raw_url: &str,
    filename: Option<String>,
    has_asset: bool,
) -> Option<CloudAttachmentLocator> {
    let rest = raw_url.trim().strip_prefix("cloudkit:")?;
    let (zone, record) = rest.split_once(':')?;
    let zone = zone.trim();
    let record = record.trim();
    validate_cloud_attachment_locator(zone, record).ok()?;
    let clean_name = filename
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    Some(CloudAttachmentLocator {
        zone_name: zone.to_owned(),
        record_name: record.to_owned(),
        filename: clean_name,
        has_asset,
    })
}

/// Strip Apple's `at_<part>_` transfer GUID prefix, returning `(Some(part_index), base_guid)`
/// or `(None, trimmed)`.
fn split_at_part_prefix(raw: &str) -> (Option<usize>, &str) {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("AT_").or_else(|| t.strip_prefix("at_")) {
        if let Some((part_str, uuid)) = rest.split_once('_') {
            if let Ok(part) = part_str.parse::<usize>() {
                if !uuid.trim().is_empty() {
                    return (Some(part), uuid.trim());
                }
            }
        }
    }
    (None, t)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CloudAttachmentIndex {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_token_b64: Option<String>,
    #[serde(default)]
    pub entries: BTreeMap<String, CloudAttachmentLocator>,
}

impl CloudAttachmentIndex {
    pub(crate) fn lookup(
        &self,
        msg_guid_up: &str,
        part_index: usize,
        attachment_guid: &str,
    ) -> Option<CloudAttachmentLocator> {
        let mut candidates = Vec::with_capacity(4);
        let ag_up = attachment_guid.trim().to_ascii_uppercase();
        if !ag_up.is_empty() {
            candidates.push(ag_up);
        }
        candidates.push(format!("{msg_guid_up}:{part_index}"));
        candidates.push(format!("AT_{part_index}_{msg_guid_up}"));
        if part_index == 0 {
            candidates.push(msg_guid_up.to_owned());
        }
        let mut best: Option<CloudAttachmentLocator> = None;
        for key in candidates {
            if let Some(loc) = self.entries.get(&key) {
                if validate_cloud_attachment_locator(&loc.zone_name, &loc.record_name).is_err() {
                    continue;
                }
                if loc.has_asset {
                    return Some(loc.clone());
                }
                if best.is_none() {
                    best = Some(loc.clone());
                }
            }
        }
        best
    }

    fn upsert_key(&mut self, key: String, incoming: &CloudAttachmentLocator) {
        if key.is_empty() {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&key) {
            let upgrading = !existing.has_asset && incoming.has_asset;
            if upgrading {
                *existing = incoming.clone();
            } else if existing.has_asset == incoming.has_asset {
                if existing.filename.is_none() && incoming.filename.is_some() {
                    existing.filename = incoming.filename.clone();
                }
                if !incoming.record_name.is_empty() {
                    existing.record_name = incoming.record_name.clone();
                }
            }
            return;
        }
        if self.entries.len() >= MAX_CLOUD_ATTACHMENT_INDEX_ENTRIES {
            if let Some(first_key) = self.entries.keys().next().cloned() {
                self.entries.remove(&first_key);
            }
        }
        self.entries.insert(key, incoming.clone());
    }

    pub(crate) fn index_record(&mut self, rec: &DecryptedRecord) -> Option<CloudAttachmentLocator> {
        if validate_cloud_attachment_locator(ATTACHMENT_MANATEE_ZONE, &rec.record_name).is_err() {
            return None;
        }
        let mut all_fields: Vec<(String, Vec<u8>)> = rec.fields.clone();
        for (fname, val) in &rec.unencrypted_fields {
            match val {
                UnencryptedFieldValue::Bytes(b) => all_fields.push((fname.clone(), b.clone())),
                UnencryptedFieldValue::String(s) => {
                    all_fields.push((fname.clone(), s.as_bytes().to_vec()))
                }
                _ => {}
            }
        }
        let parsed = decode_attachment_record(&rec.record_name, &all_fields).ok()?;
        let has_asset = rec
            .unencrypted_fields
            .iter()
            .any(|(_, v)| matches!(v, UnencryptedFieldValue::Asset));
        let locator = CloudAttachmentLocator {
            zone_name: ATTACHMENT_MANATEE_ZONE.to_owned(),
            record_name: rec.record_name.clone(),
            filename: parsed.filename.or(parsed.transfer_name),
            has_asset,
        };
        let aguid_up = parsed
            .guid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.record_name)
            .to_ascii_uppercase();
        self.upsert_key(aguid_up.clone(), &locator);
        let (part_opt, base_guid) = split_at_part_prefix(&aguid_up);
        let base_up = base_guid.to_ascii_uppercase();
        if let Some(part) = part_opt {
            self.upsert_key(format!("{base_up}:{part}"), &locator);
            if part == 0 {
                self.upsert_key(base_up, &locator);
            }
        }
        Some(locator)
    }
}

pub(crate) fn load_cloud_attachment_index(state_dir: &Path) -> CloudAttachmentIndex {
    let path = state_dir.join(CLOUD_ATTACHMENT_INDEX_FILENAME);
    let Some(raw) = read_regular_file_capped(&path, MAX_CLOUD_ATTACHMENT_INDEX_FILE_BYTES) else {
        return CloudAttachmentIndex {
            version: CLOUD_ATTACHMENT_INDEX_VERSION,
            ..Default::default()
        };
    };
    match serde_json::from_slice::<CloudAttachmentIndex>(&raw) {
        Ok(mut idx) if idx.version == CLOUD_ATTACHMENT_INDEX_VERSION => {
            idx.entries.retain(|_, v| {
                validate_cloud_attachment_locator(&v.zone_name, &v.record_name).is_ok()
            });
            idx
        }
        _ => CloudAttachmentIndex {
            version: CLOUD_ATTACHMENT_INDEX_VERSION,
            ..Default::default()
        },
    }
}

pub(crate) fn save_cloud_attachment_index(
    state_dir: &Path,
    index: &CloudAttachmentIndex,
) -> BridgeResult<()> {
    let bytes = serde_json::to_vec(index)
        .map_err(|e| BridgeError::Protocol(format!("encode cloud attachment index: {e}")))?;
    write_atomic_0600(&state_dir.join(CLOUD_ATTACHMENT_INDEX_FILENAME), &bytes)?;
    Ok(())
}

/// Extract a validated `cloudkit:attachmentManateeZone:<record_name>` locator from
/// `<state_dir>/store.json` (checking both `messages[msg_guid].attachments` and
/// `cloud_attachments`).
pub(crate) fn load_cloud_attachment_locator_from_store(
    state_dir: &Path,
    msg_guid: &str,
    attachment_guid: &str,
    part_index: usize,
) -> Option<CloudAttachmentLocator> {
    let raw = read_regular_file_capped(&state_dir.join("store.json"), MAX_STORE_JSON_BYTES)?;
    let root: Value = serde_json::from_slice(&raw).ok()?;
    let want_msg = msg_guid.trim();
    let want_msg_up = want_msg.to_ascii_uppercase();
    let want_att_up = attachment_guid.trim().to_ascii_uppercase();

    let extract_from_val = |v: &Value| -> Option<CloudAttachmentLocator> {
        let url = v.get("mmcs_url").and_then(Value::as_str)?;
        let fname = v
            .get("filename")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let has_asset = v
            .get("has_cloud_asset")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        parse_cloudkit_locator(url, fname, has_asset)
    };

    let mut fallback: Option<CloudAttachmentLocator> = None;

    // 1. Check `messages[msg_guid].attachments`.
    if let Some(msgs) = root.get("messages").and_then(Value::as_object) {
        if let Some(msg) = msgs.get(want_msg).or_else(|| {
            msgs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(want_msg))
                .map(|(_, v)| v)
        }) {
            if let Some(atts) = msg.get("attachments").and_then(Value::as_array) {
                let candidate = atts
                    .get(part_index)
                    .or_else(|| {
                        atts.iter().find(|a| {
                            a.get("guid").and_then(Value::as_str).is_some_and(|g| {
                                let gu = g.trim().to_ascii_uppercase();
                                gu == want_att_up
                                    || gu == format!("AT_{part_index}_{want_msg_up}")
                                    || (part_index == 0 && gu == want_msg_up)
                            })
                        })
                    });
                if let Some(att_val) = candidate {
                    if let Some(loc) = extract_from_val(att_val) {
                        if loc.has_asset {
                            return Some(loc);
                        }
                        fallback = Some(loc);
                    }
                }
            }
        }
    }

    // 2. Check `cloud_attachments` index in `store.json`.
    if let Some(cloud_atts) = root.get("cloud_attachments").and_then(Value::as_object) {
        let mut keys = Vec::with_capacity(3);
        if !want_att_up.is_empty() {
            keys.push(want_att_up.clone());
        }
        keys.push(format!("AT_{part_index}_{want_msg_up}"));
        if part_index == 0 {
            keys.push(want_msg_up.clone());
        }
        for key in &keys {
            if let Some(v) = cloud_atts.get(key).or_else(|| {
                cloud_atts
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            }) {
                if let Some(loc) = extract_from_val(v) {
                    if loc.has_asset {
                        return Some(loc);
                    }
                    if fallback.is_none() {
                        fallback = Some(loc);
                    }
                }
            }
        }
        // Secondary scan for any `cloud_attachments` entry whose `guid` maps to `(want_msg_up, part_index)`.
        for v in cloud_atts.values() {
            let Some(g) = v.get("guid").and_then(Value::as_str) else {
                continue;
            };
            let (p_opt, base) = split_at_part_prefix(g);
            let matches_msg = base.eq_ignore_ascii_case(&want_msg_up);
            let matches_part = p_opt.unwrap_or(0) == part_index;
            if matches_msg && matches_part {
                if let Some(loc) = extract_from_val(v) {
                    if loc.has_asset {
                        return Some(loc);
                    }
                    if fallback.is_none() {
                        fallback = Some(loc);
                    }
                }
            }
        }
    }

    fallback
}

fn load_store_attachment_sync_token(state_dir: &Path) -> Option<Vec<u8>> {
    let raw = read_regular_file_capped(&state_dir.join("store.json"), MAX_STORE_JSON_BYTES)?;
    let root: Value = serde_json::from_slice(&raw).ok()?;
    let tok_b64 = root
        .get("sync_tokens_b64")
        .and_then(|m| m.get(ATTACHMENT_MANATEE_ZONE))
        .and_then(Value::as_str)?;
    base64::engine::general_purpose::STANDARD
        .decode(tok_b64.trim())
        .ok()
        .filter(|b| !b.is_empty())
}

fn sync_cloud_attachment_index_for_target(
    state_dir: &Path,
    ck: &imsg::CloudKitClient,
    ani: &mut dyn imsg::anisette::AnisetteProvider,
    zone_ctx: &imsg::cloud_records::ZoneDecryptionContext,
    owner: &str,
    msg_guid_up: &str,
    part_index: usize,
    attachment_guid: &str,
) -> BridgeResult<Option<CloudAttachmentLocator>> {
    let mut index = load_cloud_attachment_index(state_dir);
    let mut dirty = false;

    // 1. Bounded incremental sync from persisted index token (or store.json's token).
    let mut token: Option<Vec<u8>> = index
        .sync_token_b64
        .as_deref()
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok())
        .filter(|b| !b.is_empty())
        .or_else(|| load_store_attachment_sync_token(state_dir));

    if token.is_some() {
        for _ in 0..MAX_CLOUD_SYNC_INCREMENTAL_PAGES {
            let page = ck.retrieve_changes_opts(
                ani,
                ATTACHMENT_MANATEE_ZONE,
                owner,
                token.as_deref(),
                500,
                None,
            )?;
            let mut decrypted_page = Vec::with_capacity(page.changes.len());
            let mut page_ok = true;
            for change in &page.changes {
                let Some(rec) = &change.record else { continue };
                match decrypt_record_fields_with_context(rec, zone_ctx) {
                    Ok(dec) => decrypted_page.push(dec),
                    Err(_) => {
                        page_ok = false;
                        break;
                    }
                }
            }
            if !page_ok {
                // Fail closed on cursor advance if any record on the page could not decrypt.
                break;
            }
            for dec in &decrypted_page {
                if index.index_record(dec).is_some() {
                    dirty = true;
                }
            }
            let more_coming = match page.status {
                1 => true,
                3 => false,
                _ => !page.changes.is_empty(),
            };
            let unchanged = page.continuation_token.as_deref() == token.as_deref();
            if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
                index.sync_token_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&t));
                token = Some(t);
                dirty = true;
            } else {
                break;
            }
            if index
                .lookup(msg_guid_up, part_index, attachment_guid)
                .is_some_and(|l| l.has_asset)
            {
                break;
            }
            if !more_coming || unchanged {
                break;
            }
        }
    }

    // 2. If still missing (or asset-less), scan newest pages directly without clobbering
    //    the incremental cursor.
    let found_after_inc = index.lookup(msg_guid_up, part_index, attachment_guid);
    if !found_after_inc.as_ref().is_some_and(|l| l.has_asset) {
        let mut newest_token: Option<Vec<u8>> = None;
        for _ in 0..MAX_CLOUD_SYNC_NEWEST_PAGES {
            let page = ck.retrieve_changes_opts(
                ani,
                ATTACHMENT_MANATEE_ZONE,
                owner,
                newest_token.as_deref(),
                500,
                Some(true),
            )?;
            for change in &page.changes {
                let Some(rec) = &change.record else { continue };
                if let Ok(dec) = decrypt_record_fields_with_context(rec, zone_ctx) {
                    if index.index_record(&dec).is_some() {
                        dirty = true;
                    }
                }
            }
            if index
                .lookup(msg_guid_up, part_index, attachment_guid)
                .is_some_and(|l| l.has_asset)
            {
                break;
            }
            let more_coming = match page.status {
                1 => true,
                3 => false,
                _ => !page.changes.is_empty(),
            };
            let unchanged = page.continuation_token.as_deref() == newest_token.as_deref();
            if let Some(t) = page.continuation_token.filter(|t| !t.is_empty()) {
                newest_token = Some(t);
            } else {
                break;
            }
            if !more_coming || unchanged {
                break;
            }
        }
    }

    if dirty {
        if let Err(e) = save_cloud_attachment_index(state_dir, &index) {
            log::warn!(
                "cloud attachment index persist failed ({}): {}",
                e.code(),
                e.safe_message()
            );
        }
    }

    Ok(index.lookup(msg_guid_up, part_index, attachment_guid))
}

fn run_cloudkit_attachment_download(
    state_dir: &Path,
    msg_guid: &str,
    attachment_guid: &str,
    index: usize,
    initial_locator: Option<CloudAttachmentLocator>,
    fallback_name: Option<&str>,
) -> BridgeResult<String> {
    let pcs_path = state_dir.join("pcs_messages3.bin");
    let pcs_raw = read_regular_file_capped(&pcs_path, 4 * 1024 * 1024)
        .ok_or_else(|| BridgeError::NotConnected("pcs_messages3.bin is missing".into()))?;
    let mut svc_privs = parse_service_private_keys(&pcs_raw)?;

    let (ck, mut ani) = crate::auth::open_cloudkit_messages_client(state_dir)?;
    let owner = ck.owner_id();
    let zone_obj = ck.fetch_zone(&mut *ani, ATTACHMENT_MANATEE_ZONE, &owner)?;
    let zone_ctx = unwrap_zone_context(&zone_obj, ATTACHMENT_MANATEE_ZONE, &svc_privs);
    for k in &mut svc_privs {
        k.zeroize();
    }
    let zone_ctx = zone_ctx?;
    let mut record_keys = zone_ctx.zone_field_keys();

    let msg_guid_up = msg_guid.trim().to_ascii_uppercase();
    // Re-check local index & store.json at execution time so burst backfills reuse
    // the freshly synced index without repeating CloudKit zone walks.
    let mut locator = initial_locator
        .or_else(|| load_cloud_attachment_index(state_dir).lookup(&msg_guid_up, index, attachment_guid))
        .or_else(|| {
            load_cloud_attachment_locator_from_store(state_dir, msg_guid, attachment_guid, index)
        });

    let mut synced = false;
    if locator.is_none() {
        locator = sync_cloud_attachment_index_for_target(
            state_dir,
            &ck,
            &mut *ani,
            &zone_ctx,
            &owner,
            &msg_guid_up,
            index,
            attachment_guid,
        )?;
        synced = true;
    }

    let mut loc = locator.ok_or_else(|| {
        BridgeError::Mmcs("attachment is no longer available for download".into())
    })?;
    validate_cloud_attachment_locator(&loc.zone_name, &loc.record_name)?;

    let agent = mmcs_agent();
    let download_res = download_record_asset_with_keys(
        &agent,
        &ck,
        &mut *ani,
        &record_keys,
        &loc.zone_name,
        &owner,
        &loc.record_name,
        None,
    );

    let data = match download_res {
        Ok((_field, bytes)) => Zeroizing::new(bytes),
        Err(first_err) if !synced => {
            // If cached metadata pointed to a stale metadata-only record, refresh once.
            if let Ok(Some(refreshed)) = sync_cloud_attachment_index_for_target(
                state_dir,
                &ck,
                &mut *ani,
                &zone_ctx,
                &owner,
                &msg_guid_up,
                index,
                attachment_guid,
            ) {
                if refreshed.record_name != loc.record_name {
                    validate_cloud_attachment_locator(&refreshed.zone_name, &refreshed.record_name)?;
                    loc = refreshed;
                    let (_field, bytes) = download_record_asset_with_keys(
                        &agent,
                        &ck,
                        &mut *ani,
                        &record_keys,
                        &loc.zone_name,
                        &owner,
                        &loc.record_name,
                        None,
                    )?;
                    Zeroizing::new(bytes)
                } else {
                    for k in &mut record_keys {
                        k.zeroize();
                    }
                    return Err(BridgeError::from(first_err));
                }
            } else {
                for k in &mut record_keys {
                    k.zeroize();
                }
                return Err(BridgeError::from(first_err));
            }
        }
        Err(e) => {
            for k in &mut record_keys {
                k.zeroize();
            }
            return Err(BridgeError::from(e));
        }
    };

    for k in &mut record_keys {
        k.zeroize();
    }

    if data.len() as u64 > MAX_FETCH_BYTES {
        return Err(BridgeError::Mmcs(
            "downloaded attachment exceeds maximum allowed size".into(),
        ));
    }

    let raw_name = loc
        .filename
        .as_deref()
        .or(fallback_name)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("attachment");
    let safe_name = normalize_inbound_attachment_name(raw_name, &data);
    save_attachment(state_dir, &msg_guid_up, index, &safe_name, &data)
}

/// Recover an undownloaded attachment's MMCS descriptor directly from `<state_dir>/store.json`
/// so historical Stage 1 attachments can be downloaded on demand without exposing keys over IPC.
fn load_stage1_attachment_from_store(
    state_dir: &Path,
    msg_guid: &str,
    attachment_guid: &str,
) -> Option<(String, VaultedAttachment)> {
    let raw = std::fs::read(state_dir.join("store.json")).ok()?;
    let root: Value = serde_json::from_slice(&raw).ok()?;
    let msgs = root.get("messages")?.as_object()?;
    let want_msg = msg_guid.trim();
    let msg = msgs.get(want_msg).or_else(|| {
        msgs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(want_msg))
            .map(|(_, v)| v)
    })?;
    let stage1_sender = msg
        .get("sender")
        .and_then(Value::as_str)
        .map(normalize_handle)
        .unwrap_or_default();
    let atts = msg.get("attachments")?.as_array()?;
    let part_hint = attachment_guid
        .rsplit_once(':')
        .and_then(|(_, idx)| idx.parse::<usize>().ok());
    let (index, att_val) = if let Some(idx) = part_hint.filter(|&i| i < atts.len()) {
        (idx, &atts[idx])
    } else {
        atts.iter().enumerate().find(|(_, a)| {
            a.get("guid")
                .and_then(Value::as_str)
                .is_some_and(|g| g.eq_ignore_ascii_case(attachment_guid))
        })?
    };
    let mmcs_url = att_val.get("mmcs_url")?.as_str()?.trim().to_owned();
    let mmcs_owner = att_val.get("mmcs_owner")?.as_str()?.trim().to_owned();
    let sig_hex = att_val.get("mmcs_signature_hex")?.as_str()?.trim();
    let key_hex = att_val.get("decryption_key_hex")?.as_str()?.trim();
    if mmcs_url.is_empty() || mmcs_owner.is_empty() || sig_hex.is_empty() || key_hex.is_empty() {
        return None;
    }
    let signature = hex::decode(sig_hex).ok()?;
    let key_bytes = Zeroizing::new(hex::decode(key_hex).ok()?);
    if key_bytes.len() != 32 {
        return None;
    }
    let mut decryption_key = [0u8; 32];
    decryption_key.copy_from_slice(&key_bytes);
    let name = att_val
        .get("filename")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("attachment")
        .to_owned();
    let file_size = att_val.get("size").and_then(Value::as_u64).unwrap_or(0);
    let mime_type = att_val
        .get("mime_type")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let uti_type = att_val.get("uti").and_then(Value::as_str).map(str::to_owned);
    let xml = AttachmentXml {
        name,
        mmcs_url,
        mmcs_owner,
        signature,
        decryption_key,
        file_size,
        uti_type,
        mime_type,
        width: None,
        height: None,
        is_inline: false,
        audio_transcription: None,
        iris: None,
        genmoji: None,
        sticker: None,
    };
    Some((
        stage1_sender,
        VaultedAttachment {
            att: ZeroizeAttachmentGuard(xml),
            msg_guid: want_msg.to_ascii_uppercase(),
            index,
            inserted_at_unix_s: now_unix_s(),
            failed_attempts: 0,
        },
    ))
}

/// Pure helper backing [`BridgeSession::targets_for`]: deduplicates by `push_token`,
/// preferring highest E2E capability (`tetra > ngm > pair`) and `participant == self_handle`
/// (`tP == sP`) over secondary `self_aliases`, and only including own sibling devices via
/// `with_self` when `participant` matches `self_handle`.
fn select_targets_for(
    cached_targets: &[DeviceTarget],
    own_token: &[u8],
    self_handle: &str,
    handles: &[String],
    with_self: bool,
) -> Vec<DeviceTarget> {
    let rank = |t: &DeviceTarget| -> (u8, bool) {
        let cap = if t.tetra.is_some() {
            3
        } else if t.ngm.is_some() {
            2
        } else {
            1
        };
        (cap, handles_match(&t.participant, self_handle))
    };
    let mut out: Vec<DeviceTarget> = Vec::new();
    let mut idx_by_token: HashMap<&[u8], usize> = HashMap::new();
    for t in cached_targets {
        if t.push_token.is_empty() || t.push_token.as_slice() == own_token {
            continue;
        }
        let uris = || std::iter::once(&t.participant).chain(&t.linked_uris);
        let matches_requested = uris().any(|u| handles.iter().any(|h| handles_match(u, h)));
        let matches_self_primary = with_self && handles_match(&t.participant, self_handle);
        if !matches_requested && !matches_self_primary {
            continue;
        }
        if let Some(&idx) = idx_by_token.get(t.push_token.as_slice()) {
            if rank(t) > rank(&out[idx]) {
                out[idx] = t.clone();
            }
        } else {
            let idx = out.len();
            idx_by_token.insert(t.push_token.as_slice(), idx);
            out.push(t.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::TransportMode;

    fn session() -> BridgeSession {
        let mut s =
            BridgeSession::new_with_mode("tel:+15550000001", None, TransportMode::LocalLoopback)
                .expect("session");
        s.set_self_aliases(vec!["mailto:me@example.com".into()]);
        s
    }

    fn meta(sender: &str) -> EventMeta {
        EventMeta {
            sender: Some(sender.into()),
            uuid: Some("evt-1".into()),
            timestamp_ns: Some(42),
            verified: Some(true),
        }
    }

    fn incoming(s: &mut BridgeSession) -> Vec<BridgeEvent> {
        s.queued_events
            .drain(..)
            .filter(|e| matches!(e, BridgeEvent::IncomingWire { .. }))
            .collect()
    }

    fn message(sender: &str, participants: &[&str], text: &str) -> ReceivedEvent {
        let mut msg = IMMessage::new_text(
            text,
            participants.iter().map(|p| (*p).to_owned()).collect(),
            sender.into(),
        );
        msg.id = "aaaa-1".into();
        msg.group_id = "11111111-2222-4333-8444-555555555555".into();
        ReceivedEvent::Message {
            msg,
            sender: sender.into(),
            verified: Some(true),
            wants_delivered: true,
            timestamp_ns: Some(7),
            target_uri: None,
        }
    }

    fn storage_signal() -> ReceivedEvent {
        let mut raw = plist::Dictionary::new();
        raw.insert("c".into(), 160.into());
        ReceivedEvent::Unknown { command: 160, raw }
    }

    #[test]
    fn storage_replay_needs_a_signal_and_quiet_poll_and_sends_flush_payload() {
        let mut s = session();
        let slice = Duration::from_millis(40);
        assert!(s.live_side.storage_replay.take_request(slice, 0).is_none());
        s.ingest_live_events(vec![storage_signal(), storage_signal()]);
        assert!(s.has_pending_live_input());
        assert!(s.queued_events.is_empty()); // no synthetic StorageBatchComplete
        let replay = &mut s.live_side.storage_replay;
        assert!(replay.take_request(Duration::ZERO, 0).is_none());
        assert!(replay.take_request(slice, 1).is_none());
        let before_ns = now_unix_ns();
        let request = replay.take_request(slice, 0).unwrap();
        let after_ns = now_unix_ns();
        assert!(request.starts_with(b"bplist00"));
        let dict: plist::Dictionary = plist::from_bytes(&request).unwrap();
        assert_eq!(dict.len(), 2);
        assert_eq!(dict["c"].as_unsigned_integer(), Some(160));
        let sent_e = dict["e"].as_unsigned_integer().expect("e uint timestamp");
        assert!(sent_e >= before_ns && sent_e <= after_ns);

        s.ingest_live_events(vec![storage_signal()]);
        assert!(!s.has_pending_live_input());
        assert!(s.live_side.storage_replay.take_request(slice, 0).is_none());
    }

    #[test]
    fn storage_replay_rejects_peer_fields_and_allows_server_metadata() {
        for (key, value) in [
            ("sP", plist::Value::from("mailto:peer@example.com")),
            ("tP", plist::Value::from("mailto:me@example.com")),
            ("t", plist::Value::Data(vec![1; 32])),
            ("sT", plist::Value::Data(vec![2; 32])),
            ("P", plist::Value::Data(vec![0])),
            ("p", plist::Value::Data(vec![0])),
            ("E", plist::Value::from("pair")),
            ("dtl", plist::Value::Array(vec![])),
            ("mR", plist::Value::from("https://example.invalid")),
            ("ua", plist::Value::from("client")),
            ("sc", plist::Value::from(1)),
            ("c", plist::Value::from(100)),
        ] {
            let mut s = session();
            let mut event = storage_signal();
            if let ReceivedEvent::Unknown { raw, .. } = &mut event {
                raw.insert(key.into(), value);
            }
            s.ingest_live_events(vec![event]);
            assert!(!s.has_pending_live_input(), "accepted {key}");
        }

        // Unknown non-peer server metadata keys are ignored (matching rustpush/beeper).
        let mut s = session();
        let mut event = storage_signal();
        if let ReceivedEvent::Unknown { raw, .. } = &mut event {
            raw.insert("e".into(), 1_700_000_000u64.into());
            raw.insert("s".into(), 0u64.into());
        }
        s.ingest_live_events(vec![event]);
        assert!(s.has_pending_live_input());
    }

    #[test]
    fn storage_replay_does_not_bypass_commit_or_rejected_messages() {
        let msg = || {
            message(
                "tel:+15551230001",
                &["tel:+15551230001", "mailto:me@example.com"],
                "hi",
            )
        };
        let mut s = session();
        s.ingest_live_events(vec![storage_signal(), msg()]);
        assert!(!s.has_pending_live_input());
        assert!(matches!(
            s.queued_events.back(),
            Some(BridgeEvent::StorageBatchComplete {
                message_count: 1,
                ..
            })
        ));

        let mut rejected = msg();
        if let ReceivedEvent::Message { verified, .. } = &mut rejected {
            *verified = Some(false);
        }
        for bad in [
            rejected,
            ReceivedEvent::DecodeError {
                command: 100,
                error: "bad message".into(),
                outer_keys: vec![],
            },
        ] {
            let mut s = session();
            s.ingest_live_events(vec![bad]);
            s.ingest_live_events(vec![storage_signal()]);
            assert!(!s.has_pending_live_input());
            assert!(s.queued_events.is_empty());
        }
    }

    #[test]
    fn storage_replay_requires_a_fresh_signal_after_courier_replacement() {
        let mut s = session();
        s.ingest_live_events(vec![storage_signal()]);
        s.live_side.courier_replaced(1);
        s.ingest_live_events(vec![storage_signal()]); // buffered on the old socket
        assert!(!s.has_pending_live_input());

        s.live_side.courier_replaced(0);
        assert!(!s.has_pending_live_input());
        let mut fresh = storage_signal();
        if let ReceivedEvent::Unknown { raw, .. } = &mut fresh {
            raw.insert("U".into(), plist::Value::Data(vec![1; 16]));
            raw.insert("e".into(), 1.into());
            raw.insert("v".into(), 8.into());
            raw.insert("i".into(), 42.into());
        }
        s.ingest_live_events(vec![fresh]);
        assert!(s.has_pending_live_input());
    }

    #[test]
    fn sms_relay_storage_signal_does_not_degrade_or_block_madrid_replay() {
        let mut sms_raw = plist::Dictionary::new();
        sms_raw.insert("c".into(), 160.into());
        sms_raw.insert("e".into(), 1_700_000_000u64.into());
        let madrid_raw = sms_raw.clone();

        let mut s = session();
        // Stage 2 subscribes to both alloy.sms and madrid, and live connects
        // can receive SMS-relay c=160 (including undocumented server metadata
        // keys) before Madrid's c=160.
        let mut sms_extra = sms_raw.clone();
        sms_extra.insert("k".into(), 1u64.into());
        s.ingest_live_events(vec![ReceivedEvent::SmsRelay(SmsRelayEvent::Unknown {
            command: 160,
            raw: sms_extra,
        })]);
        assert!(
            s.queued_events.is_empty(),
            "valid SMS-relay c=160 must not emit sms_relay_unknown_command or degraded"
        );
        assert!(!s.has_pending_live_input());

        s.ingest_live_events(vec![ReceivedEvent::Unknown {
            command: 160,
            raw: madrid_raw.clone(),
        }]);
        assert!(s.has_pending_live_input());
        assert!(s
            .live_side
            .storage_replay
            .take_request(Duration::from_millis(40), 0)
            .is_some());

        // Malformed SMS-relay c=160 (e.g. peer fields) still fails closed.
        let mut bad_sms = sms_raw.clone();
        bad_sms.insert("sP".into(), "mailto:peer@example.com".into());
        let mut s2 = session();
        s2.ingest_live_events(vec![ReceivedEvent::SmsRelay(SmsRelayEvent::Unknown {
            command: 160,
            raw: bad_sms,
        })]);
        assert!(s2.queued_events.iter().any(|ev| matches!(
            ev,
            BridgeEvent::SessionLifecycle { state, .. } if state == "degraded"
        )));

        // Direct ingest_received_events also accepts valid c=160 signals without
        // withholding StorageBatchComplete on adjacent messages.
        let mut s3 = session();
        let (count, batch_complete) = s3.ingest_received_events(vec![
            message(
                "tel:+15551230001",
                &["tel:+15551230001", "mailto:me@example.com"],
                "hi",
            ),
            ReceivedEvent::SmsRelay(SmsRelayEvent::Unknown {
                command: 160,
                raw: sms_raw,
            }),
            ReceivedEvent::Unknown {
                command: 160,
                raw: madrid_raw,
            },
        ]);
        assert_eq!(count, 1);
        assert!(batch_complete);
        assert!(!s3.queued_events.iter().any(|ev| matches!(
            ev,
            BridgeEvent::SessionLifecycle { state, .. } if state == "degraded"
        )));
    }

    #[test]
    fn one_to_one_messages_use_the_peer_handle_as_chat() {
        let mut s = session();
        s.ingest_live_events(vec![message(
            "tel:+15551230001",
            &["tel:+15551230001", "mailto:me@example.com"],
            "hi",
        )]);
        // L-2: Delivered receipt must stay parked until BlastDoor approves via confirm_delivered_receipt.
        assert!(s.live_side.receipts.is_empty());
        assert_eq!(s.live_side.pending_delivered.len(), 1);
        assert!(s.confirm_delivered_receipt("AAAA-1"));
        assert_eq!(s.live_side.receipts.len(), 1);
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire {
                guid,
                chat_id,
                is_from_me,
                participants,
                wants_delivered,
                ..
            }] => {
                assert_eq!(guid, "AAAA-1");
                assert_eq!(chat_id, "tel:+15551230001");
                assert!(!is_from_me);
                assert_eq!(participants, &["tel:+15551230001".to_owned()]);
                assert!(*wants_delivered);
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn own_messages_from_other_devices_land_in_the_peer_chat() {
        let mut s = session();
        s.ingest_live_events(vec![message(
            "mailto:me@example.com",
            &["tel:+15551230001", "tel:+15550000001"],
            "sent elsewhere",
        )]);
        assert!(s.live_side.receipts.is_empty());
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire {
                chat_id,
                sender,
                is_from_me,
                ..
            }] => {
                assert_eq!(chat_id, "tel:+15551230001");
                assert_eq!(sender, "tel:+15550000001");
                assert!(is_from_me);
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn group_messages_keep_their_group_id() {
        let mut s = session();
        s.ingest_live_events(vec![message(
            "tel:+15551230001",
            &["tel:+15551230001", "tel:+15551230002", "tel:+15550000001"],
            "hello all",
        )]);
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire {
                chat_id,
                participants,
                ..
            }] => {
                assert_eq!(chat_id, "group:11111111-2222-4333-8444-555555555555");
                assert_eq!(participants.len(), 2);
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn uri_shaped_group_ids_are_rejected_and_namespaced() {
        let mut s = session();
        let mut ev = message(
            "tel:+15551230001",
            &["tel:+15551230001", "tel:+15551230002", "tel:+15550000001"],
            "spoofed gid",
        );
        if let ReceivedEvent::Message { msg, .. } = &mut ev {
            msg.group_id = "tel:+15559990000".into();
        }
        s.ingest_live_events(vec![ev]);
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire { chat_id, .. }] => {
                assert!(chat_id.starts_with("group:"));
                assert!(!chat_id.contains("tel:"));
                assert!(is_valid_uuid(strip_group_prefix(chat_id)));
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn unverified_events_never_reach_clients() {
        let mut s = session();
        let mut m = meta("tel:+15551230001");
        m.verified = None;
        let route = s.route(&[], "tel:+15551230001", "", None);
        assert!(!s.queue_live_wire("G".into(), route, &m, None, &json!({"v": 1}), false));
        assert!(incoming(&mut s).is_empty());
    }

    #[test]
    fn attachments_are_announced_without_urls_or_keys() {
        let mut s = session();
        let mut ev = message("tel:+15551230001", &["tel:+15551230001"], "\u{fffc}");
        if let ReceivedEvent::Message { msg, .. } = &mut ev {
            msg.attachments.push(AttachmentXml {
                name: "../IMG 1.HEIC".into(),
                mmcs_url: "https://secret.example/x".into(),
                mmcs_owner: "owner".into(),
                signature: vec![1; 21],
                decryption_key: [7; 32],
                file_size: 99,
                uti_type: Some("public.heic".into()),
                mime_type: None,
                width: Some(40),
                height: Some(30),
                is_inline: false,
                audio_transcription: None,
                iris: None,
                genmoji: None,
                sticker: None,
            });
        }
        s.ingest_live_events(vec![ev]);
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire { payload_json, .. }] => {
                assert!(!payload_json.contains("secret.example"));
                assert!(!payload_json.contains("owner"));
                let v: Value = serde_json::from_str(payload_json).expect("json");
                assert_eq!(v["attachments"][0]["guid"], "AAAA-1:0");
                assert_eq!(v["attachments"][0]["kind"], "photo");
                assert_eq!(v["attachments"][0]["filename"], "IMG 1.HEIC");
                assert_eq!(v["attachments"][0]["width_px"], 40);
            }
            other => panic!("unexpected events: {other:?}"),
        }
        // M-9: wrong sender cannot fetch another sender's vaulted attachment.
        assert!(s
            .queue_attachment_fetch("AAAA-1", "AAAA-1:0", Some("tel:+15559999999"))
            .is_err());
        s.queue_attachment_fetch("AAAA-1", "AAAA-1:0", Some("tel:+15551230001"))
            .expect("queued");
        assert!(s
            .queue_attachment_fetch("AAAA-1", "AAAA-1:9", Some("tel:+15551230001"))
            .is_err());
    }

    #[test]
    fn attachment_vault_is_immutable_and_bound_to_sender() {
        let mut s = session();
        let make_att = |url: &str, name: &str| AttachmentXml {
            name: name.into(),
            mmcs_url: url.into(),
            mmcs_owner: "owner".into(),
            signature: vec![1; 21],
            decryption_key: [7; 32],
            file_size: 42,
            uti_type: Some("public.jpeg".into()),
            mime_type: None,
            width: None,
            height: None,
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        };
        let mut ev1 = message("tel:+15551230001", &["tel:+15551230001"], "\u{fffc}");
        if let ReceivedEvent::Message { msg, .. } = &mut ev1 {
            msg.attachments.push(make_att("https://good.example/1", "good.jpg"));
        }
        let mut ev2 = message("tel:+15551230001", &["tel:+15551230001"], "\u{fffc}");
        if let ReceivedEvent::Message { msg, .. } = &mut ev2 {
            msg.attachments.push(make_att("https://evil.example/2", "evil.jpg"));
        }
        let mut ev3 = message("tel:+15559998888", &["tel:+15559998888"], "\u{fffc}");
        if let ReceivedEvent::Message { msg, .. } = &mut ev3 {
            msg.attachments.push(make_att("https://attacker.example/3", "atk.jpg"));
        }
        s.ingest_live_events(vec![ev1, ev2, ev3]);

        // Original sender's vault entry must remain immutable (not overwritten by ev2).
        let k1 = VaultKey {
            sender: "tel:+15551230001".into(),
            msg_guid: "AAAA-1".into(),
            index: 0,
        };
        assert_eq!(s.live_side.vault.get(&k1).unwrap().att.0.mmcs_url, "https://good.example/1");
        // Ambiguous fetch without sender fails closed when two senders share a msg_guid.
        assert!(s.queue_attachment_fetch("AAAA-1", "AAAA-1:0", None).is_err());
        // Explicit sender succeeds and targets only that sender's entry.
        s.queue_attachment_fetch("AAAA-1", "AAAA-1:0", Some("tel:+15551230001"))
            .expect("explicit sender allowed");
    }

    #[test]
    fn route_caps_participants_at_64_and_preserves_sender() {
        let s = session();
        let mut many: Vec<String> = (0..150)
            .map(|i| format!("tel:+1555000{:04}", i + 10))
            .collect();
        // Put the authenticated sender at the very end so capping would drop it if naive.
        many.push("tel:+15559991111".into());
        let route = s.route(&many, "tel:+15559991111", "11111111-2222-4333-8444-555555555555", None);
        assert_eq!(route.others.len(), MAX_PARTICIPANTS);
        assert_eq!(route.others[0], "tel:+15559991111");
    }

    #[test]
    fn own_handle_rejects_cross_country_suffix_spoof() {
        let s = session();
        assert!(s.is_own_handle("tel:+15550000001"));
        assert!(s.is_own_handle("mailto:ME@example.com"));
        // Same 10-digit suffix with a different country code must NOT be treated as own handle.
        assert!(!s.is_own_handle("tel:+445550000001"));
    }

    #[test]
    fn random_uuid_v4_is_valid_and_unpredictable() {
        let a = random_uuid_v4();
        let b = random_uuid_v4();
        assert!(is_valid_uuid(&a));
        assert!(is_valid_uuid(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn unsolicited_error_does_not_evict_peer_cache() {
        let mut s = session();
        let now = Instant::now();
        // Without a matching recent outbound send, try_evict_live_peer_gated must be a no-op.
        s.try_evict_live_peer_gated(Some("tel:+15551230001"), Some(&[1; 32]), Some("UNRELATED"), now);
        assert!(s.live_side.peer_evict_cooldowns.is_empty());
    }

    #[test]
    fn audio_messages_emit_audio_metadata_and_vault_attachment() {
        let mut s = session();
        let mut ev = message("tel:+15551230001", &["tel:+15551230001"], "\u{fffc}");
        if let ReceivedEvent::Message { msg, .. } = &mut ev {
            msg.is_audio_message = true;
            let mut att = AttachmentXml::audio_message(
                "https://mmcs.example/a".into(),
                "owner".into(),
                vec![1; 21],
                [5; 32],
                2048,
            );
            att.audio_transcription = Some("Hey there".into());
            msg.attachments.push(att);
        }
        s.ingest_live_events(vec![ev]);
        match &incoming(&mut s)[..] {
            [BridgeEvent::IncomingWire { payload_json, .. }] => {
                let v: Value = serde_json::from_str(payload_json).expect("json");
                assert_eq!(v["attachments"][0]["kind"], "audio");
                assert_eq!(v["attachments"][0]["filename"], "Audio Message.caf");
                assert_eq!(v["audio"]["mime_type"], "audio/x-caf");
                assert_eq!(v["audio"]["codec"], "opus");
                assert_eq!(v["audio"]["expire_after_play_s"], 120);
                assert_eq!(v["audio"]["transcript"], "Hey there");
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn validate_and_read_audio_file_enforces_ext_and_size() {
        use crate::live_courier::tests::TempDir;
        let d = TempDir::new("audio-val");
        let bad_ext = d.0.join("note.txt");
        std::fs::write(&bad_ext, b"abc").expect("write");
        assert!(validate_and_read_audio_file(&bad_ext.to_string_lossy()).is_err());

        let empty_caf = d.0.join("empty.caf");
        std::fs::write(&empty_caf, b"").expect("write");
        assert!(validate_and_read_audio_file(&empty_caf.to_string_lossy()).is_err());

        let ok_caf = d.0.join("voice.caf");
        std::fs::write(&ok_caf, b"caff1234").expect("write");
        let (bytes, ext, name) =
            validate_and_read_audio_file(&ok_caf.to_string_lossy()).expect("valid caf");
        assert_eq!(ext, "caf");
        assert_eq!(name, "voice.caf");
        assert_eq!(bytes, b"caff1234");
    }

    #[test]
    fn receipts_from_own_devices_only_report_reads() {
        let mut s = session();
        let own = || Some("mailto:me@example.com".to_owned());
        s.push_receipt(
            Some("m-1".into()),
            own(),
            None,
            DeliveryStatusTag::Delivered,
        );
        assert!(s.queued_events.is_empty());
        s.push_receipt(Some("m-1".into()), own(), None, DeliveryStatusTag::Read);
        assert!(matches!(
            s.queued_events.front(),
            Some(BridgeEvent::DeliveryUpdated { guid, chat_id, .. })
                if guid == "M-1" && chat_id == "tel:+15550000001"
        ));
    }

    #[test]
    fn recipients_are_normalised_and_exclude_this_account() {
        let s = session();
        assert_eq!(
            s.live_recipients(
                "group-id",
                &[
                    "(555) 123-0001".into(),
                    "tel:+15551230001".into(),
                    "me@example.com".into(),
                    "not a handle".into(),
                ],
            ),
            vec!["tel:+15551230001".to_owned()]
        );
        assert_eq!(
            s.live_recipients("mailto:a@b.co", &[]),
            vec!["mailto:a@b.co".to_owned()]
        );
        assert!(s.live_recipients("group-id", &[]).is_empty());
        assert_eq!(
            s.live_recipients("mailto:me@example.com", &[]),
            vec!["tel:+15550000001".to_owned()]
        );
    }

    #[test]
    fn derived_group_ids_ignore_order_and_case() {
        let a = derived_group_id(&["tel:+1".into(), "mailto:A@b.co".into()]);
        let b = derived_group_id(&["mailto:a@b.co".into(), "tel:+1".into()]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 36);
    }

    /// Shutdown must save ratchets and unlink the socket while the lock is held:
    /// the next process loads the state as soon as it gets `session.lock`.
    #[test]
    fn shutdown_saves_ratchets_before_releasing_the_session_lock() {
        use crate::live_courier::{tests::TempDir, PersistedMessengerState};
        use crate::worker::{BridgeWorker, ServerOptions, ShutdownSignal, WorkerMode};

        let d = TempDir::new("shutdown");
        let sock = d.0.join("run").join("bridge.sock");
        let state_file = d.0.join("messenger_state.json");
        let mut s =
            BridgeSession::new_with_mode("tel:+15550000001", None, TransportMode::LiveRequired)
                .expect("session");
        s.configure_live(
            &d.0,
            LiveIdentity {
                self_handle: "tel:+15550000001".into(),
                self_aliases: Vec::new(),
            },
            SessionLock::acquire(&d.0).expect("lock"),
        );
        let stop = ShutdownSignal::manual().expect("signal");
        let mut worker = BridgeWorker::new(s, WorkerMode::Full);
        std::thread::scope(|scope| {
            let (opts_stop, server_sock) = (stop.clone(), sock.clone());
            let server = scope.spawn(move || {
                worker.session_mut().live_side.unsaved_test_state = Some(PersistedMessengerState {
                    tetra_sessions: "{\"advanced\":1}".into(),
                    ec_counters: "{}".into(),
                    ec_recv_windows: "{}".into(),
                });
                worker.serve(
                    &server_sock,
                    ServerOptions {
                        persistent: true,
                        proactive_push: true,
                        shutdown: Some(opts_stop),
                        ..ServerOptions::default()
                    },
                )
            });
            while !sock.exists() {
                assert!(!server.is_finished(), "server exited early");
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(!state_file.exists());
            SessionLock::acquire(&d.0).expect_err("lock is held while serving");
            stop.trigger();
            let _next = loop {
                match SessionLock::acquire(&d.0) {
                    Ok(lock) => break lock,
                    Err(_) => std::hint::spin_loop(),
                }
            };
            let saved = PersistedMessengerState::load(&d.0)
                .expect("readable")
                .expect("saved before the lock was released");
            assert_eq!(saved.tetra_sessions, "{\"advanced\":1}");
            assert!(!sock.exists(), "socket removed before the lock is released");
            server.join().expect("join").expect("clean shutdown");
        });
    }

    #[test]
    fn targets_for_prefers_self_handle_over_alias_and_skips_alias_only_self() {
        use imsg::messages::{IdsMessageIdentity, PeerCapabilities};
        use imsg::ngm::NgmIdentity;

        let s = session();
        let recips = s.live_recipients("tel:+15550200002", &[]);
        assert_eq!(recips, vec!["tel:+15550200002".to_owned()]);
        let parts = s.live_participants(&recips);
        assert_eq!(
            parts,
            vec!["tel:+15550200002".to_owned(), "tel:+15550000001".to_owned()],
            "inner bplist p must contain both recipient and primary self_handle"
        );

        let own_tok = vec![0x01; 32];
        let iphone_tok = vec![0x11; 32];
        let ipad_alias_only_tok = vec![0x22; 32];
        let peer_tok = vec![0x33; 32];

        let mk = |uri: &str, tok: Vec<u8>, st: u8| {
            let id = IdsMessageIdentity::generate().unwrap();
            let ngm = NgmIdentity::generate().unwrap();
            let pub_k = ngm.device_public_compact();
            let bundle = imsg::tetra::bundle_for(&ngm, &pub_k).unwrap();
            DeviceTarget {
                participant: uri.into(),
                push_token: tok,
                session_token: vec![st; 16],
                identity: id.public_identity(),
                ngm: None,
                tetra: Some(bundle),
                capabilities: PeerCapabilities::default(),
                linked_uris: vec![],
            }
        };

        // Alphabetical plist order: mailto: alias appears BEFORE tel: primary self_handle.
        let cached = vec![
            mk("mailto:me@example.com", iphone_tok.clone(), 0xA0),
            mk("mailto:me@example.com", ipad_alias_only_tok.clone(), 0xA2),
            mk("tel:+15550000001", own_tok.clone(), 0x01),
            mk("tel:+15550000001", iphone_tok.clone(), 0xA1),
            mk("tel:+15550200002", peer_tok.clone(), 0xB1),
        ];

        let selected = select_targets_for(
            &cached,
            &own_tok,
            "tel:+15550000001",
            &["tel:+15550200002".into()],
            true,
        );
        assert_eq!(
            selected.len(),
            2,
            "must select peer + primary self_handle iPhone, excluding own_tok and alias-only iPad"
        );
        let iphone = selected
            .iter()
            .find(|t| t.push_token == iphone_tok)
            .expect("iPhone self-sync target");
        assert_eq!(iphone.participant, "tel:+15550000001");
        assert_eq!(iphone.session_token, vec![0xA1; 16]);
        assert!(
            selected.iter().all(|t| t.push_token != ipad_alias_only_tok),
            "alias-only sibling must not receive mismatched sP != tP self-sync"
        );
    }

    #[test]
    fn audio_uti_classification_and_outbound_mime_mapping_cover_all_formats() {
        for uti in [
            "com.apple.coreaudio-format",
            "public.mpeg-4-audio",
            "public.audio",
            "public.mp3",
            "org.3gpp.adaptive-multi-rate-audio",
            "com.apple.m4a-audio",
            "public.aac-audio",
            "com.microsoft.waveform-audio",
        ] {
            let att = AttachmentXml {
                name: "unknown.bin".into(),
                mmcs_url: String::new(),
                mmcs_owner: String::new(),
                signature: Vec::new(),
                decryption_key: [0u8; 32],
                file_size: 100,
                uti_type: Some(uti.into()),
                mime_type: None,
                width: None,
                height: None,
                is_inline: false,
                audio_transcription: None,
                iris: None,
                genmoji: None,
                sticker: None,
            };
            assert_eq!(attachment_kind(&att), "audio", "UTI {uti} must classify as audio");
        }

        let expected = [
            ("caf", "Audio Message.caf", "audio/x-caf", "com.apple.coreaudio-format"),
            ("m4a", "Audio Message.m4a", "audio/mp4", "public.mpeg-4-audio"),
            ("opus", "Audio Message.opus", "audio/ogg", "org.xiph.opus"),
            ("ogg", "Audio Message.ogg", "audio/ogg", "org.xiph.ogg"),
            ("mp3", "Audio Message.mp3", "audio/mpeg", "public.mp3"),
            ("wav", "Audio Message.wav", "audio/wav", "com.microsoft.waveform-audio"),
            ("aac", "Audio Message.aac", "audio/aac", "public.aac-audio"),
            ("amr", "Audio Message.amr", "audio/amr", "org.3gpp.adaptive-multi-rate-audio"),
        ];
        for (ext, name, mime, uti) in expected {
            assert_eq!(audio_mime_and_uti_for_ext(ext), (name, mime, uti));
        }
    }

    #[test]
    fn vault_entry_preserved_on_transient_failure_and_bounded_by_retries_and_ttl() {
        let mut s = session();
        let d = crate::live_courier::tests::TempDir::new("vault-retry");
        let key = VaultKey {
            sender: "tel:+15551230001".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
        };
        let make_att = || {
            ZeroizeAttachmentGuard(AttachmentXml {
                name: "Audio Message.caf".into(),
                mmcs_url: "https://mmcs.example/1".into(),
                mmcs_owner: "owner".into(),
                signature: vec![1, 2, 3],
                decryption_key: [7u8; 32],
                file_size: 128,
                uti_type: Some("com.apple.coreaudio-format".into()),
                mime_type: Some("audio/x-caf".into()),
                width: None,
                height: None,
                is_inline: false,
                audio_transcription: None,
                iris: None,
                genmoji: None,
                sticker: None,
            })
        };

        // Simulate transient c=151 auth failure on attempt 1 -> vault entry is returned for restore.
        let fetch1 = AttachmentFetch::V1 {
            vault_key: key.clone(),
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at_unix_s: now_unix_s(),
            failed_attempts: 0,
            cfg: MmcsConfig::default(),
            auth: Err(BridgeError::Mmcs("transient c=151 timeout".into())),
        };
        let (ev1, retry1) = fetch1.run();
        assert!(matches!(ev1, BridgeEvent::AttachmentDownloaded { ok: false, .. }));
        let (rk1, entry1) = retry1.expect("transient failure must return retry entry");
        assert_eq!(entry1.failed_attempts, 1);

        // Restoring into vault allows clicking Tap to Download again.
        s.restore_vault_entry(rk1, entry1);
        assert!(s.queue_attachment_fetch("AUD-RETRY-1", "AUD-RETRY-1:0", Some("tel:+15551230001")).is_ok());

        // Reaching MAX_VAULT_FETCH_RETRIES drops the entry permanently.
        let fetch_last = AttachmentFetch::V1 {
            vault_key: key.clone(),
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at_unix_s: now_unix_s(),
            failed_attempts: MAX_VAULT_FETCH_RETRIES - 1,
            cfg: MmcsConfig::default(),
            auth: Err(BridgeError::Mmcs("still failing".into())),
        };
        let (_ev_last, retry_last) = fetch_last.run();
        assert!(retry_last.is_none(), "entry must expire after MAX_VAULT_FETCH_RETRIES");

        // Expired TTL entry is never restored.
        let fetch_expired = AttachmentFetch::V1 {
            vault_key: key,
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at_unix_s: now_unix_s().saturating_sub(VAULT_ENTRY_TTL.as_secs() + 1),
            failed_attempts: 0,
            cfg: MmcsConfig::default(),
            auth: Err(BridgeError::Mmcs("expired".into())),
        };
        let (_ev_exp, retry_exp) = fetch_expired.run();
        assert!(retry_exp.is_none(), "expired vault entry must not be re-inserted");
    }

    #[test]
    fn attachment_vault_persists_0600_roundtrips_and_prunes_ttl_and_max_retries() {
        use std::os::unix::fs::PermissionsExt as _;

        let d = crate::live_courier::tests::TempDir::new("vault-persist");
        let vault_path = d.0.join(ATTACHMENT_VAULT_FILENAME);

        let make_xml = |name: &str, url: &str, key_byte: u8| AttachmentXml {
            name: name.into(),
            mmcs_url: url.into(),
            mmcs_owner: "owner-1".into(),
            signature: vec![0xaa, 0xbb, key_byte],
            decryption_key: [key_byte; 32],
            file_size: 4096,
            uti_type: Some("public.movie".into()),
            mime_type: Some("video/quicktime".into()),
            width: Some(1920),
            height: Some(1080),
            is_inline: false,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: None,
        };

        // 1. Vault an attachment and confirm atomic 0600 persistence.
        let mut s1 =
            BridgeSession::new_with_mode("tel:+15550000001", Some(d.0.to_string_lossy().into_owned()), TransportMode::LocalLoopback)
                .expect("session 1");
        s1.vault_attachment(
            "tel:+15551230001",
            "VID-PERSIST-1",
            0,
            make_xml("IMG_1001.MOV", "https://mmcs.icloud.com/v1", 0x11),
        );
        assert!(vault_path.is_file(), "attachment_vault.json must be persisted");
        let mode = std::fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "attachment_vault.json must be mode 0600");

        // 2. Simulate daemon restart into a fresh BridgeSession -> vault loads from disk.
        let mut s2 =
            BridgeSession::new_with_mode("tel:+15550000001", Some(d.0.to_string_lossy().into_owned()), TransportMode::LocalLoopback)
                .expect("session 2");
        s2.load_persisted_vault_for(&d.0);
        let k1 = VaultKey {
            sender: "tel:+15551230001".into(),
            msg_guid: "VID-PERSIST-1".into(),
            index: 0,
        };
        let loaded = s2.live_side.vault.get(&k1).expect("persisted entry restored");
        assert_eq!(loaded.att.0.name, "IMG_1001.MOV");
        assert_eq!(loaded.att.0.mmcs_url, "https://mmcs.icloud.com/v1");
        assert_eq!(loaded.att.0.decryption_key, [0x11u8; 32]);
        assert_eq!(loaded.att.0.width, Some(1920));
        assert_eq!(loaded.att.0.height, Some(1080));
        assert!(
            s2.queue_attachment_fetch("VID-PERSIST-1", "VID-PERSIST-1:0", Some("tel:+15551230001"))
                .is_ok()
        );

        // 3. Inject an expired TTL entry and a max-retried entry directly on disk; verify both are pruned on load.
        let now_s = now_unix_s();
        let file_payload = PersistedVaultFile {
            version: ATTACHMENT_VAULT_VERSION,
            entries: vec![
                PersistedVaultEntry {
                    key: k1.clone(),
                    msg_guid: "VID-PERSIST-1".into(),
                    index: 0,
                    inserted_at_unix_s: now_s.saturating_sub(60),
                    failed_attempts: 2,
                    name: "fresh.mov".into(),
                    mmcs_url: "https://mmcs.icloud.com/fresh".into(),
                    mmcs_owner: "owner".into(),
                    signature_hex: hex::encode([1u8, 2, 3]),
                    decryption_key_hex: hex::encode([0x22u8; 32]),
                    file_size: 100,
                    uti_type: None,
                    mime_type: Some("video/quicktime".into()),
                    width: None,
                    height: None,
                    is_inline: false,
                    audio_transcription: None,
                },
                PersistedVaultEntry {
                    key: VaultKey {
                        sender: "tel:+15551230001".into(),
                        msg_guid: "VID-EXPIRED-1".into(),
                        index: 0,
                    },
                    msg_guid: "VID-EXPIRED-1".into(),
                    index: 0,
                    inserted_at_unix_s: now_s.saturating_sub(VAULT_ENTRY_TTL.as_secs() + 10),
                    failed_attempts: 0,
                    name: "expired.mov".into(),
                    mmcs_url: "https://mmcs.icloud.com/expired".into(),
                    mmcs_owner: "owner".into(),
                    signature_hex: hex::encode([4u8, 5, 6]),
                    decryption_key_hex: hex::encode([0x33u8; 32]),
                    file_size: 100,
                    uti_type: None,
                    mime_type: None,
                    width: None,
                    height: None,
                    is_inline: false,
                    audio_transcription: None,
                },
                PersistedVaultEntry {
                    key: VaultKey {
                        sender: "tel:+15551230001".into(),
                        msg_guid: "VID-MAXRETRY-1".into(),
                        index: 0,
                    },
                    msg_guid: "VID-MAXRETRY-1".into(),
                    index: 0,
                    inserted_at_unix_s: now_s.saturating_sub(30),
                    failed_attempts: MAX_VAULT_FETCH_RETRIES,
                    name: "maxretry.mov".into(),
                    mmcs_url: "https://mmcs.icloud.com/maxretry".into(),
                    mmcs_owner: "owner".into(),
                    signature_hex: hex::encode([7u8, 8, 9]),
                    decryption_key_hex: hex::encode([0x44u8; 32]),
                    file_size: 100,
                    uti_type: None,
                    mime_type: None,
                    width: None,
                    height: None,
                    is_inline: false,
                    audio_transcription: None,
                },
            ],
        };
        let bytes = serde_json::to_vec(&file_payload).unwrap();
        write_atomic_0600(&vault_path, &bytes).unwrap();

        let mut s3 =
            BridgeSession::new_with_mode("tel:+15550000001", Some(d.0.to_string_lossy().into_owned()), TransportMode::LocalLoopback)
                .expect("session 3");
        s3.load_persisted_vault_for(&d.0);
        assert_eq!(s3.live_side.vault.len(), 1, "expired and max-retry entries must be pruned on load");
        assert!(s3.live_side.vault.contains_key(&k1));
        assert_eq!(s3.live_side.vault.get(&k1).unwrap().failed_attempts, 2);

        // Reloading raw file confirms pruned entries were purged from disk too.
        let disk_after: PersistedVaultFile =
            serde_json::from_slice(&std::fs::read(&vault_path).unwrap()).unwrap();
        assert_eq!(disk_after.entries.len(), 1);
        assert_eq!(disk_after.entries[0].msg_guid, "VID-PERSIST-1");
    }

    #[test]
    fn store_json_cloudkit_locator_extraction_and_courier_free_cloudkit_queueing() {
        let d = crate::live_courier::tests::TempDir::new("store-ck-locator");
        let store_json = json!({
            "schema_version": 1,
            "conversations": {},
            "messages": {
                "MSG-CK-1": {
                    "guid": "MSG-CK-1",
                    "chat_id": "tel:+15551230001",
                    "sender": "tel:+15551230001",
                    "attachments": [
                        {
                            "guid": "at_0_MSG-CK-1",
                            "filename": "IMG_2026.MOV",
                            "mmcs_url": "cloudkit:attachmentManateeZone:REC-MSG-ATT-1",
                            "has_cloud_asset": true
                        }
                    ]
                },
                "MSG-CK-2": {
                    "guid": "MSG-CK-2",
                    "chat_id": "tel:+15551230001",
                    "sender": "tel:+15551230001",
                    "attachments": [
                        {
                            "guid": "at_0_MSG-CK-2",
                            "filename": "clip.mov",
                            "mmcs_url": "cloudkit:attachmentManateeZone:REC-OLD-EMPTY",
                            "has_cloud_asset": false
                        }
                    ]
                }
            },
            "cloud_attachments": {
                "AT_0_MSG-CK-2": {
                    "guid": "at_0_MSG-CK-2",
                    "filename": "clip_upgraded.mov",
                    "mmcs_url": "cloudkit:attachmentManateeZone:REC-NEW-ASSET-2",
                    "has_cloud_asset": true
                },
                "AT_1_MSG-CK-3": {
                    "guid": "at_1_MSG-CK-3",
                    "filename": "part1.heic",
                    "mmcs_url": "cloudkit:attachmentManateeZone:REC-PART1-3",
                    "has_cloud_asset": true
                }
            }
        });
        std::fs::write(
            d.0.join("store.json"),
            serde_json::to_vec(&store_json).unwrap(),
        )
        .unwrap();

        // 1. Direct extraction from `messages[].attachments`.
        let loc1 = load_cloud_attachment_locator_from_store(&d.0, "msg-ck-1", "MSG-CK-1:0", 0)
            .expect("locator from messages[].attachments");
        assert_eq!(loc1.zone_name, ATTACHMENT_MANATEE_ZONE);
        assert_eq!(loc1.record_name, "REC-MSG-ATT-1");
        assert_eq!(loc1.filename.as_deref(), Some("IMG_2026.MOV"));
        assert!(loc1.has_asset);

        // 2. Upgrades metadata-only message entry via `cloud_attachments` with `has_cloud_asset: true`.
        let loc2 = load_cloud_attachment_locator_from_store(&d.0, "MSG-CK-2", "MSG-CK-2:0", 0)
            .expect("locator upgraded from cloud_attachments");
        assert_eq!(loc2.record_name, "REC-NEW-ASSET-2");
        assert_eq!(loc2.filename.as_deref(), Some("clip_upgraded.mov"));
        assert!(loc2.has_asset);

        // 3. Multi-part attachment lookup purely from `cloud_attachments`.
        let loc3 = load_cloud_attachment_locator_from_store(&d.0, "MSG-CK-3", "MSG-CK-3:1", 1)
            .expect("part 1 locator from cloud_attachments");
        assert_eq!(loc3.record_name, "REC-PART1-3");
        assert_eq!(loc3.filename.as_deref(), Some("part1.heic"));

        // 4. Without `pcs_messages3.bin` + `client.json`, queue_attachment_fetch fails cleanly.
        let mut s = BridgeSession::new_with_mode(
            "tel:+15550000001",
            Some(d.0.to_string_lossy().into_owned()),
            TransportMode::LocalLoopback,
        )
        .expect("session");
        assert!(s
            .queue_attachment_fetch("MSG-CK-1", "MSG-CK-1:0", None)
            .is_err());

        // 5. With `pcs_messages3.bin` + `client.json` present, queues CloudKit fetch AND
        //    `next_attachment_fetch` pops it WITHOUT requiring APNs courier auth (`!courier_usable()`).
        std::fs::write(d.0.join("pcs_messages3.bin"), b"dummy-pcs").unwrap();
        std::fs::write(d.0.join("client.json"), b"{}").unwrap();
        assert!(!s.courier_usable());
        assert!(s
            .queue_attachment_fetch("MSG-CK-1", "MSG-CK-1:0", None)
            .is_ok());
        let popped = s
            .next_attachment_fetch()
            .expect("CloudKit fetch must pop even without usable APNs courier");
        match popped {
            AttachmentFetch::CloudKit {
                msg_guid,
                attachment_guid,
                index,
                locator,
                ..
            } => {
                assert_eq!(msg_guid, "MSG-CK-1");
                assert_eq!(attachment_guid, "MSG-CK-1:0");
                assert_eq!(index, 0);
                let loc = locator.expect("resolved locator from store.json");
                assert_eq!(loc.record_name, "REC-MSG-ATT-1");
            }
            AttachmentFetch::V1 { .. } | AttachmentFetch::TestDelay { .. } => {
                panic!("expected CloudKit fetch variant")
            }
        }
    }

    #[test]
    fn cloud_attachment_index_lookup_persistence_and_locator_validation() {
        use std::os::unix::fs::PermissionsExt as _;

        // 1. Validate strict locator checks against malformed zones & path traversal.
        assert!(validate_cloud_attachment_locator("attachmentManateeZone", "a1234-BC_56.78:9").is_ok());
        for (zone, rec) in [
            ("messageManateeZone", "REC-1"),
            ("", "REC-1"),
            ("../attachmentManateeZone", "REC-1"),
            ("attachmentManateeZone", ""),
            ("attachmentManateeZone", "."),
            ("attachmentManateeZone", ".."),
            ("attachmentManateeZone", "../etc/passwd"),
            ("attachmentManateeZone", "dir/rec"),
            ("attachmentManateeZone", "dir\\rec"),
            ("attachmentManateeZone", "rec with space"),
            ("attachmentManateeZone", "rec\nnewline"),
        ] {
            assert!(
                validate_cloud_attachment_locator(zone, rec).is_err(),
                "must reject zone={zone:?} rec={rec:?}"
            );
            assert!(
                parse_cloudkit_locator(&format!("cloudkit:{zone}:{rec}"), None, true).is_none()
            );
        }
        let oversized = "A".repeat(MAX_CLOUD_RECORD_NAME_BYTES + 1);
        assert!(validate_cloud_attachment_locator("attachmentManateeZone", &oversized).is_err());

        // 2. Index a decoded CloudKit `attachmentManateeZone` record, persist 0600, reload, and verify lookup.
        let d = crate::live_courier::tests::TempDir::new("ck-index");
        let mut dict = plist::Dictionary::new();
        dict.insert("aguid".into(), plist::Value::String("at_0_E8A30000-1111-2222-3333-444455556666".into()));
        dict.insert("fn".into(), plist::Value::String("night_video.MOV".into()));
        let mut cm_bytes = Vec::new();
        plist::to_writer_binary(&mut cm_bytes, &plist::Value::Dictionary(dict)).unwrap();

        let rec_no_asset = DecryptedRecord {
            record_name: "REC-META-ONLY".into(),
            record_type: "attachment".into(),
            fields: vec![("cm".into(), cm_bytes.clone())],
            unencrypted_fields: vec![],
        };
        let rec_with_asset = DecryptedRecord {
            record_name: "REC-FULL-ASSET".into(),
            record_type: "attachment".into(),
            fields: vec![("cm".into(), cm_bytes)],
            unencrypted_fields: vec![("lqa".into(), UnencryptedFieldValue::Asset)],
        };

        let mut idx = CloudAttachmentIndex {
            version: CLOUD_ATTACHMENT_INDEX_VERSION,
            sync_token_b64: Some(base64::engine::general_purpose::STANDARD.encode(b"tok-1")),
            entries: BTreeMap::new(),
        };
        idx.index_record(&rec_no_asset).expect("indexed meta-only");
        assert_eq!(
            idx.lookup("E8A30000-1111-2222-3333-444455556666", 0, "E8A30000-1111-2222-3333-444455556666:0")
                .unwrap()
                .record_name,
            "REC-META-ONLY"
        );
        // Upgrade monotonically when asset appears, and refuse downgrade back to meta-only.
        idx.index_record(&rec_with_asset).expect("upgraded with asset");
        idx.index_record(&rec_no_asset).expect("downgrade ignored");

        save_cloud_attachment_index(&d.0, &idx).unwrap();
        let idx_path = d.0.join(CLOUD_ATTACHMENT_INDEX_FILENAME);
        let mode = std::fs::metadata(&idx_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "cloud_attachment_index.json must be mode 0600");

        let reloaded = load_cloud_attachment_index(&d.0);
        let hit = reloaded
            .lookup(
                "E8A30000-1111-2222-3333-444455556666",
                0,
                "E8A30000-1111-2222-3333-444455556666:0",
            )
            .expect("reloaded lookup hit");
        assert_eq!(hit.record_name, "REC-FULL-ASSET");
        assert_eq!(hit.filename.as_deref(), Some("night_video.MOV"));
        assert!(hit.has_asset);

        // 3. Running AttachmentFetch::CloudKit when pcs_messages3.bin is missing fails cleanly.
        let fetch = AttachmentFetch::CloudKit {
            attachment_guid: "E8A30000-1111-2222-3333-444455556666:0".into(),
            msg_guid: "E8A30000-1111-2222-3333-444455556666".into(),
            index: 0,
            state_dir: d.0.clone(),
            locator: Some(hit),
        };
        let (ev, retry) = fetch.run();
        assert!(retry.is_none());
        assert!(matches!(
            ev,
            BridgeEvent::AttachmentDownloaded { ok: false, ref file_name, .. } if file_name.is_empty()
        ));
    }

    #[test]
    fn iphone_rich_text_subject_only_and_url_balloon_never_drop() {
        use imsg::message_ops::{build_url_preview, RichTextRun, UrlPreviewPayload};

        let mut s = BridgeSession::new_local_loopback("tel:+15550000001", None).unwrap();
        s.set_self_aliases(vec!["mailto:alt@example.com".into()]);

        // 1. iPhone self-sync rich-text-only c=100 (empty `t`, populated `rich_text`) from secondary alias.
        let msg_rich = IMMessage {
            id: "11111111-1111-4111-8111-111111111111".into(),
            text: "\u{fffc}".into(),
            participants: vec![
                "tel:+15550000001".into(),
                "mailto:alt@example.com".into(),
                "tel:+15550002222".into(),
            ],
            sender: "mailto:alt@example.com".into(),
            rich_text: vec![RichTextRun {
                text: "Formatted from iPhone".into(),
                bold: true,
                ..Default::default()
            }],
            ..Default::default()
        };

        // 2. Subject-only c=100 message.
        let msg_subj = IMMessage {
            id: "22222222-2222-4222-8222-222222222222".into(),
            text: String::new(),
            subject: Some("Quick heads-up".into()),
            participants: vec!["tel:+15550000001".into(), "tel:+15550002222".into()],
            sender: "tel:+15550000001".into(),
            ..Default::default()
        };

        // 3. URLBalloonProvider balloon with empty `text` and group `gid` in `sender_guid`.
        let group_uuid = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
        let built_url_raw = build_url_preview(&UrlPreviewPayload {
            url: "https://example.org/post".into(),
            original_url: None,
            title: Some("Example Post".into()),
            summary: Some("Short summary".into()),
            site_name: Some("Example".into()),
            image_data: None,
            participants: vec![
                "tel:+15550000001".into(),
                "tel:+15550002222".into(),
                "tel:+15550003333".into(),
            ],
            group_id: Some(group_uuid.into()),
            group_name: Some("Weekend".into()),
        })
        .unwrap();
        let built_url_plist = if built_url_raw.starts_with(&[0x1f, 0x8b]) {
            imsg::messages::gzip_decompress(&built_url_raw).unwrap()
        } else {
            built_url_raw
        };
        let built_dict = plist::from_bytes::<plist::Value>(&built_url_plist)
            .unwrap()
            .into_dictionary()
            .unwrap();
        let bp_bytes = built_dict
            .get("bp")
            .and_then(plist::Value::as_data)
            .unwrap()
            .to_vec();
        // Simulate an iPhone balloon where `t` is only U+FFFC while URL lives in `bp`.
        let balloon = BalloonPayload {
            app: ExtensionApp {
                name: "URL".into(),
                adam_id: None,
                bundle_id: URL_BALLOON_BUNDLE_ID.into(),
            },
            text: "\u{fffc}".into(),
            xml: None,
            participants: vec![
                "tel:+15550000001".into(),
                "tel:+15550002222".into(),
                "tel:+15550003333".into(),
            ],
            sender_guid: Some(group_uuid.into()),
            group_name: Some("Weekend".into()),
            balloon_part: Some(bp_bytes),
        };

        // 4. Group reaction with `sender_guid = Some(group_uuid)` and `meta.uuid = None`.
        let reaction = imsg::message_ops::ReactionPayload {
            reaction: Reaction::Heart,
            enable: true,
            target_guid: "11111111-1111-4111-8111-111111111111".into(),
            target_part: Some(0),
            target_text: "Formatted from iPhone".into(),
            participants: vec![
                "tel:+15550000001".into(),
                "tel:+15550002222".into(),
                "tel:+15550003333".into(),
            ],
            sender_guid: Some(group_uuid.into()),
            after_guid: None,
            group_name: None,
            sticker_attachment: None,
        };

        s.ingest_live_events(vec![
            ReceivedEvent::Message {
                msg: msg_rich,
                sender: "mailto:alt@example.com".into(),
                verified: Some(true),
                wants_delivered: true,
                timestamp_ns: Some(1_000),
                target_uri: Some("tel:+15550000001".into()),
            },
            ReceivedEvent::Message {
                msg: msg_subj,
                sender: "tel:+15550000001".into(),
                verified: Some(true),
                wants_delivered: false,
                timestamp_ns: Some(2_000),
                target_uri: Some("tel:+15550000001".into()),
            },
            ReceivedEvent::Balloon {
                payload: balloon,
                meta: EventMeta {
                    sender: Some("tel:+15550000001".into()),
                    uuid: None,
                    timestamp_ns: Some(3_000),
                    verified: Some(true),
                },
            },
            ReceivedEvent::Reaction {
                payload: reaction,
                meta: EventMeta {
                    sender: Some("tel:+15550000001".into()),
                    uuid: None,
                    timestamp_ns: Some(4_000),
                    verified: Some(true),
                },
            },
        ]);

        let wires: Vec<_> = s
            .take_queued_events()
            .into_iter()
            .filter_map(|ev| match ev {
                BridgeEvent::IncomingWire {
                    guid,
                    chat_id,
                    sender,
                    is_from_me,
                    payload_json,
                    ..
                } => Some((guid, chat_id, sender, is_from_me, payload_json)),
                _ => None,
            })
            .collect();
        assert_eq!(wires.len(), 4, "all 4 iPhone events must be queued");

        // 1. Rich-text self-copy from secondary alias routes 1:1 to remote peer as from_me.
        assert_eq!(wires[0].0, "11111111-1111-4111-8111-111111111111");
        assert_eq!(wires[0].1, "tel:+15550002222");
        assert_eq!(wires[0].2, "tel:+15550000001");
        assert!(wires[0].3);
        let p0: Value = serde_json::from_str(&wires[0].4).unwrap();
        assert_eq!(p0["body"]["text"], "Formatted from iPhone");

        // 2. Subject-only message preserved.
        assert_eq!(wires[1].0, "22222222-2222-4222-8222-222222222222");
        let p1: Value = serde_json::from_str(&wires[1].4).unwrap();
        assert_eq!(p1["subject"], "Quick heads-up");

        // 3. Balloon uses group UUID for chat_id, never reuses group UUID as event guid,
        // and extracts URL + rich_link metadata from `bp`.
        assert_ne!(wires[2].0, group_uuid);
        assert_eq!(wires[2].1, format!("group:{group_uuid}"));
        assert!(wires[2].3);
        let p2: Value = serde_json::from_str(&wires[2].4).unwrap();
        assert_eq!(p2["body"]["text"], "https://example.org/post");
        assert_eq!(p2["rich_link"]["url"], "https://example.org/post");
        assert_eq!(p2["rich_link"]["domain"], "example.org");
        assert_eq!(p2["rich_link"]["title"], "Example Post");

        // 4. Reaction routes into the real group UUID and gets its own distinct event GUID.
        assert_ne!(wires[3].0, group_uuid);
        assert_eq!(wires[3].1, format!("group:{group_uuid}"));
        assert!(wires[3].3);
    }

    #[test]
    fn sms_relay_outgoing_and_incoming_route_correctly_without_self_spoof() {
        use imsg::sms_reg::{SmsRelayContentPart, SmsRelayEvent};

        let mut s = BridgeSession::new_local_loopback("tel:+15550000001", None).unwrap();
        s.set_self_aliases(vec!["mailto:alt@example.com".into()]);

        // 1. Outgoing 1:1 SMS carbon copy from iPhone (c=143).
        let out_sms = IncomingSmsMessage {
            guid: "SMS-OUT-1".into(),
            sender: "+15550000001".into(),
            receiver: Some("+15550009999".into()),
            participants: vec!["+15550009999".into()],
            text: "Sent as green bubble".into(),
            subject: None,
            parts: vec![],
            is_mms: false,
            timestamp_ns: Some(10_000),
            service: "SMS".into(),
            verified: Some(true),
        };
        // 2. Outgoing group MMS (c=144) with media part and empty text.
        let out_mms = IncomingSmsMessage {
            guid: "MMS-OUT-2".into(),
            sender: "+15550000001".into(),
            receiver: Some("+15550009999".into()),
            participants: vec!["+15550009999".into(), "+15550008888".into()],
            text: String::new(),
            subject: None,
            parts: vec![SmsRelayContentPart {
                mime_type: "image/jpeg".into(),
                filename: Some("pic.jpg".into()),
                data: vec![1, 2, 3],
            }],
            is_mms: true,
            timestamp_ns: Some(20_000),
            service: "MMS".into(),
            verified: Some(true),
        };
        // 3. Incoming SMS (c=140) where sender == own handle (iPhone carbon copy on c=140).
        let in_self_sms = IncomingSmsMessage {
            guid: "SMS-SELF-3".into(),
            sender: "+15550000001".into(),
            receiver: Some("+15550007777".into()),
            participants: vec!["+15550007777".into()],
            text: "Echoed via c=140".into(),
            subject: None,
            parts: vec![],
            is_mms: false,
            timestamp_ns: Some(30_000),
            service: "SMS".into(),
            verified: Some(true),
        };
        // 4. Incoming SMS from alphanumeric carrier ID.
        let in_alpha_sms = IncomingSmsMessage {
            guid: "SMS-ALPHA-4".into(),
            sender: "BankAlert".into(),
            receiver: Some("+15550000001".into()),
            participants: vec![],
            text: "Code 123456".into(),
            subject: None,
            parts: vec![],
            is_mms: false,
            timestamp_ns: Some(40_000),
            service: "SMS".into(),
            verified: Some(true),
        };

        s.ingest_live_events(vec![
            ReceivedEvent::SmsRelay(SmsRelayEvent::OutgoingMessage(out_sms)),
            ReceivedEvent::SmsRelay(SmsRelayEvent::OutgoingMessage(out_mms)),
            ReceivedEvent::SmsRelay(SmsRelayEvent::IncomingMessage(in_self_sms)),
            ReceivedEvent::SmsRelay(SmsRelayEvent::IncomingMessage(in_alpha_sms)),
        ]);

        let wires: Vec<_> = s
            .take_queued_events()
            .into_iter()
            .filter_map(|ev| match ev {
                BridgeEvent::IncomingWire {
                    guid,
                    chat_id,
                    sender,
                    is_from_me,
                    service,
                    timestamp_ns,
                    payload_json,
                    participants,
                    ..
                } => Some((
                    guid,
                    chat_id,
                    sender,
                    is_from_me,
                    service,
                    timestamp_ns,
                    payload_json,
                    participants,
                )),
                _ => None,
            })
            .collect();
        assert_eq!(wires.len(), 4);

        assert_eq!(wires[0].0, "SMS-OUT-1");
        assert_eq!(wires[0].1, "tel:+15550009999");
        assert_eq!(wires[0].2, "tel:+15550000001");
        assert!(wires[0].3);
        assert_eq!(wires[0].4, ServiceKind::Sms);
        assert_eq!(wires[0].5, 10_000);

        assert_eq!(wires[1].0, "MMS-OUT-2");
        assert!(wires[1].1.starts_with("group:"));
        assert!(wires[1].3);
        assert_eq!(wires[1].7.len(), 2);
        let mms_p: Value = serde_json::from_str(&wires[1].6).unwrap();
        assert_eq!(mms_p["body"]["text"], "[MMS attachment]");

        assert_eq!(wires[2].0, "SMS-SELF-3");
        assert_eq!(wires[2].1, "tel:+15550007777");
        assert!(wires[2].3, "c=140 with own sender must mark is_from_me=true");

        assert_eq!(wires[3].0, "SMS-ALPHA-4");
        assert_eq!(wires[3].1, "BankAlert");
        assert_eq!(wires[3].2, "BankAlert");
        assert!(!wires[3].3);
    }
}
