//! APNs/IDS session lifecycle controller and unified cryptographic subsystem
//! coordinator for `enclave-crypto-bridge`.
//!
//! `BridgeSession` owns all audited cryptographic state machines strictly inside
//! Rust:
//! - Optional live `imsg::messages::Messenger` + `imsg::apns::CourierLifecycle`
//! - `WiredSenderKeyEngine` (`imsg::sender_key` O(1) group Sender Keys)
//! - `WiredStatusKit` (`imsg::statuskit` Focus "Notifications Silenced" / "Notify Anyway")
//! - `WiredKeyTransparency` (`imsg::kt` Contact Key Verification)
//! - `WiredSmsRelay` (`imsg::sms_reg` authenticated `alloy.sms` forwarding)
//! - `WiredCloudKitBridge` (bidirectional 6-zone PCS CloudKit MiC)
//! - `WiredMmcsVault` (MMCS v1/v2 upload/download + multi-gen PCS + refresh recovery)

use crate::auth::{
    clear_live_account_files, read_live_status_from_disk, AuthStatusSnapshot, LiveAuthJob,
    LiveAuthOutcome, LoopbackAuthState, PendingTwoFa,
};
use crate::cloudkit_bridge::{MiCZone, ScheduledMessageCloudRecord, WiredCloudKitBridge};
use crate::ecosystem::{PreparedSmsRelaySend, WiredKeyTransparency, WiredSmsRelay, WiredStatusKit};
use crate::error::{scrub_secrets, BridgeError, BridgeResult};
use crate::live_courier::{
    handles_match, is_handle_uri, is_placeholder_handle, normalize_handle, LiveContext,
    LiveIdentity, SessionLock,
};
use crate::mmcs_bridge::{MmcsRefreshTokenSummary, WiredMmcsVault};
use crate::protocol::{
    BridgeEvent, DeliveryStatusTag, EncryptionTier, PeerReachability, ReactionWireTag, ServiceKind,
    StickerDescriptor,
};
use crate::sender_key_wire::{
    SenderKeyDistributionSummary, WiredSenderKeyEngine, DEFAULT_SENDER_KEY_MAX_AGE_SECS,
};
use crate::sync_commands::{
    build_send_later_immessage, build_sticker_tapback_payload, dispatch_sync_command,
    encode_audio_saved_receipt, encode_delete_sync, encode_mark_unread_sync, encode_nickname_sync,
    encode_peer_sync, encode_played_receipt, encode_read_sync, encode_send_later_control,
    encode_spam_report, encode_storage_flush_ack, filter_self_sync_targets, DecodedSyncCommand,
    DeleteSyncPayload, MarkUnreadSyncPayload, NicknameSyncAction, NicknameSyncPayload,
    PeerSyncPayload, ReadSyncPayload, SendLaterControlOp, SpamReportPayload, SpamReportReason,
    CMD_PLAYED_RECEIPT, CMD_REPORT_SPAM, CMD_SYNC_DELETE, CMD_SYNC_NICKNAME,
    CMD_SYNC_PEER_MESSAGE, CMD_SYNC_READ_STATE,
};
use imsg::apns::CourierLifecycle;
use imsg::message_ops::{
    build_edit, build_reaction, build_unsend, AttachmentXml, EditPayload, Reaction,
    ReactionPayload, UnsendPayload,
};
use imsg::messages::{
    finish_attachment_download, parse_uuid_bytes, random_uuid, BValue, DeviceTarget, IMMessage,
    IdsPublicIdentity, Messenger, MmcsDownloadAuth, PeerCapabilities, ReceivedEvent, TOPIC_MADRID,
};
use imsg::mmcs_upload::{parse_image_dimensions, MmcsConfig};
use imsg::sms_reg::{SmsRelayContentPart, SmsRelayDevice, SmsRelayEnableResponse, SmsRelayEvent};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

#[path = "session_live.rs"]
pub(crate) mod live;
use live::LiveSide;

/// Maximum own-account aliases retained per session.
const MAX_SELF_ALIASES: usize = 64;

/// RAII guard guaranteeing `AttachmentXml.decryption_key` is zeroized on every
/// return path (including early `?` errors and unwinds).
pub(crate) struct ZeroizeAttachmentGuard(pub(crate) AttachmentXml);

impl Drop for ZeroizeAttachmentGuard {
    fn drop(&mut self) {
        self.0.decryption_key.zeroize();
    }
}

/// RAII guard guaranteeing sticker tapback `decryption_key` is zeroized on drop.
struct ZeroizeReactionGuard(ReactionPayload);

impl Drop for ZeroizeReactionGuard {
    fn drop(&mut self) {
        if let Some(ref mut att) = self.0.sticker_attachment {
            att.decryption_key.zeroize();
        }
    }
}

/// Unlocked HTTP download parameters for [`PreparedMmcsDownload::LiveHttp`].
pub(crate) struct PreparedMmcsHttpDownload {
    attachment: ZeroizeAttachmentGuard,
    mmcs_cfg: MmcsConfig,
    auth: MmcsDownloadAuth,
    expected_size: Option<u64>,
}

/// Prepared MMCS download plan allowing the worker to execute blocking HTTPS
/// downloads completely outside `BridgeSession`'s mutex.
pub(crate) enum PreparedMmcsDownload {
    Ready(Zeroizing<Vec<u8>>),
    LiveHttp(Box<PreparedMmcsHttpDownload>),
}

/// Sleep/wake jump threshold (ms) triggering proactive APNs liveness reconnect.
pub const SLEEP_WAKE_JUMP_THRESHOLD_MS: u64 = 5_000;

/// Maximum queued events buffered in memory before oldest non-critical events are dropped.
pub const MAX_QUEUED_EVENTS: usize = 4_096;

/// Bounded capacity for per-session tracking maps/sets.
const MAX_SESSION_MAP_ENTRIES: usize = 4_096;

/// Maximum outbound attachment file size (100 MiB, matching MMCS fetch limit).
pub(crate) const MAX_ATTACHMENT_UPLOAD_BYTES: u64 = 100 * 1024 * 1024;

/// Validate and read an outbound attachment file without following a symlink
/// on the target path or traversing `..` components.
pub(crate) fn read_validated_attachment_file(raw_path: &str) -> BridgeResult<(String, Vec<u8>)> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(BridgeError::InvalidFieldValue(
            "attachment file_path must be non-empty and contain no NUL bytes".into(),
        ));
    }
    let path = Path::new(trimmed);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(BridgeError::SecurityViolation(
            "attachment file_path must not contain parent-directory traversal".into(),
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            BridgeError::InvalidFieldValue("attachment file_path must name a file".into())
        })?;
    let safe_name = crate::live_courier::sanitize_filename(file_name);

    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{open, Mode, OFlags};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                BridgeError::SecurityViolation(
                    "attachment file_path must not be a symbolic link".into(),
                )
            } else {
                BridgeError::Io(
                    std::io::Error::from_raw_os_error(e.raw_os_error()).to_string(),
                )
            }
        })?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let mut file = {
        let sm = std::fs::symlink_metadata(path)?;
        if sm.file_type().is_symlink() {
            return Err(BridgeError::SecurityViolation(
                "attachment file_path must not be a symbolic link".into(),
            ));
        }
        std::fs::File::open(path)?
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(BridgeError::SecurityViolation(
            "attachment file_path must refer to a regular file".into(),
        ));
    }
    if meta.len() == 0 {
        return Err(BridgeError::InvalidFieldValue(
            "attachment file is empty".into(),
        ));
    }
    if meta.len() > MAX_ATTACHMENT_UPLOAD_BYTES {
        return Err(BridgeError::InvalidFieldValue(format!(
            "attachment exceeds maximum size of {} MiB",
            MAX_ATTACHMENT_UPLOAD_BYTES / (1024 * 1024)
        )));
    }
    let mut data = Vec::with_capacity(meta.len().min(4 * 1024 * 1024) as usize);
    use std::io::Read as _;
    file.by_ref()
        .take(MAX_ATTACHMENT_UPLOAD_BYTES + 1)
        .read_to_end(&mut data)?;
    if data.is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "attachment file is empty".into(),
        ));
    }
    if data.len() as u64 > MAX_ATTACHMENT_UPLOAD_BYTES {
        return Err(BridgeError::InvalidFieldValue(format!(
            "attachment exceeds maximum size of {} MiB",
            MAX_ATTACHMENT_UPLOAD_BYTES / (1024 * 1024)
        )));
    }
    Ok((safe_name, data))
}

/// Infer `(mime_type, uti_type, attachment_kind)` from filename extension and magic bytes.
pub(crate) fn guess_attachment_mime_and_uti(
    filename: &str,
    data: &[u8],
) -> (&'static str, &'static str, &'static str) {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => return ("image/png", "public.png", "photo"),
        "jpg" | "jpeg" => return ("image/jpeg", "public.jpeg", "photo"),
        "gif" => return ("image/gif", "com.compuserve.gif", "photo"),
        "webp" => return ("image/webp", "org.webmproject.webp", "photo"),
        "heic" => return ("image/heic", "public.heic", "photo"),
        "heif" => return ("image/heif", "public.heif", "photo"),
        "tif" | "tiff" => return ("image/tiff", "public.tiff", "photo"),
        "mp4" | "m4v" => return ("video/mp4", "public.mpeg-4", "video"),
        "mov" => return ("video/quicktime", "com.apple.quicktime-movie", "video"),
        "m4a" => return ("audio/mp4", "public.mpeg-4-audio", "audio"),
        "caf" => return ("audio/x-caf", "com.apple.coreaudio-format", "audio"),
        "mp3" => return ("audio/mpeg", "public.mp3", "audio"),
        "wav" => return ("audio/wav", "com.microsoft.waveform-audio", "audio"),
        "pdf" => return ("application/pdf", "com.adobe.pdf", "document"),
        "txt" | "md" | "log" => return ("text/plain", "public.plain-text", "document"),
        "json" => return ("application/json", "public.json", "document"),
        "zip" => return ("application/zip", "public.zip-archive", "document"),
        _ => {}
    }
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        ("image/png", "public.png", "photo")
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        ("image/jpeg", "public.jpeg", "photo")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        ("image/gif", "com.compuserve.gif", "photo")
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        ("image/webp", "org.webmproject.webp", "photo")
    } else if data.starts_with(b"%PDF-") {
        ("application/pdf", "com.adobe.pdf", "document")
    } else {
        ("application/octet-stream", "public.data", "document")
    }
}

/// Transport execution mode controlling whether live APNs/IDS transport is mandatory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Fail closed on outbound transport operations whenever no live APNs/IDS
    /// `Messenger` is attached (production default).
    LiveRequired,
    /// Explicit local-loopback mode for deterministic offline/unit/CLI tests.
    LocalLoopback,
}

fn insert_bounded_map<V>(
    map: &mut HashMap<String, V>,
    order: &mut VecDeque<String>,
    key: String,
    value: V,
) {
    if !map.contains_key(&key) {
        while map.len() >= MAX_SESSION_MAP_ENTRIES {
            if let Some(oldest) = order.pop_front() {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        order.push_back(key.clone());
    }
    map.insert(key, value);
}

fn insert_bounded_set(set: &mut HashSet<String>, order: &mut VecDeque<String>, key: String) {
    if set.contains(&key) {
        return;
    }
    while set.len() >= MAX_SESSION_MAP_ENTRIES {
        if let Some(oldest) = order.pop_front() {
            set.remove(&oldest);
        } else {
            break;
        }
    }
    order.push_back(key.clone());
    set.insert(key);
}

/// Live APNs/IDS transport handle attached when running against real Apple endpoints.
pub struct LiveCourierState {
    pub messenger: Box<Messenger>,
    pub lifecycle: CourierLifecycle,
    pub cached_targets: Vec<DeviceTarget>,
    /// Signing key, device cache, and ratchet persistence for a courier opened
    /// from a state directory. `None` for a bare `Messenger`.
    pub(crate) context: Option<Box<LiveContext>>,
}

/// Session lifecycle health snapshot (secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHealthSnapshot {
    pub connected: bool,
    pub live_transport: bool,
    pub self_handle: String,
    pub self_aliases: Vec<String>,
    pub pq3_active: bool,
    pub sep_baa_active: bool,
    pub sms_relay_available: bool,
    pub poisoned: bool,
    pub needs_reconnect: bool,
    pub keepalive_count: u64,
    pub reconnect_count: u64,
    pub token_rotated_last_reconnect: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct OutboundMessageRecord {
    chat_id: String,
    service: ServiceKind,
    text: String,
    recipients: Vec<String>,
    group_id: Option<String>,
    encryption: EncryptionTier,
    /// Message id used on the wire, kept so a retry reuses it.
    wire_guid: Option<String>,
}

#[derive(Debug, Clone)]
struct ScheduledEntry {
    chat_id: String,
    guid: String,
    service: ServiceKind,
    text: String,
    send_at_unix_s: u64,
    cloudkit_record_name: String,
    cancelled: bool,
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Probe whether Apple Silicon Secure Enclave BAA attestation is available on this host.
pub fn probe_sep_baa_active() -> bool {
    if Path::new("/dev/sep-key").exists() {
        return true;
    }
    let sock = imsg::aurora_baa::resolve_socket_path();
    sock.exists()
}

/// Two-phase preparation outcome for auth commands (loopback runs immediately;
/// live HTTPS runs unlocked outside `session_mutex`).
pub(crate) enum AuthPrepareResult {
    Immediate(BridgeResult<AuthStatusSnapshot>),
    RunLive(LiveAuthJob),
}

/// `send_failed` reason telling the daemon to hold a scheduled message itself.
pub const SCHEDULE_LOCALLY: &str = "schedule_locally";

/// Unified cryptographic & protocol state for the `enclave-crypto-bridge` worker.
pub struct BridgeSession {
    mode: TransportMode,
    self_handle: String,
    self_aliases: Vec<String>,
    state_dir: Option<String>,
    connected: bool,
    pq3_active: bool,
    sep_baa_active: bool,
    keepalive_count: u64,
    reconnect_count: u64,
    last_keepalive_unix_s: u64,
    token_rotated_last_reconnect: bool,
    next_msg_id: u64,
    storage_batch_seq: u64,
    synthetic_push_token: Vec<u8>,
    known_self_devices: Vec<DeviceTarget>,
    live: Option<LiveCourierState>,
    live_side: LiveSide,
    pending_2fa: Option<PendingTwoFa>,
    loopback_auth: LoopbackAuthState,
    last_auth_error: Option<String>,
    pub sender_keys: WiredSenderKeyEngine,
    pub statuskit: WiredStatusKit,
    pub kt: WiredKeyTransparency,
    pub sms_relay: WiredSmsRelay,
    pub cloudkit: WiredCloudKitBridge,
    pub mmcs: WiredMmcsVault,
    reachability: HashMap<String, PeerReachability>,
    reachability_order: VecDeque<String>,
    read_receipt_policies: HashMap<String, bool>,
    read_receipt_order: VecDeque<String>,
    outbound_messages: HashMap<String, OutboundMessageRecord>,
    outbound_order: VecDeque<String>,
    scheduled_messages: HashMap<String, ScheduledEntry>,
    scheduled_order: VecDeque<String>,
    blocked_senders: HashSet<String>,
    blocked_order: VecDeque<String>,
    inbound_replay_counters: HashMap<String, u64>,
    inbound_replay_order: VecDeque<String>,
    inbound_replay_floor: u64,
    group_members: HashMap<String, HashSet<String>>,
    group_members_order: VecDeque<String>,
    queued_events: VecDeque<BridgeEvent>,
    facetime_events: VecDeque<crate::facetime_bridge::FaceTimeBridgeEvent>,
}

impl BridgeSession {
    /// Initialize a production `BridgeSession` (`TransportMode::LiveRequired`):
    /// outbound APNs/IDS operations fail closed until `attach_live_messenger` is called.
    pub fn new(self_handle: impl Into<String>, state_dir: Option<String>) -> BridgeResult<Self> {
        Self::new_with_mode(self_handle, state_dir, TransportMode::LiveRequired)
    }

    /// Initialize an explicit offline/local-loopback `BridgeSession` for deterministic
    /// unit, integration, and CLI loopback tests.
    pub fn new_local_loopback(
        self_handle: impl Into<String>,
        state_dir: Option<String>,
    ) -> BridgeResult<Self> {
        Self::new_with_mode(self_handle, state_dir, TransportMode::LocalLoopback)
    }

    /// Initialize a `BridgeSession` with an explicit [`TransportMode`].
    pub fn new_with_mode(
        self_handle: impl Into<String>,
        state_dir: Option<String>,
        mode: TransportMode,
    ) -> BridgeResult<Self> {
        let handle = self_handle.into();
        let owner_id = if handle.trim().is_empty() {
            "_enclave_local_owner".to_owned()
        } else {
            handle.clone()
        };
        let sender_keys = WiredSenderKeyEngine::generate()?;
        let cloudkit = WiredCloudKitBridge::new_ephemeral(owner_id, "enclave-bridge-device")?;
        let sep_baa_active = probe_sep_baa_active();
        let mut synthetic_push_token = vec![0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut synthetic_push_token);
        let loopback = mode == TransportMode::LocalLoopback;
        let loopback_auth = LoopbackAuthState::new(&handle);

        Ok(Self {
            mode,
            self_handle: handle,
            self_aliases: Vec::new(),
            state_dir,
            connected: loopback,
            pq3_active: loopback,
            sep_baa_active,
            keepalive_count: 0,
            reconnect_count: 0,
            last_keepalive_unix_s: now_unix_s(),
            token_rotated_last_reconnect: false,
            next_msg_id: 1,
            storage_batch_seq: 0,
            synthetic_push_token,
            known_self_devices: Vec::new(),
            live: None,
            live_side: LiveSide::default(),
            pending_2fa: None,
            loopback_auth,
            last_auth_error: None,
            sender_keys,
            statuskit: WiredStatusKit::new(),
            kt: WiredKeyTransparency::new(),
            sms_relay: WiredSmsRelay::new(false),
            cloudkit,
            mmcs: WiredMmcsVault::default(),
            reachability: HashMap::new(),
            reachability_order: VecDeque::new(),
            read_receipt_policies: HashMap::new(),
            read_receipt_order: VecDeque::new(),
            outbound_messages: HashMap::new(),
            outbound_order: VecDeque::new(),
            scheduled_messages: HashMap::new(),
            scheduled_order: VecDeque::new(),
            blocked_senders: HashSet::new(),
            blocked_order: VecDeque::new(),
            inbound_replay_counters: HashMap::new(),
            inbound_replay_order: VecDeque::new(),
            // Epoch-seeded monotonic floor (`unix_s << 20`, strictly < i64::MAX) so
            // bridge restarts and FIFO eviction never reset replay counters back to 1.
            inbound_replay_floor: now_unix_s().min(0x0000_007F_FFFF_FFFFu64) << 20,
            group_members: HashMap::new(),
            group_members_order: VecDeque::new(),
            queued_events: VecDeque::new(),
            facetime_events: VecDeque::new(),
        })
    }

    pub fn transport_mode(&self) -> TransportMode {
        self.mode
    }

    pub fn has_live_transport(&self) -> bool {
        self.live.is_some()
    }

    fn require_transport(&self, op: &str) -> BridgeResult<()> {
        if self.is_live_configured() && !self.is_connected() {
            return Err(BridgeError::NotConnected(
                "iMessage is not connected yet".into(),
            ));
        }
        if self.live.is_none() && self.mode == TransportMode::LiveRequired {
            return Err(BridgeError::NotConnected(format!(
                "{op} requires an attached live APNs/IDS courier (TransportMode::LiveRequired)"
            )));
        }
        if !self.connected {
            return Err(BridgeError::NotConnected(format!(
                "{op}: session is not connected"
            )));
        }
        Ok(())
    }

    /// Attach a live authenticated `imsg::messages::Messenger` + `CourierLifecycle`
    /// so APNs/IDS operations transmit directly over Apple's TLS 1.3 courier.
    pub fn attach_live_messenger(
        &mut self,
        messenger: Messenger,
        lifecycle: CourierLifecycle,
        cached_targets: Vec<DeviceTarget>,
    ) {
        let subscribed_sms = messenger.sms_relay_subscribed();
        self.sms_relay.set_subscribed_topic(subscribed_sms);
        self.connected = !messenger.courier.is_poisoned();
        // Do NOT claim `pq3_active = true` blindly on courier attach: `imsg::ReceivedEvent`
        // does not carry per-packet PQ3 vs NGM-EC cipher provenance, so live inbound
        // messages are reported conservatively until PQ3 is explicitly verified.
        self.pq3_active = false;
        self.live = Some(LiveCourierState {
            messenger: Box::new(messenger),
            lifecycle,
            cached_targets,
            context: None,
        });
    }

    pub fn self_handle(&self) -> &str {
        &self.self_handle
    }

    pub(crate) fn live_mut(&mut self) -> Option<&mut LiveCourierState> {
        self.live.as_mut()
    }

    /// Queue a FaceTime signaling event strictly for the dedicated FaceTime bridge
    /// socket (never delivered to messaging clients on `--socket`).
    pub fn push_facetime_event(&mut self, event: crate::facetime_bridge::FaceTimeBridgeEvent) {
        while self.facetime_events.len() >= crate::facetime_bridge::MAX_QUEUED_FACETIME_EVENTS {
            self.facetime_events.pop_front();
        }
        self.facetime_events.push_back(event);
    }

    /// Drain all queued FaceTime signaling events for broadcast on `--facetime-socket`.
    pub fn take_facetime_events(&mut self) -> Vec<crate::facetime_bridge::FaceTimeBridgeEvent> {
        self.facetime_events.drain(..).collect()
    }

    /// Return the secret-free Apple ID account & APNs connection status snapshot.
    pub fn auth_status(&self) -> AuthStatusSnapshot {
        if self.mode == TransportMode::LocalLoopback {
            let apns_connected = self.is_connected() && self.loopback_auth.state == "signed_in";
            return AuthStatusSnapshot {
                state: self.loopback_auth.state.clone(),
                apple_id: self.loopback_auth.apple_id.clone(),
                confirmed_handles: self.loopback_auth.confirmed_handles.clone(),
                default_handle: self.loopback_auth.default_handle.clone(),
                apns_connected,
                connection: if apns_connected {
                    "connected".to_owned()
                } else {
                    String::new()
                },
                error: self.loopback_auth.error.clone(),
            };
        }
        let connection = if self.is_live_configured() {
            self.live_side.status.as_state().to_owned()
        } else {
            String::new()
        };
        let apns_connected = self.is_connected() && connection == "connected";
        if let Some(pending) = &self.pending_2fa {
            return AuthStatusSnapshot {
                state: "needs_2fa".to_owned(),
                apple_id: pending.apple_id.clone(),
                confirmed_handles: Vec::new(),
                default_handle: String::new(),
                apns_connected,
                connection,
                error: self.last_auth_error.clone(),
            };
        }
        if let Some(dir) = self.state_dir.as_deref().map(Path::new) {
            let (mut state, apple_id, confirmed_handles, mut default_handle) =
                read_live_status_from_disk(dir);
            if state == "signed_in"
                && default_handle.is_empty()
                && !is_placeholder_handle(&self.self_handle)
            {
                default_handle = self.self_handle.clone();
            }
            if state == "signed_out" && self.last_auth_error.is_some() {
                state = "error".to_owned();
            }
            return AuthStatusSnapshot {
                state,
                apple_id,
                confirmed_handles,
                default_handle,
                apns_connected,
                connection,
                error: self.last_auth_error.clone(),
            };
        }
        AuthStatusSnapshot {
            state: if self.last_auth_error.is_some() {
                "error".to_owned()
            } else {
                "signed_out".to_owned()
            },
            apple_id: String::new(),
            confirmed_handles: Vec::new(),
            default_handle: String::new(),
            apns_connected,
            connection,
            error: self.last_auth_error.clone(),
        }
    }

    pub(crate) fn prepare_auth_sign_in(
        &mut self,
        apple_id: String,
        mut password: Zeroizing<String>,
    ) -> AuthPrepareResult {
        let email = apple_id.trim().to_owned();
        if email.is_empty() || !email.contains('@') {
            password.zeroize();
            let err = BridgeError::InvalidFieldValue(
                "apple_id must be a valid Apple ID email address".into(),
            );
            self.last_auth_error = Some(err.safe_message());
            return AuthPrepareResult::Immediate(Err(err));
        }
        if password.is_empty() {
            password.zeroize();
            let err = BridgeError::InvalidFieldValue("password cannot be empty".into());
            self.last_auth_error = Some(err.safe_message());
            return AuthPrepareResult::Immediate(Err(err));
        }
        self.pending_2fa = None;
        self.last_auth_error = None;

        if self.mode == TransportMode::LocalLoopback {
            let res = self.loopback_sign_in(&email, &password);
            password.zeroize();
            return AuthPrepareResult::Immediate(res);
        }

        let Some(dir) = self.state_dir.as_deref() else {
            password.zeroize();
            let err = BridgeError::InvalidFieldValue(
                "auth_sign_in requires --state-dir in live mode".into(),
            );
            self.last_auth_error = Some(err.safe_message());
            return AuthPrepareResult::Immediate(Err(err));
        };
        AuthPrepareResult::RunLive(LiveAuthJob::SignIn {
            state_dir: std::path::PathBuf::from(dir),
            apple_id: email,
            password,
        })
    }

    pub(crate) fn prepare_auth_submit_2fa(
        &mut self,
        mut code: Zeroizing<String>,
    ) -> AuthPrepareResult {
        let trimmed = code.trim().to_owned();
        if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            code.zeroize();
            let err = BridgeError::InvalidFieldValue(
                "2FA verification code must be 6 digits".into(),
            );
            if self.mode == TransportMode::LocalLoopback {
                self.loopback_auth.error = Some(err.safe_message());
            } else {
                self.last_auth_error = Some(err.safe_message());
            }
            return AuthPrepareResult::Immediate(Err(err));
        }

        if self.mode == TransportMode::LocalLoopback {
            let res = self.loopback_submit_2fa(&trimmed);
            code.zeroize();
            return AuthPrepareResult::Immediate(res);
        }

        let Some(dir) = self.state_dir.as_deref() else {
            code.zeroize();
            return AuthPrepareResult::Immediate(Err(BridgeError::InvalidFieldValue(
                "auth_submit_2fa requires --state-dir in live mode".into(),
            )));
        };
        let (apple_id, password) = match &self.pending_2fa {
            Some(p) => (p.apple_id.clone(), Some(p.password.clone())),
            None => (String::new(), None),
        };
        AuthPrepareResult::RunLive(LiveAuthJob::Submit2fa {
            state_dir: std::path::PathBuf::from(dir),
            apple_id,
            password,
            code,
        })
    }

    pub(crate) fn prepare_auth_set_default_handle(&mut self, handle: String) -> AuthPrepareResult {
        if self.mode == TransportMode::LocalLoopback {
            return AuthPrepareResult::Immediate(self.loopback_set_default_handle(&handle));
        }
        let Some(dir) = self.state_dir.as_deref() else {
            return AuthPrepareResult::Immediate(Err(BridgeError::InvalidFieldValue(
                "auth_set_default_handle requires --state-dir in live mode".into(),
            )));
        };
        AuthPrepareResult::RunLive(LiveAuthJob::SetDefaultHandle {
            state_dir: std::path::PathBuf::from(dir),
            handle,
        })
    }

    pub(crate) fn finish_live_auth_result(
        &mut self,
        outcome: BridgeResult<LiveAuthOutcome>,
    ) -> BridgeResult<(AuthStatusSnapshot, bool)> {
        match outcome {
            Ok(LiveAuthOutcome::NeedsTwoFactor { apple_id, password }) => {
                self.pending_2fa = Some(PendingTwoFa { apple_id, password });
                self.last_auth_error = None;
                Ok((self.auth_status(), false))
            }
            Ok(LiveAuthOutcome::SignedIn { identity, .. }) => {
                self.pending_2fa = None;
                self.last_auth_error = None;
                self.apply_live_identity_and_restart(identity)?;
                Ok((self.auth_status(), true))
            }
            Ok(LiveAuthOutcome::HandleUpdated { identity, .. }) => {
                self.last_auth_error = None;
                let same_courier_primary = self
                    .live
                    .as_ref()
                    .is_some_and(|l| l.messenger.self_handle().eq_ignore_ascii_case(&identity.self_handle));
                if same_courier_primary {
                    self.self_handle = identity.self_handle.clone();
                    self.set_self_aliases(identity.self_aliases.clone());
                } else if self.is_live_configured() || self.live.is_some() {
                    self.apply_live_identity_and_restart(identity)?;
                } else {
                    self.self_handle = identity.self_handle;
                    self.self_aliases = identity.self_aliases;
                }
                Ok((self.auth_status(), true))
            }
            Err(err) => {
                self.last_auth_error = Some(err.safe_message());
                Err(err)
            }
        }
    }

    fn apply_live_identity_and_restart(&mut self, identity: LiveIdentity) -> BridgeResult<()> {
        let Some(dir_str) = self.state_dir.clone() else {
            self.self_handle = identity.self_handle;
            self.self_aliases = identity.self_aliases;
            return Ok(());
        };
        let dir = Path::new(&dir_str);
        let existing_lock = self.clone_live_lock_for(dir);
        let _ = self.shutdown_live();
        let lock = match existing_lock {
            Some(l) => l,
            None => std::sync::Arc::new(SessionLock::acquire(dir)?),
        };
        self.pq3_active = false;
        self.configure_live_with_arc_lock(dir, identity, lock);
        Ok(())
    }

    fn loopback_sign_in(
        &mut self,
        email: &str,
        password: &str,
    ) -> BridgeResult<AuthStatusSnapshot> {
        if password == "wrong" || password == "invalid" {
            self.loopback_auth.state = "error".to_owned();
            self.loopback_auth.pending_two_fa = false;
            self.loopback_auth.error = Some("Invalid Apple ID or password".to_owned());
            return Err(BridgeError::Protocol(
                "Invalid Apple ID or password".to_owned(),
            ));
        }
        let email_uri = normalize_handle(email);
        let direct = email.contains("+direct") || email.contains("no2fa");
        if direct {
            let handles = vec![email_uri.clone(), "tel:+15550109999".to_owned()];
            self.loopback_auth.state = "signed_in".to_owned();
            self.loopback_auth.apple_id = email.to_owned();
            self.loopback_auth.confirmed_handles = handles.clone();
            self.loopback_auth.default_handle = email_uri.clone();
            self.loopback_auth.pending_two_fa = false;
            self.loopback_auth.error = None;
            self.self_handle = email_uri;
            self.self_aliases = vec!["tel:+15550109999".to_owned()];
            self.connected = true;
            self.pq3_active = true;
        } else {
            self.loopback_auth.state = "needs_2fa".to_owned();
            self.loopback_auth.apple_id = email.to_owned();
            self.loopback_auth.pending_two_fa = true;
            self.loopback_auth.error = None;
        }
        Ok(self.auth_status())
    }

    fn loopback_submit_2fa(&mut self, code: &str) -> BridgeResult<AuthStatusSnapshot> {
        if !self.loopback_auth.pending_two_fa {
            return Err(BridgeError::Protocol(
                "No 2FA verification is currently pending".into(),
            ));
        }
        if code == "000000" {
            self.loopback_auth.state = "needs_2fa".to_owned();
            self.loopback_auth.error = Some("Incorrect 2FA verification code".to_owned());
            return Err(BridgeError::Protocol(
                "Incorrect 2FA verification code".to_owned(),
            ));
        }
        let email_uri = normalize_handle(&self.loopback_auth.apple_id);
        let handles = vec![email_uri.clone(), "tel:+15550109999".to_owned()];
        self.loopback_auth.state = "signed_in".to_owned();
        self.loopback_auth.confirmed_handles = handles;
        self.loopback_auth.default_handle = email_uri.clone();
        self.loopback_auth.pending_two_fa = false;
        self.loopback_auth.error = None;
        self.self_handle = email_uri;
        self.self_aliases = vec!["tel:+15550109999".to_owned()];
        self.connected = true;
        self.pq3_active = true;
        Ok(self.auth_status())
    }

    fn loopback_set_default_handle(&mut self, handle: &str) -> BridgeResult<AuthStatusSnapshot> {
        let norm = normalize_handle(handle);
        if !is_handle_uri(&norm) || is_placeholder_handle(&norm) {
            return Err(BridgeError::InvalidFieldValue(
                "handle must be a valid email address or phone number".into(),
            ));
        }
        if self.loopback_auth.state != "signed_in" {
            return Err(BridgeError::NotConnected(
                "sign in before selecting a default handle".into(),
            ));
        }
        if !self
            .loopback_auth
            .confirmed_handles
            .iter()
            .any(|h| handles_match(h, &norm))
        {
            self.loopback_auth.confirmed_handles.push(norm.clone());
        }
        self.loopback_auth.default_handle = norm.clone();
        self.loopback_auth.error = None;
        self.self_handle = norm.clone();
        self.self_aliases = self
            .loopback_auth
            .confirmed_handles
            .iter()
            .filter(|h| !handles_match(h, &norm))
            .cloned()
            .collect();
        Ok(self.auth_status())
    }

    /// Explicit user sign-out: disconnects APNs, removes local credential/ratchet
    /// files (preserving message history), and resets session identity cleanly.
    /// NEVER called automatically!
    pub fn auth_sign_out(&mut self) -> BridgeResult<(AuthStatusSnapshot, BridgeEvent, BridgeEvent)> {
        self.pending_2fa = None;
        self.last_auth_error = None;
        if self.mode == TransportMode::LiveRequired {
            let _ = self.shutdown_live();
            if let Some(dir) = self.state_dir.as_deref().map(Path::new) {
                clear_live_account_files(dir)?;
            }
        }
        self.connected = false;
        self.pq3_active = false;
        self.self_handle = "mailto:enclave@local".to_owned();
        self.self_aliases.clear();
        self.loopback_auth.state = "signed_out".to_owned();
        self.loopback_auth.apple_id.clear();
        self.loopback_auth.confirmed_handles.clear();
        self.loopback_auth.default_handle.clear();
        self.loopback_auth.pending_two_fa = false;
        self.loopback_auth.error = None;

        let snap = self.auth_status();
        let ready = self.engine_ready_event();
        let lifecycle = BridgeEvent::SessionLifecycle {
            state: "signed_out".into(),
            token_rotated: false,
            re_registration_required: false,
            detail: "signed out cleanly".into(),
        };
        Ok((snap, ready, lifecycle))
    }

    pub fn self_aliases(&self) -> &[String] {
        &self.self_aliases
    }

    pub fn state_dir(&self) -> Option<&str> {
        self.state_dir.as_deref()
    }

    pub fn is_connected(&self) -> bool {
        self.connected
            && !self
                .live
                .as_ref()
                .is_some_and(|l| l.messenger.courier.is_poisoned())
    }

    pub fn read_receipt_policy(&self, chat_id: &str) -> Option<bool> {
        self.read_receipt_policies.get(chat_id).copied()
    }

    pub fn is_sender_blocked(&self, handle: &str) -> bool {
        self.blocked_senders
            .contains(&handle.trim().to_ascii_lowercase())
    }

    pub fn outbound_encryption(&self, guid: &str) -> Option<EncryptionTier> {
        self.outbound_messages.get(guid).map(|m| m.encryption)
    }

    pub fn set_peer_reachability(
        &mut self,
        handle_uri: impl Into<String>,
        state: PeerReachability,
    ) {
        insert_bounded_map(
            &mut self.reachability,
            &mut self.reachability_order,
            handle_uri.into().trim().to_ascii_lowercase(),
            state,
        );
    }

    pub fn set_known_self_devices(&mut self, devices: Vec<DeviceTarget>) {
        self.known_self_devices = devices;
    }

    pub fn push_token(&self) -> &[u8] {
        if let Some(live) = &self.live {
            live.messenger.courier.token()
        } else {
            &self.synthetic_push_token
        }
    }

    pub fn next_msg_id(&mut self) -> u64 {
        u64::from(self.next_msg_id_u32())
    }

    /// Allocate a non-zero APNs `u32` message identifier wrapping cleanly within
    /// `1..=u32::MAX` so wire `"i"` and APNs courier `u32` msg_id match with zero truncation.
    pub fn next_msg_id_u32(&mut self) -> u32 {
        let zero_based = self.next_msg_id.saturating_sub(1) % u64::from(u32::MAX);
        self.next_msg_id = self.next_msg_id.saturating_add(1);
        (zero_based as u32).saturating_add(1)
    }

    /// Build the canonical `EngineReady` event for initial handshake or reconnect.
    pub fn engine_ready_event(&self) -> BridgeEvent {
        BridgeEvent::EngineReady {
            self_handle: self.self_handle.clone(),
            pq3_active: self.pq3_active,
            sep_baa_active: self.sep_baa_active,
            sms_relay_available: self.sms_relay.is_ready(),
            connection: if self.is_live_configured() {
                self.live_side.status.as_state().to_owned()
            } else {
                String::new()
            },
        }
    }

    fn is_non_critical_event(ev: &BridgeEvent) -> bool {
        matches!(
            ev,
            BridgeEvent::PeerTyping { .. } | BridgeEvent::FocusStatusUpdated { .. }
        )
    }

    pub fn push_event(&mut self, ev: BridgeEvent) {
        let is_unacked_wire_or_ck = |e: &BridgeEvent| {
            matches!(
                e,
                BridgeEvent::IncomingWire { .. }
                    | BridgeEvent::CloudKitRecordStaged { .. }
                    | BridgeEvent::CloudKitRecordsStaged { .. }
                    | BridgeEvent::StorageBatchComplete { .. }
            )
        };
        if self.queued_events.len() >= MAX_QUEUED_EVENTS {
            if let Some(pos) = self
                .queued_events
                .iter()
                .position(Self::is_non_critical_event)
            {
                self.queued_events.remove(pos);
            } else if Self::is_non_critical_event(&ev) {
                // Never evict critical unacked events to make room for typing/focus noise.
                return;
            } else if let Some(pos) = self
                .queued_events
                .iter()
                .position(|e| !is_unacked_wire_or_ck(e))
            {
                self.queued_events.remove(pos);
            } else {
                // Queue is 100% full of unacked IncomingWire/CloudKit staging events:
                // NEVER evict an unacked IncomingWire so StorageBatchComplete can never
                // acknowledge a dropped message.
                return;
            }
        }
        self.queued_events.push_back(ev);
    }

    /// Allocate the next monotonic per-sender Layer 3 anti-replay counter
    /// starting above `inbound_replay_floor` (never `0`, never resets across
    /// FIFO eviction or bridge restart).
    pub fn next_inbound_replay_counter(&mut self, sender_key: &str) -> u64 {
        let key = sender_key.trim().to_ascii_lowercase();
        if !self.inbound_replay_counters.contains_key(&key)
            && self.inbound_replay_counters.len() >= MAX_SESSION_MAP_ENTRIES
        {
            if let Some(oldest_k) = self.inbound_replay_order.pop_front() {
                if let Some(evicted_val) = self.inbound_replay_counters.remove(&oldest_k) {
                    self.inbound_replay_floor = self.inbound_replay_floor.max(evicted_val);
                }
            }
        }
        let base = self
            .inbound_replay_counters
            .get(&key)
            .copied()
            .unwrap_or(self.inbound_replay_floor)
            .max(self.inbound_replay_floor);
        let next = base.saturating_add(1).min(i64::MAX as u64);
        insert_bounded_map(
            &mut self.inbound_replay_counters,
            &mut self.inbound_replay_order,
            key,
            next,
        );
        next
    }

    /// Validate that an `IncomingWire` event fits strictly within
    /// `MAX_WIRE_PAYLOAD_BYTES` (512 KiB), `BRIDGE_MAX_FRAME_BYTES` (1 MiB),
    /// and queue capacity WITHOUT evicting any prior unacked `IncomingWire`.
    /// Failing closed prevents `StorageBatchComplete` from acknowledging
    /// undelivered messages.
    pub fn try_queue_incoming_wire(&mut self, ev: BridgeEvent) -> BridgeResult<()> {
        if let BridgeEvent::IncomingWire {
            ref payload_json, ..
        } = ev
        {
            if payload_json.len() > crate::worker::MAX_WIRE_PAYLOAD_BYTES {
                return Err(BridgeError::FrameTooLarge {
                    len: payload_json.len(),
                    max: crate::worker::MAX_WIRE_PAYLOAD_BYTES,
                });
            }
        }
        let _encoded = ev.encode_ndjson()?;
        if self.queued_events.len() >= MAX_QUEUED_EVENTS {
            if let Some(pos) = self
                .queued_events
                .iter()
                .position(Self::is_non_critical_event)
            {
                self.queued_events.remove(pos);
            } else {
                return Err(BridgeError::Protocol(
                    "inbound event queue full; refusing to drop unacked IncomingWire".into(),
                ));
            }
        }
        self.queued_events.push_back(ev);
        Ok(())
    }

    /// Stage a batch of `IncomingWire` events with atomic `StorageBatchComplete`
    /// withholding whenever any item exceeds `BRIDGE_MAX_FRAME_BYTES` or queue
    /// capacity. Returns `(queued_count, batch_complete_emitted)`.
    pub fn queue_incoming_wire_batch(&mut self, wires: Vec<BridgeEvent>) -> (u64, bool) {
        let mut message_count = 0u64;
        let mut batch_incomplete = false;
        for ev in wires {
            if self.try_queue_incoming_wire(ev).is_ok() {
                message_count = message_count.saturating_add(1);
            } else {
                batch_incomplete = true;
            }
        }
        if message_count > 0 && !batch_incomplete {
            self.storage_batch_seq = self.storage_batch_seq.saturating_add(1);
            self.push_event(BridgeEvent::StorageBatchComplete {
                batch_id: format!("batch-{}", self.storage_batch_seq),
                highest_token: format!("seq-{}", self.storage_batch_seq),
                message_count,
            });
            (message_count, true)
        } else {
            if batch_incomplete {
                self.push_event(BridgeEvent::SessionLifecycle {
                    state: "degraded".into(),
                    token_rotated: false,
                    re_registration_required: false,
                    detail: "incoming_wire exceeded frame limit or queue capacity; storage_batch_complete withheld".into(),
                });
            }
            (message_count, false)
        }
    }

    /// Connect or update session identity/state directory and emit `EngineReady`.
    pub fn connect(
        &mut self,
        self_handle: Option<String>,
        state_dir: Option<String>,
    ) -> BridgeResult<(BridgeEvent, BridgeEvent)> {
        if let Some(h) = self_handle {
            let trimmed = h.trim();
            if trimmed.is_empty() {
                return Err(BridgeError::InvalidFieldValue(
                    "self_handle cannot be empty".into(),
                ));
            }
            if self.is_live_configured() {
                // The account's own identity wins; the client learns it from `EngineReady`.
            } else if self.live.is_some() && !trimmed.eq_ignore_ascii_case(self.self_handle.trim())
            {
                return Err(BridgeError::SecurityViolation(
                    "cannot mutate self_handle while live APNs/IDS courier is attached".into(),
                ));
            } else {
                self.self_handle = trimmed.to_owned();
            }
        }
        if self.is_live_configured() {
            let lifecycle = BridgeEvent::SessionLifecycle {
                state: self.live_side.status.as_state().into(),
                token_rotated: false,
                re_registration_required: false,
                detail: "live iMessage session".into(),
            };
            return Ok((self.engine_ready_event(), lifecycle));
        }
        if let Some(dir) = state_dir {
            self.state_dir = Some(dir);
        }
        let has_transport = self.live.is_some() || self.mode == TransportMode::LocalLoopback;
        self.connected = has_transport;
        self.last_keepalive_unix_s = now_unix_s();
        let ready = self.engine_ready_event();
        let lifecycle = BridgeEvent::SessionLifecycle {
            state: if has_transport {
                "connected".into()
            } else {
                "awaiting_transport".into()
            },
            token_rotated: false,
            re_registration_required: false,
            detail: if self.live.is_some() {
                "APNs courier connected".into()
            } else if self.mode == TransportMode::LocalLoopback {
                "session ready (local loopback worker)".into()
            } else {
                "awaiting live APNs/IDS courier attachment".into()
            },
        };
        Ok((ready, lifecycle))
    }

    /// Send an APNs `0x0C` keepalive ping when live, or update local heartbeat state.
    pub fn keepalive(&mut self) -> BridgeResult<SessionHealthSnapshot> {
        if self.is_live_configured() {
            // The courier pings Apple by itself when idle; extra pings only cost power.
            self.keepalive_count = self.keepalive_count.saturating_add(1);
            return Ok(self.health_snapshot(false, "managed by the connection pump"));
        }
        self.require_transport("session_keepalive")?;
        if let Some(live) = &mut self.live {
            if live.messenger.courier.is_poisoned() {
                self.connected = false;
                return Err(BridgeError::Disconnected(
                    "APNs courier is poisoned and requires reconnect".into(),
                ));
            }
            live.messenger.courier.keepalive()?;
        }
        self.keepalive_count = self.keepalive_count.saturating_add(1);
        let now_s = now_unix_s();
        self.last_keepalive_unix_s = now_s;
        self.sender_keys
            .purge_old_keys(now_s, DEFAULT_SENDER_KEY_MAX_AGE_SECS);
        Ok(self.health_snapshot(false, "keepalive acknowledged"))
    }

    /// Perform APNs/IDS sleep/wake and liveness health check.
    pub fn health_check(
        &mut self,
        boottime_jump_ms: Option<u64>,
    ) -> BridgeResult<SessionHealthSnapshot> {
        self.sender_keys
            .purge_old_keys(now_unix_s(), DEFAULT_SENDER_KEY_MAX_AGE_SECS);
        let sleep_wake = boottime_jump_ms.is_some_and(|ms| ms >= SLEEP_WAKE_JUMP_THRESHOLD_MS);
        let mut needs_reconnect = !self.connected || sleep_wake;
        let mut detail = if sleep_wake {
            format!(
                "sleep/wake clock jump detected ({}ms >= {}ms); reconnect recommended",
                boottime_jump_ms.unwrap_or(0),
                SLEEP_WAKE_JUMP_THRESHOLD_MS
            )
        } else {
            "session healthy".to_owned()
        };

        if let Some(live) = &mut self.live {
            if live.messenger.courier.is_poisoned() {
                self.connected = false;
                needs_reconnect = true;
                detail = "APNs courier poisoned; reconnect required".to_owned();
            } else if let Err(err) = live.messenger.courier.check_liveness() {
                self.connected = false;
                needs_reconnect = true;
                detail = scrub_secrets(&err.to_string());
            }
        }
        Ok(self.health_snapshot(needs_reconnect, &detail))
    }

    /// Reconnect the APNs courier (tracking push-token rotation -> IDS re-registration).
    pub fn reconnect(
        &mut self,
        reason: Option<&str>,
    ) -> BridgeResult<(SessionHealthSnapshot, BridgeEvent)> {
        if self.live.is_none() && self.mode == TransportMode::LiveRequired {
            return Err(BridgeError::NotConnected(
                "session_reconnect requires an attached live APNs/IDS courier".into(),
            ));
        }
        let why = reason.unwrap_or("explicit_reconnect");
        let rotated = if let Some(live) = &mut self.live {
            let rot = live.messenger.reconnect(&mut live.lifecycle)?;
            if let Some(ctx) = &live.context {
                crate::live_courier::persist_push_token(
                    &ctx.state_dir,
                    live.messenger.courier.token(),
                );
            }
            let subscribed_sms = live.messenger.sms_relay_subscribed();
            self.sms_relay.set_subscribed_topic(subscribed_sms);
            rot
        } else {
            // Rotate synthetic token only when explicitly triggered by token-rotation reason.
            let rotate_sim = why.to_ascii_lowercase().contains("token");
            if rotate_sim {
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut self.synthetic_push_token);
            }
            rotate_sim
        };

        self.connected = true;
        self.reconnect_count = self.reconnect_count.saturating_add(1);
        self.token_rotated_last_reconnect = rotated;
        self.last_keepalive_unix_s = now_unix_s();

        let detail = if rotated {
            format!("reconnected ({why}); APNs push token rotated, IDS re-registration required")
        } else {
            format!("reconnected ({why}); existing APNs push token preserved")
        };
        let ev = BridgeEvent::SessionLifecycle {
            state: "reconnected".into(),
            token_rotated: rotated,
            re_registration_required: rotated,
            detail: detail.clone(),
        };
        let snap = self.health_snapshot(false, &detail);
        Ok((snap, ev))
    }

    /// Register own-account secondary aliases (phone numbers & Apple ID emails)
    /// deduplicated case-insensitively and excluding `self_handle`.
    pub fn set_self_aliases(&mut self, aliases: Vec<String>) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut cleaned = Vec::new();
        let self_lower = self.self_handle.trim().to_ascii_lowercase();
        for a in aliases {
            let t = a.trim();
            if t.is_empty() {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            if lower == self_lower {
                continue;
            }
            if seen.insert(lower) {
                if cleaned.len() >= MAX_SELF_ALIASES {
                    break;
                }
                cleaned.push(t.to_owned());
            }
        }
        self.self_aliases = cleaned.clone();
        if let Some(live) = &mut self.live {
            live.messenger.set_self_aliases(cleaned.clone());
        }
        cleaned
    }

    pub fn health_snapshot(&self, needs_reconnect: bool, detail: &str) -> SessionHealthSnapshot {
        let poisoned = self
            .live
            .as_ref()
            .is_some_and(|l| l.messenger.courier.is_poisoned());
        SessionHealthSnapshot {
            connected: self.connected && !poisoned,
            live_transport: self.live.is_some(),
            self_handle: self.self_handle.clone(),
            self_aliases: self.self_aliases.clone(),
            pq3_active: self.pq3_active,
            sep_baa_active: self.sep_baa_active,
            sms_relay_available: self.sms_relay.is_ready(),
            poisoned,
            needs_reconnect: needs_reconnect || poisoned || !self.connected,
            keepalive_count: self.keepalive_count,
            reconnect_count: self.reconnect_count,
            token_rotated_last_reconnect: self.token_rotated_last_reconnect,
            detail: scrub_secrets(detail),
        }
    }

    fn is_self_uri(&self, uri: &str) -> bool {
        let u = uri.trim();
        !u.is_empty()
            && (u.eq_ignore_ascii_case(self.self_handle.trim())
                || self
                    .self_aliases
                    .iter()
                    .any(|a| u.eq_ignore_ascii_case(a.trim()))
                || (self.has_live_context() && self.is_own_handle(u)))
    }

    /// Derive the effective encryption tier across resolved live targets based
    /// strictly on actual per-target `tetra` / `ngm` / legacy RSA capabilities
    /// (reporting the weakest eligible envelope tier, never overclaiming PQ3).
    fn effective_live_encryption_tier(targets: &[DeviceTarget]) -> EncryptionTier {
        let mut has_eligible = false;
        let mut has_legacy = false;
        let mut has_ngm = false;
        let mut has_tetra = false;
        for dev in targets {
            if dev.tetra.is_some() {
                has_tetra = true;
                has_eligible = true;
            } else if dev.ngm.is_some() {
                has_ngm = true;
                has_eligible = true;
            } else if !dev.identity.rsa_public_der.is_empty() {
                has_legacy = true;
                has_eligible = true;
            }
        }
        if !has_eligible {
            EncryptionTier::Unknown
        } else if has_legacy {
            EncryptionTier::LegacyPair
        } else if has_ngm {
            EncryptionTier::NgmEc
        } else if has_tetra {
            EncryptionTier::Pq3Tetra
        } else {
            EncryptionTier::Unknown
        }
    }

    /// Resolve cached live targets for `recipients` plus sibling self devices.
    ///
    /// Security invariants:
    /// - Only considers encryptable devices (`tetra`, `ngm`, or legacy RSA public key).
    /// - Whenever remote recipients are requested, EVERY distinct remote recipient
    ///   URI MUST resolve at least one encryptable device; otherwise returns empty
    ///   so group/1:1 sends fail closed instead of silently dropping an unresolved
    ///   peer or delivering only to our own sibling device.
    fn resolve_live_targets(&mut self, recipients: &[String]) -> Vec<DeviceTarget> {
        if self.has_live_context() {
            if let Err(err) = self.ensure_live_targets(recipients, false) {
                log::warn!("IDS device lookup failed: {}", err.code());
            }
        }
        let Some(live) = &self.live else {
            return Vec::new();
        };
        let own_tok = live.messenger.courier.token();
        let wanted: Vec<String> = recipients
            .iter()
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty())
            .collect();
        let mut unique_remote_wanted: Vec<&str> = Vec::new();
        let mut remote_wanted_set: HashSet<&str> = HashSet::new();
        for w in &wanted {
            if !self.is_self_uri(w) && remote_wanted_set.insert(w.as_str()) {
                unique_remote_wanted.push(w.as_str());
            }
        }

        let target_rank = |d: &DeviceTarget| -> (u8, bool) {
            let cap = if d.tetra.is_some() {
                3
            } else if d.ngm.is_some() {
                2
            } else {
                1
            };
            (cap, d.participant.trim().eq_ignore_ascii_case(self.self_handle.trim()))
        };
        let mut self_idx_by_tok: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut remote_idx_by_tok: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut resolved_remote_uris: HashSet<&str> = HashSet::new();
        let mut remote_devs: Vec<DeviceTarget> = Vec::new();
        let mut self_devs: Vec<DeviceTarget> = Vec::new();

        for dev in &live.cached_targets {
            if dev.push_token.is_empty() || dev.push_token.as_slice() == own_tok {
                continue;
            }
            let encryptable =
                dev.tetra.is_some() || dev.ngm.is_some() || !dev.identity.rsa_public_der.is_empty();
            if !encryptable {
                continue;
            }
            // Classify self-owned devices FIRST so a self device can NEVER satisfy
            // a remote recipient or bypass per-remote `sent > 0` verification.
            let matches_self = self.is_self_uri(&dev.participant)
                || dev.linked_uris.iter().any(|lu| self.is_self_uri(lu));
            if matches_self {
                if let Some(&idx) = self_idx_by_tok.get(&dev.push_token) {
                    if target_rank(dev) > target_rank(&self_devs[idx]) {
                        self_devs[idx] = dev.clone();
                    }
                } else {
                    let idx = self_devs.len();
                    self_idx_by_tok.insert(dev.push_token.clone(), idx);
                    self_devs.push(dev.clone());
                }
                continue;
            }
            let mut matched_remote = false;
            for &w in &unique_remote_wanted {
                if dev.participant.trim().eq_ignore_ascii_case(w)
                    || dev
                        .linked_uris
                        .iter()
                        .any(|lu| lu.trim().eq_ignore_ascii_case(w))
                {
                    resolved_remote_uris.insert(w);
                    matched_remote = true;
                }
            }
            if matched_remote {
                if let Some(&idx) = remote_idx_by_tok.get(&dev.push_token) {
                    if target_rank(dev) > target_rank(&remote_devs[idx]) {
                        remote_devs[idx] = dev.clone();
                    }
                } else {
                    let idx = remote_devs.len();
                    remote_idx_by_tok.insert(dev.push_token.clone(), idx);
                    remote_devs.push(dev.clone());
                }
            }
        }

        if !unique_remote_wanted.is_empty()
            && resolved_remote_uris.len() < unique_remote_wanted.len()
        {
            return Vec::new();
        }
        // Keep only self-sync targets matching `self_handle` (tP == sP) or explicitly
        // requested in `wanted`, preventing mismatched `sP != tP` self-chat alerts on iOS.
        self_devs.retain(|d| {
            let tp = d.participant.trim();
            tp.eq_ignore_ascii_case(self.self_handle.trim())
                || wanted.iter().any(|w| tp.eq_ignore_ascii_case(w))
        });
        remote_devs.extend(self_devs);
        remote_devs
    }

    /// Partition `targets` into `(per_remote_participant_groups, self_sibling_targets)`
    /// so every remote participant is verified independently (`sent > 0`) and a
    /// self-sibling copy can NEVER mask a failed remote delivery.
    fn partition_targets_remote_vs_self(
        &self,
        targets: &[DeviceTarget],
    ) -> (Vec<(String, Vec<DeviceTarget>)>, Vec<DeviceTarget>) {
        let mut remote_order: Vec<String> = Vec::new();
        let mut remote_map: HashMap<String, Vec<DeviceTarget>> = HashMap::new();
        let mut self_devs: Vec<DeviceTarget> = Vec::new();
        for dev in targets {
            let is_self = self.is_self_uri(&dev.participant)
                || dev.linked_uris.iter().any(|lu| self.is_self_uri(lu));
            if is_self {
                self_devs.push(dev.clone());
            } else {
                let key = dev.participant.trim().to_ascii_lowercase();
                if !remote_map.contains_key(&key) {
                    remote_order.push(key.clone());
                }
                remote_map.entry(key).or_default().push(dev.clone());
            }
        }
        let remote_groups = remote_order
            .into_iter()
            .filter_map(|k| remote_map.remove(&k).map(|v| (k, v)))
            .collect();
        (remote_groups, self_devs)
    }

    /// Transmit an encrypted Madrid command when live, verifying EVERY distinct
    /// remote participant group independently (`sent > 0`) before sending to
    /// self-sibling devices (so self copies can never mask undelivered peers).
    #[allow(clippy::too_many_arguments)]
    fn send_live_encrypted_checked(
        &mut self,
        op: &str,
        cmd: u64,
        uuid_bytes: &[u8; 16],
        targets: &[DeviceTarget],
        request_delivery_receipt: bool,
        wire_extras: &[(String, BValue)],
        payload: &[u8],
    ) -> BridgeResult<usize> {
        if targets.is_empty() {
            return Err(BridgeError::Protocol(format!(
                "{op}: zero resolved live targets for encrypted command c={cmd}"
            )));
        }
        let (remote_groups, self_devs) = self.partition_targets_remote_vs_self(targets);
        let Some(live) = &mut self.live else {
            return Err(BridgeError::NotConnected(format!(
                "{op}: live courier not attached"
            )));
        };
        let mut total_sent = 0usize;
        if !remote_groups.is_empty() {
            for (participant, group_devs) in &remote_groups {
                let sent = live.messenger.send_encrypted_command_on_topic(
                    TOPIC_MADRID,
                    cmd,
                    uuid_bytes,
                    group_devs,
                    request_delivery_receipt,
                    wire_extras,
                    |_| Ok(Some(payload.to_vec())),
                )?;
                if sent == 0 {
                    return Err(BridgeError::Protocol(format!(
                        "{op}: zero live targets accepted encrypted command c={cmd} for recipient {participant}"
                    )));
                }
                total_sent = total_sent.saturating_add(sent);
            }
            if !self_devs.is_empty() {
                let self_sent = live.messenger.send_encrypted_command_on_topic(
                    TOPIC_MADRID,
                    cmd,
                    uuid_bytes,
                    &self_devs,
                    false,
                    wire_extras,
                    |_| Ok(Some(payload.to_vec())),
                )?;
                total_sent = total_sent.saturating_add(self_sent);
            }
        } else {
            let sent = live.messenger.send_encrypted_command_on_topic(
                TOPIC_MADRID,
                cmd,
                uuid_bytes,
                &self_devs,
                request_delivery_receipt,
                wire_extras,
                |_| Ok(Some(payload.to_vec())),
            )?;
            if sent == 0 {
                return Err(BridgeError::Protocol(format!(
                    "{op}: zero live self-sibling targets accepted encrypted command c={cmd}"
                )));
            }
            total_sent = sent;
        }
        Ok(total_sent)
    }

    /// Transmit a standard `IMMessage` when live, enforcing `sent > 0` for
    /// EVERY distinct remote recipient independently of self-sibling copies.
    fn send_live_message_checked(
        &mut self,
        op: &str,
        msg: &IMMessage,
        targets: &[DeviceTarget],
    ) -> BridgeResult<usize> {
        if targets.is_empty() {
            return Err(BridgeError::Protocol(format!(
                "{op}: zero resolved live targets"
            )));
        }
        let (remote_groups, self_devs) = self.partition_targets_remote_vs_self(targets);
        let Some(live) = &mut self.live else {
            return Err(BridgeError::NotConnected(format!(
                "{op}: live courier not attached"
            )));
        };
        let mut total_sent = 0usize;
        if !remote_groups.is_empty() {
            for (participant, group_devs) in &remote_groups {
                let (_, sent) = live
                    .messenger
                    .send_message_to_devices_counted(msg, group_devs)?;
                if sent == 0 {
                    return Err(BridgeError::Protocol(format!(
                        "{op}: zero live targets accepted envelope for recipient {participant}"
                    )));
                }
                total_sent = total_sent.saturating_add(sent);
            }
            if !self_devs.is_empty() {
                let (_, self_sent) = live
                    .messenger
                    .send_message_to_devices_counted(msg, &self_devs)?;
                total_sent = total_sent.saturating_add(self_sent);
            }
        } else {
            let (_, sent) = live
                .messenger
                .send_message_to_devices_counted(msg, &self_devs)?;
            if sent == 0 {
                return Err(BridgeError::Protocol(format!(
                    "{op}: zero live self-sibling targets accepted envelope"
                )));
            }
            total_sent = sent;
        }
        Ok(total_sent)
    }

    fn resolve_live_sms_relay_targets(&self) -> Vec<DeviceTarget> {
        let Some(live) = &self.live else {
            return Vec::new();
        };
        let relay_tokens: HashSet<&[u8]> = self
            .sms_relay
            .relay_devices()
            .iter()
            .map(|d| d.push_token.as_slice())
            .collect();
        live.cached_targets
            .iter()
            .filter(|t| relay_tokens.contains(t.push_token.as_slice()))
            .cloned()
            .collect()
    }

    /// Send an encrypted iMessage (PQ3/Tetra, `pair-ec` NGM-EC, or O(1) Group SenderKey)
    /// or authenticated SMS/MMS relay message.
    #[allow(clippy::too_many_arguments)]
    pub fn send_message(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        service: ServiceKind,
        text: &str,
        reply_to_guid: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
        use_sender_key: bool,
        notify_anyway: bool,
    ) -> (BridgeEvent, Value) {
        if let Err(err) = self.require_transport("send_message") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if chat_id.trim().is_empty() || client_temp_guid.trim().is_empty() {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "chat_id and client_temp_guid must be non-empty".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        // Prevent a reused `client_temp_guid` from clobbering a distinct chat's outbound record.
        if let Some(prev) = self.outbound_messages.get(client_temp_guid) {
            if prev.chat_id != chat_id {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: "duplicate client_temp_guid already bound to a different chat"
                            .into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        }

        let effective_recipients: Vec<String> = if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };

        // SMS/MMS service MUST go through authenticated `alloy.sms` relay.
        if service == ServiceKind::Sms {
            return match self.sms_relay.prepare_send(
                effective_recipients.clone(),
                text,
                None,
                Vec::new(),
            ) {
                Ok(prep) => {
                    if self.live.is_some() {
                        let relay_targets = self.resolve_live_sms_relay_targets();
                        if relay_targets.is_empty() {
                            return (
                                BridgeEvent::SendFailed {
                                    request_id,
                                    chat_id: chat_id.to_owned(),
                                    guid: client_temp_guid.to_owned(),
                                    reason: "no paired sibling iPhone targets available for live SMS/MMS relay"
                                        .into(),
                                    can_fallback_sms: false,
                                },
                                json!({ "ok": false }),
                            );
                        }
                        if let Some(live) = &mut self.live {
                            if let Err(err) = live
                                .messenger
                                .send_sms_relay_message(&prep.outgoing, &relay_targets)
                            {
                                let berr = BridgeError::from(err);
                                return (
                                    BridgeEvent::SendFailed {
                                        request_id,
                                        chat_id: chat_id.to_owned(),
                                        guid: client_temp_guid.to_owned(),
                                        reason: berr.safe_message(),
                                        can_fallback_sms: false,
                                    },
                                    json!({ "ok": false }),
                                );
                            }
                        }
                    }
                    let wire_guid = prep.guid.clone();
                    let rec = OutboundMessageRecord {
                        chat_id: chat_id.to_owned(),
                        service: ServiceKind::Sms,
                        text: text.to_owned(),
                        recipients: effective_recipients,
                        group_id: group_id.map(str::to_owned),
                        encryption: EncryptionTier::UnencryptedSms,
                        wire_guid: None,
                    };
                    insert_bounded_map(
                        &mut self.outbound_messages,
                        &mut self.outbound_order,
                        wire_guid.clone(),
                        rec.clone(),
                    );
                    if client_temp_guid != wire_guid {
                        insert_bounded_map(
                            &mut self.outbound_messages,
                            &mut self.outbound_order,
                            client_temp_guid.to_owned(),
                            rec,
                        );
                    }
                    (
                        BridgeEvent::SendConfirmed {
                            request_id,
                            chat_id: chat_id.to_owned(),
                            client_temp_guid: client_temp_guid.to_owned(),
                            wire_guid: wire_guid.clone(),
                            service: ServiceKind::Sms,
                        },
                        json!({
                            "wire_guid": wire_guid,
                            "command": prep.command_id,
                            "effective_service": prep.effective_service,
                            "encryption": EncryptionTier::UnencryptedSms.as_tag(),
                        }),
                    )
                }
                Err(err) => (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                ),
            };
        }

        if service == ServiceKind::Rcs {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "RCS transport requires carrier gateway (not supported over Madrid)"
                        .into(),
                    can_fallback_sms: self.sms_relay.is_ready(),
                },
                json!({ "ok": false }),
            );
        }

        if self.has_live_context() {
            return self.send_message_live(
                request_id,
                chat_id,
                client_temp_guid,
                text,
                reply_to_guid,
                recipients,
                group_id,
            );
        }

        // Check StatusKit Focus "Notify Anyway" eligibility WITHOUT mutating
        // state yet (override timestamp is recorded only AFTER send succeeds).
        let now_s = now_unix_s();
        let notify_anyway_targets: Vec<String> = if notify_anyway {
            effective_recipients
                .iter()
                .filter(|r| {
                    self.statuskit
                        .query_availability(r, now_s)
                        .notifications_silenced
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let notify_anyway_applied = !notify_anyway_targets.is_empty();

        // Build canonical Madrid inner payload (`IMMessage`).
        let mut msg =
            IMMessage::new_text(text, effective_recipients.clone(), self.self_handle.clone());
        if let Some(gid) = group_id.filter(|g| !g.trim().is_empty()) {
            msg.group_id = gid.to_owned();
        }
        if let Some(reply_guid) = reply_to_guid.filter(|g| !g.trim().is_empty()) {
            msg.reply_to_guid = Some(reply_guid.to_owned());
        }
        let inner_bytes = match msg.to_inner_payload() {
            Ok(b) => b,
            Err(err) => {
                let berr = BridgeError::from(err);
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: berr.safe_message(),
                        can_fallback_sms: self.sms_relay.is_ready(),
                    },
                    json!({ "ok": false }),
                );
            }
        };

        let live_targets = self.resolve_live_targets(&effective_recipients);
        if self.live.is_some() && live_targets.is_empty() {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "no resolved IDS recipient devices in live courier cache".into(),
                    can_fallback_sms: self.sms_relay.is_ready(),
                },
                json!({ "ok": false }),
            );
        }

        // Select O(1) Group Sender Keys when eligible, else pairwise PQ3/NGM-EC.
        let mut sender_key_used = false;
        let mut sender_key_index: Option<String> = None;
        let encryption_tier = if self.live.is_some() {
            Self::effective_live_encryption_tier(&live_targets)
        } else if self.pq3_active {
            EncryptionTier::Pq3Tetra
        } else {
            EncryptionTier::NgmEc
        };

        let mut wire_extras: Vec<(String, BValue)> = Vec::new();
        if notify_anyway_applied {
            // Breakthrough urgent-delivery flag honoring StatusKit Focus "Notify Anyway".
            wire_extras.push(("uB".into(), BValue::Bool(true)));
        }

        if self.sender_keys.should_use_sender_key(
            group_id,
            effective_recipients.len(),
            use_sender_key,
        ) {
            if let Some(gid) = group_id {
                // Automatic forward-secrecy rotation whenever a previously seen
                // group participant has been removed from `effective_recipients`.
                let current_members: HashSet<String> = effective_recipients
                    .iter()
                    .map(|r| r.trim().to_ascii_lowercase())
                    .filter(|r| !r.is_empty() && !self.is_self_uri(r))
                    .collect();
                let member_removed = self
                    .group_members
                    .get(gid)
                    .is_some_and(|prev| prev.iter().any(|m| !current_members.contains(m)));
                if member_removed {
                    if let Err(err) = self.sender_keys.rotate_on_membership_changed(gid, 1) {
                        return (
                            BridgeEvent::SendFailed {
                                request_id,
                                chat_id: chat_id.to_owned(),
                                guid: client_temp_guid.to_owned(),
                                reason: err.safe_message(),
                                can_fallback_sms: false,
                            },
                            json!({ "ok": false }),
                        );
                    }
                }
                insert_bounded_map(
                    &mut self.group_members,
                    &mut self.group_members_order,
                    gid.to_owned(),
                    current_members,
                );
                let dev_tokens: Vec<Vec<u8>> =
                    live_targets.iter().map(|t| t.push_token.clone()).collect();
                let bundle = match self.sender_keys.prepare_distribution(gid, 1, &dev_tokens) {
                    Ok(b) => b,
                    Err(err) => {
                        return (
                            BridgeEvent::SendFailed {
                                request_id,
                                chat_id: chat_id.to_owned(),
                                guid: client_temp_guid.to_owned(),
                                reason: err.safe_message(),
                                can_fallback_sms: false,
                            },
                            json!({ "ok": false }),
                        );
                    }
                };
                if let Some(live) = &mut self.live {
                    if !bundle.pending_tokens.is_empty() {
                        let pending_set: HashSet<&[u8]> =
                            bundle.pending_tokens.iter().map(Vec::as_slice).collect();
                        let pending_devs: Vec<DeviceTarget> = live_targets
                            .iter()
                            .filter(|t| pending_set.contains(t.push_token.as_slice()))
                            .cloned()
                            .collect();
                        let dist_inner = WiredSenderKeyEngine::wrap_pairwise_distribution_inner(
                            &bundle.material_bplist,
                            gid,
                        );
                        let mut delivered = Vec::new();
                        for dev in &pending_devs {
                            let (dist_uuid, _) = random_uuid();
                            match live.messenger.send_encrypted_command_on_topic(
                                TOPIC_MADRID,
                                100,
                                &dist_uuid,
                                std::slice::from_ref(dev),
                                false,
                                &[],
                                |_| Ok(Some(dist_inner.to_vec())),
                            ) {
                                Ok(sent) if sent > 0 => delivered.push(dev.push_token.clone()),
                                Ok(_) => {}
                                Err(err) => {
                                    if !delivered.is_empty() {
                                        self.sender_keys.mark_distributed(gid, &delivered);
                                    }
                                    let berr = BridgeError::from(err);
                                    return (
                                        BridgeEvent::SendFailed {
                                            request_id,
                                            chat_id: chat_id.to_owned(),
                                            guid: client_temp_guid.to_owned(),
                                            reason: berr.safe_message(),
                                            can_fallback_sms: false,
                                        },
                                        json!({ "ok": false }),
                                    );
                                }
                            }
                        }
                        if !delivered.is_empty() {
                            self.sender_keys.mark_distributed(gid, &delivered);
                        }
                        if delivered.len() != pending_devs.len() {
                            return (
                                BridgeEvent::SendFailed {
                                    request_id,
                                    chat_id: chat_id.to_owned(),
                                    guid: client_temp_guid.to_owned(),
                                    reason: format!(
                                        "sender-key pairwise distribution reached {}/{} pending devices",
                                        delivered.len(),
                                        pending_devs.len()
                                    ),
                                    can_fallback_sms: false,
                                },
                                json!({ "ok": false }),
                            );
                        }
                    }
                }
                match self.sender_keys.seal_group_payload(gid, &inner_bytes) {
                    Ok(sealed) => {
                        if self.live.is_some() {
                            let uuid_bytes =
                                parse_uuid_bytes(&msg.id).unwrap_or_else(|_| random_uuid().0);
                            if let Err(err) = self.send_live_encrypted_checked(
                                "send_message(sender_key)",
                                100,
                                &uuid_bytes,
                                &live_targets,
                                true,
                                &wire_extras,
                                &sealed.wire_bplist,
                            ) {
                                return (
                                    BridgeEvent::SendFailed {
                                        request_id,
                                        chat_id: chat_id.to_owned(),
                                        guid: client_temp_guid.to_owned(),
                                        reason: err.safe_message(),
                                        can_fallback_sms: self.sms_relay.is_ready(),
                                    },
                                    json!({ "ok": false }),
                                );
                            }
                        }
                        sender_key_used = true;
                        sender_key_index = Some(sealed.key_index);
                    }
                    Err(err) => {
                        return (
                            BridgeEvent::SendFailed {
                                request_id,
                                chat_id: chat_id.to_owned(),
                                guid: client_temp_guid.to_owned(),
                                reason: err.safe_message(),
                                can_fallback_sms: false,
                            },
                            json!({ "ok": false }),
                        );
                    }
                }
            }
        } else if self.live.is_some() {
            let res: BridgeResult<()> = if wire_extras.is_empty() {
                self.send_live_message_checked("send_message", &msg, &live_targets)
                    .map(|_| ())
            } else {
                let uuid_bytes = parse_uuid_bytes(&msg.id).unwrap_or_else(|_| random_uuid().0);
                self.send_live_encrypted_checked(
                    "send_message",
                    100,
                    &uuid_bytes,
                    &live_targets,
                    true,
                    &wire_extras,
                    &inner_bytes,
                )
                .map(|_| ())
            };
            if let Err(err) = res {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: self.sms_relay.is_ready(),
                    },
                    json!({ "ok": false }),
                );
            }
        }

        // Send succeeded — now record StatusKit Focus "Notify Anyway" overrides.
        if notify_anyway_applied {
            let ts_now = now_unix_s();
            for r in &notify_anyway_targets {
                self.statuskit.record_notify_anyway(r, ts_now);
            }
        }

        let wire_guid = msg.id.clone();
        insert_bounded_map(
            &mut self.outbound_messages,
            &mut self.outbound_order,
            wire_guid.clone(),
            OutboundMessageRecord {
                chat_id: chat_id.to_owned(),
                service: ServiceKind::IMessage,
                text: text.to_owned(),
                recipients: effective_recipients,
                group_id: group_id.map(str::to_owned),
                encryption: encryption_tier,
                wire_guid: None,
            },
        );
        // Also alias `client_temp_guid` -> same record so retries by temp GUID resolve cleanly.
        insert_bounded_map(
            &mut self.outbound_messages,
            &mut self.outbound_order,
            client_temp_guid.to_owned(),
            OutboundMessageRecord {
                chat_id: chat_id.to_owned(),
                service: ServiceKind::IMessage,
                text: text.to_owned(),
                recipients: msg.participants.clone(),
                group_id: group_id.map(str::to_owned),
                encryption: encryption_tier,
                wire_guid: None,
            },
        );

        let ev = BridgeEvent::SendConfirmed {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: wire_guid.clone(),
            service: ServiceKind::IMessage,
        };
        let meta = json!({
            "wire_guid": wire_guid,
            "encryption": encryption_tier.as_tag(),
            "sender_key_used": sender_key_used,
            "sender_key_index": sender_key_index,
            "notify_anyway_applied": notify_anyway_applied,
            "notify_anyway_wire_flag": notify_anyway_applied,
            "inner_payload_bytes": inner_bytes.len(),
        });
        (ev, meta)
    }

    /// Upload a validated local file via MMCS and send an attachment message
    /// (with optional caption and inline reply). In `--local-loopback` mode,
    /// validates & persists a `0600` local copy into `<state_dir>/attachments/`
    /// and emits a realistic `AttachmentSent` + `SendConfirmed` pair.
    #[allow(clippy::too_many_arguments)]
    pub fn send_attachment(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        service: ServiceKind,
        file_path: &str,
        caption: Option<&str>,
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
        if let Err(err) = self.require_transport("send_attachment") {
            return failed(err.safe_message(), false);
        }
        if chat_id.trim().is_empty() || client_temp_guid.trim().is_empty() {
            return failed(
                "chat_id and client_temp_guid must be non-empty".into(),
                false,
            );
        }
        if service != ServiceKind::IMessage {
            return failed(
                "attachment MMCS upload is supported for iMessage chats".into(),
                false,
            );
        }

        let (filename, data) = match read_validated_attachment_file(file_path) {
            Ok(pair) => pair,
            Err(err) => return failed(err.safe_message(), false),
        };

        let clean_caption = caption
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned);

        if self.has_live_context() {
            return self.send_attachment_live(
                request_id,
                chat_id,
                client_temp_guid,
                &filename,
                &data,
                clean_caption.as_deref(),
                reply_to_guid,
                recipients,
                group_id,
            );
        }

        let (mime_type, _uti, kind) = guess_attachment_mime_and_uti(&filename, &data);
        let (width_px, height_px) = parse_image_dimensions(&data)
            .map(|(w, h)| (w.min(100_000), h.min(100_000)))
            .unwrap_or((0, 0));

        let mut effective_recipients: Vec<String> = recipients
            .iter()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect();
        if effective_recipients.is_empty() {
            effective_recipients.push(chat_id.to_owned());
        }

        self.next_msg_id = self.next_msg_id.saturating_add(1);
        let wire_guid = if client_temp_guid.len() == 36 && parse_uuid_bytes(client_temp_guid).is_ok()
        {
            client_temp_guid.to_ascii_uppercase()
        } else {
            random_uuid().1
        };
        let attachment_guid = format!("{wire_guid}:0");
        let local_name = match self.state_dir.as_deref() {
            Some(dir) if !dir.trim().is_empty() => {
                match crate::live_courier::save_attachment(
                    Path::new(dir),
                    &wire_guid,
                    0,
                    &filename,
                    &data,
                ) {
                    Ok(name) => name,
                    Err(err) => return failed(err.safe_message(), false),
                }
            }
            _ => String::new(),
        };

        let encryption_tier = if self.pq3_active {
            EncryptionTier::Pq3Tetra
        } else {
            EncryptionTier::NgmEc
        };

        let record = OutboundMessageRecord {
            chat_id: chat_id.to_owned(),
            service,
            text: clean_caption.unwrap_or_default(),
            recipients: effective_recipients,
            group_id: group_id.map(str::to_owned),
            encryption: encryption_tier,
            wire_guid: Some(wire_guid.clone()),
        };
        for key in [wire_guid.as_str(), client_temp_guid] {
            insert_bounded_map(
                &mut self.outbound_messages,
                &mut self.outbound_order,
                key.to_owned(),
                record.clone(),
            );
        }

        let att_event = BridgeEvent::AttachmentSent {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: wire_guid.clone(),
            attachment_guid: attachment_guid.clone(),
            local_name: local_name.clone(),
            filename: filename.clone(),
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
            service,
        };
        (
            Some(att_event),
            confirmed,
            json!({
                "wire_guid": wire_guid,
                "attachment_guid": attachment_guid,
                "local_name": local_name,
                "size_bytes": data.len(),
                "width_px": width_px,
                "height_px": height_px,
                "encryption": encryption_tier.as_tag(),
            }),
        )
    }

    /// Send an audio/voice message (`send_audio_message`) reading only a validated regular file
    /// from `audio_path` inside the audited Rust worker.
    #[allow(clippy::too_many_arguments)]
    pub fn send_audio_message(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        service: ServiceKind,
        audio_path: &str,
        duration_ms: u64,
        peaks: &[u8],
        reply_to_guid: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
    ) -> (Option<BridgeEvent>, BridgeEvent, Value) {
        if let Err(err) = self.require_transport("send_audio_message") {
            return (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if chat_id.trim().is_empty() || client_temp_guid.trim().is_empty() {
            return (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "chat_id and client_temp_guid must be non-empty".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if let Some(prev) = self.outbound_messages.get(client_temp_guid) {
            if prev.chat_id != chat_id {
                return (
                    None,
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: "duplicate client_temp_guid already bound to a different chat"
                            .into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        }
        if service != ServiceKind::IMessage {
            return (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "audio messages are currently supported only over iMessage".into(),
                    can_fallback_sms: self.sms_relay.is_ready(),
                },
                json!({ "ok": false }),
            );
        }

        let (audio_bytes, ext, clean_name) = match live::validate_and_read_audio_file(audio_path) {
            Ok(v) => v,
            Err(reason) => {
                return (
                    None,
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason,
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };

        if self.has_live_context() {
            return self.send_audio_message_live(
                request_id,
                chat_id,
                client_temp_guid,
                audio_bytes,
                ext,
                duration_ms,
                peaks,
                reply_to_guid,
                recipients,
                group_id,
            );
        }

        let effective_recipients: Vec<String> = if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };
        let live_targets = self.resolve_live_targets(&effective_recipients);
        if self.live.is_some() && live_targets.is_empty() {
            return (
                None,
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "no resolved IDS recipient devices in live courier cache".into(),
                    can_fallback_sms: self.sms_relay.is_ready(),
                },
                json!({ "ok": false }),
            );
        }
        let encryption_tier = if self.live.is_some() {
            Self::effective_live_encryption_tier(&live_targets)
        } else if self.pq3_active {
            EncryptionTier::Pq3Tetra
        } else {
            EncryptionTier::NgmEc
        };
        let wire_guid = format!("WIRE-{}", client_temp_guid.trim());
        let rec = OutboundMessageRecord {
            chat_id: chat_id.to_owned(),
            service: ServiceKind::IMessage,
            text: String::new(),
            recipients: effective_recipients,
            group_id: group_id.map(str::to_owned),
            encryption: encryption_tier,
            wire_guid: Some(wire_guid.clone()),
        };
        insert_bounded_map(
            &mut self.outbound_messages,
            &mut self.outbound_order,
            wire_guid.clone(),
            rec.clone(),
        );
        insert_bounded_map(
            &mut self.outbound_messages,
            &mut self.outbound_order,
            client_temp_guid.to_owned(),
            rec,
        );
        let (_, mime_type, _) = live::audio_mime_and_uti_for_ext(ext);
        let local_name = match self.state_dir.clone() {
            Some(dir) => crate::live_courier::save_attachment(
                Path::new(&dir),
                &wire_guid,
                0,
                &clean_name,
                &audio_bytes,
            )
            .unwrap_or_default(),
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
            filename: clean_name,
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
                wire_guid: wire_guid.clone(),
                service: ServiceKind::IMessage,
            },
            json!({
                "wire_guid": wire_guid,
                "attachment_guid": attachment_guid,
                "local_name": local_name,
                "duration_ms": duration_ms,
                "peaks_len": peaks.len(),
                "encryption": encryption_tier.as_tag(),
                "bytes": audio_bytes.len(),
            }),
        )
    }

    /// Schedule a Send Later (`DelayedSending`: `st=2`, `sd=Date`) message and
    /// mirror it to CloudKit `scheduledMessageZone` under PCS encryption.
    #[allow(clippy::too_many_arguments)]
    pub fn schedule_send_later(
        &mut self,
        request_id: u64,
        chat_id: &str,
        client_temp_guid: &str,
        service: ServiceKind,
        text: &str,
        send_at_unix_s: u64,
        recipients: &[String],
        group_id: Option<&str>,
    ) -> (BridgeEvent, Value) {
        if let Err(err) = self.require_transport("schedule_send_later") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if self.is_live_configured() {
            // Apple only holds scheduled messages for registered CloudKit devices, so
            // the daemon keeps the message and sends it when it is due.
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: SCHEDULE_LOCALLY.into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if let Err(err) = self.require_cloudkit_transport("schedule_send_later") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if service != ServiceKind::IMessage {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "Send Later (DelayedSending) is only supported over iMessage".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if chat_id.trim().is_empty() || client_temp_guid.trim().is_empty() {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: "chat_id and client_temp_guid must be non-empty".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        let participants = if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };
        let gid = group_id.unwrap_or_default().to_owned();
        let (msg, wire_inner) = match build_send_later_immessage(
            None,
            text,
            participants.clone(),
            self.self_handle.clone(),
            gid.clone(),
            send_at_unix_s,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };

        if self.live.is_some() {
            let live_targets = self.resolve_live_targets(&participants);
            if let Err(err) =
                self.send_live_message_checked("schedule_send_later", &msg, &live_targets)
            {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: client_temp_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        }

        let wire_guid = msg.id.clone();
        let ck_record_name = format!("SCHED-{wire_guid}");
        let cloud_rec = ScheduledMessageCloudRecord {
            record_name: ck_record_name.clone(),
            message_guid: wire_guid.clone(),
            chat_id: chat_id.to_owned(),
            send_at_unix_s,
            schedule_state: "pending".to_owned(),
            text: text.to_owned(),
        };
        if let Err(err) = self.cloudkit.save_scheduled_message(&cloud_rec) {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: client_temp_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }

        insert_bounded_map(
            &mut self.scheduled_messages,
            &mut self.scheduled_order,
            wire_guid.clone(),
            ScheduledEntry {
                chat_id: chat_id.to_owned(),
                guid: wire_guid.clone(),
                service,
                text: text.to_owned(),
                send_at_unix_s,
                cloudkit_record_name: ck_record_name.clone(),
                cancelled: false,
            },
        );

        let ev = BridgeEvent::SendConfirmed {
            request_id,
            chat_id: chat_id.to_owned(),
            client_temp_guid: client_temp_guid.to_owned(),
            wire_guid: wire_guid.clone(),
            service,
        };
        let meta = json!({
            "wire_guid": wire_guid,
            "send_at_unix_s": send_at_unix_s,
            "schedule_type": crate::sync_commands::SCHEDULE_TYPE_SEND_LATER,
            "cloudkit_zone": crate::cloudkit_bridge::SCHEDULED_MESSAGE_ZONE,
            "cloudkit_record_name": ck_record_name,
            "wire_inner_bytes": wire_inner.len(),
        });
        (ev, meta)
    }

    /// Cancel a previously scheduled Send Later message and tombstone its CloudKit record.
    pub fn cancel_send_later(&mut self, chat_id: &str, guid: &str) -> BridgeResult<Value> {
        self.require_transport("cancel_send_later")?;
        self.require_cloudkit_transport("cancel_send_later")?;
        if chat_id.trim().is_empty() || guid.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "cancel_send_later requires non-empty chat_id and guid".into(),
            ));
        }
        let ck_record_name = match self.scheduled_messages.get(guid) {
            Some(entry) if entry.chat_id != chat_id => {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "scheduled message '{guid}' does not belong to chat '{chat_id}'"
                )));
            }
            Some(entry) if entry.cancelled => {
                return Err(BridgeError::Protocol(format!(
                    "scheduled message '{guid}' is already cancelled"
                )));
            }
            Some(entry) => entry.cloudkit_record_name.clone(),
            None => {
                return Err(BridgeError::Protocol(format!(
                    "unknown scheduled message guid '{guid}'"
                )));
            }
        };
        let control = SendLaterControlOp::Cancel {
            target_guid: guid.to_owned(),
        };
        let control_wire = encode_send_later_control(&control)?;
        let targets = self.self_sync_targets();
        if self.live.is_some() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "cancel_send_later",
                100,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &control_wire,
            )?;
        }
        if let Some(entry) = self.scheduled_messages.get_mut(guid) {
            entry.cancelled = true;
        }
        let _op = self
            .cloudkit
            .delete_record(MiCZone::ScheduledMessage, &ck_record_name)?;
        Ok(json!({
            "chat_id": chat_id,
            "guid": guid,
            "status": "cancelled",
            "cloudkit_record_name": ck_record_name,
            "control_wire_bytes": control_wire.len(),
        }))
    }

    /// Reschedule a Send Later message to `new_send_at_unix_s` and update `scheduledMessageZone`.
    pub fn reschedule_send_later(
        &mut self,
        chat_id: &str,
        guid: &str,
        new_send_at_unix_s: u64,
    ) -> BridgeResult<Value> {
        self.require_transport("reschedule_send_later")?;
        self.require_cloudkit_transport("reschedule_send_later")?;
        if chat_id.trim().is_empty() || guid.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "reschedule_send_later requires non-empty chat_id and guid".into(),
            ));
        }
        let (cloud_rec, service_tag) = match self.scheduled_messages.get(guid) {
            Some(entry) if entry.chat_id != chat_id => {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "scheduled message '{guid}' does not belong to chat '{chat_id}'"
                )));
            }
            Some(entry) if entry.cancelled => {
                return Err(BridgeError::Protocol(format!(
                    "cannot reschedule already-cancelled message '{guid}'"
                )));
            }
            Some(entry) => (
                ScheduledMessageCloudRecord {
                    record_name: entry.cloudkit_record_name.clone(),
                    message_guid: entry.guid.clone(),
                    chat_id: entry.chat_id.clone(),
                    send_at_unix_s: new_send_at_unix_s,
                    schedule_state: "rescheduled".to_owned(),
                    text: entry.text.clone(),
                },
                entry.service.as_tag(),
            ),
            None => {
                return Err(BridgeError::Protocol(format!(
                    "unknown scheduled message guid '{guid}'"
                )));
            }
        };
        let control = SendLaterControlOp::Reschedule {
            target_guid: guid.to_owned(),
            new_send_at_unix_s,
        };
        let control_wire = encode_send_later_control(&control)?;
        let targets = self.self_sync_targets();
        if self.live.is_some() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "reschedule_send_later",
                100,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &control_wire,
            )?;
        }
        if let Some(entry) = self.scheduled_messages.get_mut(guid) {
            entry.send_at_unix_s = new_send_at_unix_s;
        }
        let staged = self.cloudkit.save_scheduled_message(&cloud_rec)?;
        Ok(json!({
            "chat_id": chat_id,
            "guid": guid,
            "service": service_tag,
            "new_send_at_unix_s": new_send_at_unix_s,
            "cloudkit_record_name": staged.record_name,
            "control_wire_bytes": control_wire.len(),
        }))
    }

    /// Encode and confirm a Madrid message edit (`c = 118`, `et = 1`).
    pub fn edit_message(
        &mut self,
        request_id: u64,
        chat_id: &str,
        target_guid: &str,
        new_text: &str,
        part_index: u64,
        recipients: &[String],
    ) -> (BridgeEvent, Value) {
        if let Err(err) = self.require_transport("edit_message") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if target_guid.trim().is_empty() || new_text.is_empty() {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: "edit_message requires non-empty target_guid and new_text".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        let edit = EditPayload {
            target_guid: target_guid.to_owned(),
            part_index,
            new_text: new_text.to_owned(),
            new_html: None,
        };
        let wire = match build_edit(&edit) {
            Ok(w) => w,
            Err(err) => {
                let berr = BridgeError::from(err);
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: target_guid.to_owned(),
                        reason: berr.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };
        let effective_recips = if self.has_live_context() {
            self.live_recipients(chat_id, recipients)
        } else if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };
        let live_targets = self.resolve_live_targets(&effective_recips);
        let edit_guid = if self.live.is_some() {
            let (uuid_bytes, guid) = random_uuid();
            if let Err(err) = self.send_live_encrypted_checked(
                "edit_message",
                118,
                &uuid_bytes,
                &live_targets,
                false,
                &[],
                &wire,
            ) {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: target_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
            guid
        } else {
            random_uuid().1
        };
        (
            BridgeEvent::SendConfirmed {
                request_id,
                chat_id: chat_id.to_owned(),
                client_temp_guid: target_guid.to_owned(),
                wire_guid: edit_guid.clone(),
                service: ServiceKind::IMessage,
            },
            json!({
                "edit_guid": edit_guid,
                "target_guid": target_guid,
                "part_index": part_index,
                "wire_bytes": wire.len(),
            }),
        )
    }

    /// Encode and confirm a Madrid message unsend / retract (`c = 118`, `et = 2`).
    pub fn unsend_message(
        &mut self,
        request_id: u64,
        chat_id: &str,
        target_guid: &str,
        part_index: u64,
        recipients: &[String],
    ) -> (BridgeEvent, Value) {
        if let Err(err) = self.require_transport("unsend_message") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        if target_guid.trim().is_empty() {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: "unsend_message requires non-empty target_guid".into(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        let retract = UnsendPayload {
            target_guid: target_guid.to_owned(),
            part_index,
        };
        let wire = match build_unsend(&retract) {
            Ok(w) => w,
            Err(err) => {
                let berr = BridgeError::from(err);
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: target_guid.to_owned(),
                        reason: berr.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };
        let effective_recips = if self.has_live_context() {
            self.live_recipients(chat_id, recipients)
        } else if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };
        let live_targets = self.resolve_live_targets(&effective_recips);
        let retract_guid = if self.live.is_some() {
            let (uuid_bytes, guid) = random_uuid();
            if let Err(err) = self.send_live_encrypted_checked(
                "unsend_message",
                118,
                &uuid_bytes,
                &live_targets,
                false,
                &[],
                &wire,
            ) {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: target_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
            guid
        } else {
            random_uuid().1
        };
        (
            BridgeEvent::SendConfirmed {
                request_id,
                chat_id: chat_id.to_owned(),
                client_temp_guid: target_guid.to_owned(),
                wire_guid: retract_guid.clone(),
                service: ServiceKind::IMessage,
            },
            json!({
                "retract_guid": retract_guid,
                "target_guid": target_guid,
                "part_index": part_index,
                "wire_bytes": wire.len(),
            }),
        )
    }

    /// Encode classic (`2000..=2005`), custom emoji (`2006`), or Sticker Tapback (`2007`/`3007`).
    #[allow(clippy::too_many_arguments)]
    pub fn toggle_tapback(
        &mut self,
        request_id: u64,
        chat_id: &str,
        target_guid: &str,
        reaction_tag: &str,
        enable: bool,
        target_part: Option<u64>,
        target_text: Option<&str>,
        recipients: &[String],
        group_id: Option<&str>,
        sticker: Option<&StickerDescriptor>,
    ) -> (BridgeEvent, Value) {
        if let Err(err) = self.require_transport("toggle_tapback") {
            return (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            );
        }
        let parsed = match ReactionWireTag::parse(reaction_tag) {
            Ok(r) => r,
            Err(err) => {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: target_guid.to_owned(),
                        reason: err.safe_message(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };
        let participants = if self.has_live_context() {
            self.live_participants(&self.live_recipients(chat_id, recipients))
        } else if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };

        let wire_res: BridgeResult<(u64, Zeroizing<Vec<u8>>)> = (|| match &parsed {
            ReactionWireTag::Sticker { .. } => {
                let resolved_key = if let Some(kh) = sticker
                    .and_then(|s| s.key_handle.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(self.mmcs.copy_v1_key_internal(kh)?)
                } else {
                    None
                };
                let (payload, wire) = build_sticker_tapback_payload(
                    target_guid,
                    target_part,
                    target_text.unwrap_or(""),
                    enable,
                    participants.clone(),
                    sticker,
                    resolved_key.as_deref().copied(),
                )?;
                let guard = ZeroizeReactionGuard(payload);
                let amt = guard.0.reaction.amt(guard.0.enable);
                Ok((amt, Zeroizing::new(wire)))
            }
            _ => {
                let payload = ReactionPayload {
                    target_guid: target_guid.to_owned(),
                    target_part,
                    target_text: target_text.unwrap_or("").to_owned(),
                    reaction: parsed.to_imsg_reaction(),
                    enable,
                    participants: participants.clone(),
                    after_guid: None,
                    sender_guid: group_id.map(str::to_owned),
                    group_name: None,
                    sticker_attachment: None,
                };
                let amt = payload.reaction.amt(payload.enable);
                let wire = build_reaction(&payload)?;
                Ok((amt, Zeroizing::new(wire)))
            }
        })();

        match wire_res {
            Ok((amt, wire)) => {
                let live_targets = self.resolve_live_targets(&participants);
                let tapback_guid = if self.live.is_some() {
                    let (uuid_bytes, guid) = random_uuid();
                    if let Err(err) = self.send_live_encrypted_checked(
                        "toggle_tapback",
                        100,
                        &uuid_bytes,
                        &live_targets,
                        true,
                        &[],
                        &wire,
                    ) {
                        return (
                            BridgeEvent::SendFailed {
                                request_id,
                                chat_id: chat_id.to_owned(),
                                guid: target_guid.to_owned(),
                                reason: err.safe_message(),
                                can_fallback_sms: false,
                            },
                            json!({ "ok": false }),
                        );
                    }
                    guid
                } else {
                    random_uuid().1
                };
                (
                    BridgeEvent::SendConfirmed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        client_temp_guid: target_guid.to_owned(),
                        wire_guid: tapback_guid.clone(),
                        service: ServiceKind::IMessage,
                    },
                    json!({
                        "tapback_guid": tapback_guid,
                        "target_guid": target_guid,
                        "reaction": parsed.to_wire_tag(),
                        "enable": enable,
                        "amt": amt,
                        "wire_bytes": wire.len(),
                    }),
                )
            }
            Err(err) => (
                BridgeEvent::SendFailed {
                    request_id,
                    chat_id: chat_id.to_owned(),
                    guid: target_guid.to_owned(),
                    reason: err.safe_message(),
                    can_fallback_sms: false,
                },
                json!({ "ok": false }),
            ),
        }
    }

    /// Retry a previously failed or queued message, optionally falling back to
    /// authenticated SMS/MMS relay when `fallback_to_sms == true`.
    #[allow(clippy::too_many_arguments)]
    pub fn retry_message(
        &mut self,
        request_id: u64,
        chat_id: &str,
        guid: &str,
        fallback_to_sms: bool,
        recipients: &[String],
        group_id: Option<&str>,
        reply_to_guid: Option<&str>,
        text: Option<&str>,
    ) -> (BridgeEvent, Value) {
        let saved = self.outbound_messages.get(guid).cloned();
        if let Some(ref s) = saved {
            if !chat_id.trim().is_empty() && s.chat_id != chat_id {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: chat_id.to_owned(),
                        guid: guid.to_owned(),
                        reason: "retry_message chat_id does not match original message chat_id"
                            .into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        }
        let resolved_chat_id = if chat_id.trim().is_empty() {
            saved
                .as_ref()
                .map(|m| m.chat_id.as_str())
                .unwrap_or(chat_id)
        } else {
            chat_id
        };
        let resolved_text = match (&saved, text) {
            (Some(m), Some(t)) if t != m.text => {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: resolved_chat_id.to_owned(),
                        guid: guid.to_owned(),
                        reason: "retry_message text does not match original saved message".into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
            (Some(m), _) => m.text.clone(),
            (None, Some(t)) => t.to_owned(),
            (None, None) => {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: resolved_chat_id.to_owned(),
                        guid: guid.to_owned(),
                        reason: "retry_message: unknown guid and no message text supplied".into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
        };
        let resolved_recipients = if let Some(s) = &saved {
            if !recipients.is_empty()
                && recipients != s.recipients.as_slice()
                && !(self.has_live_context()
                    && self.live_recipients(chat_id, recipients) == s.recipients)
            {
                return (
                    BridgeEvent::SendFailed {
                        request_id,
                        chat_id: resolved_chat_id.to_owned(),
                        guid: guid.to_owned(),
                        reason: "retry_message recipients do not match original saved message"
                            .into(),
                        can_fallback_sms: false,
                    },
                    json!({ "ok": false }),
                );
            }
            s.recipients.clone()
        } else if !recipients.is_empty() {
            recipients.to_vec()
        } else {
            vec![resolved_chat_id.to_owned()]
        };
        let target_service = if fallback_to_sms {
            ServiceKind::Sms
        } else {
            saved
                .as_ref()
                .map(|m| m.service)
                .unwrap_or(ServiceKind::IMessage)
        };
        let group_id = saved
            .as_ref()
            .and_then(|m| m.group_id.clone())
            .or_else(|| group_id.map(str::to_owned));

        self.send_message(
            request_id,
            resolved_chat_id,
            guid,
            target_service,
            &resolved_text,
            reply_to_guid,
            &resolved_recipients,
            group_id.as_deref(),
            false,
            false,
        )
    }

    /// Query peer reachability (`pq3` / `ngm` / `rcs` / `sms` / `unreachable` / `unknown`).
    ///
    /// Never fabricates `ReachablePq3` in `TransportMode::LiveRequired` when no
    /// live IDS cache entry exists.
    pub fn query_reachability(&mut self, request_id: u64, handle_uri: &str) -> BridgeEvent {
        if self.has_live_context() {
            return self.query_reachability_live(request_id, handle_uri);
        }
        let trimmed = handle_uri.trim();
        let lower = trimmed.to_ascii_lowercase();
        let reach = if let Some(&cached) = self.reachability.get(&lower) {
            cached
        } else if trimmed.is_empty() {
            PeerReachability::Unreachable
        } else if let Some(live) = &self.live {
            let matching: Vec<&DeviceTarget> = live
                .cached_targets
                .iter()
                .filter(|t| {
                    t.participant.trim().eq_ignore_ascii_case(trimmed)
                        || t.linked_uris
                            .iter()
                            .any(|lu| lu.trim().eq_ignore_ascii_case(trimmed))
                })
                .collect();
            if matching.iter().any(|t| t.tetra.is_some()) {
                PeerReachability::ReachablePq3
            } else if matching.iter().any(|t| t.ngm.is_some()) {
                PeerReachability::ReachableNgm
            } else {
                PeerReachability::Unknown
            }
        } else if self.mode == TransportMode::LiveRequired {
            PeerReachability::Unknown
        } else if trimmed.contains('@') || trimmed.starts_with("mailto:") {
            if self.pq3_active {
                PeerReachability::ReachablePq3
            } else {
                PeerReachability::ReachableNgm
            }
        } else if trimmed.starts_with('+') || trimmed.starts_with("tel:") {
            if self.pq3_active {
                PeerReachability::ReachablePq3
            } else if self.sms_relay.is_ready() {
                PeerReachability::SmsOnly
            } else {
                PeerReachability::Unknown
            }
        } else {
            PeerReachability::Unknown
        };
        BridgeEvent::ReachabilityResult {
            request_id,
            handle_uri: trimmed.to_owned(),
            reachability: reach,
        }
    }

    /// Record per-chat read-receipt policy.
    pub fn set_read_receipt_policy(
        &mut self,
        chat_id: &str,
        send_receipts: bool,
    ) -> BridgeResult<()> {
        if chat_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "chat_id cannot be empty".into(),
            ));
        }
        insert_bounded_map(
            &mut self.read_receipt_policies,
            &mut self.read_receipt_order,
            chat_id.to_owned(),
            send_receipts,
        );
        Ok(())
    }

    /// Verify a peer's Contact Key Verification status (and optionally verify
    /// peer-supplied `KtGossipData` for split-view equivocation detection).
    pub fn verify_contact_key(
        &mut self,
        handle_uri: &str,
        kt_gossip_bytes: Option<&[u8]>,
    ) -> BridgeResult<BridgeEvent> {
        let status = match kt_gossip_bytes {
            Some(bytes) if !bytes.is_empty() => self.kt.check_peer_gossip(handle_uri, bytes)?,
            _ => self.kt.query_peer_status(handle_uri),
        };
        Ok(BridgeEvent::KeyVerificationUpdated {
            handle_uri: status.handle_uri,
            state: status.state,
            fingerprint_prefix: status.fingerprint_prefix,
        })
    }

    // -----------------------------------------------------------------------
    // Cross-Device Sync Commands (`c = 104, 105, 111, 119, 124/125, 127, 131/132, 160`)
    // -----------------------------------------------------------------------

    /// Whether a cross-device sync command goes onto the wire.
    ///
    /// Read state is synced with standard receipts. The other sync encodings have
    /// never been checked against real Apple devices, and a malformed delete or
    /// block could damage history elsewhere, so an account session keeps them local.
    fn transmits_sync_commands(&self) -> bool {
        self.live.is_some() && !self.has_live_context()
    }

    fn self_sync_targets(&self) -> Vec<DeviceTarget> {
        let pool: &[DeviceTarget] = if let Some(live) = &self.live {
            &live.cached_targets
        } else {
            &self.known_self_devices
        };
        filter_self_sync_targets(
            pool,
            &self.self_handle,
            &self.self_aliases,
            self.push_token(),
        )
        .into_iter()
        .cloned()
        .collect()
    }

    pub fn send_sync_peer_message(&mut self, payload: &PeerSyncPayload) -> BridgeResult<Value> {
        self.require_transport("send_sync_peer_message")?;
        let wire = encode_peer_sync(payload)?;
        let targets = self.self_sync_targets();
        if self.transmits_sync_commands() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "send_sync_peer_message",
                CMD_SYNC_PEER_MESSAGE,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &wire,
            )?;
        }
        Ok(json!({
            "command": CMD_SYNC_PEER_MESSAGE,
            "guid": payload.guid,
            "chat_id": payload.chat_id,
            "self_target_count": targets.len(),
            "wire_bytes": wire.len(),
        }))
    }

    pub fn send_sync_read_state(
        &mut self,
        payload: &ReadSyncPayload,
        send_read_receipt: bool,
    ) -> BridgeResult<Value> {
        self.require_transport("send_sync_read_state")?;
        if self.has_live_context() {
            return self.send_read_live(payload, send_read_receipt);
        }
        let wire = encode_read_sync(payload)?;
        let targets = self.self_sync_targets();
        if self.live.is_some() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "send_sync_read_state",
                CMD_SYNC_READ_STATE,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &wire,
            )?;
        }
        Ok(json!({
            "command": CMD_SYNC_READ_STATE,
            "chat_id": payload.chat_id,
            "last_read_guid": payload.last_read_guid,
            "self_target_count": targets.len(),
            "wire_bytes": wire.len(),
        }))
    }

    pub fn send_sync_delete(&mut self, payload: &DeleteSyncPayload) -> BridgeResult<Value> {
        self.require_transport("send_sync_delete")?;
        if payload.recoverable {
            self.require_cloudkit_transport("send_sync_delete")?;
        }
        let wire = encode_delete_sync(payload)?;
        let targets = self.self_sync_targets();
        // Transmit live c=119 sync BEFORE mutating local CloudKit staging state so
        // a failed transport send cannot leave partial state behind.
        if self.transmits_sync_commands() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "send_sync_delete",
                CMD_SYNC_DELETE,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &wire,
            )?;
        }
        let recoverable_record_name = if payload.recoverable {
            let (rec, _staged) = self.cloudkit.save_recoverable_delete(
                &payload.chat_id,
                payload.message_guids.clone(),
                payload.deleted_at_unix_s,
            )?;
            Some(rec.record_name)
        } else {
            None
        };
        Ok(json!({
            "command": CMD_SYNC_DELETE,
            "chat_id": payload.chat_id,
            "recoverable": payload.recoverable,
            "recoverable_record_name": recoverable_record_name,
            "self_target_count": targets.len(),
            "wire_bytes": wire.len(),
        }))
    }

    pub fn send_sync_mark_unread(
        &mut self,
        payload: &MarkUnreadSyncPayload,
    ) -> BridgeResult<Value> {
        self.require_transport("send_sync_mark_unread")?;
        let (cmd, wire) = encode_mark_unread_sync(payload)?;
        let targets = self.self_sync_targets();
        if self.transmits_sync_commands() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "send_sync_mark_unread",
                cmd,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &wire,
            )?;
        }
        Ok(json!({
            "command": cmd,
            "chat_id": payload.chat_id,
            "unread": payload.unread,
            "self_target_count": targets.len(),
            "wire_bytes": wire.len(),
        }))
    }

    pub fn send_sync_nickname(
        &mut self,
        nickname_record_id: String,
        action: &str,
        first_name: Option<String>,
        last_name: Option<String>,
        audience_handles: Vec<String>,
        poster_sha256_hex: Option<String>,
    ) -> BridgeResult<Value> {
        self.require_transport("send_sync_nickname")?;
        let parsed_action = NicknameSyncAction::parse(action)?;
        let payload = NicknameSyncPayload {
            nickname_record_id: nickname_record_id.clone(),
            action: parsed_action,
            first_name,
            last_name,
            audience_handles,
            poster_sha256_hex,
            record_key_bytes: None,
        };
        let wire = encode_nickname_sync(&payload)?;
        let targets = self.self_sync_targets();
        if self.transmits_sync_commands() {
            let (uuid_bytes, _) = random_uuid();
            self.send_live_encrypted_checked(
                "send_sync_nickname",
                CMD_SYNC_NICKNAME,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &wire,
            )?;
        }
        Ok(json!({
            "command": CMD_SYNC_NICKNAME,
            "nickname_record_id": nickname_record_id,
            "action": parsed_action.as_str(),
            "self_target_count": targets.len(),
            "wire_bytes": wire.len(),
        }))
    }

    pub fn send_spam_report(
        &mut self,
        chat_id: &str,
        message_guid: &str,
        reported_sender: &str,
        reason: &str,
        block_sender: bool,
    ) -> BridgeResult<Value> {
        self.require_transport("send_spam_report")?;
        let parsed_reason = SpamReportReason::parse(reason)?;
        let (uuid_bytes, report_guid) = random_uuid();
        let report = SpamReportPayload {
            report_guid: report_guid.clone(),
            chat_id: chat_id.to_owned(),
            message_guid: message_guid.to_owned(),
            reported_sender: reported_sender.to_owned(),
            reason: parsed_reason,
            block_sender,
            timestamp_ns: now_unix_ns(),
        };
        let report_wire = encode_spam_report(&report)?;
        let targets = self.self_sync_targets();
        if self.transmits_sync_commands() {
            self.send_live_encrypted_checked(
                "send_spam_report",
                CMD_REPORT_SPAM,
                &uuid_bytes,
                &targets,
                false,
                &[],
                &report_wire,
            )?;
        }
        if block_sender {
            insert_bounded_set(
                &mut self.blocked_senders,
                &mut self.blocked_order,
                reported_sender.trim().to_ascii_lowercase(),
            );
        }
        Ok(json!({
            "command": CMD_REPORT_SPAM,
            "report_guid": report_guid,
            "message_guid": message_guid,
            "blocked": block_sender,
            "ack_received": false,
            "self_target_count": targets.len(),
            "report_wire_bytes": report_wire.len(),
        }))
    }

    /// Emit explicit `c = 160` server-storage flush ack strictly AFTER Blood's
    /// durable SQLite WAL commit, transmitting the exact encoded envelope when live.
    pub fn flush_storage_ack(&mut self, committed_count: u64) -> BridgeResult<Value> {
        self.require_transport("flush_storage_ack")?;
        let msg_id = self.next_msg_id_u32();
        let (ack, wire) = encode_storage_flush_ack(None, u64::from(msg_id), committed_count)?;
        let transmit = self.transmits_sync_commands();
        if let Some(live) = self.live.as_mut().filter(|_| transmit) {
            live.messenger
                .courier
                .send_message(TOPIC_MADRID, &wire, msg_id)?;
        }
        Ok(json!({
            "command": crate::sync_commands::CMD_STORAGE_FLUSH_ACK,
            "uuid": ack.uuid,
            "msg_id": ack.msg_id,
            "committed_count": ack.committed_count,
            "wire_bytes": wire.len(),
        }))
    }

    /// Emit an Audio Message Saved receipt (`c = 104`) and corresponding
    /// `DeliveryUpdated { status: Saved }` event.
    pub fn send_audio_saved_receipt(
        &mut self,
        chat_id: &str,
        guid: &str,
        recipients: &[String],
    ) -> BridgeResult<(BridgeEvent, Value)> {
        self.require_transport("send_audio_saved_receipt")?;
        if guid.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "send_audio_saved_receipt requires non-empty guid".into(),
            ));
        }
        let recips = if self.has_live_context() {
            self.live_recipients(chat_id, recipients)
        } else if recipients.is_empty() {
            vec![chat_id.to_owned()]
        } else {
            recipients.to_vec()
        };
        let msg_id = self.next_msg_id_u32();
        let targets: Vec<DeviceTarget> = if self.live.is_some() {
            let resolved = self.resolve_live_targets(&recips);
            if resolved.is_empty() {
                return Err(BridgeError::Protocol(
                    "no resolved IDS targets for send_audio_saved_receipt".into(),
                ));
            }
            resolved
        } else {
            recips
                .into_iter()
                .enumerate()
                .map(|(i, p)| DeviceTarget {
                    push_token: Sha256::digest(format!("offline-target:{i}:{p}")).to_vec(),
                    participant: p,
                    session_token: Vec::new(),
                    identity: IdsPublicIdentity {
                        ec_public: Vec::new(),
                        rsa_public_der: Vec::new(),
                    },
                    ngm: None,
                    tetra: None,
                    capabilities: PeerCapabilities::default(),
                    linked_uris: Vec::new(),
                })
                .collect()
        };
        let env = encode_audio_saved_receipt(
            guid,
            &self.self_handle,
            self.push_token(),
            &targets,
            u64::from(msg_id),
        )?;
        if let Some(live) = &mut self.live {
            let bytes = env.as_deref().ok_or_else(|| {
                BridgeError::Protocol("c=104 audio saved receipt produced empty envelope".into())
            })?;
            live.messenger
                .courier
                .send_message(TOPIC_MADRID, bytes, msg_id)?;
        }
        let ts = now_unix_ns();
        let ev = BridgeEvent::DeliveryUpdated {
            chat_id: chat_id.to_owned(),
            guid: guid.to_owned(),
            status: DeliveryStatusTag::Saved,
            timestamp_ns: ts,
        };
        let meta = json!({
            "command": crate::sync_commands::CMD_AUDIO_SAVED_RECEIPT,
            "guid": guid,
            "msg_id": msg_id,
            "target_count": targets.len(),
            "wire_bytes": env.as_ref().map(Vec::len).unwrap_or(0),
        });
        Ok((ev, meta))
    }

    /// Emit an Audio Message Played receipt (`c = 103`) and corresponding
    /// `DeliveryUpdated { status: Played }` event.
    pub fn send_played_receipt(
        &mut self,
        chat_id: &str,
        guid: &str,
        recipients: &[String],
    ) -> BridgeResult<(BridgeEvent, Value)> {
        self.require_transport("send_played_receipt")?;
        let trimmed_guid = guid.trim();
        if trimmed_guid.is_empty()
            || trimmed_guid.len() > 128
            || trimmed_guid.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(BridgeError::InvalidFieldValue(
                "send_played_receipt requires valid non-empty guid".into(),
            ));
        }
        let recips: Vec<String> = if self.has_live_context() {
            self.live_recipients(chat_id, recipients)
        } else if recipients.is_empty() {
            let trimmed_chat = chat_id.trim();
            if trimmed_chat.is_empty() {
                return Err(BridgeError::InvalidFieldValue(
                    "send_played_receipt requires chat_id or recipients".into(),
                ));
            }
            vec![trimmed_chat.to_owned()]
        } else {
            recipients
                .iter()
                .map(|r| r.trim())
                .filter(|r| !r.is_empty() && !r.bytes().any(|b| b < 0x20 || b == 0x7F))
                .map(str::to_owned)
                .collect()
        };
        if recips.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "send_played_receipt requires at least one valid recipient".into(),
            ));
        }
        let msg_id = self.next_msg_id_u32();
        let targets: Vec<DeviceTarget> = if self.live.is_some() {
            let resolved = self.resolve_live_targets(&recips);
            if resolved.is_empty() {
                return Err(BridgeError::Protocol(
                    "no resolved IDS targets for send_played_receipt".into(),
                ));
            }
            resolved
        } else {
            recips
                .into_iter()
                .enumerate()
                .map(|(i, p)| DeviceTarget {
                    push_token: Sha256::digest(format!("offline-target:{i}:{p}")).to_vec(),
                    participant: p,
                    session_token: Vec::new(),
                    identity: IdsPublicIdentity {
                        ec_public: Vec::new(),
                        rsa_public_der: Vec::new(),
                    },
                    ngm: None,
                    tetra: None,
                    capabilities: PeerCapabilities::default(),
                    linked_uris: Vec::new(),
                })
                .collect()
        };
        let wire_bytes = if let Some(live) = &mut self.live {
            live.messenger.send_played_receipt(trimmed_guid, &targets)?;
            0usize
        } else {
            let env = encode_played_receipt(
                trimmed_guid,
                &self.self_handle,
                self.push_token(),
                &targets,
                u64::from(msg_id),
            )?;
            env.as_ref().map(Vec::len).unwrap_or(0)
        };
        let ts = now_unix_ns();
        let ev = BridgeEvent::DeliveryUpdated {
            chat_id: chat_id.to_owned(),
            guid: trimmed_guid.to_owned(),
            status: DeliveryStatusTag::Played,
            timestamp_ns: ts,
        };
        let meta = json!({
            "command": CMD_PLAYED_RECEIPT,
            "guid": trimmed_guid,
            "msg_id": msg_id,
            "target_count": targets.len(),
            "wire_bytes": wire_bytes,
        });
        Ok((ev, meta))
    }

    /// Dispatch a raw inbound macOS 27.2 sync/control command into typed events
    /// and local state updates.
    ///
    /// Security invariant: self-sync & storage-ack commands (`c = 105, 111, 119,
    /// 124, 125, 127, 131, 132, 160`) MUST originate from an authenticated own
    /// sibling device (`authenticated_self_device == true`) or are rejected
    /// fail-closed with `BridgeError::SecurityViolation`.
    pub fn ingest_incoming_sync_command(
        &mut self,
        cmd: u64,
        payload: &[u8],
        authenticated_self_device: bool,
    ) -> BridgeResult<Vec<BridgeEvent>> {
        let requires_self_device = matches!(
            cmd,
            crate::sync_commands::CMD_SYNC_PEER_MESSAGE
                | crate::sync_commands::CMD_SYNC_READ_STATE
                | crate::sync_commands::CMD_SYNC_DELETE
                | crate::sync_commands::CMD_SYNC_MARK_UNREAD
                | crate::sync_commands::CMD_SYNC_CHAT_STATE
                | crate::sync_commands::CMD_SYNC_NICKNAME
                | crate::sync_commands::CMD_REPORT_SPAM
                | crate::sync_commands::CMD_REPORT_SPAM_ACK
                | crate::sync_commands::CMD_STORAGE_FLUSH_ACK
        );
        if requires_self_device && !authenticated_self_device {
            return Err(BridgeError::SecurityViolation(format!(
                "rejected unauthenticated self-sync command c={cmd} from non-self sender"
            )));
        }
        let decoded = dispatch_sync_command(cmd, payload)?;
        let mut emitted = Vec::new();
        match &decoded {
            DecodedSyncCommand::AudioSaved(r) => {
                emitted.push(BridgeEvent::DeliveryUpdated {
                    chat_id: r.sender.clone(),
                    guid: r.guid.clone(),
                    status: DeliveryStatusTag::Saved,
                    timestamp_ns: now_unix_ns(),
                });
            }
            DecodedSyncCommand::DeleteSync(d) if d.recoverable => {
                self.require_cloudkit_transport("ingest_incoming_sync_delete_recoverable")?;
                self.cloudkit.save_recoverable_delete(
                    &d.chat_id,
                    d.message_guids.clone(),
                    d.deleted_at_unix_s,
                )?;
            }
            DecodedSyncCommand::SpamReport(s) if s.block_sender => {
                insert_bounded_set(
                    &mut self.blocked_senders,
                    &mut self.blocked_order,
                    s.reported_sender.trim().to_ascii_lowercase(),
                );
            }
            _ => {}
        }
        emitted.push(BridgeEvent::SyncCommandReceived {
            command: cmd,
            summary: decoded.to_safe_json(),
        });
        Ok(emitted)
    }

    // -----------------------------------------------------------------------
    // Verified Live / Loopback Subsystem Dispatch Helpers
    // -----------------------------------------------------------------------

    /// Enforce fail-closed CloudKit transport availability in `LiveRequired` mode.
    pub fn require_cloudkit_transport(&self, op: &str) -> BridgeResult<()> {
        if self.mode == TransportMode::LiveRequired {
            return Err(BridgeError::NotConnected(format!(
                "{op} requires an authenticated live CloudKit client (TransportMode::LiveRequired)"
            )));
        }
        Ok(())
    }

    /// Apply a `c = 145` Text Message Forwarding confirmation arriving strictly
    /// from the authenticated `com.apple.private.alloy.sms` courier transport
    /// (never exposed to untrusted IPC clients).
    pub fn apply_verified_sms_relay_confirm(
        &mut self,
        resp: &SmsRelayEnableResponse,
        refreshed_devices: Option<Vec<SmsRelayDevice>>,
    ) -> BridgeResult<bool> {
        self.sms_relay
            .apply_enable_response(resp, refreshed_devices)
    }

    fn resolve_live_discovered_sms_targets(&self) -> Vec<DeviceTarget> {
        let Some(live) = &self.live else {
            return Vec::new();
        };
        let discovered_tokens: HashSet<&[u8]> = self
            .sms_relay
            .discovered_devices()
            .iter()
            .map(|d| d.push_token.as_slice())
            .collect();
        live.cached_targets
            .iter()
            .filter(|t| discovered_tokens.contains(t.push_token.as_slice()))
            .cloned()
            .collect()
    }

    /// Request Text Message Forwarding (`c = 142`) over live `alloy.sms` transport
    /// (or deterministic loopback when `TransportMode::LocalLoopback`).
    pub fn sms_relay_request_pairing(
        &mut self,
        device_name: Option<&str>,
    ) -> BridgeResult<(String, usize)> {
        self.require_transport("sms_relay_request_pairing")?;
        let targets = self.resolve_live_discovered_sms_targets();
        if let Some(live) = &mut self.live {
            if targets.is_empty() {
                return Err(BridgeError::SmsRelay(
                    "no discovered sibling iPhone IDS targets on com.apple.private.alloy.sms"
                        .into(),
                ));
            }
            let guid = live
                .messenger
                .request_sms_relay_enable(device_name, &targets)?;
            let wire_len = imsg::sms_reg::encode_enable_request_payload(&guid, device_name).len();
            self.sms_relay.record_live_pairing_guid(&guid);
            Ok((guid, wire_len))
        } else {
            let (guid, wire) = self.sms_relay.request_pairing(device_name)?;
            Ok((guid, wire.len()))
        }
    }

    /// Prepare and transmit an authenticated SMS (`c = 143`) or MMS (`c = 144`)
    /// through paired sibling iPhone relay targets.
    pub fn sms_relay_send(
        &mut self,
        recipients: Vec<String>,
        text: &str,
        subject: Option<String>,
        parts: Vec<SmsRelayContentPart>,
    ) -> BridgeResult<PreparedSmsRelaySend> {
        self.require_transport("sms_relay_send")?;
        let prep = self
            .sms_relay
            .prepare_send(recipients, text, subject, parts)?;
        let relay_targets = self.resolve_live_sms_relay_targets();
        if let Some(live) = &mut self.live {
            if relay_targets.is_empty() {
                return Err(BridgeError::SmsRelay(
                    "no paired sibling iPhone targets available for live SMS/MMS relay".into(),
                ));
            }
            live.messenger
                .send_sms_relay_message(&prep.outgoing, &relay_targets)?;
        }
        Ok(prep)
    }

    /// Prepare and (when live) pairwise-distribute an O(1) Group Sender Key,
    /// excluding our own push token, requiring encryptable targets, and failing
    /// closed if any pending live device fails to accept delivery.
    pub fn sender_key_distribute(
        &mut self,
        group_id: &str,
        participant_id: u64,
        device_tokens: &[Vec<u8>],
    ) -> BridgeResult<SenderKeyDistributionSummary> {
        self.require_transport("sender_key_distribute")?;
        if device_tokens.iter().any(Vec::is_empty) {
            return Err(BridgeError::InvalidFieldValue(
                "sender_key_distribute: device_tokens_hex entries cannot be empty".into(),
            ));
        }
        let own_tok = self.push_token().to_vec();
        let mut dedup_seen: HashSet<&[u8]> = HashSet::new();
        let filtered_tokens: Vec<Vec<u8>> = device_tokens
            .iter()
            .filter(|t| t.as_slice() != own_tok.as_slice() && dedup_seen.insert(t.as_slice()))
            .cloned()
            .collect();
        if !device_tokens.is_empty() && filtered_tokens.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender_key_distribute: no remote peer device tokens remaining after excluding own token".into(),
            ));
        }

        let mut bundle =
            self.sender_keys
                .prepare_distribution(group_id, participant_id, &filtered_tokens)?;
        if !bundle.pending_tokens.is_empty() {
            if let Some(live) = &mut self.live {
                let pending_set: HashSet<&[u8]> =
                    bundle.pending_tokens.iter().map(Vec::as_slice).collect();
                let mut seen_tokens: HashSet<Vec<u8>> = HashSet::new();
                let live_targets: Vec<DeviceTarget> = live
                    .cached_targets
                    .iter()
                    .filter(|t| {
                        let encryptable = t.tetra.is_some()
                            || t.ngm.is_some()
                            || !t.identity.rsa_public_der.is_empty();
                        encryptable
                            && t.push_token.as_slice() != own_tok.as_slice()
                            && pending_set.contains(t.push_token.as_slice())
                            && seen_tokens.insert(t.push_token.clone())
                    })
                    .cloned()
                    .collect();
                if live_targets.len() != pending_set.len() || live_targets.is_empty() {
                    return Err(BridgeError::Protocol(format!(
                        "sender_key_distribute: resolved {}/{} unique encryptable pending live IDS targets",
                        live_targets.len(),
                        pending_set.len()
                    )));
                }
                let dist_wire = WiredSenderKeyEngine::wrap_pairwise_distribution_inner(
                    &bundle.material_bplist,
                    group_id,
                );
                let mut delivered_tokens = Vec::new();
                for target in &live_targets {
                    let (uuid_bytes, _) = random_uuid();
                    match live.messenger.send_encrypted_command_on_topic(
                        TOPIC_MADRID,
                        100,
                        &uuid_bytes,
                        std::slice::from_ref(target),
                        false,
                        &[],
                        |_| Ok(Some(dist_wire.to_vec())),
                    ) {
                        Ok(sent) if sent > 0 => delivered_tokens.push(target.push_token.clone()),
                        Ok(_) => {}
                        Err(err) => {
                            if !delivered_tokens.is_empty() {
                                self.sender_keys
                                    .mark_distributed(group_id, &delivered_tokens);
                            }
                            return Err(BridgeError::from(err));
                        }
                    }
                }
                if !delivered_tokens.is_empty() {
                    self.sender_keys
                        .mark_distributed(group_id, &delivered_tokens);
                }
                if delivered_tokens.len() != live_targets.len() {
                    return Err(BridgeError::Protocol(format!(
                        "sender_key_distribute: pairwise delivery reached only {}/{} pending live devices",
                        delivered_tokens.len(),
                        live_targets.len()
                    )));
                }
                let delivered_n = delivered_tokens.len();
                bundle.summary.pending_device_count = bundle
                    .summary
                    .pending_device_count
                    .saturating_sub(delivered_n);
                bundle.summary.already_distributed_count = bundle
                    .summary
                    .already_distributed_count
                    .saturating_add(delivered_n);
            }
        }
        Ok(bundle.summary)
    }

    /// Rotate an O(1) Group Sender Key on membership change (`c = 190`).
    ///
    /// Security invariants:
    /// - Validates and resolves ALL explicitly authorized `remaining_device_tokens`
    ///   BEFORE mutating `self.sender_keys` so invalid token lists cannot leave
    ///   local state rotated without delivery.
    /// - NEVER broadcasts the rotated key to arbitrary `live.cached_targets`.
    ///   Passing an empty slice rotates locally with zero network leakage so
    ///   the caller can subsequently invoke `sender_key_distribute`.
    pub fn sender_key_rotate(
        &mut self,
        group_id: &str,
        participant_id: u64,
        remaining_device_tokens: &[Vec<u8>],
    ) -> BridgeResult<SenderKeyDistributionSummary> {
        self.require_transport("sender_key_rotate")?;
        if group_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender key group_id cannot be empty".into(),
            ));
        }
        if remaining_device_tokens.iter().any(Vec::is_empty) {
            return Err(BridgeError::InvalidFieldValue(
                "sender_key_rotate: device_tokens_hex entries cannot be empty".into(),
            ));
        }

        // Validate and resolve all remaining target tokens BEFORE rotating local state!
        let own_tok = self.push_token().to_vec();
        let mut allowed_tokens: HashSet<&[u8]> = HashSet::new();
        for tok in remaining_device_tokens {
            if tok.as_slice() != own_tok.as_slice() {
                allowed_tokens.insert(tok.as_slice());
            }
        }
        if !remaining_device_tokens.is_empty() && allowed_tokens.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender_key_rotate: no remote peer device tokens remaining after excluding own token".into(),
            ));
        }

        let resolved_live_targets: Vec<DeviceTarget> = if !allowed_tokens.is_empty() {
            if let Some(live) = &self.live {
                let mut seen_targets: HashSet<Vec<u8>> = HashSet::new();
                let targets: Vec<DeviceTarget> = live
                    .cached_targets
                    .iter()
                    .filter(|t| {
                        let encryptable = t.tetra.is_some()
                            || t.ngm.is_some()
                            || !t.identity.rsa_public_der.is_empty();
                        encryptable
                            && t.push_token.as_slice() != own_tok.as_slice()
                            && allowed_tokens.contains(t.push_token.as_slice())
                            && seen_targets.insert(t.push_token.clone())
                    })
                    .cloned()
                    .collect();
                if targets.len() != allowed_tokens.len() || targets.is_empty() {
                    return Err(BridgeError::Protocol(format!(
                        "sender_key_rotate: resolved {}/{} unique encryptable authorized remaining group devices",
                        targets.len(),
                        allowed_tokens.len()
                    )));
                }
                targets
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let (mut summary, bplist) = self
            .sender_keys
            .rotate_on_membership_changed(group_id, participant_id)?;

        if !allowed_tokens.is_empty() {
            if let Some(live) = &mut self.live {
                let dist_wire =
                    WiredSenderKeyEngine::wrap_pairwise_distribution_inner(&bplist, group_id);
                let mut delivered = Vec::new();
                for target in &resolved_live_targets {
                    let (uuid_bytes, _) = random_uuid();
                    match live.messenger.send_encrypted_command_on_topic(
                        TOPIC_MADRID,
                        100,
                        &uuid_bytes,
                        std::slice::from_ref(target),
                        false,
                        &[],
                        |_| Ok(Some(dist_wire.to_vec())),
                    ) {
                        Ok(sent) if sent > 0 => delivered.push(target.push_token.clone()),
                        Ok(_) => {}
                        Err(err) => {
                            if !delivered.is_empty() {
                                self.sender_keys.mark_distributed(group_id, &delivered);
                            }
                            return Err(BridgeError::from(err));
                        }
                    }
                }
                if !delivered.is_empty() {
                    self.sender_keys.mark_distributed(group_id, &delivered);
                }
                if delivered.len() != resolved_live_targets.len() {
                    return Err(BridgeError::Protocol(format!(
                        "sender_key_rotate delivered rotated key to only {}/{} remaining group devices",
                        delivered.len(),
                        resolved_live_targets.len()
                    )));
                }
                summary.already_distributed_count = delivered.len();
                summary.pending_device_count = 0;
            } else {
                summary.pending_device_count = allowed_tokens.len();
            }
        }
        Ok(summary)
    }

    /// Prepare an MMCS v1 download (validating URL/signature/key handle and
    /// fetching `c=151` auth if live) so the caller can perform blocking HTTPS
    /// download completely outside `BridgeSession`'s mutex.
    pub(crate) fn prepare_mmcs_download(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        signature: &[u8],
        key_handle: &str,
        expected_size: Option<u64>,
        ciphertext_override: Option<Vec<u8>>,
    ) -> BridgeResult<PreparedMmcsDownload> {
        self.mmcs.validate_url(mmcs_url)?;
        if signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "mmcs_download requires non-empty 0x81||SHA1 signature".into(),
            ));
        }
        let key = self.mmcs.copy_v1_key_internal(key_handle)?;
        if let Some(ct) = ciphertext_override {
            let pt = Zeroizing::new(self.mmcs.decrypt_v1_by_handle(key_handle, &ct, signature)?);
            if let Some(exp) = expected_size {
                if pt.len() as u64 != exp {
                    return Err(BridgeError::Mmcs(format!(
                        "MMCS plaintext size {} does not match expected_size {exp}",
                        pt.len()
                    )));
                }
            }
            return Ok(PreparedMmcsDownload::Ready(pt));
        }
        if let Some(live) = &mut self.live {
            let att_guard = ZeroizeAttachmentGuard(AttachmentXml {
                name: "attachment".to_owned(),
                mmcs_url: mmcs_url.to_owned(),
                mmcs_owner: mmcs_owner.to_owned(),
                signature: signature.to_vec(),
                decryption_key: *key,
                file_size: expected_size.unwrap_or(0),
                uti_type: None,
                mime_type: None,
                width: None,
                height: None,
                is_inline: false,
                audio_transcription: None,
                iris: None,
                genmoji: None,
                sticker: None,
            });
            let mmcs_cfg = self.mmcs.config().clone();
            let auth = live
                .messenger
                .request_attachment_download_auth(&att_guard.0, &mmcs_cfg)?;
            return Ok(PreparedMmcsDownload::LiveHttp(Box::new(
                PreparedMmcsHttpDownload {
                    attachment: att_guard,
                    mmcs_cfg,
                    auth,
                    expected_size,
                },
            )));
        }
        if self.mode == TransportMode::LocalLoopback {
            let sig_hex = hex::encode(signature);
            let ct = self
                .mmcs
                .get_local_blob(&sig_hex)
                .map(|b| b.to_vec())
                .ok_or_else(|| {
                    BridgeError::Mmcs(
                        "no ciphertext_b64 or locally staged MMCS blob available".into(),
                    )
                })?;
            let pt = Zeroizing::new(self.mmcs.decrypt_v1_by_handle(key_handle, &ct, signature)?);
            if let Some(exp) = expected_size {
                if pt.len() as u64 != exp {
                    return Err(BridgeError::Mmcs(format!(
                        "MMCS plaintext size {} does not match expected_size {exp}",
                        pt.len()
                    )));
                }
            }
            return Ok(PreparedMmcsDownload::Ready(pt));
        }
        Err(BridgeError::NotConnected(
            "mmcs_download requires live APNs/MMCS courier or explicit ciphertext_b64".into(),
        ))
    }

    /// Execute the unlocked phase of a [`PreparedMmcsDownload`].
    pub(crate) fn finalize_mmcs_download(
        plan: PreparedMmcsDownload,
    ) -> BridgeResult<Zeroizing<Vec<u8>>> {
        match plan {
            PreparedMmcsDownload::Ready(pt) => Ok(pt),
            PreparedMmcsDownload::LiveHttp(http) => {
                let PreparedMmcsHttpDownload {
                    attachment,
                    mmcs_cfg,
                    auth,
                    expected_size,
                } = *http;
                let pt =
                    Zeroizing::new(finish_attachment_download(&attachment.0, &mmcs_cfg, &auth)?);
                if pt.len() as u64 > 100 * 1024 * 1024 {
                    return Err(BridgeError::Mmcs(
                        "downloaded attachment exceeds maximum allowed size".into(),
                    ));
                }
                if let Some(exp) = expected_size {
                    if pt.len() as u64 != exp {
                        return Err(BridgeError::Mmcs(format!(
                            "MMCS plaintext size {} does not match expected_size {exp}",
                            pt.len()
                        )));
                    }
                }
                Ok(pt)
            }
        }
    }

    /// Download (when live or from local staging/override) and decrypt an MMCS v1
    /// attachment using the vaulted `key_handle`, enforcing strict Apple URL
    /// allowlist, mandatory non-empty `0x81||SHA1` signature, and `expected_size`.
    pub fn mmcs_download_and_decrypt(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        signature: &[u8],
        key_handle: &str,
        expected_size: Option<u64>,
        ciphertext_override: Option<Vec<u8>>,
    ) -> BridgeResult<Vec<u8>> {
        let plan = self.prepare_mmcs_download(
            mmcs_url,
            mmcs_owner,
            signature,
            key_handle,
            expected_size,
            ciphertext_override,
        )?;
        let mut pt = Self::finalize_mmcs_download(plan)?;
        Ok(std::mem::take(&mut *pt))
    }

    /// Request a refreshed MMCS download authorization token (`c = 151` when live)
    /// and store it strictly behind an opaque handle inside `WiredMmcsVault`.
    pub fn mmcs_refresh_token(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        signature: &[u8],
    ) -> BridgeResult<MmcsRefreshTokenSummary> {
        self.mmcs.validate_url(mmcs_url)?;
        if signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "mmcs_refresh_token requires non-empty file signature".into(),
            ));
        }
        self.require_transport("mmcs_refresh_token")?;
        let expires_at = now_unix_s().saturating_add(900);
        let mmcs_cfg = self.mmcs.config().clone();
        let fresh_tok = if let Some(live) = &mut self.live {
            let att = AttachmentXml {
                name: "refresh-auth".to_owned(),
                mmcs_url: mmcs_url.to_owned(),
                mmcs_owner: mmcs_owner.to_owned(),
                signature: signature.to_vec(),
                decryption_key: [0u8; 32],
                file_size: 0,
                uti_type: None,
                mime_type: None,
                width: None,
                height: None,
                is_inline: false,
                audio_transcription: None,
                iris: None,
                genmoji: None,
                sticker: None,
            };
            let auth = live
                .messenger
                .request_attachment_download_auth(&att, &mmcs_cfg)?;
            auth.auth_token.ok_or_else(|| {
                BridgeError::Mmcs("APNs c=151 download auth reply contained no auth_token".into())
            })?
        } else {
            random_uuid().1
        };
        self.mmcs
            .store_refresh_token(mmcs_url, mmcs_owner, fresh_tok, expires_at)
    }

    /// Ingest a batch of decoded APNs courier `ReceivedEvent`s into queued
    /// `BridgeEvent`s with exhaustive variant handling (zero wildcard drops)
    /// and atomic `StorageBatchComplete` withholding whenever any event fails
    /// decoding, framing, or queue capacity.
    ///
    /// Returns `(committed_wire_count, storage_batch_complete_emitted)`.
    pub fn ingest_received_events(&mut self, received: Vec<ReceivedEvent>) -> (u64, bool) {
        let mut message_count = 0u64;
        let mut batch_incomplete = false;
        for item in received {
            let ts = now_unix_ns();
            match item {
                ReceivedEvent::Message {
                    msg,
                    sender,
                    timestamp_ns,
                    verified,
                    ..
                } => {
                    let chat_id = if !msg.group_id.is_empty() {
                        msg.group_id.clone()
                    } else {
                        sender.clone()
                    };
                    // NEVER grant self-device privilege or allocate replay counters
                    // when cryptographic verification failed or is missing.
                    let sig_verified = verified == Some(true) && !sender.trim().is_empty();
                    let is_from_me = sig_verified && self.is_self_uri(&sender);
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("imessage:{}", sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    // Conservative cipher-tier reporting: `imsg::ReceivedEvent::Message`
                    // does not expose per-packet PQ3 vs NGM-EC cipher metadata, so verified
                    // live iMessages report `NgmEc` rather than claiming unverified `Pq3Tetra`.
                    let enc_tier = if sig_verified {
                        EncryptionTier::NgmEc
                    } else {
                        EncryptionTier::Unknown
                    };
                    let mut payload_obj = json!({
                        "v": 1,
                        "kind": "text",
                        "body": { "text": msg.text },
                        "participants": msg.participants,
                        "signature_verified": sig_verified,
                    });
                    if let Some(ref subj) = msg.subject {
                        payload_obj["subject"] = json!(subj);
                    }
                    if let Some(ref rg) = msg.reply_to_guid {
                        payload_obj["reply_to_guid"] = json!(rg);
                        if let Some(rp) = msg.reply_to_part {
                            payload_obj["reply_to_part"] = json!(rp);
                        }
                    }
                    let payload_json = payload_obj.to_string();
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid: msg.id,
                        chat_id,
                        sender,
                        is_from_me,
                        service: ServiceKind::IMessage,
                        timestamp_ns: timestamp_ns.unwrap_or(ts),
                        encryption: enc_tier,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json,
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::Reaction { payload, meta } => {
                    let guard = ZeroizeReactionGuard(payload);
                    let payload = &guard.0;
                    let sender = meta.sender.unwrap_or_default();
                    let guid = meta
                        .uuid
                        .or_else(|| payload.sender_guid.clone())
                        .unwrap_or_else(|| random_uuid().1);
                    let chat_id = sender.clone();
                    let sig_verified = meta.verified == Some(true) && !sender.trim().is_empty();
                    let is_from_me = sig_verified && self.is_self_uri(&sender);
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("imessage:{}", sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    let enc_tier = if sig_verified {
                        EncryptionTier::NgmEc
                    } else {
                        EncryptionTier::Unknown
                    };
                    let amt = payload.reaction.amt(payload.enable);
                    let mut payload_obj = json!({
                        "v": 1,
                        "kind": "tapback",
                        "amt": amt,
                        "target_guid": payload.target_guid,
                        "part_index": payload.target_part.unwrap_or(0),
                        "summary_text": payload.target_text,
                        "is_remove": !payload.enable,
                    });
                    match &payload.reaction {
                        Reaction::Heart => {
                            payload_obj["classic"] = json!("heart");
                        }
                        Reaction::Like => {
                            payload_obj["classic"] = json!("like");
                        }
                        Reaction::Dislike => {
                            payload_obj["classic"] = json!("dislike");
                        }
                        Reaction::Laugh => {
                            payload_obj["classic"] = json!("laugh");
                        }
                        Reaction::Emphasize => {
                            payload_obj["classic"] = json!("emphasize");
                        }
                        Reaction::Question => {
                            payload_obj["classic"] = json!("question");
                        }
                        Reaction::Emoji(em) => {
                            payload_obj["emoji"] = json!(em);
                        }
                        Reaction::Sticker => {
                            let (sticker_guid, sticker_hash) = match &payload.sticker_attachment {
                                Some(att) => (
                                    att.sticker
                                        .as_deref()
                                        .filter(|s| !s.trim().is_empty())
                                        .unwrap_or(att.name.as_str())
                                        .to_owned(),
                                    hex::encode(&att.signature),
                                ),
                                None => (guid.clone(), String::new()),
                            };
                            payload_obj["sticker_guid"] = json!(sticker_guid);
                            payload_obj["sticker_hash"] = json!(sticker_hash);
                            payload_obj["pack_id"] = json!("");
                            payload_obj["scale_milli"] = json!(1000u32);
                            payload_obj["rotation_mdeg"] = json!(0i32);
                        }
                    }
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid,
                        chat_id,
                        sender,
                        is_from_me,
                        service: ServiceKind::IMessage,
                        timestamp_ns: meta.timestamp_ns.unwrap_or(ts),
                        encryption: enc_tier,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json: payload_obj.to_string(),
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::Edit { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    let guid = meta.uuid.unwrap_or_else(|| random_uuid().1);
                    let chat_id = sender.clone();
                    let edited_at_ns = meta.timestamp_ns.unwrap_or(ts);
                    let sig_verified = meta.verified == Some(true) && !sender.trim().is_empty();
                    let is_from_me = sig_verified && self.is_self_uri(&sender);
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("imessage:{}", sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    let enc_tier = if sig_verified {
                        EncryptionTier::NgmEc
                    } else {
                        EncryptionTier::Unknown
                    };
                    let payload_obj = json!({
                        "v": 1,
                        "kind": "edit",
                        "target_guid": payload.target_guid,
                        "part_index": payload.part_index,
                        "new_body": { "text": payload.new_text },
                        "edited_at_ns": edited_at_ns,
                    });
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid,
                        chat_id,
                        sender,
                        is_from_me,
                        service: ServiceKind::IMessage,
                        timestamp_ns: edited_at_ns,
                        encryption: enc_tier,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json: payload_obj.to_string(),
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::Unsend { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    let guid = meta.uuid.unwrap_or_else(|| random_uuid().1);
                    let chat_id = sender.clone();
                    let retracted_at_ns = meta.timestamp_ns.unwrap_or(ts);
                    let sig_verified = meta.verified == Some(true) && !sender.trim().is_empty();
                    let is_from_me = sig_verified && self.is_self_uri(&sender);
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("imessage:{}", sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    let enc_tier = if sig_verified {
                        EncryptionTier::NgmEc
                    } else {
                        EncryptionTier::Unknown
                    };
                    let payload_obj = json!({
                        "v": 1,
                        "kind": "unsend",
                        "target_guid": payload.target_guid,
                        "part_index": payload.part_index,
                        "retracted_at_ns": retracted_at_ns,
                    });
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid,
                        chat_id,
                        sender,
                        is_from_me,
                        service: ServiceKind::IMessage,
                        timestamp_ns: retracted_at_ns,
                        encryption: enc_tier,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json: payload_obj.to_string(),
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::Balloon { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    let guid = meta
                        .uuid
                        .or_else(|| payload.sender_guid.clone())
                        .unwrap_or_else(|| random_uuid().1);
                    let chat_id = sender.clone();
                    let sig_verified = meta.verified == Some(true) && !sender.trim().is_empty();
                    let is_from_me = sig_verified && self.is_self_uri(&sender);
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("imessage:{}", sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    let enc_tier = if sig_verified {
                        EncryptionTier::NgmEc
                    } else {
                        EncryptionTier::Unknown
                    };
                    let payload_obj = json!({
                        "v": 1,
                        "kind": "text",
                        "body": { "text": payload.text },
                        "plugin_bundle_id": payload.app.bundle_id,
                        "participants": payload.participants,
                        "signature_verified": sig_verified,
                    });
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid,
                        chat_id,
                        sender,
                        is_from_me,
                        service: ServiceKind::IMessage,
                        timestamp_ns: meta.timestamp_ns.unwrap_or(ts),
                        encryption: enc_tier,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json: payload_obj.to_string(),
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::Rename { payload, meta } => {
                    self.push_event(BridgeEvent::SyncCommandReceived {
                        command: 190,
                        summary: json!({
                            "op": "group_rename",
                            "sender": meta.sender.unwrap_or_default(),
                            "verified": meta.verified == Some(true),
                            "new_name": payload.new_name,
                            "participant_count": payload.participants.len(),
                        }),
                    });
                }
                ReceivedEvent::Participants { payload, meta } => {
                    self.push_event(BridgeEvent::SyncCommandReceived {
                        command: 190,
                        summary: json!({
                            "op": "group_participants",
                            "sender": meta.sender.unwrap_or_default(),
                            "verified": meta.verified == Some(true),
                            "group_version": payload.group_version,
                            "new_participant_count": payload.new_participants.len(),
                            "source_participant_count": payload.source_participants.len(),
                        }),
                    });
                }
                ReceivedEvent::GroupPhoto { payload, meta } => {
                    let has_photo = payload.photo.is_some();
                    if let Some(att) = payload.photo {
                        let _guard = ZeroizeAttachmentGuard(att);
                    }
                    self.push_event(BridgeEvent::SyncCommandReceived {
                        command: 190,
                        summary: json!({
                            "op": "group_photo",
                            "sender": meta.sender.unwrap_or_default(),
                            "verified": meta.verified == Some(true),
                            "group_id": payload.group_id,
                            "group_version": payload.group_version,
                            "has_photo": has_photo,
                        }),
                    });
                }
                ReceivedEvent::Delivered {
                    uuid: Some(guid),
                    sender,
                    timestamp_ns,
                } => {
                    self.push_event(BridgeEvent::DeliveryUpdated {
                        chat_id: sender.unwrap_or_default(),
                        guid,
                        status: DeliveryStatusTag::Delivered,
                        timestamp_ns: timestamp_ns.unwrap_or(ts),
                    });
                }
                ReceivedEvent::Delivered { uuid: None, .. } => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "receipt_missing_uuid".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: "delivered receipt omitted message uuid".into(),
                    });
                }
                ReceivedEvent::Read {
                    uuid: Some(guid),
                    sender,
                    timestamp_ns,
                } => {
                    self.push_event(BridgeEvent::DeliveryUpdated {
                        chat_id: sender.unwrap_or_default(),
                        guid,
                        status: DeliveryStatusTag::Read,
                        timestamp_ns: timestamp_ns.unwrap_or(ts),
                    });
                }
                ReceivedEvent::Read { uuid: None, .. } => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "receipt_missing_uuid".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: "read receipt omitted message uuid".into(),
                    });
                }
                ReceivedEvent::Played {
                    uuid: Some(guid),
                    sender,
                    timestamp_ns,
                } => {
                    self.push_event(BridgeEvent::DeliveryUpdated {
                        chat_id: sender.unwrap_or_default(),
                        guid,
                        status: DeliveryStatusTag::Played,
                        timestamp_ns: timestamp_ns.unwrap_or(ts),
                    });
                }
                ReceivedEvent::Played { uuid: None, .. } => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "receipt_missing_uuid".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: "played receipt omitted message uuid".into(),
                    });
                }
                ReceivedEvent::Saved {
                    uuid: Some(guid),
                    sender,
                    timestamp_ns,
                } => {
                    self.push_event(BridgeEvent::DeliveryUpdated {
                        chat_id: sender.unwrap_or_default(),
                        guid,
                        status: DeliveryStatusTag::Saved,
                        timestamp_ns: timestamp_ns.unwrap_or(ts),
                    });
                }
                ReceivedEvent::Saved { uuid: None, .. } => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "receipt_missing_uuid".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: "saved receipt omitted message uuid".into(),
                    });
                }
                ReceivedEvent::Typing { payload, meta } => {
                    let sender = meta.sender.unwrap_or_default();
                    let chat_id = payload.group_id.unwrap_or_else(|| sender.clone());
                    self.push_event(BridgeEvent::PeerTyping {
                        chat_id,
                        sender,
                        is_typing: payload.is_typing,
                    });
                }
                ReceivedEvent::SendConfirm { uuid, status } => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: if status == 0 {
                            "courier_send_confirmed".into()
                        } else {
                            "courier_send_failed".into()
                        },
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!("uuid={} status={status}", uuid.unwrap_or_default()),
                    });
                }
                ReceivedEvent::Error {
                    for_uuid,
                    status,
                    error,
                    ..
                } => {
                    batch_incomplete = true;
                    let safe_err = scrub_secrets(error.as_deref().unwrap_or(""));
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "courier_error".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!(
                            "uuid={} status={:?} err={safe_err}",
                            for_uuid.unwrap_or_default(),
                            status
                        ),
                    });
                }
                ReceivedEvent::KeyMismatch { sender, .. } => {
                    batch_incomplete = true;
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "key_mismatch".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!(
                            "sender={}",
                            scrub_secrets(sender.as_deref().unwrap_or("unknown"))
                        ),
                    });
                }
                ReceivedEvent::RegistrationRefreshRequired { command } => {
                    batch_incomplete = true;
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "re_registration_required".into(),
                        token_rotated: false,
                        re_registration_required: true,
                        detail: format!("command={command}"),
                    });
                }
                ReceivedEvent::DecodeError {
                    command,
                    outer_keys,
                    error,
                } => {
                    batch_incomplete = true;
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "decode_error".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!(
                            "command={command} keys={} err={}",
                            outer_keys.join(","),
                            scrub_secrets(&error)
                        ),
                    });
                }
                ReceivedEvent::FaceTime(ft) => {
                    self.push_facetime_event(
                        crate::facetime_bridge::FaceTimeBridgeEvent::from_imsg(ft),
                    );
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::EnableResponse(resp)) => {
                    match self.apply_verified_sms_relay_confirm(&resp, None) {
                        Ok(changed) => {
                            self.push_event(BridgeEvent::SmsRelayEvent {
                                summary: json!({
                                    "type": "enable_response",
                                    "accepted": resp.accepted,
                                    "disabled": resp.disabled,
                                    "state_changed": changed,
                                    "status": self.sms_relay.snapshot(),
                                }),
                            });
                        }
                        Err(err) => {
                            self.push_event(BridgeEvent::SessionLifecycle {
                                state: "sms_relay_confirm_error".into(),
                                token_rotated: false,
                                re_registration_required: false,
                                detail: err.safe_message(),
                            });
                        }
                    }
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::IncomingMessage(sms)) => {
                    let sig_verified = sms.verified == Some(true) && !sms.sender.trim().is_empty();
                    let (replay_sender_key, replay_counter) = if sig_verified {
                        let rk = format!("sms:{}", sms.sender.trim().to_ascii_lowercase());
                        let rc = self.next_inbound_replay_counter(&rk);
                        (rk, rc)
                    } else {
                        (String::new(), 0)
                    };
                    let mut payload_obj = json!({
                        "v": 1,
                        "kind": "text",
                        "body": { "text": sms.text },
                        "participants": sms.participants,
                        "parts_count": sms.parts.len(),
                        "signature_verified": sig_verified,
                    });
                    if let Some(ref subj) = sms.subject {
                        payload_obj["subject"] = json!(subj);
                    }
                    let payload_json = payload_obj.to_string();
                    let wire_ev = BridgeEvent::IncomingWire {
                        guid: sms.guid,
                        chat_id: sms.sender.clone(),
                        sender: sms.sender,
                        is_from_me: false,
                        service: ServiceKind::Sms,
                        timestamp_ns: ts,
                        encryption: EncryptionTier::UnencryptedSms,
                        signature_verified: sig_verified,
                        replay_sender_key,
                        replay_counter,
                        payload_json,
                        participants: Vec::new(),
                        group_name: None,
                        wants_delivered: false,
                    };
                    if self.try_queue_incoming_wire(wire_ev).is_ok() {
                        message_count = message_count.saturating_add(1);
                    } else {
                        batch_incomplete = true;
                    }
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::SendConfirmed {
                    guid,
                    status,
                    verified,
                }) => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "sms_relay_send_confirmed".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!(
                            "guid={} status={status} verified={}",
                            guid.unwrap_or_default(),
                            verified == Some(true)
                        ),
                    });
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::SendFailed {
                    guid,
                    status,
                    error,
                    verified,
                }) => {
                    batch_incomplete = true;
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "sms_relay_send_failed".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: scrub_secrets(&format!(
                            "guid={} status={:?} verified={} err={}",
                            guid.unwrap_or_default(),
                            status,
                            verified == Some(true),
                            error.as_deref().unwrap_or("")
                        )),
                    });
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::ReadReceipt {
                    guid: Some(guid),
                    sender,
                    timestamp_ns,
                    verified,
                }) => {
                    if verified == Some(true) {
                        self.push_event(BridgeEvent::DeliveryUpdated {
                            chat_id: sender.unwrap_or_default(),
                            guid,
                            status: DeliveryStatusTag::Read,
                            timestamp_ns: timestamp_ns.unwrap_or(ts),
                        });
                    } else {
                        self.push_event(BridgeEvent::SessionLifecycle {
                            state: "sms_relay_unverified_receipt".into(),
                            token_rotated: false,
                            re_registration_required: false,
                            detail: format!("guid={guid}"),
                        });
                    }
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::ReadReceipt { guid: None, .. }) => {
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "sms_relay_receipt_missing_guid".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: "sms relay read receipt omitted guid".into(),
                    });
                }
                ReceivedEvent::SmsRelay(SmsRelayEvent::Unknown { command, .. }) => {
                    batch_incomplete = true;
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "sms_relay_unknown_command".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!("command={command}"),
                    });
                }
                ReceivedEvent::Unknown { command, .. } => {
                    if (100..=199).contains(&command) {
                        batch_incomplete = true;
                    }
                    self.push_event(BridgeEvent::SessionLifecycle {
                        state: "unknown_courier_command".into(),
                        token_rotated: false,
                        re_registration_required: false,
                        detail: format!("command={command}"),
                    });
                }
            }
        }
        if message_count > 0 && !batch_incomplete {
            self.storage_batch_seq = self.storage_batch_seq.saturating_add(1);
            self.push_event(BridgeEvent::StorageBatchComplete {
                batch_id: format!("batch-{}", self.storage_batch_seq),
                highest_token: format!("seq-{}", self.storage_batch_seq),
                message_count,
            });
            (message_count, true)
        } else {
            if batch_incomplete {
                self.push_event(BridgeEvent::SessionLifecycle {
                    state: "degraded".into(),
                    token_rotated: false,
                    re_registration_required: false,
                    detail:
                        "incoming batch incomplete or undecodable; storage_batch_complete withheld"
                            .into(),
                });
            }
            (message_count, false)
        }
    }

    /// Poll live APNs courier (if attached) and drain queued inbound events.
    pub fn poll_events(&mut self, timeout_ms: u64) -> BridgeResult<Vec<BridgeEvent>> {
        if self.has_live_context() {
            let polled = self.poll_live(Duration::from_millis(timeout_ms.min(5_000)));
            // Events decoded before a connection drop must still be delivered.
            if self.queued_events.is_empty() {
                polled?;
            }
        } else if let Some(live) = &mut self.live {
            let sender_map: HashMap<Vec<u8>, DeviceTarget> = live
                .cached_targets
                .iter()
                .map(|t| (t.push_token.clone(), t.clone()))
                .collect();
            let received = live
                .messenger
                .poll_messages(Duration::from_millis(timeout_ms.min(5_000)), &sender_map)?;
            let _ = self.ingest_received_events(received);
        }
        Ok(self.queued_events.drain(..).collect())
    }
}

#[cfg(test)]
mod attachment_tests {
    use super::*;
    use crate::protocol::{
        decode_core_bridge_event, parse_bridge_request, BridgeOutbound, BridgeRequest,
    };
    use crate::worker::{BridgeWorker, WorkerMode};
    use std::os::unix::fs::PermissionsExt;

    fn minimal_png_2x3() -> Vec<u8> {
        // Minimal valid PNG header + IHDR (2x3) + IEND for dimension/sniff testing.
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        // IHDR length = 13
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&2u32.to_be_bytes()); // width = 2
        out.extend_from_slice(&3u32.to_be_bytes()); // height = 3
        out.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth, color type, comp, filter, interlace
        out.extend_from_slice(&[0u8; 4]); // placeholder CRC (parse_image_dimensions inspects IHDR)
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        out
    }

    #[test]
    fn send_attachment_protocol_roundtrip() {
        let req_json = r#"{"v":1,"id":42,"kind":"send_attachment","chat_id":"tel:+15551234567","client_temp_guid":"tmp-att-1","service":"imessage","file_path":"/tmp/photo.png","caption":"check this","reply_to_guid":"ORIG-1","recipients":["tel:+15551234567"]}"#;
        let req = parse_bridge_request(req_json).expect("parse send_attachment");
        assert!(matches!(
            req,
            BridgeRequest::SendAttachment {
                request_id: 42,
                ref chat_id,
                ref client_temp_guid,
                service: ServiceKind::IMessage,
                ref file_path,
                caption: Some(ref cap),
                reply_to_guid: Some(ref rep),
                ..
            } if chat_id == "tel:+15551234567"
                && client_temp_guid == "tmp-att-1"
                && file_path == "/tmp/photo.png"
                && cap == "check this"
                && rep == "ORIG-1"
        ));

        let ev = BridgeEvent::AttachmentSent {
            request_id: 42,
            chat_id: "tel:+15551234567".into(),
            client_temp_guid: "tmp-att-1".into(),
            wire_guid: "WIRE-1".into(),
            attachment_guid: "WIRE-1:0".into(),
            local_name: "WIRE-1_0_photo.png".into(),
            filename: "photo.png".into(),
            mime_type: "image/png".into(),
            kind: "photo".into(),
            size_bytes: 1234,
            width_px: 800,
            height_px: 600,
        };
        assert!(ev.is_core_ui_event());
        let encoded = ev.encode_ndjson().expect("encode");
        let decoded = decode_core_bridge_event(&encoded).expect("decode");
        assert_eq!(decoded, ev);
    }

    #[test]
    fn send_attachment_loopback_persists_0600_and_emits_metadata() {
        let dir = crate::live_courier::tests::TempDir::new("send-att-ok");
        let src_path = dir.0.join("sample.png");
        let png = minimal_png_2x3();
        std::fs::write(&src_path, &png).expect("write png");

        let session = BridgeSession::new_local_loopback(
            "tel:+15550000001",
            Some(dir.0.to_string_lossy().into_owned()),
        )
        .expect("loopback session");
        let mut worker = BridgeWorker::new(session, WorkerMode::Full);
        let req = serde_json::json!({
            "v": 1,
            "id": 7,
            "kind": "send_attachment",
            "chat_id": "tel:+15551234567",
            "client_temp_guid": "tmp-att-7",
            "service": "imessage",
            "file_path": src_path.to_string_lossy(),
            "caption": "hello photo",
        })
        .to_string();
        let outbound = worker.handle_frame(&req);
        assert_eq!(outbound.len(), 2, "expected AttachmentSent + SendConfirmed: {outbound:?}");
        let frames: Vec<String> = outbound
            .into_iter()
            .map(|o| match o {
                BridgeOutbound::Event(e) => e.encode_ndjson().expect("encode"),
                other => panic!("expected event, got {other:?}"),
            })
            .collect();
        let ev0 = decode_core_bridge_event(&frames[0]).expect("ev0");
        let ev1 = decode_core_bridge_event(&frames[1]).expect("ev1");
        let (local_name, wire_guid) = match ev0 {
            BridgeEvent::AttachmentSent {
                request_id,
                local_name,
                wire_guid,
                filename,
                mime_type,
                kind,
                size_bytes,
                width_px,
                height_px,
                ..
            } => {
                assert_eq!(request_id, 7);
                assert_eq!(filename, "sample.png");
                assert_eq!(mime_type, "image/png");
                assert_eq!(kind, "photo");
                assert_eq!(size_bytes, png.len() as u64);
                assert_eq!(width_px, 2);
                assert_eq!(height_px, 3);
                assert!(!local_name.is_empty());
                assert!(!local_name.contains('/'));
                (local_name, wire_guid)
            }
            other => panic!("unexpected first event: {other:?}"),
        };
        assert!(matches!(
            ev1,
            BridgeEvent::SendConfirmed {
                request_id: 7,
                ref client_temp_guid,
                wire_guid: ref wg,
                ..
            } if client_temp_guid == "tmp-att-7" && wg == &wire_guid
        ));

        let saved = dir.0.join("attachments").join(&local_name);
        let meta = std::fs::symlink_metadata(&saved).expect("saved file exists");
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&saved).expect("read saved"), png);
    }

    #[test]
    fn send_attachment_rejects_symlinks_traversal_dirs_and_empty_files() {
        let dir = crate::live_courier::tests::TempDir::new("send-att-sec");
        let real = dir.0.join("real.txt");
        std::fs::write(&real, b"hello").expect("write real");
        let link = dir.0.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let empty = dir.0.join("empty.txt");
        std::fs::write(&empty, b"").expect("write empty");

        let mut s = BridgeSession::new_local_loopback("tel:+15550000001", None).expect("session");
        // Symlink rejected
        let (att, ev, _) = s.send_attachment(
            1,
            "tel:+15551234567",
            "t1",
            ServiceKind::IMessage,
            &link.to_string_lossy(),
            None,
            None,
            &[],
            None,
        );
        assert!(att.is_none());
        assert!(matches!(ev, BridgeEvent::SendFailed { .. }));

        // Parent traversal rejected
        let trav = format!("{}/../{}", dir.0.display(), "real.txt");
        let (att, ev, _) = s.send_attachment(
            2,
            "tel:+15551234567",
            "t2",
            ServiceKind::IMessage,
            &trav,
            None,
            None,
            &[],
            None,
        );
        assert!(att.is_none());
        assert!(matches!(ev, BridgeEvent::SendFailed { .. }));

        // Directory rejected
        let (att, ev, _) = s.send_attachment(
            3,
            "tel:+15551234567",
            "t3",
            ServiceKind::IMessage,
            &dir.0.to_string_lossy(),
            None,
            None,
            &[],
            None,
        );
        assert!(att.is_none());
        assert!(matches!(ev, BridgeEvent::SendFailed { .. }));

        // Empty file rejected
        let (att, ev, _) = s.send_attachment(
            4,
            "tel:+15551234567",
            "t4",
            ServiceKind::IMessage,
            &empty.to_string_lossy(),
            None,
            None,
            &[],
            None,
        );
        assert!(att.is_none());
        assert!(matches!(ev, BridgeEvent::SendFailed { .. }));
    }
}
