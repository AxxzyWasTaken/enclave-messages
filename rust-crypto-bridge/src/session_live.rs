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
    DeviceRetryPlan, LiveIdentity, OpenedCourier, SessionLock,
};
use crate::protocol::{
    BridgeEvent, DeliveryStatusTag, EncryptionTier, PeerReachability, ServiceKind,
};
use crate::sync_commands::ReadSyncPayload;
use imsg::apns::{Courier, CourierLifecycle, RsaPrivateKey};
use imsg::ids::MultiHandleRegistration;
use imsg::message_ops::{AttachmentXml, MessageEffect, Reaction, TypingPayload};
use imsg::messages::{
    finish_attachment_download, parse_uuid_bytes, random_uuid, DeviceTarget, EventMeta, IMMessage,
    IdSigningKey, MmcsDownloadAuth, ReceivedEvent,
};
use imsg::mmcs::mmcs_agent;
use imsg::mmcs_upload::{parse_image_dimensions, prepare_attachment, upload_attachment, MmcsConfig};
use imsg::IMessageError;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct VaultKey {
    pub sender: String,
    pub msg_guid: String,
    pub index: usize,
}

pub(crate) struct VaultedAttachment {
    pub(crate) att: ZeroizeAttachmentGuard,
    pub(crate) msg_guid: String,
    pub(crate) index: usize,
    pub(crate) inserted_at: Instant,
    pub(crate) failed_attempts: u8,
}

struct LiveBootstrap {
    state_dir: PathBuf,
    identity: LiveIdentity,
    lock: Arc<SessionLock>,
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
    vault: HashMap<VaultKey, VaultedAttachment>,
    vault_order: VecDeque<VaultKey>,
    fetches: VecDeque<(VaultKey, String)>,
    /// Per-peer cooldown for `c=120`/`c=130` peer-cache evictions (L-5).
    peer_evict_cooldowns: HashMap<String, Instant>,
    /// Ratchet snapshot to save in place of a messenger's (tests have no courier).
    #[cfg(test)]
    unsaved_test_state: Option<crate::live_courier::PersistedMessengerState>,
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
pub(crate) struct AttachmentFetch {
    vault_key: VaultKey,
    attachment_guid: String,
    msg_guid: String,
    index: usize,
    name: String,
    state_dir: PathBuf,
    att: ZeroizeAttachmentGuard,
    inserted_at: Instant,
    failed_attempts: u8,
    cfg: MmcsConfig,
    auth: BridgeResult<MmcsDownloadAuth>,
}

impl AttachmentFetch {
    pub fn run(self) -> (BridgeEvent, Option<(VaultKey, VaultedAttachment)>) {
        let Self {
            vault_key,
            attachment_guid,
            msg_guid,
            index,
            name,
            state_dir,
            att,
            inserted_at,
            failed_attempts,
            cfg,
            auth,
        } = self;
        let saved: BridgeResult<String> = auth.and_then(|auth| {
            let data = Zeroizing::new(finish_attachment_download(&att.0, &cfg, &auth)?);
            if data.len() as u64 > MAX_FETCH_BYTES {
                return Err(BridgeError::Mmcs(
                    "downloaded attachment exceeds maximum allowed size".into(),
                ));
            }
            let safe_name = normalize_inbound_attachment_name(&name, &data);
            save_attachment(&state_dir, &msg_guid, index, &safe_name, &data)
        });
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
                    && inserted_at.elapsed() < VAULT_ENTRY_TTL
                {
                    Some((
                        vault_key,
                        VaultedAttachment {
                            att,
                            msg_guid: msg_guid.clone(),
                            index,
                            inserted_at,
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
}

/// Conversation an inbound event belongs to.
struct Route {
    chat_id: String,
    /// Everyone in the conversation except this account.
    others: Vec<String>,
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

    /// Notifications read during a request that still need to be dispatched.
    pub(crate) fn has_pending_live_input(&self) -> bool {
        self.live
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
                let known: HashMap<Vec<u8>, DeviceTarget> = warm_targets
                    .iter()
                    .map(|t| (t.push_token.clone(), t.clone()))
                    .collect();
                // A zero timeout only seeds the peer cache; nothing is read.
                let _ = messenger.poll_messages_with_signer(Duration::ZERO, &known, None);
                self.attach_live_messenger(messenger, lifecycle, warm_targets);
                if let Some(live) = &mut self.live {
                    live.context = Some(Box::new(context));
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
        self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
                    self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
            match upload_attachment(
                &mut live.messenger.courier,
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
                    self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
                    self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
            let res = upload_attachment(
                &mut live.messenger.courier,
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
                    self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
                    self.live_side.generation = self.live_side.generation.wrapping_add(1);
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
        // Save consumed keys before anything can act on the messages.
        let saved = if polled.as_ref().is_ok_and(Vec::is_empty) {
            Ok(false)
        } else {
            ctx.persist_ratchets(&live.messenger)
        };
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
                inserted_at: Instant::now(),
                failed_attempts: 0,
            },
        );
    }

    fn message_payload(
        &mut self,
        msg: &mut IMMessage,
        guid: &str,
        authenticated_sender: &str,
    ) -> Option<Value> {
        let text = visible_text(&msg.text);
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
        if text.is_empty() && atts.is_empty() && !is_audio {
            return None;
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
                            log::warn!("inbound message could not be queued");
                            continue;
                        }
                    }
                }
                ReceivedEvent::Reaction { payload, meta } => {
                    let guard = ZeroizeReactionGuard(payload);
                    let p = &guard.0;
                    let guid = event_guid(&meta, p.sender_guid.as_deref());
                    let route = self.route(
                        &p.participants,
                        meta.sender.as_deref().unwrap_or_default(),
                        "",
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
                    queued += u64::from(self.queue_live_wire(guid, route, &meta, None, &body, false));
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
                    queued += u64::from(self.queue_live_wire(guid, route, &meta, None, &body, false));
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
                    queued += u64::from(self.queue_live_wire(guid, route, &meta, None, &body, false));
                }
                ReceivedEvent::Balloon { payload, meta } => {
                    let guid = event_guid(&meta, payload.sender_guid.as_deref());
                    let route = self.route(
                        &payload.participants,
                        meta.sender.as_deref().unwrap_or_default(),
                        "",
                        None,
                    );
                    let mut text = visible_text(&payload.text);
                    if text.is_empty() {
                        text = "Sent from an iMessage app".into();
                    }
                    let mut body = json!({ "v": 1, "kind": "text", "body": { "text": text } });
                    if payload.app.bundle_id != URL_BALLOON_BUNDLE_ID {
                        body["plugin_bundle_id"] = json!(payload.app.bundle_id);
                    }
                    let name = payload.group_name.filter(|n| !n.trim().is_empty());
                    queued += u64::from(self.queue_live_wire(guid, route, &meta, name, &body, false));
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
                | ReceivedEvent::GroupPhoto { .. }
                | ReceivedEvent::SmsRelay(_)) => rest.push(other),
                ReceivedEvent::FaceTime(ft) => {
                    self.push_facetime_event(
                        crate::facetime_bridge::FaceTimeBridgeEvent::from_imsg(ft),
                    );
                }
                ReceivedEvent::Unknown { .. } => {}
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

    fn prune_expired_vault_entries(&mut self) {
        let expired: Vec<VaultKey> = self
            .live_side
            .vault
            .iter()
            .filter(|(_, v)| v.inserted_at.elapsed() >= VAULT_ENTRY_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.live_side.vault.remove(&k);
            self.live_side.vault_order.retain(|existing| existing != &k);
        }
    }

    /// Re-insert a vaulted attachment after a transient download failure so the user
    /// can retry via `fetch_attachment` within the bounded retry count and TTL.
    pub(crate) fn restore_vault_entry(&mut self, key: VaultKey, entry: VaultedAttachment) {
        if entry.failed_attempts >= MAX_VAULT_FETCH_RETRIES
            || entry.inserted_at.elapsed() >= VAULT_ENTRY_TTL
        {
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
    }

    /// Queue an attachment announced by an earlier message (or imported from Stage 1
    /// `store.json`) for download. Decryption keys stay strictly inside this process.
    ///
    /// M-9: Vault entries are bound to `(authenticated_sender, msg_guid, index)`.
    pub fn queue_attachment_fetch(
        &mut self,
        msg_guid: &str,
        attachment_guid: &str,
        expected_sender: Option<&str>,
    ) -> BridgeResult<()> {
        self.prune_expired_vault_entries();
        let msg_guid_up = msg_guid.trim().to_ascii_uppercase();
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
            Some(k) => k,
            None => {
                let state_dir = self
                    .live
                    .as_ref()
                    .and_then(|l| l.context.as_ref().map(|c| c.state_dir.clone()))
                    .or_else(|| self.live_side.bootstrap.as_ref().map(|b| b.state_dir.clone()));
                if let Some(dir) = state_dir {
                    if let Some((stage1_sender, vaulted)) =
                        load_stage1_attachment_from_store(&dir, msg_guid, attachment_guid)
                    {
                        let effective_sender = norm_expected.unwrap_or(stage1_sender);
                        let k = VaultKey {
                            sender: effective_sender,
                            msg_guid: msg_guid_up,
                            index: vaulted.index,
                        };
                        if !self.live_side.vault.contains_key(&k) {
                            if self.live_side.vault.len() >= MAX_VAULTED_ATTACHMENTS {
                                if let Some(oldest) = self.live_side.vault_order.pop_front() {
                                    self.live_side.vault.remove(&oldest);
                                }
                            }
                            self.live_side.vault.insert(k.clone(), vaulted);
                            self.live_side.vault_order.push_back(k.clone());
                        }
                        k
                    } else {
                        return Err(BridgeError::Mmcs(
                            "attachment is no longer available for download".into(),
                        ));
                    }
                } else {
                    return Err(BridgeError::Mmcs(
                        "attachment is no longer available for download".into(),
                    ));
                }
            }
        };

        let entry = self.live_side.vault.get(&key).ok_or_else(|| {
            BridgeError::Mmcs("attachment is no longer available for download".into())
        })?;
        if entry.att.0.file_size > MAX_FETCH_BYTES {
            return Err(BridgeError::Mmcs("attachment is too large".into()));
        }
        if !self.live_side.fetches.iter().any(|(k, _)| k == &key) {
            self.live_side
                .fetches
                .push_back((key, attachment_guid.to_owned()));
        }
        Ok(())
    }

    /// Authorise the next queued download. Holds the courier while Apple replies.
    pub(crate) fn next_attachment_fetch(&mut self) -> Option<AttachmentFetch> {
        if !self.courier_usable() {
            return None;
        }
        self.live.as_ref().and_then(|l| l.context.as_ref())?;
        let (key, guid) = self.live_side.fetches.pop_front()?;
        let entry = self.live_side.vault.remove(&key)?;
        self.live_side.vault_order.retain(|k| k != &key);
        let live = self.live.as_mut()?;
        let ctx = live.context.as_ref()?;
        let cfg = self.mmcs.config().clone();
        let auth = live
            .messenger
            .request_attachment_download_auth(&entry.att.0, &cfg)
            .map_err(BridgeError::from);
        Some(AttachmentFetch {
            vault_key: key,
            attachment_guid: guid,
            msg_guid: entry.msg_guid,
            index: entry.index,
            name: entry.att.0.name.clone(),
            state_dir: ctx.state_dir.clone(),
            att: entry.att,
            inserted_at: entry.inserted_at,
            failed_attempts: entry.failed_attempts,
            cfg,
            auth,
        })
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

fn messenger_mmcs_config(state_dir: &Path) -> MmcsConfig {
    crate::live_courier::build_mmcs_config(state_dir)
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
            msg_guid: want_msg.to_owned(),
            index,
            inserted_at: Instant::now(),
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
        let fetch1 = AttachmentFetch {
            vault_key: key.clone(),
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at: Instant::now(),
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
        let fetch_last = AttachmentFetch {
            vault_key: key.clone(),
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at: Instant::now(),
            failed_attempts: MAX_VAULT_FETCH_RETRIES - 1,
            cfg: MmcsConfig::default(),
            auth: Err(BridgeError::Mmcs("still failing".into())),
        };
        let (_ev_last, retry_last) = fetch_last.run();
        assert!(retry_last.is_none(), "entry must expire after MAX_VAULT_FETCH_RETRIES");

        // Expired TTL entry is never restored.
        let fetch_expired = AttachmentFetch {
            vault_key: key,
            attachment_guid: "AUD-RETRY-1:0".into(),
            msg_guid: "AUD-RETRY-1".into(),
            index: 0,
            name: "Audio Message.caf".into(),
            state_dir: d.0.clone(),
            att: make_att(),
            inserted_at: Instant::now() - VAULT_ENTRY_TTL - Duration::from_secs(1),
            failed_attempts: 0,
            cfg: MmcsConfig::default(),
            auth: Err(BridgeError::Mmcs("expired".into())),
        };
        let (_ev_exp, retry_exp) = fetch_expired.run();
        assert!(retry_exp.is_none(), "expired vault entry must not be re-inserted");
    }
}
