//! Live APNs/IDS credential loader, exclusive session lock, and crash-safe
//! ratchet persistence for `enclave-crypto-bridge`.
//!
//! The on-disk formats (`messenger_state.json`, `peer_targets_cache.json`,
//! `push_identity.json`, `session.lock`) are byte-compatible with the previous
//! Enclave daemon so either program can own `<state_dir>`, one at a time.
//!
//! Safety invariants:
//! 1. `session.lock` is held (`flock(LOCK_EX | LOCK_NB)`) BEFORE any ratchet
//!    state is read or an APNs connection is opened, because two couriers
//!    sharing a push token or a PQ3 send chain permanently desynchronise peers.
//! 2. Ratchet state is written atomically (`0600` temp + fsync + rename + parent
//!    fsync), only when its digest changed, and always BEFORE the lock is freed.
//! 3. No message text, handle, token, or key is ever written to a log.

use crate::error::{BridgeError, BridgeResult};
use imsg::apns::{CourierLifecycle, PushIdentity, PushKey, RsaPrivateKey, DEFAULT_APNS_TOPICS};
use imsg::csr::{cert_validity_unix, IdsRegistrationRsaKeyPair};
use imsg::ids::{
    device_ua, register_all_handles, BaaSigner, IdsAuthMaterial, MultiHandleRegistration,
    RemoteBaaSigner,
};
use imsg::messages::{
    DeviceTarget, IMMessage, IdSigningKey, IdsMessageIdentity, IdsPublicIdentity, Messenger,
    NgmDevicePublic, PeerCapabilities,
};
use imsg::mmcs_upload::MmcsConfig;
use imsg::nac::{NacProvider, PureRustNacProvider};
use imsg::ngm::NgmIdentity;
use imsg::tetra::TetraPrekeyBundle;
use rustix::fs::{flock, FlockOperation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

pub const SESSION_LOCK_FILENAME: &str = "session.lock";
pub const MESSENGER_STATE_FILENAME: &str = "messenger_state.json";
pub const PEER_TARGETS_CACHE_FILENAME: &str = "peer_targets_cache.json";
pub const IDS_REREGISTER_STATE_FILENAME: &str = "ids_reregister_state.json";
pub const ATTACHMENTS_DIRNAME: &str = "attachments";

/// Lifetime of a cached IDS device list before it is queried again.
pub const DEVICE_TARGET_CACHE_TTL_SECS: u64 = 300;
const PEER_TARGETS_CACHE_VERSION: u32 = 1;
const MAX_PERSISTED_PEER_URIS: usize = 256;
const MAX_PERSISTED_DEVICES_PER_URI: usize = 16;
const RECENT_OUTBOUND_RETRY_CAP: usize = 32;
/// Maximum age of an outbound message eligible for `c=120` decryption-error resend.
pub(crate) const OUTBOUND_RETRY_TTL: Duration = Duration::from_secs(5 * 60);
/// Rolling window for per-requester `c=120` resend rate limiting.
pub(crate) const RETRY_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum `c=120` resends granted to one requester per [`RETRY_RATE_WINDOW`].
pub(crate) const RETRY_MAX_PER_REQUESTER: usize = 4;
const MAX_TRACKED_RETRY_REQUESTERS: usize = 128;
/// Base cooldown for automatic IDS re-registration (15 min), backing off exponentially up to 4 h.
pub(crate) const AUTO_REREGISTER_BASE_COOLDOWN_SECS: u64 = 15 * 60;
pub(crate) const AUTO_REREGISTER_MAX_BACKOFF_EXP: u32 = 4;
const IDS_CERT_EXPIRY_MARGIN_SECS: u64 = 24 * 3600;
/// Boottime-vs-monotonic gap treated as a suspend/resume cycle.
pub const WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

pub(crate) fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Canonicalise a handle to the `mailto:` / `tel:+` URI form used by IDS.
pub fn normalize_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("mailto:") {
        return lower;
    }
    if let Some(rest) = lower.strip_prefix("tel:") {
        let rest_trimmed = rest.trim();
        let digits: String = rest_trimmed.chars().filter(char::is_ascii_digit).collect();
        if !digits.is_empty() && !rest_trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
            if rest_trimmed.starts_with('+') {
                return format!("tel:+{digits}");
            }
            return format!("tel:{digits}");
        }
        return format!("tel:{rest_trimmed}");
    }
    if trimmed.contains('@') {
        return format!("mailto:{lower}");
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() || trimmed.chars().any(|c| c.is_ascii_alphabetic()) {
        return trimmed.to_owned();
    }
    if !trimmed.starts_with('+') && digits.len() == 10 {
        return format!("tel:+1{digits}");
    }
    format!("tel:+{digits}")
}

/// `true` for a normalised `tel:` or `mailto:` handle.
pub(crate) fn is_handle_uri(uri: &str) -> bool {
    uri.starts_with("tel:") || uri.starts_with("mailto:")
}

/// Canonical comparison key matching the daemon's `handle_key`:
/// strips `mailto:`/`tel:`/`sms:`/`imessage:` scheme; lowercases email addresses;
/// preserves leading `+` (when present) + ASCII digits for phone numbers.
pub(crate) fn handle_key(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let addr = lower
        .strip_prefix("mailto:")
        .or_else(|| lower.strip_prefix("tel:"))
        .or_else(|| lower.strip_prefix("sms:"))
        .or_else(|| lower.strip_prefix("imessage:"))
        .unwrap_or(&lower)
        .trim();
    if addr.is_empty() || addr.contains('@') {
        return addr.to_owned();
    }
    let mut digits = String::with_capacity(addr.len());
    for c in addr.chars() {
        if c.is_ascii_digit() || (c == '+' && digits.is_empty()) {
            digits.push(c);
        } else if !matches!(c, ' ' | '-' | '(' | ')' | '.' | '/') {
            return addr.to_owned();
        }
    }
    if digits.is_empty() {
        addr.to_owned()
    } else {
        digits
    }
}

/// Whether two handles name the same person under strict E.164 rules:
/// two full E.164 numbers carrying country codes (`+...`) must be strictly equal
/// (never matching across country codes by 10-digit suffix). A local number
/// stored without a country code matches a full number by its last 10 digits.
/// Strict normalized E.164 / URI handle equality (M-6: no cross-country 10-digit suffix matching).
pub(crate) fn handles_match(a: &str, b: &str) -> bool {
    let ka = handle_key(&normalize_handle(a));
    let kb = handle_key(&normalize_handle(b));
    !ka.is_empty() && !kb.is_empty() && ka == kb
}

// ---------------------------------------------------------------------------
// Private file helpers
// ---------------------------------------------------------------------------

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically replace `path` with `bytes` (`0600`, fsync, rename, parent fsync).
pub(crate) fn write_atomic_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let tmp = dir.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // The rename is already visible; a parent fsync failure only weakens durability.
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn read_secret(path: &Path) -> BridgeResult<Zeroizing<Vec<u8>>> {
    std::fs::read(path).map(Zeroizing::new).map_err(|e| {
        BridgeError::NotConnected(format!(
            "cannot read {}: {}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("credential"),
            e.kind()
        ))
    })
}

// ---------------------------------------------------------------------------
// Exclusive session lock
// ---------------------------------------------------------------------------

/// Exclusive ownership of `<state_dir>`'s APNs identity and ratchets.
/// Dropping the value closes the descriptor, which releases the lock.
#[derive(Debug)]
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    /// Take `<state_dir>/session.lock` without waiting.
    pub fn acquire(state_dir: &Path) -> BridgeResult<Self> {
        let path = state_dir.join(SESSION_LOCK_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| BridgeError::Io(format!("open {SESSION_LOCK_FILENAME}: {}", e.kind())))?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(BridgeError::SecurityViolation(format!(
                "{SESSION_LOCK_FILENAME} must be a regular file owned by this user"
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self { _file: file }),
            Err(rustix::io::Errno::WOULDBLOCK) => Err(BridgeError::SecurityViolation(format!(
                "{SESSION_LOCK_FILENAME} is held by another Enclave process; stop it before connecting"
            ))),
            Err(e) => Err(BridgeError::Io(format!("lock {SESSION_LOCK_FILENAME}: {e}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Identity resolution
// ---------------------------------------------------------------------------

/// The subset of `config.json` this worker needs. Unknown keys are preserved on
/// write through `extra`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct StateConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) apple_id_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) confirmed_handles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) baa_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) baa_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub(crate) service_certs: HashMap<String, Vec<u8>>,
    #[serde(flatten)]
    pub(crate) extra: BTreeMap<String, serde_json::Value>,
}

pub(crate) fn load_config(state_dir: &Path) -> StateConfig {
    std::fs::read(state_dir.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub(crate) fn save_config(state_dir: &Path, cfg: &StateConfig) -> BridgeResult<()> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| BridgeError::Protocol(format!("encode config.json: {e}")))?;
    write_atomic_0600(&state_dir.join("config.json"), &bytes)?;
    Ok(())
}

/// Own primary handle plus every other handle registered to this account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveIdentity {
    pub self_handle: String,
    pub self_aliases: Vec<String>,
}

/// Placeholder handles used by offline callers; never a real iMessage identity.
pub(crate) fn is_placeholder_handle(handle: &str) -> bool {
    let h = handle.trim().to_ascii_lowercase();
    h.is_empty() || h.ends_with("@local") || h.ends_with("@enclave") || h == "_enclave_local_owner"
}

/// Resolve the account identity from an explicit handle or `config.json`.
pub fn resolve_live_identity(state_dir: &Path, explicit: Option<&str>) -> Option<LiveIdentity> {
    let cfg = load_config(state_dir);
    let mut known: Vec<String> = Vec::new();
    let add = |raw: &str, known: &mut Vec<String>| {
        let n = normalize_handle(raw);
        if is_handle_uri(&n) && !is_placeholder_handle(&n) && !known.contains(&n) {
            known.push(n);
        }
    };
    if let Some(h) = explicit {
        add(h, &mut known);
    }
    if let Ok(h) = std::env::var("IMSG_HANDLE") {
        add(&h, &mut known);
    }
    if let Some(h) = cfg.default_handle.as_deref() {
        add(h, &mut known);
    }
    for h in cfg
        .confirmed_handles
        .iter()
        .filter(|h| normalize_handle(h).starts_with("tel:"))
    {
        add(h, &mut known);
    }
    for h in &cfg.confirmed_handles {
        add(h, &mut known);
    }
    if let Some(h) = cfg.apple_id_email.as_deref() {
        add(h, &mut known);
    }
    if known.is_empty() {
        return None;
    }
    let self_handle = known.remove(0);
    Some(LiveIdentity {
        self_handle,
        self_aliases: known,
    })
}

/// Whether `state_dir` holds every credential needed to open a courier.
pub fn has_live_credentials(state_dir: &Path) -> bool {
    let has = |n: &str| state_dir.join(n).is_file();
    (has("push_identity.json") || (has("push_cert.der") && has("push_key.der")))
        && has("ids_cert.der")
        && has("ids_key.der")
        && has("msg_ec.der")
        && has("msg_rsa.der")
}

// ---------------------------------------------------------------------------
// Ratchet persistence (`messenger_state.json`)
// ---------------------------------------------------------------------------

/// Serialized PQ3 sessions and NGM-EC counters. Zeroized on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMessengerState {
    #[serde(default)]
    pub tetra_sessions: String,
    #[serde(default)]
    pub ec_counters: String,
    #[serde(default)]
    pub ec_recv_windows: String,
}

impl std::fmt::Debug for PersistedMessengerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedMessengerState")
            .field("tetra_sessions_bytes", &self.tetra_sessions.len())
            .field("ec_counters_bytes", &self.ec_counters.len())
            .field("ec_recv_windows_bytes", &self.ec_recv_windows.len())
            .finish()
    }
}

impl Drop for PersistedMessengerState {
    fn drop(&mut self) {
        self.tetra_sessions.zeroize();
        self.ec_counters.zeroize();
        self.ec_recv_windows.zeroize();
    }
}

fn hash_canonical_json_map(hasher: &mut Sha256, raw: &str) {
    let canon = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(raw)
        .ok()
        .and_then(|map| serde_json::to_vec(&map).ok());
    let bytes: &[u8] = canon.as_deref().unwrap_or(raw.as_bytes());
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

impl PersistedMessengerState {
    fn snapshot(messenger: &Messenger) -> BridgeResult<Self> {
        Ok(Self {
            tetra_sessions: messenger.dump_tetra_sessions()?,
            ec_counters: messenger.dump_ec_counters(),
            ec_recv_windows: messenger.dump_ec_recv_windows(),
        })
    }

    /// Content digest that ignores hash-map ordering of the public counter maps.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update((self.tetra_sessions.len() as u64).to_le_bytes());
        hasher.update(self.tetra_sessions.as_bytes());
        hash_canonical_json_map(&mut hasher, &self.ec_counters);
        hash_canonical_json_map(&mut hasher, &self.ec_recv_windows);
        hasher.finalize().into()
    }

    /// Write to `<state_dir>/messenger_state.json` unless `last_digest` already
    /// matches. Returns whether a write happened.
    pub fn save_if_changed(
        &self,
        state_dir: &Path,
        last_digest: &mut Option<[u8; 32]>,
    ) -> io::Result<bool> {
        let digest = self.digest();
        if *last_digest == Some(digest) {
            return Ok(false);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(io::Error::other)?);
        write_atomic_0600(&state_dir.join(MESSENGER_STATE_FILENAME), &bytes)?;
        *last_digest = Some(digest);
        Ok(true)
    }

    /// Load the saved state. `Ok(None)` when missing, or when corrupt after the
    /// bad file has been moved aside; other I/O errors propagate so a healthy
    /// file is never replaced by an empty one.
    pub fn load(state_dir: &Path) -> io::Result<Option<Self>> {
        let path = state_dir.join(MESSENGER_STATE_FILENAME);
        let mut text = Zeroizing::new(String::new());
        match File::open(&path) {
            Ok(mut f) => {
                f.read_to_string(&mut text)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        match serde_json::from_str(&text) {
            Ok(state) => Ok(Some(state)),
            Err(_) => {
                let aside = state_dir.join(format!(
                    "{MESSENGER_STATE_FILENAME}.corrupt-{}",
                    unix_now_s()
                ));
                std::fs::rename(&path, &aside)?;
                log::warn!("{MESSENGER_STATE_FILENAME} was corrupt and has been moved aside");
                Ok(None)
            }
        }
    }

    fn restore(&self, messenger: &mut Messenger) -> BridgeResult<()> {
        if !self.ec_counters.is_empty() {
            messenger.load_ec_counters(&self.ec_counters);
        }
        if !self.ec_recv_windows.is_empty() {
            messenger.load_ec_recv_windows(&self.ec_recv_windows)?;
        }
        if !self.tetra_sessions.is_empty() {
            messenger.load_tetra_sessions(&self.tetra_sessions)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Peer device cache (`peer_targets_cache.json`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedIdsPublicIdentity {
    ec_public: Vec<u8>,
    rsa_public_der: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedNgmDevicePublic {
    device_public: [u8; 32],
    prekey_public: [u8; 32],
    prekey_timestamp_bits: u64,
    prekey_signature: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tetra_version: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedTetraPrekeyBundle {
    id_pub: Vec<u8>,
    ecdh_pre: [u8; 32],
    kem_pre: Vec<u8>,
    prekey_sig: Vec<u8>,
    tetra_version: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct PersistedPeerCapabilities {
    #[serde(skip_serializing_if = "Option::is_none")]
    ngm_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ec_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kt_version: Option<u64>,
    supports_ack_v1: bool,
    supports_emoji_tapbacks: bool,
    supports_typing: bool,
    supports_certified_delivery: bool,
    supports_media_v2: bool,
    supports_balloons: bool,
    supports_send_later: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedDeviceTarget {
    participant: String,
    push_token: Vec<u8>,
    session_token: Vec<u8>,
    identity: PersistedIdsPublicIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ngm: Option<PersistedNgmDevicePublic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tetra: Option<PersistedTetraPrekeyBundle>,
    #[serde(default)]
    capabilities: PersistedPeerCapabilities,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    linked_uris: Vec<String>,
}

impl PersistedDeviceTarget {
    fn from_target(t: &DeviceTarget) -> Self {
        let c = &t.capabilities;
        Self {
            participant: t.participant.clone(),
            push_token: t.push_token.clone(),
            session_token: t.session_token.clone(),
            identity: PersistedIdsPublicIdentity {
                ec_public: t.identity.ec_public.clone(),
                rsa_public_der: t.identity.rsa_public_der.clone(),
            },
            ngm: t.ngm.as_ref().map(|n| PersistedNgmDevicePublic {
                device_public: n.device_public,
                prekey_public: n.prekey_public,
                prekey_timestamp_bits: n.prekey_timestamp_bits,
                prekey_signature: n.prekey_signature.to_vec(),
                tetra_version: n.tetra_version,
            }),
            tetra: t.tetra.as_ref().map(|b| PersistedTetraPrekeyBundle {
                id_pub: b.id_pub.clone(),
                ecdh_pre: b.ecdh_pre,
                kem_pre: b.kem_pre.clone(),
                prekey_sig: b.prekey_sig.clone(),
                tetra_version: b.tetra_version,
            }),
            capabilities: PersistedPeerCapabilities {
                ngm_version: c.ngm_version,
                ec_version: c.ec_version,
                kt_version: c.kt_version,
                supports_ack_v1: c.supports_ack_v1,
                supports_emoji_tapbacks: c.supports_emoji_tapbacks,
                supports_typing: c.supports_typing,
                supports_certified_delivery: c.supports_certified_delivery,
                supports_media_v2: c.supports_media_v2,
                supports_balloons: c.supports_balloons,
                supports_send_later: c.supports_send_later,
            },
            linked_uris: t.linked_uris.clone(),
        }
    }

    fn to_target(&self) -> Option<DeviceTarget> {
        if self.push_token.is_empty() || self.participant.trim().is_empty() {
            return None;
        }
        let ngm = match &self.ngm {
            Some(n) => Some(NgmDevicePublic {
                device_public: n.device_public,
                prekey_public: n.prekey_public,
                prekey_timestamp_bits: n.prekey_timestamp_bits,
                prekey_signature: n.prekey_signature.as_slice().try_into().ok()?,
                tetra_version: n.tetra_version,
            }),
            None => None,
        };
        let c = &self.capabilities;
        Some(DeviceTarget {
            participant: self.participant.clone(),
            push_token: self.push_token.clone(),
            session_token: self.session_token.clone(),
            identity: IdsPublicIdentity {
                ec_public: self.identity.ec_public.clone(),
                rsa_public_der: self.identity.rsa_public_der.clone(),
            },
            ngm,
            tetra: self.tetra.as_ref().map(|b| TetraPrekeyBundle {
                id_pub: b.id_pub.clone(),
                ecdh_pre: b.ecdh_pre,
                kem_pre: b.kem_pre.clone(),
                prekey_sig: b.prekey_sig.clone(),
                tetra_version: b.tetra_version,
            }),
            capabilities: PeerCapabilities {
                ngm_version: c.ngm_version,
                ec_version: c.ec_version,
                kt_version: c.kt_version,
                supports_ack_v1: c.supports_ack_v1,
                supports_emoji_tapbacks: c.supports_emoji_tapbacks,
                supports_typing: c.supports_typing,
                supports_certified_delivery: c.supports_certified_delivery,
                supports_media_v2: c.supports_media_v2,
                supports_balloons: c.supports_balloons,
                supports_send_later: c.supports_send_later,
            },
            linked_uris: self.linked_uris.clone(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedPeerUriEntry {
    cached_at_s: u64,
    devices: Vec<PersistedDeviceTarget>,
}

/// Bounded cache of public IDS device lists, keyed by normalised handle.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerTargetsCache {
    version: u32,
    #[serde(default)]
    by_uri: HashMap<String, PersistedPeerUriEntry>,
}

impl Default for PeerTargetsCache {
    fn default() -> Self {
        Self {
            version: PEER_TARGETS_CACHE_VERSION,
            by_uri: HashMap::new(),
        }
    }
}

impl PeerTargetsCache {
    pub fn load(state_dir: &Path) -> Self {
        std::fs::read(state_dir.join(PEER_TARGETS_CACHE_FILENAME))
            .ok()
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok())
            .filter(|c| c.version == PEER_TARGETS_CACHE_VERSION)
            .unwrap_or_default()
    }

    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        write_atomic_0600(&state_dir.join(PEER_TARGETS_CACHE_FILENAME), &bytes)
    }

    /// Replace the cached device list of every handle present in `targets`.
    pub fn upsert(&mut self, targets: &[DeviceTarget], now_s: u64) {
        let mut grouped: HashMap<String, Vec<PersistedDeviceTarget>> = HashMap::new();
        for t in targets.iter().filter(|t| !t.push_token.is_empty()) {
            let uri = normalize_handle(&t.participant);
            if uri.is_empty() {
                continue;
            }
            let list = grouped.entry(uri).or_default();
            if list.len() < MAX_PERSISTED_DEVICES_PER_URI
                && !list.iter().any(|d| d.push_token == t.push_token)
            {
                list.push(PersistedDeviceTarget::from_target(t));
            }
        }
        for (uri, devices) in grouped {
            self.by_uri.insert(
                uri,
                PersistedPeerUriEntry {
                    cached_at_s: now_s,
                    devices,
                },
            );
        }
        while self.by_uri.len() > MAX_PERSISTED_PEER_URIS {
            let Some(oldest) = self
                .by_uri
                .iter()
                .min_by_key(|(_, e)| e.cached_at_s)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.by_uri.remove(&oldest);
        }
    }

    fn is_fresh(entry: &PersistedPeerUriEntry, now_s: u64) -> bool {
        !entry.devices.is_empty()
            && entry.cached_at_s >= now_s.saturating_sub(DEVICE_TARGET_CACHE_TTL_SECS)
            && entry.cached_at_s <= now_s.saturating_add(DEVICE_TARGET_CACHE_TTL_SECS)
    }

    /// Unexpired devices for `uri`, or `None` when it must be queried again.
    pub fn fresh_targets(&self, uri: &str, now_s: u64) -> Option<Vec<DeviceTarget>> {
        let entry = self.by_uri.get(&normalize_handle(uri))?;
        if !Self::is_fresh(entry, now_s) {
            return None;
        }
        let devs: Vec<DeviceTarget> = entry
            .devices
            .iter()
            .filter_map(PersistedDeviceTarget::to_target)
            .collect();
        (!devs.is_empty()).then_some(devs)
    }

    pub fn all_fresh_targets(&self, now_s: u64) -> Vec<DeviceTarget> {
        let mut by_token: HashMap<Vec<u8>, DeviceTarget> = HashMap::new();
        for entry in self.by_uri.values().filter(|e| Self::is_fresh(e, now_s)) {
            for target in entry
                .devices
                .iter()
                .filter_map(PersistedDeviceTarget::to_target)
            {
                match by_token.entry(target.push_token.clone()) {
                    std::collections::hash_map::Entry::Occupied(mut occ) => {
                        let merged = imsg::messages::merge_device_target(occ.get(), &target);
                        occ.insert(merged);
                    }
                    std::collections::hash_map::Entry::Vacant(vac) => {
                        vac.insert(target);
                    }
                }
            }
        }
        by_token.into_values().collect()
    }

    /// Drop a stale device and/or everything cached for `sender`.
    pub fn evict(&mut self, sender: Option<&str>, token: Option<&[u8]>) -> bool {
        let mut removed = false;
        if let Some(tok) = token.filter(|t| !t.is_empty()) {
            for entry in self.by_uri.values_mut() {
                let before = entry.devices.len();
                entry.devices.retain(|d| d.push_token.as_slice() != tok);
                removed |= entry.devices.len() != before;
            }
            self.by_uri.retain(|_, e| !e.devices.is_empty());
        }
        if let Some(s) = sender {
            removed |= self.by_uri.remove(&normalize_handle(s)).is_some();
        }
        removed
    }
}

// ---------------------------------------------------------------------------
// Outbound retry cache (`c = 120`)
// ---------------------------------------------------------------------------

/// A single-device resend requested by a peer that could not decrypt.
#[derive(Clone, Debug)]
pub(crate) struct DeviceRetryPlan {
    pub sender: Option<String>,
    pub token: Vec<u8>,
    pub msg: IMMessage,
}

struct RetryCacheEntry {
    guid: String,
    msg: IMMessage,
    recorded_at: Instant,
    /// Normalized handles originally targeted by this message (recipients + own aliases).
    allowed_handles: HashSet<String>,
    /// Original target device push tokens this message was sent to.
    allowed_tokens: HashSet<Vec<u8>>,
}

/// Recently sent messages, resent at most once per `(guid, device)` strictly to
/// an authorized original recipient and original target push token within TTL
/// and per-requester rate limits.
#[derive(Default)]
pub(crate) struct OutboundRetryCache {
    entries: VecDeque<RetryCacheEntry>,
    retried: HashSet<(String, Vec<u8>)>,
    requester_hits: HashMap<String, VecDeque<Instant>>,
}

impl OutboundRetryCache {
    pub fn record(
        &mut self,
        msg: &IMMessage,
        allowed_handles: &[String],
        allowed_tokens: &[Vec<u8>],
    ) {
        self.record_at(msg, allowed_handles, allowed_tokens, Instant::now());
    }

    pub(crate) fn record_at(
        &mut self,
        msg: &IMMessage,
        allowed_handles: &[String],
        allowed_tokens: &[Vec<u8>],
        now: Instant,
    ) {
        let key = msg.id.trim().to_ascii_uppercase();
        if key.is_empty() {
            return;
        }
        let handles: HashSet<String> = allowed_handles
            .iter()
            .map(|h| normalize_handle(h))
            .filter(|h| !h.is_empty())
            .collect();
        let tokens: HashSet<Vec<u8>> = allowed_tokens
            .iter()
            .filter(|t| !t.is_empty())
            .cloned()
            .collect();
        self.entries.retain(|e| e.guid != key);
        self.entries.push_back(RetryCacheEntry {
            guid: key,
            msg: msg.clone(),
            recorded_at: now,
            allowed_handles: handles,
            allowed_tokens: tokens,
        });
        while self.entries.len() > RECENT_OUTBOUND_RETRY_CAP {
            if let Some(evicted) = self.entries.pop_front() {
                self.retried.retain(|(g, _)| g != &evicted.guid);
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let mut expired = HashSet::new();
        self.entries.retain(|e| {
            let keep = now.saturating_duration_since(e.recorded_at) <= OUTBOUND_RETRY_TTL;
            if !keep {
                expired.insert(e.guid.clone());
            }
            keep
        });
        if !expired.is_empty() {
            self.retried.retain(|(g, _)| !expired.contains(g));
        }
    }

    /// Whether `guid` matches an unexpired outbound message sent to `sender`.
    pub(crate) fn has_recent_guid_for_sender(
        &mut self,
        guid: &str,
        sender: &str,
        now: Instant,
    ) -> bool {
        self.prune_expired(now);
        let key = guid.trim().to_ascii_uppercase();
        let norm_sender = normalize_handle(sender);
        if key.is_empty() || norm_sender.is_empty() {
            return false;
        }
        self.entries
            .iter()
            .rev()
            .any(|e| e.guid == key && e.allowed_handles.contains(&norm_sender))
    }

    /// Whether `sender` is an authorized recipient of any unexpired recent outbound message.
    pub(crate) fn has_recent_recipient(&mut self, sender: &str, now: Instant) -> bool {
        self.prune_expired(now);
        let norm_sender = normalize_handle(sender);
        if norm_sender.is_empty() {
            return false;
        }
        self.entries
            .iter()
            .rev()
            .any(|e| e.allowed_handles.contains(&norm_sender))
    }

    pub fn plan(
        &mut self,
        for_uuid: Option<&str>,
        status: Option<i64>,
        error: Option<&str>,
        sender: Option<&str>,
        token: Option<&[u8]>,
    ) -> Option<DeviceRetryPlan> {
        self.plan_at(for_uuid, status, error, sender, token, Instant::now())
    }

    pub(crate) fn plan_at(
        &mut self,
        for_uuid: Option<&str>,
        status: Option<i64>,
        error: Option<&str>,
        sender: Option<&str>,
        token: Option<&[u8]>,
        now: Instant,
    ) -> Option<DeviceRetryPlan> {
        if !Messenger::is_decryption_nack(status, error) {
            return None;
        }
        self.prune_expired(now);
        let guid = for_uuid?.trim().to_ascii_uppercase();
        if guid.is_empty() {
            return None;
        }
        let token = token.filter(|t| !t.is_empty())?;
        // Require a non-empty requester handle and normalize it.
        let requester = normalize_handle(sender?.trim());
        if requester.is_empty() {
            return None;
        }

        // Per-requester rate limiting.
        self.requester_hits.retain(|_, times| {
            while let Some(&front) = times.front() {
                if now.saturating_duration_since(front) > RETRY_RATE_WINDOW {
                    times.pop_front();
                } else {
                    break;
                }
            }
            !times.is_empty()
        });
        if let Some(times) = self.requester_hits.get(&requester) {
            if times.len() >= RETRY_MAX_PER_REQUESTER {
                return None;
            }
        }

        // Authorize strictly against original recipient handles AND original target push tokens.
        let msg = self
            .entries
            .iter()
            .rev()
            .find(|e| {
                e.guid == guid
                    && e.allowed_handles.contains(&requester)
                    && e.allowed_tokens.contains(token)
            })
            .map(|e| e.msg.clone())?;

        if !self.retried.insert((guid, token.to_vec())) {
            return None;
        }
        if self.requester_hits.len() >= MAX_TRACKED_RETRY_REQUESTERS
            && !self.requester_hits.contains_key(&requester)
        {
            if let Some(oldest_key) = self
                .requester_hits
                .iter()
                .min_by_key(|(_, v)| v.back().copied())
                .map(|(k, _)| k.clone())
            {
                self.requester_hits.remove(&oldest_key);
            }
        }
        self.requester_hits
            .entry(requester.clone())
            .or_default()
            .push_back(now);

        Some(DeviceRetryPlan {
            sender: Some(requester),
            token: token.to_vec(),
            msg,
        })
    }
}

/// `true` only for a decode error proving that a cached peer key is stale.
/// Duplicates, replays, and ratchet desyncs are not key problems.
pub(crate) fn is_peer_key_verification_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    let benign = [
        "duplicate",
        "already consumed",
        "replay",
        "ratchet desync",
        "unknown peer",
    ];
    !benign.iter().any(|b| lower.contains(b))
        && (lower.contains("signature") || lower.contains("missing ngm"))
}

// ---------------------------------------------------------------------------
// Suspend detection
// ---------------------------------------------------------------------------

/// Detects suspend by comparing `CLOCK_BOOTTIME` with `CLOCK_MONOTONIC`.
#[derive(Clone, Debug)]
pub struct SleepWakeDetector {
    last_gap: Duration,
}

impl Default for SleepWakeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl SleepWakeDetector {
    pub fn new() -> Self {
        Self {
            last_gap: Self::suspended_time(),
        }
    }

    fn suspended_time() -> Duration {
        use rustix::time::{clock_gettime, ClockId};
        let to_dur = |ts: rustix::time::Timespec| {
            Duration::new(
                u64::try_from(ts.tv_sec).unwrap_or(0),
                u32::try_from(ts.tv_nsec).unwrap_or(0),
            )
        };
        to_dur(clock_gettime(ClockId::Boottime))
            .saturating_sub(to_dur(clock_gettime(ClockId::Monotonic)))
    }

    /// `Some(gap)` when the machine slept for at least [`WAKE_JUMP_THRESHOLD`]
    /// since the previous call.
    pub fn check(&mut self) -> Option<Duration> {
        self.check_with(Self::suspended_time())
    }

    fn check_with(&mut self, total: Duration) -> Option<Duration> {
        let gap = total.saturating_sub(self.last_gap);
        self.last_gap = total;
        (gap >= WAKE_JUMP_THRESHOLD).then_some(gap)
    }
}

// ---------------------------------------------------------------------------
// Courier assembly
// ---------------------------------------------------------------------------

/// Persisted exponential backoff state for automatic IDS re-registration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IdsReregisterBackoff {
    pub last_attempt_unix_s: u64,
    pub consecutive_failures: u32,
}

impl IdsReregisterBackoff {
    pub fn load(state_dir: &Path) -> Self {
        std::fs::read(state_dir.join(IDS_REREGISTER_STATE_FILENAME))
            .ok()
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, state_dir: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        write_atomic_0600(&state_dir.join(IDS_REREGISTER_STATE_FILENAME), &bytes)
    }

    pub fn cooldown_secs(&self) -> u64 {
        let shift = self
            .consecutive_failures
            .min(AUTO_REREGISTER_MAX_BACKOFF_EXP);
        AUTO_REREGISTER_BASE_COOLDOWN_SECS.saturating_mul(1u64 << shift)
    }

    pub fn is_allowed(&self, now_s: u64) -> bool {
        if self.last_attempt_unix_s == 0 {
            return true;
        }
        now_s >= self.last_attempt_unix_s.saturating_add(self.cooldown_secs())
    }

    pub fn note_attempt(&mut self, now_s: u64) {
        self.last_attempt_unix_s = now_s;
    }

    pub fn note_success(&mut self, now_s: u64) {
        self.last_attempt_unix_s = now_s;
        self.consecutive_failures = 0;
    }

    pub fn note_failure(&mut self, now_s: u64) {
        self.last_attempt_unix_s = now_s;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

/// Everything a live session needs beyond the `Messenger` itself.
pub struct LiveContext {
    pub(crate) state_dir: PathBuf,
    pub(crate) ids_cert: Vec<u8>,
    pub(crate) ids_key: RsaPrivateKey,
    pub(crate) peer_targets: PeerTargetsCache,
    pub(crate) last_persisted_state_sha256: Option<[u8; 32]>,
    pub(crate) retry_cache: OutboundRetryCache,
    pub(crate) reregister_backoff: IdsReregisterBackoff,
}

impl std::fmt::Debug for LiveContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveContext").finish_non_exhaustive()
    }
}

impl LiveContext {
    /// Persist ratchets if they changed. Must run after every operation that can
    /// seal or open an encrypted envelope.
    pub(crate) fn persist_ratchets(&mut self, messenger: &Messenger) -> BridgeResult<bool> {
        PersistedMessengerState::snapshot(messenger)?
            .save_if_changed(&self.state_dir, &mut self.last_persisted_state_sha256)
            .map_err(|e| BridgeError::Io(format!("write {MESSENGER_STATE_FILENAME}: {}", e.kind())))
    }

    /// Current device lists for `uris`, asking IDS only for missing or expired
    /// handles (all of them when `force`).
    pub(crate) fn query_targets(
        &mut self,
        messenger: &mut Messenger,
        uris: &[String],
        force: bool,
    ) -> BridgeResult<Vec<DeviceTarget>> {
        let now_s = unix_now_s();
        let mut wanted: Vec<String> = uris
            .iter()
            .map(|u| normalize_handle(u))
            .filter(|u| is_handle_uri(u))
            .collect();
        wanted.sort();
        wanted.dedup();
        let mut out = Vec::new();
        let mut missing = Vec::new();
        for uri in wanted {
            match self
                .peer_targets
                .fresh_targets(&uri, now_s)
                .filter(|_| !force)
            {
                Some(devs) => out.extend(devs),
                None => missing.push(uri),
            }
        }
        if !missing.is_empty() {
            let signer = IdSigningKey::Rsa {
                key: &self.ids_key,
                cert_der: &self.ids_cert,
            };
            let fresh = messenger.query_devices(&missing, &signer)?;
            if !fresh.is_empty() {
                self.peer_targets.upsert(&fresh, now_s);
                self.save_peer_targets();
            }
            out.extend(fresh);
        }
        Ok(out)
    }

    pub(crate) fn save_peer_targets(&self) {
        if let Err(e) = self.peer_targets.save(&self.state_dir) {
            log::warn!(
                "could not write {PEER_TARGETS_CACHE_FILENAME}: {}",
                e.kind()
            );
        }
    }

    pub(crate) fn evict_peer(&mut self, sender: Option<&str>, token: Option<&[u8]>) {
        if self.peer_targets.evict(sender, token) {
            self.save_peer_targets();
        }
    }
}

/// A connected courier that has not been attached to a session yet.
pub struct OpenedCourier {
    pub(crate) messenger: Messenger,
    pub(crate) lifecycle: CourierLifecycle,
    pub(crate) context: LiveContext,
    pub(crate) warm_targets: Vec<DeviceTarget>,
    pub(crate) token_rotated: bool,
    pub(crate) pq3_ready: bool,
    pub(crate) sep_baa_active: bool,
}

pub(crate) fn build_mmcs_config(state_dir: &Path) -> MmcsConfig {
    let client_info = std::fs::read(state_dir.join("device.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["server_friendly_description"].as_str().map(str::to_owned))
        .unwrap_or_else(|| {
            imsg::adi_provision::DeviceHeaders::generate().server_friendly_description
        });
    MmcsConfig {
        mme_client_info: client_info,
        user_agent: format!("IMTransferAgent/1000 {}", device_ua()),
        mini_ua: device_ua(),
        allow_insecure_http: false,
    }
}

/// Save a rotated APNs token back to `push_identity.json` (or the legacy file).
pub(crate) fn persist_push_token(state_dir: &Path, token: &[u8]) {
    if token.is_empty() {
        return;
    }
    let path = state_dir.join("push_identity.json");
    let res = match PushIdentity::load_json(&path) {
        Ok(Some(push)) if push.token == token => return,
        Ok(Some(mut push)) => {
            push.token = token.to_vec();
            // `save_json` picks its own temp path; stage inside a private file and
            // publish with our fsync + rename so a crash never truncates the identity.
            let staged = state_dir.join(format!(".push_identity.stage-{}", std::process::id()));
            let r = push
                .save_json(&staged)
                .map_err(|_| io::Error::other("encode push identity"))
                .and_then(|()| std::fs::read(&staged).map(Zeroizing::new))
                .and_then(|bytes| write_atomic_0600(&path, &bytes));
            let _ = std::fs::remove_file(&staged);
            r
        }
        Ok(None) => write_atomic_0600(&state_dir.join("push_token.bin"), token),
        Err(_) => Err(io::Error::other("push identity unreadable")),
    };
    if let Err(e) = res {
        log::warn!("could not save rotated APNs token: {}", e.kind());
    }
}

/// Load credentials and ratchets, then connect to APNs.
///
/// `_lock` proves that the caller already owns `session.lock`. Blocks for the
/// duration of the TLS handshake, so callers must not hold the session mutex.
pub fn open_live_courier(
    state_dir: &Path,
    identity: &LiveIdentity,
    _lock: &SessionLock,
) -> BridgeResult<OpenedCourier> {
    let (push_cert, push_key, push_token) =
        match PushIdentity::load_json(&state_dir.join("push_identity.json"))? {
            Some(p) => (p.cert_der, p.key, p.token),
            None => {
                let cert = read_secret(&state_dir.join("push_cert.der"))?.to_vec();
                let key =
                    RsaPrivateKey::from_pkcs1_der(&read_secret(&state_dir.join("push_key.der"))?)?;
                let token = std::fs::read(state_dir.join("push_token.bin")).unwrap_or_default();
                (cert, PushKey::Rsa(key), token)
            }
        };
    let sep_baa_active = matches!(push_key, PushKey::AuroraSepBaa { .. });
    let ids_cert = read_secret(&state_dir.join("ids_cert.der"))?.to_vec();
    let ids_key = RsaPrivateKey::from_pkcs1_der(&read_secret(&state_dir.join("ids_key.der"))?)?;
    let msg_id = IdsMessageIdentity::from_der(
        &read_secret(&state_dir.join("msg_ec.der"))?,
        &read_secret(&state_dir.join("msg_rsa.der"))?,
    )?;
    let ngm = NgmIdentity::load_json(&state_dir.join("ngm_identity.json"))?;
    let saved_state = PersistedMessengerState::load(state_dir)
        .map_err(|e| BridgeError::Io(format!("read {MESSENGER_STATE_FILENAME}: {}", e.kind())))?;

    let mut lifecycle = CourierLifecycle::new_with_push_key(
        push_cert,
        push_key,
        (!push_token.is_empty()).then(|| push_token.clone()),
    );
    let mut topics: Vec<String> = vec!["com.apple.private.alloy.sms".into()];
    for t in DEFAULT_APNS_TOPICS {
        if !topics.iter().any(|x| x == t) {
            topics.push((*t).to_owned());
        }
    }
    lifecycle.set_topics(&topics);
    let (courier, token_rotated) = lifecycle.connect_tracking_rotation()?;
    if courier.token() != push_token.as_slice() {
        persist_push_token(state_dir, courier.token());
    }

    let mut messenger = Messenger::new(courier, msg_id, identity.self_handle.clone())?;
    messenger.set_self_aliases(identity.self_aliases.clone());
    messenger.set_mmcs_config(build_mmcs_config(state_dir));
    let pq3_ready = ngm.is_some();
    if let Some(ngm) = ngm {
        messenger.set_ngm(ngm);
    }
    let mut last_persisted_state_sha256 = None;
    if let Some(state) = saved_state {
        state.restore(&mut messenger)?;
        last_persisted_state_sha256 = Some(state.digest());
    }

    let peer_targets = PeerTargetsCache::load(state_dir);
    let reregister_backoff = IdsReregisterBackoff::load(state_dir);
    let warm_targets = peer_targets.all_fresh_targets(unix_now_s());
    Ok(OpenedCourier {
        messenger,
        lifecycle,
        context: LiveContext {
            state_dir: state_dir.to_path_buf(),
            ids_cert,
            ids_key,
            peer_targets,
            last_persisted_state_sha256,
            retry_cache: OutboundRetryCache::default(),
            reregister_backoff,
        },
        warm_targets,
        token_rotated,
        pq3_ready,
        sep_baa_active,
    })
}

// ---------------------------------------------------------------------------
// IDS re-registration
// ---------------------------------------------------------------------------

/// Whether the IDS certificate expires within a day.
pub(crate) fn ids_certificate_due(cert_der: &[u8], now_s: u64) -> bool {
    cert_validity_unix(cert_der)
        .map(|(_, not_after)| now_s.saturating_add(IDS_CERT_EXPIRY_MARGIN_SECS) >= not_after)
        .unwrap_or(false)
}

/// Whether enough time has passed to attempt another automatic registration.
pub(crate) fn reregister_allowed(backoff: &IdsReregisterBackoff, now_s: u64) -> bool {
    backoff.is_allowed(now_s)
}

pub(crate) fn baa_signer(cfg: &StateConfig) -> BridgeResult<Option<Box<dyn BaaSigner>>> {
    match (cfg.baa_url.as_deref(), cfg.baa_cmd.as_deref()) {
        (Some(_), Some(_)) => Err(BridgeError::InvalidFieldValue(
            "config.json sets both baa_url and baa_cmd".into(),
        )),
        (Some(url), None) => Ok(Some(Box::new(RemoteBaaSigner::http(url, None)))),
        (None, Some(cmd)) => Ok(Some(Box::new(RemoteBaaSigner::from_command_line(cmd)?))),
        (None, None) => {
            let aurora = imsg::aurora_baa::AuroraBaaClient::default_socket();
            Ok(aurora.is_available().then(|| {
                Box::new(RemoteBaaSigner::aurora_socket(
                    aurora.socket_path().to_path_buf(),
                )) as Box<dyn BaaSigner>
            }))
        }
    }
}

/// Re-register every account handle with IDS after a push-token rotation or
/// near certificate expiry, using only the saved login (never a password).
///
/// Performs several blocking HTTPS requests; call without the session mutex.
pub(crate) fn reregister_ids(
    state_dir: &Path,
    fallback_handle: &str,
) -> BridgeResult<MultiHandleRegistration> {
    let cfg = load_config(state_dir);
    let mut client = imsg::client::Client::new();
    if !client.load_state(&state_dir.join("client.json"))? {
        return Err(BridgeError::NotConnected("client.json is missing".into()));
    }
    let dsid = client
        .login_session()
        .map(|l| l.dsid.clone())
        .ok_or_else(|| BridgeError::NotConnected("no saved Apple ID login".into()))?;

    let auth_path = state_dir.join("ids_auth.json");
    let saved_auth = IdsAuthMaterial::load_json(&auth_path)?;
    let auth_expiring = saved_auth.as_ref().is_none_or(|a| {
        a.validity_unix()
            .map(|(_, na)| na <= unix_now_s().saturating_add(86_400))
            .unwrap_or(false)
    });
    let auth = match saved_auth {
        Some(a) if !auth_expiring => a,
        _ => {
            client.ensure_ids_bag()?;
            let reg_key = IdsRegistrationRsaKeyPair::generate()?;
            let auth_cert_der = client.authenticate_ds(&reg_key)?;
            let fresh = IdsAuthMaterial {
                reg_key,
                auth_cert_der,
            };
            fresh.save_json(&auth_path)?;
            fresh
        }
    };
    let push = PushIdentity::load_json(&state_dir.join("push_identity.json"))?
        .filter(|p| !p.token.is_empty())
        .ok_or_else(|| BridgeError::NotConnected("push_identity.json has no token".into()))?;
    let msg_id = IdsMessageIdentity::from_der(
        &read_secret(&state_dir.join("msg_ec.der"))?,
        &read_secret(&state_dir.join("msg_rsa.der"))?,
    )?;
    let ngm = NgmIdentity::load_json(&state_dir.join("ngm_identity.json"))?
        .ok_or_else(|| BridgeError::NotConnected("ngm_identity.json is missing".into()))?;
    let signer = baa_signer(&cfg)?;

    use base64::Engine as _;
    let vd = base64::engine::general_purpose::STANDARD
        .decode(
            PureRustNacProvider::new()
                .generate_validation_data()?
                .trim(),
        )
        .map_err(|_| BridgeError::Protocol("validation data is not base64".into()))?;
    let reg = register_all_handles(
        &client,
        &format!("D:{dsid}"),
        &auth,
        &push,
        &msg_id,
        &ngm,
        &vd,
        signer.as_deref(),
        &[normalize_handle(fallback_handle)],
        None,
        None,
    )?;

    write_atomic_0600(&state_dir.join("ids_cert.der"), &reg.cert_der)?;
    write_atomic_0600(&state_dir.join("ids_key.der"), auth.reg_key.pkcs1_der())?;
    let mut updated = load_config(state_dir);
    updated.default_handle = Some(reg.default_handle.clone());
    updated.confirmed_handles = reg.registered_uris.clone();
    if !reg.service_certs.is_empty() {
        updated.service_certs = reg.service_certs.clone();
    }
    if let Ok(body) = serde_json::to_vec_pretty(&updated) {
        write_atomic_0600(&state_dir.join("config.json"), &body)?;
    }
    Ok(reg)
}

// ---------------------------------------------------------------------------
// Attachment storage
// ---------------------------------------------------------------------------

/// Reduce an untrusted file name to a safe single path component.
pub(crate) fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut out = String::with_capacity(base.len());
    for c in base.chars() {
        let ok = c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ' | '(' | ')' | '+');
        let c = if ok { c } else { '_' };
        if c == '.' && out.ends_with('.') {
            continue;
        }
        if out.len() + c.len_utf8() > 120 {
            break;
        }
        out.push(c);
    }
    let trimmed = out.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        "attachment".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Write decrypted attachment bytes into `<state_dir>/attachments/` (`0600`) and
/// return the bare file name. Never follows or escapes the directory.
/// Sniff allowlisted safe image/audio/video magic bytes (M-8 defense-in-depth).
pub(crate) fn sniff_safe_media_ext(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 8 && data[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("png");
    }
    if data.len() >= 3 && data[..3] == [0xFF, 0xD8, 0xFF] {
        return Some("jpg");
    }
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        return Some("gif");
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Some("webp");
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return Some("wav");
    }
    if data.len() >= 4 && &data[..4] == b"caff" {
        return Some("caf");
    }
    if data.len() >= 4 && &data[..4] == b"OggS" {
        return Some("ogg");
    }
    if data.len() >= 4 && &data[..4] == b"fLaC" {
        return Some("flac");
    }
    if data.starts_with(b"#!AMR\n") || data.starts_with(b"#!AMR-WB\n") {
        return Some("amr");
    }
    if data.len() >= 4 && data[..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some("webm");
    }
    if data.len() >= 3 && &data[..3] == b"ID3" {
        return Some("mp3");
    }
    if data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0 {
        // ADTS AAC: 12-bit syncword 0xFFF and layer bits == 0b00 (`(b1 & 0xF6) == 0xF0`).
        if (data[1] & 0xF6) == 0xF0 {
            return Some("aac");
        }
        // MPEG Audio Layer I/II/III: version != reserved (0b01) and layer != reserved (0b00).
        let version = (data[1] >> 3) & 0x03;
        let layer = (data[1] >> 1) & 0x03;
        if version != 0x01 && layer != 0x00 {
            return Some("mp3");
        }
    }
    // ISO BMFF (`ftyp` box): AVIF, HEIC/HEIF, QuickTime MOV, M4A, 3GP, MP4.
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return sniff_isobmff_ext(data);
    }
    None
}

fn is_isobmff_avif_brand(b: &[u8]) -> bool {
    matches!(b, b"avif" | b"avis")
}

fn is_isobmff_heif_brand(b: &[u8]) -> bool {
    matches!(
        b,
        b"heic"
            | b"heix"
            | b"hevc"
            | b"hevx"
            | b"heim"
            | b"heis"
            | b"hevm"
            | b"hevs"
            | b"mif1"
            | b"msf1"
    )
}

fn is_isobmff_m4a_brand(b: &[u8]) -> bool {
    matches!(b, b"M4A " | b"M4B " | b"M4P ")
}

fn is_isobmff_3gp_brand(b: &[u8]) -> bool {
    matches!(b, b"3gp4" | b"3gp5" | b"3gp6" | b"3g2a" | b"3g2b")
}

fn is_isobmff_video_brand(b: &[u8]) -> bool {
    matches!(
        b,
        b"qt  "
            | b"isom"
            | b"iso2"
            | b"iso3"
            | b"iso4"
            | b"iso5"
            | b"iso6"
            | b"mp41"
            | b"mp42"
            | b"M4V "
            | b"M4VH"
            | b"M4VP"
            | b"avc1"
            | b"mmp4"
            | b"dash"
            | b"msnv"
            | b"av01"
            | b"mp71"
    ) || is_isobmff_3gp_brand(b)
}

fn isobmff_compat_slice(data: &[u8]) -> &[u8] {
    let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let end = if box_size >= 16 {
        box_size.min(data.len()).min(256)
    } else {
        data.len().min(64)
    };
    if end >= 16 {
        &data[16..end]
    } else {
        &[]
    }
}

fn sniff_isobmff_ext(data: &[u8]) -> Option<&'static str> {
    let major = &data[8..12];
    if is_isobmff_avif_brand(major) {
        return Some("avif");
    }
    if is_isobmff_heif_brand(major) {
        return Some("heic");
    }
    if is_isobmff_m4a_brand(major) {
        return Some("m4a");
    }

    let compat = isobmff_compat_slice(data);
    let mut has_avif = false;
    let mut has_heif = false;
    let mut has_m4a = false;
    let mut has_video = is_isobmff_video_brand(major);
    for chunk in compat.as_chunks::<4>().0 {
        if is_isobmff_avif_brand(chunk) {
            has_avif = true;
        }
        if is_isobmff_heif_brand(chunk) {
            has_heif = true;
        }
        if is_isobmff_m4a_brand(chunk) {
            has_m4a = true;
        }
        if is_isobmff_video_brand(chunk) {
            has_video = true;
        }
    }

    if has_avif && !has_video {
        return Some("avif");
    }
    if has_heif && !has_video {
        return Some("heic");
    }
    if has_m4a && !matches!(major, b"qt  " | b"M4V " | b"M4VH" | b"M4VP") {
        return Some("m4a");
    }
    if major == b"qt  " {
        return Some("mov");
    }
    if is_isobmff_3gp_brand(major) {
        return Some("3gp");
    }
    if has_video {
        return Some("mp4");
    }
    None
}

fn is_generic_isobmff_m4a_candidate(data: &[u8]) -> bool {
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return false;
    }
    let major = &data[8..12];
    if matches!(major, b"qt  " | b"M4V " | b"M4VH" | b"M4VP" | b"avc1") {
        return false;
    }
    let is_generic = |b: &[u8]| matches!(b, b"isom" | b"iso2" | b"mp41" | b"mp42");
    if is_generic(major) {
        return true;
    }
    isobmff_compat_slice(data)
        .as_chunks::<4>()
        .0
        .iter()
        .any(|chunk| is_generic(chunk))
}

/// Normalize an inbound downloaded attachment's extension to match its content-sniffed
/// safe media type, or `.bin` for any unrecognized/non-media payload (M-8).
pub(crate) fn normalize_inbound_attachment_name(original_name: &str, data: &[u8]) -> String {
    let clean = sanitize_filename(original_name);
    let (stem, orig_ext_lower) = match clean.rfind('.') {
        Some(idx) if idx > 0 => (&clean[..idx], clean[idx + 1..].to_ascii_lowercase()),
        _ => (clean.as_str(), String::new()),
    };
    let safe_stem = if stem.is_empty() { "attachment" } else { stem };
    let ext = match sniff_safe_media_ext(data) {
        Some("mp4") if orig_ext_lower == "m4a" && is_generic_isobmff_m4a_candidate(data) => "m4a",
        Some(e) => e,
        None => "bin",
    };
    format!("{safe_stem}.{ext}")
}

pub(crate) fn save_attachment(
    state_dir: &Path,
    msg_guid: &str,
    index: usize,
    original_name: &str,
    data: &[u8],
) -> BridgeResult<String> {
    let dir = state_dir.join(ATTACHMENTS_DIRNAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    if !std::fs::symlink_metadata(&dir)?.is_dir() {
        return Err(BridgeError::SecurityViolation(
            "attachments path is not a directory".into(),
        ));
    }
    let safe_id: String = msg_guid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(64)
        .collect();
    if safe_id.is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "attachment message id".into(),
        ));
    }
    let name = format!("{safe_id}_{index}_{}", sanitize_filename(original_name));
    write_atomic_0600(&dir.join(&name), data)?;
    Ok(name)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) struct TempDir(pub PathBuf);
    impl TempDir {
        pub fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "enclave-live-{tag}-{}-{}",
                std::process::id(),
                TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&p).expect("create temp dir");
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn target(uri: &str, tok: u8) -> DeviceTarget {
        DeviceTarget {
            participant: uri.to_owned(),
            push_token: vec![tok; 32],
            session_token: vec![9],
            identity: IdsPublicIdentity {
                ec_public: vec![1],
                rsa_public_der: vec![2],
            },
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: Vec::new(),
        }
    }

    #[test]
    fn session_lock_is_mutually_exclusive_and_released_on_drop() {
        let d = TempDir::new("lock");
        let first = SessionLock::acquire(&d.0).expect("first lock");
        let err = SessionLock::acquire(&d.0).expect_err("second lock must fail");
        assert!(err.to_string().contains("held by another Enclave process"));
        let mode = std::fs::metadata(d.0.join(SESSION_LOCK_FILENAME))
            .expect("lock metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(first);
        SessionLock::acquire(&d.0).expect("lock is free again");
    }

    #[test]
    fn messenger_state_round_trips_atomically_and_skips_unchanged_writes() {
        let d = TempDir::new("state");
        let state = PersistedMessengerState {
            tetra_sessions: "{\"a\":1}".into(),
            ec_counters: "{\"x\":1,\"y\":2}".into(),
            ec_recv_windows: "{}".into(),
        };
        let mut digest = None;
        assert!(state.save_if_changed(&d.0, &mut digest).expect("write"));
        assert!(!state.save_if_changed(&d.0, &mut digest).expect("skip"));
        let reordered = PersistedMessengerState {
            tetra_sessions: state.tetra_sessions.clone(),
            ec_counters: "{\"y\":2,\"x\":1}".into(),
            ec_recv_windows: state.ec_recv_windows.clone(),
        };
        assert!(!reordered
            .save_if_changed(&d.0, &mut digest)
            .expect("same content"));
        let path = d.0.join(MESSENGER_STATE_FILENAME);
        assert_eq!(
            std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            PersistedMessengerState::load(&d.0).expect("load"),
            Some(state)
        );
        assert_eq!(
            std::fs::read_dir(&d.0).expect("dir").count(),
            1,
            "no temp files left"
        );
    }

    #[test]
    fn corrupt_messenger_state_is_moved_aside() {
        let d = TempDir::new("corrupt");
        std::fs::write(d.0.join(MESSENGER_STATE_FILENAME), b"{oops").expect("seed");
        assert_eq!(PersistedMessengerState::load(&d.0).expect("load"), None);
        let names: Vec<String> = std::fs::read_dir(&d.0)
            .expect("dir")
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        assert!(names.iter().any(|n| n.contains(".corrupt-")));
        assert!(!names.iter().any(|n| n == MESSENGER_STATE_FILENAME));
    }

    #[test]
    fn peer_cache_expires_evicts_and_survives_reload() {
        let d = TempDir::new("peers");
        let mut cache = PeerTargetsCache::default();
        cache.upsert(
            &[target("tel:+15551230001", 1), target("mailto:a@b.co", 2)],
            1_000,
        );
        cache.save(&d.0).expect("save");
        let mut cache = PeerTargetsCache::load(&d.0);
        assert_eq!(
            cache
                .fresh_targets("+1 (555) 123-0001", 1_100)
                .map(|v| v.len()),
            Some(1)
        );
        assert!(
            cache.fresh_targets("tel:+15551230001", 1_301).is_none(),
            "expired"
        );
        assert!(
            cache.fresh_targets("tel:+15559999999", 1_100).is_none(),
            "missing"
        );
        assert!(cache.evict(None, Some(&[2; 32])));
        assert!(cache.fresh_targets("mailto:a@b.co", 1_100).is_none());
        assert!(cache.evict(Some("tel:+15551230001"), None));
        assert!(!cache.evict(Some("tel:+15551230001"), None));
    }

    #[test]
    fn identity_comes_from_config_and_ignores_placeholders() {
        let d = TempDir::new("ident");
        assert_eq!(
            resolve_live_identity(&d.0, Some("mailto:local@enclave")),
            None
        );
        std::fs::write(
            d.0.join("config.json"),
            br#"{"apple_id_email":"Me@Example.com","confirmed_handles":["mailto:me@example.com","tel:+15551230001"]}"#,
        )
        .expect("config");
        let id = resolve_live_identity(&d.0, Some("mailto:enclave@local")).expect("identity");
        assert_eq!(id.self_handle, "tel:+15551230001");
        assert_eq!(id.self_aliases, vec!["mailto:me@example.com".to_owned()]);
        let id = resolve_live_identity(&d.0, Some("me@example.com")).expect("explicit");
        assert_eq!(id.self_handle, "mailto:me@example.com");
    }

    #[test]
    fn decryption_retry_is_planned_once_per_device() {
        let mut cache = OutboundRetryCache::default();
        let mut msg = IMMessage::new_text("x", Vec::new(), String::new());
        msg.id = "AAAA-1".into();
        let allowed_handles = vec!["tel:+15551230001".to_owned()];
        let allowed_tokens = vec![vec![1], vec![2]];
        cache.record(&msg, &allowed_handles, &allowed_tokens);
        let nack = Some("MessageProtection.TetraRatchetingErrors-0");
        assert!(cache
            .plan(
                Some("aaaa-1"),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[1])
            )
            .is_some());
        assert!(cache
            .plan(
                Some("aaaa-1"),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[1])
            )
            .is_none());
        assert!(cache
            .plan(
                Some("aaaa-1"),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[2])
            )
            .is_some());
        assert!(cache
            .plan(
                Some("other"),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[1])
            )
            .is_none());
    }

    #[test]
    fn retry_cache_rejects_unauthorized_requester_token_expiry_and_flood() {
        let mut cache = OutboundRetryCache::default();
        let t0 = Instant::now();
        let nack = Some("MessageProtection.TetraRatchetingErrors-0");

        let mut msg = IMMessage::new_text("secret", Vec::new(), String::new());
        msg.id = "11111111-1111-4111-8111-111111111111".into();
        cache.record_at(
            &msg,
            &["tel:+15551230001".into()],
            &[vec![0xaa, 0xbb]],
            t0,
        );

        // Missing sender rejected.
        assert!(cache
            .plan_at(Some(&msg.id), Some(200), nack, None, Some(&[0xaa, 0xbb]), t0)
            .is_none());
        // Unauthorized handle rejected even with a valid push token.
        assert!(cache
            .plan_at(
                Some(&msg.id),
                Some(200),
                nack,
                Some("tel:+15559998888"),
                Some(&[0xaa, 0xbb]),
                t0
            )
            .is_none());
        // Unauthorized device push token rejected even with an authorized handle.
        assert!(cache
            .plan_at(
                Some(&msg.id),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[0xcc, 0xdd]),
                t0
            )
            .is_none());
        // Expired entry (> 5 min TTL) rejected.
        assert!(cache
            .plan_at(
                Some(&msg.id),
                Some(200),
                nack,
                Some("tel:+15551230001"),
                Some(&[0xaa, 0xbb]),
                t0 + OUTBOUND_RETRY_TTL + Duration::from_secs(1),
            )
            .is_none());

        // Per-requester rate limit: max RETRY_MAX_PER_REQUESTER within RETRY_RATE_WINDOW.
        let mut cache2 = OutboundRetryCache::default();
        for i in 0..(RETRY_MAX_PER_REQUESTER + 2) {
            let mut m = IMMessage::new_text("m", Vec::new(), String::new());
            m.id = format!("GUID-{i}");
            cache2.record_at(&m, &["tel:+15551230001".into()], &[vec![i as u8 + 1]], t0);
        }
        let mut granted = 0;
        for i in 0..(RETRY_MAX_PER_REQUESTER + 2) {
            if cache2
                .plan_at(
                    Some(&format!("GUID-{i}")),
                    Some(200),
                    nack,
                    Some("tel:+15551230001"),
                    Some(&[i as u8 + 1]),
                    t0,
                )
                .is_some()
            {
                granted += 1;
            }
        }
        assert_eq!(granted, RETRY_MAX_PER_REQUESTER);
    }

    #[test]
    fn handles_compare_strictly_without_cross_country_suffix_collisions() {
        assert!(handles_match("ME@x.co", "mailto:me@x.co"));
        assert!(handles_match("tel:+1 (555) 123-0001", "tel:+15551230001"));
        assert!(!handles_match("tel:+15551230001", "tel:+15551230002"));
        // M-6: Cross-country numbers sharing the last 10 digits MUST NOT match.
        assert!(!handles_match("tel:+442079460958", "tel:+12079460958"));
        assert!(!handles_match("+442079460958", "+12079460958"));
        assert!(!handles_match("(555) 123-0001", "tel:+445551230001"));
        assert!(handles_match("(555) 123-0001", "tel:+15551230001"));
        assert!(!handles_match("", ""));
        assert_eq!(normalize_handle("chat12345"), "chat12345");
    }

    #[test]
    fn ids_reregister_backoff_grows_exponentially_and_persists() {
        let d = TempDir::new("rereg-backoff");
        let mut b = IdsReregisterBackoff::load(&d.0);
        assert!(b.is_allowed(1_000));
        assert_eq!(b.cooldown_secs(), AUTO_REREGISTER_BASE_COOLDOWN_SECS);

        b.note_attempt(1_000);
        assert!(!b.is_allowed(1_000 + AUTO_REREGISTER_BASE_COOLDOWN_SECS - 1));
        assert!(b.is_allowed(1_000 + AUTO_REREGISTER_BASE_COOLDOWN_SECS));

        b.note_failure(1_000);
        assert_eq!(b.cooldown_secs(), AUTO_REREGISTER_BASE_COOLDOWN_SECS * 2);
        b.note_failure(2_000);
        assert_eq!(b.cooldown_secs(), AUTO_REREGISTER_BASE_COOLDOWN_SECS * 4);
        b.save(&d.0).expect("save");

        let reloaded = IdsReregisterBackoff::load(&d.0);
        assert_eq!(reloaded, b);
        assert!(!reloaded.is_allowed(2_000 + AUTO_REREGISTER_BASE_COOLDOWN_SECS * 4 - 1));
        assert!(reloaded.is_allowed(2_000 + AUTO_REREGISTER_BASE_COOLDOWN_SECS * 4));

        let mut b2 = reloaded;
        b2.note_success(9_000);
        assert_eq!(b2.consecutive_failures, 0);
        assert_eq!(b2.cooldown_secs(), AUTO_REREGISTER_BASE_COOLDOWN_SECS);
    }

    #[test]
    fn attachments_stay_inside_their_directory() {
        let d = TempDir::new("att");
        let name =
            save_attachment(&d.0, "../../ABC-1", 0, "../../etc/pass..wd.png", b"x").expect("save");
        assert_eq!(name, "ABC-1_0_pass.wd.png");
        assert!(d.0.join(ATTACHMENTS_DIRNAME).join(&name).is_file());
        assert_eq!(sanitize_filename(".."), "attachment");
        assert_eq!(sanitize_filename("a/b\\c\u{202e}d.jpg"), "c_d.jpg");
        // M-8: Inbound attachment extension follows sniffed magic bytes, never sender extension.
        assert_eq!(
            normalize_inbound_attachment_name("evil.desktop", b"\x89PNG\r\n\x1a\nrest"),
            "evil.png"
        );
        assert_eq!(
            normalize_inbound_attachment_name("photo.html", b"<html><script>alert(1)</script></html>"),
            "photo.bin"
        );
        assert_eq!(
            normalize_inbound_attachment_name("voice.sh", b"caff\x00\x01\x00\x00"),
            "voice.caf"
        );
        assert_eq!(
            normalize_inbound_attachment_name("clip.exe", b"\x00\x00\x00\x18ftypheic\x00\x00"),
            "clip.heic"
        );
    }

    #[test]
    fn sniff_and_normalize_audio_amr_aac_mp3_and_isobmff_compat_brands() {
        // AMR & AMR-WB magic headers -> .amr
        assert_eq!(sniff_safe_media_ext(b"#!AMR\n\x04\x00\x00"), Some("amr"));
        assert_eq!(sniff_safe_media_ext(b"#!AMR-WB\n\x04\x00\x00"), Some("amr"));
        assert_eq!(
            normalize_inbound_attachment_name("voice.bin", b"#!AMR\n\x04\x00\x00"),
            "voice.amr"
        );

        // ADTS AAC must be sniffed BEFORE MPEG Layer I-III MP3
        assert_eq!(sniff_safe_media_ext(&[0xFF, 0xF1, 0x50, 0x80]), Some("aac"));
        assert_eq!(sniff_safe_media_ext(&[0xFF, 0xF9, 0x50, 0x80]), Some("aac"));
        assert_eq!(
            normalize_inbound_attachment_name("note.aac", &[0xFF, 0xF1, 0x50, 0x80]),
            "note.aac"
        );
        // MPEG1 Layer III (version=3, layer=1) -> mp3
        assert_eq!(sniff_safe_media_ext(&[0xFF, 0xFB, 0x90, 0x00]), Some("mp3"));
        // Reserved version=1 (0b01) or reserved layer=0 (not ADTS) -> None
        assert_eq!(sniff_safe_media_ext(&[0xFF, 0xE8, 0x00, 0x00]), None);
        assert_eq!(sniff_safe_media_ext(&[0xFF, 0xE0, 0x00, 0x00]), None);

        // ISOBMFF compatible brands carrying M4A / M4B / M4P under generic isom major
        let mut isom_with_m4a_compat = Vec::new();
        isom_with_m4a_compat.extend_from_slice(&24u32.to_be_bytes());
        isom_with_m4a_compat.extend_from_slice(b"ftypisom");
        isom_with_m4a_compat.extend_from_slice(&0u32.to_be_bytes());
        isom_with_m4a_compat.extend_from_slice(b"isomM4A ");
        assert_eq!(sniff_safe_media_ext(&isom_with_m4a_compat), Some("m4a"));
        assert_eq!(
            normalize_inbound_attachment_name("voice.mp4", &isom_with_m4a_compat),
            "voice.m4a"
        );

        let mut isom_with_m4p_compat = Vec::new();
        isom_with_m4p_compat.extend_from_slice(&24u32.to_be_bytes());
        isom_with_m4p_compat.extend_from_slice(b"ftypmp42");
        isom_with_m4p_compat.extend_from_slice(&0u32.to_be_bytes());
        isom_with_m4p_compat.extend_from_slice(b"mp42M4P ");
        assert_eq!(sniff_safe_media_ext(&isom_with_m4p_compat), Some("m4a"));

        // 3GP brands recognized
        assert_eq!(
            sniff_safe_media_ext(b"\x00\x00\x00\x14ftyp3gp4\x00\x00\x00\x003gp4"),
            Some("3gp")
        );
        assert_eq!(
            sniff_safe_media_ext(b"\x00\x00\x00\x14ftyp3gp5\x00\x00\x00\x003gp5"),
            Some("3gp")
        );
        assert_eq!(
            sniff_safe_media_ext(b"\x00\x00\x00\x14ftyp3gp6\x00\x00\x00\x003gp6"),
            Some("3gp")
        );

        // Generic isom / mp42 preserves .m4a when original extension is .m4a, else .mp4
        let generic_isom = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp42";
        assert_eq!(sniff_safe_media_ext(generic_isom), Some("mp4"));
        assert_eq!(
            normalize_inbound_attachment_name("Audio Message.m4a", generic_isom),
            "Audio Message.m4a"
        );
        assert_eq!(
            normalize_inbound_attachment_name("video.mp4", generic_isom),
            "video.mp4"
        );
        assert_eq!(
            normalize_inbound_attachment_name("sneaky.desktop", generic_isom),
            "sneaky.mp4"
        );
        // Explicit M4V video must stay .mp4 even if named .m4a
        let explicit_m4v = b"\x00\x00\x00\x18ftypM4V \x00\x00\x00\x00M4V isom";
        assert_eq!(
            normalize_inbound_attachment_name("fake.m4a", explicit_m4v),
            "fake.mp4"
        );
    }

    #[test]
    fn suspend_is_detected_from_the_boottime_gap() {
        let mut d = SleepWakeDetector {
            last_gap: Duration::from_secs(10),
        };
        assert_eq!(d.check_with(Duration::from_secs(12)), None);
        assert_eq!(
            d.check_with(Duration::from_secs(60)),
            Some(Duration::from_secs(48))
        );
        assert_eq!(d.check_with(Duration::from_secs(60)), None);
    }

    #[test]
    fn only_key_errors_invalidate_peer_keys() {
        assert!(is_peer_key_verification_error("message signature rejected"));
        assert!(!is_peer_key_verification_error(
            "duplicate Tetra message signature"
        ));
        assert!(!is_peer_key_verification_error("plist: bad"));
    }

    #[test]
    fn peer_targets_cache_all_fresh_targets_merges_linked_uris_by_token() {
        use imsg::messages::{IdsMessageIdentity, PeerCapabilities};

        let id = IdsMessageIdentity::generate().unwrap();
        let tok = vec![0x9A; 32];
        let dev_tel = DeviceTarget {
            participant: "tel:+15550001111".into(),
            push_token: tok.clone(),
            session_token: vec![1, 2],
            identity: id.public_identity(),
            ngm: None,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let dev_mail = DeviceTarget {
            participant: "mailto:alias@example.com".into(),
            ..dev_tel.clone()
        };
        let mut cache = PeerTargetsCache::default();
        cache.upsert(&[dev_tel], 1_000);
        cache.upsert(&[dev_mail], 1_000);

        let merged = cache.all_fresh_targets(1_010);
        assert_eq!(merged.len(), 1);
        let all_uris: Vec<String> = std::iter::once(merged[0].participant.clone())
            .chain(merged[0].linked_uris.iter().cloned())
            .collect();
        assert!(all_uris.iter().any(|u| u == "tel:+15550001111"));
        assert!(all_uris.iter().any(|u| u == "mailto:alias@example.com"));
    }
}
