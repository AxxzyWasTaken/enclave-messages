//! macOS 27.2 Ecosystem Subsystems wired directly onto `imsg`:
//! - **StatusKit (`imsg::statuskit`):** Focus "Notifications Silenced" encrypted
//!   pub-sub with strict replay/monotonicity defense, isolated peer vs owned
//!   channel keys, and "Notify Anyway" urgent override policy.
//! - **Contact Key Verification (`imsg::kt`):** RFC 9381 ECVRF + Merkle log/map
//!   inclusion & consistency verification + peer gossip split-view detection,
//!   failing closed whenever log signing keys or signatures are absent.
//! - **Authenticated SMS/MMS Relay (`imsg::sms_reg`):** `com.apple.private.alloy.sms`
//!   readiness probing, `c=142` pairing code requests, fail-closed authenticated
//!   `c=145` verification, auto-MMS upgrade, and send/receive codecs.

use crate::error::{BridgeError, BridgeResult};
use crate::protocol::KeyVerificationState;
use imsg::kt::{KtGossipData, KtVerifierState, SignedTreeHead};
use imsg::messages::random_uuid;
use imsg::sms_reg::{
    encode_enable_request_payload, OutgoingSmsMessage, SmsRelayCapabilityReport,
    SmsRelayContentPart, SmsRelayDevice, SmsRelayEnableResponse, SmsRelayStateMachine,
};
use imsg::statuskit::{
    open_status_update, seal_status_update, AvailabilityStatus, EncryptedStatusUpdate,
    StatusChannelKey, StatusPublishRequest, STATUS_TYPE_AVAILABILITY,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Upper bound on cached per-handle maps & replay tracking tables.
const MAX_ECOSYSTEM_ENTRIES: usize = 4_096;
/// Maximum distinct `status_unique_id` values accepted at the exact same
/// `date_created_s` second for a single handle (prevents equal-timestamp
/// replay-table exhaustion).
const MAX_EQUAL_TS_IDS_PER_HANDLE: usize = 64;

/// Explicit ownership classification for locally created StatusKit publish
/// channels (replaces magic sentinel strings).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ChannelOwner {
    LocalOwned,
    PeerLoopback(String),
}

fn normalize_statuskit_handle(raw: &str) -> BridgeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "StatusKit handle_uri cannot be empty".into(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn insert_bounded<V>(
    map: &mut HashMap<String, V>,
    order: &mut VecDeque<String>,
    key: String,
    value: V,
    cap: usize,
) {
    if !map.contains_key(&key) {
        while map.len() >= cap {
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

// ---------------------------------------------------------------------------
// 1. StatusKit Focus ("Notifications Silenced" / "Notify Anyway")
// ---------------------------------------------------------------------------

/// Public, secret-free Focus availability view returned to Blood UI / `enclave-imagent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusAvailabilityView {
    pub handle_uri: String,
    pub is_available: bool,
    pub notifications_silenced: bool,
    pub focus_mode_id: Option<String>,
    pub expires_at_unix_s: Option<u64>,
    /// `true` when the peer's notifications are currently silenced and the sender
    /// may offer a "Notify Anyway" urgent delivery override.
    pub can_notify_anyway: bool,
}

/// Wired Focus / StatusKit manager holding channel keys strictly inside Rust.
///
/// Security invariants:
/// - Owned publish channels (`owned_channels`) are strictly isolated from
///   peer-provided subscription keys so an untrusted peer can never overwrite
///   or hijack another channel's encryption key.
/// - Every decrypted update enforces unique `status_unique_id` anti-replay and
///   monotonic `date_created_s` per handle so stale Focus states cannot roll
///   back current "Notifications Silenced" status.
#[derive(Default)]
pub struct WiredStatusKit {
    /// Bounded peer subscription channel keys keyed by normalized handle (`<= MAX_ECOSYSTEM_ENTRIES`).
    peer_channels: HashMap<String, StatusChannelKey>,
    peer_channel_order: VecDeque<String>,
    /// Bounded cached verified `AvailabilityStatus` per normalized handle (`<= MAX_ECOSYSTEM_ENTRIES`).
    cached_availability: HashMap<String, AvailabilityStatus>,
    cached_availability_order: VecDeque<String>,
    /// Owned publish channel keys indexed by `channel_id` (zeroized on drop).
    owned_channels: HashMap<String, StatusChannelKey>,
    owned_channel_order: VecDeque<String>,
    /// Tracks which handle owns an owned/loopback channel (evicted in lockstep
    /// with `owned_channels` so size is always `<= MAX_ECOSYSTEM_ENTRIES`).
    channel_owners: HashMap<String, ChannelOwner>,
    /// Deduplicated `(normalized_handle, status_unique_id)` replay guard (bounded FIFO,
    /// structured tuple avoids delimiter collisions).
    seen_status_ids: HashSet<(String, String)>,
    seen_status_order: VecDeque<(String, String)>,
    /// Latest accepted `(date_created_s, seen_ids_at_that_second)` per normalized handle:
    /// prevents both timestamp rollback AND equal-timestamp replay even after global
    /// `seen_status_ids` FIFO eviction.
    latest_ts_by_handle: HashMap<String, (u64, HashSet<String>)>,
    latest_ts_order: VecDeque<String>,
    /// Tracks normalized handles for which "Notify Anyway" was explicitly exercised.
    notify_anyway_overrides: HashMap<String, u64>,
    notify_anyway_order: VecDeque<String>,
}

impl WiredStatusKit {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_owned_channel_bounded(
        &mut self,
        chan: String,
        key: StatusChannelKey,
        owner: ChannelOwner,
    ) {
        if !self.owned_channels.contains_key(&chan) {
            while self.owned_channels.len() >= MAX_ECOSYSTEM_ENTRIES {
                if let Some(oldest) = self.owned_channel_order.pop_front() {
                    self.owned_channels.remove(&oldest);
                    self.channel_owners.remove(&oldest);
                } else {
                    break;
                }
            }
            self.owned_channel_order.push_back(chan.clone());
        }
        self.owned_channels.insert(chan.clone(), key);
        self.channel_owners.entry(chan).or_insert(owner);
    }

    /// Create or retrieve an owned local StatusKit publish channel without
    /// mixing peer subscription keys into `owned_channels`.
    ///
    /// Records `ChannelOwner::LocalOwned` so a later keyless
    /// `subscribe_channel("other", chan, None)` cannot hijack this channel.
    pub fn create_owned_channel(&mut self, channel_id: &str) -> BridgeResult<String> {
        let chan = channel_id.trim();
        if chan.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "statuskit create_owned_channel requires non-empty channel_id".into(),
            ));
        }
        if !self.owned_channels.contains_key(chan) {
            let key = StatusChannelKey::generate(chan);
            self.insert_owned_channel_bounded(chan.to_owned(), key, ChannelOwner::LocalOwned);
        } else {
            self.channel_owners
                .entry(chan.to_owned())
                .or_insert(ChannelOwner::LocalOwned);
        }
        Ok(chan.to_owned())
    }

    /// Subscribe to a peer's StatusKit channel.
    ///
    /// - When `raw_key_32` is `Some`, the peer's key is registered strictly in
    ///   bounded `peer_channels` for the normalized `handle_uri` and NEVER
    ///   inserted into `owned_channels`.
    /// - When `raw_key_32` is `None` (local publish/subscribe loopback without
    ///   exporting raw key bytes over IPC), a fresh owned channel key is created
    ///   if absent, failing closed with `SecurityViolation` if another handle
    ///   or local publisher already owns `channel_id`.
    pub fn subscribe_channel(
        &mut self,
        handle_uri: &str,
        channel_id: &str,
        raw_key_32: Option<Zeroizing<[u8; 32]>>,
    ) -> BridgeResult<String> {
        let handle_key = normalize_statuskit_handle(handle_uri)?;
        let chan = channel_id.trim();
        if chan.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "statuskit subscribe requires non-empty channel_id".into(),
            ));
        }
        let key = match raw_key_32 {
            Some(bytes) => StatusChannelKey {
                channel_id: chan.to_owned(),
                key: *bytes,
            },
            None => {
                if let Some(existing_owner) = self.channel_owners.get(chan) {
                    let allowed = matches!(
                        existing_owner,
                        ChannelOwner::PeerLoopback(owner) if owner.eq_ignore_ascii_case(&handle_key)
                    );
                    if !allowed {
                        return Err(BridgeError::SecurityViolation(format!(
                            "StatusKit channel '{chan}' is already owned by another handle"
                        )));
                    }
                } else if self.owned_channels.contains_key(chan) {
                    return Err(BridgeError::SecurityViolation(format!(
                        "StatusKit channel '{chan}' is already locally owned"
                    )));
                }
                if let Some(existing) = self.owned_channels.get(chan) {
                    existing.clone()
                } else {
                    let k = StatusChannelKey::generate(chan);
                    self.insert_owned_channel_bounded(
                        chan.to_owned(),
                        k.clone(),
                        ChannelOwner::PeerLoopback(handle_key.clone()),
                    );
                    k
                }
            }
        };
        insert_bounded(
            &mut self.peer_channels,
            &mut self.peer_channel_order,
            handle_key,
            key,
            MAX_ECOSYSTEM_ENTRIES,
        );
        Ok(chan.to_owned())
    }

    /// Seal a local Focus availability update under `channel_id` into an
    /// AEAD-authenticated `EncryptedStatusUpdate` bplist.
    pub fn publish_status(
        &mut self,
        channel_id: &str,
        is_available: bool,
        focus_mode_id: Option<String>,
        expires_at_unix_s: Option<u64>,
    ) -> BridgeResult<(String, Vec<u8>)> {
        self.publish_status_at(
            channel_id,
            is_available,
            focus_mode_id,
            expires_at_unix_s,
            now_unix_s(),
        )
    }

    /// Deterministic timestamp variant of [`Self::publish_status`] for testing
    /// monotonicity and replay rejection.
    pub fn publish_status_at(
        &mut self,
        channel_id: &str,
        is_available: bool,
        focus_mode_id: Option<String>,
        expires_at_unix_s: Option<u64>,
        date_created_s: u64,
    ) -> BridgeResult<(String, Vec<u8>)> {
        let chan = channel_id.trim();
        if chan.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "statuskit publish requires non-empty channel_id".into(),
            ));
        }
        if !self.owned_channels.contains_key(chan) {
            let k = StatusChannelKey::generate(chan);
            self.insert_owned_channel_bounded(chan.to_owned(), k, ChannelOwner::LocalOwned);
        } else {
            self.channel_owners
                .entry(chan.to_owned())
                .or_insert(ChannelOwner::LocalOwned);
        }
        let key = self.owned_channels.get(chan).ok_or_else(|| {
            BridgeError::Crypto("StatusKit owned channel missing after insert".into())
        })?;
        let status = if is_available {
            AvailabilityStatus::available()
        } else {
            AvailabilityStatus::silenced(focus_mode_id, expires_at_unix_s)
        };
        let (_, status_unique_id) = random_uuid();
        let req = StatusPublishRequest {
            status_unique_id: status_unique_id.clone(),
            status_type: STATUS_TYPE_AVAILABILITY.to_owned(),
            date_created_s,
            is_scheduled_request: false,
            is_secondary_device_republish: false,
            payload_bytes: status.to_bplist(),
        };
        let sealed = seal_status_update(key, &req)?;
        Ok((status_unique_id, sealed.to_bplist()))
    }

    /// Verify AEAD tag, reject replayed `status_unique_id` (both globally and
    /// at the handle's latest timestamp) or regressive `date_created_s`, and
    /// apply an incoming `EncryptedStatusUpdate` bplist.
    pub fn ingest_encrypted_update(
        &mut self,
        handle_uri: &str,
        update_bplist: &[u8],
    ) -> BridgeResult<FocusAvailabilityView> {
        let handle_key = normalize_statuskit_handle(handle_uri)?;
        let upd = EncryptedStatusUpdate::from_bplist(update_bplist)?;
        if upd.status_unique_id.trim().is_empty() {
            return Err(BridgeError::Protocol(
                "StatusKit update missing status_unique_id".into(),
            ));
        }
        let replay_key = (handle_key.clone(), upd.status_unique_id.clone());
        if self.seen_status_ids.contains(&replay_key) {
            return Err(BridgeError::SecurityViolation(
                "rejected replayed StatusKit status_unique_id".into(),
            ));
        }
        if let Some((prev_ts, seen_at_ts)) = self.latest_ts_by_handle.get(&handle_key) {
            if upd.date_created_s < *prev_ts {
                return Err(BridgeError::SecurityViolation(format!(
                    "rejected stale/regressive StatusKit timestamp ({} < {prev_ts})",
                    upd.date_created_s
                )));
            }
            if upd.date_created_s == *prev_ts {
                if seen_at_ts.contains(&upd.status_unique_id) {
                    return Err(BridgeError::SecurityViolation(
                        "rejected replayed equal-timestamp StatusKit status_unique_id".into(),
                    ));
                }
                if seen_at_ts.len() >= MAX_EQUAL_TS_IDS_PER_HANDLE {
                    return Err(BridgeError::SecurityViolation(
                        "exceeded equal-timestamp StatusKit update cap for handle".into(),
                    ));
                }
            }
        }

        // Authenticate AEAD ciphertext BEFORE recording replay/timestamp state
        // so forged packets can never poison replay tracking.
        let key = self.peer_channels.get(&handle_key).ok_or_else(|| {
            BridgeError::Crypto(format!("no StatusKit channel key for {handle_key}"))
        })?;
        let plain = open_status_update(key, &upd)?;
        let status = AvailabilityStatus::from_bplist(&plain)?;
        insert_bounded(
            &mut self.cached_availability,
            &mut self.cached_availability_order,
            handle_key.clone(),
            status.clone(),
            MAX_ECOSYSTEM_ENTRIES,
        );

        while self.seen_status_ids.len() >= MAX_ECOSYSTEM_ENTRIES {
            if let Some(oldest) = self.seen_status_order.pop_front() {
                self.seen_status_ids.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen_status_ids.insert(replay_key.clone());
        self.seen_status_order.push_back(replay_key);

        match self.latest_ts_by_handle.get_mut(&handle_key) {
            Some((prev_ts, seen_at_ts)) => {
                if upd.date_created_s > *prev_ts {
                    *prev_ts = upd.date_created_s;
                    seen_at_ts.clear();
                }
                seen_at_ts.insert(upd.status_unique_id);
            }
            None => {
                let mut set = HashSet::new();
                set.insert(upd.status_unique_id);
                insert_bounded(
                    &mut self.latest_ts_by_handle,
                    &mut self.latest_ts_order,
                    handle_key.clone(),
                    (upd.date_created_s, set),
                    MAX_ECOSYSTEM_ENTRIES,
                );
            }
        }

        Ok(self.build_view(&handle_key, &status, now_unix_s()))
    }

    /// Query cached Focus availability for `handle_uri` (case-insensitively),
    /// honoring expiration times.
    pub fn query_availability(&self, handle_uri: &str, now_s: u64) -> FocusAvailabilityView {
        let handle_key = handle_uri.trim().to_ascii_lowercase();
        match self.cached_availability.get(&handle_key) {
            Some(status) => self.build_view(&handle_key, status, now_s),
            None => FocusAvailabilityView {
                handle_uri: handle_key,
                is_available: true,
                notifications_silenced: false,
                focus_mode_id: None,
                expires_at_unix_s: None,
                can_notify_anyway: false,
            },
        }
    }

    /// Record a "Notify Anyway" urgent override for a currently silenced peer.
    pub fn record_notify_anyway(&mut self, handle_uri: &str, now_s: u64) -> bool {
        let handle_key = handle_uri.trim().to_ascii_lowercase();
        let view = self.query_availability(&handle_key, now_s);
        if view.notifications_silenced {
            insert_bounded(
                &mut self.notify_anyway_overrides,
                &mut self.notify_anyway_order,
                handle_key,
                now_s,
                MAX_ECOSYSTEM_ENTRIES,
            );
            true
        } else {
            false
        }
    }

    pub fn last_notify_anyway_s(&self, handle_uri: &str) -> Option<u64> {
        let handle_key = handle_uri.trim().to_ascii_lowercase();
        self.notify_anyway_overrides.get(&handle_key).copied()
    }

    fn build_view(
        &self,
        handle: &str,
        status: &AvailabilityStatus,
        now_s: u64,
    ) -> FocusAvailabilityView {
        let expired = status
            .expires_at_s
            .is_some_and(|exp| exp > 0 && now_s >= exp);
        let effective_available = status.is_available || expired;
        FocusAvailabilityView {
            handle_uri: handle.to_owned(),
            is_available: effective_available,
            notifications_silenced: !effective_available,
            focus_mode_id: if effective_available {
                None
            } else {
                status.focus_mode_id.clone()
            },
            expires_at_unix_s: if effective_available {
                None
            } else {
                status.expires_at_s
            },
            can_notify_anyway: !effective_available,
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Contact Key Verification (Key Transparency — `imsg::kt`)
// ---------------------------------------------------------------------------

/// Verified peer CKV record exposed safely over IPC (public fingerprint only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKtStatus {
    pub handle_uri: String,
    pub state: KeyVerificationState,
    pub fingerprint_prefix: String,
    pub last_verified_tree_size: Option<u64>,
    #[serde(default)]
    pub last_verified_map_tree_size: Option<u64>,
    #[serde(default)]
    pub last_verified_pat_leaf_index: Option<u64>,
    pub detail: Option<String>,
}

/// Wired Key Transparency / Contact Key Verification engine wrapping `imsg::kt::KtVerifierState`.
///
/// Security invariants (fail-closed):
/// - `accept_log_head`, `verify_peer_inclusion`, and `check_peer_gossip` ALL fail
///   closed with `BridgeError::SecurityViolation` if `log_signing_key` is not
///   configured or if any incoming head/gossip signature is empty or invalid.
/// - `configure_keys_once` pins the VRF + log signing public keys write-once so
///   an untrusted IPC client can never replace pinned trust anchors.
/// - Cryptographic signatures on `map_head`, `pat_head`, and gossip are ALWAYS
///   verified BEFORE any sticky `Issue` is recorded so unauthenticated/forged
///   inputs can never poison a peer into `Issue`.
/// - Genuine log-signed equivocation / rollback `Issue` records are stored in a
///   dedicated non-evictable `sticky_issues` table (immune to FIFO flood eviction)
///   and can NEVER be silently cleared back to `Verified`.
#[derive(Default)]
pub struct WiredKeyTransparency {
    verifier: KtVerifierState,
    peers: HashMap<String, PeerKtStatus>,
    peer_order: VecDeque<String>,
    /// Dedicated non-evictable sticky `Issue` records so FIFO peer turnover
    /// can NEVER evict a genuine KT equivocation alert.
    sticky_issues: HashMap<String, PeerKtStatus>,
}

impl WiredKeyTransparency {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin the VRF public key (32-byte Ed25519) and KT log signing public key
    /// (32-byte Ed25519 or 65-byte uncompressed P-256) write-once.
    ///
    /// Rejects any attempt to overwrite already-pinned trust anchors.
    pub fn configure_keys_once(
        &mut self,
        vrf_public_key: [u8; 32],
        log_signing_key: Vec<u8>,
    ) -> BridgeResult<()> {
        if self.verifier.vrf_public_key.is_some() || self.verifier.log_signing_key.is_some() {
            return Err(BridgeError::SecurityViolation(
                "Key Transparency trust-anchor keys are already pinned and cannot be overwritten"
                    .into(),
            ));
        }
        validate_kt_log_key(&log_signing_key)?;
        self.verifier.vrf_public_key = Some(vrf_public_key);
        self.verifier.log_signing_key = Some(log_signing_key);
        Ok(())
    }

    /// Explicit programmatic configuration enforcing the same write-once
    /// trust-anchor pinning rule as [`Self::configure_keys_once`].
    pub fn configure_keys(
        &mut self,
        vrf_public_key: [u8; 32],
        log_signing_key: Vec<u8>,
    ) -> BridgeResult<()> {
        self.configure_keys_once(vrf_public_key, log_signing_key)
    }

    pub fn verifier(&self) -> &KtVerifierState {
        &self.verifier
    }

    pub fn has_trust_anchors(&self) -> bool {
        self.verifier.vrf_public_key.is_some() && self.verifier.log_signing_key.is_some()
    }

    /// Verify signature (MANDATORY — fails closed if `log_signing_key` is unconfigured,
    /// `head.tree_size == 0`, or `head.signature` is empty) and pin a new
    /// `SignedTreeHead` checking RFC 6962 append-only consistency proof against
    /// any previously pinned epoch.
    pub fn accept_log_head(
        &mut self,
        head: SignedTreeHead,
        consistency_proof: &[[u8; 32]],
    ) -> BridgeResult<u64> {
        if self.verifier.log_signing_key.is_none() {
            return Err(BridgeError::SecurityViolation(
                "cannot accept KT SignedTreeHead: log_signing_key is not configured".into(),
            ));
        }
        if head.tree_size == 0 {
            return Err(BridgeError::InvalidFieldValue(
                "KT SignedTreeHead tree_size must be >= 1".into(),
            ));
        }
        if head.signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "rejected unsigned KT SignedTreeHead".into(),
            ));
        }
        let size = head.tree_size;
        self.verifier.accept_log_head(head, consistency_proof)?;
        Ok(size)
    }

    /// Run a complete RFC 9381 ECVRF + 256-bit sparse Merkle map + RFC 6962 log
    /// inclusion proof for `handle_uri` and update the peer's CKV status.
    ///
    /// Security invariants (fail-closed):
    /// - Requires pinned trust-anchor keys, non-empty signatures, `tree_size >= 1`,
    ///   non-empty `leaf_value`, and `map_head.tree_id == map_tree_id`.
    /// - Requires `pat_head` to match an already-pinned head in `pinned_heads`
    ///   (rejecting unpinned heads, rollbacks, or split-view equivocations).
    /// - Preserves sticky `KeyVerificationState::Issue` (never silently clears
    ///   an existing `Issue` back to `Verified`).
    /// - Binds the public `KT-XXXXXXXX` fingerprint cryptographically to
    ///   `(normalized_handle, beta, leaf_value)` so swapping a peer's identity
    ///   keys changes the verification fingerprint.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_peer_inclusion(
        &mut self,
        handle_uri: &str,
        vrf_proof: &[u8],
        map_tree_id: u64,
        leaf_value: &[u8],
        map_siblings: &[Option<[u8; 32]>],
        map_head: &SignedTreeHead,
        pat_leaf_index: u64,
        pat_proof: &[[u8; 32]],
        pat_head: &SignedTreeHead,
    ) -> BridgeResult<PeerKtStatus> {
        if self.verifier.vrf_public_key.is_none() || self.verifier.log_signing_key.is_none() {
            return Err(BridgeError::SecurityViolation(
                "cannot verify KT inclusion: VRF and log signing keys must be configured".into(),
            ));
        }
        if map_head.signature.is_empty() || pat_head.signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "rejected unsigned KT map_head or pat_head during peer verification".into(),
            ));
        }
        if map_head.tree_size == 0 || pat_head.tree_size == 0 {
            return Err(BridgeError::InvalidFieldValue(
                "KT map_head and pat_head tree_size must be >= 1".into(),
            ));
        }
        if leaf_value.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "KT peer leaf_value cannot be empty".into(),
            ));
        }
        let norm = normalize_kt_handle(handle_uri)?;

        // Check non-evictable sticky Issue FIRST.
        if self.sticky_issues.contains_key(&norm) {
            return Err(BridgeError::SecurityViolation(
                "peer has sticky Key Transparency Issue; refusing to clear back to Verified".into(),
            ));
        }

        // Verify cryptographic signatures on BOTH `map_head` and `pat_head` BEFORE
        // recording any sticky `Issue`, so unauthenticated/forged payloads can
        // NEVER poison a peer into permanent `Issue`.
        let log_pk = self.verifier.log_signing_key.as_deref().ok_or_else(|| {
            BridgeError::SecurityViolation("KT log signing key not configured".into())
        })?;
        map_head.verify_signature(log_pk).map_err(|e| {
            BridgeError::SecurityViolation(format!("invalid KT map_head signature: {e}"))
        })?;
        pat_head.verify_signature(log_pk).map_err(|e| {
            BridgeError::SecurityViolation(format!("invalid KT pat_head signature: {e}"))
        })?;

        if map_head.tree_id != map_tree_id {
            // Caller-supplied `map_tree_id` mismatch is NOT cryptographic proof of
            // log-server equivocation — fail closed without poisoning `sticky_issues`.
            return Err(BridgeError::SecurityViolation(format!(
                "KT signed map_head tree_id {} does not match requested map_tree_id {map_tree_id}",
                map_head.tree_id
            )));
        }

        // Enforce signed `pat_head` strictly against our consistency-verified `pinned_heads`.
        match self.verifier.pinned_heads.get(&pat_head.tree_id) {
            None => {
                return Err(BridgeError::SecurityViolation(format!(
                    "KT pat_head tree_id {} is not pinned; call accept_log_head first",
                    pat_head.tree_id
                )));
            }
            Some(pinned) => {
                if pat_head.tree_size < pinned.tree_size {
                    let msg = format!(
                        "rejected log-signed rolled-back KT pat_head (tree_size {} < pinned {})",
                        pat_head.tree_size, pinned.tree_size
                    );
                    self.record_issue(&norm, Some(pat_head.tree_size), &msg)?;
                    return Err(BridgeError::SecurityViolation(msg));
                }
                if pat_head.tree_size > pinned.tree_size {
                    return Err(BridgeError::SecurityViolation(format!(
                        "KT pat_head tree_size {} exceeds pinned {}; advance via accept_log_head with consistency proof first",
                        pat_head.tree_size, pinned.tree_size
                    )));
                }
                if pat_head.root_hash != pinned.root_hash {
                    let msg = format!(
                        "KT log-signed pat_head split-view equivocation on tree_id {} at tree_size {}",
                        pat_head.tree_id, pat_head.tree_size
                    );
                    self.record_issue(&norm, Some(pat_head.tree_size), &msg)?;
                    return Err(BridgeError::SecurityViolation(msg));
                }
            }
        }

        // Enforce valid PAT leaf index within the pinned PAT tree and monotonic
        // non-regression against any previously verified `(map_tree_size, pat_leaf_index)`.
        if pat_leaf_index >= pat_head.tree_size {
            return Err(BridgeError::SecurityViolation(format!(
                "rejected out-of-bounds KT pat_leaf_index {pat_leaf_index} for pinned pat_head tree_size {}",
                pat_head.tree_size
            )));
        }
        if let Some(prev) = self.peers.get(&norm) {
            if prev
                .last_verified_map_tree_size
                .is_some_and(|prev_ms| map_head.tree_size < prev_ms)
                || prev
                    .last_verified_pat_leaf_index
                    .is_some_and(|prev_idx| pat_leaf_index < prev_idx)
            {
                return Err(BridgeError::SecurityViolation(
                    "rejected regressive KT map_head epoch or pat_leaf_index for peer".into(),
                ));
            }
        }

        // Run VRF + sparse Merkle map + RFC 6962 inclusion proof. Malformed
        // proofs fail closed without poisoning sticky_issues (since an untrusted
        // caller can alter siblings/vrf_proof without log-server equivocation).
        let beta = self.verifier.verify_peer_inclusion(
            &norm,
            vrf_proof,
            map_tree_id,
            leaf_value,
            map_siblings,
            map_head,
            pat_leaf_index,
            pat_proof,
            pat_head,
        )?;
        let fp = format_public_kt_fingerprint_bound(&norm, &beta, leaf_value);
        let status = PeerKtStatus {
            handle_uri: norm.clone(),
            state: KeyVerificationState::Verified,
            fingerprint_prefix: fp,
            last_verified_tree_size: Some(pat_head.tree_size),
            last_verified_map_tree_size: Some(map_head.tree_size),
            last_verified_pat_leaf_index: Some(pat_leaf_index),
            detail: None,
        };
        self.record_peer(norm, status.clone());
        Ok(status)
    }

    fn record_issue(
        &mut self,
        norm_handle: &str,
        tree_size: Option<u64>,
        detail: &str,
    ) -> BridgeResult<PeerKtStatus> {
        if !self.sticky_issues.contains_key(norm_handle)
            && self.sticky_issues.len() >= MAX_ECOSYSTEM_ENTRIES
        {
            return Err(BridgeError::SecurityViolation(
                "KT sticky issue table full; refusing to evict existing equivocation alerts".into(),
            ));
        }
        let status = PeerKtStatus {
            handle_uri: norm_handle.to_owned(),
            state: KeyVerificationState::Issue,
            fingerprint_prefix: String::new(),
            last_verified_tree_size: tree_size,
            last_verified_map_tree_size: None,
            last_verified_pat_leaf_index: None,
            detail: Some(crate::error::scrub_secrets(detail)),
        };
        self.sticky_issues
            .insert(norm_handle.to_owned(), status.clone());
        self.peers.remove(norm_handle);
        Ok(status)
    }

    /// Check peer-supplied `KtGossipData` (carried in PQ3/NGM bundles) against
    /// our pinned tree heads and log signing key.
    ///
    /// Security invariants:
    /// - Fails closed when `log_signing_key` is unconfigured, `tree_size == 0`,
    ///   or gossip signature is empty/invalid (invalid signatures NEVER poison
    ///   `sticky_issues`).
    /// - Validly log-signed split-view equivocation immediately transitions the
    ///   peer into non-evictable `sticky_issues`.
    /// - Non-conflicting gossip never clears `Issue`, never fabricates a `KT-...`
    ///   fingerprint, and never pollutes `self.peers` with dummy entries.
    pub fn check_peer_gossip(
        &mut self,
        handle_uri: &str,
        gossip_bytes: &[u8],
    ) -> BridgeResult<PeerKtStatus> {
        let log_pk = self.verifier.log_signing_key.as_deref().ok_or_else(|| {
            BridgeError::SecurityViolation(
                "cannot check KT gossip: log_signing_key is not configured".into(),
            )
        })?;
        let norm = normalize_kt_handle(handle_uri)?;
        let gossip = KtGossipData::decode(gossip_bytes)?;
        if gossip.tree_size == 0 {
            return Err(BridgeError::InvalidFieldValue(
                "KT gossip tree_size must be >= 1".into(),
            ));
        }
        if gossip.signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "rejected unsigned KT gossip blob".into(),
            ));
        }

        // Verify the log signature FIRST so forged gossip fails closed with an
        // error WITHOUT poisoning the peer into sticky `Issue`.
        let gossip_head = SignedTreeHead {
            tree_id: gossip.tree_id,
            tree_size: gossip.tree_size,
            timestamp_ms: gossip.timestamp_ms,
            root_hash: gossip.root_hash,
            head_bytes: SignedTreeHead::canonical_head_bytes(
                gossip.tree_id,
                gossip.tree_size,
                gossip.timestamp_ms,
                &gossip.root_hash,
            ),
            signature: gossip.signature.clone(),
        };
        gossip_head.verify_signature(log_pk).map_err(|e| {
            BridgeError::SecurityViolation(format!(
                "rejected KT gossip with invalid signature: {e}"
            ))
        })?;

        match self.verifier.check_gossip(&gossip) {
            Ok(()) => {
                if let Some(issue) = self.sticky_issues.get(&norm) {
                    return Ok(issue.clone());
                }
                if let Some(existing) = self.peers.get(&norm) {
                    return Ok(existing.clone());
                }
                // Do not insert dummy `NotVerified` records into `self.peers` so
                // high-volume gossip cannot cause FIFO eviction of verified peers.
                Ok(PeerKtStatus {
                    handle_uri: norm,
                    state: KeyVerificationState::NotVerified,
                    fingerprint_prefix: String::new(),
                    last_verified_tree_size: None,
                    last_verified_map_tree_size: None,
                    last_verified_pat_leaf_index: None,
                    detail: None,
                })
            }
            Err(err) => {
                // Validly log-signed split-view equivocation -> non-evictable sticky Issue!
                let safe = crate::error::scrub_secrets(&err.to_string());
                self.record_issue(&norm, Some(gossip.tree_size), &safe)
            }
        }
    }

    /// Query a peer's current CKV verification status (case-insensitively).
    pub fn query_peer_status(&self, handle_uri: &str) -> PeerKtStatus {
        let norm = handle_uri.trim().to_ascii_lowercase();
        if let Some(issue) = self.sticky_issues.get(&norm) {
            return issue.clone();
        }
        if let Some(existing) = self.peers.get(&norm) {
            return existing.clone();
        }
        if !self.has_trust_anchors() {
            PeerKtStatus {
                handle_uri: norm,
                state: KeyVerificationState::Unavailable,
                fingerprint_prefix: String::new(),
                last_verified_tree_size: None,
                last_verified_map_tree_size: None,
                last_verified_pat_leaf_index: None,
                detail: Some("Key Transparency verifier trust-anchor keys not configured".into()),
            }
        } else {
            PeerKtStatus {
                handle_uri: norm,
                state: KeyVerificationState::NotVerified,
                fingerprint_prefix: String::new(),
                last_verified_tree_size: None,
                last_verified_map_tree_size: None,
                last_verified_pat_leaf_index: None,
                detail: None,
            }
        }
    }

    /// Export our latest pinned head for `tree_id` as a `KtGossipData` wire blob.
    pub fn gossip_for_tree(&self, tree_id: u64) -> Option<Vec<u8>> {
        self.verifier.gossip_for_tree(tree_id).map(|g| g.encode())
    }

    fn record_peer(&mut self, handle: String, status: PeerKtStatus) {
        insert_bounded(
            &mut self.peers,
            &mut self.peer_order,
            handle,
            status,
            MAX_ECOSYSTEM_ENTRIES,
        );
    }
}

fn validate_kt_log_key(key: &[u8]) -> BridgeResult<()> {
    match key.len() {
        32 => Ok(()),
        65 => {
            if key[0] != 0x04 || !imsg::p256::is_on_curve(&key[1..33], &key[33..65]) {
                return Err(BridgeError::InvalidFieldValue(
                    "65-byte KT log signing public key must be a valid uncompressed SEC1 P-256 point (0x04||x||y on curve)".into(),
                ));
            }
            Ok(())
        }
        other => Err(BridgeError::InvalidFieldValue(format!(
            "KT log signing public key must be 32 bytes (Ed25519) or 65 bytes (uncompressed P-256), got {other}"
        ))),
    }
}

fn normalize_kt_handle(raw: &str) -> BridgeResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "KT handle_uri cannot be empty".into(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Derive a short, public, human-comparable CKV prefix (`KT-XXXXXXXX`) bound
/// cryptographically to `(normalized_handle, vrf_beta, peer_leaf_value)` so
/// swapping a peer's public identity keys changes the verification fingerprint.
pub fn format_public_kt_fingerprint_bound(
    normalized_handle: &str,
    vrf_beta: &[u8],
    leaf_value: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"enclave-kt-fp-v1\0");
    hasher.update((normalized_handle.len() as u64).to_be_bytes());
    hasher.update(normalized_handle.as_bytes());
    hasher.update((vrf_beta.len() as u64).to_be_bytes());
    hasher.update(vrf_beta);
    hasher.update((leaf_value.len() as u64).to_be_bytes());
    hasher.update(leaf_value);
    let digest = hasher.finalize();
    format!(
        "KT-{:02X}{:02X}{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

// ---------------------------------------------------------------------------
// 3. Authenticated SMS/MMS Relay (`com.apple.private.alloy.sms` — `imsg::sms_reg`)
// ---------------------------------------------------------------------------

/// Public, secret-free readiness snapshot for Text Message Forwarding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmsRelayStatusSnapshot {
    pub is_ready: bool,
    pub subscribed_topic: bool,
    pub state_label: String,
    pub pending_request_guid: Option<String>,
    pub discovered_devices: usize,
    pub paired_devices: usize,
    pub diagnostic_summary: String,
    pub remediation_hint: Option<String>,
}

/// Result of preparing an outbound SMS (`c = 143`) or auto-upgraded MMS (`c = 144`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSmsRelaySend {
    pub guid: String,
    pub command_id: u64,
    pub effective_service: String,
    pub recipients: Vec<String>,
    pub outgoing: OutgoingSmsMessage,
    pub inner_bplist: Vec<u8>,
}

/// Wired Text Message Forwarding controller enforcing `imsg::sms_reg::SmsRelayStateMachine`'s
/// strict authentication invariants (`verified == Some(true)` + `request_guid` correlation).
#[derive(Default)]
pub struct WiredSmsRelay {
    state_machine: SmsRelayStateMachine,
    subscribed_topic: bool,
}

impl WiredSmsRelay {
    pub fn new(subscribed_topic: bool) -> Self {
        Self {
            state_machine: SmsRelayStateMachine::new(),
            subscribed_topic,
        }
    }

    pub fn set_subscribed_topic(&mut self, subscribed: bool) {
        self.subscribed_topic = subscribed;
    }

    pub fn update_discovered_devices(&mut self, devices: Vec<SmsRelayDevice>) {
        self.state_machine.update_discovered_devices(devices);
    }

    pub fn is_ready(&self) -> bool {
        self.state_machine
            .capability_report(self.subscribed_topic)
            .is_ready()
    }

    pub fn snapshot(&self) -> SmsRelayStatusSnapshot {
        let report: SmsRelayCapabilityReport =
            self.state_machine.capability_report(self.subscribed_topic);
        let (state_label, pending_request_guid) = match &report.state {
            imsg::sms_reg::SmsRelayState::Unpaired => ("unpaired".to_owned(), None),
            imsg::sms_reg::SmsRelayState::PairingRequested { request_guid } => {
                ("pairing_requested".to_owned(), Some(request_guid.clone()))
            }
            imsg::sms_reg::SmsRelayState::Paired { .. } => ("paired".to_owned(), None),
            imsg::sms_reg::SmsRelayState::Disabled => ("disabled".to_owned(), None),
            imsg::sms_reg::SmsRelayState::Rejected { .. } => ("rejected".to_owned(), None),
        };
        SmsRelayStatusSnapshot {
            is_ready: report.is_ready(),
            subscribed_topic: report.subscribed_topic,
            state_label,
            pending_request_guid,
            discovered_devices: report.discovered_devices,
            paired_devices: report.paired_devices.len(),
            diagnostic_summary: report.diagnostic_summary(),
            remediation_hint: report.remediation_hint().map(str::to_owned),
        }
    }

    /// Initiate a `c = 142` Text Message Forwarding pairing request.
    /// Fails closed if no sibling iPhone has been discovered on `alloy.sms`.
    pub fn request_pairing(
        &mut self,
        device_name: Option<&str>,
    ) -> BridgeResult<(String, Vec<u8>)> {
        if self.state_machine.discovered_devices().is_empty() {
            return Err(BridgeError::SmsRelay(
                "no sibling iPhone discovered on com.apple.private.alloy.sms".into(),
            ));
        }
        let (_, request_guid) = random_uuid();
        let inner = encode_enable_request_payload(&request_guid, device_name);
        self.state_machine.begin_pairing(&request_guid);
        Ok((request_guid, inner))
    }

    /// Record a pairing request initiated over live APNs `request_sms_relay_enable`.
    pub fn record_live_pairing_guid(&mut self, request_guid: &str) {
        self.state_machine.begin_pairing(request_guid);
    }

    /// Apply a `c = 145` Text Message Forwarding confirmation reply received
    /// strictly over authenticated `com.apple.private.alloy.sms` transport.
    ///
    /// Returns `Ok(true)` if the state machine transitioned; returns
    /// `Err(BridgeError::SecurityViolation)` if an unauthenticated frame attempted
    /// to mutate pairing state.
    pub fn apply_enable_response(
        &mut self,
        resp: &SmsRelayEnableResponse,
        refreshed_devices: Option<Vec<SmsRelayDevice>>,
    ) -> BridgeResult<bool> {
        if resp.verified != Some(true) {
            return Err(BridgeError::SecurityViolation(
                "rejected unauthenticated c=145 SMS relay confirmation".into(),
            ));
        }
        Ok(self
            .state_machine
            .apply_enable_response(resp, refreshed_devices))
    }

    /// Prepare an authenticated outbound SMS (`c = 143`) or auto-upgraded MMS (`c = 144`).
    pub fn prepare_send(
        &self,
        recipients: Vec<String>,
        text: &str,
        subject: Option<String>,
        parts: Vec<SmsRelayContentPart>,
    ) -> BridgeResult<PreparedSmsRelaySend> {
        if !self.subscribed_topic {
            return Err(BridgeError::SmsRelay(
                "APNs courier is not subscribed to com.apple.private.alloy.sms".into(),
            ));
        }
        let _relay_devices = self
            .state_machine
            .ensure_send_ready()
            .map_err(|e| BridgeError::SmsRelay(crate::error::scrub_secrets(&e.to_string())))?;

        let msg = if subject.as_deref().is_some_and(|s| !s.is_empty()) || !parts.is_empty() {
            OutgoingSmsMessage::new_mms(recipients, text, subject, parts)
        } else {
            OutgoingSmsMessage::new_sms(recipients, text)
        };
        let inner_bplist = msg
            .encode_inner_bplist()
            .map_err(|e| BridgeError::SmsRelay(crate::error::scrub_secrets(&e.to_string())))?;
        let guid = msg.guid.clone();
        let command_id = msg.command_id();
        let effective_service = msg.effective_service().to_owned();
        let recipients = msg.recipients.clone();
        Ok(PreparedSmsRelaySend {
            guid,
            command_id,
            effective_service,
            recipients,
            outgoing: msg,
            inner_bplist,
        })
    }

    pub fn discovered_devices(&self) -> &[SmsRelayDevice] {
        self.state_machine.discovered_devices()
    }

    pub fn relay_devices(&self) -> &[SmsRelayDevice] {
        self.state_machine.relay_devices()
    }
}
