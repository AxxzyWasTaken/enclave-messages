//! O(1) Group Sender Keys wiring (`imsg::sender_key::GroupSenderKeyManager`).
//!
//! Security invariants:
//! - Automatic threshold selection (`DEFAULT_SENDER_KEY_THRESHOLD = 3`).
//! - Pairwise distribution planning (`pending_distribution_devices` -> pairwise
//!   seal -> `mark_sent_to_device` only after delivery).
//! - End-to-end AEAD-sealed distribution envelopes so raw `key_material` bytes
//!   never cross IPC in plaintext.
//! - Rejects peer `SenderKeyMaterial` without a non-empty P-256 signing public
//!   key (prevents unauthenticated ratchet advancement).
//! - Rejects silent overwrite of an already-ingested `(group_id, key_index)`
//!   slot (prevents replay-window reset).
//! - Verifies outer pairwise distribution wrapper `"gid"` matches inner
//!   `SenderKeyMaterial.group_id`.
//! - Automatic key rotation on `c = 190` group membership changes so removed
//!   participants cannot decrypt subsequent messages.

use crate::error::{BridgeError, BridgeResult};
use imsg::messages::{uuid_string, write_bplist, BValue};
use imsg::sender_key::{GroupCiphertext, GroupSenderKeyManager, SenderKeyMaterial};
use rand::RngCore;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Default minimum participant count at which O(1) Group Sender Keys activate.
pub const DEFAULT_SENDER_KEY_THRESHOLD: usize = 3;

/// Default max age (30 days) for automatic expiration of inbound peer sender keys.
pub const DEFAULT_SENDER_KEY_MAX_AGE_SECS: u64 = 30 * 86_400;

/// Maximum future clock skew (5 minutes) accepted for peer `created_at_s`
/// so an attacker cannot supply `u64::MAX` to defeat `purge_old_keys`.
const MAX_FUTURE_KEY_SKEW_SECS: u64 = 300;

/// Maximum tracked inbound `(group_id, key_index)` slots to bound memory usage.
const MAX_TRACKED_KEY_SLOTS: usize = 4_096;

/// Maximum distinct outbound `group_id` slots held inside `GroupSenderKeyManager`.
const MAX_OUTBOUND_GROUPS: usize = 1_024;

/// Maximum tracked peer device tokens per outbound group.
const MAX_DEVICES_PER_GROUP: usize = 512;

/// Maximum safe `ratchet_index` accepted for peer `SenderKeyMaterial` and
/// inbound `GroupCiphertext` frames so pinned `imsg`'s `idx + 1` advancement
/// under `overflow-checks = true` can never panic via `u32` wrap.
pub const MAX_SAFE_RATCHET_INDEX: u32 = u32::MAX - 4_096;

fn system_now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Public, secret-free summary of an outbound sender-key distribution operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderKeyDistributionSummary {
    pub group_id: String,
    pub key_index: String,
    pub generation_counter: u32,
    pub ratchet_index: u32,
    pub pending_device_count: usize,
    pub already_distributed_count: usize,
}

/// Public, secret-free summary of an ingested peer sender key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderKeyIngestSummary {
    pub group_id: String,
    pub key_index: String,
    pub participant_id: u64,
    pub generation_counter: u32,
    pub has_signing_key: bool,
}

/// Public, secret-free metadata of a sealed group message alongside wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedGroupPayload {
    pub group_id: String,
    pub key_index: String,
    pub generation_counter: u32,
    pub ratchet_index: u32,
    pub wire_bplist: Vec<u8>,
}

/// Internal pairwise distribution bundle (`material_bplist` is zeroized on drop
/// and must only be transmitted over pairwise PQ3/NGM channels).
pub struct PendingSenderKeyBundle {
    pub summary: SenderKeyDistributionSummary,
    pub pending_tokens: Vec<Vec<u8>>,
    pub material_bplist: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PendingSenderKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingSenderKeyBundle")
            .field("summary", &self.summary)
            .field("pending_tokens_count", &self.pending_tokens.len())
            .field("material_bplist", &"<redacted>")
            .finish()
    }
}

/// Stateful O(1) Group Sender-Key engine owning a live P-256 ECDSA signing key
/// and `imsg::sender_key::GroupSenderKeyManager`.
pub struct WiredSenderKeyEngine {
    manager: GroupSenderKeyManager,
    signing_key: EcdsaKeyPair,
    signing_pub: Vec<u8>,
    group_threshold: usize,
    /// `(group_id, key_index) -> created_at_s` so `purge_old_keys` frees expired slots cleanly.
    ingested_slots: HashMap<(String, [u8; 16]), u64>,
    /// Bounded tracking of outbound `group_id`s in `manager.outbound`.
    outbound_groups: HashSet<String>,
    /// Bounded tracking of per-group distributed device tokens (`manager.outbound[gid].sent_to`).
    sent_to_by_group: HashMap<String, HashSet<Vec<u8>>>,
}

impl WiredSenderKeyEngine {
    /// Generate a fresh P-256 ECDSA signing identity for group Sender Keys.
    pub fn generate() -> BridgeResult<Self> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).map_err(|_| {
                BridgeError::Crypto("failed to generate sender-key ECDSA P-256 key".into())
            })?;
        let pkcs8_bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
        Self::from_pkcs8(pkcs8_bytes)
    }

    /// Construct from an existing PKCS#8 P-256 ECDSA signing key (immediately
    /// dropping and zeroizing the PKCS#8 byte buffer once parsed by `ring`).
    pub fn from_pkcs8(pkcs8_bytes: Zeroizing<Vec<u8>>) -> BridgeResult<Self> {
        let rng = ring::rand::SystemRandom::new();
        let signing_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8_bytes, &rng)
                .map_err(|_| BridgeError::Crypto("invalid sender-key ECDSA PKCS#8 key".into()))?;
        let signing_pub = signing_key.public_key().as_ref().to_vec();
        drop(pkcs8_bytes);
        Ok(Self {
            manager: GroupSenderKeyManager::new(),
            signing_key,
            signing_pub,
            group_threshold: DEFAULT_SENDER_KEY_THRESHOLD,
            ingested_slots: HashMap::new(),
            outbound_groups: HashSet::new(),
            sent_to_by_group: HashMap::new(),
        })
    }

    pub fn set_group_threshold(&mut self, threshold: usize) {
        self.group_threshold = threshold.max(2);
    }

    pub fn group_threshold(&self) -> usize {
        self.group_threshold
    }

    pub fn signing_public_key(&self) -> &[u8] {
        &self.signing_pub
    }

    /// Decide whether a group message should use O(1) Sender Keys instead of
    /// per-device pairwise encryption.
    pub fn should_use_sender_key(
        &self,
        group_id: Option<&str>,
        participant_count: usize,
        explicit_flag: bool,
    ) -> bool {
        let has_group = group_id.is_some_and(|g| !g.trim().is_empty());
        has_group && (explicit_flag || participant_count >= self.group_threshold)
    }

    /// Ensure an outbound sender key exists for `group_id` and compute which
    /// peer `device_tokens` still need pairwise key distribution.
    pub fn prepare_distribution(
        &mut self,
        group_id: &str,
        participant_id: u64,
        device_tokens: &[Vec<u8>],
    ) -> BridgeResult<PendingSenderKeyBundle> {
        if group_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender key group_id cannot be empty".into(),
            ));
        }
        if !self.outbound_groups.contains(group_id)
            && self.outbound_groups.len() >= MAX_OUTBOUND_GROUPS
        {
            return Err(BridgeError::Protocol(
                "outbound sender key group capacity limit reached".into(),
            ));
        }
        if device_tokens.len() > MAX_DEVICES_PER_GROUP {
            return Err(BridgeError::InvalidFieldValue(format!(
                "sender key distribution exceeds maximum {MAX_DEVICES_PER_GROUP} devices per group"
            )));
        }
        let mat = self
            .manager
            .ensure_outbound_key(group_id, participant_id, &self.signing_pub);
        self.outbound_groups.insert(group_id.to_owned());
        let pending = self
            .manager
            .pending_distribution_devices(group_id, device_tokens);
        let already = device_tokens.len().saturating_sub(pending.len());
        let summary = SenderKeyDistributionSummary {
            group_id: mat.group_id.clone(),
            key_index: uuid_string(&mat.key_index),
            generation_counter: mat.generation_counter,
            ratchet_index: mat.ratchet_index,
            pending_device_count: pending.len(),
            already_distributed_count: already,
        };
        let material_bplist = Zeroizing::new(mat.to_bplist());
        Ok(PendingSenderKeyBundle {
            summary,
            pending_tokens: pending,
            material_bplist,
        })
    }

    /// Mark `device_tokens` as having received our current outbound sender key
    /// for `group_id` (call only after pairwise PQ3/NGM delivery succeeds).
    pub fn mark_distributed(&mut self, group_id: &str, device_tokens: &[Vec<u8>]) {
        if !self.sent_to_by_group.contains_key(group_id)
            && self.sent_to_by_group.len() >= MAX_OUTBOUND_GROUPS
        {
            return;
        }
        let entry = self
            .sent_to_by_group
            .entry(group_id.to_owned())
            .or_default();
        for tok in device_tokens {
            if !entry.contains(tok) && entry.len() >= MAX_DEVICES_PER_GROUP {
                break;
            }
            entry.insert(tok.clone());
            self.manager.mark_sent_to_device(group_id, tok.clone());
        }
    }

    /// Register a peer's `SenderKeyMaterial` decoded from a pairwise-encrypted
    /// distribution payload (`IDSGroupEncryptionKeyMaterial` bplist).
    ///
    /// Fails closed if:
    /// - `sender_signing_pub` is empty (would allow unauthenticated ratchet advance), OR
    /// - `(group_id, key_index)` was already ingested (prevents replay-window reset).
    pub fn ingest_peer_key_bplist(
        &mut self,
        bplist: &[u8],
    ) -> BridgeResult<SenderKeyIngestSummary> {
        let mat = SenderKeyMaterial::from_bplist(bplist)?;
        self.ingest_peer_material(mat)
    }

    /// Register a `SenderKeyMaterial` enforcing a valid 65-byte uncompressed
    /// NIST P-256 signing public key (`0x04 || x || y` on curve) and no silent
    /// overwrite of an existing `(group_id, key_index)` slot.
    pub fn ingest_peer_material(
        &mut self,
        mat: SenderKeyMaterial,
    ) -> BridgeResult<SenderKeyIngestSummary> {
        if mat.group_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender key material group_id cannot be empty".into(),
            ));
        }
        if mat.ratchet_index >= MAX_SAFE_RATCHET_INDEX {
            return Err(BridgeError::SecurityViolation(
                "rejected sender key material with ratchet_index at or above safe ceiling".into(),
            ));
        }
        let pub_bytes = &mat.sender_signing_pub;
        if pub_bytes.len() != 65
            || pub_bytes[0] != 0x04
            || !imsg::p256::is_on_curve(&pub_bytes[1..33], &pub_bytes[33..65])
        {
            return Err(BridgeError::SecurityViolation(
                "rejected sender key material without valid 65-byte uncompressed P-256 signing public key".into(),
            ));
        }
        let now_s = system_now_unix_s();
        if mat.created_at_s > now_s.saturating_add(MAX_FUTURE_KEY_SKEW_SECS) {
            return Err(BridgeError::SecurityViolation(
                "rejected sender key material with future created_at_s exceeding clock skew".into(),
            ));
        }
        if now_s.saturating_sub(mat.created_at_s) > DEFAULT_SENDER_KEY_MAX_AGE_SECS {
            return Err(BridgeError::SecurityViolation(
                "rejected expired sender key material older than max key age".into(),
            ));
        }
        // Automatically reclaim expired peer key slots before checking capacity.
        self.purge_old_keys(now_s, DEFAULT_SENDER_KEY_MAX_AGE_SECS);
        let slot = (mat.group_id.clone(), mat.key_index);
        if self.ingested_slots.contains_key(&slot) {
            return Err(BridgeError::SecurityViolation(
                "rejected duplicate sender key slot overwrite (replay-window reset guard)".into(),
            ));
        }
        if self.ingested_slots.len() >= MAX_TRACKED_KEY_SLOTS {
            return Err(BridgeError::Protocol(
                "sender key slot capacity limit reached".into(),
            ));
        }
        let created_at_s = mat.created_at_s;
        let summary = SenderKeyIngestSummary {
            group_id: mat.group_id.clone(),
            key_index: uuid_string(&mat.key_index),
            participant_id: mat.participant_id,
            generation_counter: mat.generation_counter,
            has_signing_key: true,
        };
        self.ingested_slots.insert(slot, created_at_s);
        self.manager.recv_key_material(mat);
        Ok(summary)
    }

    /// Unwrap a pairwise distribution envelope (`skd = 1`), assert that the outer
    /// `"gid"` matches the inner `SenderKeyMaterial.group_id` (and optional
    /// `expected_group_id`), and ingest the peer sender key.
    pub fn ingest_pairwise_distribution_inner(
        &mut self,
        inner_bplist: &[u8],
        expected_group_id: Option<&str>,
    ) -> BridgeResult<SenderKeyIngestSummary> {
        let (outer_gid, raw_mat) = Self::unwrap_pairwise_distribution_inner(inner_bplist)?;
        if let Some(exp) = expected_group_id {
            if outer_gid != exp {
                return Err(BridgeError::SecurityViolation(
                    "pairwise sender-key wrapper gid does not match expected group_id".into(),
                ));
            }
        }
        let mat = SenderKeyMaterial::from_bplist(&raw_mat)?;
        if mat.group_id != outer_gid {
            return Err(BridgeError::SecurityViolation(
                "pairwise sender-key wrapper gid mismatches inner material group_id".into(),
            ));
        }
        self.ingest_peer_material(mat)
    }

    /// Seal a group message once with AES-256-GCM + ECDSA P-256 signature and
    /// advance the symmetric chain key ratchet.
    pub fn seal_group_payload(
        &mut self,
        group_id: &str,
        plaintext: &[u8],
    ) -> BridgeResult<SealedGroupPayload> {
        if group_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender key group_id cannot be empty".into(),
            ));
        }
        let ct = self
            .manager
            .seal_group_message(group_id, plaintext, Some(&self.signing_key))?;
        let wire_bplist = ct.to_bplist();
        Ok(SealedGroupPayload {
            group_id: ct.group_id,
            key_index: uuid_string(&ct.key_index),
            generation_counter: ct.generation_counter,
            ratchet_index: ct.ratchet_index,
            wire_bplist,
        })
    }

    /// Verify ECDSA P-256 sender signature, enforce anti-replay ratchet rules,
    /// and decrypt a `GroupCiphertext` bplist.
    pub fn open_group_payload(
        &mut self,
        wire_bplist: &[u8],
    ) -> BridgeResult<(GroupCiphertext, Vec<u8>)> {
        self.purge_old_keys(system_now_unix_s(), DEFAULT_SENDER_KEY_MAX_AGE_SECS);
        let ct = GroupCiphertext::from_bplist(wire_bplist)?;
        if ct.ratchet_index >= MAX_SAFE_RATCHET_INDEX {
            return Err(BridgeError::SecurityViolation(
                "rejected group ciphertext with ratchet_index at or above safe ceiling".into(),
            ));
        }
        let plaintext = self.manager.open_group_message(&ct)?;
        Ok((ct, plaintext))
    }

    /// Rotate our outbound sender key for `group_id` on `c = 190` membership
    /// change, incrementing `generation_counter` and clearing `sent_to_devices`.
    pub fn rotate_on_membership_changed(
        &mut self,
        group_id: &str,
        participant_id: u64,
    ) -> BridgeResult<(SenderKeyDistributionSummary, Zeroizing<Vec<u8>>)> {
        if group_id.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "sender key group_id cannot be empty".into(),
            ));
        }
        if !self.outbound_groups.contains(group_id)
            && self.outbound_groups.len() >= MAX_OUTBOUND_GROUPS
        {
            return Err(BridgeError::Protocol(
                "outbound sender key group capacity limit reached".into(),
            ));
        }
        let fresh = self
            .manager
            .on_membership_changed(group_id, participant_id, &self.signing_pub);
        self.outbound_groups.insert(group_id.to_owned());
        self.sent_to_by_group.remove(group_id);
        let summary = SenderKeyDistributionSummary {
            group_id: fresh.group_id.clone(),
            key_index: uuid_string(&fresh.key_index),
            generation_counter: fresh.generation_counter,
            ratchet_index: fresh.ratchet_index,
            pending_device_count: 0,
            already_distributed_count: 0,
        };
        let bplist = Zeroizing::new(fresh.to_bplist());
        Ok((summary, bplist))
    }

    /// Invalidate specific peer sender-key UUIDs for `group_id`.
    pub fn invalidate_key_indexes(&mut self, group_id: &str, indexes: &[[u8; 16]]) {
        self.manager.invalidate_key_indexes(group_id, indexes);
        for idx in indexes {
            self.ingested_slots.remove(&(group_id.to_owned(), *idx));
        }
    }

    /// Purge inbound peer sender keys older than `max_age_s` and release their
    /// corresponding `ingested_slots` entries so slot tracking never exhausts.
    pub fn purge_old_keys(&mut self, now_s: u64, max_age_s: u64) {
        self.manager.purge_old_keys(now_s, max_age_s);
        self.ingested_slots
            .retain(|_, &mut created_at_s| now_s.saturating_sub(created_at_s) <= max_age_s);
    }

    /// Current number of tracked inbound `(group_id, key_index)` slots.
    pub fn tracked_slot_count(&self) -> usize {
        self.ingested_slots.len()
    }

    /// Build a Madrid-compatible pairwise wrapper payload (`skd` = 1) carrying
    /// `material_bplist` inside a `Zeroizing<Vec<u8>>` so `Messenger` can
    /// deliver it over pairwise PQ3/NGM channels and zeroize it on drop.
    pub fn wrap_pairwise_distribution_inner(
        material_bplist: &[u8],
        group_id: &str,
    ) -> Zeroizing<Vec<u8>> {
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Zeroizing::new(write_bplist(&BValue::Dict(vec![
            ("gid".into(), BValue::str(group_id)),
            ("n".into(), BValue::data(&nonce)),
            ("skd".into(), BValue::UInt(1)),
            ("skm".into(), BValue::data(material_bplist)),
            ("v".into(), BValue::str("1")),
        ])))
    }

    /// Unwrap a pairwise distribution inner bplist (`skd = 1`) back into
    /// `(outer_group_id, raw IDSGroupEncryptionKeyMaterial bytes)`, dropping
    /// the parsed temporary plist dictionary immediately after copying `skm`
    /// into a `Zeroizing` buffer.
    pub fn unwrap_pairwise_distribution_inner(
        inner_bplist: &[u8],
    ) -> BridgeResult<(String, Zeroizing<Vec<u8>>)> {
        let val: plist::Value = plist::from_bytes(inner_bplist)
            .map_err(|e| BridgeError::Protocol(format!("sender-key dist wrapper plist: {e}")))?;
        let mut dict = val.into_dictionary().ok_or_else(|| {
            BridgeError::Protocol("sender-key dist wrapper not a dictionary".into())
        })?;
        let skd = dict
            .get("skd")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0);
        if skd != 1 {
            return Err(BridgeError::Protocol(
                "not a sender-key distribution wrapper (skd != 1)".into(),
            ));
        }
        let gid = dict
            .get("gid")
            .and_then(plist::Value::as_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BridgeError::Protocol("sender-key dist wrapper missing 'gid'".into()))?
            .to_owned();
        let skm_val = dict
            .remove("skm")
            .ok_or_else(|| BridgeError::Protocol("sender-key dist wrapper missing 'skm'".into()))?;
        let raw_vec = match skm_val {
            plist::Value::Data(bytes) if !bytes.is_empty() => Zeroizing::new(bytes),
            _ => {
                return Err(BridgeError::Protocol(
                    "sender-key dist wrapper 'skm' must be non-empty data".into(),
                ));
            }
        };
        Ok((gid, raw_vec))
    }
}
