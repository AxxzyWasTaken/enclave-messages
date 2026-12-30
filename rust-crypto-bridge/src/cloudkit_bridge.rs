//! Bidirectional 6-zone Messages-in-iCloud (CloudKit MiC) bridge with real PCS
//! encryption/decryption, incremental `change_token_b64` cursors, server-clock
//! 30-day recovery enforcement, and two-stage `RemoteRecord` staging export for
//! Blood's SQLite `cloud_remote_records` table.
//!
//! Supported macOS 27.2 MiC zones:
//! 1. `chatManateeZone` (and `chat1ManateeZone` legacy alias)
//! 2. `messageManateeZone`
//! 3. `attachmentManateeZone`
//! 4. `messageUpdateZone`
//! 5. `recoverableMessageDeleteZone` (30-day Recently Deleted retention)
//! 6. `scheduledMessageZone` (Send Later scheduled messages)

use crate::error::{BridgeError, BridgeResult};
use base64::Engine as _;
use imsg::cloud_records::{
    decrypt_record_fields_strict, encrypt_zone_record, unwrap_zone_context, UnencryptedFieldValue,
    ZoneDecryptionContext, ATTACHMENT_MANATEE_ZONE, CHAT_MANATEE_ZONES, MESSAGE_MANATEE_ZONE,
    MESSAGE_UPDATE_ZONE,
};
use imsg::cloudkit::CloudKitClient;
use imsg::cloudkit_proto as ckdp;
use imsg::messages::random_uuid;
use imsg::p256;
use imsg::pcs_zone;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// CloudKit zone storing 30-day Recently Deleted message/chat recovery records.
pub const RECOVERABLE_MESSAGE_DELETE_ZONE: &str = "recoverableMessageDeleteZone";
/// CloudKit zone storing Send Later (`DelayedSending`) scheduled message records.
pub const SCHEDULED_MESSAGE_ZONE: &str = "scheduledMessageZone";
/// Standard 30-day retention window for Recently Deleted items (matching `state_machine.blood`).
pub const RECENTLY_DELETED_RETENTION_SECS: u64 = 30 * 86_400;

/// Bounded capacity for locally stored PCS-encrypted CloudKit records and tombstones.
const MAX_CLOUDKIT_RECORDS: usize = 8_192;
const MAX_CLOUDKIT_TOMBSTONES: usize = 8_192;
/// Maximum retained rotated PCS service key generations (newest first).
const MAX_SERVICE_KEY_GENERATIONS: usize = 64;
/// Maximum allowed forward clock skew on `deleted_at_unix_s` (5 minutes) so an
/// attacker cannot pass `u64::MAX` to defeat 30-day Recently Deleted expiry.
const MAX_FUTURE_DELETE_SKEW_SECS: u64 = 300;

/// NIST P-256 curve group order `n` (big-endian) for exact rejection sampling.
const NIST_P256_ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Generate a uniformly distributed non-zero P-256 scalar in `[1, n - 1]` via
/// exact rejection sampling (zero bias, zeroized on drop).
fn random_uniform_p256_scalar() -> Zeroizing<[u8; 32]> {
    let mut candidate = Zeroizing::new([0u8; 32]);
    loop {
        rand::rngs::OsRng.fill_bytes(&mut *candidate);
        let is_zero = candidate.iter().all(|&b| b == 0);
        if !is_zero && *candidate < NIST_P256_ORDER_BE {
            return candidate;
        }
    }
}

fn system_now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// All 6 canonical macOS 27.2 Messages-in-iCloud zones.
pub const ALL_MIC_ZONES: &[&str] = &[
    "chatManateeZone",
    "messageManateeZone",
    "attachmentManateeZone",
    "messageUpdateZone",
    RECOVERABLE_MESSAGE_DELETE_ZONE,
    SCHEDULED_MESSAGE_ZONE,
];

/// Validated Messages-in-iCloud CloudKit zone selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MiCZone {
    Chat,
    Chat1,
    Message,
    Attachment,
    MessageUpdate,
    RecoverableMessageDelete,
    ScheduledMessage,
}

impl MiCZone {
    pub fn parse(name: &str) -> BridgeResult<Self> {
        match name.trim() {
            "chatManateeZone" => Ok(Self::Chat),
            "chat1ManateeZone" => Ok(Self::Chat1),
            MESSAGE_MANATEE_ZONE => Ok(Self::Message),
            ATTACHMENT_MANATEE_ZONE => Ok(Self::Attachment),
            MESSAGE_UPDATE_ZONE => Ok(Self::MessageUpdate),
            RECOVERABLE_MESSAGE_DELETE_ZONE => Ok(Self::RecoverableMessageDelete),
            SCHEDULED_MESSAGE_ZONE => Ok(Self::ScheduledMessage),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "unsupported CloudKit MiC zone '{other}'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => CHAT_MANATEE_ZONES[0],
            Self::Chat1 => CHAT_MANATEE_ZONES[1],
            Self::Message => MESSAGE_MANATEE_ZONE,
            Self::Attachment => ATTACHMENT_MANATEE_ZONE,
            Self::MessageUpdate => MESSAGE_UPDATE_ZONE,
            Self::RecoverableMessageDelete => RECOVERABLE_MESSAGE_DELETE_ZONE,
            Self::ScheduledMessage => SCHEDULED_MESSAGE_ZONE,
        }
    }
}

/// Two-stage `RemoteRecord` staging row exported over NDJSON for Blood's SQLite
/// `cloud_remote_records` table (mirroring macOS `MessagesCloudSync/RemoteRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRecordStagingRow {
    pub zone_name: String,
    pub record_name: String,
    pub guid: String,
    pub record_type: String,
    pub parent_id: Option<String>,
    pub change_tag: Option<String>,
    pub modified_by_device: Option<String>,
    pub status_value: i64,
    /// Decrypted PCS field values encoded as base64 (application payload only;
    /// zero PCS/zone/record keys are ever included).
    pub decrypted_fields_b64: BTreeMap<String, String>,
    /// Unencrypted metadata strings preserved from the CloudKit record.
    pub unencrypted_strings: BTreeMap<String, String>,
    pub deleted: bool,
}

/// Structured 30-day Recently Deleted record stored in `recoverableMessageDeleteZone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverableDeleteRecord {
    pub record_name: String,
    pub chat_id: String,
    pub message_guids: Vec<String>,
    pub deleted_at_unix_s: u64,
    pub expires_at_unix_s: u64,
}

impl RecoverableDeleteRecord {
    pub fn new(chat_id: String, message_guids: Vec<String>, deleted_at_unix_s: u64) -> Self {
        let (_, uuid) = random_uuid();
        Self {
            record_name: format!("RMD-{uuid}"),
            chat_id,
            message_guids,
            deleted_at_unix_s,
            expires_at_unix_s: deleted_at_unix_s.saturating_add(RECENTLY_DELETED_RETENTION_SECS),
        }
    }

    pub fn is_recoverable_at(&self, now_unix_s: u64) -> bool {
        now_unix_s <= self.expires_at_unix_s
    }
}

/// Structured Send Later record stored in `scheduledMessageZone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledMessageCloudRecord {
    pub record_name: String,
    pub message_guid: String,
    pub chat_id: String,
    pub send_at_unix_s: u64,
    pub schedule_state: String,
    pub text: String,
}

/// Result of syncing one MiC zone page into Blood's two-stage `RemoteRecord` staging queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneStagingBatch {
    pub zone_name: String,
    pub staged_rows: Vec<RemoteRecordStagingRow>,
    pub deleted_record_names: Vec<String>,
    pub next_token_b64: Option<String>,
}

/// Parse an opaque incremental `change_token_b64` cursor (`base64("seq:<u64>")`).
fn parse_change_cursor(change_token_b64: Option<&str>) -> BridgeResult<u64> {
    let Some(raw_tok) = change_token_b64.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(0);
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw_tok)
        .map_err(|e| BridgeError::InvalidFieldValue(format!("invalid change_token_b64: {e}")))?;
    let text = String::from_utf8(decoded).map_err(|_| {
        BridgeError::InvalidFieldValue("change_token_b64 is not valid UTF-8".into())
    })?;
    let seq_str = text.strip_prefix("seq:").ok_or_else(|| {
        BridgeError::InvalidFieldValue("change_token_b64 missing 'seq:' prefix".into())
    })?;
    seq_str.parse::<u64>().map_err(|_| {
        BridgeError::InvalidFieldValue("change_token_b64 sequence is not a valid u64".into())
    })
}

/// Build a real `ckdp::RequestOperation` carrying `RecordDeleteRequest` (`type = 214`)
/// for bidirectional CloudKit MiC deletion via `CloudKitClient::send_operation(..., "record/modify", op)`.
pub fn build_record_delete_operation(
    zone: MiCZone,
    owner_id: &str,
    record_name: &str,
) -> BridgeResult<ckdp::RequestOperation> {
    if record_name.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "CloudKit delete requires non-empty record_name".into(),
        ));
    }
    let op_uuid = random_uuid().1;
    Ok(ckdp::RequestOperation {
        request: Some(ckdp::Operation {
            operation_uuid: Some(op_uuid),
            r#type: Some(ckdp::operation::Type::RecordDeleteType as i32),
            synchronous_mode: Some(true),
            last: Some(true),
        }),
        record_delete_request: Some(ckdp::RecordDeleteRequest {
            record: Some(ckdp::RecordIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some(record_name.to_owned()),
                    r#type: Some(ckdp::identifier::Type::Record as i32),
                }),
                zone_identifier: Some(ckdp::RecordZoneIdentifier {
                    value: Some(ckdp::Identifier {
                        name: Some(zone.as_str().to_owned()),
                        r#type: Some(ckdp::identifier::Type::RecordZone as i32),
                    }),
                    owner_identifier: Some(ckdp::Identifier {
                        name: Some(owner_id.to_owned()),
                        r#type: Some(ckdp::identifier::Type::User as i32),
                    }),
                    environment: None,
                }),
            }),
        }),
        ..Default::default()
    })
}

/// Execute a live bidirectional `RecordDelete` against CloudKit `record/modify`.
pub fn delete_record_live(
    ck: &CloudKitClient,
    anisette: &mut dyn imsg::anisette::AnisetteProvider,
    zone: MiCZone,
    record_name: &str,
) -> BridgeResult<()> {
    let op = build_record_delete_operation(zone, &ck.owner_id(), record_name)?;
    let _frames = ck.send_operation(anisette, "record/modify", op)?;
    Ok(())
}

/// Decrypt a `ckdp::Record` under a multi-generation `ZoneDecryptionContext`
/// (fail-closed!) and project it into a Blood two-stage `RemoteRecordStagingRow`.
pub fn decrypt_record_to_staging_row(
    zone: MiCZone,
    record: &ckdp::Record,
    ctx: &ZoneDecryptionContext,
) -> BridgeResult<RemoteRecordStagingRow> {
    if ctx.zone_name != zone.as_str() {
        return Err(BridgeError::SecurityViolation(format!(
            "CloudKit decryption context zone '{}' mismatches target zone '{}'",
            ctx.zone_name,
            zone.as_str()
        )));
    }
    if let Some(rec_zone) = record
        .record_identifier
        .as_ref()
        .and_then(|ri| ri.zone_identifier.as_ref())
        .and_then(|zi| zi.value.as_ref())
        .and_then(|id| id.name.as_deref())
    {
        if rec_zone != zone.as_str() {
            return Err(BridgeError::SecurityViolation(format!(
                "CloudKit record zone_identifier '{rec_zone}' mismatches target zone '{}'",
                zone.as_str()
            )));
        }
    }
    let dec = decrypt_record_fields_strict(
        record,
        &ctx.zone_name,
        &ctx.zone_keys,
        ctx.record_template.as_ref(),
    )?;
    let mut decrypted_fields_b64 = BTreeMap::new();
    for (fname, pt) in dec.fields {
        decrypted_fields_b64.insert(fname, base64::engine::general_purpose::STANDARD.encode(&pt));
    }
    let mut unencrypted_strings = BTreeMap::new();
    for (fname, val) in dec.unencrypted_fields {
        match val {
            UnencryptedFieldValue::String(s) => {
                unencrypted_strings.insert(fname, s);
            }
            UnencryptedFieldValue::StringList(list) => {
                unencrypted_strings.insert(fname, list.join(","));
            }
            UnencryptedFieldValue::Int64(n) => {
                unencrypted_strings.insert(fname, n.to_string());
            }
            _ => {}
        }
    }
    let guid = unencrypted_strings
        .get("guid")
        .or_else(|| unencrypted_strings.get("messageGuid"))
        .cloned()
        .unwrap_or_else(|| dec.record_name.clone());
    let parent_id = unencrypted_strings.get("parentID").cloned();

    Ok(RemoteRecordStagingRow {
        zone_name: zone.as_str().to_owned(),
        record_name: dec.record_name,
        guid,
        record_type: dec.record_type,
        parent_id,
        change_tag: record.etag.clone(),
        modified_by_device: record.modified_by_device.clone(),
        status_value: 0,
        decrypted_fields_b64,
        unencrypted_strings,
        deleted: false,
    })
}

struct StoredRecord {
    modified_seq: u64,
    record: ckdp::Record,
}

struct ZoneRuntime {
    zone_proto: ckdp::Zone,
    zone_ec_pub_x: Vec<u8>,
    zone_master: Zeroizing<[u8; 16]>,
    zone_ec_priv: Zeroizing<[u8; 32]>,
}

/// Real PCS-backed bidirectional 6-zone CloudKit MiC engine.
///
/// Maintains per-zone PCS key contexts (supporting multi-generation service key
/// rotation) and a bounded, sequence-indexed encrypted CloudKit record store
/// where EVERY record is encrypted with real `imsg::cloud_records::encrypt_zone_record`
/// and decrypted with real `imsg::cloud_records::decrypt_record_fields_strict`.
pub struct WiredCloudKitBridge {
    owner_id: String,
    device_id: String,
    /// Rotated PCS service private scalars (`newest` first; zeroized on drop).
    service_priv_keys: Vec<Zeroizing<[u8; 32]>>,
    /// Per-zone PCS `ckdp::Zone` headers and active zone EC public X coordinates.
    zones: BTreeMap<String, ZoneRuntime>,
    /// Stored PCS-encrypted `ckdp::Record`s keyed by `(zone_name, record_name)`.
    encrypted_records: BTreeMap<(String, String), StoredRecord>,
    record_order: VecDeque<(String, String)>,
    /// Deduplicated tombstones recorded by `delete_record`: `zone -> (record_name -> deleted_seq)`.
    deleted_tombstones: BTreeMap<String, BTreeMap<String, u64>>,
    tombstone_order: VecDeque<(String, String)>,
    /// Monotonic local change counter for incremental `change_token_b64` cursors.
    change_seq: u64,
}

impl WiredCloudKitBridge {
    /// Initialize a 6-zone PCS-protected CloudKit bridge with a fresh uniformly
    /// sampled P-256 PCS service key and real wrapped `ckdp::Zone` protection info
    /// for every canonical MiC zone.
    pub fn new_ephemeral(
        owner_id: impl Into<String>,
        device_id: impl Into<String>,
    ) -> BridgeResult<Self> {
        let svc_priv = random_uniform_p256_scalar();
        let mut bridge = Self {
            owner_id: owner_id.into(),
            device_id: device_id.into(),
            service_priv_keys: vec![svc_priv],
            zones: BTreeMap::new(),
            encrypted_records: BTreeMap::new(),
            record_order: VecDeque::new(),
            deleted_tombstones: BTreeMap::new(),
            tombstone_order: VecDeque::new(),
            change_seq: 0,
        };
        for zone_name in ALL_MIC_ZONES {
            bridge.provision_zone(zone_name)?;
        }
        bridge.provision_zone(CHAT_MANATEE_ZONES[1])?;
        Ok(bridge)
    }

    /// Rotate the PCS service key (mirroring Apple PCS key rotation) while
    /// retaining up to `MAX_SERVICE_KEY_GENERATIONS` prior generations.
    ///
    /// Before evicting keys past `MAX_SERVICE_KEY_GENERATIONS`, re-wraps every
    /// active zone's `ProtectionInfo` under the newest service key (preserving
    /// each zone's master/EC keys so all previously encrypted records remain
    /// decryptable across arbitrarily many rotations).
    pub fn rotate_service_key(&mut self) -> BridgeResult<usize> {
        let next = random_uniform_p256_scalar();
        if self.service_priv_keys.len() >= MAX_SERVICE_KEY_GENERATIONS {
            let newest_pub = p256::public_from_scalar(next.as_slice());
            let mut rewrapped: Vec<(String, Vec<u8>)> = Vec::with_capacity(self.zones.len());
            for (zname, rt) in &self.zones {
                let pi = pcs_zone::wrap_zone(
                    rt.zone_master.as_slice(),
                    rt.zone_ec_priv.as_slice(),
                    &newest_pub,
                    5,
                )?;
                rewrapped.push((zname.clone(), pi));
            }
            for (zname, pi) in rewrapped {
                if let Some(rt) = self.zones.get_mut(&zname) {
                    rt.zone_proto.protection_info = Some(ckdp::ProtectionInfo {
                        protection_info: Some(pi),
                        ..Default::default()
                    });
                }
            }
            self.service_priv_keys.insert(0, next);
            self.service_priv_keys.truncate(MAX_SERVICE_KEY_GENERATIONS);
        } else {
            self.service_priv_keys.insert(0, next);
        }
        Ok(self.service_priv_keys.len())
    }

    /// Number of active PCS service key generations retained for multi-gen unwrap.
    pub fn service_key_generations(&self) -> usize {
        self.service_priv_keys.len()
    }

    fn provision_zone(&mut self, zone_name: &str) -> BridgeResult<()> {
        let svc_priv = self
            .service_priv_keys
            .first()
            .ok_or_else(|| BridgeError::Crypto("no PCS service key configured".into()))?;
        let svc_pub = p256::public_from_scalar(svc_priv.as_slice());

        let mut zone_master = Zeroizing::new([0u8; 16]);
        rand::rngs::OsRng.fill_bytes(&mut *zone_master);
        let zone_ec_priv = random_uniform_p256_scalar();
        let zone_ec_pub_x = p256::public_from_scalar(zone_ec_priv.as_slice());
        let zone_pi =
            pcs_zone::wrap_zone(zone_master.as_slice(), zone_ec_priv.as_slice(), &svc_pub, 5)?;

        let zone_proto = ckdp::Zone {
            zone_identifier: Some(ckdp::RecordZoneIdentifier {
                value: Some(ckdp::Identifier {
                    name: Some(zone_name.to_owned()),
                    r#type: Some(ckdp::identifier::Type::RecordZone as i32),
                }),
                owner_identifier: Some(ckdp::Identifier {
                    name: Some(self.owner_id.clone()),
                    r#type: Some(ckdp::identifier::Type::User as i32),
                }),
                environment: None,
            }),
            etag: Some("etag-init".to_owned()),
            protection_info: Some(ckdp::ProtectionInfo {
                protection_info: Some(zone_pi),
                ..Default::default()
            }),
            record_protection_info: None,
        };
        self.zones.insert(
            zone_name.to_owned(),
            ZoneRuntime {
                zone_proto,
                zone_ec_pub_x,
                zone_master,
                zone_ec_priv,
            },
        );
        Ok(())
    }

    /// Unwrap a zone's multi-generation PCS context via `imsg::cloud_records::unwrap_zone_context`,
    /// explicitly zeroizing every temporary service-key copy immediately after unwrap.
    pub fn unwrap_zone(&self, zone: MiCZone) -> BridgeResult<ZoneDecryptionContext> {
        let rt = self.zones.get(zone.as_str()).ok_or_else(|| {
            BridgeError::CloudKit(format!("zone '{}' not provisioned", zone.as_str()))
        })?;
        let mut temp_keys: Vec<Vec<u8>> = self
            .service_priv_keys
            .iter()
            .map(|k| k.as_slice().to_vec())
            .collect();
        let res = unwrap_zone_context(&rt.zone_proto, zone.as_str(), &temp_keys);
        for key_buf in &mut temp_keys {
            key_buf.zeroize();
        }
        Ok(res?)
    }

    /// Encrypt and save a CloudKit record in `zone` using real PCS field encryption
    /// (`imsg::cloud_records::encrypt_zone_record`), stamping `etag` and `modified_by_device`.
    pub fn save_encrypted_record(
        &mut self,
        zone: MiCZone,
        record_name: &str,
        record_type: &str,
        encrypted_fields: &[(&str, &[u8])],
        unencrypted_strings: &[(&str, &str)],
    ) -> BridgeResult<RemoteRecordStagingRow> {
        self.save_encrypted_record_checked(
            zone,
            record_name,
            record_type,
            encrypted_fields,
            unencrypted_strings,
            None,
        )
    }

    /// Encrypt and save a CloudKit record with optional optimistic-concurrency
    /// `expected_etag` conflict verification.
    pub fn save_encrypted_record_checked(
        &mut self,
        zone: MiCZone,
        record_name: &str,
        record_type: &str,
        encrypted_fields: &[(&str, &[u8])],
        unencrypted_strings: &[(&str, &str)],
        expected_etag: Option<&str>,
    ) -> BridgeResult<RemoteRecordStagingRow> {
        if record_name.trim().is_empty() || record_type.trim().is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "CloudKit record_name and record_type must be non-empty".into(),
            ));
        }
        if zone == MiCZone::RecoverableMessageDelete {
            let max_allowed = system_now_unix_s().saturating_add(MAX_FUTURE_DELETE_SKEW_SECS);
            for (k, v) in unencrypted_strings {
                if *k == "deletedAt" {
                    let parsed = v.trim().parse::<u64>().map_err(|_| {
                        BridgeError::InvalidFieldValue(
                            "recoverable delete deletedAt must be a valid u64".into(),
                        )
                    })?;
                    if parsed > max_allowed {
                        return Err(BridgeError::InvalidFieldValue(format!(
                            "deletedAt ({parsed}) exceeds allowed host clock skew (max {max_allowed})"
                        )));
                    }
                }
            }
            for (k, bytes) in encrypted_fields {
                if *k == "deletePayload" || *k == "deletedRecord" {
                    if let Ok(rec) = serde_json::from_slice::<RecoverableDeleteRecord>(bytes) {
                        if rec.deleted_at_unix_s > max_allowed {
                            return Err(BridgeError::InvalidFieldValue(format!(
                                "deletePayload deleted_at_unix_s ({}) exceeds allowed host clock skew (max {max_allowed})",
                                rec.deleted_at_unix_s
                            )));
                        }
                    }
                }
            }
        }
        let rec_key = (zone.as_str().to_owned(), record_name.to_owned());
        if let Some(exp) = expected_etag {
            let current_etag = self
                .encrypted_records
                .get(&rec_key)
                .and_then(|s| s.record.etag.as_deref());
            if current_etag != Some(exp) {
                return Err(BridgeError::CloudKit(format!(
                    "CloudKit etag conflict on '{record_name}': expected '{exp}', current '{current_etag:?}'"
                )));
            }
        }
        let rt = self.zones.get(zone.as_str()).ok_or_else(|| {
            BridgeError::CloudKit(format!("zone '{}' not provisioned", zone.as_str()))
        })?;
        let mut record = encrypt_zone_record(
            zone.as_str(),
            &self.owner_id,
            record_name,
            record_type,
            &rt.zone_ec_pub_x,
            encrypted_fields,
            unencrypted_strings,
        )?;
        self.change_seq = self.change_seq.saturating_add(1);
        let seq = self.change_seq;
        record.etag = Some(format!("ct-{seq}"));
        record.modified_by_device = Some(self.device_id.clone());

        let ctx = self.unwrap_zone(zone)?;
        let staged = decrypt_record_to_staging_row(zone, &record, &ctx)?;

        if !self.encrypted_records.contains_key(&rec_key) {
            while self.encrypted_records.len() >= MAX_CLOUDKIT_RECORDS {
                if let Some(oldest) = self.record_order.pop_front() {
                    self.encrypted_records.remove(&oldest);
                } else {
                    break;
                }
            }
            self.record_order.push_back(rec_key.clone());
        }
        self.encrypted_records.insert(
            rec_key.clone(),
            StoredRecord {
                modified_seq: seq,
                record,
            },
        );
        // If this record name previously had a tombstone in this zone, clear it
        // AND remove stale entries from `tombstone_order`.
        if let Some(zmap) = self.deleted_tombstones.get_mut(zone.as_str()) {
            if zmap.remove(record_name).is_some() {
                self.tombstone_order.retain(|k| k != &rec_key);
            }
        }
        Ok(staged)
    }

    fn total_tombstones(&self) -> usize {
        self.deleted_tombstones.values().map(BTreeMap::len).sum()
    }

    /// Record a CloudKit `RecordDelete` (building a validated `ckdp::RequestOperation`
    /// and removing/tombstoning the local encrypted record without duplicates or
    /// order-queue leaks).
    pub fn delete_record(
        &mut self,
        zone: MiCZone,
        record_name: &str,
    ) -> BridgeResult<ckdp::RequestOperation> {
        let op = build_record_delete_operation(zone, &self.owner_id, record_name)?;
        let zone_str = zone.as_str().to_owned();
        let rec_name = record_name.to_owned();
        let rec_key = (zone_str.clone(), rec_name.clone());
        if self.encrypted_records.remove(&rec_key).is_some() {
            self.record_order.retain(|k| k != &rec_key);
        }

        self.change_seq = self.change_seq.saturating_add(1);
        let seq = self.change_seq;
        let already_tombstoned = self
            .deleted_tombstones
            .get(&zone_str)
            .is_some_and(|m| m.contains_key(&rec_name));
        if !already_tombstoned {
            while self.total_tombstones() >= MAX_CLOUDKIT_TOMBSTONES {
                if let Some((old_zone, old_rec)) = self.tombstone_order.pop_front() {
                    if let Some(m) = self.deleted_tombstones.get_mut(&old_zone) {
                        m.remove(&old_rec);
                    }
                } else {
                    break;
                }
            }
            self.tombstone_order.push_back(rec_key);
        }
        self.deleted_tombstones
            .entry(zone_str)
            .or_default()
            .insert(rec_name, seq);
        Ok(op)
    }

    /// Stage a 30-day Recently Deleted record in `recoverableMessageDeleteZone`
    /// encrypted under PCS (chat GUID and message GUIDs stay strictly inside PCS
    /// encrypted `deletePayload`, never leaked in `unencrypted_strings`).
    ///
    /// Rejects future `deleted_at_unix_s` beyond `host_now + 300s` skew so callers
    /// cannot supply `u64::MAX` to defeat 30-day expiry.
    pub fn save_recoverable_delete(
        &mut self,
        chat_id: &str,
        message_guids: Vec<String>,
        deleted_at_unix_s: u64,
    ) -> BridgeResult<(RecoverableDeleteRecord, RemoteRecordStagingRow)> {
        if chat_id.trim().is_empty() && message_guids.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "recoverable delete requires chat_id or message_guids".into(),
            ));
        }
        let now_s = system_now_unix_s();
        let effective_deleted_at = if deleted_at_unix_s == 0 {
            now_s
        } else {
            let max_allowed = now_s.saturating_add(MAX_FUTURE_DELETE_SKEW_SECS);
            if deleted_at_unix_s > max_allowed {
                return Err(BridgeError::InvalidFieldValue(format!(
                    "deleted_at_unix_s ({deleted_at_unix_s}) exceeds allowed host clock skew (max {max_allowed})"
                )));
            }
            deleted_at_unix_s
        };
        let rec =
            RecoverableDeleteRecord::new(chat_id.to_owned(), message_guids, effective_deleted_at);
        let payload_json = serde_json::to_vec(&rec)
            .map_err(|e| BridgeError::CloudKit(format!("serialize recoverable delete: {e}")))?;
        let del_str = rec.deleted_at_unix_s.to_string();
        let exp_str = rec.expires_at_unix_s.to_string();
        let staged = self.save_encrypted_record(
            MiCZone::RecoverableMessageDelete,
            &rec.record_name,
            "RecoverableMessageDeleteRecord",
            &[("deletePayload", payload_json.as_slice())],
            &[
                ("guid", &rec.record_name),
                ("deletedAt", &del_str),
                ("expiresAt", &exp_str),
            ],
        )?;
        Ok((rec, staged))
    }

    /// Verify 30-day retention window for a `recoverableMessageDeleteZone` record
    /// enforcing the host wall-clock floor (`effective_now = max(caller_now, system_now)`)
    /// so an untrusted IPC caller cannot bypass 30-day expiry with `now_unix_s: 0`.
    pub fn recover_deleted_record_enforcing_clock(
        &mut self,
        record_name: &str,
        caller_now_unix_s: u64,
    ) -> BridgeResult<RecoverableDeleteRecord> {
        let effective_now = caller_now_unix_s.max(system_now_unix_s());
        self.recover_deleted_record(record_name, effective_now)
    }

    /// Verify 30-day retention window at an explicit timestamp `now_unix_s`
    /// and recover the record (decrypting via PCS and issuing a tombstone delete).
    pub fn recover_deleted_record(
        &mut self,
        record_name: &str,
        now_unix_s: u64,
    ) -> BridgeResult<RecoverableDeleteRecord> {
        let key = (
            RECOVERABLE_MESSAGE_DELETE_ZONE.to_owned(),
            record_name.to_owned(),
        );
        let stored = self.encrypted_records.get(&key).ok_or_else(|| {
            BridgeError::CloudKit(format!(
                "recoverable delete record '{record_name}' not found"
            ))
        })?;
        let ctx = self.unwrap_zone(MiCZone::RecoverableMessageDelete)?;
        let dec = decrypt_record_fields_strict(
            &stored.record,
            &ctx.zone_name,
            &ctx.zone_keys,
            ctx.record_template.as_ref(),
        )?;
        let payload_bytes = dec
            .fields
            .iter()
            .find(|(k, _)| k == "deletePayload")
            .map(|(_, v)| v.as_slice())
            .ok_or_else(|| {
                BridgeError::CloudKit("recoverable delete record missing deletePayload".into())
            })?;
        let parsed: RecoverableDeleteRecord = serde_json::from_slice(payload_bytes)
            .map_err(|e| BridgeError::CloudKit(format!("parse recoverable delete: {e}")))?;
        let computed_expiry = parsed
            .deleted_at_unix_s
            .saturating_add(RECENTLY_DELETED_RETENTION_SECS);
        if now_unix_s > computed_expiry || !parsed.is_recoverable_at(now_unix_s) {
            return Err(BridgeError::Protocol(format!(
                "recently deleted record '{record_name}' expired past 30-day recovery window"
            )));
        }
        let _ = self.delete_record(MiCZone::RecoverableMessageDelete, record_name)?;
        Ok(parsed)
    }

    /// Save or update a Send Later record in `scheduledMessageZone` under PCS
    /// encryption (`chat_id` and `text` remain strictly inside PCS-encrypted
    /// `scheduledPayload`, never leaked in `unencrypted_strings`).
    pub fn save_scheduled_message(
        &mut self,
        record: &ScheduledMessageCloudRecord,
    ) -> BridgeResult<RemoteRecordStagingRow> {
        let payload_json = serde_json::to_vec(record)
            .map_err(|e| BridgeError::CloudKit(format!("serialize scheduled message: {e}")))?;
        let send_at_str = record.send_at_unix_s.to_string();
        self.save_encrypted_record(
            MiCZone::ScheduledMessage,
            &record.record_name,
            "ScheduledMessageRecord",
            &[("scheduledPayload", payload_json.as_slice())],
            &[
                ("guid", &record.message_guid),
                ("scheduledDate", &send_at_str),
                ("scheduleState", &record.schedule_state),
            ],
        )
    }

    /// Incrementally sync and PCS-decrypt records & tombstones in `zone` newer
    /// than `change_token_b64` (`seq:<N>`), merging BOTH modified records and
    /// tombstones into ONE unified `seq`-ordered stream bounded strictly to
    /// `staged_rows.len() + deleted_record_names.len() <= max_records` so
    /// interleaved tombstones can NEVER skip unreturned modified records.
    pub fn sync_zone_to_staging(
        &self,
        zone: MiCZone,
        change_token_b64: Option<&str>,
        max_records: usize,
    ) -> BridgeResult<ZoneStagingBatch> {
        enum ZoneEvent<'a> {
            Modified(&'a ckdp::Record),
            Tombstone(String),
        }

        let cursor_seq = parse_change_cursor(change_token_b64)?;
        if max_records == 0 {
            let next_token_b64 =
                Some(base64::engine::general_purpose::STANDARD.encode(format!("seq:{cursor_seq}")));
            return Ok(ZoneStagingBatch {
                zone_name: zone.as_str().to_owned(),
                staged_rows: Vec::new(),
                deleted_record_names: Vec::new(),
                next_token_b64,
            });
        }
        let cap = max_records;
        let ctx = self.unwrap_zone(zone)?;
        let zone_str = zone.as_str();

        let mut events: Vec<(u64, ZoneEvent<'_>)> = Vec::new();
        for ((z, _), stored) in &self.encrypted_records {
            if z == zone_str && stored.modified_seq > cursor_seq {
                events.push((stored.modified_seq, ZoneEvent::Modified(&stored.record)));
            }
        }
        if let Some(m) = self.deleted_tombstones.get(zone_str) {
            for (name, &seq) in m {
                if seq > cursor_seq {
                    events.push((seq, ZoneEvent::Tombstone(name.clone())));
                }
            }
        }
        events.sort_by_key(|(seq, _)| *seq);

        let mut highest_seq = cursor_seq;
        let mut staged_rows = Vec::new();
        let mut deleted_record_names = Vec::new();
        for (seq, ev) in events.into_iter().take(cap) {
            match ev {
                ZoneEvent::Modified(record) => {
                    staged_rows.push(decrypt_record_to_staging_row(zone, record, &ctx)?);
                }
                ZoneEvent::Tombstone(name) => {
                    deleted_record_names.push(name);
                }
            }
            highest_seq = seq;
        }

        let token_str = format!("seq:{highest_seq}");
        let next_token_b64 = Some(base64::engine::general_purpose::STANDARD.encode(token_str));
        Ok(ZoneStagingBatch {
            zone_name: zone_str.to_owned(),
            staged_rows,
            deleted_record_names,
            next_token_b64,
        })
    }

    /// Return the raw PCS-encrypted `ckdp::Record` for direct inspection or
    /// `CloudKitClient::save_record` upload.
    pub fn get_encrypted_record(&self, zone: MiCZone, record_name: &str) -> Option<&ckdp::Record> {
        self.encrypted_records
            .get(&(zone.as_str().to_owned(), record_name.to_owned()))
            .map(|s| &s.record)
    }
}
