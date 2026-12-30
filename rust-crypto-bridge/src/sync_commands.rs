//! macOS 27.2 Madrid cross-device sync commands, Send Later (`DelayedSending`),
//! Sticker Tapbacks (`amt = 2007` / `3007`), and Audio Saved receipt (`c = 104`).
//!
//! All inner payloads follow Apple's `bplist00` + optional zlib gzip-9 wire
//! conventions (`imsg::messages::write_bplist`, `gzip_compress`, `gzip_decompress`).
//! Cross-device sync helpers explicitly filter target lists to own-account sibling
//! devices so read/delete/unread sync frames never leak to third-party peers.

use crate::error::{BridgeError, BridgeResult};
use crate::protocol::{ServiceKind, StickerDescriptor};
use imsg::message_ops::{build_reaction, parse_reaction, AttachmentXml, Reaction, ReactionPayload};
use imsg::messages::{
    build_receipt_envelope, gzip_compress, gzip_decompress, parse_uuid_bytes, random_uuid,
    uuid_string, write_bplist, BValue, DeviceTarget, IMMessage, RECEIPT_PLAYED, RECEIPT_SAVED,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Madrid receipt command for Audio Message Played (`c = 103`).
pub const CMD_PLAYED_RECEIPT: u64 = RECEIPT_PLAYED as u64;
/// Madrid receipt command for Audio Message Saved (`c = 104`).
pub const CMD_AUDIO_SAVED_RECEIPT: u64 = RECEIPT_SAVED as u64;
/// Cross-device peer message synchronization (`c = 105`).
pub const CMD_SYNC_PEER_MESSAGE: u64 = 105;
/// Cross-device read state synchronization (`c = 111`).
pub const CMD_SYNC_READ_STATE: u64 = 111;
/// Cross-device message / chat delete synchronization (`c = 119`).
pub const CMD_SYNC_DELETE: u64 = 119;
/// Cross-device mark-unread synchronization (`c = 124`).
pub const CMD_SYNC_MARK_UNREAD: u64 = 124;
/// Cross-device chat state synchronization (unread/pin/mute/read-receipts, `c = 125`).
pub const CMD_SYNC_CHAT_STATE: u64 = 125;
/// Cross-device nickname & Contact Poster share sync (`c = 127`).
pub const CMD_SYNC_NICKNAME: u64 = 127;
/// Spam / junk message report (`c = 131`).
pub const CMD_REPORT_SPAM: u64 = 131;
/// Spam / junk classification acknowledgement & sibling sync (`c = 132`).
pub const CMD_REPORT_SPAM_ACK: u64 = 132;
/// Explicit APNs server-storage flush acknowledgement (`c = 160`).
pub const CMD_STORAGE_FLUSH_ACK: u64 = 160;

/// Tapback `amt` codes for Sticker Tapbacks (`amt = 2007` add / `3007` remove).
pub const AMT_STICKER_TAPBACK_ADD: u64 = 2007;
pub const AMT_STICKER_TAPBACK_REMOVE: u64 = 3007;
/// Free-positioned sticker attachment association type (`amt = 1000`).
pub const AMT_FREE_STICKER: u64 = 1000;

/// `DelayedSending` `st` value for Send Later scheduled messages.
pub const SCHEDULE_TYPE_SEND_LATER: u64 = 2;
/// Seconds between Unix epoch (1970-01-01) and Apple CoreData epoch (2001-01-01).
pub const APPLE_CORE_DATA_EPOCH_UNIX_S: u64 = 978_307_200;

fn decode_bplist_dict(bytes: &[u8], ctx: &str) -> BridgeResult<plist::Dictionary> {
    let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
        gzip_decompress(bytes)?
    } else {
        bytes.to_vec()
    };
    let val: plist::Value = plist::from_bytes(&raw)
        .map_err(|e| BridgeError::Protocol(format!("{ctx} bplist decode failed: {e}")))?;
    val.into_dictionary()
        .ok_or_else(|| BridgeError::Protocol(format!("{ctx}: bplist root is not a dictionary")))
}

fn dict_req_str(d: &plist::Dictionary, key: &str, ctx: &str) -> BridgeResult<String> {
    d.get(key)
        .and_then(plist::Value::as_string)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| BridgeError::Protocol(format!("{ctx}: missing required string '{key}'")))
}

fn dict_opt_str(d: &plist::Dictionary, key: &str) -> Option<String> {
    d.get(key)
        .and_then(plist::Value::as_string)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
}

fn dict_str_array(d: &plist::Dictionary, key: &str) -> Vec<String> {
    d.get(key)
        .and_then(plist::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn require_inner_cmd(d: &plist::Dictionary, allowed: &[u64], ctx: &str) -> BridgeResult<u64> {
    let cmd = d
        .get("c")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| BridgeError::Protocol(format!("{ctx}: missing inner command field 'c'")))?;
    if !allowed.contains(&cmd) {
        return Err(BridgeError::Protocol(format!(
            "{ctx}: unexpected inner command c={cmd} (expected {allowed:?})"
        )));
    }
    Ok(cmd)
}

fn normalize_service_wire(service: ServiceKind) -> &'static str {
    match service {
        ServiceKind::IMessage => "iMessage",
        ServiceKind::Sms => "SMS",
        ServiceKind::Rcs => "RCS",
    }
}

fn parse_service_wire(raw: &str) -> BridgeResult<ServiceKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "imessage" => Ok(ServiceKind::IMessage),
        "sms" | "mms" => Ok(ServiceKind::Sms),
        "rcs" => Ok(ServiceKind::Rcs),
        other => Err(BridgeError::InvalidFieldValue(format!(
            "unsupported wire service '{other}'"
        ))),
    }
}

/// Filter `targets` strictly down to sibling own-account devices (`self_handle`
/// or `self_aliases`), excluding `own_push_token`.
///
/// Cross-device sync commands (`c=105`, `c=111`, `c=119`, `c=124/125`) MUST ONLY
/// ever be fanned out to the caller's own devices.
pub fn filter_self_sync_targets<'a>(
    targets: &'a [DeviceTarget],
    self_handle: &str,
    self_aliases: &[String],
    own_push_token: &[u8],
) -> Vec<&'a DeviceTarget> {
    let primary = self_handle.trim();
    let is_self = |uri: &str| -> bool {
        let u = uri.trim();
        !u.is_empty()
            && (u.eq_ignore_ascii_case(primary)
                || self_aliases
                    .iter()
                    .any(|a| u.eq_ignore_ascii_case(a.trim())))
    };
    let rank = |t: &DeviceTarget| -> (u8, bool) {
        let cap = if t.tetra.is_some() {
            3
        } else if t.ngm.is_some() {
            2
        } else {
            1
        };
        let matches_primary = !primary.is_empty() && t.participant.trim().eq_ignore_ascii_case(primary);
        (cap, matches_primary)
    };
    let mut idx_by_token: std::collections::HashMap<&'a [u8], usize> =
        std::collections::HashMap::new();
    let mut out: Vec<&'a DeviceTarget> = Vec::new();
    for t in targets {
        if t.push_token.is_empty() || t.push_token.as_slice() == own_push_token {
            continue;
        }
        let owned = is_self(&t.participant) || t.linked_uris.iter().any(|u| is_self(u));
        if !owned {
            continue;
        }
        if let Some(&idx) = idx_by_token.get(t.push_token.as_slice()) {
            if rank(t) > rank(out[idx]) {
                out[idx] = t;
            }
        } else {
            let idx = out.len();
            idx_by_token.insert(t.push_token.as_slice(), idx);
            out.push(t);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// c = 103: Audio Message Played Receipt
// ---------------------------------------------------------------------------

/// Encode an unencrypted `c = 103` Audio Played receipt envelope via `imsg`'s
/// canonical `build_receipt_envelope`.
pub fn encode_played_receipt(
    guid: &str,
    self_handle: &str,
    self_token: &[u8],
    targets: &[DeviceTarget],
    msg_id: u64,
) -> BridgeResult<Option<Vec<u8>>> {
    let env = build_receipt_envelope(
        RECEIPT_PLAYED,
        guid,
        self_handle,
        self_token,
        targets,
        msg_id,
    )?;
    Ok(env)
}

// ---------------------------------------------------------------------------
// c = 104: Audio Message Saved Receipt
// ---------------------------------------------------------------------------

/// Decoded outer envelope of an Audio Saved receipt (`c = 104`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioSavedReceipt {
    pub guid: String,
    pub sender: String,
    pub msg_id: u64,
    pub target_count: usize,
}

/// Encode an unencrypted `c = 104` Audio Saved receipt envelope via `imsg`'s
/// canonical `build_receipt_envelope`.
pub fn encode_audio_saved_receipt(
    guid: &str,
    self_handle: &str,
    self_token: &[u8],
    targets: &[DeviceTarget],
    msg_id: u64,
) -> BridgeResult<Option<Vec<u8>>> {
    let env = build_receipt_envelope(
        RECEIPT_SAVED,
        guid,
        self_handle,
        self_token,
        targets,
        msg_id,
    )?;
    Ok(env)
}

/// Decode and validate a `c = 104` Audio Saved receipt outer bplist envelope.
pub fn decode_audio_saved_receipt(bytes: &[u8]) -> BridgeResult<AudioSavedReceipt> {
    let d = decode_bplist_dict(bytes, "c=104 audio saved receipt")?;
    let cmd = d
        .get("c")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| BridgeError::Protocol("c=104 missing command field 'c'".into()))?;
    if cmd != CMD_AUDIO_SAVED_RECEIPT {
        return Err(BridgeError::Protocol(format!(
            "expected c=104 audio saved receipt, got c={cmd}"
        )));
    }
    let guid = d
        .get("U")
        .and_then(plist::Value::as_data)
        .map(uuid_string)
        .or_else(|| dict_opt_str(&d, "U"))
        .ok_or_else(|| BridgeError::Protocol("c=104 missing UUID 'U'".into()))?;
    let sender = dict_req_str(&d, "sP", "c=104")?;
    let msg_id = d
        .get("i")
        .and_then(plist::Value::as_unsigned_integer)
        .unwrap_or(0);
    let target_count = d
        .get("dtl")
        .and_then(plist::Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    Ok(AudioSavedReceipt {
        guid,
        sender,
        msg_id,
        target_count,
    })
}

// ---------------------------------------------------------------------------
// c = 105: Cross-Device Peer Message Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSyncPayload {
    pub guid: String,
    pub chat_id: String,
    pub sender: String,
    pub participants: Vec<String>,
    pub text: String,
    pub service: ServiceKind,
    pub is_outbound: bool,
    pub timestamp_ns: u64,
    pub group_id: Option<String>,
}

pub fn encode_peer_sync(p: &PeerSyncPayload) -> BridgeResult<Vec<u8>> {
    if p.guid.trim().is_empty() || p.chat_id.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=105 peer sync requires non-empty guid and chat_id".into(),
        ));
    }
    let mut entries = vec![
        ("c".into(), BValue::UInt(CMD_SYNC_PEER_MESSAGE)),
        ("cid".into(), BValue::str(&p.chat_id)),
        (
            "d".into(),
            BValue::str(if p.is_outbound { "outbound" } else { "inbound" }),
        ),
        ("g".into(), BValue::str(&p.guid)),
        (
            "p".into(),
            BValue::Array(p.participants.iter().map(|s| BValue::str(s)).collect()),
        ),
        ("s".into(), BValue::str(&p.sender)),
        ("srv".into(), BValue::str(normalize_service_wire(p.service))),
        ("t".into(), BValue::str(&p.text)),
        ("ts".into(), BValue::UInt(p.timestamp_ns)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(gid) = p.group_id.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("gid".into(), BValue::str(gid)));
    }
    Ok(gzip_compress(&write_bplist(&BValue::Dict(entries)))?)
}

pub fn decode_peer_sync(bytes: &[u8]) -> BridgeResult<PeerSyncPayload> {
    let d = decode_bplist_dict(bytes, "c=105 peer sync")?;
    require_inner_cmd(&d, &[CMD_SYNC_PEER_MESSAGE], "c=105 peer sync")?;
    let service =
        parse_service_wire(&dict_opt_str(&d, "srv").unwrap_or_else(|| "iMessage".into()))?;
    let dir = dict_opt_str(&d, "d").unwrap_or_else(|| "outbound".into());
    Ok(PeerSyncPayload {
        guid: dict_req_str(&d, "g", "c=105")?,
        chat_id: dict_req_str(&d, "cid", "c=105")?,
        sender: dict_req_str(&d, "s", "c=105")?,
        participants: dict_str_array(&d, "p"),
        text: d
            .get("t")
            .and_then(plist::Value::as_string)
            .unwrap_or_default()
            .to_owned(),
        service,
        is_outbound: !dir.eq_ignore_ascii_case("inbound"),
        timestamp_ns: d
            .get("ts")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0),
        group_id: dict_opt_str(&d, "gid"),
    })
}

// ---------------------------------------------------------------------------
// c = 111: Cross-Device Read State Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSyncPayload {
    pub chat_id: String,
    pub last_read_guid: String,
    pub participants: Vec<String>,
    pub timestamp_ns: u64,
}

pub fn encode_read_sync(p: &ReadSyncPayload) -> BridgeResult<Vec<u8>> {
    if p.chat_id.trim().is_empty() || p.last_read_guid.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=111 read sync requires non-empty chat_id and last_read_guid".into(),
        ));
    }
    let raw = write_bplist(&BValue::Dict(vec![
        ("c".into(), BValue::UInt(CMD_SYNC_READ_STATE)),
        ("cid".into(), BValue::str(&p.chat_id)),
        ("g".into(), BValue::str(&p.last_read_guid)),
        (
            "p".into(),
            BValue::Array(p.participants.iter().map(|s| BValue::str(s)).collect()),
        ),
        ("ts".into(), BValue::UInt(p.timestamp_ns)),
        ("v".into(), BValue::str("1")),
    ]));
    Ok(gzip_compress(&raw)?)
}

pub fn decode_read_sync(bytes: &[u8]) -> BridgeResult<ReadSyncPayload> {
    let d = decode_bplist_dict(bytes, "c=111 read sync")?;
    require_inner_cmd(&d, &[CMD_SYNC_READ_STATE], "c=111 read sync")?;
    Ok(ReadSyncPayload {
        chat_id: dict_req_str(&d, "cid", "c=111")?,
        last_read_guid: dict_req_str(&d, "g", "c=111")?,
        participants: dict_str_array(&d, "p"),
        timestamp_ns: d
            .get("ts")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0),
    })
}

// ---------------------------------------------------------------------------
// c = 119: Cross-Device Delete Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSyncPayload {
    pub sync_guid: String,
    pub chat_id: String,
    pub message_guids: Vec<String>,
    /// `true` = move to 30-day Recently Deleted (`recoverableMessageDeleteZone`);
    /// `false` = permanent purge.
    pub recoverable: bool,
    pub deleted_at_unix_s: u64,
}

pub fn encode_delete_sync(p: &DeleteSyncPayload) -> BridgeResult<Vec<u8>> {
    if p.chat_id.trim().is_empty() && p.message_guids.is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=119 delete sync requires chat_id or message_guids".into(),
        ));
    }
    let sync_guid = if p.sync_guid.trim().is_empty() {
        random_uuid().1
    } else {
        p.sync_guid.clone()
    };
    let raw = write_bplist(&BValue::Dict(vec![
        ("c".into(), BValue::UInt(CMD_SYNC_DELETE)),
        ("cid".into(), BValue::str(&p.chat_id)),
        ("da".into(), BValue::UInt(p.deleted_at_unix_s)),
        ("g".into(), BValue::str(&sync_guid)),
        (
            "guids".into(),
            BValue::Array(p.message_guids.iter().map(|g| BValue::str(g)).collect()),
        ),
        ("rec".into(), BValue::Bool(p.recoverable)),
        ("v".into(), BValue::str("1")),
    ]));
    Ok(gzip_compress(&raw)?)
}

pub fn decode_delete_sync(bytes: &[u8]) -> BridgeResult<DeleteSyncPayload> {
    let d = decode_bplist_dict(bytes, "c=119 delete sync")?;
    require_inner_cmd(&d, &[CMD_SYNC_DELETE], "c=119 delete sync")?;
    let chat_id = d
        .get("cid")
        .and_then(plist::Value::as_string)
        .unwrap_or_default()
        .to_owned();
    let message_guids = dict_str_array(&d, "guids");
    if chat_id.is_empty() && message_guids.is_empty() {
        return Err(BridgeError::Protocol(
            "c=119 delete sync has neither cid nor guids".into(),
        ));
    }
    Ok(DeleteSyncPayload {
        sync_guid: dict_opt_str(&d, "g").unwrap_or_else(|| random_uuid().1),
        chat_id,
        message_guids,
        recoverable: d
            .get("rec")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(true),
        deleted_at_unix_s: d
            .get("da")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0),
    })
}

// ---------------------------------------------------------------------------
// c = 124 / c = 125: Mark-Unread & Chat-State Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkUnreadSyncPayload {
    pub chat_id: String,
    pub guid: Option<String>,
    pub unread: bool,
    pub muted: Option<bool>,
    pub pinned: Option<bool>,
    pub pin_order: Option<u64>,
    pub read_receipts: Option<bool>,
    pub timestamp_ns: u64,
}

impl MarkUnreadSyncPayload {
    /// Returns `c = 125` when chat-level state fields (`muted`, `pinned`,
    /// `read_receipts`) are carried, otherwise `c = 124` (pure mark-unread).
    pub fn command_id(&self) -> u64 {
        if self.muted.is_some() || self.pinned.is_some() || self.read_receipts.is_some() {
            CMD_SYNC_CHAT_STATE
        } else {
            CMD_SYNC_MARK_UNREAD
        }
    }
}

pub fn encode_mark_unread_sync(p: &MarkUnreadSyncPayload) -> BridgeResult<(u64, Vec<u8>)> {
    if p.chat_id.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=124/125 mark-unread sync requires non-empty chat_id".into(),
        ));
    }
    let cmd = p.command_id();
    let mut entries = vec![
        ("c".into(), BValue::UInt(cmd)),
        ("cid".into(), BValue::str(&p.chat_id)),
        ("ts".into(), BValue::UInt(p.timestamp_ns)),
        ("u".into(), BValue::Bool(p.unread)),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(g) = p.guid.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("g".into(), BValue::str(g)));
    }
    if let Some(m) = p.muted {
        entries.push(("muted".into(), BValue::Bool(m)));
    }
    if let Some(pin) = p.pinned {
        entries.push(("pinned".into(), BValue::Bool(pin)));
    }
    if let Some(ord) = p.pin_order {
        entries.push(("pinOrder".into(), BValue::UInt(ord)));
    }
    if let Some(rr) = p.read_receipts {
        entries.push(("rr".into(), BValue::Bool(rr)));
    }
    Ok((cmd, gzip_compress(&write_bplist(&BValue::Dict(entries)))?))
}

pub fn decode_mark_unread_sync(bytes: &[u8]) -> BridgeResult<MarkUnreadSyncPayload> {
    decode_mark_unread_sync_allowed(bytes, &[CMD_SYNC_MARK_UNREAD, CMD_SYNC_CHAT_STATE])
}

pub fn decode_mark_unread_sync_exact(
    bytes: &[u8],
    expected_cmd: u64,
) -> BridgeResult<MarkUnreadSyncPayload> {
    decode_mark_unread_sync_allowed(bytes, &[expected_cmd])
}

fn decode_mark_unread_sync_allowed(
    bytes: &[u8],
    allowed: &[u64],
) -> BridgeResult<MarkUnreadSyncPayload> {
    let d = decode_bplist_dict(bytes, "c=124/125 mark-unread sync")?;
    require_inner_cmd(&d, allowed, "c=124/125 mark-unread sync")?;
    let unread = d
        .get("u")
        .and_then(plist::Value::as_boolean)
        .ok_or_else(|| BridgeError::Protocol("c=124/125 missing boolean 'u'".into()))?;
    Ok(MarkUnreadSyncPayload {
        chat_id: dict_req_str(&d, "cid", "c=124/125")?,
        guid: dict_opt_str(&d, "g"),
        unread,
        muted: d.get("muted").and_then(plist::Value::as_boolean),
        pinned: d.get("pinned").and_then(plist::Value::as_boolean),
        pin_order: d
            .get("pinOrder")
            .and_then(plist::Value::as_unsigned_integer),
        read_receipts: d.get("rr").and_then(plist::Value::as_boolean),
        timestamp_ns: d
            .get("ts")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0),
    })
}

// ---------------------------------------------------------------------------
// c = 127: Nickname & Contact Poster Share Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NicknameSyncAction {
    #[serde(rename = "share")]
    Share,
    #[serde(rename = "update")]
    Update,
    #[serde(rename = "revoke")]
    Revoke,
}

impl NicknameSyncAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Share => "share",
            Self::Update => "update",
            Self::Revoke => "revoke",
        }
    }

    pub fn parse(raw: &str) -> BridgeResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "share" => Ok(Self::Share),
            "update" => Ok(Self::Update),
            "revoke" => Ok(Self::Revoke),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid nickname sync action '{other}'"
            ))),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct NicknameSyncPayload {
    pub nickname_record_id: String,
    pub action: NicknameSyncAction,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub audience_handles: Vec<String>,
    pub poster_sha256_hex: Option<String>,
    /// Optional truncated CloudKit nickname decryption key (`nk`). Zeroized on drop
    /// and never emitted in `Debug` or JSON summaries.
    pub record_key_bytes: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for NicknameSyncPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NicknameSyncPayload")
            .field("nickname_record_id", &self.nickname_record_id)
            .field("action", &self.action)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("audience_count", &self.audience_handles.len())
            .field("has_record_key", &self.record_key_bytes.is_some())
            .finish()
    }
}

pub fn encode_nickname_sync(p: &NicknameSyncPayload) -> BridgeResult<Vec<u8>> {
    if p.nickname_record_id.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=127 nickname sync requires non-empty nickname_record_id".into(),
        ));
    }
    let mut entries = vec![
        ("act".into(), BValue::str(p.action.as_str())),
        ("c".into(), BValue::UInt(CMD_SYNC_NICKNAME)),
        ("nr".into(), BValue::str(&p.nickname_record_id)),
        (
            "p".into(),
            BValue::Array(p.audience_handles.iter().map(|h| BValue::str(h)).collect()),
        ),
        ("v".into(), BValue::str("1")),
    ];
    if let Some(fnm) = p.first_name.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("fn".into(), BValue::str(fnm)));
    }
    if let Some(lnm) = p.last_name.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("ln".into(), BValue::str(lnm)));
    }
    if let Some(digest) = p.poster_sha256_hex.as_deref().filter(|s| !s.is_empty()) {
        entries.push(("pd".into(), BValue::str(digest)));
    }
    if let Some(nk) = &p.record_key_bytes {
        entries.push(("nk".into(), BValue::data(nk.as_slice())));
    }
    let raw_bplist = Zeroizing::new(write_bplist(&BValue::Dict(entries)));
    Ok(gzip_compress(&raw_bplist)?)
}

pub fn decode_nickname_sync(bytes: &[u8]) -> BridgeResult<NicknameSyncPayload> {
    let mut d = decode_bplist_dict(bytes, "c=127 nickname sync")?;
    require_inner_cmd(&d, &[CMD_SYNC_NICKNAME], "c=127 nickname sync")?;
    let action =
        NicknameSyncAction::parse(&dict_opt_str(&d, "act").unwrap_or_else(|| "share".into()))?;
    let record_key_bytes = match d.remove("nk") {
        Some(plist::Value::Data(bytes)) if !bytes.is_empty() => Some(Zeroizing::new(bytes)),
        _ => None,
    };
    Ok(NicknameSyncPayload {
        nickname_record_id: dict_req_str(&d, "nr", "c=127")?,
        action,
        first_name: dict_opt_str(&d, "fn"),
        last_name: dict_opt_str(&d, "ln"),
        audience_handles: dict_str_array(&d, "p"),
        poster_sha256_hex: dict_opt_str(&d, "pd"),
        record_key_bytes,
    })
}

// ---------------------------------------------------------------------------
// c = 131 / c = 132: Spam / Junk Reporting & Sync Acknowledgement
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpamReportReason {
    #[serde(rename = "junk")]
    Junk,
    #[serde(rename = "phishing")]
    Phishing,
    #[serde(rename = "impersonation")]
    Impersonation,
    #[serde(rename = "other")]
    Other,
}

impl SpamReportReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Junk => "junk",
            Self::Phishing => "phishing",
            Self::Impersonation => "impersonation",
            Self::Other => "other",
        }
    }

    pub fn parse(raw: &str) -> BridgeResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "junk" | "spam" => Ok(Self::Junk),
            "phishing" => Ok(Self::Phishing),
            "impersonation" => Ok(Self::Impersonation),
            "other" => Ok(Self::Other),
            other => Err(BridgeError::InvalidFieldValue(format!(
                "invalid spam report reason '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamReportPayload {
    pub report_guid: String,
    pub chat_id: String,
    pub message_guid: String,
    pub reported_sender: String,
    pub reason: SpamReportReason,
    pub block_sender: bool,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpamReportAckPayload {
    pub report_guid: String,
    pub message_guid: String,
    pub accepted: bool,
    pub status_code: i64,
}

pub fn encode_spam_report(p: &SpamReportPayload) -> BridgeResult<Vec<u8>> {
    if p.message_guid.trim().is_empty() || p.reported_sender.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=131 spam report requires message_guid and reported_sender".into(),
        ));
    }
    let report_guid = if p.report_guid.trim().is_empty() {
        random_uuid().1
    } else {
        p.report_guid.clone()
    };
    let raw = write_bplist(&BValue::Dict(vec![
        ("blk".into(), BValue::Bool(p.block_sender)),
        ("c".into(), BValue::UInt(CMD_REPORT_SPAM)),
        ("cid".into(), BValue::str(&p.chat_id)),
        ("g".into(), BValue::str(&p.message_guid)),
        ("rg".into(), BValue::str(&report_guid)),
        ("rsn".into(), BValue::str(p.reason.as_str())),
        ("sP".into(), BValue::str(&p.reported_sender)),
        ("ts".into(), BValue::UInt(p.timestamp_ns)),
        ("v".into(), BValue::str("1")),
    ]));
    Ok(gzip_compress(&raw)?)
}

pub fn decode_spam_report(bytes: &[u8]) -> BridgeResult<SpamReportPayload> {
    let d = decode_bplist_dict(bytes, "c=131 spam report")?;
    require_inner_cmd(&d, &[CMD_REPORT_SPAM], "c=131 spam report")?;
    let reason =
        SpamReportReason::parse(&dict_opt_str(&d, "rsn").unwrap_or_else(|| "junk".into()))?;
    Ok(SpamReportPayload {
        report_guid: dict_opt_str(&d, "rg").unwrap_or_else(|| random_uuid().1),
        chat_id: d
            .get("cid")
            .and_then(plist::Value::as_string)
            .unwrap_or_default()
            .to_owned(),
        message_guid: dict_req_str(&d, "g", "c=131")?,
        reported_sender: dict_req_str(&d, "sP", "c=131")?,
        reason,
        block_sender: d
            .get("blk")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(true),
        timestamp_ns: d
            .get("ts")
            .and_then(plist::Value::as_unsigned_integer)
            .unwrap_or(0),
    })
}

pub fn encode_spam_report_ack(p: &SpamReportAckPayload) -> BridgeResult<Vec<u8>> {
    if p.report_guid.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "c=132 spam report ack requires report_guid".into(),
        ));
    }
    let raw = write_bplist(&BValue::Dict(vec![
        ("acc".into(), BValue::Bool(p.accepted)),
        ("c".into(), BValue::UInt(CMD_REPORT_SPAM_ACK)),
        ("g".into(), BValue::str(&p.message_guid)),
        ("rg".into(), BValue::str(&p.report_guid)),
        ("s".into(), BValue::Int(p.status_code)),
        ("v".into(), BValue::str("1")),
    ]));
    Ok(gzip_compress(&raw)?)
}

pub fn decode_spam_report_ack(bytes: &[u8]) -> BridgeResult<SpamReportAckPayload> {
    let d = decode_bplist_dict(bytes, "c=132 spam report ack")?;
    require_inner_cmd(&d, &[CMD_REPORT_SPAM_ACK], "c=132 spam report ack")?;
    Ok(SpamReportAckPayload {
        report_guid: dict_req_str(&d, "rg", "c=132")?,
        message_guid: dict_opt_str(&d, "g").unwrap_or_default(),
        accepted: d
            .get("acc")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(false),
        status_code: d
            .get("s")
            .and_then(plist::Value::as_signed_integer)
            .unwrap_or(0),
    })
}

// ---------------------------------------------------------------------------
// c = 160: Explicit APNs Server-Storage Flush Acknowledgement
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFlushAck {
    pub uuid: String,
    pub msg_id: u64,
    pub committed_count: u64,
}

/// Encode an explicit `c = 160` server-storage flush ack matching `Messenger::send_cache_flush`.
/// Blood's `enclave-imagent` invokes this strictly AFTER durable SQLite WAL commit.
pub fn encode_storage_flush_ack(
    uuid_str: Option<&str>,
    msg_id: u64,
    committed_count: u64,
) -> BridgeResult<(StorageFlushAck, Vec<u8>)> {
    let (uuid_bytes, resolved_uuid) = match uuid_str.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => (parse_uuid_bytes(s)?, s.to_ascii_uppercase()),
        None => random_uuid(),
    };
    let mut entries = vec![
        ("U".into(), BValue::data(&uuid_bytes)),
        ("c".into(), BValue::UInt(CMD_STORAGE_FLUSH_ACK)),
        ("i".into(), BValue::UInt(msg_id)),
        ("ua".into(), BValue::str(&imsg::ids::device_ua())),
        ("v".into(), BValue::UInt(8)),
    ];
    if committed_count > 0 {
        entries.push(("sc".into(), BValue::UInt(committed_count)));
    }
    let bytes = write_bplist(&BValue::Dict(entries));
    Ok((
        StorageFlushAck {
            uuid: resolved_uuid,
            msg_id,
            committed_count,
        },
        bytes,
    ))
}

pub fn decode_storage_flush_ack(bytes: &[u8]) -> BridgeResult<StorageFlushAck> {
    let d = decode_bplist_dict(bytes, "c=160 storage flush ack")?;
    let cmd = d
        .get("c")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| BridgeError::Protocol("c=160 missing command field 'c'".into()))?;
    if cmd != CMD_STORAGE_FLUSH_ACK {
        return Err(BridgeError::Protocol(format!(
            "expected c=160 storage flush ack, got c={cmd}"
        )));
    }
    let uuid = d
        .get("U")
        .and_then(plist::Value::as_data)
        .map(uuid_string)
        .or_else(|| dict_opt_str(&d, "U"))
        .ok_or_else(|| BridgeError::Protocol("c=160 missing UUID 'U'".into()))?;
    let msg_id = d
        .get("i")
        .and_then(plist::Value::as_unsigned_integer)
        .unwrap_or(0);
    let committed_count = d
        .get("sc")
        .and_then(plist::Value::as_unsigned_integer)
        .unwrap_or(0);
    Ok(StorageFlushAck {
        uuid,
        msg_id,
        committed_count,
    })
}

// ---------------------------------------------------------------------------
// Send Later (`DelayedSending`: st/sd envelope metadata + cancel/reschedule)
// ---------------------------------------------------------------------------

/// Convert Unix epoch seconds to Apple CoreData epoch `f64` seconds (since 2001-01-01).
pub fn unix_secs_to_apple_date(unix_s: u64) -> BridgeResult<f64> {
    if unix_s < APPLE_CORE_DATA_EPOCH_UNIX_S {
        return Err(BridgeError::InvalidFieldValue(format!(
            "scheduled send timestamp {unix_s} predates Apple CoreData epoch ({APPLE_CORE_DATA_EPOCH_UNIX_S})"
        )));
    }
    Ok((unix_s - APPLE_CORE_DATA_EPOCH_UNIX_S) as f64)
}

/// Decoded `DelayedSending` scheduled-send metadata extracted from an inner `c = 100` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendLaterEnvelopeMeta {
    pub guid: String,
    pub schedule_type: u64,
    pub send_at_unix_s: u64,
    pub text: String,
    pub participants: Vec<String>,
    pub group_id: String,
}

/// Build an inner `c = 100` `IMMessage` payload carrying `DelayedSending` (`st = 2`, `sd = Date`).
pub fn build_send_later_immessage(
    guid: Option<&str>,
    text: &str,
    participants: Vec<String>,
    sender: String,
    group_id: String,
    send_at_unix_s: u64,
) -> BridgeResult<(IMMessage, Vec<u8>)> {
    let apple_secs = unix_secs_to_apple_date(send_at_unix_s)?;
    let mut msg = IMMessage::new_text(text, participants, sender);
    if let Some(g) = guid.map(str::trim).filter(|s| !s.is_empty()) {
        msg.id = g.to_owned();
    }
    if !group_id.trim().is_empty() {
        msg.group_id = group_id;
    }
    msg.schedule_type = Some(SCHEDULE_TYPE_SEND_LATER);
    msg.scheduled_date_bits = Some(apple_secs.to_bits());
    let wire = msg.to_inner_payload()?;
    Ok((msg, wire))
}

fn parse_send_later_sd_value(sd_val: &plist::Value, ctx: &str) -> BridgeResult<u64> {
    // Upper safe bound on Apple CoreData seconds (exact in IEEE-754 f64, ~year 10000).
    const MAX_COREDATA_SECS_F64: f64 = 300_000_000_000.0;
    const MAX_COREDATA_SECS_U64: u64 = 300_000_000_000;

    if let Some(dt) = sd_val.as_date() {
        let sys: std::time::SystemTime = dt.into();
        Ok(sys
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| BridgeError::InvalidFieldValue(format!("{ctx} 'sd' predates Unix epoch")))?
            .as_secs())
    } else if let Some(f) = sd_val.as_real() {
        if !f.is_finite() || !(0.0..=MAX_COREDATA_SECS_F64).contains(&f) {
            return Err(BridgeError::InvalidFieldValue(format!(
                "{ctx} 'sd' float timestamp is invalid or out of range"
            )));
        }
        Ok((f.trunc() as u64).saturating_add(APPLE_CORE_DATA_EPOCH_UNIX_S))
    } else if let Some(n) = sd_val.as_unsigned_integer() {
        if n > MAX_COREDATA_SECS_U64 {
            return Err(BridgeError::InvalidFieldValue(format!(
                "{ctx} 'sd' integer timestamp is out of range"
            )));
        }
        Ok(n.saturating_add(APPLE_CORE_DATA_EPOCH_UNIX_S))
    } else {
        Err(BridgeError::InvalidFieldValue(format!(
            "{ctx} 'sd' must be a plist Date, finite real, or u64"
        )))
    }
}

/// Decode `DelayedSending` (`st`, `sd`) fields from an inner `c = 100` payload.
pub fn parse_send_later_inner_payload(
    bytes: &[u8],
    fallback_guid: &str,
    sender: &str,
) -> BridgeResult<SendLaterEnvelopeMeta> {
    let d = decode_bplist_dict(bytes, "send_later inner payload")?;
    let msg = IMMessage::from_inner_dict(&d, fallback_guid, sender)?;
    let schedule_type = d
        .get("st")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| BridgeError::Protocol("send_later payload missing 'st'".into()))?;
    let sd_val = d
        .get("sd")
        .ok_or_else(|| BridgeError::Protocol("send_later payload missing 'sd'".into()))?;
    let send_at_unix_s = parse_send_later_sd_value(sd_val, "send_later")?;
    Ok(SendLaterEnvelopeMeta {
        guid: msg.id,
        schedule_type,
        send_at_unix_s,
        text: msg.text,
        participants: msg.participants,
        group_id: msg.group_id,
    })
}

/// Control operation for managing an already-scheduled Send Later message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendLaterControlOp {
    Cancel {
        target_guid: String,
    },
    Reschedule {
        target_guid: String,
        new_send_at_unix_s: u64,
    },
    SendNow {
        target_guid: String,
    },
}

pub fn encode_send_later_control(op: &SendLaterControlOp) -> BridgeResult<Vec<u8>> {
    let entries = match op {
        SendLaterControlOp::Cancel { target_guid } => {
            if target_guid.trim().is_empty() {
                return Err(BridgeError::InvalidFieldValue(
                    "cancel_send_later requires target_guid".into(),
                ));
            }
            vec![
                ("emg".into(), BValue::str(target_guid)),
                ("scOp".into(), BValue::str("cancel")),
                ("st".into(), BValue::UInt(SCHEDULE_TYPE_SEND_LATER)),
                ("v".into(), BValue::str("1")),
            ]
        }
        SendLaterControlOp::Reschedule {
            target_guid,
            new_send_at_unix_s,
        } => {
            if target_guid.trim().is_empty() {
                return Err(BridgeError::InvalidFieldValue(
                    "reschedule_send_later requires target_guid".into(),
                ));
            }
            let apple_secs = unix_secs_to_apple_date(*new_send_at_unix_s)?;
            vec![
                ("emg".into(), BValue::str(target_guid)),
                ("scOp".into(), BValue::str("reschedule")),
                ("sd".into(), BValue::Date(apple_secs)),
                ("st".into(), BValue::UInt(SCHEDULE_TYPE_SEND_LATER)),
                ("v".into(), BValue::str("1")),
            ]
        }
        SendLaterControlOp::SendNow { target_guid } => {
            if target_guid.trim().is_empty() {
                return Err(BridgeError::InvalidFieldValue(
                    "send_now requires target_guid".into(),
                ));
            }
            vec![
                ("emg".into(), BValue::str(target_guid)),
                ("scOp".into(), BValue::str("send_now")),
                ("st".into(), BValue::UInt(0)),
                ("v".into(), BValue::str("1")),
            ]
        }
    };
    Ok(gzip_compress(&write_bplist(&BValue::Dict(entries)))?)
}

pub fn decode_send_later_control(bytes: &[u8]) -> BridgeResult<SendLaterControlOp> {
    let d = decode_bplist_dict(bytes, "send_later control op")?;
    let version = dict_req_str(&d, "v", "send_later control")?;
    if version != "1" {
        return Err(BridgeError::Protocol(format!(
            "send_later control unsupported version '{version}'"
        )));
    }
    let st = d
        .get("st")
        .and_then(plist::Value::as_unsigned_integer)
        .ok_or_else(|| BridgeError::Protocol("send_later control missing 'st'".into()))?;
    let target_guid = dict_req_str(&d, "emg", "send_later control")?;
    let op = dict_req_str(&d, "scOp", "send_later control")?;
    match op.as_str() {
        "cancel" => {
            if st != SCHEDULE_TYPE_SEND_LATER {
                return Err(BridgeError::Protocol(format!(
                    "cancel op expected st={SCHEDULE_TYPE_SEND_LATER}, got {st}"
                )));
            }
            Ok(SendLaterControlOp::Cancel { target_guid })
        }
        "send_now" => {
            if st != 0 {
                return Err(BridgeError::Protocol(format!(
                    "send_now op expected st=0, got {st}"
                )));
            }
            Ok(SendLaterControlOp::SendNow { target_guid })
        }
        "reschedule" => {
            if st != SCHEDULE_TYPE_SEND_LATER {
                return Err(BridgeError::Protocol(format!(
                    "reschedule op expected st={SCHEDULE_TYPE_SEND_LATER}, got {st}"
                )));
            }
            let sd_val = d
                .get("sd")
                .ok_or_else(|| BridgeError::Protocol("reschedule op missing 'sd'".into()))?;
            let unix_s = parse_send_later_sd_value(sd_val, "reschedule")?;
            Ok(SendLaterControlOp::Reschedule {
                target_guid,
                new_send_at_unix_s: unix_s,
            })
        }
        other => Err(BridgeError::Protocol(format!(
            "unsupported send_later control op '{other}'"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Sticker Tapbacks (`amt = 2007` / `3007`)
// ---------------------------------------------------------------------------

/// Build an `imsg::message_ops::ReactionPayload` + encoded `bplist00` for a
/// macOS 27.2 Sticker Tapback (`amt = 2007` add / `amt = 3007` remove).
///
/// Security invariants:
/// - Adding (`enable == true`) REQUIRES a sticker descriptor with a strict
///   Apple `mmcs_url`, non-empty `mmcs_signature_hex`, AND a non-zero 32-byte
///   `decryption_key` (NEVER substitutes `[0u8; 32]`).
/// - Transform floats (`scale`, `rotation_deg`, `offset_x`, `offset_y`) must
///   all be finite, and `scale` (when supplied) must be strictly positive.
pub fn build_sticker_tapback_payload(
    target_guid: &str,
    target_part: Option<u64>,
    target_text: &str,
    enable: bool,
    participants: Vec<String>,
    sticker: Option<&StickerDescriptor>,
    decryption_key: Option<[u8; 32]>,
) -> BridgeResult<(ReactionPayload, Vec<u8>)> {
    let decryption_key = decryption_key.map(Zeroizing::new);
    if target_guid.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "sticker tapback requires non-empty target_guid".into(),
        ));
    }
    if enable && sticker.is_none() {
        return Err(BridgeError::InvalidFieldValue(
            "adding a sticker tapback (amt=2007) requires a sticker descriptor".into(),
        ));
    }
    let sticker_attachment = if let Some(desc) = sticker {
        // Validate transform floats fail-closed (no NaN / +/-Infinity / out-of-range).
        desc.validate_transforms()?;

        let mmcs_url = match desc
            .mmcs_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(url) => {
                crate::mmcs_bridge::validate_apple_mmcs_url_strict(url, false)?;
                url.to_owned()
            }
            None if enable => {
                return Err(BridgeError::InvalidFieldValue(
                    "adding a sticker tapback (amt=2007) requires a valid Apple mmcs_url".into(),
                ));
            }
            None => String::new(),
        };

        let signature = match desc
            .mmcs_signature_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => {
                let bytes = hex::decode(hex_str).map_err(|e| {
                    BridgeError::InvalidFieldValue(format!("sticker signature hex: {e}"))
                })?;
                if bytes.is_empty() && enable {
                    return Err(BridgeError::InvalidFieldValue(
                        "sticker tapback mmcs_signature_hex cannot decode to empty bytes".into(),
                    ));
                }
                bytes
            }
            None if enable => {
                return Err(BridgeError::InvalidFieldValue(
                    "adding a sticker tapback (amt=2007) requires non-empty mmcs_signature_hex"
                        .into(),
                ));
            }
            None => Vec::new(),
        };

        let resolved_key = match decryption_key {
            Some(k) if *k != [0u8; 32] => *k,
            Some(_) => {
                return Err(BridgeError::SecurityViolation(
                    "rejected all-zero sticker decryption key".into(),
                ));
            }
            None if enable => {
                return Err(BridgeError::SecurityViolation(
                    "adding a sticker tapback (amt=2007) requires a vaulted non-zero key_handle"
                        .into(),
                ));
            }
            None => [0u8; 32],
        };

        let has_transforms = desc.scale.is_some()
            || desc.rotation_deg.is_some()
            || desc.offset_x.is_some()
            || desc.offset_y.is_some();
        let sticker_meta = if has_transforms {
            Some(
                serde_json::json!({
                    "guid": desc.attachment_guid,
                    "scale": desc.scale.unwrap_or(1.0),
                    "rotation_deg": desc.rotation_deg.unwrap_or(0.0),
                    "offset_x": desc.offset_x.unwrap_or(0.0),
                    "offset_y": desc.offset_y.unwrap_or(0.0),
                })
                .to_string(),
            )
        } else {
            (!desc.attachment_guid.trim().is_empty()).then(|| desc.attachment_guid.clone())
        };
        Some(AttachmentXml {
            name: if desc.filename.trim().is_empty() {
                "sticker.png".to_owned()
            } else {
                desc.filename.clone()
            },
            width: None,
            height: None,
            uti_type: desc
                .uti_type
                .clone()
                .or_else(|| Some("public.png".to_owned())),
            mime_type: desc
                .mime_type
                .clone()
                .or_else(|| Some("image/png".to_owned())),
            mmcs_url,
            mmcs_owner: desc.mmcs_owner.clone().unwrap_or_default(),
            signature,
            decryption_key: resolved_key,
            file_size: desc.file_size,
            is_inline: true,
            audio_transcription: None,
            iris: None,
            genmoji: None,
            sticker: sticker_meta,
        })
    } else {
        None
    };

    let mut payload = ReactionPayload {
        target_guid: target_guid.to_owned(),
        target_part,
        target_text: target_text.to_owned(),
        reaction: Reaction::Sticker,
        enable,
        participants,
        after_guid: None,
        sender_guid: None,
        group_name: None,
        sticker_attachment,
    };
    let wire = match build_reaction(&payload) {
        Ok(w) => w,
        Err(err) => {
            if let Some(ref mut att) = payload.sticker_attachment {
                att.decryption_key.zeroize();
            }
            return Err(BridgeError::from(err));
        }
    };
    Ok((payload, wire))
}

/// Parse a Sticker Tapback wire payload and verify its `amt` is `2007` or `3007`.
pub fn parse_sticker_tapback_payload(bytes: &[u8]) -> BridgeResult<ReactionPayload> {
    let parsed = parse_reaction(bytes)?;
    if parsed.reaction != Reaction::Sticker {
        return Err(BridgeError::Protocol(format!(
            "expected sticker tapback (amt=2007/3007), got {:?}",
            parsed.reaction
        )));
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// Unified Incoming Sync Command Dispatcher (`c = 104, 105, 111, 119, 124/125, 127, 131/132, 160`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedSyncCommand {
    AudioSaved(AudioSavedReceipt),
    PeerSync(PeerSyncPayload),
    ReadSync(ReadSyncPayload),
    DeleteSync(DeleteSyncPayload),
    MarkUnreadSync(MarkUnreadSyncPayload),
    NicknameSync(NicknameSyncPayload),
    SpamReport(SpamReportPayload),
    SpamReportAck(SpamReportAckPayload),
    StorageFlushAck(StorageFlushAck),
}

impl DecodedSyncCommand {
    /// Convert to a secret-free JSON summary safe for `BridgeEvent::SyncCommandReceived`.
    pub fn to_safe_json(&self) -> serde_json::Value {
        match self {
            Self::AudioSaved(v) => serde_json::json!({
                "type": "audio_saved",
                "guid": v.guid,
                "sender": v.sender,
                "msg_id": v.msg_id,
            }),
            Self::PeerSync(v) => serde_json::json!({
                "type": "peer_sync",
                "guid": v.guid,
                "chat_id": v.chat_id,
                "sender": v.sender,
                "service": v.service.as_tag(),
                "is_outbound": v.is_outbound,
                "timestamp_ns": v.timestamp_ns,
                "group_id": v.group_id,
            }),
            Self::ReadSync(v) => serde_json::json!({
                "type": "read_sync",
                "chat_id": v.chat_id,
                "last_read_guid": v.last_read_guid,
                "timestamp_ns": v.timestamp_ns,
            }),
            Self::DeleteSync(v) => serde_json::json!({
                "type": "delete_sync",
                "sync_guid": v.sync_guid,
                "chat_id": v.chat_id,
                "message_guids": v.message_guids,
                "recoverable": v.recoverable,
                "deleted_at_unix_s": v.deleted_at_unix_s,
            }),
            Self::MarkUnreadSync(v) => serde_json::json!({
                "type": "mark_unread_sync",
                "chat_id": v.chat_id,
                "guid": v.guid,
                "unread": v.unread,
                "muted": v.muted,
                "pinned": v.pinned,
                "pin_order": v.pin_order,
                "read_receipts": v.read_receipts,
                "timestamp_ns": v.timestamp_ns,
            }),
            Self::NicknameSync(v) => serde_json::json!({
                "type": "nickname_sync",
                "nickname_record_id": v.nickname_record_id,
                "action": v.action.as_str(),
                "first_name": v.first_name,
                "last_name": v.last_name,
                "audience_count": v.audience_handles.len(),
                "has_record_key": v.record_key_bytes.is_some(),
            }),
            Self::SpamReport(v) => serde_json::json!({
                "type": "spam_report",
                "report_guid": v.report_guid,
                "chat_id": v.chat_id,
                "message_guid": v.message_guid,
                "reported_sender": v.reported_sender,
                "reason": v.reason.as_str(),
                "block_sender": v.block_sender,
            }),
            Self::SpamReportAck(v) => serde_json::json!({
                "type": "spam_report_ack",
                "report_guid": v.report_guid,
                "message_guid": v.message_guid,
                "accepted": v.accepted,
                "status_code": v.status_code,
            }),
            Self::StorageFlushAck(v) => serde_json::json!({
                "type": "storage_flush_ack",
                "uuid": v.uuid,
                "msg_id": v.msg_id,
                "committed_count": v.committed_count,
            }),
        }
    }
}

/// Dispatch any macOS 27.2 cross-device sync or control command (`c = 104, 105,
/// 111, 119, 124, 125, 127, 131, 132, 160`) into its typed representation.
pub fn dispatch_sync_command(cmd: u64, payload: &[u8]) -> BridgeResult<DecodedSyncCommand> {
    match cmd {
        CMD_AUDIO_SAVED_RECEIPT => Ok(DecodedSyncCommand::AudioSaved(decode_audio_saved_receipt(
            payload,
        )?)),
        CMD_SYNC_PEER_MESSAGE => Ok(DecodedSyncCommand::PeerSync(decode_peer_sync(payload)?)),
        CMD_SYNC_READ_STATE => Ok(DecodedSyncCommand::ReadSync(decode_read_sync(payload)?)),
        CMD_SYNC_DELETE => Ok(DecodedSyncCommand::DeleteSync(decode_delete_sync(payload)?)),
        CMD_SYNC_MARK_UNREAD => Ok(DecodedSyncCommand::MarkUnreadSync(
            decode_mark_unread_sync_exact(payload, CMD_SYNC_MARK_UNREAD)?,
        )),
        CMD_SYNC_CHAT_STATE => Ok(DecodedSyncCommand::MarkUnreadSync(
            decode_mark_unread_sync_exact(payload, CMD_SYNC_CHAT_STATE)?,
        )),
        CMD_SYNC_NICKNAME => Ok(DecodedSyncCommand::NicknameSync(decode_nickname_sync(
            payload,
        )?)),
        CMD_REPORT_SPAM => Ok(DecodedSyncCommand::SpamReport(decode_spam_report(payload)?)),
        CMD_REPORT_SPAM_ACK => Ok(DecodedSyncCommand::SpamReportAck(decode_spam_report_ack(
            payload,
        )?)),
        CMD_STORAGE_FLUSH_ACK => Ok(DecodedSyncCommand::StorageFlushAck(
            decode_storage_flush_ack(payload)?,
        )),
        other => Err(BridgeError::Protocol(format!(
            "unsupported macOS 27.2 sync command c={other}"
        ))),
    }
}

#[cfg(test)]
mod self_sync_dedup_tests {
    use super::*;
    use imsg::messages::{IdsMessageIdentity, PeerCapabilities};
    use imsg::ngm::NgmIdentity;

    #[test]
    fn filter_self_sync_targets_prefers_primary_self_handle_over_alias() {
        let own_tok = vec![0x01; 32];
        let iphone_tok = vec![0x11; 32];
        let iphone_id = IdsMessageIdentity::generate().unwrap();
        let iphone_ngm = NgmIdentity::generate().unwrap();
        let iphone_pub = iphone_ngm.device_public_compact();
        let iphone_bundle = imsg::tetra::bundle_for(&iphone_ngm, &iphone_pub).unwrap();

        let alias_entry = DeviceTarget {
            participant: "mailto:self-alias@example.com".into(),
            push_token: iphone_tok.clone(),
            session_token: vec![0xA0; 16],
            identity: iphone_id.public_identity(),
            ngm: None,
            tetra: Some(iphone_bundle.clone()),
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };
        let primary_entry = DeviceTarget {
            participant: "tel:+15550100001".into(),
            push_token: iphone_tok.clone(),
            session_token: vec![0xA1; 16],
            identity: iphone_id.public_identity(),
            ngm: None,
            tetra: Some(iphone_bundle),
            capabilities: PeerCapabilities::default(),
            linked_uris: vec![],
        };

        let targets = vec![alias_entry, primary_entry];
        let filtered = filter_self_sync_targets(
            &targets,
            "tel:+15550100001",
            &["mailto:self-alias@example.com".into()],
            &own_tok,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].participant, "tel:+15550100001");
        assert_eq!(filtered[0].session_token, vec![0xA1; 16]);
    }
}
