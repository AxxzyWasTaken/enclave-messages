//! Isolated FaceTime signaling bridge endpoint for `enclave-crypto-bridge`.
//!
//! Security & Privilege-Separation Invariants:
//! - Runs on a dedicated mode-`0600` `SO_PEERCRED`-verified Unix domain socket
//!   (`--facetime-socket` / `ENCLAVE_FACETIME_BRIDGE_SOCK`), completely separate
//!   from the messaging socket used by `enclave-imagent` (SQLite DB + BlastDoor).
//! - Incoming `ReceivedEvent::FaceTime` events from the APNs courier are queued
//!   ONLY for this endpoint and NEVER delivered to messaging clients.
//! - Every frame is bounded to `FACETIME_BRIDGE_MAX_FRAME_BYTES` (`64 KiB`) on
//!   both read and write, with `#![forbid(unsafe_code)]` crate-wide.
//! - Key material (`session_key_b64`, `ngm_signing_key_b64`, wrapped MKM/SKM,
//!   salts) is wrapped in [`Zeroizing`] where stored and redacted in `Debug`.

use crate::error::{scrub_secrets, BridgeError, BridgeResult};
use crate::live_courier::{load_config, normalize_handle, unix_now_s};
use crate::protocol::BRIDGE_PROTOCOL_VERSION;
use crate::session::{BridgeSession, TransportMode};
use base64::Engine as _;
use imsg::apns::{TOPIC_FACETIME_MULTI, TOPIC_FACETIME_VIDEO};
use imsg::facetime::{
    AvMode, ConversationMessage, FTWireMessage, FaceTimeEvent, FaceTimeJoinParams,
    CMD_FT_WRAPPED_KEYS,
};
use imsg::ids::{FACETIME_ESS_SERVICE, FACETIME_MULTI_SERVICE};
use imsg::messages::{
    random_uuid, BValue, DeviceTarget, IdSigningKey, IdsPublicIdentity, NgmDevicePublic,
    PeerCapabilities,
};
use imsg::ngm::NgmIdentity;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

/// Hard frame size ceiling (`64 KiB`) for the dedicated FaceTime bridge socket.
pub const FACETIME_BRIDGE_MAX_FRAME_BYTES: usize = 64 * 1024;

/// Hard cap on simultaneous clients connected to the FaceTime bridge socket.
pub const MAX_CONCURRENT_FACETIME_CLIENTS: usize = 4;

/// Maximum queued FaceTime bridge events held in memory before dropping oldest.
pub const MAX_QUEUED_FACETIME_EVENTS: usize = 256;

/// Maximum peer targets accepted in a single FaceTime signaling RPC.
const MAX_FACETIME_TARGETS: usize = 64;

/// Maximum handles accepted in a single `resolve_targets` RPC.
const MAX_FACETIME_RESOLVE_HANDLES: usize = 32;

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(raw: &str, field: &str) -> BridgeResult<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| BridgeError::InvalidFieldValue(format!("{field}: invalid base64 ({e})")))
}

fn parse_av_mode(raw: &str) -> BridgeResult<AvMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "audio" => Ok(AvMode::Audio),
        "video" => Ok(AvMode::Video),
        "none" => Ok(AvMode::None),
        other => Err(BridgeError::InvalidFieldValue(format!(
            "invalid av_mode '{other}' (expected 'audio', 'video', or 'none')"
        ))),
    }
}

fn av_mode_str(mode: AvMode) -> &'static str {
    match mode {
        AvMode::Audio => "audio",
        AvMode::Video => "video",
        AvMode::None => "none",
    }
}

/// Serializable NGM public device identity carried inside [`FtDeviceTarget`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtNgmDevicePublic {
    pub device_public_b64: String,
    pub prekey_public_b64: String,
    pub prekey_timestamp_bits: u64,
    pub prekey_signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tetra_version: Option<u32>,
}

/// Serializable subset of `imsg::messages::DeviceTarget` exchanged over the
/// dedicated FaceTime signaling bridge socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtDeviceTarget {
    pub participant: String,
    pub push_token_b64: String,
    #[serde(default)]
    pub session_token_b64: String,
    #[serde(default)]
    pub ec_public_b64: String,
    #[serde(default)]
    pub rsa_public_der_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ngm: Option<FtNgmDevicePublic>,
}

impl FtDeviceTarget {
    pub fn from_imsg(target: &DeviceTarget) -> Self {
        Self {
            participant: target.participant.clone(),
            push_token_b64: b64_encode(&target.push_token),
            session_token_b64: b64_encode(&target.session_token),
            ec_public_b64: b64_encode(&target.identity.ec_public),
            rsa_public_der_b64: b64_encode(&target.identity.rsa_public_der),
            ngm: target.ngm.as_ref().map(|n| FtNgmDevicePublic {
                device_public_b64: b64_encode(&n.device_public),
                prekey_public_b64: b64_encode(&n.prekey_public),
                prekey_timestamp_bits: n.prekey_timestamp_bits,
                prekey_signature_b64: b64_encode(&n.prekey_signature),
                tetra_version: n.tetra_version,
            }),
        }
    }

    pub fn to_imsg(&self) -> BridgeResult<DeviceTarget> {
        let participant = normalize_handle(&self.participant);
        if participant.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "target.participant must not be empty".into(),
            ));
        }
        let push_token = b64_decode(&self.push_token_b64, "target.push_token_b64")?;
        if push_token.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "target.push_token_b64 must not be empty".into(),
            ));
        }
        let session_token = if self.session_token_b64.trim().is_empty() {
            Vec::new()
        } else {
            b64_decode(&self.session_token_b64, "target.session_token_b64")?
        };
        let ec_public = if self.ec_public_b64.trim().is_empty() {
            Vec::new()
        } else {
            b64_decode(&self.ec_public_b64, "target.ec_public_b64")?
        };
        let rsa_public_der = if self.rsa_public_der_b64.trim().is_empty() {
            Vec::new()
        } else {
            b64_decode(&self.rsa_public_der_b64, "target.rsa_public_der_b64")?
        };
        let ngm = match &self.ngm {
            Some(n) => {
                let dev_raw = b64_decode(&n.device_public_b64, "ngm.device_public_b64")?;
                let device_public: [u8; 32] = dev_raw.try_into().map_err(|_| {
                    BridgeError::InvalidFieldValue("ngm.device_public_b64 must be 32 bytes".into())
                })?;
                let pre_raw = b64_decode(&n.prekey_public_b64, "ngm.prekey_public_b64")?;
                let prekey_public: [u8; 32] = pre_raw.try_into().map_err(|_| {
                    BridgeError::InvalidFieldValue("ngm.prekey_public_b64 must be 32 bytes".into())
                })?;
                let sig_raw = b64_decode(&n.prekey_signature_b64, "ngm.prekey_signature_b64")?;
                let prekey_signature: [u8; 64] = sig_raw.try_into().map_err(|_| {
                    BridgeError::InvalidFieldValue(
                        "ngm.prekey_signature_b64 must be 64 bytes".into(),
                    )
                })?;
                Some(NgmDevicePublic {
                    device_public,
                    prekey_public,
                    prekey_timestamp_bits: n.prekey_timestamp_bits,
                    prekey_signature,
                    tetra_version: n.tetra_version,
                })
            }
            None => None,
        };
        Ok(DeviceTarget {
            participant,
            push_token,
            session_token,
            identity: IdsPublicIdentity {
                ec_public,
                rsa_public_der,
            },
            ngm,
            tetra: None,
            capabilities: PeerCapabilities::default(),
            linked_uris: Vec::new(),
        })
    }
}

/// One peer participant entry inside a QuickRelay allocation response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtQrParticipant {
    pub participant_id: i64,
    pub uri: String,
    pub push_token_b64: String,
}

/// Envelope metadata carried on incoming FaceTime APNs signaling events.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtEventMetaWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_token_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
}

impl FtEventMetaWire {
    fn from_imsg(meta: imsg::facetime::FaceTimeEventMeta) -> Self {
        Self {
            sender: meta.sender,
            target_uri: meta.target_uri,
            sender_token_b64: meta.sender_token.as_deref().map(b64_encode),
            uuid: meta.uuid,
            timestamp_ns: meta.timestamp_ns,
            verified: meta.verified,
        }
    }
}

fn extract_extra_bytes_b64(wire: &FTWireMessage, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(bytes) = wire.extra_fields.get(k).and_then(plist::Value::as_data) {
            if !bytes.is_empty() {
                return Some(b64_encode(bytes));
            }
        }
    }
    None
}

/// Outbound FaceTime bridge event pushed from `rust-crypto-bridge` to
/// `enclave-facetime-daemon` over the dedicated FaceTime bridge socket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum FaceTimeBridgeEvent {
    #[serde(rename = "facetime_ready")]
    Ready {
        self_handle: String,
        self_aliases: Vec<String>,
        connected: bool,
        has_facetime_cert: bool,
        has_ngm_key: bool,
    },
    #[serde(rename = "quickrelay_allocation")]
    QuickRelayAllocation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_uuid: Option<String>,
        session_id_b64: String,
        session_uuid: String,
        participant_id: i64,
        participants: Vec<FtQrParticipant>,
        relay_ip: String,
        relay_port: u16,
        session_token_b64: String,
        session_key_b64: String,
        relay_id_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<i64>,
    },
    #[serde(rename = "facetime_join")]
    Join {
        topic: String,
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_id: Option<u64>,
        #[serde(default)]
        uri_to_participant_id: BTreeMap<String, u64>,
        #[serde(default)]
        group_members: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prekey_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_data_b64: Option<String>,
        av_mode: String,
        is_ring: bool,
        is_initiator: bool,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_leave")]
    Leave {
        topic: String,
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_id: Option<u64>,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_update")]
    Update {
        topic: String,
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is_u_plus_one: Option<bool>,
        #[serde(default)]
        group_members: Vec<String>,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_prekey")]
    PreKey {
        topic: String,
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prekey_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_data_b64: Option<String>,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_wrapped_keys")]
    WrappedKeys {
        topic: String,
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_id: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wrapped_mkm_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wrapped_skm_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mkm_target_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        participant_data_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mks_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mki_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sks_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ski_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        smkil: Option<usize>,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_control")]
    Control {
        topic: String,
        group_id: String,
        message_type: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        av_mode: Option<i32>,
        protobuf_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control_code: Option<i64>,
        meta: FtEventMetaWire,
    },
    #[serde(rename = "facetime_send_confirm")]
    SendConfirm {
        topic: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        status: i64,
    },
    #[serde(rename = "facetime_wire_error")]
    WireError {
        topic: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        for_uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    #[serde(rename = "facetime_unknown")]
    Unknown { topic: String, command: i64 },
}

impl std::fmt::Debug for FaceTimeBridgeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready {
                self_handle,
                connected,
                has_facetime_cert,
                has_ngm_key,
                ..
            } => f
                .debug_struct("Ready")
                .field("self_handle", self_handle)
                .field("connected", connected)
                .field("has_facetime_cert", has_facetime_cert)
                .field("has_ngm_key", has_ngm_key)
                .finish(),
            Self::QuickRelayAllocation {
                session_uuid,
                participant_id,
                relay_port,
                status,
                ..
            } => f
                .debug_struct("QuickRelayAllocation")
                .field("session_uuid", session_uuid)
                .field("participant_id", participant_id)
                .field("relay_port", relay_port)
                .field("session_key_b64", &"<redacted>")
                .field("status", status)
                .finish(),
            Self::Join {
                group_id,
                av_mode,
                is_ring,
                ..
            } => f
                .debug_struct("Join")
                .field("group_id", group_id)
                .field("av_mode", av_mode)
                .field("is_ring", is_ring)
                .finish(),
            Self::Leave { group_id, .. } => {
                f.debug_struct("Leave").field("group_id", group_id).finish()
            }
            Self::Update { group_id, .. } => f
                .debug_struct("Update")
                .field("group_id", group_id)
                .finish(),
            Self::PreKey { group_id, .. } => f
                .debug_struct("PreKey")
                .field("group_id", group_id)
                .finish(),
            Self::WrappedKeys { group_id, .. } => f
                .debug_struct("WrappedKeys")
                .field("group_id", group_id)
                .field("keys", &"<redacted>")
                .finish(),
            Self::Control {
                group_id,
                message_type,
                ..
            } => f
                .debug_struct("Control")
                .field("group_id", group_id)
                .field("message_type", message_type)
                .finish(),
            Self::SendConfirm { status, .. } => f
                .debug_struct("SendConfirm")
                .field("status", status)
                .finish(),
            Self::WireError { status, .. } => {
                f.debug_struct("WireError").field("status", status).finish()
            }
            Self::Unknown { command, .. } => {
                f.debug_struct("Unknown").field("command", command).finish()
            }
        }
    }
}

impl FaceTimeBridgeEvent {
    /// Convert a decoded `imsg::facetime::FaceTimeEvent` into a wire-safe
    /// [`FaceTimeBridgeEvent`].
    pub fn from_imsg(event: FaceTimeEvent) -> Self {
        match event {
            FaceTimeEvent::QuickRelayAllocation(alloc) => Self::QuickRelayAllocation {
                request_uuid: alloc.request_uuid,
                session_id_b64: b64_encode(&alloc.session_id),
                session_uuid: alloc.session_uuid,
                participant_id: alloc.participant_id,
                participants: alloc
                    .participants
                    .into_iter()
                    .map(|p| FtQrParticipant {
                        participant_id: p.participant_id,
                        uri: p.uri,
                        push_token_b64: b64_encode(&p.push_token),
                    })
                    .collect(),
                relay_ip: alloc.relay_ip.to_string(),
                relay_port: alloc.relay_port,
                session_token_b64: b64_encode(&alloc.session_token),
                session_key_b64: b64_encode(&alloc.session_key),
                relay_id_b64: b64_encode(&alloc.relay_id),
                status: alloc.status,
            },
            FaceTimeEvent::Join {
                topic,
                wire,
                av_mode,
                is_ring,
                is_initiator,
                meta,
                ..
            } => Self::Join {
                topic,
                group_id: wire.group_id,
                participant_id: wire.participant_id,
                uri_to_participant_id: wire.uri_to_participant_id,
                group_members: wire.group_members,
                prekey_b64: wire.prekey.as_deref().map(b64_encode),
                participant_data_b64: wire.participant_data.as_deref().map(b64_encode),
                av_mode: av_mode_str(av_mode).to_owned(),
                is_ring,
                is_initiator,
                meta: FtEventMetaWire::from_imsg(meta),
            },
            FaceTimeEvent::Leave { topic, wire, meta } => Self::Leave {
                topic,
                group_id: wire.group_id,
                participant_id: wire.participant_id,
                meta: FtEventMetaWire::from_imsg(meta),
            },
            FaceTimeEvent::Update { topic, wire, meta } => Self::Update {
                topic,
                group_id: wire.group_id,
                is_u_plus_one: wire.is_u_plus_one,
                group_members: wire.group_members,
                meta: FtEventMetaWire::from_imsg(meta),
            },
            FaceTimeEvent::PreKey { topic, wire, meta } => Self::PreKey {
                topic,
                group_id: wire.group_id,
                participant_id: wire.participant_id,
                prekey_b64: wire.prekey.as_deref().map(b64_encode),
                participant_data_b64: wire.participant_data.as_deref().map(b64_encode),
                meta: FtEventMetaWire::from_imsg(meta),
            },
            FaceTimeEvent::WrappedKeys { topic, wire, meta } => {
                let mks_b64 = extract_extra_bytes_b64(&wire, &["rtmks", "mks", "media-key-salt-key"]);
                let mki_b64 = extract_extra_bytes_b64(&wire, &["rtmki", "mki", "media-key-id-key"]);
                let sks_b64 =
                    extract_extra_bytes_b64(&wire, &["rtsks", "sks", "session-key-salt-key"]);
                let ski_b64 =
                    extract_extra_bytes_b64(&wire, &["rtski", "ski", "session-key-id-key"]);
                let smkil = wire.extra_fields.get("smkil").and_then(|v| {
                    v.as_unsigned_integer()
                        .or_else(|| v.as_signed_integer().and_then(|n| u64::try_from(n).ok()))
                        .map(|n| n as usize)
                });
                Self::WrappedKeys {
                    topic,
                    group_id: wire.group_id,
                    participant_id: wire.participant_id,
                    wrapped_mkm_b64: wire.wrapped_mkm.as_deref().map(b64_encode),
                    wrapped_skm_b64: wire.wrapped_skm.as_deref().map(b64_encode),
                    mkm_target_uri: wire.mkm_target_uri,
                    participant_data_b64: wire.participant_data.as_deref().map(b64_encode),
                    mks_b64,
                    mki_b64,
                    sks_b64,
                    ski_b64,
                    smkil,
                    meta: FtEventMetaWire::from_imsg(meta),
                }
            }
            FaceTimeEvent::Control {
                topic,
                message,
                control_code,
                meta,
            } => {
                let protobuf_b64 = b64_encode(&message.encode_to_vec());
                Self::Control {
                    topic,
                    group_id: message.conversation_group_uuid_string,
                    message_type: message.r#type,
                    av_mode: message.av_mode,
                    protobuf_b64,
                    control_code,
                    meta: FtEventMetaWire::from_imsg(meta),
                }
            }
            FaceTimeEvent::SendConfirm {
                topic,
                uuid,
                status,
            } => Self::SendConfirm {
                topic,
                uuid,
                status,
            },
            FaceTimeEvent::Error {
                topic,
                for_uuid,
                status,
                error,
            } => Self::WireError {
                topic,
                for_uuid,
                status,
                error: error.map(|e| scrub_secrets(&e)),
            },
            FaceTimeEvent::Unknown { topic, command, .. } => Self::Unknown { topic, command },
        }
    }

    /// Encode this event as a versioned NDJSON v1 frame bounded by
    /// [`FACETIME_BRIDGE_MAX_FRAME_BYTES`].
    pub fn encode_ndjson(&self) -> BridgeResult<String> {
        let mut val = serde_json::to_value(self)
            .map_err(|e| BridgeError::Protocol(format!("encode facetime event: {e}")))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("v".into(), Value::from(BRIDGE_PROTOCOL_VERSION));
        }
        encode_facetime_json_frame(&val)
    }
}

/// Inbound RPC from `enclave-facetime-daemon` over `--facetime-socket`.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum FaceTimeBridgeRequest {
    #[serde(rename = "get_context")]
    GetContext {
        #[serde(default)]
        include_ngm_key: bool,
    },
    #[serde(rename = "resolve_targets")]
    ResolveTargets { handles: Vec<String> },
    #[serde(rename = "allocate_quickrelay")]
    AllocateQuickRelay {
        group_id: String,
        targets: Vec<FtDeviceTarget>,
        member_count: u64,
    },
    #[serde(rename = "send_ring")]
    SendRing {
        group_id: String,
        av_mode: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        uri_to_participant_id: BTreeMap<String, u64>,
        members: Vec<String>,
        #[serde(default)]
        prekey_b64: Option<String>,
        #[serde(default)]
        participant_data_b64: Option<String>,
        targets: Vec<FtDeviceTarget>,
    },
    #[serde(rename = "send_accept")]
    SendAccept {
        group_id: String,
        av_mode: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        uri_to_participant_id: BTreeMap<String, u64>,
        members: Vec<String>,
        #[serde(default)]
        prekey_b64: Option<String>,
        #[serde(default)]
        participant_data_b64: Option<String>,
        targets: Vec<FtDeviceTarget>,
    },
    #[serde(rename = "send_decline")]
    SendDecline {
        group_id: String,
        targets: Vec<FtDeviceTarget>,
    },
    #[serde(rename = "send_leave")]
    SendLeave {
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        is_initiator: bool,
        targets: Vec<FtDeviceTarget>,
    },
    #[serde(rename = "send_prekey")]
    SendPreKey {
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        prekey_b64: String,
        targets: Vec<FtDeviceTarget>,
    },
    #[serde(rename = "send_wrapped_keys")]
    SendWrappedKeys {
        group_id: String,
        payload_bplist_b64: String,
        target: FtDeviceTarget,
    },
    #[serde(rename = "send_control")]
    SendControl {
        protobuf_b64: String,
        targets: Vec<FtDeviceTarget>,
        #[serde(default)]
        sender_override: Option<String>,
    },
    #[serde(rename = "poll_events")]
    PollEvents {
        #[serde(default)]
        timeout_ms: u64,
    },
}

/// Parse one bounded NDJSON v1 FaceTime bridge request frame, returning
/// `(request_id, parsed_request)`.
pub fn parse_facetime_bridge_request(
    raw_frame: &str,
) -> (Option<u64>, BridgeResult<FaceTimeBridgeRequest>) {
    if raw_frame.len() > FACETIME_BRIDGE_MAX_FRAME_BYTES {
        return (
            None,
            Err(BridgeError::FrameTooLarge {
                len: raw_frame.len(),
                max: FACETIME_BRIDGE_MAX_FRAME_BYTES,
            }),
        );
    }
    let mut val: Value = match serde_json::from_str(raw_frame) {
        Ok(v) => v,
        Err(e) => {
            return (
                None,
                Err(BridgeError::InvalidJson(format!(
                    "facetime bridge request JSON parse failed: {e}"
                ))),
            );
        }
    };
    let Some(obj) = val.as_object_mut() else {
        return (
            None,
            Err(BridgeError::InvalidJson(
                "facetime bridge request must be a JSON object".into(),
            )),
        );
    };
    let req_id = obj.remove("id").and_then(|v| v.as_u64());
    let Some(version) = obj.remove("v").and_then(|v| v.as_u64()) else {
        return (req_id, Err(BridgeError::MissingField("v".into())));
    };
    if version != BRIDGE_PROTOCOL_VERSION {
        return (req_id, Err(BridgeError::UnsupportedVersion(version)));
    }
    let Some(id) = req_id else {
        return (None, Err(BridgeError::MissingField("id".into())));
    };
    match serde_json::from_value::<FaceTimeBridgeRequest>(val) {
        Ok(req) => (Some(id), Ok(req)),
        Err(e) => (
            Some(id),
            Err(BridgeError::InvalidFieldValue(format!(
                "invalid facetime bridge request: {e}"
            ))),
        ),
    }
}

/// Encode a JSON value into a single NDJSON line bounded to [`FACETIME_BRIDGE_MAX_FRAME_BYTES`].
pub fn encode_facetime_json_frame(value: &Value) -> BridgeResult<String> {
    let line = serde_json::to_string(value)
        .map_err(|e| BridgeError::Protocol(format!("facetime JSON encode failed: {e}")))?;
    let wire_len = line.len().saturating_add(1);
    if wire_len > FACETIME_BRIDGE_MAX_FRAME_BYTES {
        return Err(BridgeError::FrameTooLarge {
            len: wire_len,
            max: FACETIME_BRIDGE_MAX_FRAME_BYTES,
        });
    }
    Ok(line)
}

/// Encode a successful FaceTime bridge RPC response frame.
pub fn encode_facetime_response_ok(request_id: u64, result: Value) -> BridgeResult<String> {
    encode_facetime_json_frame(&json!({
        "v": BRIDGE_PROTOCOL_VERSION,
        "id": request_id,
        "kind": "worker_response",
        "ok": true,
        "result": result,
    }))
}

/// Encode an error FaceTime bridge RPC response frame.
pub fn encode_facetime_response_err(
    request_id: Option<u64>,
    err: &BridgeError,
) -> BridgeResult<String> {
    let mut obj = serde_json::Map::new();
    obj.insert("v".into(), Value::from(BRIDGE_PROTOCOL_VERSION));
    if let Some(id) = request_id {
        obj.insert("id".into(), Value::from(id));
    }
    obj.insert("kind".into(), Value::from("worker_error"));
    obj.insert("ok".into(), Value::from(false));
    obj.insert("code".into(), Value::from(err.code()));
    obj.insert("message".into(), Value::from(err.safe_message()));
    encode_facetime_json_frame(&Value::Object(obj))
}

fn decode_targets(raw: &[FtDeviceTarget]) -> BridgeResult<Vec<DeviceTarget>> {
    if raw.len() > MAX_FACETIME_TARGETS {
        return Err(BridgeError::InvalidFieldValue(format!(
            "too many FaceTime targets ({} > {MAX_FACETIME_TARGETS})",
            raw.len()
        )));
    }
    raw.iter().map(FtDeviceTarget::to_imsg).collect()
}

#[allow(clippy::too_many_arguments)]
fn build_join_params(
    group_id: String,
    av_mode: &str,
    participant_id: Option<u64>,
    uri_to_participant_id: BTreeMap<String, u64>,
    members: Vec<String>,
    prekey_b64: Option<&str>,
    participant_data_b64: Option<&str>,
) -> BridgeResult<FaceTimeJoinParams> {
    if group_id.trim().is_empty() {
        return Err(BridgeError::InvalidFieldValue(
            "group_id must not be empty".into(),
        ));
    }
    let mut params = FaceTimeJoinParams::new(group_id, members, parse_av_mode(av_mode)?);
    params.participant_id = participant_id;
    params.uri_to_participant_id = uri_to_participant_id;
    if let Some(pk) = prekey_b64 {
        params.prekey = Some(b64_decode(pk, "prekey_b64")?);
    }
    if let Some(pd) = participant_data_b64 {
        params.participant_data = Some(b64_decode(pd, "participant_data_b64")?);
    }
    Ok(params)
}

fn load_ngm_signing_key_b64(state_dir: &Path) -> Option<Zeroizing<String>> {
    let path = state_dir.join("ngm_identity.json");
    let ngm = NgmIdentity::load_json(&path).ok().flatten()?;
    let scalar = Zeroizing::new(*ngm.device_scalar());
    Some(Zeroizing::new(b64_encode(&*scalar)))
}

fn has_facetime_service_cert(state_dir: &Path) -> bool {
    let cfg = load_config(state_dir);
    cfg.service_certs
        .get(FACETIME_MULTI_SERVICE)
        .is_some_and(|c| !c.is_empty())
}

impl BridgeSession {
    /// Snapshot emitted as the initial greeting on `--facetime-socket`.
    pub fn facetime_ready_event(&self) -> FaceTimeBridgeEvent {
        let (has_facetime_cert, has_ngm_key) = match self.state_dir().map(Path::new) {
            Some(dir) => (
                has_facetime_service_cert(dir),
                dir.join("ngm_identity.json").is_file(),
            ),
            None => (
                self.transport_mode() == TransportMode::LocalLoopback,
                self.transport_mode() == TransportMode::LocalLoopback,
            ),
        };
        FaceTimeBridgeEvent::Ready {
            self_handle: self.self_handle().to_owned(),
            self_aliases: self.self_aliases().to_vec(),
            connected: self.is_connected(),
            has_facetime_cert,
            has_ngm_key,
        }
    }

    /// Dispatch a single FaceTime bridge RPC against this session.
    pub fn handle_facetime_bridge_request(
        &mut self,
        req: FaceTimeBridgeRequest,
    ) -> BridgeResult<Value> {
        match req {
            FaceTimeBridgeRequest::GetContext { include_ngm_key } => {
                let (has_facetime_cert, ngm_key_b64) = match self.state_dir().map(Path::new) {
                    Some(dir) => {
                        let has_cert = has_facetime_service_cert(dir);
                        let key = if include_ngm_key {
                            load_ngm_signing_key_b64(dir)
                        } else {
                            None
                        };
                        (has_cert, key)
                    }
                    None => (
                        self.transport_mode() == TransportMode::LocalLoopback,
                        if include_ngm_key && self.transport_mode() == TransportMode::LocalLoopback {
                            // Deterministic non-zero P-256 scalar for offline loopback tests only.
                            let mut scalar = [0u8; 32];
                            scalar[31] = 7;
                            Some(Zeroizing::new(b64_encode(&scalar)))
                        } else {
                            None
                        },
                    ),
                };
                let mut out = serde_json::Map::new();
                out.insert("self_handle".into(), Value::from(self.self_handle()));
                out.insert("self_aliases".into(), json!(self.self_aliases()));
                out.insert("connected".into(), Value::from(self.is_connected()));
                out.insert("has_facetime_cert".into(), Value::from(has_facetime_cert));
                out.insert(
                    "has_ngm_key".into(),
                    Value::from(
                        ngm_key_b64.is_some()
                            || self
                                .state_dir()
                                .map(Path::new)
                                .is_some_and(|d| d.join("ngm_identity.json").is_file()),
                    ),
                );
                if let Some(key) = ngm_key_b64 {
                    out.insert("ngm_signing_key_b64".into(), Value::from(key.as_str()));
                }
                Ok(Value::Object(out))
            }
            FaceTimeBridgeRequest::ResolveTargets { handles } => {
                if handles.is_empty() || handles.len() > MAX_FACETIME_RESOLVE_HANDLES {
                    return Err(BridgeError::InvalidFieldValue(format!(
                        "handles count must be in 1..={MAX_FACETIME_RESOLVE_HANDLES}"
                    )));
                }
                let mut query_uris: Vec<String> = handles
                    .iter()
                    .map(|h| normalize_handle(h))
                    .filter(|h| !h.is_empty())
                    .collect();
                let self_norm = normalize_handle(self.self_handle());
                if !self_norm.is_empty()
                    && !query_uris.iter().any(|u| u.eq_ignore_ascii_case(&self_norm))
                {
                    query_uris.push(self_norm);
                }
                query_uris.sort();
                query_uris.dedup();
                if query_uris.is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "no valid FaceTime handles supplied".into(),
                    ));
                }

                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let targets: Vec<FtDeviceTarget> = query_uris
                        .iter()
                        .enumerate()
                        .map(|(i, uri)| {
                            let mut tok = vec![0xAAu8; 32];
                            tok[0] = (i as u8).wrapping_add(1);
                            FtDeviceTarget {
                                participant: uri.clone(),
                                push_token_b64: b64_encode(&tok),
                                session_token_b64: String::new(),
                                ec_public_b64: String::new(),
                                rsa_public_der_b64: String::new(),
                                ngm: None,
                            }
                        })
                        .collect();
                    return Ok(json!({ "targets": targets }));
                }

                let resolved = self.resolve_facetime_targets_live(&query_uris)?;
                let wire_targets: Vec<FtDeviceTarget> =
                    resolved.iter().map(FtDeviceTarget::from_imsg).collect();
                Ok(json!({ "targets": wire_targets }))
            }
            FaceTimeBridgeRequest::AllocateQuickRelay {
                group_id,
                targets,
                member_count,
            } => {
                if group_id.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "group_id must not be empty".into(),
                    ));
                }
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, req_uuid) = random_uuid();
                    return Ok(json!({ "request_uuid": req_uuid }));
                }
                let req_uuid =
                    self.allocate_quickrelay_live(&group_id, &decoded_targets, member_count.max(2))?;
                Ok(json!({ "request_uuid": req_uuid }))
            }
            FaceTimeBridgeRequest::SendRing {
                group_id,
                av_mode,
                participant_id,
                uri_to_participant_id,
                members,
                prekey_b64,
                participant_data_b64,
                targets,
            } => {
                let params = build_join_params(
                    group_id,
                    &av_mode,
                    participant_id,
                    uri_to_participant_id,
                    members,
                    prekey_b64.as_deref(),
                    participant_data_b64.as_deref(),
                )?;
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_ring_live(&params, &decoded_targets)?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendAccept {
                group_id,
                av_mode,
                participant_id,
                uri_to_participant_id,
                members,
                prekey_b64,
                participant_data_b64,
                targets,
            } => {
                let params = build_join_params(
                    group_id,
                    &av_mode,
                    participant_id,
                    uri_to_participant_id,
                    members,
                    prekey_b64.as_deref(),
                    participant_data_b64.as_deref(),
                )?;
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_accept_live(&params, &decoded_targets)?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendDecline { group_id, targets } => {
                if group_id.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "group_id must not be empty".into(),
                    ));
                }
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_decline_live(&group_id, &decoded_targets)?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendLeave {
                group_id,
                participant_id,
                is_initiator,
                targets,
            } => {
                if group_id.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "group_id must not be empty".into(),
                    ));
                }
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_leave_live(
                    &group_id,
                    participant_id,
                    is_initiator,
                    &decoded_targets,
                )?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendPreKey {
                group_id,
                participant_id,
                prekey_b64,
                targets,
            } => {
                if group_id.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "group_id must not be empty".into(),
                    ));
                }
                let prekey = b64_decode(&prekey_b64, "prekey_b64")?;
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid =
                    self.send_facetime_prekey_live(&group_id, participant_id, &prekey, &decoded_targets)?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendWrappedKeys {
                group_id,
                payload_bplist_b64,
                target,
            } => {
                if group_id.trim().is_empty() {
                    return Err(BridgeError::InvalidFieldValue(
                        "group_id must not be empty".into(),
                    ));
                }
                let payload = Zeroizing::new(b64_decode(&payload_bplist_b64, "payload_bplist_b64")?);
                let decoded_target = target.to_imsg()?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_wrapped_keys_live(&payload, &decoded_target)?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::SendControl {
                protobuf_b64,
                targets,
                sender_override,
            } => {
                let raw = b64_decode(&protobuf_b64, "protobuf_b64")?;
                let message = ConversationMessage::decode(raw.as_slice()).map_err(|e| {
                    BridgeError::InvalidFieldValue(format!("invalid ConversationMessage: {e}"))
                })?;
                let decoded_targets = decode_targets(&targets)?;
                if self.transport_mode() == TransportMode::LocalLoopback && !self.has_live_transport()
                {
                    let (_, guid) = random_uuid();
                    return Ok(json!({ "guid": guid }));
                }
                let guid = self.send_facetime_control_live(
                    &message,
                    &decoded_targets,
                    sender_override.as_deref(),
                )?;
                Ok(json!({ "guid": guid }))
            }
            FaceTimeBridgeRequest::PollEvents { .. } => {
                let events = self.take_facetime_events();
                Ok(json!({ "drained": events.len(), "events": events }))
            }
        }
    }

    fn resolve_facetime_targets_live(&mut self, uris: &[String]) -> BridgeResult<Vec<DeviceTarget>> {
        let state_dir = self
            .state_dir()
            .map(Path::new)
            .map(Path::to_path_buf);
        let cfg = state_dir.as_deref().map(load_config).unwrap_or_default();
        let ft_multi_cert = cfg.service_certs.get(FACETIME_MULTI_SERVICE).cloned();
        let ess_cert = cfg.service_certs.get(FACETIME_ESS_SERVICE).cloned();

        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let ctx = live.context.as_ref().ok_or_else(|| {
            BridgeError::NotConnected("live IDS context is not available".into())
        })?;

        let mut targets = Vec::new();
        if let Some(ref cert) = ft_multi_cert {
            if let Ok(t) = live.messenger.query_devices_with_cert(
                FACETIME_MULTI_SERVICE,
                FACETIME_MULTI_SERVICE,
                uris,
                &ctx.ids_key,
                cert,
            ) {
                targets = t;
            }
        }
        if targets.is_empty() {
            if let Some(ref cert) = ess_cert {
                if let Ok(t) = live.messenger.query_devices_with_cert(
                    TOPIC_FACETIME_VIDEO,
                    FACETIME_ESS_SERVICE,
                    uris,
                    &ctx.ids_key,
                    cert,
                ) {
                    targets = t;
                }
            }
        }
        if targets.is_empty() {
            let signer = IdSigningKey::Rsa {
                key: &ctx.ids_key,
                cert_der: &ctx.ids_cert,
            };
            targets = live.messenger.query_devices(uris, &signer)?;
        }
        Ok(targets)
    }

    fn allocate_quickrelay_live(
        &mut self,
        group_id: &str,
        targets: &[DeviceTarget],
        member_count: u64,
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let req_uuid = live
            .messenger
            .allocate_quickrelay(group_id, targets, member_count)?;
        Ok(req_uuid)
    }

    fn send_facetime_ring_live(
        &mut self,
        params: &FaceTimeJoinParams,
        targets: &[DeviceTarget],
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid = live.messenger.send_facetime_ring(params, targets)?;
        Ok(guid)
    }

    fn send_facetime_accept_live(
        &mut self,
        params: &FaceTimeJoinParams,
        targets: &[DeviceTarget],
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid = live.messenger.send_facetime_accept(params, targets)?;
        Ok(guid)
    }

    fn send_facetime_decline_live(
        &mut self,
        group_id: &str,
        targets: &[DeviceTarget],
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid = live.messenger.send_facetime_decline(group_id, targets)?;
        Ok(guid)
    }

    fn send_facetime_leave_live(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        is_initiator: bool,
        targets: &[DeviceTarget],
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid =
            live.messenger
                .send_facetime_leave(group_id, participant_id, is_initiator, targets)?;
        Ok(guid)
    }

    fn send_facetime_prekey_live(
        &mut self,
        group_id: &str,
        participant_id: Option<u64>,
        prekey: &[u8],
        targets: &[DeviceTarget],
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid = live
            .messenger
            .send_facetime_prekey(group_id, participant_id, prekey, targets)?;
        Ok(guid)
    }

    fn send_facetime_wrapped_keys_live(
        &mut self,
        payload_bplist: &[u8],
        target: &DeviceTarget,
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let (uuid_bytes, guid) = random_uuid();
        let expiry_s = unix_now_s().saturating_add(605);
        let extras = vec![
            ("eX".into(), BValue::UInt(expiry_s)),
            ("siu".into(), BValue::Bool(false)),
        ];
        live.messenger.send_encrypted_command_on_topic(
            TOPIC_FACETIME_MULTI,
            CMD_FT_WRAPPED_KEYS,
            &uuid_bytes,
            std::slice::from_ref(target),
            false,
            &extras,
            |_| Ok(Some(payload_bplist.to_vec())),
        )?;
        Ok(guid)
    }

    fn send_facetime_control_live(
        &mut self,
        message: &ConversationMessage,
        targets: &[DeviceTarget],
        sender_override: Option<&str>,
    ) -> BridgeResult<String> {
        let live = self.live_mut().ok_or_else(|| {
            BridgeError::NotConnected("live APNs courier is not connected".into())
        })?;
        let guid = live
            .messenger
            .send_facetime_control(message, targets, sender_override)?;
        Ok(guid)
    }
}
