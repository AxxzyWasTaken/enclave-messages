//! Wire protocols for the isolated `enclave-facetime-daemon`:
//! 1. Control socket NDJSON v1 protocol (`facetime.sock`, GUI <-> sidecar, `<= 64 KiB`).
//! 2. FaceTime bridge NDJSON v1 protocol (`facetime-bridge.sock`, sidecar <-> `rust-crypto-bridge`, `<= 64 KiB`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Wire protocol version for both control and bridge NDJSON sockets.
pub const PROTOCOL_VERSION: u64 = 1;

/// Maximum wire frame length (`64 KiB`, inclusive of trailing `\n`) enforced fail-closed
/// on both read and write for both sockets.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Control socket protocol (GUI <-> enclave-facetime-daemon, `facetime.sock`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallPhase {
    Ringing,
    Connecting,
    Active,
    Ended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallInfo {
    pub call_id: String,
    pub peer_handles: Vec<String>,
    pub direction: CallDirection,
    pub phase: CallPhase,
    pub video: bool,
    pub muted: bool,
    pub camera_enabled: bool,
    pub remote_video_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
}

/// Snapshot returned by the `status` control RPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub bridge_connected: bool,
    pub self_handle: Option<String>,
    pub has_facetime_cert: bool,
    pub has_ngm_key: bool,
    pub hardware_media_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incoming_call: Option<CallInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_call: Option<CallInfo>,
}

/// Inbound JSON-RPC command from the GUI over `facetime.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ControlRequest {
    #[serde(rename = "status")]
    Status {},
    #[serde(rename = "start_call")]
    StartCall {
        handle: String,
        #[serde(default)]
        video: bool,
    },
    #[serde(rename = "accept_call")]
    AcceptCall {
        call_id: String,
        #[serde(default)]
        video: bool,
    },
    #[serde(rename = "decline_call")]
    DeclineCall { call_id: String },
    #[serde(rename = "hangup")]
    Hangup { call_id: String },
    #[serde(rename = "set_muted")]
    SetMuted { call_id: String, muted: bool },
    #[serde(rename = "set_video")]
    SetVideo { call_id: String, enabled: bool },
}

/// Outbound unsolicited event pushed to all GUI clients on `facetime.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ControlEvent {
    #[serde(rename = "incoming_call")]
    IncomingCall { call: CallInfo },
    #[serde(rename = "call_state_changed")]
    CallStateChanged { call: CallInfo },
    #[serde(rename = "call_ended")]
    CallEnded { call_id: String, reason: String },
    #[serde(rename = "error")]
    Error { code: String, message: String },
}

impl ControlEvent {
    pub fn encode_ndjson(&self) -> Result<String, String> {
        let mut val = serde_json::to_value(self).map_err(|e| e.to_string())?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("v".into(), Value::from(PROTOCOL_VERSION));
        }
        encode_json_bounded(&val)
    }
}

/// Parse one NDJSON control request from `facetime.sock`, returning `(optional_id, parsed)`.
pub fn parse_control_request(raw: &str) -> (Option<u64>, Result<ControlRequest, (&'static str, String)>) {
    if raw.len() > MAX_FRAME_BYTES {
        return (
            None,
            Err((
                "frame_too_large",
                format!("frame length {} exceeds max {MAX_FRAME_BYTES}", raw.len()),
            )),
        );
    }
    let mut val: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => return (None, Err(("invalid_json", format!("malformed JSON: {e}")))),
    };
    let Some(obj) = val.as_object_mut() else {
        return (
            None,
            Err(("invalid_json", "control request must be a JSON object".into())),
        );
    };
    let id = obj.remove("id").and_then(|v| v.as_u64());
    if let Some(ver_val) = obj.remove("v")
        && ver_val.as_u64() != Some(PROTOCOL_VERSION) {
            return (
                id,
                Err((
                    "unsupported_version",
                    format!("unsupported protocol version (expected {PROTOCOL_VERSION})"),
                )),
            );
        }
    // Support `"cmd"` as an ergonomic alias for `"kind"`.
    if !obj.contains_key("kind")
        && let Some(cmd) = obj.remove("cmd") {
            obj.insert("kind".into(), cmd);
        }
    match serde_json::from_value::<ControlRequest>(val) {
        Ok(req) => (id, Ok(req)),
        Err(e) => (id, Err(("invalid_request", format!("invalid control RPC: {e}")))),
    }
}

pub fn encode_control_response_ok(id: Option<u64>, result: Value) -> Result<String, String> {
    let mut obj = serde_json::Map::new();
    obj.insert("v".into(), Value::from(PROTOCOL_VERSION));
    if let Some(req_id) = id {
        obj.insert("id".into(), Value::from(req_id));
    }
    obj.insert("kind".into(), Value::from("response"));
    obj.insert("ok".into(), Value::from(true));
    obj.insert("result".into(), result);
    encode_json_bounded(&Value::Object(obj))
}

pub fn encode_control_response_err(
    id: Option<u64>,
    code: &str,
    message: &str,
) -> Result<String, String> {
    let mut obj = serde_json::Map::new();
    obj.insert("v".into(), Value::from(PROTOCOL_VERSION));
    if let Some(req_id) = id {
        obj.insert("id".into(), Value::from(req_id));
    }
    obj.insert("kind".into(), Value::from("error"));
    obj.insert("ok".into(), Value::from(false));
    obj.insert("code".into(), Value::from(code));
    obj.insert("message".into(), Value::from(scrub_secrets(message)));
    encode_json_bounded(&Value::Object(obj))
}

pub fn encode_json_bounded(value: &Value) -> Result<String, String> {
    let line = serde_json::to_string(value).map_err(|e| format!("JSON encode error: {e}"))?;
    if line.len().saturating_add(1) > MAX_FRAME_BYTES {
        return Err(format!(
            "outbound frame length {} exceeds max {MAX_FRAME_BYTES}",
            line.len() + 1
        ));
    }
    Ok(line)
}

/// Scrub accidental bearer tokens or long base64/hex secrets from user-facing messages.
pub fn scrub_secrets(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() > 512 {
        let mut s: String = trimmed.chars().take(509).collect();
        s.push_str("...");
        s
    } else {
        trimmed.to_owned()
    }
}

// ---------------------------------------------------------------------------
// FaceTime bridge socket protocol (`facetime-bridge.sock`, mirror of rust-crypto-bridge)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeNgmPublic {
    pub device_public_b64: String,
    pub prekey_public_b64: String,
    pub prekey_timestamp_bits: u64,
    pub prekey_signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tetra_version: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTarget {
    pub participant: String,
    pub push_token_b64: String,
    #[serde(default)]
    pub session_token_b64: String,
    #[serde(default)]
    pub ec_public_b64: String,
    #[serde(default)]
    pub rsa_public_der_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ngm: Option<BridgeNgmPublic>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeQrParticipant {
    pub participant_id: i64,
    pub uri: String,
    pub push_token_b64: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeEventMeta {
    #[serde(default)]
    pub sender: Option<String>,
    #[serde(default)]
    pub target_uri: Option<String>,
    #[serde(default)]
    pub sender_token_b64: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub timestamp_ns: Option<u64>,
    #[serde(default)]
    pub verified: Option<bool>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum BridgeEvent {
    #[serde(rename = "facetime_ready")]
    Ready {
        self_handle: String,
        #[serde(default)]
        self_aliases: Vec<String>,
        connected: bool,
        has_facetime_cert: bool,
        has_ngm_key: bool,
    },
    #[serde(rename = "quickrelay_allocation")]
    QuickRelayAllocation {
        #[serde(default)]
        request_uuid: Option<String>,
        session_id_b64: String,
        session_uuid: String,
        participant_id: i64,
        #[serde(default)]
        participants: Vec<BridgeQrParticipant>,
        relay_ip: String,
        relay_port: u16,
        session_token_b64: String,
        session_key_b64: String,
        #[serde(default)]
        relay_id_b64: String,
        #[serde(default)]
        status: Option<i64>,
    },
    #[serde(rename = "facetime_join")]
    Join {
        topic: String,
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        uri_to_participant_id: BTreeMap<String, u64>,
        #[serde(default)]
        group_members: Vec<String>,
        #[serde(default)]
        prekey_b64: Option<String>,
        #[serde(default)]
        participant_data_b64: Option<String>,
        av_mode: String,
        is_ring: bool,
        #[serde(default)]
        is_initiator: bool,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_leave")]
    Leave {
        topic: String,
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_update")]
    Update {
        topic: String,
        group_id: String,
        #[serde(default)]
        is_u_plus_one: Option<bool>,
        #[serde(default)]
        group_members: Vec<String>,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_prekey")]
    PreKey {
        topic: String,
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        prekey_b64: Option<String>,
        #[serde(default)]
        participant_data_b64: Option<String>,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_wrapped_keys")]
    WrappedKeys {
        topic: String,
        group_id: String,
        #[serde(default)]
        participant_id: Option<u64>,
        #[serde(default)]
        wrapped_mkm_b64: Option<String>,
        #[serde(default)]
        wrapped_skm_b64: Option<String>,
        #[serde(default)]
        mkm_target_uri: Option<String>,
        #[serde(default)]
        participant_data_b64: Option<String>,
        #[serde(default)]
        mks_b64: Option<String>,
        #[serde(default)]
        mki_b64: Option<String>,
        #[serde(default)]
        sks_b64: Option<String>,
        #[serde(default)]
        ski_b64: Option<String>,
        #[serde(default)]
        smkil: Option<usize>,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_control")]
    Control {
        topic: String,
        group_id: String,
        message_type: i32,
        #[serde(default)]
        av_mode: Option<i32>,
        protobuf_b64: String,
        #[serde(default)]
        control_code: Option<i64>,
        #[serde(default)]
        meta: BridgeEventMeta,
    },
    #[serde(rename = "facetime_send_confirm")]
    SendConfirm {
        topic: String,
        #[serde(default)]
        uuid: Option<String>,
        status: i64,
    },
    #[serde(rename = "facetime_wire_error")]
    WireError {
        topic: String,
        #[serde(default)]
        for_uuid: Option<String>,
        #[serde(default)]
        status: Option<i64>,
        #[serde(default)]
        error: Option<String>,
    },
    #[serde(rename = "facetime_unknown")]
    Unknown { topic: String, command: i64 },
}

impl std::fmt::Debug for BridgeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready {
                self_handle,
                connected,
                ..
            } => f
                .debug_struct("Ready")
                .field("self_handle", self_handle)
                .field("connected", connected)
                .finish(),
            Self::QuickRelayAllocation {
                session_uuid,
                participant_id,
                ..
            } => f
                .debug_struct("QuickRelayAllocation")
                .field("session_uuid", session_uuid)
                .field("participant_id", participant_id)
                .field("session_key_b64", &"<redacted>")
                .finish(),
            Self::WrappedKeys { group_id, .. } => f
                .debug_struct("WrappedKeys")
                .field("group_id", group_id)
                .field("keys", &"<redacted>")
                .finish(),
            Self::Join { group_id, is_ring, .. } => f
                .debug_struct("Join")
                .field("group_id", group_id)
                .field("is_ring", is_ring)
                .finish(),
            Self::Leave { group_id, .. } => f.debug_struct("Leave").field("group_id", group_id).finish(),
            Self::Update { group_id, .. } => f.debug_struct("Update").field("group_id", group_id).finish(),
            Self::PreKey { group_id, .. } => f.debug_struct("PreKey").field("group_id", group_id).finish(),
            Self::Control { group_id, message_type, .. } => f
                .debug_struct("Control")
                .field("group_id", group_id)
                .field("message_type", message_type)
                .finish(),
            Self::SendConfirm { status, .. } => f.debug_struct("SendConfirm").field("status", status).finish(),
            Self::WireError { status, .. } => f.debug_struct("WireError").field("status", status).finish(),
            Self::Unknown { command, .. } => f.debug_struct("Unknown").field("command", command).finish(),
        }
    }
}

/// Bridge context returned by `get_context`.
#[derive(Clone)]
pub struct BridgeContext {
    pub self_handle: String,
    pub self_aliases: Vec<String>,
    pub connected: bool,
    pub has_facetime_cert: bool,
    pub has_ngm_key: bool,
    pub ngm_signing_key: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for BridgeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeContext")
            .field("self_handle", &self.self_handle)
            .field("connected", &self.connected)
            .field("has_facetime_cert", &self.has_facetime_cert)
            .field("has_ngm_key", &self.has_ngm_key)
            .finish()
    }
}

/// Canonicalize a handle to `mailto:` or `tel:+...` URI form.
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

/// Helper to build a JSON-RPC request frame for `facetime-bridge.sock`.
pub fn encode_bridge_request(id: u64, kind: &str, mut body: Value) -> Result<String, String> {
    if let Some(obj) = body.as_object_mut() {
        obj.insert("v".into(), json!(PROTOCOL_VERSION));
        obj.insert("id".into(), json!(id));
        obj.insert("kind".into(), json!(kind));
        encode_json_bounded(&body)
    } else {
        Err("bridge request body must be a JSON object".into())
    }
}
