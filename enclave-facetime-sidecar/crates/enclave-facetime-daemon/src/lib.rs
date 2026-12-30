//! Isolated FaceTime Audio/Video sidecar daemon for `enclave-blood`.
//!
//! Keeps RTP/SRTP/SFrame/QuickRelay networking and PipeWire/V4L2 audio/video
//! pipelines strictly separated from `enclave-imagent` (DB + BlastDoor) and
//! `rust-crypto-bridge` (APNs/IDS/PQ3 credentials).

#![forbid(unsafe_code)]

pub mod bridge_client;
pub mod manager;
pub mod protocol;
pub mod server;
pub mod transport;

pub use bridge_client::{SignalingBridge, UnixBridgeClient};
pub use manager::{FaceTimeManager, SessionSignal};
pub use protocol::{
    BridgeContext, BridgeEvent, BridgeEventMeta, BridgeNgmPublic, BridgeQrParticipant,
    BridgeTarget, CallDirection, CallInfo, CallPhase, ControlEvent, ControlRequest, DaemonStatus,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
pub use server::{MAX_CONTROL_CLIENTS, run_control_server};
pub use transport::unix_socket::ShutdownSignal;
