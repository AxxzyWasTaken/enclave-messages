//! `enclave-crypto-bridge` — Audited Rust cryptography & macOS 27.2 protocol
//! worker for `enclave-blood`.
//!
//! Security boundary:
//! - Production cryptography (`PQ3` Tetra, `pair-ec` NGM-EC, O(1) Group Sender
//!   Keys, CloudKit PCS, MMCS v1/v2, SEP BAA, Key Transparency, StatusKit, TLS
//!   1.3 via `imsg`) remains strictly inside this Rust worker.
//! - Talks strictly typed, size-bounded NDJSON v1 (`v = 1`, max `1 MiB`) over
//!   stdin/stdout or a mode-`0600` `SO_PEERCRED`-verified Unix domain socket.

#![forbid(unsafe_code)]

pub mod auth;
pub mod cloudkit_bridge;
pub mod ecosystem;
pub mod error;
pub mod facetime_bridge;
pub mod live_courier;
pub mod mmcs_bridge;
pub mod protocol;
pub mod sender_key_wire;
pub mod session;
pub mod sync_commands;
pub mod transport;
pub mod worker;

pub use auth::AuthStatusSnapshot;
pub use cloudkit_bridge::{
    MiCZone, RecoverableDeleteRecord, RemoteRecordStagingRow, ScheduledMessageCloudRecord,
    WiredCloudKitBridge, ZoneStagingBatch, ALL_MIC_ZONES, RECENTLY_DELETED_RETENTION_SECS,
    RECOVERABLE_MESSAGE_DELETE_ZONE, SCHEDULED_MESSAGE_ZONE,
};
pub use ecosystem::{
    format_public_kt_fingerprint_bound, FocusAvailabilityView, PeerKtStatus, PreparedSmsRelaySend,
    SmsRelayStatusSnapshot, WiredKeyTransparency, WiredSmsRelay, WiredStatusKit,
};
pub use error::{scrub_secrets, BridgeError, BridgeResult};
pub use facetime_bridge::{
    FaceTimeBridgeEvent, FaceTimeBridgeRequest, FtDeviceTarget, FtEventMetaWire, FtNgmDevicePublic,
    FtQrParticipant, FACETIME_BRIDGE_MAX_FRAME_BYTES, MAX_CONCURRENT_FACETIME_CLIENTS,
};
pub use mmcs_bridge::{
    MmcsDownloadAttempt, MmcsRefreshProvider, MmcsRefreshTokenSummary, PreparedMmcsUploadSummary,
    WiredMmcsVault, MAX_MMCS_REFRESH_ATTEMPTS,
};
pub use protocol::{
    decode_core_bridge_event, encode_json_frame, parse_bridge_request,
    parse_bridge_request_with_id, BridgeEvent, BridgeOutbound, BridgeRequest, BridgeResponse,
    DeliveryStatusTag, EncryptionTier, KeyVerificationState, KtTreeHeadInput, PeerReachability,
    ReactionWireTag, ServiceKind, SmsMediaPartInput, StickerDescriptor, BRIDGE_MAX_FRAME_BYTES,
    BRIDGE_PROTOCOL_VERSION, MAX_SMS_MEDIA_PARTS, MAX_SMS_MEDIA_PART_BYTES,
};
pub use sender_key_wire::{
    PendingSenderKeyBundle, SealedGroupPayload, SenderKeyDistributionSummary,
    SenderKeyIngestSummary, WiredSenderKeyEngine, DEFAULT_SENDER_KEY_THRESHOLD,
};
pub use session::{BridgeSession, LiveCourierState, SessionHealthSnapshot, TransportMode};
pub use worker::{BridgeWorker, WorkerMode, MAX_CONCURRENT_SOCKET_CLIENTS};
#[cfg(unix)]
pub use worker::{ServerOptions, ShutdownSignal};
