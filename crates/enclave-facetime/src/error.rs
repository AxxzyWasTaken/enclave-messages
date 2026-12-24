use thiserror::Error;

/// Unified error type for `enclave-facetime`.
#[derive(Debug, Error)]
pub enum FaceTimeError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("authentication tag verification failed")]
    AuthenticationFailed,

    #[error("signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("replay detected for packet index {0}")]
    ReplayDetected(u64),

    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    #[error("malformed packet: {0}")]
    MalformedPacket(String),

    #[error("protobuf decode error: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    #[error("protobuf encode error: {0}")]
    ProtoEncode(#[from] prost::EncodeError),

    #[error("FEC recovery failed: {0}")]
    Fec(String),

    #[error("QuickRelay transport error: {0}")]
    QuickRelay(String),

    #[error("session error: {0}")]
    Session(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, FaceTimeError>;
