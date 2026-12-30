//! Apple QuickRelay wire framing:
//! - Variable-bitfield [`QrMessage`] headers, stacked sub-packet framing, and HBH payloads
//! - `GET /QR/Indications` length-prefixed (`u16` at `[2..4]`) streaming decoder
//! - 4-byte TURN `ChannelData` framing for 1:1 relay fallback
//! - Apple `IDS` QPod `LinkMessage` (commands `4` & `6`) and simplified STUN binding codec

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hmac::{Hmac, Mac};
use prost::Message;
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::error::{FaceTimeError, Result};
use crate::keys::QuickRelayKeys;
use crate::proto::qr::{IdsqrProtoH3Message, PsidsLinkHbhEncryptedPayload};

type HmacSha1 = Hmac<Sha1>;

/// Bitmask flags for the 16-bit [`QrMessageHeader`] control word.
pub mod qr_flags {
    pub const HAS_PARTICIPANT_ID: u16 = 1 << 0;
    pub const HAS_PRIMARY_STREAM_ID: u16 = 1 << 1;
    pub const HAS_SECONDARY_STREAM_ID: u16 = 1 << 2;
    pub const HAS_LINK_ID: u16 = 1 << 3;
    pub const HAS_PRIORITY: u16 = 1 << 4;
    pub const HAS_SEQUENCE: u16 = 1 << 5;
    pub const IS_HBH_ENCRYPTED: u16 = 1 << 6;
    pub const IS_STACKED: u16 = 1 << 7;
    pub const VERSION_SHIFT: u16 = 12;
    pub const VERSION_MASK: u16 = 0xf000;
    pub const DEFAULT_VERSION: u8 = 1;
}

/// Variable-bitfield header carried inside QuickRelay QPod datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMessageHeader {
    pub version: u8,
    pub participant_id: Option<u64>,
    pub primary_stream_id: Option<u16>,
    pub secondary_stream_id: Option<u16>,
    pub link_id: Option<u16>,
    pub priority: Option<u8>,
    pub sequence: Option<u16>,
    pub hbh_encrypted: bool,
    pub stacked: bool,
}

impl Default for QrMessageHeader {
    fn default() -> Self {
        Self {
            version: qr_flags::DEFAULT_VERSION,
            participant_id: None,
            primary_stream_id: None,
            secondary_stream_id: None,
            link_id: None,
            priority: None,
            sequence: None,
            hbh_encrypted: false,
            stacked: false,
        }
    }
}

impl QrMessageHeader {
    /// Compute the 16-bit wire bitfield word for this header.
    pub fn flags_word(&self) -> u16 {
        let mut word = ((self.version as u16) << qr_flags::VERSION_SHIFT) & qr_flags::VERSION_MASK;
        if self.participant_id.is_some() {
            word |= qr_flags::HAS_PARTICIPANT_ID;
        }
        if self.primary_stream_id.is_some() {
            word |= qr_flags::HAS_PRIMARY_STREAM_ID;
        }
        if self.secondary_stream_id.is_some() {
            word |= qr_flags::HAS_SECONDARY_STREAM_ID;
        }
        if self.link_id.is_some() {
            word |= qr_flags::HAS_LINK_ID;
        }
        if self.priority.is_some() {
            word |= qr_flags::HAS_PRIORITY;
        }
        if self.sequence.is_some() {
            word |= qr_flags::HAS_SEQUENCE;
        }
        if self.hbh_encrypted {
            word |= qr_flags::IS_HBH_ENCRYPTED;
        }
        if self.stacked {
            word |= qr_flags::IS_STACKED;
        }
        word
    }

    /// Encoded byte length of this header.
    pub fn encoded_len(&self) -> usize {
        2 + if self.participant_id.is_some() { 8 } else { 0 }
            + if self.primary_stream_id.is_some() { 2 } else { 0 }
            + if self.secondary_stream_id.is_some() { 2 } else { 0 }
            + if self.link_id.is_some() { 2 } else { 0 }
            + if self.priority.is_some() { 1 } else { 0 }
            + if self.sequence.is_some() { 2 } else { 0 }
    }

    /// Encode header into a fixed stack buffer (`([u8; 19], len)`), avoiding heap allocation.
    pub(crate) fn encode_stack(&self) -> ([u8; 19], usize) {
        let mut buf = [0u8; 19];
        buf[0..2].copy_from_slice(&self.flags_word().to_be_bytes());
        let mut offset = 2usize;
        if let Some(pid) = self.participant_id {
            buf[offset..offset + 8].copy_from_slice(&pid.to_be_bytes());
            offset += 8;
        }
        if let Some(sid) = self.primary_stream_id {
            buf[offset..offset + 2].copy_from_slice(&sid.to_be_bytes());
            offset += 2;
        }
        if let Some(sid2) = self.secondary_stream_id {
            buf[offset..offset + 2].copy_from_slice(&sid2.to_be_bytes());
            offset += 2;
        }
        if let Some(lid) = self.link_id {
            buf[offset..offset + 2].copy_from_slice(&lid.to_be_bytes());
            offset += 2;
        }
        if let Some(prio) = self.priority {
            buf[offset] = prio;
            offset += 1;
        }
        if let Some(seq) = self.sequence {
            buf[offset..offset + 2].copy_from_slice(&seq.to_be_bytes());
            offset += 2;
        }
        (buf, offset)
    }

    /// Encode header into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let (buf, len) = self.encode_stack();
        out.extend_from_slice(&buf[..len]);
    }

    /// Decode header from the start of `bytes`, returning `(header, consumed_bytes)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 2 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 2,
                actual: bytes.len(),
            });
        }
        let word = u16::from_be_bytes([bytes[0], bytes[1]]);
        let version = ((word & qr_flags::VERSION_MASK) >> qr_flags::VERSION_SHIFT) as u8;
        if version == 0 {
            return Err(FaceTimeError::MalformedPacket(
                "QRMessage header version cannot be 0".into(),
            ));
        }

        let mut offset = 2usize;

        let participant_id = if (word & qr_flags::HAS_PARTICIPANT_ID) != 0 {
            require_len(bytes, offset + 8)?;
            let v = u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
            offset += 8;
            Some(v)
        } else {
            None
        };

        let primary_stream_id = if (word & qr_flags::HAS_PRIMARY_STREAM_ID) != 0 {
            require_len(bytes, offset + 2)?;
            let v = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            Some(v)
        } else {
            None
        };

        let secondary_stream_id = if (word & qr_flags::HAS_SECONDARY_STREAM_ID) != 0 {
            require_len(bytes, offset + 2)?;
            let v = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            Some(v)
        } else {
            None
        };

        let link_id = if (word & qr_flags::HAS_LINK_ID) != 0 {
            require_len(bytes, offset + 2)?;
            let v = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            Some(v)
        } else {
            None
        };

        let priority = if (word & qr_flags::HAS_PRIORITY) != 0 {
            require_len(bytes, offset + 1)?;
            let v = bytes[offset];
            offset += 1;
            Some(v)
        } else {
            None
        };

        let sequence = if (word & qr_flags::HAS_SEQUENCE) != 0 {
            require_len(bytes, offset + 2)?;
            let v = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            offset += 2;
            Some(v)
        } else {
            None
        };

        Ok((
            Self {
                version,
                participant_id,
                primary_stream_id,
                secondary_stream_id,
                link_id,
                priority,
                sequence,
                hbh_encrypted: (word & qr_flags::IS_HBH_ENCRYPTED) != 0,
                stacked: (word & qr_flags::IS_STACKED) != 0,
            },
            offset,
        ))
    }
}

/// Complete Apple QuickRelay QPod datagram (`QrMessageHeader || payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMessage {
    pub header: QrMessageHeader,
    pub payload: Vec<u8>,
}

impl QrMessage {
    /// Create a single-packet (non-stacked) `QrMessage`.
    pub fn new(header: QrMessageHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    /// Encode this `QrMessage` into raw datagram bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header.encoded_len() + self.payload.len());
        self.header.encode_into(&mut out);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a `QrMessage` from raw datagram bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (header, consumed) = QrMessageHeader::decode(bytes)?;
        Ok(Self {
            header,
            payload: bytes[consumed..].to_vec(),
        })
    }

    /// Build a stacked `QrMessage` carrying multiple length-prefixed (`u16` big-endian)
    /// sub-packets in one QPod datagram.
    pub fn from_stacked_packets(mut header: QrMessageHeader, packets: &[&[u8]]) -> Result<Self> {
        header.stacked = true;
        let mut total = 0usize;
        for pkt in packets {
            if pkt.len() > u16::MAX as usize {
                return Err(FaceTimeError::InvalidArgument(format!(
                    "stacked sub-packet exceeds u16::MAX ({} bytes)",
                    pkt.len()
                )));
            }
            total = total
                .checked_add(2 + pkt.len())
                .ok_or_else(|| FaceTimeError::InvalidArgument("stacked payload overflow".into()))?;
        }
        let mut payload = Vec::with_capacity(total);
        for pkt in packets {
            payload.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
            payload.extend_from_slice(pkt);
        }
        Ok(Self { header, payload })
    }

    /// Iterate individual sub-packet slices without allocating or cloning payload bytes.
    ///
    /// Validates all stacked frame boundaries before invoking `f` so malformed stacked
    /// datagrams stay atomic and never trigger partial side effects.
    pub(crate) fn for_each_packet(&self, mut f: impl FnMut(&[u8])) -> Result<()> {
        if !self.header.stacked {
            f(&self.payload);
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < self.payload.len() {
            if self.payload.len() - offset < 2 {
                return Err(FaceTimeError::MalformedPacket(
                    "truncated length prefix in stacked QRMessage".into(),
                ));
            }
            let len = u16::from_be_bytes([self.payload[offset], self.payload[offset + 1]]) as usize;
            offset += 2;
            if self.payload.len() - offset < len {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + len,
                    actual: self.payload.len(),
                });
            }
            offset += len;
        }
        let mut offset = 0usize;
        while offset < self.payload.len() {
            let len = u16::from_be_bytes([self.payload[offset], self.payload[offset + 1]]) as usize;
            offset += 2;
            f(&self.payload[offset..offset + len]);
            offset += len;
        }
        Ok(())
    }

    /// Extract individual packets (splits stacked `[u16_be len][bytes]` frames when `header.stacked`,
    /// or returns `[payload]` for single-packet datagrams).
    pub fn unpack_packets(&self) -> Result<Vec<Vec<u8>>> {
        if !self.header.stacked {
            return Ok(vec![self.payload.clone()]);
        }
        let mut out = Vec::new();
        self.for_each_packet(|pkt| out.push(pkt.to_vec()))?;
        Ok(out)
    }

    /// Encrypt this message's payload Hop-by-Hop with `QR-HBH-KDF` outbound AES-256-GCM,
    /// wrapping it in `PsidsLinkHbhEncryptedPayload` and setting `header.hbh_encrypted = true`.
    pub fn encrypt_hbh(&self, keys: &QuickRelayKeys, nonce: [u8; 12]) -> Result<Self> {
        let mut enc_header = self.header.clone();
        enc_header.hbh_encrypted = true;
        let (aad_buf, aad_len) = enc_header.encode_stack();

        let hbh_proto = keys.encrypt_hbh_outbound(nonce, &self.payload, &aad_buf[..aad_len])?;
        let mut encoded = Vec::with_capacity(hbh_proto.encoded_len());
        hbh_proto.encode(&mut encoded)?;
        Ok(Self {
            header: enc_header,
            payload: encoded,
        })
    }

    /// Decrypt an inbound Hop-by-Hop encrypted `QrMessage` using `QR-HBH-KDF` inbound key.
    pub fn decrypt_hbh(&self, keys: &QuickRelayKeys) -> Result<Self> {
        if !self.header.hbh_encrypted {
            return Ok(self.clone());
        }
        let (aad_buf, aad_len) = self.header.encode_stack();

        let hbh_proto = PsidsLinkHbhEncryptedPayload::decode(self.payload.as_slice())?;
        let plaintext = keys.decrypt_hbh_inbound(&hbh_proto, &aad_buf[..aad_len])?;

        let mut clear_header = self.header.clone();
        clear_header.hbh_encrypted = false;
        Ok(Self {
            header: clear_header,
            payload: plaintext,
        })
    }
}

fn require_len(buf: &[u8], expected: usize) -> Result<()> {
    if buf.len() < expected {
        Err(FaceTimeError::PacketTooShort {
            expected,
            actual: buf.len(),
        })
    } else {
        Ok(())
    }
}

// ============================================================================
// GET /QR/Indications Length-Prefixed Framing (u16 length at bytes [2..4])
// ============================================================================

/// Encode an `IdsqrProtoH3Message` into the 4-byte-framed `GET /QR/Indications` wire format
/// (`[flags=0x01, reserved=0x00, len_be_hi, len_be_lo, proto_bytes...]`).
pub fn encode_indication_frame(msg: &IdsqrProtoH3Message) -> Result<Vec<u8>> {
    let encoded_len = msg.encoded_len();
    if encoded_len > u16::MAX as usize {
        return Err(FaceTimeError::InvalidArgument(format!(
            "indication payload exceeds u16::MAX ({encoded_len} bytes)"
        )));
    }
    let mut out = Vec::with_capacity(4 + encoded_len);
    out.push(0x01);
    out.push(0x00);
    out.extend_from_slice(&(encoded_len as u16).to_be_bytes());
    msg.encode(&mut out)?;
    Ok(out)
}

/// Incremental streaming decoder for `GET /QR/Indications` HTTP/3 body chunks.
#[derive(Debug, Default)]
pub struct IndicationStreamDecoder {
    buf: Vec<u8>,
}

impl IndicationStreamDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Feed a newly received HTTP/3 chunk and decode every complete `IdsqrProtoH3Message`.
    ///
    /// A frame with an undecodable body is skipped so it cannot wedge the long-lived stream.
    /// The error is returned only if the chunk yielded no valid message.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<IdsqrProtoH3Message>> {
        self.buf.extend_from_slice(chunk);
        let mut messages = Vec::new();
        let mut first_error = None;
        let mut cursor = 0usize;

        while self.buf.len() - cursor >= 4 {
            let payload_len =
                u16::from_be_bytes([self.buf[cursor + 2], self.buf[cursor + 3]]) as usize;
            let frame_len = 4 + payload_len;
            if self.buf.len() - cursor < frame_len {
                break;
            }
            let decoded = IdsqrProtoH3Message::decode(&self.buf[cursor + 4..cursor + frame_len]);
            cursor += frame_len;
            match decoded {
                Ok(msg) => messages.push(msg),
                Err(e) => {
                    log::warn!("skipping undecodable QuickRelay indication: {e}");
                    first_error.get_or_insert(e);
                }
            }
        }

        if cursor == self.buf.len() {
            self.buf.clear();
            if self.buf.capacity() > 128 * 1024 {
                self.buf.shrink_to(16 * 1024);
            }
        } else if cursor > 0 {
            self.buf.drain(..cursor);
        }

        match first_error {
            Some(e) if messages.is_empty() => Err(e.into()),
            _ => Ok(messages),
        }
    }

    /// Number of buffered bytes awaiting the next chunk.
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }
}

// ============================================================================
// TURN ChannelData (4-byte header) for 1:1 U+1 Relay Fallback
// ============================================================================

/// RFC 5766 / Apple 1:1 U+1 TURN `ChannelData` packet (`channel: u16 | length: u16 | payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnChannelData {
    pub channel_number: u16,
    pub data: Vec<u8>,
}

impl TurnChannelData {
    /// Returns `true` if `bytes` has a valid TURN ChannelData channel number (`0x4000..=0x7fff`).
    pub fn is_channel_data(bytes: &[u8]) -> bool {
        if bytes.len() < 4 {
            return false;
        }
        let ch = u16::from_be_bytes([bytes[0], bytes[1]]);
        (0x4000..=0x7fff).contains(&ch)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if !(0x4000..=0x7fff).contains(&self.channel_number) {
            return Err(FaceTimeError::InvalidArgument(format!(
                "TURN channel number 0x{:04x} outside 0x4000..=0x7fff",
                self.channel_number
            )));
        }
        if self.data.len() > u16::MAX as usize {
            return Err(FaceTimeError::InvalidArgument(
                "TURN ChannelData payload exceeds u16::MAX".into(),
            ));
        }
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.channel_number.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let channel_number = u16::from_be_bytes([bytes[0], bytes[1]]);
        if !(0x4000..=0x7fff).contains(&channel_number) {
            return Err(FaceTimeError::MalformedPacket(format!(
                "invalid TURN channel number 0x{channel_number:04x}"
            )));
        }
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if bytes.len() < 4 + len {
            return Err(FaceTimeError::PacketTooShort {
                expected: 4 + len,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            channel_number,
            data: bytes[4..4 + len].to_vec(),
        })
    }
}

// ============================================================================
// IDS QPod LinkMessage (Commands 4 & 6) + Simplified Apple STUN Binding Codec
// ============================================================================

/// Link signaling command IDs carried over the `IDS` QPod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum LinkMessageCommand {
    /// Peer candidate / ICE address exchange (`command = 4`).
    CandidateExchange = 4,
    /// Link binding / P2P path update (`command = 6`).
    BindingUpdate = 6,
}

/// Framed `IDS` QPod link signaling message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkMessage {
    pub command: LinkMessageCommand,
    pub link_id: u16,
    pub payload: Vec<u8>,
}

impl LinkMessage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.payload.len() > u16::MAX as usize {
            return Err(FaceTimeError::InvalidArgument(
                "LinkMessage payload exceeds u16::MAX".into(),
            ));
        }
        let mut out = Vec::with_capacity(6 + self.payload.len());
        out.extend_from_slice(&(self.command as u16).to_be_bytes());
        out.extend_from_slice(&self.link_id.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 6 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 6,
                actual: bytes.len(),
            });
        }
        let cmd_raw = u16::from_be_bytes([bytes[0], bytes[1]]);
        let command = match cmd_raw {
            4 => LinkMessageCommand::CandidateExchange,
            6 => LinkMessageCommand::BindingUpdate,
            other => {
                return Err(FaceTimeError::MalformedPacket(format!(
                    "unknown IDS LinkMessage command {other}"
                )));
            }
        };
        let link_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        if bytes.len() < 6 + len {
            return Err(FaceTimeError::PacketTooShort {
                expected: 6 + len,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            command,
            link_id,
            payload: bytes[6..6 + len].to_vec(),
        })
    }
}

/// RFC 5389 STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Simplified Apple STUN binding message with `MESSAGE-INTEGRITY` keyed by `session_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunBindingMessage {
    pub message_type: u16,
    pub transaction_id: [u8; 12],
    pub xor_mapped_address: Option<SocketAddr>,
}

impl StunBindingMessage {
    /// Encode as an RFC 5389 STUN packet with HMAC-SHA1 `MESSAGE-INTEGRITY` keyed by `session_id`.
    pub fn encode_signed(&self, session_id: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        if let Some(addr) = self.xor_mapped_address {
            encode_xor_mapped_address(&mut attrs, addr, &self.transaction_id);
        }

        // Message length includes attributes + 24-byte MESSAGE-INTEGRITY attribute (4B hdr + 20B HMAC).
        let msg_len_with_mi = (attrs.len() + 24) as u16;
        let mut out = Vec::with_capacity(20 + attrs.len() + 24);
        out.extend_from_slice(&self.message_type.to_be_bytes());
        out.extend_from_slice(&msg_len_with_mi.to_be_bytes());
        out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&self.transaction_id);
        out.extend_from_slice(&attrs);

        let mut mac = HmacSha1::new_from_slice(session_id).expect("HMAC-SHA1 accepts any key");
        mac.update(&out);
        let tag = mac.finalize().into_bytes();

        out.extend_from_slice(&STUN_ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        out.extend_from_slice(&20u16.to_be_bytes());
        out.extend_from_slice(&tag);
        out
    }

    /// Decode and verify `MESSAGE-INTEGRITY` keyed by `session_id`.
    pub fn decode_and_verify(bytes: &[u8], session_id: &[u8]) -> Result<Self> {
        if bytes.len() < 20 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 20,
                actual: bytes.len(),
            });
        }
        let message_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let msg_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let cookie = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if cookie != STUN_MAGIC_COOKIE {
            return Err(FaceTimeError::MalformedPacket(
                "invalid STUN magic cookie".into(),
            ));
        }
        if bytes.len() < 20 + msg_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: 20 + msg_len,
                actual: bytes.len(),
            });
        }
        let mut transaction_id = [0u8; 12];
        transaction_id.copy_from_slice(&bytes[8..20]);

        let mut offset = 20usize;
        let end = 20 + msg_len;
        let mut xor_mapped_address = None;
        let mut verified_mi = false;

        while offset + 4 <= end {
            let attr_type = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            let attr_len = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
            let val_start = offset + 4;
            let val_end = val_start + attr_len;
            if val_end > end {
                return Err(FaceTimeError::MalformedPacket(
                    "STUN attribute extends past message length".into(),
                ));
            }

            if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
                xor_mapped_address = Some(decode_xor_mapped_address(
                    &bytes[val_start..val_end],
                    &transaction_id,
                )?);
            } else if attr_type == STUN_ATTR_MESSAGE_INTEGRITY {
                if attr_len != 20 {
                    return Err(FaceTimeError::MalformedPacket(
                        "STUN MESSAGE-INTEGRITY must be 20 bytes".into(),
                    ));
                }
                // Adjust length header to point to the end of MESSAGE-INTEGRITY per RFC 5389 §15.4.
                let adjusted_len = ((offset - 20) + 24) as u16;
                let mut mac =
                    HmacSha1::new_from_slice(session_id).expect("HMAC-SHA1 accepts any key");
                mac.update(&bytes[0..2]);
                mac.update(&adjusted_len.to_be_bytes());
                mac.update(&bytes[4..offset]);
                let expected = mac.finalize().into_bytes();
                if bytes[val_start..val_end].ct_eq(&expected).unwrap_u8() != 1 {
                    return Err(FaceTimeError::AuthenticationFailed);
                }
                verified_mi = true;
                // RFC 5389 §15.4: attributes after MESSAGE-INTEGRITY are not covered by the HMAC
                // and must be ignored, or an attacker could append a forged mapped address.
                break;
            }

            let padded = (attr_len + 3) & !3;
            offset = val_start + padded;
        }

        if !verified_mi {
            return Err(FaceTimeError::AuthenticationFailed);
        }

        Ok(Self {
            message_type,
            transaction_id,
            xor_mapped_address,
        })
    }
}

fn encode_xor_mapped_address(out: &mut Vec<u8>, addr: SocketAddr, tx_id: &[u8; 12]) {
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out.extend_from_slice(&8u16.to_be_bytes());
            out.push(0);
            out.push(0x01); // IPv4
            out.extend_from_slice(&xport.to_be_bytes());
            let octets = v4.octets();
            for i in 0..4 {
                out.push(octets[i] ^ cookie_be[i]);
            }
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out.extend_from_slice(&20u16.to_be_bytes());
            out.push(0);
            out.push(0x02); // IPv6
            out.extend_from_slice(&xport.to_be_bytes());
            let octets = v6.octets();
            for i in 0..4 {
                out.push(octets[i] ^ cookie_be[i]);
            }
            for i in 0..12 {
                out.push(octets[4 + i] ^ tx_id[i]);
            }
        }
    }
}

fn decode_xor_mapped_address(val: &[u8], tx_id: &[u8; 12]) -> Result<SocketAddr> {
    if val.len() < 4 {
        return Err(FaceTimeError::MalformedPacket(
            "XOR-MAPPED-ADDRESS too short".into(),
        ));
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie_be = STUN_MAGIC_COOKIE.to_be_bytes();

    match family {
        0x01 if val.len() >= 8 => {
            let mut ip = [0u8; 4];
            for i in 0..4 {
                ip[i] = val[4 + i] ^ cookie_be[i];
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut ip = [0u8; 16];
            for i in 0..4 {
                ip[i] = val[4 + i] ^ cookie_be[i];
            }
            for i in 0..12 {
                ip[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => Err(FaceTimeError::MalformedPacket(
            "unsupported XOR-MAPPED-ADDRESS family or length".into(),
        )),
    }
}
