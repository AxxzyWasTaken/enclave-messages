//! Apple FaceTime Audio RTP framing:
//! - `PT 104` AAC-ELD 24 kHz (20 ms frames), `PT 101` AAC-ELD 48 kHz (10 ms frames),
//!   `PT 13` Comfort Noise (CN), `PT 108` EVS recognition
//! - `PT 20` RFC 2198 RED packetizer & deduplicating depacketizer
//! - `AudioParser` 1-byte length-prefixed sub-frame codec
//! - `FTAudioControlData` RTP header extension (AFRC congestion/delay/loss feedback)

use std::collections::VecDeque;

use crate::error::{FaceTimeError, Result};
use crate::srtp::{build_rtp_packet, parse_rtp_header};

/// Comfort Noise RTP payload type.
pub const PT_CN: u8 = 13;

/// RFC 2198 Redundant Audio Data RTP payload type used by Apple AVConference.
pub const PT_RED: u8 = 20;

/// AAC-ELD 48 kHz RTP payload type (10 ms frames; `sysa` group 4 & `microphone_u1` bit 6).
pub const PT_AAC_ELD_48KHZ: u8 = 101;

/// AAC-ELD 24 kHz RTP payload type (20 ms frames; `micr` group 2 & `microphone_u1` bit 0).
pub const PT_AAC_ELD_24KHZ: u8 = 104;

/// 3GPP EVS 24 kHz RTP payload type (`micr` group 2 & `microphone_u1` bit 1).
pub const PT_EVS_24KHZ: u8 = 108;

/// RTP clock rate for FaceTime `micr` stream group 2 (24 kHz).
pub const AUDIO_CLOCK_24KHZ: u32 = 24_000;

/// RTP clock rate for FaceTime `sysa` / 48 kHz AAC-ELD (48 kHz).
pub const AUDIO_CLOCK_48KHZ: u32 = 48_000;

/// RTP ticks per audio frame: 20 ms at 24 kHz (PT 104 / PT 108) and 10 ms at 48 kHz (PT 101).
const SAMPLES_PER_FRAME: u32 = 480;

/// RTP header extension profile ID for `FTAudioControlData`.
pub const FT_AUDIO_CONTROL_EXT_PROFILE: u16 = 0xbede;

/// Single-byte RFC 5285 extension element ID for `FTAudioControlData`.
pub const FT_AUDIO_CONTROL_EXT_ID: u8 = 1;

/// One audio block extracted from an RFC 2198 RED (`PT 20`) or raw audio RTP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedAudioBlock {
    pub payload_type: u8,
    pub timestamp: u32,
    pub is_primary: bool,
    pub data: Vec<u8>,
}

/// RFC 2198 RED (`PT 20`) packetizer maintaining a short history of prior frames.
#[derive(Debug, Clone)]
pub struct RedPacketizer {
    max_redundant: usize,
    history: VecDeque<(u8, u32, Vec<u8>)>,
}

impl RedPacketizer {
    /// Create a RED packetizer carrying up to `max_redundant` previous audio frames per packet.
    pub fn new(max_redundant: usize) -> Self {
        Self {
            max_redundant,
            history: VecDeque::with_capacity(max_redundant + 1),
        }
    }

    /// Encode `primary_data` alongside buffered prior frames into an RFC 2198 RED payload.
    ///
    /// Any historical frame whose timestamp offset exceeds 14 bits (`16383`) or length exceeds
    /// 10 bits (`1023`) is omitted from the redundant headers to preserve RFC 2198 compliance.
    pub fn packetize(
        &mut self,
        primary_pt: u8,
        primary_ts: u32,
        primary_data: &[u8],
    ) -> Result<Vec<u8>> {
        if primary_pt > 0x7f {
            return Err(FaceTimeError::InvalidArgument(format!(
                "RTP payload type {primary_pt} exceeds 7 bits"
            )));
        }

        let mut usable_redundant: Vec<(u8, u16, &[u8])> = Vec::new();
        for (pt, ts, bytes) in &self.history {
            let offset = primary_ts.wrapping_sub(*ts);
            if offset <= 0x3fff && bytes.len() <= 0x03ff {
                usable_redundant.push((*pt, offset as u16, bytes.as_slice()));
            }
        }

        let header_size = usable_redundant.len() * 4 + 1;
        let red_body_size: usize = usable_redundant.iter().map(|(_, _, b)| b.len()).sum();
        let mut out = Vec::with_capacity(header_size + red_body_size + primary_data.len());

        for &(pt, ts_offset, bytes) in &usable_redundant {
            let len = bytes.len() as u16;
            // F=1 | block PT (7) | timestamp offset (14) | block length (10)
            out.push(0x80 | (pt & 0x7f));
            out.push(((ts_offset >> 6) & 0xff) as u8);
            out.push((((ts_offset & 0x3f) << 2) | ((len >> 8) & 0x03)) as u8);
            out.push((len & 0xff) as u8);
        }
        // F=0 | primary PT (7)
        out.push(primary_pt & 0x7f);

        for (_, _, bytes) in &usable_redundant {
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(primary_data);

        if self.max_redundant > 0 {
            if self.history.len() == self.max_redundant {
                self.history.pop_front();
            }
            self.history
                .push_back((primary_pt, primary_ts, primary_data.to_vec()));
        }

        Ok(out)
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }
}

/// Stateless RFC 2198 RED depacketizer parsing all redundant and primary blocks in order.
pub fn depacketize_red(base_timestamp: u32, payload: &[u8]) -> Result<Vec<RedAudioBlock>> {
    if payload.is_empty() {
        return Err(FaceTimeError::PacketTooShort {
            expected: 1,
            actual: 0,
        });
    }

    // (payload_type, timestamp_offset, optional_length_for_redundant_blocks)
    let mut headers: Vec<(u8, u32, Option<usize>)> = Vec::new();
    let mut offset = 0usize;

    loop {
        if offset >= payload.len() {
            return Err(FaceTimeError::MalformedPacket(
                "unterminated RFC 2198 RED header list".into(),
            ));
        }
        let b0 = payload[offset];
        let pt = b0 & 0x7f;
        let has_more = (b0 & 0x80) != 0;

        if has_more {
            if offset + 4 > payload.len() {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + 4,
                    actual: payload.len(),
                });
            }
            let b1 = payload[offset + 1] as u32;
            let b2 = payload[offset + 2] as u32;
            let b3 = payload[offset + 3] as u32;
            let ts_offset = (b1 << 6) | ((b2 >> 2) & 0x3f);
            let block_len = (((b2 & 0x03) << 8) | b3) as usize;
            headers.push((pt, ts_offset, Some(block_len)));
            offset += 4;
        } else {
            headers.push((pt, 0, None));
            offset += 1;
            break;
        }
    }

    let mut blocks = Vec::with_capacity(headers.len());
    for (pt, ts_offset, maybe_len) in headers {
        match maybe_len {
            Some(len) => {
                if offset + len > payload.len() {
                    return Err(FaceTimeError::PacketTooShort {
                        expected: offset + len,
                        actual: payload.len(),
                    });
                }
                blocks.push(RedAudioBlock {
                    payload_type: pt,
                    timestamp: base_timestamp.wrapping_sub(ts_offset),
                    is_primary: false,
                    data: payload[offset..offset + len].to_vec(),
                });
                offset += len;
            }
            None => {
                blocks.push(RedAudioBlock {
                    payload_type: pt,
                    timestamp: base_timestamp,
                    is_primary: true,
                    data: payload[offset..].to_vec(),
                });
                offset = payload.len();
            }
        }
    }

    Ok(blocks)
}

/// Stateful RFC 2198 RED depacketizer with `(payload_type, timestamp)` deduplication so
/// recovered redundant blocks are delivered exactly once.
#[derive(Debug)]
pub struct RedDepacketizer {
    seen_capacity: usize,
    seen: VecDeque<(u8, u32)>,
}

impl Default for RedDepacketizer {
    fn default() -> Self {
        Self::new(64)
    }
}

impl RedDepacketizer {
    pub fn new(seen_capacity: usize) -> Self {
        Self {
            seen_capacity: seen_capacity.max(1),
            seen: VecDeque::with_capacity(seen_capacity.max(1)),
        }
    }

    /// Depacketize an incoming RED (`PT 20`) payload and return only previously unseen blocks
    /// (oldest recovered redundant blocks first, primary block last).
    pub fn depacketize_unique(
        &mut self,
        base_timestamp: u32,
        payload: &[u8],
    ) -> Result<Vec<RedAudioBlock>> {
        let blocks = depacketize_red(base_timestamp, payload)?;
        let mut unique = Vec::with_capacity(blocks.len());
        for block in blocks {
            let key = (block.payload_type, block.timestamp);
            if !self.seen.contains(&key) {
                if self.seen.len() == self.seen_capacity {
                    self.seen.pop_front();
                }
                self.seen.push_back(key);
                unique.push(block);
            }
        }
        Ok(unique)
    }

    /// Record a non-RED audio frame timestamp so a subsequent redundant copy is deduplicated.
    pub fn mark_seen(&mut self, payload_type: u8, timestamp: u32) {
        let key = (payload_type, timestamp);
        if !self.seen.contains(&key) {
            if self.seen.len() == self.seen_capacity {
                self.seen.pop_front();
            }
            self.seen.push_back(key);
        }
    }
}

/// Apple AVConference `AudioParser`: encodes and parses 1-byte length-prefixed audio sub-frames
/// (`[len: u8, sub_frame[0..len]]*`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AudioParser;

impl AudioParser {
    /// Pack one or more audio sub-frames with 1-byte length prefixes.
    pub fn encode_subframes(subframes: &[&[u8]]) -> Result<Vec<u8>> {
        let mut total = 0usize;
        for frame in subframes {
            if frame.is_empty() || frame.len() > u8::MAX as usize {
                return Err(FaceTimeError::InvalidArgument(format!(
                    "audio sub-frame length must be in 1..=255, got {}",
                    frame.len()
                )));
            }
            total += 1 + frame.len();
        }
        let mut out = Vec::with_capacity(total);
        for frame in subframes {
            out.push(frame.len() as u8);
            out.extend_from_slice(frame);
        }
        Ok(out)
    }

    /// Parse 1-byte length-prefixed audio sub-frames (`[len: u8, frame_bytes[0..len]]*`).
    pub fn parse_subframes(payload: &[u8]) -> Result<Vec<Vec<u8>>> {
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < payload.len() {
            let len = payload[offset] as usize;
            offset += 1;
            if len == 0 {
                return Err(FaceTimeError::MalformedPacket(
                    "zero-length sub-frame in AudioParser payload".into(),
                ));
            }
            if offset + len > payload.len() {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + len,
                    actual: payload.len(),
                });
            }
            frames.push(payload[offset..offset + len].to_vec());
            offset += len;
        }
        Ok(frames)
    }
}

/// Apple 1:1 U+1 `FTAudioControlData` RTP header extension (AFRC delay/loss/rate feedback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FtAudioControlData {
    /// Voice Activity Detection flag.
    pub voice_activity: bool,
    /// Discontinuous Transmission (DTX) / Comfort Noise active flag.
    pub dtx_active: bool,
    /// Whether RED redundancy is active on the stream.
    pub red_active: bool,
    /// Audio level in `-dBov` (`0..=127`, where `127` is digital silence).
    pub audio_level_dbov: u8,
    /// Estimated one-way delay in milliseconds (AFRC feedback).
    pub owd_ms: u16,
    /// Observed packet loss in permille (`0..=1000`).
    pub packet_loss_permille: u16,
    /// Target audio bitrate in kbps.
    pub target_bitrate_kbps: u16,
    /// Last received audio RTP sequence number echoed for AFRC RTT/loss calculation.
    pub feedback_sequence: u16,
}

impl FtAudioControlData {
    /// Raw payload length of `FTAudioControlData` inside the RTP extension element.
    pub const WIRE_LEN: usize = 10;

    /// Encode raw 10-byte `FTAudioControlData` payload.
    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut flags = 0u8;
        if self.voice_activity {
            flags |= 0x01;
        }
        if self.dtx_active {
            flags |= 0x02;
        }
        if self.red_active {
            flags |= 0x04;
        }
        let mut out = [0u8; Self::WIRE_LEN];
        out[0] = flags;
        out[1] = self.audio_level_dbov & 0x7f;
        out[2..4].copy_from_slice(&self.owd_ms.to_be_bytes());
        out[4..6].copy_from_slice(&self.packet_loss_permille.to_be_bytes());
        out[6..8].copy_from_slice(&self.target_bitrate_kbps.to_be_bytes());
        out[8..10].copy_from_slice(&self.feedback_sequence.to_be_bytes());
        out
    }

    /// Decode raw 10-byte `FTAudioControlData` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: Self::WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let flags = bytes[0];
        Ok(Self {
            voice_activity: (flags & 0x01) != 0,
            dtx_active: (flags & 0x02) != 0,
            red_active: (flags & 0x04) != 0,
            audio_level_dbov: bytes[1] & 0x7f,
            owd_ms: u16::from_be_bytes([bytes[2], bytes[3]]),
            packet_loss_permille: u16::from_be_bytes([bytes[4], bytes[5]]),
            target_bitrate_kbps: u16::from_be_bytes([bytes[6], bytes[7]]),
            feedback_sequence: u16::from_be_bytes([bytes[8], bytes[9]]),
        })
    }

    /// Wrap inside an RFC 5285 one-byte RTP header extension element (`[id<<4 | (len-1), body...]`).
    pub fn encode_rtp_extension_bytes(&self) -> Vec<u8> {
        let body = self.encode();
        let mut ext = Vec::with_capacity(1 + body.len());
        ext.push((FT_AUDIO_CONTROL_EXT_ID << 4) | ((body.len() - 1) as u8));
        ext.extend_from_slice(&body);
        ext
    }

    /// Extract `FTAudioControlData` from an RFC 5285 one-byte RTP header extension payload.
    pub fn decode_from_rtp_extension(ext_bytes: &[u8]) -> Result<Option<Self>> {
        let mut offset = 0usize;
        while offset < ext_bytes.len() {
            let hdr = ext_bytes[offset];
            if hdr == 0 {
                offset += 1;
                continue;
            }
            let id = hdr >> 4;
            if id == 15 {
                break; // RFC 8285 §4.2: reserved, stop processing.
            }
            let len = ((hdr & 0x0f) as usize) + 1;
            offset += 1;
            if offset + len > ext_bytes.len() {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + len,
                    actual: ext_bytes.len(),
                });
            }
            if id == FT_AUDIO_CONTROL_EXT_ID && len >= Self::WIRE_LEN {
                return Ok(Some(Self::decode(&ext_bytes[offset..offset + len])?));
            }
            offset += len;
        }
        Ok(None)
    }
}

/// Decoded audio frames and metadata yielded from an incoming RTP audio packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAudioPacket {
    pub ssrc: u32,
    pub sequence_number: u16,
    pub control_data: Option<FtAudioControlData>,
    pub frames: Vec<DecodedAudioFrame>,
}

/// Single decoded audio frame ready for `libfdk-aac` / comfort-noise decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAudioFrame {
    pub payload_type: u8,
    pub timestamp: u32,
    pub recovered_from_red: bool,
    pub data: Vec<u8>,
}

/// Stateful Audio RTP packetizer supporting AAC-ELD (`PT 104` / `PT 101`), CN (`PT 13`),
/// optional RFC 2198 RED (`PT 20`), `AudioParser` framing, and `FTAudioControlData`.
#[derive(Debug)]
pub struct AudioRtpSender {
    ssrc: u32,
    next_seq: u16,
    use_red: bool,
    use_length_prefix: bool,
    red: RedPacketizer,
}

impl AudioRtpSender {
    pub fn new(ssrc: u32, use_red: bool, use_length_prefix: bool) -> Self {
        Self {
            ssrc,
            next_seq: 1,
            use_red,
            use_length_prefix,
            red: RedPacketizer::new(if use_red { 2 } else { 0 }),
        }
    }

    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Build an outbound audio RTP packet (unencrypted plaintext RTP ready for SRTP).
    pub fn build_packet(
        &mut self,
        payload_type: u8,
        timestamp: u32,
        frame: &[u8],
        control_data: Option<&FtAudioControlData>,
    ) -> Result<Vec<u8>> {
        // Comfort noise is a bare SID payload; `AudioRtpReceiver` never expects a prefix on it.
        let framed = if self.use_length_prefix && payload_type != PT_CN {
            AudioParser::encode_subframes(&[frame])?
        } else {
            frame.to_vec()
        };

        let (wire_pt, wire_payload) = if self.use_red {
            (PT_RED, self.red.packetize(payload_type, timestamp, &framed)?)
        } else {
            (payload_type, framed)
        };

        let ext_bytes = control_data.map(FtAudioControlData::encode_rtp_extension_bytes);
        let ext_ref = ext_bytes
            .as_deref()
            .map(|b| (FT_AUDIO_CONTROL_EXT_PROFILE, b));

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        Ok(build_rtp_packet(
            wire_pt,
            false,
            seq,
            timestamp,
            self.ssrc,
            ext_ref,
            &wire_payload,
        ))
    }
}

/// Stateful Audio RTP receiver handling RED depacketization, `AudioParser` sub-frames,
/// and `FTAudioControlData` extension extraction.
#[derive(Debug)]
pub struct AudioRtpReceiver {
    red: RedDepacketizer,
    expect_length_prefix: bool,
}

impl AudioRtpReceiver {
    pub fn new(expect_length_prefix: bool) -> Self {
        Self {
            red: RedDepacketizer::default(),
            expect_length_prefix,
        }
    }

    /// Parse a decrypted RTP audio packet into one or more codec frames.
    pub fn process_rtp(&mut self, rtp_packet: &[u8]) -> Result<DecodedAudioPacket> {
        let header = parse_rtp_header(rtp_packet)?;
        let mut payload = &rtp_packet[header.header_len..];
        if header.padding {
            let pad_len = *payload.last().ok_or_else(|| {
                FaceTimeError::MalformedPacket("RTP padding bit set on empty payload".into())
            })? as usize;
            if pad_len == 0 || pad_len > payload.len() {
                return Err(FaceTimeError::MalformedPacket(format!(
                    "invalid RTP padding length {pad_len}"
                )));
            }
            payload = &payload[..payload.len() - pad_len];
        }

        let control_data = match (header.extension_profile, &header.extension_range) {
            (Some(FT_AUDIO_CONTROL_EXT_PROFILE), Some(range)) => {
                // Feedback metadata is advisory: an unparsable element must not cost us the audio.
                FtAudioControlData::decode_from_rtp_extension(&rtp_packet[range.clone()])
                    .unwrap_or(None)
            }
            _ => None,
        };

        let mut frames = Vec::new();
        if header.payload_type == PT_RED {
            let blocks = self.red.depacketize_unique(header.timestamp, payload)?;
            for block in blocks {
                self.push_block_frames(
                    block.payload_type,
                    block.timestamp,
                    !block.is_primary,
                    &block.data,
                    &mut frames,
                )?;
            }
        } else {
            self.red.mark_seen(header.payload_type, header.timestamp);
            self.push_block_frames(
                header.payload_type,
                header.timestamp,
                false,
                payload,
                &mut frames,
            )?;
        }

        Ok(DecodedAudioPacket {
            ssrc: header.ssrc,
            sequence_number: header.sequence_number,
            control_data,
            frames,
        })
    }

    fn push_block_frames(
        &self,
        payload_type: u8,
        timestamp: u32,
        recovered_from_red: bool,
        block_bytes: &[u8],
        out: &mut Vec<DecodedAudioFrame>,
    ) -> Result<()> {
        if self.expect_length_prefix && payload_type != PT_CN {
            let subframes = AudioParser::parse_subframes(block_bytes)?;
            for (i, sub) in subframes.into_iter().enumerate() {
                out.push(DecodedAudioFrame {
                    payload_type,
                    timestamp: timestamp.wrapping_add(SAMPLES_PER_FRAME.wrapping_mul(i as u32)),
                    recovered_from_red,
                    data: sub,
                });
            }
        } else {
            out.push(DecodedAudioFrame {
                payload_type,
                timestamp,
                recovered_from_red,
                data: block_bytes.to_vec(),
            });
        }
        Ok(())
    }
}
