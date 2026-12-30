//! Apple FaceTime Video RTP framing (24 kHz RTP clock on `came` stream group 1):
//! - `PT 123` H.264 (RFC 6184 Single NAL / STAP-A / FU-A)
//! - `PT 100` HEVC / H.265 (RFC 7798 Single NAL / AP / FU, including fragmented Apple `ImageDescription`)
//! - QuickTime `ImageDescription` (`[0x92, 0xe6, 0xc0, 0xa3]` + `avcC` / `hvcC`) parser & emitter
//! - Apple `AVFeature` NAL footer stripper & writer (`RVRA1`, `CH1`, `CR`, `CF`, `FA`, `VRAE`, `SW`)
//!   with boundary-safe `0x00 0x00 0x03` RBSP emulation-prevention escaping
//! - `FTVideoControlData` RTP header extension
//! - Systematic GF(16) Reed-Solomon FEC encoder & Gaussian-elimination decoder

use std::collections::BTreeMap;

use crate::error::{FaceTimeError, Result};
use crate::srtp::{
    RTP_FIXED_HEADER_LEN, RtpHeaderInfo, parse_rtp_header, write_rtp_header_into,
};

/// Apple `came` stream group 1 video RTP clock rate (24 kHz, NOT 90 kHz).
pub const VIDEO_RTP_CLOCK_RATE: u32 = 24_000;

/// FaceTime HEVC / H.265 RTP payload type.
pub const PT_HEVC: u8 = 100;

/// FaceTime H.264 RTP payload type.
pub const PT_H264: u8 = 123;

/// Apple QuickTime `ImageDescription` pseudo-NAL magic prefix prepended before keyframes.
pub const APPLE_IMAGE_DESCRIPTION_MAGIC: [u8; 4] = [0x92, 0xe6, 0xc0, 0xa3];

/// Standard 4-byte Annex-B NAL unit start code.
pub const ANNEXB_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// RTP header extension profile ID for `FTVideoControlData`.
pub const FT_VIDEO_CONTROL_EXT_PROFILE: u16 = 0xbede;

/// RFC 5285 one-byte extension element ID for `FTVideoControlData`.
pub const FT_VIDEO_CONTROL_EXT_ID: u8 = 2;

/// Well-known Apple AVFeature NAL footer metadata tags.
pub mod avfeature_tags {
    pub const RVRA1: &[u8] = b"RVRA1";
    pub const CH1: &[u8] = b"CH1";
    pub const CR: &[u8] = b"CR";
    pub const CF: &[u8] = b"CF";
    pub const FA: &[u8] = b"FA";
    pub const VRAE: &[u8] = b"VRAE";
    pub const SW: &[u8] = b"SW";
}

const AVFT_START_MAGIC: [u8; 4] = *b"AVFT";
const AVFT_END_MAGIC: [u8; 4] = *b"FTVA";

const H264_STAP_A_TYPE: u8 = 24;
const H264_FU_A_TYPE: u8 = 28;
const HEVC_AP_TYPE: u8 = 48;
const HEVC_FU_TYPE: u8 = 49;

/// Upper bound on a single reassembled FU-A / FU NAL unit (4 MiB) to prevent OOM on malformed streams.
const MAX_FU_NAL_BYTES: usize = 4 * 1024 * 1024;

/// Supported FaceTime video codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    H264,
    Hevc,
}

impl VideoCodec {
    pub const fn payload_type(self) -> u8 {
        match self {
            Self::H264 => PT_H264,
            Self::Hevc => PT_HEVC,
        }
    }

    pub const fn from_payload_type(pt: u8) -> Option<Self> {
        match pt {
            PT_H264 => Some(Self::H264),
            PT_HEVC => Some(Self::Hevc),
            _ => None,
        }
    }
}

/// Clockwise video rotation signaled in `FTVideoControlData`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum VideoRotation {
    #[default]
    Deg0 = 0,
    Deg90 = 1,
    Deg180 = 2,
    Deg270 = 3,
}

impl VideoRotation {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Deg0,
            1 => Self::Deg90,
            2 => Self::Deg180,
            _ => Self::Deg270,
        }
    }
}

/// Camera state signaled in `FTVideoControlData`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CameraStatus {
    #[default]
    Front = 0,
    Back = 1,
    External = 2,
    Muted = 3,
}

impl CameraStatus {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            0 => Self::Front,
            1 => Self::Back,
            2 => Self::External,
            _ => Self::Muted,
        }
    }
}

// ============================================================================
// Annex-B Helpers
// ============================================================================

/// Split an Annex-B bitstream (`0x00 0x00 0x01` or `0x00 0x00 0x00 0x01`) into raw NAL slices.
///
/// Aware of Apple QuickTime `ImageDescription` pseudo-NALs (`[0x92, 0xe6, 0xc0, 0xa3]` + 4-byte
/// big-endian atom size) so internal `0x00 0x00 0x01` fields (`data_ref_index = 1`,
/// `frame_count = 1`) never cause false NAL splits.
/// If no start code is present and `data` is non-empty, returns `[data]`.
pub fn split_annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut nals = Vec::new();

    // If `data` begins directly with an unprefixed Apple ImageDescription pseudo-NAL, start at 0
    // so internal `0x00 0x00 0x00 0x01` fields (`data_ref_index = 1`) are not mistaken for the
    // first Annex-B start code.
    let mut body_start = if data.starts_with(&APPLE_IMAGE_DESCRIPTION_MAGIC) {
        0
    } else {
        match find_next_start_code(data, 0) {
            Some((_, next_body)) => next_body,
            None => {
                return if data.is_empty() {
                    Vec::new()
                } else {
                    vec![data]
                };
            }
        }
    };

    while body_start < data.len() {
        // If this NAL is an Apple QuickTime ImageDescription, skip its exact declared box length
        // so internal big-endian `0x00 0x00 0x00 0x01` fields are never mistaken for start codes.
        if data[body_start..].starts_with(&APPLE_IMAGE_DESCRIPTION_MAGIC)
            && data.len() >= body_start + 8
        {
            let box_size = u32::from_be_bytes([
                data[body_start + 4],
                data[body_start + 5],
                data[body_start + 6],
                data[body_start + 7],
            ]) as usize;
            let exact_end = body_start.saturating_add(4).saturating_add(box_size);
            if box_size >= 8 && exact_end <= data.len() {
                nals.push(&data[body_start..exact_end]);
                if let Some((_, next_body)) = find_next_start_code(data, exact_end) {
                    body_start = next_body;
                    continue;
                } else {
                    break;
                }
            }
        }

        if let Some((sc_pos, next_body)) = find_next_start_code(data, body_start) {
            if body_start < sc_pos {
                nals.push(&data[body_start..sc_pos]);
            }
            body_start = next_body;
        } else {
            if body_start < data.len() {
                nals.push(&data[body_start..]);
            }
            break;
        }
    }

    nals
}

fn find_next_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let len = data.len();
    let mut i = from;
    while i + 3 <= len {
        let rel = data[i..len - 2].iter().position(|&b| b == 0)?;
        i += rel;
        if data[i + 1] == 0 {
            if data[i + 2] == 1 {
                return Some((i, i + 3));
            } else if i + 4 <= len && data[i + 2] == 0 && data[i + 3] == 1 {
                return Some((i, i + 4));
            }
        }
        i += 1;
    }
    None
}

/// Returns `true` if a raw or Annex-B NAL begins with Apple's `[0x92, 0xe6, 0xc0, 0xa3]` magic.
pub fn is_apple_image_description(nal: &[u8]) -> bool {
    let body = nal
        .strip_prefix(&ANNEXB_START_CODE)
        .or_else(|| nal.strip_prefix(&[0x00, 0x00, 0x01]))
        .unwrap_or(nal);
    body.starts_with(&APPLE_IMAGE_DESCRIPTION_MAGIC)
}

// ============================================================================
// H.264 (PT 123) Packetizer & Depacketizer (RFC 6184 + Apple ImageDescription)
// ============================================================================

/// Emit a single raw NAL, falling back to `split_annex_b_nals` when an Apple `ImageDescription`
/// carries trailing concatenated NALs (e.g. `[ImageDescription][00 00 00 01][IDR]` inside one
/// fragmented or aggregated RTP unit).
#[inline]
fn emit_nal_or_split_image_desc(
    nal: &[u8],
    emit_nal: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    if is_apple_image_description(nal) {
        if nal.starts_with(&APPLE_IMAGE_DESCRIPTION_MAGIC) && nal.len() >= 8 {
            let box_size = u32::from_be_bytes([nal[4], nal[5], nal[6], nal[7]]) as usize;
            if box_size >= 8 && 4usize.saturating_add(box_size) == nal.len() {
                return emit_nal(nal);
            }
        }
        for sub in split_annex_b_nals(nal) {
            emit_nal(sub)?;
        }
        return Ok(());
    }
    emit_nal(nal)
}

/// Zero-copy packetization plan entry referencing slices of input NAL units.
enum VideoPacketPlan<'a> {
    Single(&'a [u8]),
    H264StapA {
        nri: u8,
        range: std::ops::Range<usize>,
        payload_len: usize,
    },
    H264FuA {
        indicator: u8,
        fu_hdr: u8,
        frag: &'a [u8],
    },
    HevcAp {
        ap_hdr: u16,
        range: std::ops::Range<usize>,
        payload_len: usize,
    },
    HevcFu {
        fu_payload_hdr: u16,
        fu_hdr: u8,
        frag: &'a [u8],
    },
}

impl<'a> VideoPacketPlan<'a> {
    #[inline]
    fn payload_len(&self) -> usize {
        match self {
            Self::Single(nal) => nal.len(),
            Self::H264StapA { payload_len, .. } | Self::HevcAp { payload_len, .. } => *payload_len,
            Self::H264FuA { frag, .. } => 2 + frag.len(),
            Self::HevcFu { frag, .. } => 3 + frag.len(),
        }
    }

    fn write_payload(&self, agg_nals: &[&'a [u8]], out: &mut Vec<u8>) {
        match self {
            Self::Single(nal) => out.extend_from_slice(nal),
            Self::H264StapA { nri, range, .. } => {
                out.push(*nri | H264_STAP_A_TYPE);
                for n in &agg_nals[range.clone()] {
                    out.extend_from_slice(&(n.len() as u16).to_be_bytes());
                    out.extend_from_slice(n);
                }
            }
            Self::H264FuA {
                indicator,
                fu_hdr,
                frag,
            } => {
                out.push(*indicator);
                out.push(*fu_hdr);
                out.extend_from_slice(frag);
            }
            Self::HevcAp { ap_hdr, range, .. } => {
                out.extend_from_slice(&ap_hdr.to_be_bytes());
                for n in &agg_nals[range.clone()] {
                    out.extend_from_slice(&(n.len() as u16).to_be_bytes());
                    out.extend_from_slice(n);
                }
            }
            Self::HevcFu {
                fu_payload_hdr,
                fu_hdr,
                frag,
            } => {
                out.extend_from_slice(&fu_payload_hdr.to_be_bytes());
                out.push(*fu_hdr);
                out.extend_from_slice(frag);
            }
        }
    }
}

fn plan_h264_packets<'a>(
    nals: &[&'a [u8]],
    mtu: usize,
    agg_nals: &mut Vec<&'a [u8]>,
    plans: &mut Vec<VideoPacketPlan<'a>>,
) -> Result<()> {
    if mtu < 4 {
        return Err(FaceTimeError::InvalidArgument(
            "H.264 RTP MTU must be >= 4".into(),
        ));
    }
    let mut stap_start = agg_nals.len();
    let mut stap_size = 1usize; // STAP-A indicator byte

    let flush_stap =
        |agg: &mut Vec<&'a [u8]>, start: &mut usize, size: &mut usize, out: &mut Vec<VideoPacketPlan<'a>>| {
            let count = agg.len() - *start;
            if count == 0 {
                return;
            }
            if count == 1 {
                let nal = agg.pop().unwrap();
                out.push(VideoPacketPlan::Single(nal));
            } else {
                // Use highest NRI among aggregated standard NALs; default to 0x78 (F=0, NRI=3, type=24).
                let mut nri = 0x60u8;
                for n in &agg[*start..] {
                    if !is_apple_image_description(n) {
                        nri = nri.max(n[0] & 0x60);
                    }
                }
                out.push(VideoPacketPlan::H264StapA {
                    nri,
                    range: *start..agg.len(),
                    payload_len: *size,
                });
            }
            *start = agg.len();
            *size = 1;
        };

    for &nal in nals {
        if nal.is_empty() {
            continue;
        }
        if nal.len() <= mtu {
            let entry_size = 2 + nal.len();
            if agg_nals.len() > stap_start
                && stap_size + entry_size <= mtu
                && nal.len() <= u16::MAX as usize
            {
                agg_nals.push(nal);
                stap_size += entry_size;
            } else {
                flush_stap(agg_nals, &mut stap_start, &mut stap_size, plans);
                if entry_size < mtu && nal.len() <= u16::MAX as usize {
                    agg_nals.push(nal);
                    stap_size = 1 + entry_size;
                } else {
                    plans.push(VideoPacketPlan::Single(nal));
                }
            }
        } else {
            flush_stap(agg_nals, &mut stap_start, &mut stap_size, plans);
            // FU-A fragmentation: [F|NRI|28, S|E|0|Type, frag...]
            let f_nri = nal[0] & 0xe0;
            let nal_type = nal[0] & 0x1f;
            let indicator = f_nri | H264_FU_A_TYPE;
            let max_frag = mtu - 2;
            let body = &nal[1..];
            let mut offset = 0usize;
            while offset < body.len() {
                let end = (offset + max_frag).min(body.len());
                let is_start = offset == 0;
                let is_end = end == body.len();
                let fu_hdr = ((is_start as u8) << 7) | ((is_end as u8) << 6) | nal_type;
                plans.push(VideoPacketPlan::H264FuA {
                    indicator,
                    fu_hdr,
                    frag: &body[offset..end],
                });
                offset = end;
            }
        }
    }
    flush_stap(agg_nals, &mut stap_start, &mut stap_size, plans);
    Ok(())
}

fn plan_hevc_packets<'a>(
    nals: &[&'a [u8]],
    mtu: usize,
    agg_nals: &mut Vec<&'a [u8]>,
    plans: &mut Vec<VideoPacketPlan<'a>>,
) -> Result<()> {
    if mtu < 5 {
        return Err(FaceTimeError::InvalidArgument(
            "HEVC RTP MTU must be >= 5".into(),
        ));
    }
    let mut ap_start = agg_nals.len();
    let mut ap_size = 2usize; // 2-byte AP header

    let flush_ap =
        |agg: &mut Vec<&'a [u8]>, start: &mut usize, size: &mut usize, out: &mut Vec<VideoPacketPlan<'a>>| {
            let count = agg.len() - *start;
            if count == 0 {
                return;
            }
            if count == 1 {
                let nal = agg.pop().unwrap();
                out.push(VideoPacketPlan::Single(nal));
            } else {
                // RFC 7798 §4.4.2: LayerId and TID are the lowest among the aggregated NALs.
                let slice = &agg[*start..];
                let hdr = |n: &&[u8]| u16::from_be_bytes([n[0], n[1]]);
                let layer = slice.iter().map(|n| hdr(n) & 0x01f8).min().unwrap_or(0);
                let tid = slice.iter().map(|n| hdr(n) & 0x0007).min().unwrap_or(1);
                let ap_hdr = ((HEVC_AP_TYPE as u16) << 9) | layer | tid;
                out.push(VideoPacketPlan::HevcAp {
                    ap_hdr,
                    range: *start..agg.len(),
                    payload_len: *size,
                });
            }
            *start = agg.len();
            *size = 2;
        };

    for &nal in nals {
        if nal.len() < 2 {
            continue;
        }
        let is_img_desc = is_apple_image_description(nal);
        if nal.len() <= mtu {
            let entry_size = 2 + nal.len();
            if !is_img_desc
                && agg_nals.len() > ap_start
                && ap_size + entry_size <= mtu
                && nal.len() <= u16::MAX as usize
            {
                agg_nals.push(nal);
                ap_size += entry_size;
            } else {
                flush_ap(agg_nals, &mut ap_start, &mut ap_size, plans);
                if !is_img_desc && 2 + entry_size <= mtu && nal.len() <= u16::MAX as usize {
                    agg_nals.push(nal);
                    ap_size = 2 + entry_size;
                } else {
                    plans.push(VideoPacketPlan::Single(nal));
                }
            }
        } else {
            flush_ap(agg_nals, &mut ap_start, &mut ap_size, plans);
            // RFC 7798 FU (type 49): preserves F bit, LayerId, and TID!
            let orig_hdr = u16::from_be_bytes([nal[0], nal[1]]);
            let orig_type = ((orig_hdr >> 9) & 0x3f) as u8;
            let fu_payload_hdr = (orig_hdr & 0x81ff) | ((HEVC_FU_TYPE as u16) << 9);
            let max_frag = mtu - 3;
            let body = &nal[2..];
            let mut offset = 0usize;
            while offset < body.len() {
                let end = (offset + max_frag).min(body.len());
                let is_start = offset == 0;
                let is_end = end == body.len();
                let fu_hdr = ((is_start as u8) << 7) | ((is_end as u8) << 6) | (orig_type & 0x3f);
                plans.push(VideoPacketPlan::HevcFu {
                    fu_payload_hdr,
                    fu_hdr,
                    frag: &body[offset..end],
                });
                offset = end;
            }
        }
    }
    flush_ap(agg_nals, &mut ap_start, &mut ap_size, plans);
    Ok(())
}

/// H.264 RTP packetizer (`PT 123`, Single NAL / STAP-A / FU-A).
#[derive(Debug, Default)]
pub struct H264RtpPacketizer;

impl H264RtpPacketizer {
    /// Packetize Annex-B NAL units into one or more RTP payloads constrained by `mtu`.
    pub fn packetize(annex_b: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
        let nals = split_annex_b_nals(annex_b);
        let mut agg = Vec::new();
        let mut plans = Vec::with_capacity(nals.len());
        plan_h264_packets(&nals, mtu, &mut agg, &mut plans)?;
        let mut packets = Vec::with_capacity(plans.len());
        for plan in &plans {
            let mut pkt = Vec::with_capacity(plan.payload_len());
            plan.write_payload(&agg, &mut pkt);
            packets.push(pkt);
        }
        Ok(packets)
    }
}

/// H.264 RTP depacketizer (`PT 123`) outputting Annex-B NAL units.
#[derive(Debug, Default)]
pub struct H264RtpDepacketizer {
    /// Reassembly buffer pre-seeded with `[0, 0, 0, 1, nal_hdr]` so completion returns zero-copy.
    fua_buffer: Option<Vec<u8>>,
}

impl H264RtpDepacketizer {
    pub fn reset(&mut self) {
        self.fua_buffer = None;
    }

    /// Depacketize a single H.264 RTP payload into Annex-B bytes (empty if mid-FU-A).
    pub fn depacketize(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.is_empty() {
            return Err(FaceTimeError::PacketTooShort {
                expected: 1,
                actual: 0,
            });
        }

        if is_apple_image_description(payload) {
            if payload.starts_with(&ANNEXB_START_CODE) || payload.starts_with(&[0x00, 0x00, 0x01]) {
                return Ok(payload.to_vec());
            }
            let mut out = Vec::with_capacity(4 + payload.len());
            out.extend_from_slice(&ANNEXB_START_CODE);
            out.extend_from_slice(payload);
            return Ok(out);
        }

        let b0 = payload[0];
        let nalu_type = b0 & 0x1f;
        match nalu_type {
            1..=23 => {
                let mut out = Vec::with_capacity(4 + payload.len());
                out.extend_from_slice(&ANNEXB_START_CODE);
                out.extend_from_slice(payload);
                Ok(out)
            }
            H264_STAP_A_TYPE => {
                let mut out = Vec::with_capacity(payload.len() + 8);
                let mut offset = 1usize;
                while offset < payload.len() {
                    if payload.len() - offset < 2 {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + 2,
                            actual: payload.len(),
                        });
                    }
                    let len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                    offset += 2;
                    if payload.len() - offset < len {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + len,
                            actual: payload.len(),
                        });
                    }
                    out.extend_from_slice(&ANNEXB_START_CODE);
                    out.extend_from_slice(&payload[offset..offset + len]);
                    offset += len;
                }
                Ok(out)
            }
            H264_FU_A_TYPE => {
                if payload.len() < 2 {
                    return Err(FaceTimeError::PacketTooShort {
                        expected: 2,
                        actual: payload.len(),
                    });
                }
                let b1 = payload[1];
                let start = (b1 & 0x80) != 0;
                let end = (b1 & 0x40) != 0;
                let frag = &payload[2..];
                if start {
                    // Discard any incomplete stale fragment on a fresh FU-A start.
                    let mut buf = Vec::with_capacity(5 + frag.len().max(1024));
                    buf.extend_from_slice(&ANNEXB_START_CODE);
                    buf.push((b0 & 0xe0) | (b1 & 0x1f));
                    self.fua_buffer = Some(buf);
                }
                // Without its start fragment the NAL is unrecoverable: never emit a partial one.
                let Some(buf) = &mut self.fua_buffer else {
                    return Ok(Vec::new());
                };
                if buf.len().saturating_add(frag.len()) > MAX_FU_NAL_BYTES + 5 {
                    self.fua_buffer = None;
                    return Err(FaceTimeError::MalformedPacket(
                        "H.264 FU-A NAL exceeds maximum reassembly size".into(),
                    ));
                }
                buf.extend_from_slice(frag);

                if end {
                    let mut out = self.fua_buffer.take().unwrap_or_default();
                    out[4] = (b0 & 0xe0) | (b1 & 0x1f);
                    Ok(out)
                } else {
                    Ok(Vec::new())
                }
            }
            other => Err(FaceTimeError::MalformedPacket(format!(
                "unsupported H.264 RTP NAL unit type {other}"
            ))),
        }
    }

    /// Zero-copy raw-NAL depacketizer used by [`PendingFrame::assemble`] to avoid per-packet
    /// Annex-B prefix allocation and redundant start-code rescanning.
    fn depacketize_nals(
        &mut self,
        payload: &[u8],
        mut emit_nal: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if payload.is_empty() {
            return Err(FaceTimeError::PacketTooShort {
                expected: 1,
                actual: 0,
            });
        }
        if is_apple_image_description(payload) {
            return emit_nal_or_split_image_desc(payload, &mut emit_nal);
        }
        let b0 = payload[0];
        let nalu_type = b0 & 0x1f;
        match nalu_type {
            1..=23 => emit_nal(payload),
            H264_STAP_A_TYPE => {
                let mut offset = 1usize;
                while offset < payload.len() {
                    if payload.len() - offset < 2 {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + 2,
                            actual: payload.len(),
                        });
                    }
                    let len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                    offset += 2;
                    if payload.len() - offset < len {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + len,
                            actual: payload.len(),
                        });
                    }
                    if len > 0 {
                        emit_nal_or_split_image_desc(&payload[offset..offset + len], &mut emit_nal)?;
                    }
                    offset += len;
                }
                Ok(())
            }
            H264_FU_A_TYPE => {
                if payload.len() < 2 {
                    return Err(FaceTimeError::PacketTooShort {
                        expected: 2,
                        actual: payload.len(),
                    });
                }
                let b1 = payload[1];
                let start = (b1 & 0x80) != 0;
                let end = (b1 & 0x40) != 0;
                let frag = &payload[2..];
                if start {
                    let mut buf = self.fua_buffer.take().unwrap_or_default();
                    buf.clear();
                    buf.reserve(1 + frag.len().max(1024));
                    buf.push((b0 & 0xe0) | (b1 & 0x1f));
                    self.fua_buffer = Some(buf);
                }
                let Some(buf) = &mut self.fua_buffer else {
                    return Ok(());
                };
                if buf.len().saturating_add(frag.len()) > MAX_FU_NAL_BYTES + 1 {
                    self.fua_buffer = None;
                    return Err(FaceTimeError::MalformedPacket(
                        "H.264 FU-A NAL exceeds maximum reassembly size".into(),
                    ));
                }
                buf.extend_from_slice(frag);
                if end {
                    let mut nal = self.fua_buffer.take().unwrap_or_default();
                    nal[0] = (b0 & 0xe0) | (b1 & 0x1f);
                    emit_nal_or_split_image_desc(&nal, &mut emit_nal)?;
                }
                Ok(())
            }
            other => Err(FaceTimeError::MalformedPacket(format!(
                "unsupported H.264 RTP NAL unit type {other}"
            ))),
        }
    }
}

// ============================================================================
// HEVC / H.265 (PT 100) Packetizer & Depacketizer (RFC 7798 + Apple ImageDescription)
// ============================================================================

/// HEVC / H.265 RTP packetizer (`PT 100`, Single NAL / AP type 48 / FU type 49).
#[derive(Debug, Default)]
pub struct HevcRtpPacketizer;

impl HevcRtpPacketizer {
    /// Packetize Annex-B HEVC NAL units into RTP payloads constrained by `mtu`.
    pub fn packetize(annex_b: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
        let nals = split_annex_b_nals(annex_b);
        let mut agg = Vec::new();
        let mut plans = Vec::with_capacity(nals.len());
        plan_hevc_packets(&nals, mtu, &mut agg, &mut plans)?;
        let mut packets = Vec::with_capacity(plans.len());
        for plan in &plans {
            let mut pkt = Vec::with_capacity(plan.payload_len());
            plan.write_payload(&agg, &mut pkt);
            packets.push(pkt);
        }
        Ok(packets)
    }
}

/// HEVC / H.265 RTP depacketizer (`PT 100`) outputting Annex-B NAL units.
#[derive(Debug, Default)]
pub struct HevcRtpDepacketizer {
    /// Reassembly buffer pre-seeded with `[0, 0, 0, 1, b0, b1]` so completion returns zero-copy.
    fu_buffer: Option<Vec<u8>>,
}

impl HevcRtpDepacketizer {
    pub fn reset(&mut self) {
        self.fu_buffer = None;
    }

    /// Depacketize a single HEVC RTP payload into Annex-B bytes (empty if mid-FU).
    pub fn depacketize(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() < 2 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 2,
                actual: payload.len(),
            });
        }

        if is_apple_image_description(payload) {
            if payload.starts_with(&ANNEXB_START_CODE) || payload.starts_with(&[0x00, 0x00, 0x01]) {
                return Ok(payload.to_vec());
            }
            let mut out = Vec::with_capacity(4 + payload.len());
            out.extend_from_slice(&ANNEXB_START_CODE);
            out.extend_from_slice(payload);
            return Ok(out);
        }

        let hdr = u16::from_be_bytes([payload[0], payload[1]]);
        let f_bit = (hdr & 0x8000) != 0;
        let nal_type = ((hdr >> 9) & 0x3f) as u8;

        if f_bit && nal_type != HEVC_FU_TYPE {
            return Err(FaceTimeError::MalformedPacket(
                "HEVC forbidden zero bit set on non-FU packet".into(),
            ));
        }

        match nal_type {
            HEVC_AP_TYPE => {
                let mut out = Vec::with_capacity(payload.len() + 8);
                let mut offset = 2usize;
                while offset < payload.len() {
                    if payload.len() - offset < 2 {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + 2,
                            actual: payload.len(),
                        });
                    }
                    let len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                    offset += 2;
                    if payload.len() - offset < len {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + len,
                            actual: payload.len(),
                        });
                    }
                    out.extend_from_slice(&ANNEXB_START_CODE);
                    out.extend_from_slice(&payload[offset..offset + len]);
                    offset += len;
                }
                Ok(out)
            }
            HEVC_FU_TYPE => {
                if payload.len() < 3 {
                    return Err(FaceTimeError::PacketTooShort {
                        expected: 3,
                        actual: payload.len(),
                    });
                }
                let fu_hdr = payload[2];
                let start = (fu_hdr & 0x80) != 0;
                let end = (fu_hdr & 0x40) != 0;
                let orig_type = fu_hdr & 0x3f;

                // Allow F=1 specifically for fragmented Apple ImageDescription (orig_type == 9).
                if f_bit && orig_type != 9 {
                    return Err(FaceTimeError::MalformedPacket(
                        "HEVC FU forbidden bit set for non-ImageDescription payload".into(),
                    ));
                }

                let frag = &payload[3..];
                let b0 = (payload[0] & 0x81) | (orig_type << 1);
                let b1 = payload[1];
                if start {
                    let mut buf = Vec::with_capacity(6 + frag.len().max(1024));
                    buf.extend_from_slice(&ANNEXB_START_CODE);
                    buf.push(b0);
                    buf.push(b1);
                    self.fu_buffer = Some(buf);
                }
                // Without its start fragment the NAL is unrecoverable: never emit a partial one.
                let Some(buf) = &mut self.fu_buffer else {
                    return Ok(Vec::new());
                };
                if buf.len().saturating_add(frag.len()) > MAX_FU_NAL_BYTES + 6 {
                    self.fu_buffer = None;
                    return Err(FaceTimeError::MalformedPacket(
                        "HEVC FU NAL exceeds maximum reassembly size".into(),
                    ));
                }
                buf.extend_from_slice(frag);

                if end {
                    let mut out = self.fu_buffer.take().unwrap_or_default();
                    out[4] = b0;
                    out[5] = b1;
                    if f_bit && !is_apple_image_description(&out) {
                        return Err(FaceTimeError::MalformedPacket(
                            "reconstructed HEVC NAL with F=1 is not an Apple ImageDescription".into(),
                        ));
                    }
                    Ok(out)
                } else {
                    Ok(Vec::new())
                }
            }
            _ => {
                let mut out = Vec::with_capacity(4 + payload.len());
                out.extend_from_slice(&ANNEXB_START_CODE);
                out.extend_from_slice(payload);
                Ok(out)
            }
        }
    }

    /// Zero-copy raw-NAL depacketizer used by [`PendingFrame::assemble`].
    fn depacketize_nals(
        &mut self,
        payload: &[u8],
        mut emit_nal: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if payload.len() < 2 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 2,
                actual: payload.len(),
            });
        }
        if is_apple_image_description(payload) {
            return emit_nal_or_split_image_desc(payload, &mut emit_nal);
        }
        let hdr = u16::from_be_bytes([payload[0], payload[1]]);
        let f_bit = (hdr & 0x8000) != 0;
        let nal_type = ((hdr >> 9) & 0x3f) as u8;
        if f_bit && nal_type != HEVC_FU_TYPE {
            return Err(FaceTimeError::MalformedPacket(
                "HEVC forbidden zero bit set on non-FU packet".into(),
            ));
        }
        match nal_type {
            HEVC_AP_TYPE => {
                let mut offset = 2usize;
                while offset < payload.len() {
                    if payload.len() - offset < 2 {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + 2,
                            actual: payload.len(),
                        });
                    }
                    let len = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                    offset += 2;
                    if payload.len() - offset < len {
                        return Err(FaceTimeError::PacketTooShort {
                            expected: offset + len,
                            actual: payload.len(),
                        });
                    }
                    if len > 0 {
                        emit_nal_or_split_image_desc(&payload[offset..offset + len], &mut emit_nal)?;
                    }
                    offset += len;
                }
                Ok(())
            }
            HEVC_FU_TYPE => {
                if payload.len() < 3 {
                    return Err(FaceTimeError::PacketTooShort {
                        expected: 3,
                        actual: payload.len(),
                    });
                }
                let fu_hdr = payload[2];
                let start = (fu_hdr & 0x80) != 0;
                let end = (fu_hdr & 0x40) != 0;
                let orig_type = fu_hdr & 0x3f;
                if f_bit && orig_type != 9 {
                    return Err(FaceTimeError::MalformedPacket(
                        "HEVC FU forbidden bit set for non-ImageDescription payload".into(),
                    ));
                }
                let frag = &payload[3..];
                let b0 = (payload[0] & 0x81) | (orig_type << 1);
                let b1 = payload[1];
                if start {
                    let mut buf = Vec::with_capacity(2 + frag.len().max(1024));
                    buf.push(b0);
                    buf.push(b1);
                    self.fu_buffer = Some(buf);
                }
                let Some(buf) = &mut self.fu_buffer else {
                    return Ok(());
                };
                if buf.len().saturating_add(frag.len()) > MAX_FU_NAL_BYTES + 2 {
                    self.fu_buffer = None;
                    return Err(FaceTimeError::MalformedPacket(
                        "HEVC FU NAL exceeds maximum reassembly size".into(),
                    ));
                }
                buf.extend_from_slice(frag);
                if end {
                    let mut nal = self.fu_buffer.take().unwrap_or_default();
                    nal[0] = b0;
                    nal[1] = b1;
                    if f_bit && !is_apple_image_description(&nal) {
                        return Err(FaceTimeError::MalformedPacket(
                            "reconstructed HEVC NAL with F=1 is not an Apple ImageDescription".into(),
                        ));
                    }
                    emit_nal_or_split_image_desc(&nal, &mut emit_nal)?;
                }
                Ok(())
            }
            _ => emit_nal(payload),
        }
    }
}

// ============================================================================
// QuickTime ImageDescription ([0x92, 0xe6, 0xc0, 0xa3]) + avcC / hvcC Codec
// ============================================================================

/// Codec-specific decoder configuration inside a QuickTime `ImageDescription` atom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VideoDecoderConfig {
    Avc {
        profile_idc: u8,
        profile_compat: u8,
        level_idc: u8,
        length_size_minus_one: u8,
        sps: Vec<Vec<u8>>,
        pps: Vec<Vec<u8>>,
    },
    Hevc {
        general_profile_idc: u8,
        general_level_idc: u8,
        length_size_minus_one: u8,
        vps: Vec<Vec<u8>>,
        sps: Vec<Vec<u8>>,
        pps: Vec<Vec<u8>>,
    },
}

/// Parsed or constructible Apple FaceTime QuickTime `ImageDescription` pseudo-NAL
/// (`[0x92, 0xe6, 0xc0, 0xa3]` + 86-byte VisualSampleEntry + `avcC`/`hvcC` box).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleImageDescription {
    pub codec: VideoCodec,
    pub width: u16,
    pub height: u16,
    pub config: VideoDecoderConfig,
}

impl AppleImageDescription {
    /// Fixed byte length of a QuickTime VisualSampleEntry header before child atoms.
    const SAMPLE_ENTRY_FIXED_LEN: usize = 86;

    /// Construct an H.264 (`avc1`/`avcC`) `AppleImageDescription` from SPS & PPS NAL units.
    pub fn new_h264(width: u16, height: u16, sps: Vec<Vec<u8>>, pps: Vec<Vec<u8>>) -> Result<Self> {
        let first_sps = sps.first().ok_or_else(|| {
            FaceTimeError::InvalidArgument("H.264 ImageDescription requires at least one SPS".into())
        })?;
        let (profile_idc, profile_compat, level_idc) = if first_sps.len() >= 4 {
            (first_sps[1], first_sps[2], first_sps[3])
        } else {
            (0x42, 0xe0, 0x1f) // Constrained Baseline Level 3.1 default
        };
        Ok(Self {
            codec: VideoCodec::H264,
            width,
            height,
            config: VideoDecoderConfig::Avc {
                profile_idc,
                profile_compat,
                level_idc,
                length_size_minus_one: 3,
                sps,
                pps,
            },
        })
    }

    /// Construct an HEVC (`hvc1`/`hvcC`) `AppleImageDescription` from VPS, SPS & PPS NAL units.
    pub fn new_hevc(
        width: u16,
        height: u16,
        vps: Vec<Vec<u8>>,
        sps: Vec<Vec<u8>>,
        pps: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            codec: VideoCodec::Hevc,
            width,
            height,
            config: VideoDecoderConfig::Hevc {
                general_profile_idc: 1, // Main profile
                general_level_idc: 120, // Level 4.0
                length_size_minus_one: 3,
                vps,
                sps,
                pps,
            },
        }
    }

    /// Emit raw pseudo-NAL bytes starting with `[0x92, 0xe6, 0xc0, 0xa3]` followed by
    /// the QuickTime VisualSampleEntry and `avcC`/`hvcC` configuration atom.
    pub fn encode(&self) -> Vec<u8> {
        let (fourcc, child_fourcc, child_body) = match &self.config {
            VideoDecoderConfig::Avc {
                profile_idc,
                profile_compat,
                level_idc,
                length_size_minus_one,
                sps,
                pps,
            } => (
                *b"avc1",
                *b"avcC",
                encode_avcc(
                    *profile_idc,
                    *profile_compat,
                    *level_idc,
                    *length_size_minus_one,
                    sps,
                    pps,
                ),
            ),
            VideoDecoderConfig::Hevc {
                general_profile_idc,
                general_level_idc,
                length_size_minus_one,
                vps,
                sps,
                pps,
            } => (
                *b"hvc1",
                *b"hvcC",
                encode_hvcc(
                    *general_profile_idc,
                    *general_level_idc,
                    *length_size_minus_one,
                    vps,
                    sps,
                    pps,
                ),
            ),
        };

        let child_box_len = 8 + child_body.len();
        let entry_len = Self::SAMPLE_ENTRY_FIXED_LEN + child_box_len;

        let mut out = Vec::with_capacity(4 + entry_len);
        out.extend_from_slice(&APPLE_IMAGE_DESCRIPTION_MAGIC);

        // QuickTime ImageDescription / VisualSampleEntry (86 bytes)
        out.extend_from_slice(&(entry_len as u32).to_be_bytes()); // [0..4] size
        out.extend_from_slice(&fourcc); // [4..8] codec FourCC
        out.extend_from_slice(&[0u8; 6]); // [8..14] reserved
        out.extend_from_slice(&1u16.to_be_bytes()); // [14..16] data_ref_index
        out.extend_from_slice(&[0u8; 16]); // [16..32] version/revision/vendor/quality
        out.extend_from_slice(&self.width.to_be_bytes()); // [32..34] width
        out.extend_from_slice(&self.height.to_be_bytes()); // [34..36] height
        out.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // [36..40] 72 dpi horiz
        out.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // [40..44] 72 dpi vert
        out.extend_from_slice(&0u32.to_be_bytes()); // [44..48] data_size
        out.extend_from_slice(&1u16.to_be_bytes()); // [48..50] frame_count
        out.extend_from_slice(&[0u8; 32]); // [50..82] compressor_name
        out.extend_from_slice(&24u16.to_be_bytes()); // [82..84] depth (24-bit color)
        out.extend_from_slice(&(-1i16).to_be_bytes()); // [84..86] color_table_id

        // Child configuration box (`avcC` or `hvcC`)
        out.extend_from_slice(&(child_box_len as u32).to_be_bytes());
        out.extend_from_slice(&child_fourcc);
        out.extend_from_slice(&child_body);
        out
    }

    /// Parse an Apple `ImageDescription` pseudo-NAL (accepting optional Annex-B start code).
    pub fn parse(input: &[u8]) -> Result<Self> {
        let stripped = input
            .strip_prefix(&ANNEXB_START_CODE)
            .or_else(|| input.strip_prefix(&[0x00, 0x00, 0x01]))
            .unwrap_or(input);
        let body = stripped
            .strip_prefix(&APPLE_IMAGE_DESCRIPTION_MAGIC)
            .ok_or_else(|| {
                FaceTimeError::MalformedPacket(
                    "missing Apple ImageDescription magic [0x92, 0xe6, 0xc0, 0xa3]".into(),
                )
            })?;

        if body.len() < Self::SAMPLE_ENTRY_FIXED_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: 4 + Self::SAMPLE_ENTRY_FIXED_LEN,
                actual: stripped.len(),
            });
        }

        let entry_size = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let entry_end = if entry_size >= Self::SAMPLE_ENTRY_FIXED_LEN && entry_size <= body.len() {
            entry_size
        } else {
            body.len()
        };

        let fourcc = &body[4..8];
        let codec = match fourcc {
            b"avc1" | b"avc3" => VideoCodec::H264,
            b"hvc1" | b"hev1" => VideoCodec::Hevc,
            _ => {
                return Err(FaceTimeError::MalformedPacket(format!(
                    "unsupported ImageDescription codec FourCC {:?}",
                    String::from_utf8_lossy(fourcc)
                )));
            }
        };

        let width = u16::from_be_bytes([body[32], body[33]]);
        let height = u16::from_be_bytes([body[34], body[35]]);

        // Walk child atoms starting at offset 86 to locate `avcC` or `hvcC`.
        let mut offset = Self::SAMPLE_ENTRY_FIXED_LEN;
        while offset + 8 <= entry_end {
            let box_size = u32::from_be_bytes([
                body[offset],
                body[offset + 1],
                body[offset + 2],
                body[offset + 3],
            ]) as usize;
            let box_type = &body[offset + 4..offset + 8];
            let next_offset = if box_size == 0 {
                entry_end
            } else {
                if box_size < 8 || entry_end - offset < box_size {
                    return Err(FaceTimeError::MalformedPacket(
                        "invalid child atom size inside ImageDescription".into(),
                    ));
                }
                offset + box_size
            };
            let box_data = &body[offset + 8..next_offset];
            if box_type == b"avcC" {
                let config = parse_avcc(box_data)?;
                return Ok(Self {
                    codec: VideoCodec::H264,
                    width,
                    height,
                    config,
                });
            } else if box_type == b"hvcC" {
                let config = parse_hvcc(box_data)?;
                return Ok(Self {
                    codec: VideoCodec::Hevc,
                    width,
                    height,
                    config,
                });
            }
            offset = next_offset;
        }

        Err(FaceTimeError::MalformedPacket(format!(
            "ImageDescription ({codec:?}) missing avcC/hvcC configuration atom"
        )))
    }

    /// Append Annex-B prefixed parameter sets directly into `out`.
    pub(crate) fn append_annex_b_parameter_sets(&self, out: &mut Vec<u8>) {
        match &self.config {
            VideoDecoderConfig::Avc { sps, pps, .. } => {
                for n in sps.iter().chain(pps.iter()) {
                    out.extend_from_slice(&ANNEXB_START_CODE);
                    out.extend_from_slice(n);
                }
            }
            VideoDecoderConfig::Hevc { vps, sps, pps, .. } => {
                for n in vps.iter().chain(sps.iter()).chain(pps.iter()) {
                    out.extend_from_slice(&ANNEXB_START_CODE);
                    out.extend_from_slice(n);
                }
            }
        }
    }

    /// Emit Annex-B prefixed parameter sets (SPS+PPS for H.264, VPS+SPS+PPS for HEVC)
    /// suitable for feeding directly to a Linux VA-API / FFmpeg decoder before a keyframe.
    pub fn to_annex_b_parameter_sets(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.append_annex_b_parameter_sets(&mut out);
        out
    }
}

fn encode_avcc(
    profile_idc: u8,
    profile_compat: u8,
    level_idc: u8,
    length_size_minus_one: u8,
    sps: &[Vec<u8>],
    pps: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = vec![
        1, // configurationVersion
        profile_idc,
        profile_compat,
        level_idc,
        0xfc | (length_size_minus_one & 0x03),
        0xe0 | ((sps.len() as u8) & 0x1f),
    ];
    for n in sps {
        out.extend_from_slice(&(n.len() as u16).to_be_bytes());
        out.extend_from_slice(n);
    }
    out.push(pps.len() as u8);
    for n in pps {
        out.extend_from_slice(&(n.len() as u16).to_be_bytes());
        out.extend_from_slice(n);
    }
    out
}

fn parse_avcc(data: &[u8]) -> Result<VideoDecoderConfig> {
    if data.len() < 7 {
        return Err(FaceTimeError::PacketTooShort {
            expected: 7,
            actual: data.len(),
        });
    }
    if data[0] != 1 {
        return Err(FaceTimeError::MalformedPacket(format!(
            "unsupported avcC configurationVersion {}",
            data[0]
        )));
    }
    let profile_idc = data[1];
    let profile_compat = data[2];
    let level_idc = data[3];
    let length_size_minus_one = data[4] & 0x03;
    let num_sps = (data[5] & 0x1f) as usize;

    let mut offset = 6usize;
    let mut sps = Vec::with_capacity(num_sps);
    for _ in 0..num_sps {
        if data.len() - offset < 2 {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + 2,
                actual: data.len(),
            });
        }
        let len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;
        if data.len() - offset < len {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + len,
                actual: data.len(),
            });
        }
        sps.push(data[offset..offset + len].to_vec());
        offset += len;
    }

    if offset >= data.len() {
        return Err(FaceTimeError::PacketTooShort {
            expected: offset + 1,
            actual: data.len(),
        });
    }
    let num_pps = data[offset] as usize;
    offset += 1;
    let mut pps = Vec::with_capacity(num_pps);
    for _ in 0..num_pps {
        if data.len() - offset < 2 {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + 2,
                actual: data.len(),
            });
        }
        let len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;
        if data.len() - offset < len {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + len,
                actual: data.len(),
            });
        }
        pps.push(data[offset..offset + len].to_vec());
        offset += len;
    }

    Ok(VideoDecoderConfig::Avc {
        profile_idc,
        profile_compat,
        level_idc,
        length_size_minus_one,
        sps,
        pps,
    })
}

fn encode_hvcc(
    general_profile_idc: u8,
    general_level_idc: u8,
    length_size_minus_one: u8,
    vps: &[Vec<u8>],
    sps: &[Vec<u8>],
    pps: &[Vec<u8>],
) -> Vec<u8> {
    let mut arrays: Vec<(u8, &[Vec<u8>])> = Vec::new();
    if !vps.is_empty() {
        arrays.push((32, vps));
    }
    if !sps.is_empty() {
        arrays.push((33, sps));
    }
    if !pps.is_empty() {
        arrays.push((34, pps));
    }

    let mut out = Vec::with_capacity(23 + 64);
    out.push(1); // configurationVersion
    out.push(general_profile_idc & 0x1f); // general_profile_space(2)|tier(1)|profile_idc(5)
    out.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // general_profile_compatibility_flags
    out.extend_from_slice(&[0xb0, 0x00, 0x00, 0x00, 0x00, 0x00]); // general_constraint_indicator_flags (6B)
    out.push(general_level_idc); // general_level_idc
    out.extend_from_slice(&0xf000u16.to_be_bytes()); // min_spatial_segmentation_idc
    out.push(0xfc); // parallelismType
    out.push(0xfd); // chromaFormat = 4:2:0 (1)
    out.push(0xf8); // bitDepthLumaMinus8 = 0
    out.push(0xf8); // bitDepthChromaMinus8 = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // avgFrameRate
    out.push(0x0c | (length_size_minus_one & 0x03)); // constantFrameRate|numTemporalLayers(1)|temporalIdNested(1)|lenSizeMinusOne
    out.push(arrays.len() as u8); // numOfArrays

    for (nal_type, nals) in arrays {
        out.push(0x80 | (nal_type & 0x3f)); // array_completeness=1 | nal_unit_type
        out.extend_from_slice(&(nals.len() as u16).to_be_bytes());
        for n in nals {
            out.extend_from_slice(&(n.len() as u16).to_be_bytes());
            out.extend_from_slice(n);
        }
    }
    out
}

fn parse_hvcc(data: &[u8]) -> Result<VideoDecoderConfig> {
    if data.len() < 23 {
        return Err(FaceTimeError::PacketTooShort {
            expected: 23,
            actual: data.len(),
        });
    }
    if data[0] != 1 {
        return Err(FaceTimeError::MalformedPacket(format!(
            "unsupported hvcC configurationVersion {}",
            data[0]
        )));
    }
    let general_profile_idc = data[1] & 0x1f;
    let general_level_idc = data[12];
    let length_size_minus_one = data[21] & 0x03;
    let num_arrays = data[22] as usize;

    let mut offset = 23usize;
    let mut vps = Vec::new();
    let mut sps = Vec::new();
    let mut pps = Vec::new();

    for _ in 0..num_arrays {
        if data.len() - offset < 3 {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + 3,
                actual: data.len(),
            });
        }
        let nal_type = data[offset] & 0x3f;
        let num_nalus = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        for _ in 0..num_nalus {
            if data.len() - offset < 2 {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + 2,
                    actual: data.len(),
                });
            }
            let len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;
            if data.len() - offset < len {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + len,
                    actual: data.len(),
                });
            }
            let unit = data[offset..offset + len].to_vec();
            offset += len;
            match nal_type {
                32 => vps.push(unit),
                33 => sps.push(unit),
                34 => pps.push(unit),
                _ => {}
            }
        }
    }

    Ok(VideoDecoderConfig::Hevc {
        general_profile_idc,
        general_level_idc,
        length_size_minus_one,
        vps,
        sps,
        pps,
    })
}

// ============================================================================
// Apple AVFeature NAL Footer + H.264/H.265 0x00 0x00 0x03 EPB Escaping
// ============================================================================

/// Escape raw bytes with H.264/H.265 RBSP emulation-prevention bytes (`0x00 0x00 0x03`).
///
/// Any `0x00 0x00` followed by `0x00`, `0x01`, `0x02`, or `0x03` gets a `0x03` byte inserted
/// right before it, starting with `initial_zero_run` trailing zero bytes from preceding NAL data.
pub fn rbsp_escape_epb_with_leading_zeros(raw: &[u8], initial_zero_run: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 16);
    let mut zeros = initial_zero_run.min(2);
    for &b in raw {
        if zeros == 2 && b <= 0x03 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0x00 {
            zeros = (zeros + 1).min(2);
        } else {
            zeros = 0;
        }
    }
    out
}

/// Escape raw bytes with `0x00 0x00 0x03` emulation-prevention bytes (starting at 0 leading zeros).
pub fn rbsp_escape_epb(raw: &[u8]) -> Vec<u8> {
    rbsp_escape_epb_with_leading_zeros(raw, 0)
}

/// Remove H.264/H.265 RBSP emulation-prevention `0x03` bytes (`0x00 0x00 0x03` -> `0x00 0x00`).
pub fn rbsp_unescape_epb(escaped: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(escaped.len());
    let mut zeros = 0usize;
    let mut i = 0usize;
    while i < escaped.len() {
        let b = escaped[i];
        if zeros == 2 && b == 0x03 {
            // Skip emulation-prevention byte.
            zeros = 0;
            i += 1;
            continue;
        }
        out.push(b);
        if b == 0x00 {
            zeros = (zeros + 1).min(2);
        } else {
            zeros = 0;
        }
        i += 1;
    }
    out
}

/// One tagged record inside an Apple AVFeature NAL footer (`RVRA1`, `CH1`, `CR`, `CF`, `FA`, `VRAE`, `SW`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvFeatureEntry {
    pub tag: Vec<u8>,
    pub value: Vec<u8>,
}

/// Apple per-frame AVFeature metadata footer carried at the tail of VCL NAL units.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvFeatureFooter {
    pub entries: Vec<AvFeatureEntry>,
}

impl AvFeatureFooter {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn with_entry(mut self, tag: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Self {
        self.entries.push(AvFeatureEntry {
            tag: tag.as_ref().to_vec(),
            value: value.as_ref().to_vec(),
        });
        self
    }

    /// Look up the value for a named Apple AVFeature tag (e.g. [`avfeature_tags::RVRA1`]).
    pub fn get(&self, tag: &[u8]) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|e| e.tag.as_slice() == tag)
            .map(|e| e.value.as_slice())
    }

    /// Encode into the unescaped binary AVFeature trailer format.
    pub fn encode_unescaped(&self) -> Result<Vec<u8>> {
        if self.entries.len() > u8::MAX as usize {
            return Err(FaceTimeError::InvalidArgument(
                "AVFeature footer exceeds 255 entries".into(),
            ));
        }
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&AVFT_START_MAGIC);
        out.push(self.entries.len() as u8);
        for entry in &self.entries {
            if entry.tag.is_empty() || entry.tag.len() > u8::MAX as usize {
                return Err(FaceTimeError::InvalidArgument(
                    "AVFeature tag length must be in 1..=255".into(),
                ));
            }
            if entry.value.len() > u16::MAX as usize {
                return Err(FaceTimeError::InvalidArgument(
                    "AVFeature value length exceeds u16::MAX".into(),
                ));
            }
            out.push(entry.tag.len() as u8);
            out.extend_from_slice(&entry.tag);
            out.extend_from_slice(&(entry.value.len() as u16).to_be_bytes());
            out.extend_from_slice(&entry.value);
        }
        let total_len = out.len() + 2 + AVFT_END_MAGIC.len();
        if total_len > u16::MAX as usize {
            return Err(FaceTimeError::InvalidArgument(
                "AVFeature footer exceeds u16::MAX bytes".into(),
            ));
        }
        out.extend_from_slice(&(total_len as u16).to_be_bytes());
        out.extend_from_slice(&AVFT_END_MAGIC);
        Ok(out)
    }

    /// Decode from an unescaped binary AVFeature trailer slice.
    pub fn decode_unescaped(bytes: &[u8]) -> Result<Self> {
        let min_len = AVFT_START_MAGIC.len() + 1 + 2 + AVFT_END_MAGIC.len();
        if bytes.len() < min_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: min_len,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != AVFT_START_MAGIC || bytes[bytes.len() - 4..] != AVFT_END_MAGIC {
            return Err(FaceTimeError::MalformedPacket(
                "AVFeature magic mismatch".into(),
            ));
        }
        let declared_len =
            u16::from_be_bytes([bytes[bytes.len() - 6], bytes[bytes.len() - 5]]) as usize;
        if declared_len != bytes.len() {
            return Err(FaceTimeError::MalformedPacket(format!(
                "AVFeature length mismatch: declared {declared_len}, actual {}",
                bytes.len()
            )));
        }

        let count = bytes[4] as usize;
        let body_end = bytes.len() - 6;
        let mut offset = 5usize;
        let mut entries = Vec::with_capacity(count);

        for _ in 0..count {
            if offset >= body_end {
                return Err(FaceTimeError::MalformedPacket(
                    "truncated AVFeature entry header".into(),
                ));
            }
            let tag_len = bytes[offset] as usize;
            offset += 1;
            if tag_len == 0 || offset + tag_len + 2 > body_end {
                return Err(FaceTimeError::MalformedPacket(
                    "truncated AVFeature tag".into(),
                ));
            }
            let tag = bytes[offset..offset + tag_len].to_vec();
            offset += tag_len;
            let val_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
            offset += 2;
            if offset + val_len > body_end {
                return Err(FaceTimeError::MalformedPacket(
                    "truncated AVFeature value".into(),
                ));
            }
            let value = bytes[offset..offset + val_len].to_vec();
            offset += val_len;
            entries.push(AvFeatureEntry { tag, value });
        }

        if offset != body_end {
            return Err(FaceTimeError::MalformedPacket(
                "trailing bytes inside AVFeature footer".into(),
            ));
        }

        Ok(Self { entries })
    }
}

/// Append an Apple `AvFeatureFooter` onto a VCL NAL unit with boundary-safe `0x00 0x00 0x03`
/// RBSP emulation-prevention escaping so the combined NAL never emulates a start code.
pub fn append_avfeature_footer(nal: &[u8], footer: &AvFeatureFooter) -> Result<Vec<u8>> {
    let raw_footer = footer.encode_unescaped()?;
    let trailing_zeros = nal.iter().rev().take_while(|&&b| b == 0x00).count().min(2);
    let escaped_footer = rbsp_escape_epb_with_leading_zeros(&raw_footer, trailing_zeros);

    let mut out = Vec::with_capacity(nal.len() + escaped_footer.len());
    out.extend_from_slice(nal);
    out.extend_from_slice(&escaped_footer);
    Ok(out)
}

/// Zero-copy AVFeature footer stripper returning `(clean_nal_slice, Option<AvFeatureFooter>)`.
pub(crate) fn strip_avfeature_footer_slice(nal: &[u8]) -> (&[u8], Option<AvFeatureFooter>) {
    // End magic `FTVA` has no 0x00 bytes, so it is never modified by EPB insertion.
    if nal.len() < 11 || nal[nal.len() - 4..] != AVFT_END_MAGIC {
        return (nal, None);
    }

    // Collect the 2 unescaped length bytes immediately preceding `FTVA`, skipping any EPB `0x03`.
    let len_bytes_end = nal.len() - 4;
    let Some(declared_len) = read_tail_u16_unescaped(nal, len_bytes_end) else {
        return (nal, None);
    };
    let declared_len = declared_len as usize;
    // Escaping only inserts bytes, so a valid footer's unescaped length never exceeds `nal.len()`.
    if declared_len < 11 || declared_len > nal.len() {
        return (nal, None);
    }

    // Walk backwards from the end of `nal`, unescaping EPB `0x03` bytes (i.e. `0x03` preceded by
    // an exact run of two `0x00` bytes in the encoded stream) until we collect `declared_len` bytes.
    let mut rev_unescaped = Vec::with_capacity(declared_len);
    let mut idx = nal.len();
    while rev_unescaped.len() < declared_len && idx > 0 {
        idx -= 1;
        let b = nal[idx];
        if b == 0x03
            && idx >= 2
            && nal[idx - 1] == 0x00
            && nal[idx - 2] == 0x00
            && (idx == 2 || nal[idx - 3] != 0x00)
        {
            continue;
        }
        rev_unescaped.push(b);
    }

    if rev_unescaped.len() != declared_len {
        return (nal, None);
    }
    rev_unescaped.reverse();

    match AvFeatureFooter::decode_unescaped(&rev_unescaped) {
        Ok(footer) => (&nal[..idx], Some(footer)),
        Err(_) => (nal, None),
    }
}

/// Strip an escaped Apple `AvFeatureFooter` from a VCL NAL unit if present.
///
/// Returns `(clean_nal, Some(footer))` if a valid escaped footer was found and removed,
/// or `(nal.to_vec(), None)` untouched if the NAL carries no AVFeature trailer.
pub fn strip_avfeature_footer(nal: &[u8]) -> (Vec<u8>, Option<AvFeatureFooter>) {
    let (clean, footer) = strip_avfeature_footer_slice(nal);
    (clean.to_vec(), footer)
}

fn read_tail_u16_unescaped(nal: &[u8], end_exclusive: usize) -> Option<u16> {
    let mut bytes = [0u8; 2];
    let mut collected = 0usize;
    let mut idx = end_exclusive;
    while collected < 2 && idx > 0 {
        idx -= 1;
        let b = nal[idx];
        if b == 0x03
            && idx >= 2
            && nal[idx - 1] == 0x00
            && nal[idx - 2] == 0x00
            && (idx == 2 || nal[idx - 3] != 0x00)
        {
            continue;
        }
        bytes[1 - collected] = b;
        collected += 1;
    }
    if collected == 2 {
        Some(u16::from_be_bytes(bytes))
    } else {
        None
    }
}

// ============================================================================
// FTVideoControlData RTP Header Extension
// ============================================================================

/// FEC block header carried inside `FTVideoControlData` for 1:1 U+1 protected video packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecPacketHeader {
    pub base_seq: u16,
    pub source_count: u8,
    pub parity_count: u8,
    pub index: u8,
}

/// Apple `FTVideoControlData` RTP header extension carrying camera status, rotation,
/// LTR flags, packets-per-frame, frame sequence number, and optional RS FEC header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FtVideoControlData {
    pub camera_status: CameraStatus,
    pub rotation: VideoRotation,
    pub is_keyframe: bool,
    pub ltr_flags: u8,
    pub packets_per_frame: u8,
    pub frame_sequence_number: u16,
    pub fec_header: Option<FecPacketHeader>,
}

impl FtVideoControlData {
    pub const BASE_WIRE_LEN: usize = 5;
    pub const WITH_FEC_WIRE_LEN: usize = 10;

    /// Encode raw `FTVideoControlData` bytes into a stack buffer (`([u8; 10], len)`).
    fn encode_stack(&self) -> ([u8; Self::WITH_FEC_WIRE_LEN], usize) {
        let mut b0 = ((self.camera_status as u8) & 0x03) | (((self.rotation as u8) & 0x03) << 2);
        if self.is_keyframe {
            b0 |= 0x10;
        }
        if self.fec_header.is_some() {
            b0 |= 0x20;
        }
        let mut out = [0u8; Self::WITH_FEC_WIRE_LEN];
        out[0] = b0;
        out[1] = self.ltr_flags;
        out[2] = self.packets_per_frame;
        out[3..5].copy_from_slice(&self.frame_sequence_number.to_be_bytes());
        if let Some(fec) = self.fec_header {
            out[5..7].copy_from_slice(&fec.base_seq.to_be_bytes());
            out[7] = fec.source_count;
            out[8] = fec.parity_count;
            out[9] = fec.index;
            (out, Self::WITH_FEC_WIRE_LEN)
        } else {
            (out, Self::BASE_WIRE_LEN)
        }
    }

    /// Encode raw `FTVideoControlData` bytes (5 bytes without FEC, 10 bytes with FEC).
    pub fn encode(&self) -> Vec<u8> {
        let (buf, len) = self.encode_stack();
        buf[..len].to_vec()
    }

    /// Decode raw `FTVideoControlData` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::BASE_WIRE_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: Self::BASE_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let b0 = bytes[0];
        let has_fec = (b0 & 0x20) != 0;
        let fec_header = if has_fec {
            if bytes.len() < Self::WITH_FEC_WIRE_LEN {
                return Err(FaceTimeError::PacketTooShort {
                    expected: Self::WITH_FEC_WIRE_LEN,
                    actual: bytes.len(),
                });
            }
            Some(FecPacketHeader {
                base_seq: u16::from_be_bytes([bytes[5], bytes[6]]),
                source_count: bytes[7],
                parity_count: bytes[8],
                index: bytes[9],
            })
        } else {
            None
        };

        Ok(Self {
            camera_status: CameraStatus::from_bits(b0 & 0x03),
            rotation: VideoRotation::from_bits((b0 >> 2) & 0x03),
            is_keyframe: (b0 & 0x10) != 0,
            ltr_flags: bytes[1],
            packets_per_frame: bytes[2],
            frame_sequence_number: u16::from_be_bytes([bytes[3], bytes[4]]),
            fec_header,
        })
    }

    /// Wrap inside an RFC 5285 one-byte RTP header extension element on the stack (`([u8; 11], len)`).
    pub(crate) fn encode_rtp_extension_stack(&self) -> ([u8; 1 + Self::WITH_FEC_WIRE_LEN], usize) {
        let (body, body_len) = self.encode_stack();
        let mut ext = [0u8; 1 + Self::WITH_FEC_WIRE_LEN];
        ext[0] = (FT_VIDEO_CONTROL_EXT_ID << 4) | ((body_len - 1) as u8);
        ext[1..1 + body_len].copy_from_slice(&body[..body_len]);
        (ext, 1 + body_len)
    }

    /// Wrap inside an RFC 5285 one-byte RTP header extension element.
    pub fn encode_rtp_extension_bytes(&self) -> Vec<u8> {
        let (ext, len) = self.encode_rtp_extension_stack();
        ext[..len].to_vec()
    }

    /// Extract `FTVideoControlData` from an RFC 5285 one-byte RTP header extension payload.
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
            if ext_bytes.len() - offset < len {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + len,
                    actual: ext_bytes.len(),
                });
            }
            if id == FT_VIDEO_CONTROL_EXT_ID && len >= Self::BASE_WIRE_LEN {
                return Ok(Some(Self::decode(&ext_bytes[offset..offset + len])?));
            }
            offset += len;
        }
        Ok(None)
    }
}

// ============================================================================
// GF(16) Reed-Solomon FEC (x^4 + x + 1, Cauchy Systematic Matrix)
// ============================================================================

/// Primitive polynomial for $GF(2^4)$: $x^4 + x + 1 = 0x13$.
const GF16_POLY: u8 = 0x13;

/// Multiply two elements in $GF(2^4)$ (`0..=15`) modulo `x^4 + x + 1`.
pub const fn gf16_mul(mut a: u8, mut b: u8) -> u8 {
    a &= 0x0f;
    b &= 0x0f;
    let mut res = 0u8;
    let mut i = 0;
    while i < 4 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let carry = a & 0x08;
        a = (a << 1) & 0x0f;
        if carry != 0 {
            a ^= GF16_POLY & 0x0f;
        }
        b >>= 1;
        i += 1;
    }
    res & 0x0f
}

/// Multiplicative inverse in $GF(2^4)$ (`a^(14)` via Fermat's little theorem; `0 -> 0`).
pub const fn gf16_inv(a: u8) -> u8 {
    let a = a & 0x0f;
    if a == 0 {
        return 0;
    }
    // In GF(16)*, order is 15 so a^-1 = a^14 = a^2 * a^4 * a^8.
    let a2 = gf16_mul(a, a);
    let a4 = gf16_mul(a2, a2);
    let a8 = gf16_mul(a4, a4);
    gf16_mul(gf16_mul(a2, a4), a8)
}

/// Divide `a / b` in $GF(2^4)$ (`b != 0`).
pub const fn gf16_div(a: u8, b: u8) -> u8 {
    gf16_mul(a, gf16_inv(b))
}

const fn build_gf16_mul_byte_table() -> [[u8; 256]; 16] {
    let mut table = [[0u8; 256]; 16];
    let mut coeff = 0usize;
    while coeff < 16 {
        let mut byte = 0usize;
        while byte < 256 {
            let hi = gf16_mul((byte >> 4) as u8, coeff as u8);
            let lo = gf16_mul((byte & 0x0f) as u8, coeff as u8);
            table[coeff][byte] = (hi << 4) | lo;
            byte += 1;
        }
        coeff += 1;
    }
    table
}

/// Precomputed 4 KiB L1-resident table multiplying both 4-bit nibbles of a byte in $GF(16)$.
static GF16_MUL_BYTE_TABLE: [[u8; 256]; 16] = build_gf16_mul_byte_table();

/// Multiply both 4-bit nibbles of every byte in `src` by `coeff` in $GF(16)$ and XOR into `dst`.
#[inline]
fn gf16_mul_acc_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    let coeff = coeff & 0x0f;
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let lut = &GF16_MUL_BYTE_TABLE[coeff as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= lut[s as usize];
    }
}

/// Build row `parity_idx` (`0..m`) of the $m \times k$ Cauchy parity matrix over $GF(16)$:
/// `C[r][c] = 1 / ((k + r) XOR c)` for `k + m <= 16` (safe up to 15 total shards).
fn cauchy_parity_coeff(k: usize, parity_idx: usize, source_idx: usize) -> u8 {
    let y = (k + parity_idx) as u8;
    let x = source_idx as u8;
    gf16_inv(y ^ x)
}

/// Systematic GF(16) Reed-Solomon FEC codec for 1:1 FaceTime video protection.
///
/// Supports up to `k + m <= 15` total packets per FEC block and recovers any combination of up
/// to `m` lost source/parity packets with exact variable-length preservation.
#[derive(Debug, Clone, Copy)]
pub struct Gf16RsFec {
    source_count: usize,
    parity_count: usize,
}

impl Gf16RsFec {
    /// Create a GF(16) RS FEC codec for `source_count` (`k`) source packets and
    /// `parity_count` (`m`) parity packets (`k >= 1`, `m >= 1`, `k + m <= 15`).
    pub fn new(source_count: usize, parity_count: usize) -> Result<Self> {
        if source_count == 0 || parity_count == 0 || source_count + parity_count > 15 {
            return Err(FaceTimeError::Fec(format!(
                "invalid GF(16) RS parameters k={source_count}, m={parity_count} (require k>=1, m>=1, k+m<=15)"
            )));
        }
        Ok(Self {
            source_count,
            parity_count,
        })
    }

    pub const fn source_count(&self) -> usize {
        self.source_count
    }

    pub const fn parity_count(&self) -> usize {
        self.parity_count
    }

    /// Generate `parity_count` parity packets from `source_count` variable-length source packets.
    ///
    /// Each source packet is internally framed with a 2-byte big-endian length prefix and
    /// zero-padded to `2 + max_len` so recovered packets preserve exact original lengths.
    pub fn encode(&self, source_packets: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
        if source_packets.len() != self.source_count {
            return Err(FaceTimeError::Fec(format!(
                "expected {} source packets, got {}",
                self.source_count,
                source_packets.len()
            )));
        }
        let max_len = source_packets.iter().map(|p| p.len()).max().unwrap_or(0);
        if max_len > u16::MAX as usize {
            return Err(FaceTimeError::Fec(
                "FEC packet exceeds u16::MAX bytes".into(),
            ));
        }
        let padded_len = 2 + max_len;

        // Accumulate each source packet's 2-byte length header and payload bytes directly into
        // parity buffers without allocating temporary zero-padded source copies.
        let mut parities = Vec::with_capacity(self.parity_count);
        for p in 0..self.parity_count {
            let mut parity = vec![0u8; padded_len];
            for (s, pkt) in source_packets.iter().enumerate() {
                let coeff = cauchy_parity_coeff(self.source_count, p, s);
                let len_hdr = (pkt.len() as u16).to_be_bytes();
                gf16_mul_acc_slice(&mut parity[0..2], &len_hdr, coeff);
                gf16_mul_acc_slice(&mut parity[2..2 + pkt.len()], pkt, coeff);
            }
            parities.push(parity);
        }
        Ok(parities)
    }

    /// Reconstruct all `source_count` source packets from any `>= source_count` received
    /// `(shard_index, bytes)` shards where:
    /// - `0..source_count` are raw source packets (unframed)
    /// - `source_count..source_count + parity_count` are parity packets produced by [`Self::encode`]
    pub fn decode(&self, received: &[(usize, &[u8])]) -> Result<Vec<Vec<u8>>> {
        let k = self.source_count;
        let total = k + self.parity_count;

        // Deduplicate shards by index and select the first `k` valid shards.
        let mut selected = [(0usize, &[][..]); 15];
        let mut selected_len = 0usize;
        let mut seen = [false; 16];
        for &(idx, bytes) in received {
            if idx >= total {
                return Err(FaceTimeError::Fec(format!(
                    "FEC shard index {idx} out of range 0..{total}"
                )));
            }
            if idx < k && bytes.len() > u16::MAX as usize {
                return Err(FaceTimeError::Fec(
                    "FEC source shard exceeds u16::MAX bytes".into(),
                ));
            }
            if !seen[idx] {
                seen[idx] = true;
                selected[selected_len] = (idx, bytes);
                selected_len += 1;
                if selected_len == k {
                    break;
                }
            }
        }
        if selected_len < k {
            return Err(FaceTimeError::Fec(format!(
                "insufficient shards for recovery: have {selected_len}, need {k}"
            )));
        }
        let selected = &selected[..k];

        // Fast path: all `k` source packets received directly.
        if (0..k).all(|i| seen[i]) {
            let mut out = vec![Vec::new(); k];
            for &(idx, bytes) in selected {
                if idx < k {
                    out[idx] = bytes.to_vec();
                }
            }
            return Ok(out);
        }

        // Determine padded symbol length from parity shards (which carry the exact `2 + max_len`).
        let mut padded_len = 0usize;
        for &(idx, bytes) in selected {
            let shard_padded = if idx < k { 2 + bytes.len() } else { bytes.len() };
            padded_len = padded_len.max(shard_padded);
        }
        if padded_len < 2 {
            return Err(FaceTimeError::Fec("empty FEC shard".into()));
        }

        // Build the k x k submatrix `mat` on stack (k <= 14) and RHS byte rows `rhs`.
        let mut mat = [[0u8; 15]; 15];
        let mut rhs = Vec::with_capacity(k);
        for (row_i, &(idx, bytes)) in selected.iter().enumerate() {
            if idx < k {
                mat[row_i][idx] = 1;
                let mut buf = vec![0u8; padded_len];
                buf[0..2].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
                buf[2..2 + bytes.len()].copy_from_slice(bytes);
                rhs.push(buf);
            } else {
                let p = idx - k;
                for (c, cell) in mat[row_i].iter_mut().enumerate().take(k) {
                    *cell = cauchy_parity_coeff(k, p, c);
                }
                if bytes.len() != padded_len {
                    return Err(FaceTimeError::Fec(format!(
                        "parity shard {idx} length {} does not match block symbol length {padded_len}",
                        bytes.len()
                    )));
                }
                rhs.push(bytes.to_vec());
            }
        }

        // Gauss-Jordan elimination over GF(16).
        for col in 0..k {
            let pivot_row = (col..k)
                .find(|&r| mat[r][col] != 0)
                .ok_or_else(|| FaceTimeError::Fec("singular GF(16) decoding matrix".into()))?;
            if pivot_row != col {
                mat.swap(col, pivot_row);
                rhs.swap(col, pivot_row);
            }

            let pivot = mat[col][col];
            if pivot != 1 {
                let inv_p = gf16_inv(pivot);
                for elem in &mut mat[col][col..k] {
                    *elem = gf16_mul(*elem, inv_p);
                }
                scale_gf16_slice(&mut rhs[col], inv_p);
            }

            for r in 0..k {
                if r == col {
                    continue;
                }
                let factor = mat[r][col];
                if factor != 0 {
                    let pivot_vals = mat[col];
                    for (dst, &src) in mat[r][col..k].iter_mut().zip(&pivot_vals[col..k]) {
                        *dst ^= gf16_mul(factor, src);
                    }
                    let (src_row, dst_row) = if r < col {
                        let (left, right) = rhs.split_at_mut(col);
                        (&right[0], &mut left[r])
                    } else {
                        let (left, right) = rhs.split_at_mut(r);
                        (&left[col], &mut right[0])
                    };
                    gf16_mul_acc_slice(dst_row, src_row, factor);
                }
            }
        }

        // Unframe exact original lengths IN-PLACE to avoid reallocating all `k` recovered buffers.
        for row in &mut rhs {
            let orig_len = u16::from_be_bytes([row[0], row[1]]) as usize;
            if 2 + orig_len > row.len() {
                return Err(FaceTimeError::Fec(format!(
                    "corrupted recovered length {orig_len} (max {})",
                    row.len() - 2
                )));
            }
            row.copy_within(2..2 + orig_len, 0);
            row.truncate(orig_len);
        }
        Ok(rhs)
    }
}

#[inline]
fn scale_gf16_slice(slice: &mut [u8], coeff: u8) {
    let coeff = coeff & 0x0f;
    if coeff == 1 {
        return;
    }
    let lut = &GF16_MUL_BYTE_TABLE[coeff as usize];
    for b in slice.iter_mut() {
        *b = lut[*b as usize];
    }
}

// ============================================================================
// High-Level Video RTP Sender & Receiver
// ============================================================================

/// Assembled video access unit delivered from incoming video RTP packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVideoFrame {
    pub ssrc: u32,
    pub codec: VideoCodec,
    pub timestamp: u32,
    pub is_keyframe: bool,
    pub annex_b: Vec<u8>,
    pub image_description: Option<AppleImageDescription>,
    pub av_features: Option<AvFeatureFooter>,
    pub control_data: Option<FtVideoControlData>,
}

/// Stateful Video RTP sender (`PT 123` H.264 & `PT 100` HEVC at 24 kHz clock) supporting
/// Apple `ImageDescription` emission on keyframes, `AvFeatureFooter` attachment, and
/// `FTVideoControlData` RTP header extensions.
#[derive(Debug)]
pub struct VideoRtpSender {
    ssrc: u32,
    mtu: usize,
    next_seq: u16,
    next_frame_seq: u16,
}

impl VideoRtpSender {
    pub fn new(ssrc: u32, mtu: usize) -> Self {
        Self {
            ssrc,
            mtu: mtu.max(64),
            next_seq: 1,
            next_frame_seq: 1,
        }
    }

    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Packetize one video frame and stream each complete RTP packet through `on_packet` using a
    /// caller-provided reusable scratch buffer, avoiding per-packet heap allocations.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_each_frame_packet(
        &mut self,
        codec: VideoCodec,
        timestamp_24khz: u32,
        is_keyframe: bool,
        annex_b: &[u8],
        image_description: Option<&AppleImageDescription>,
        av_footer: Option<&AvFeatureFooter>,
        rotation: VideoRotation,
        camera_status: CameraStatus,
        scratch: &mut Vec<u8>,
        mut on_packet: impl FnMut(&[u8], &RtpHeaderInfo) -> Result<()>,
    ) -> Result<()> {
        let desc_bytes = image_description.map(AppleImageDescription::encode);
        let raw_nals = split_annex_b_nals(annex_b);
        let footer_nal = match (av_footer, raw_nals.last()) {
            (Some(footer), Some(last_nal)) => Some(append_avfeature_footer(last_nal, footer)?),
            _ => None,
        };

        let mut nal_slices: Vec<&[u8]> =
            Vec::with_capacity(raw_nals.len() + usize::from(desc_bytes.is_some()));
        if let Some(ref desc) = desc_bytes {
            nal_slices.push(desc.as_slice());
        }
        if let Some(ref tailed) = footer_nal {
            nal_slices.extend_from_slice(&raw_nals[..raw_nals.len() - 1]);
            nal_slices.push(tailed.as_slice());
        } else {
            nal_slices.extend_from_slice(&raw_nals);
        }

        let mut agg = Vec::new();
        let mut plans = Vec::with_capacity(nal_slices.len() + annex_b.len() / self.mtu.max(1));
        match codec {
            VideoCodec::H264 => plan_h264_packets(&nal_slices, self.mtu, &mut agg, &mut plans)?,
            VideoCodec::Hevc => plan_hevc_packets(&nal_slices, self.mtu, &mut agg, &mut plans)?,
        }

        let frame_seq = self.next_frame_seq;
        self.next_frame_seq = self.next_frame_seq.wrapping_add(1);
        let total = plans.len();
        let pkt_count = total.min(u8::MAX as usize) as u8;

        let ctrl = FtVideoControlData {
            camera_status,
            rotation,
            is_keyframe,
            ltr_flags: 0,
            packets_per_frame: pkt_count,
            frame_sequence_number: frame_seq,
            fec_header: None,
        };
        let (ext_stack, ext_len) = ctrl.encode_rtp_extension_stack();
        let ext_slice = &ext_stack[..ext_len];
        let ext_padded = (ext_len + 3) & !3;
        let pt = codec.payload_type();

        for (i, plan) in plans.iter().enumerate() {
            let marker = i + 1 == total;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);

            scratch.clear();
            scratch.reserve(RTP_FIXED_HEADER_LEN + 4 + ext_padded + plan.payload_len());
            let header_len = write_rtp_header_into(
                scratch,
                pt,
                marker,
                seq,
                timestamp_24khz,
                self.ssrc,
                Some((FT_VIDEO_CONTROL_EXT_PROFILE, ext_slice)),
            );
            plan.write_payload(&agg, scratch);

            let header = RtpHeaderInfo {
                version: 2,
                padding: false,
                extension: true,
                csrc_count: 0,
                marker,
                payload_type: pt & 0x7f,
                sequence_number: seq,
                timestamp: timestamp_24khz,
                ssrc: self.ssrc,
                header_len,
                extension_profile: Some(FT_VIDEO_CONTROL_EXT_PROFILE),
                extension_range: Some((RTP_FIXED_HEADER_LEN + 4)..header_len),
            };
            on_packet(scratch, &header)?;
        }

        Ok(())
    }

    /// Packetize one video frame into outbound RTP packets (ready for SRTP).
    #[allow(clippy::too_many_arguments)]
    pub fn build_frame_packets(
        &mut self,
        codec: VideoCodec,
        timestamp_24khz: u32,
        is_keyframe: bool,
        annex_b: &[u8],
        image_description: Option<&AppleImageDescription>,
        av_footer: Option<&AvFeatureFooter>,
        rotation: VideoRotation,
        camera_status: CameraStatus,
    ) -> Result<Vec<Vec<u8>>> {
        let desc_bytes = image_description.map(AppleImageDescription::encode);
        let raw_nals = split_annex_b_nals(annex_b);
        let footer_nal = match (av_footer, raw_nals.last()) {
            (Some(footer), Some(last_nal)) => Some(append_avfeature_footer(last_nal, footer)?),
            _ => None,
        };

        let mut nal_slices: Vec<&[u8]> =
            Vec::with_capacity(raw_nals.len() + usize::from(desc_bytes.is_some()));
        if let Some(ref desc) = desc_bytes {
            nal_slices.push(desc.as_slice());
        }
        if let Some(ref tailed) = footer_nal {
            nal_slices.extend_from_slice(&raw_nals[..raw_nals.len() - 1]);
            nal_slices.push(tailed.as_slice());
        } else {
            nal_slices.extend_from_slice(&raw_nals);
        }

        let mut agg = Vec::new();
        let mut plans = Vec::with_capacity(nal_slices.len() + annex_b.len() / self.mtu.max(1));
        match codec {
            VideoCodec::H264 => plan_h264_packets(&nal_slices, self.mtu, &mut agg, &mut plans)?,
            VideoCodec::Hevc => plan_hevc_packets(&nal_slices, self.mtu, &mut agg, &mut plans)?,
        }

        let frame_seq = self.next_frame_seq;
        self.next_frame_seq = self.next_frame_seq.wrapping_add(1);
        let total = plans.len();
        let pkt_count = total.min(u8::MAX as usize) as u8;

        let ctrl = FtVideoControlData {
            camera_status,
            rotation,
            is_keyframe,
            ltr_flags: 0,
            packets_per_frame: pkt_count,
            frame_sequence_number: frame_seq,
            fec_header: None,
        };
        let (ext_stack, ext_len) = ctrl.encode_rtp_extension_stack();
        let ext_slice = &ext_stack[..ext_len];
        let ext_padded = (ext_len + 3) & !3;
        let pt = codec.payload_type();

        let mut packets = Vec::with_capacity(total);
        for (i, plan) in plans.iter().enumerate() {
            let marker = i + 1 == total;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            let mut pkt =
                Vec::with_capacity(RTP_FIXED_HEADER_LEN + 4 + ext_padded + plan.payload_len());
            write_rtp_header_into(
                &mut pkt,
                pt,
                marker,
                seq,
                timestamp_24khz,
                self.ssrc,
                Some((FT_VIDEO_CONTROL_EXT_PROFILE, ext_slice)),
            );
            plan.write_payload(&agg, &mut pkt);
            packets.push(pkt);
        }

        Ok(packets)
    }
}

/// Frames that may be in flight at once (packets reordered across a frame boundary).
const MAX_PENDING_FRAMES: usize = 4;

/// Upper bound on packets buffered for one access unit.
const MAX_PACKETS_PER_FRAME: usize = 2048;

/// A packet at most this far behind the delivery point is late; anything further away is a
/// sequence discontinuity that reassembly resynchronizes to.
const MAX_LATE_PACKETS: u16 = 1024;

/// Returns `true` if `payload` is a fragment other than the first of its NAL unit.
fn is_fragment_continuation(codec: VideoCodec, payload: &[u8]) -> bool {
    if is_apple_image_description(payload) {
        return false;
    }
    match codec {
        VideoCodec::H264 => {
            payload.len() >= 2 && payload[0] & 0x1f == H264_FU_A_TYPE && payload[1] & 0x80 == 0
        }
        VideoCodec::Hevc => {
            payload.len() >= 3
                && (payload[0] >> 1) & 0x3f == HEVC_FU_TYPE
                && payload[2] & 0x80 == 0
        }
    }
}

/// Packets collected so far for one access unit, keyed by signed distance from `base_seq`.
/// An empty payload marks a sequence number that carried no media (padding, FEC parity).
#[derive(Debug)]
struct PendingFrame {
    ssrc: u32,
    codec: VideoCodec,
    timestamp: u32,
    base_seq: u16,
    packets: BTreeMap<i16, Vec<u8>>,
    marker: Option<i16>,
    control: Option<FtVideoControlData>,
}

impl PendingFrame {
    /// Whether every packet up to the marker is present. The head is known to be present if it
    /// directly follows the previous frame. After a gap it must at least start a NAL unit and
    /// satisfy the sender's advertised packet count.
    fn is_complete(&self, next_seq: Option<u16>) -> bool {
        let (Some(marker), Some((&first, head))) = (self.marker, self.packets.first_key_value())
        else {
            return false;
        };
        let expected = i32::from(marker) - i32::from(first) + 1;
        let contiguous = expected == self.packets.range(..=marker).count() as i32;
        let head_present = next_seq == Some(self.base_seq.wrapping_add(first as u16))
            || (!is_fragment_continuation(self.codec, head)
                && self.control.is_none_or(|c| {
                    // The 8-bit count saturates, so its maximum says nothing.
                    c.packets_per_frame == u8::MAX || expected >= i32::from(c.packets_per_frame)
                }));
        contiguous && head_present
    }

    fn assemble(self) -> Result<Option<DecodedVideoFrame>> {
        let marker = self.marker;
        let est_bytes: usize = self
            .packets
            .iter()
            .take_while(|&(&k, _)| marker.is_none_or(|m| k <= m))
            .map(|(_, p)| p.len() + 4)
            .sum();

        let mut h264 = H264RtpDepacketizer::default();
        let mut hevc = HevcRtpDepacketizer::default();
        let mut annex_b = Vec::with_capacity(est_bytes);
        let mut image_description = None;
        let mut av_features = None;

        for (&key, payload) in &self.packets {
            if let Some(m) = marker
                && key > m
            {
                break;
            }
            if payload.is_empty() {
                continue;
            }
            let mut emit = |nal: &[u8]| -> Result<()> {
                if is_apple_image_description(nal) {
                    let desc = AppleImageDescription::parse(nal)?;
                    desc.append_annex_b_parameter_sets(&mut annex_b);
                    image_description = Some(desc);
                } else {
                    let (clean_nal, footer) = strip_avfeature_footer_slice(nal);
                    if footer.is_some() {
                        av_features = footer;
                    }
                    annex_b.extend_from_slice(&ANNEXB_START_CODE);
                    annex_b.extend_from_slice(clean_nal);
                }
                Ok(())
            };
            match self.codec {
                VideoCodec::H264 => h264.depacketize_nals(payload, &mut emit)?,
                VideoCodec::Hevc => hevc.depacketize_nals(payload, &mut emit)?,
            }
        }

        if annex_b.is_empty() {
            return Ok(None);
        }
        let is_keyframe =
            self.control.is_some_and(|c| c.is_keyframe) || image_description.is_some();
        Ok(Some(DecodedVideoFrame {
            ssrc: self.ssrc,
            codec: self.codec,
            timestamp: self.timestamp,
            is_keyframe,
            annex_b,
            image_description,
            av_features,
            control_data: self.control,
        }))
    }
}

/// Stateful Video RTP receiver for one SSRC. Reassembles access units by RTP timestamp in
/// sequence-number order (tolerating reordering, dropping units with missing packets), parses
/// Apple `ImageDescription` (`avcC`/`hvcC`), strips `AvFeatureFooter` metadata from VCL NALs,
/// and prepends the parameter sets before keyframes.
#[derive(Debug, Default)]
pub struct VideoRtpReceiver {
    /// In-flight access units in arrival order.
    pending: Vec<PendingFrame>,
    /// Sequence number following the last delivered frame's marker packet.
    next_seq: Option<u16>,
}

impl VideoRtpReceiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a decrypted video RTP packet. Returns `Some(DecodedVideoFrame)` when it completes an
    /// access unit. A frame with lost packets is discarded once a newer frame completes.
    pub fn process_rtp(&mut self, rtp_packet: &[u8]) -> Result<Option<DecodedVideoFrame>> {
        let header = parse_rtp_header(rtp_packet)?;
        self.process_rtp_parsed(rtp_packet, &header)
    }

    /// Feed a decrypted video RTP packet using a pre-parsed header.
    pub(crate) fn process_rtp_parsed(
        &mut self,
        rtp_packet: &[u8],
        header: &RtpHeaderInfo,
    ) -> Result<Option<DecodedVideoFrame>> {
        if rtp_packet.len() < header.header_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: header.header_len,
                actual: rtp_packet.len(),
            });
        }
        let codec = VideoCodec::from_payload_type(header.payload_type).ok_or_else(|| {
            FaceTimeError::MalformedPacket(format!(
                "unsupported video RTP payload type {}",
                header.payload_type
            ))
        })?;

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

        let control = match (header.extension_profile, &header.extension_range) {
            (Some(FT_VIDEO_CONTROL_EXT_PROFILE), Some(range)) => {
                // Advisory metadata: an unparsable element must not cost us the video payload.
                FtVideoControlData::decode_from_rtp_extension(&rtp_packet[range.clone()])
                    .unwrap_or(None)
            }
            _ => None,
        };
        // FEC parity is not codec data: only its sequence number matters for reassembly.
        let is_parity = control
            .and_then(|c| c.fec_header)
            .is_some_and(|fec| fec.index >= fec.source_count);
        if is_parity {
            payload = &[];
        }

        let seq = header.sequence_number;
        if let Some(next) = self.next_seq
            && (1..=MAX_LATE_PACKETS).contains(&next.wrapping_sub(seq))
        {
            return Ok(None);
        }

        let idx = match self
            .pending
            .iter()
            .position(|f| f.timestamp == header.timestamp && f.codec == codec)
        {
            Some(idx) => idx,
            None if payload.is_empty() && !header.marker => {
                // Padding between frames: step over it so the next frame still looks contiguous.
                if self.next_seq == Some(seq) {
                    self.next_seq = Some(seq.wrapping_add(1));
                }
                return Ok(None);
            }
            None => {
                if self.pending.len() == MAX_PENDING_FRAMES {
                    self.pending.remove(0);
                }
                self.pending.push(PendingFrame {
                    ssrc: header.ssrc,
                    codec,
                    timestamp: header.timestamp,
                    base_seq: seq,
                    packets: BTreeMap::new(),
                    marker: None,
                    control: None,
                });
                self.pending.len() - 1
            }
        };

        let frame = &mut self.pending[idx];
        if frame.packets.len() >= MAX_PACKETS_PER_FRAME {
            self.pending.remove(idx);
            return Err(FaceTimeError::MalformedPacket(
                "video access unit exceeds the reassembly limit".into(),
            ));
        }
        let key = seq.wrapping_sub(frame.base_seq) as i16;
        frame.packets.entry(key).or_insert_with(|| payload.to_vec());
        if header.marker {
            frame.marker = Some(key);
        }
        if control.is_some() && !is_parity {
            frame.control = control;
        }

        if !frame.is_complete(self.next_seq) {
            return Ok(None);
        }
        let frame = self.pending.remove(idx);
        let next = frame
            .base_seq
            .wrapping_add(frame.marker.unwrap_or(key) as u16)
            .wrapping_add(1);
        self.next_seq = Some(next);
        // Older incomplete frames can no longer be displayed in order.
        self.pending
            .retain(|f| (f.base_seq.wrapping_sub(next) as i16) >= 0);
        frame.assemble()
    }
}
