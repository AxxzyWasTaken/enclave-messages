//! Pure-Rust implementation of Apple's three AVConference SRTP/SRTCP profiles:
//! - [`AppleSrtpProfile::Aes128CmMkiNoAuth`] (Group FaceTime / GFT)
//! - [`AppleSrtpProfile::Aes128CmHmacSha2mki32`] (1:1 U+1 Audio)
//! - [`AppleSrtpProfile::Aes128CmHmacSha2mki80`] (1:1 U+1 Video)
//!
//! Includes RFC 3711 AES-CM session key derivation, 2-byte MKI, explicit 4-byte
//! Apple ROC trailers (`[roc>>16, roc>>8, roc, 0x20]`), constant-time HMAC-SHA256
//! verification, ROC rollover & resynchronization, and multi-MKI cipher rotation.

use std::collections::HashMap;
use std::sync::Arc;

use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{FaceTimeError, Result};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Length of Apple's explicit RTP Rollover Counter trailer (`[roc2, roc1, roc0, 0x20]`).
pub const APPLE_ROC_TRAILER_LEN: usize = 4;

/// Flag byte in Apple's 4-byte RTP ROC trailer.
pub const APPLE_ROC_TRAILER_FLAG: u8 = 0x20;

/// Length of the 2-byte MKI used by all three Apple SRTP profiles.
pub const APPLE_MKI_LEN: usize = 2;

/// Length of the SRTCP index field (E-flag + 31-bit index).
pub const SRTCP_INDEX_LEN: usize = 4;

/// Minimum RFC 3550 RTP fixed header length.
pub const RTP_FIXED_HEADER_LEN: usize = 12;

/// Minimum RFC 3550 RTCP fixed header + SSRC length.
pub const RTCP_UNENCRYPTED_PREFIX_LEN: usize = 8;

/// Apple's three AVConference SRTP protection profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppleSrtpProfile {
    /// Group calls (GFT): AES-128-CTR + 2B MKI + 4B ROC trailer on every packet, 0B auth tag.
    Aes128CmMkiNoAuth,
    /// 1:1 U+1 Audio: AES-128-CTR + 4B HMAC-SHA256 tag + 2B MKI + 4B ROC trailer when `seq & 0x7f == 0`.
    Aes128CmHmacSha2mki32,
    /// 1:1 U+1 Video: AES-128-CTR + 10B HMAC-SHA256 tag + 2B MKI + 4B ROC trailer when `seq & 0x7f == 0`.
    Aes128CmHmacSha2mki80,
}

impl AppleSrtpProfile {
    /// Master/session AES key length (16 bytes for AES-128).
    pub const fn key_len(self) -> usize {
        16
    }

    /// Master/session salt length (14 bytes for RFC 3711 AES-CM).
    pub const fn salt_len(self) -> usize {
        14
    }

    /// MKI length on the wire (2 bytes).
    pub const fn mki_len(self) -> usize {
        APPLE_MKI_LEN
    }

    /// SRTP authentication tag length in bytes.
    pub const fn rtp_auth_tag_len(self) -> usize {
        match self {
            Self::Aes128CmMkiNoAuth => 0,
            Self::Aes128CmHmacSha2mki32 => 4,
            Self::Aes128CmHmacSha2mki80 => 10,
        }
    }

    /// SRTCP authentication tag length in bytes.
    pub const fn rtcp_auth_tag_len(self) -> usize {
        match self {
            Self::Aes128CmMkiNoAuth => 0,
            Self::Aes128CmHmacSha2mki32 | Self::Aes128CmHmacSha2mki80 => 10,
        }
    }

    /// Session authentication key length derived via RFC 3711 KDF.
    pub const fn auth_key_len(self) -> usize {
        match self {
            Self::Aes128CmMkiNoAuth => 20,
            Self::Aes128CmHmacSha2mki32 | Self::Aes128CmHmacSha2mki80 => 32,
        }
    }

    /// Whether an RTP packet with `sequence_number` carries the 4-byte explicit ROC trailer.
    pub const fn has_roc_trailer(self, sequence_number: u16) -> bool {
        match self {
            Self::Aes128CmMkiNoAuth => true,
            Self::Aes128CmHmacSha2mki32 | Self::Aes128CmHmacSha2mki80 => {
                (sequence_number & 0x7f) == 0
            }
        }
    }

    /// Byte length of the ROC trailer for a given sequence number (4 or 0).
    pub const fn roc_trailer_len(self, sequence_number: u16) -> usize {
        if self.has_roc_trailer(sequence_number) {
            APPLE_ROC_TRAILER_LEN
        } else {
            0
        }
    }
}

/// Parsed RFC 3550 RTP header summary needed by SRTP (and shared with RTP audio/video modules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpHeaderInfo {
    pub version: u8,
    pub padding: bool,
    pub extension: bool,
    pub csrc_count: u8,
    pub marker: bool,
    pub payload_type: u8,
    pub sequence_number: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    /// Total byte length of the RTP header including CSRC list and optional header extension.
    pub header_len: usize,
    /// Optional extension profile ID (`0xBEDE`, `0x1000`, or Apple profile) and raw byte slice range.
    pub extension_profile: Option<u16>,
    pub extension_range: Option<std::ops::Range<usize>>,
}

/// Parse an RFC 3550 RTP header from raw packet bytes.
pub fn parse_rtp_header(packet: &[u8]) -> Result<RtpHeaderInfo> {
    if packet.len() < RTP_FIXED_HEADER_LEN {
        return Err(FaceTimeError::PacketTooShort {
            expected: RTP_FIXED_HEADER_LEN,
            actual: packet.len(),
        });
    }

    let b0 = packet[0];
    let version = b0 >> 6;
    if version != 2 {
        return Err(FaceTimeError::MalformedPacket(format!(
            "unsupported RTP version {version}"
        )));
    }
    let padding = (b0 & 0x20) != 0;
    let extension = (b0 & 0x10) != 0;
    let csrc_count = b0 & 0x0f;

    let b1 = packet[1];
    let marker = (b1 & 0x80) != 0;
    let payload_type = b1 & 0x7f;

    let sequence_number = u16::from_be_bytes([packet[2], packet[3]]);
    let timestamp = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);

    let mut offset = RTP_FIXED_HEADER_LEN + (csrc_count as usize) * 4;
    if packet.len() < offset {
        return Err(FaceTimeError::PacketTooShort {
            expected: offset,
            actual: packet.len(),
        });
    }

    let mut extension_profile = None;
    let mut extension_range = None;
    if extension {
        if packet.len() < offset + 4 {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + 4,
                actual: packet.len(),
            });
        }
        let profile = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let ext_words = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        let ext_bytes = ext_words * 4;
        if packet.len() < offset + ext_bytes {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + ext_bytes,
                actual: packet.len(),
            });
        }
        extension_profile = Some(profile);
        extension_range = Some(offset..offset + ext_bytes);
        offset += ext_bytes;
    }

    Ok(RtpHeaderInfo {
        version,
        padding,
        extension,
        csrc_count,
        marker,
        payload_type,
        sequence_number,
        timestamp,
        ssrc,
        header_len: offset,
        extension_profile,
        extension_range,
    })
}

/// Build an RFC 3550 RTP packet with optional header extension payload (padded to 32-bit words).
pub fn build_rtp_packet(
    payload_type: u8,
    marker: bool,
    sequence_number: u16,
    timestamp: u32,
    ssrc: u32,
    extension: Option<(u16, &[u8])>,
    payload: &[u8],
) -> Vec<u8> {
    let ext_padded_len = extension.map(|(_, data)| (data.len() + 3) & !3).unwrap_or(0);
    let has_ext = extension.is_some();
    let total_len = RTP_FIXED_HEADER_LEN
        + if has_ext { 4 + ext_padded_len } else { 0 }
        + payload.len();

    let mut out = Vec::with_capacity(total_len);
    out.push(0x80 | if has_ext { 0x10 } else { 0x00 });
    out.push((payload_type & 0x7f) | if marker { 0x80 } else { 0x00 });
    out.extend_from_slice(&sequence_number.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());

    if let Some((profile, ext_data)) = extension {
        out.extend_from_slice(&profile.to_be_bytes());
        let words = (ext_padded_len / 4) as u16;
        out.extend_from_slice(&words.to_be_bytes());
        out.extend_from_slice(ext_data);
        out.resize(out.len() + (ext_padded_len - ext_data.len()), 0);
    }

    out.extend_from_slice(payload);
    out
}

/// RFC 3711 §4.3.1 AES-128-CM key derivation function (with `key_derivation_rate = 0`).
pub fn aes_cm_kdf(
    label: u8,
    master_key: &[u8; 16],
    master_salt: &[u8; 14],
    out_len: usize,
) -> Vec<u8> {
    // key_id = (label << 48) | 0; x = key_id XOR master_salt (112 bits right-aligned -> byte 7).
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(master_salt);
    iv[7] ^= label;

    let mut out = vec![0u8; out_len];
    let mut cipher = Aes128Ctr::new(master_key.into(), (&iv).into());
    cipher.apply_keystream(&mut out);
    out
}

/// Immutable per-key SRTP/SRTCP cipher derived from `(master_key, master_salt, profile)`.
///
/// Can be safely shared across contexts or swapped into an [`SrtpContext`] during key rotation
/// without resetting per-SSRC ROC or replay state.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SrtpCipher {
    #[zeroize(skip)]
    profile: AppleSrtpProfile,
    srtp_enc_key: [u8; 16],
    srtp_salt: [u8; 14],
    srtp_auth_key: Vec<u8>,
    srtcp_enc_key: [u8; 16],
    srtcp_salt: [u8; 14],
    srtcp_auth_key: Vec<u8>,
}

impl std::fmt::Debug for SrtpCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrtpCipher")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl SrtpCipher {
    /// Derive SRTP and SRTCP session keys from the 16-byte master key and 14-byte master salt.
    pub fn new(
        profile: AppleSrtpProfile,
        master_key: &[u8; 16],
        master_salt: &[u8; 14],
    ) -> Self {
        let auth_len = profile.auth_key_len();

        let srtp_enc_vec = aes_cm_kdf(0x00, master_key, master_salt, 16);
        let srtp_auth_key = aes_cm_kdf(0x01, master_key, master_salt, auth_len);
        let srtp_salt_vec = aes_cm_kdf(0x02, master_key, master_salt, 14);

        let srtcp_enc_vec = aes_cm_kdf(0x03, master_key, master_salt, 16);
        let srtcp_auth_key = aes_cm_kdf(0x04, master_key, master_salt, auth_len);
        let srtcp_salt_vec = aes_cm_kdf(0x05, master_key, master_salt, 14);

        let mut srtp_enc_key = [0u8; 16];
        srtp_enc_key.copy_from_slice(&srtp_enc_vec);
        let mut srtp_salt = [0u8; 14];
        srtp_salt.copy_from_slice(&srtp_salt_vec);

        let mut srtcp_enc_key = [0u8; 16];
        srtcp_enc_key.copy_from_slice(&srtcp_enc_vec);
        let mut srtcp_salt = [0u8; 14];
        srtcp_salt.copy_from_slice(&srtcp_salt_vec);

        Self {
            profile,
            srtp_enc_key,
            srtp_salt,
            srtp_auth_key,
            srtcp_enc_key,
            srtcp_salt,
            srtcp_auth_key,
        }
    }

    pub const fn profile(&self) -> AppleSrtpProfile {
        self.profile
    }

    /// Extract the 2-byte MKI from an encrypted SRTP packet, if the packet is large enough.
    pub fn extract_rtp_mki(&self, encrypted: &[u8], sequence_number: u16) -> Option<[u8; 2]> {
        let auth_len = self.profile.rtp_auth_tag_len();
        let trailer_len = self.profile.roc_trailer_len(sequence_number);
        let tail_len = auth_len + trailer_len + APPLE_MKI_LEN;
        if encrypted.len() < RTP_FIXED_HEADER_LEN + tail_len {
            return None;
        }
        let mki_offset = encrypted.len() - tail_len;
        Some([encrypted[mki_offset], encrypted[mki_offset + 1]])
    }

    /// Extract the 2-byte MKI from an encrypted SRTCP packet, if the packet is large enough.
    pub fn extract_rtcp_mki(&self, encrypted: &[u8]) -> Option<[u8; 2]> {
        let tail_len = self.profile.rtcp_auth_tag_len() + APPLE_MKI_LEN;
        if encrypted.len() < RTCP_UNENCRYPTED_PREFIX_LEN + SRTCP_INDEX_LEN + tail_len {
            return None;
        }
        let mki_offset = encrypted.len() - tail_len;
        Some([encrypted[mki_offset], encrypted[mki_offset + 1]])
    }

    /// Extract Apple's advertised 24-bit ROC from the 4-byte ROC trailer if present.
    pub fn extract_rtp_roc(&self, encrypted: &[u8], sequence_number: u16) -> Option<u32> {
        let trailer_len = self.profile.roc_trailer_len(sequence_number);
        if trailer_len == 0 {
            return None;
        }
        let auth_len = self.profile.rtp_auth_tag_len();
        if encrypted.len() < RTP_FIXED_HEADER_LEN + auth_len + trailer_len + APPLE_MKI_LEN {
            return None;
        }
        let trailer_offset = encrypted.len() - auth_len - trailer_len;
        let trailer = &encrypted[trailer_offset..trailer_offset + APPLE_ROC_TRAILER_LEN];
        if (trailer[3] & APPLE_ROC_TRAILER_FLAG) == 0 {
            return None;
        }
        Some(((trailer[0] as u32) << 16) | ((trailer[1] as u32) << 8) | (trailer[2] as u32))
    }

    /// Encrypt a plaintext RTP packet with explicit `roc` and 2-byte `mki`.
    pub fn encrypt_rtp(
        &self,
        plaintext_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
        mki: [u8; APPLE_MKI_LEN],
    ) -> Result<Vec<u8>> {
        if plaintext_rtp.len() < header.header_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: header.header_len,
                actual: plaintext_rtp.len(),
            });
        }

        let auth_len = self.profile.rtp_auth_tag_len();
        let trailer_len = self.profile.roc_trailer_len(header.sequence_number);
        let mut out =
            Vec::with_capacity(plaintext_rtp.len() + APPLE_MKI_LEN + trailer_len + auth_len);
        out.extend_from_slice(plaintext_rtp);

        let iv = build_srtp_iv(&self.srtp_salt, header.ssrc, roc, header.sequence_number);
        let mut cipher = Aes128Ctr::new((&self.srtp_enc_key).into(), (&iv).into());
        cipher.apply_keystream(&mut out[header.header_len..]);

        // Compute HMAC-SHA256 over [header || encrypted_payload || roc_be] before appending MKI/trailer.
        let auth_tag = if auth_len > 0 {
            Some(self.compute_srtp_tag(&out, roc))
        } else {
            None
        };

        out.extend_from_slice(&mki);
        if trailer_len > 0 {
            out.extend_from_slice(&encode_roc_trailer(roc));
        }
        if let Some(tag) = auth_tag {
            out.extend_from_slice(&tag[..auth_len]);
        }

        Ok(out)
    }

    /// Decrypt an encrypted SRTP packet with a known `roc` (verifying HMAC-SHA256 first).
    pub fn decrypt_rtp(
        &self,
        encrypted_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
    ) -> Result<Vec<u8>> {
        let auth_len = self.profile.rtp_auth_tag_len();
        let trailer_len = self.profile.roc_trailer_len(header.sequence_number);
        let min_len = header.header_len + APPLE_MKI_LEN + trailer_len + auth_len;
        if encrypted_rtp.len() < min_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: min_len,
                actual: encrypted_rtp.len(),
            });
        }

        let mki_offset = encrypted_rtp.len() - (auth_len + trailer_len + APPLE_MKI_LEN);
        let auth_offset = encrypted_rtp.len() - auth_len;

        let authenticated_portion = &encrypted_rtp[..mki_offset];
        if auth_len > 0 {
            let actual_tag = &encrypted_rtp[auth_offset..];
            let expected = self.compute_srtp_tag(authenticated_portion, roc);
            if actual_tag.ct_eq(&expected[..auth_len]).unwrap_u8() != 1 {
                return Err(FaceTimeError::AuthenticationFailed);
            }
        }

        let mut out = authenticated_portion.to_vec();
        let iv = build_srtp_iv(&self.srtp_salt, header.ssrc, roc, header.sequence_number);
        let mut cipher = Aes128Ctr::new((&self.srtp_enc_key).into(), (&iv).into());
        cipher.apply_keystream(&mut out[header.header_len..]);
        Ok(out)
    }

    /// Encrypt a plaintext RTCP packet (8B header+SSRC left clear, body encrypted, followed by
    /// 4B E-flag|index, 2B MKI, and optional 10B HMAC-SHA256 tag).
    pub fn encrypt_rtcp(
        &self,
        plaintext_rtcp: &[u8],
        srtcp_index: u32,
        mki: [u8; APPLE_MKI_LEN],
    ) -> Result<Vec<u8>> {
        if plaintext_rtcp.len() < RTCP_UNENCRYPTED_PREFIX_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: RTCP_UNENCRYPTED_PREFIX_LEN,
                actual: plaintext_rtcp.len(),
            });
        }
        let ssrc = u32::from_be_bytes([
            plaintext_rtcp[4],
            plaintext_rtcp[5],
            plaintext_rtcp[6],
            plaintext_rtcp[7],
        ]);
        let masked_index = srtcp_index & 0x7fff_ffff;
        let auth_len = self.profile.rtcp_auth_tag_len();

        let mut out = Vec::with_capacity(
            plaintext_rtcp.len() + SRTCP_INDEX_LEN + APPLE_MKI_LEN + auth_len,
        );
        out.extend_from_slice(plaintext_rtcp);

        let iv = build_srtcp_iv(&self.srtcp_salt, ssrc, masked_index);
        let mut cipher = Aes128Ctr::new((&self.srtcp_enc_key).into(), (&iv).into());
        cipher.apply_keystream(&mut out[RTCP_UNENCRYPTED_PREFIX_LEN..]);

        let e_and_index = masked_index | 0x8000_0000;
        out.extend_from_slice(&e_and_index.to_be_bytes());

        let auth_tag = if auth_len > 0 {
            Some(self.compute_srtcp_tag(&out))
        } else {
            None
        };

        out.extend_from_slice(&mki);
        if let Some(tag) = auth_tag {
            out.extend_from_slice(&tag[..auth_len]);
        }

        Ok(out)
    }

    /// Decrypt an encrypted SRTCP packet, verifying its 10B HMAC-SHA256 tag if enabled.
    pub fn decrypt_rtcp(&self, encrypted_rtcp: &[u8]) -> Result<(Vec<u8>, u32)> {
        let auth_len = self.profile.rtcp_auth_tag_len();
        let min_len = RTCP_UNENCRYPTED_PREFIX_LEN + SRTCP_INDEX_LEN + APPLE_MKI_LEN + auth_len;
        if encrypted_rtcp.len() < min_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: min_len,
                actual: encrypted_rtcp.len(),
            });
        }

        let auth_offset = encrypted_rtcp.len() - auth_len;
        let mki_offset = auth_offset - APPLE_MKI_LEN;
        let index_offset = mki_offset - SRTCP_INDEX_LEN;

        let authenticated_portion = &encrypted_rtcp[..mki_offset];
        if auth_len > 0 {
            let actual_tag = &encrypted_rtcp[auth_offset..];
            let expected = self.compute_srtcp_tag(authenticated_portion);
            if actual_tag.ct_eq(&expected[..auth_len]).unwrap_u8() != 1 {
                return Err(FaceTimeError::AuthenticationFailed);
            }
        }

        let e_and_index = u32::from_be_bytes([
            encrypted_rtcp[index_offset],
            encrypted_rtcp[index_offset + 1],
            encrypted_rtcp[index_offset + 2],
            encrypted_rtcp[index_offset + 3],
        ]);
        let is_encrypted = (e_and_index & 0x8000_0000) != 0;
        let srtcp_index = e_and_index & 0x7fff_ffff;

        let mut out = encrypted_rtcp[..index_offset].to_vec();
        if is_encrypted {
            let ssrc = u32::from_be_bytes([out[4], out[5], out[6], out[7]]);
            let iv = build_srtcp_iv(&self.srtcp_salt, ssrc, srtcp_index);
            let mut cipher = Aes128Ctr::new((&self.srtcp_enc_key).into(), (&iv).into());
            cipher.apply_keystream(&mut out[RTCP_UNENCRYPTED_PREFIX_LEN..]);
        }

        Ok((out, srtcp_index))
    }

    fn compute_srtp_tag(&self, auth_portion: &[u8], roc: u32) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.srtp_auth_key)
            .expect("HMAC accepts derived SRTP auth key");
        mac.update(auth_portion);
        mac.update(&roc.to_be_bytes());
        mac.finalize().into_bytes().into()
    }

    fn compute_srtcp_tag(&self, auth_portion: &[u8]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.srtcp_auth_key)
            .expect("HMAC accepts derived SRTCP auth key");
        mac.update(auth_portion);
        mac.finalize().into_bytes().into()
    }
}

fn encode_roc_trailer(roc: u32) -> [u8; APPLE_ROC_TRAILER_LEN] {
    [
        ((roc >> 16) & 0xff) as u8,
        ((roc >> 8) & 0xff) as u8,
        (roc & 0xff) as u8,
        APPLE_ROC_TRAILER_FLAG,
    ]
}

fn build_srtp_iv(salt: &[u8; 14], ssrc: u32, roc: u32, seq: u16) -> [u8; 16] {
    // IV = (k_s * 2^16) XOR (SSRC * 2^64) XOR (packet_index * 2^16)
    let mut iv = [0u8; 16];
    iv[0..14].copy_from_slice(salt);
    let ssrc_be = ssrc.to_be_bytes();
    for i in 0..4 {
        iv[4 + i] ^= ssrc_be[i];
    }
    let roc_be = roc.to_be_bytes();
    for i in 0..4 {
        iv[8 + i] ^= roc_be[i];
    }
    let seq_be = seq.to_be_bytes();
    iv[12] ^= seq_be[0];
    iv[13] ^= seq_be[1];
    iv
}

fn build_srtcp_iv(salt: &[u8; 14], ssrc: u32, srtcp_index: u32) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0..14].copy_from_slice(salt);
    let ssrc_be = ssrc.to_be_bytes();
    for i in 0..4 {
        iv[4 + i] ^= ssrc_be[i];
    }
    let idx_be = (srtcp_index & 0x7fff_ffff).to_be_bytes();
    for i in 0..4 {
        iv[10 + i] ^= idx_be[i];
    }
    iv
}

/// 64-packet sliding-window replay detector for SRTP/SRTCP.
#[derive(Debug, Default, Clone)]
struct ReplayWindow {
    initialized: bool,
    max_index: u64,
    bitmap: u64,
}

impl ReplayWindow {
    fn check(&self, index: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if index > self.max_index {
            return true;
        }
        let delta = self.max_index - index;
        if delta >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << delta)) == 0
    }

    fn accept(&mut self, index: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_index = index;
            self.bitmap = 1;
            return;
        }
        if index > self.max_index {
            let shift = index - self.max_index;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_index = index;
        } else {
            let delta = self.max_index - index;
            if delta < 64 {
                self.bitmap |= 1u64 << delta;
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
struct SsrcState {
    initialized: bool,
    roc: u32,
    s_l: u16,
    replay: ReplayWindow,
    srtcp_index: u32,
    srtcp_replay: ReplayWindow,
}

impl SsrcState {
    /// RFC 3711 Appendix A ROC estimation for an incoming or outgoing sequence number.
    /// Returns `None` if the 48-bit packet index space is exhausted.
    fn estimate_roc(&self, seq: u16) -> Option<u32> {
        if !self.initialized {
            return Some(self.roc);
        }
        // The RFC comparisons are on signed integers: a slightly reordered packet (`seq` just
        // below `s_l`) must stay in the current rollover period, so no wrapping arithmetic here.
        let (seq, s_l) = (i32::from(seq), i32::from(self.s_l));
        if s_l < 0x8000 {
            if seq - s_l > 0x8000 {
                return Some(self.roc.saturating_sub(1));
            }
        } else if s_l - 0x8000 > seq {
            return self.roc.checked_add(1);
        }
        Some(self.roc)
    }

    /// Advance the highest accepted packet index. Late packets never move `(roc, s_l)` backwards.
    fn advance(&mut self, seq: u16, roc: u32) {
        let index = packet_index(roc, seq);
        if !self.initialized || index > packet_index(self.roc, self.s_l) {
            self.initialized = true;
            self.roc = roc;
            self.s_l = seq;
        }
    }
}

const fn packet_index(roc: u32, seq: u16) -> u64 {
    ((roc as u64) << 16) | seq as u64
}

/// Number of unauthenticated Group packets after which the 1:1 cipher retained across a
/// 1:1 -> Group upgrade is retired.
const UPGRADE_GRACE_PACKETS: u16 = 512;

/// Stateful one-way SRTP/SRTCP context supporting ROC tracking, explicit Apple ROC trailer
/// resynchronization, optional replay protection, and key rotation across 2-byte MKIs.
#[derive(Debug)]
pub struct SrtpContext {
    cipher: Arc<SrtpCipher>,
    mki_ciphers: HashMap<[u8; APPLE_MKI_LEN], Arc<SrtpCipher>>,
    /// Authenticated 1:1 cipher retained across a 1:1 -> Group upgrade, plus its remaining grace.
    ///
    /// The Group profile has no authentication tag, so a 1:1 packet still in flight at the moment
    /// of the switch would otherwise "decrypt" to garbage and poison the ROC / replay state.
    upgrade_cipher: Option<(Arc<SrtpCipher>, u16)>,
    ssrc_states: HashMap<u32, SsrcState>,
    replay_protection: bool,
}

impl SrtpContext {
    /// Create a new SRTP context for a single `(profile, master_key, master_salt)`.
    pub fn new(
        profile: AppleSrtpProfile,
        master_key: &[u8; 16],
        master_salt: &[u8; 14],
        replay_protection: bool,
    ) -> Self {
        let cipher = Arc::new(SrtpCipher::new(profile, master_key, master_salt));
        Self::with_cipher(cipher, replay_protection)
    }

    /// Create a new SRTP context backed by a shared [`SrtpCipher`].
    pub fn with_cipher(cipher: Arc<SrtpCipher>, replay_protection: bool) -> Self {
        Self {
            cipher,
            mki_ciphers: HashMap::new(),
            upgrade_cipher: None,
            ssrc_states: HashMap::new(),
            replay_protection,
        }
    }

    /// Register a cipher for a specific 2-byte MKI (enables seamless decryption of late packets
    /// during MKM key rotation).
    pub fn register_mki_cipher(&mut self, mki: [u8; APPLE_MKI_LEN], cipher: Arc<SrtpCipher>) {
        self.mki_ciphers.insert(mki, cipher);
    }

    /// Swap the active cipher without resetting per-SSRC ROC or replay state, returning the old one.
    pub fn replace_cipher(&mut self, cipher: Arc<SrtpCipher>) -> Arc<SrtpCipher> {
        let is_authenticated = |c: &SrtpCipher| c.profile().rtp_auth_tag_len() > 0;
        if is_authenticated(&cipher) {
            self.upgrade_cipher = None;
        } else if is_authenticated(&self.cipher) {
            self.upgrade_cipher = Some((Arc::clone(&self.cipher), UPGRADE_GRACE_PACKETS));
        }
        std::mem::replace(&mut self.cipher, cipher)
    }

    /// Explicitly set the ROC for an SSRC (useful for mid-call joins and rollover tests).
    pub fn set_roc(&mut self, ssrc: u32, roc: u32) {
        let state = self.ssrc_states.entry(ssrc).or_default();
        state.roc = roc;
    }

    /// Query the current ROC tracked for an SSRC.
    pub fn get_roc(&self, ssrc: u32) -> Option<u32> {
        self.ssrc_states.get(&ssrc).map(|s| s.roc)
    }

    /// Encrypt a plaintext RTP packet using the active cipher and the supplied 2-byte `mki`.
    pub fn encrypt_rtp(&mut self, plaintext_rtp: &[u8], mki: [u8; APPLE_MKI_LEN]) -> Result<Vec<u8>> {
        let header = parse_rtp_header(plaintext_rtp)?;
        let state = self.ssrc_states.entry(header.ssrc).or_default();
        let roc = state
            .estimate_roc(header.sequence_number)
            .ok_or_else(|| FaceTimeError::Crypto("SRTP packet index overflow".into()))?;

        let encrypted = self.cipher.encrypt_rtp(plaintext_rtp, &header, roc, mki)?;
        state.advance(header.sequence_number, roc);
        Ok(encrypted)
    }

    /// Cipher registered for `mki`, ignoring entries left over from another call mode's profile
    /// (their trailer layout differs, so they cannot apply to a packet framed for this one).
    fn registered_cipher(&self, mki: [u8; APPLE_MKI_LEN]) -> Option<Arc<SrtpCipher>> {
        self.mki_ciphers
            .get(&mki)
            .filter(|c| c.profile() == self.cipher.profile())
            .cloned()
    }

    /// Decrypt an encrypted SRTP packet, resolving MKI cipher overrides and explicit ROC trailers.
    pub fn decrypt_rtp(&mut self, encrypted_rtp: &[u8]) -> Result<Vec<u8>> {
        let header = parse_rtp_header(encrypted_rtp)?;

        if let Some(legacy) = self.upgrade_cipher.as_ref().map(|(c, _)| Arc::clone(c)) {
            match self.decrypt_rtp_with(&legacy, encrypted_rtp, &header) {
                // The HMAC proves this is a late 1:1 packet, whether fresh or replayed.
                res @ (Ok(_) | Err(FaceTimeError::ReplayDetected(_))) => return res,
                Err(_) => {}
            }
        }

        let registered = self
            .cipher
            .extract_rtp_mki(encrypted_rtp, header.sequence_number)
            .and_then(|mki| self.registered_cipher(mki));
        let cipher = match registered {
            Some(cipher) => cipher,
            // Without an auth tag nothing else would catch a packet protected by a key we do not
            // hold yet: it would be delivered as garbage. Reject unknown MKIs instead.
            None if self.cipher.profile().rtp_auth_tag_len() == 0
                && !self.mki_ciphers.is_empty() =>
            {
                return Err(FaceTimeError::Crypto(
                    "SRTP packet uses an unknown MKI".into(),
                ));
            }
            None => Arc::clone(&self.cipher),
        };

        let decrypted = self.decrypt_rtp_with(&cipher, encrypted_rtp, &header)?;
        if let Some((_, grace)) = &mut self.upgrade_cipher {
            *grace -= 1;
            if *grace == 0 {
                self.upgrade_cipher = None;
            }
        }
        Ok(decrypted)
    }

    fn decrypt_rtp_with(
        &mut self,
        cipher: &SrtpCipher,
        encrypted_rtp: &[u8],
        header: &RtpHeaderInfo,
    ) -> Result<Vec<u8>> {
        let seq = header.sequence_number;
        let roc = match cipher.extract_rtp_roc(encrypted_rtp, seq) {
            Some(explicit) => explicit,
            None => match self.ssrc_states.get(&header.ssrc) {
                Some(state) => state
                    .estimate_roc(seq)
                    .ok_or_else(|| FaceTimeError::Crypto("SRTP packet index overflow".into()))?,
                None => 0,
            },
        };

        let decrypted = cipher.decrypt_rtp(encrypted_rtp, header, roc)?;

        // Touch per-SSRC state strictly AFTER authentication succeeds, so forged packets can
        // neither desync the ROC nor grow the SSRC table.
        let state = self.ssrc_states.entry(header.ssrc).or_default();
        if self.replay_protection {
            // An explicit ROC trailer gets no exemption: a replayed old trailer packet is
            // authentic, and accepting it would roll the ROC and replay window backwards.
            let index = packet_index(roc, seq);
            if !state.replay.check(index) {
                return Err(FaceTimeError::ReplayDetected(index));
            }
            state.replay.accept(index);
        }
        state.advance(seq, roc);

        Ok(decrypted)
    }

    /// Encrypt an outbound RTCP packet, auto-incrementing the per-SSRC SRTCP index.
    pub fn encrypt_rtcp(
        &mut self,
        plaintext_rtcp: &[u8],
        mki: [u8; APPLE_MKI_LEN],
    ) -> Result<Vec<u8>> {
        if plaintext_rtcp.len() < RTCP_UNENCRYPTED_PREFIX_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: RTCP_UNENCRYPTED_PREFIX_LEN,
                actual: plaintext_rtcp.len(),
            });
        }
        let ssrc = u32::from_be_bytes([
            plaintext_rtcp[4],
            plaintext_rtcp[5],
            plaintext_rtcp[6],
            plaintext_rtcp[7],
        ]);
        let state = self.ssrc_states.entry(ssrc).or_default();
        state.srtcp_index = state.srtcp_index.wrapping_add(1) & 0x7fff_ffff;
        let idx = state.srtcp_index;
        self.cipher.encrypt_rtcp(plaintext_rtcp, idx, mki)
    }

    /// Decrypt an inbound SRTCP packet with optional replay detection.
    pub fn decrypt_rtcp(&mut self, encrypted_rtcp: &[u8]) -> Result<Vec<u8>> {
        if encrypted_rtcp.len() < RTCP_UNENCRYPTED_PREFIX_LEN {
            return Err(FaceTimeError::PacketTooShort {
                expected: RTCP_UNENCRYPTED_PREFIX_LEN,
                actual: encrypted_rtcp.len(),
            });
        }
        let ssrc = u32::from_be_bytes([
            encrypted_rtcp[4],
            encrypted_rtcp[5],
            encrypted_rtcp[6],
            encrypted_rtcp[7],
        ]);

        // Honour the MKI so SRTCP survives key rotation exactly like SRTP. Some peers leave the
        // SRTCP MKI zeroed, so an unknown value falls back to the active cipher.
        let cipher = self
            .cipher
            .extract_rtcp_mki(encrypted_rtcp)
            .and_then(|mki| self.registered_cipher(mki))
            .unwrap_or_else(|| Arc::clone(&self.cipher));
        let (decrypted, srtcp_index) = cipher.decrypt_rtcp(encrypted_rtcp)?;
        let state = self.ssrc_states.entry(ssrc).or_default();
        if self.replay_protection && !state.srtcp_replay.check(srtcp_index as u64) {
            return Err(FaceTimeError::ReplayDetected(srtcp_index as u64));
        }
        if self.replay_protection {
            state.srtcp_replay.accept(srtcp_index as u64);
        }
        Ok(decrypted)
    }
}
