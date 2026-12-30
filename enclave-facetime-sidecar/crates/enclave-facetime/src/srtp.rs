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

use aes::Aes128Enc;
use ctr::cipher::{InnerIvInit, KeyInit, StreamCipher, StreamCipherCoreWrapper};
use ctr::{CtrCore, flavors};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{FaceTimeError, Result};

type Aes128CtrRef<'a> = StreamCipherCoreWrapper<CtrCore<&'a Aes128Enc, flavors::Ctr128BE>>;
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

/// Write RFC 3550 RTP header (including optional 32-bit-padded extension) into `out`.
pub(crate) fn write_rtp_header_into(
    out: &mut Vec<u8>,
    payload_type: u8,
    marker: bool,
    sequence_number: u16,
    timestamp: u32,
    ssrc: u32,
    extension: Option<(u16, &[u8])>,
) -> usize {
    let start = out.len();
    let has_ext = extension.is_some();
    out.push(0x80 | if has_ext { 0x10 } else { 0x00 });
    out.push((payload_type & 0x7f) | if marker { 0x80 } else { 0x00 });
    out.extend_from_slice(&sequence_number.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());

    if let Some((profile, ext_data)) = extension {
        let ext_padded_len = (ext_data.len() + 3) & !3;
        out.extend_from_slice(&profile.to_be_bytes());
        let words = (ext_padded_len / 4) as u16;
        out.extend_from_slice(&words.to_be_bytes());
        out.extend_from_slice(ext_data);
        out.resize(out.len() + (ext_padded_len - ext_data.len()), 0);
    }
    out.len() - start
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
    write_rtp_header_into(
        &mut out,
        payload_type,
        marker,
        sequence_number,
        timestamp,
        ssrc,
        extension,
    );
    out.extend_from_slice(payload);
    out
}

fn aes_cm_kdf_with_cipher(
    label: u8,
    master_aes: &Aes128Enc,
    master_salt: &[u8; 14],
    out: &mut [u8],
) {
    // key_id = (label << 48) | 0; x = key_id XOR master_salt (112 bits right-aligned -> byte 7).
    let mut iv = [0u8; 16];
    iv[..14].copy_from_slice(master_salt);
    iv[7] ^= label;

    out.fill(0);
    let mut cipher = Aes128CtrRef::from_core(CtrCore::inner_iv_init(master_aes, (&iv).into()));
    cipher.apply_keystream(out);
}

/// RFC 3711 §4.3.1 AES-128-CM key derivation function (with `key_derivation_rate = 0`).
pub fn aes_cm_kdf(
    label: u8,
    master_key: &[u8; 16],
    master_salt: &[u8; 14],
    out_len: usize,
) -> Vec<u8> {
    let master_aes = Aes128Enc::new(master_key.into());
    let mut out = vec![0u8; out_len];
    aes_cm_kdf_with_cipher(label, &master_aes, master_salt, &mut out);
    out
}

/// Immutable per-key SRTP/SRTCP cipher derived from `(master_key, master_salt, profile)`.
///
/// Can be safely shared across contexts or swapped into an [`SrtpContext`] during key rotation
/// without resetting per-SSRC ROC or replay state.
pub struct SrtpCipher {
    profile: AppleSrtpProfile,
    srtp_enc_key: [u8; 16],
    srtp_salt: [u8; 14],
    srtp_auth_key: [u8; 32],
    srtcp_enc_key: [u8; 16],
    srtcp_salt: [u8; 14],
    srtcp_auth_key: [u8; 32],
    /// Pre-expanded AES-128 encryption round keys (skips key schedule on every packet).
    srtp_aes: Aes128Enc,
    srtcp_aes: Aes128Enc,
    /// Pre-keyed HMAC-SHA256 templates (skips 2x SHA-256 ipad/opad compressions per packet).
    srtp_hmac: Option<HmacSha256>,
    srtcp_hmac: Option<HmacSha256>,
}

impl Zeroize for SrtpCipher {
    fn zeroize(&mut self) {
        self.srtp_enc_key.zeroize();
        self.srtp_salt.zeroize();
        self.srtp_auth_key.zeroize();
        self.srtcp_enc_key.zeroize();
        self.srtcp_salt.zeroize();
        self.srtcp_auth_key.zeroize();
        let zero_aes = Aes128Enc::new(&Default::default());
        self.srtp_aes = zero_aes.clone();
        self.srtcp_aes = zero_aes;
        let zero_hmac = <HmacSha256 as Mac>::new_from_slice(&[0u8; 32])
            .expect("HMAC accepts 32-byte zero key");
        if let Some(mac) = &mut self.srtp_hmac {
            *mac = zero_hmac.clone();
        }
        if let Some(mac) = &mut self.srtcp_hmac {
            *mac = zero_hmac;
        }
        std::hint::black_box((
            &self.srtp_aes,
            &self.srtcp_aes,
            &self.srtp_hmac,
            &self.srtcp_hmac,
        ));
        self.srtp_hmac = None;
        self.srtcp_hmac = None;
    }
}

impl ZeroizeOnDrop for SrtpCipher {}

impl Drop for SrtpCipher {
    fn drop(&mut self) {
        self.zeroize();
    }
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
        let master_aes = Aes128Enc::new(master_key.into());

        let mut srtp_enc_key = [0u8; 16];
        let mut srtp_auth_key = [0u8; 32];
        let mut srtp_salt = [0u8; 14];
        aes_cm_kdf_with_cipher(0x00, &master_aes, master_salt, &mut srtp_enc_key);
        aes_cm_kdf_with_cipher(0x01, &master_aes, master_salt, &mut srtp_auth_key[..auth_len]);
        aes_cm_kdf_with_cipher(0x02, &master_aes, master_salt, &mut srtp_salt);

        let mut srtcp_enc_key = [0u8; 16];
        let mut srtcp_auth_key = [0u8; 32];
        let mut srtcp_salt = [0u8; 14];
        aes_cm_kdf_with_cipher(0x03, &master_aes, master_salt, &mut srtcp_enc_key);
        aes_cm_kdf_with_cipher(0x04, &master_aes, master_salt, &mut srtcp_auth_key[..auth_len]);
        aes_cm_kdf_with_cipher(0x05, &master_aes, master_salt, &mut srtcp_salt);

        let srtp_aes = Aes128Enc::new((&srtp_enc_key).into());
        let srtcp_aes = Aes128Enc::new((&srtcp_enc_key).into());
        let srtp_hmac = (profile.rtp_auth_tag_len() > 0).then(|| {
            <HmacSha256 as Mac>::new_from_slice(&srtp_auth_key[..auth_len])
                .expect("HMAC accepts derived SRTP auth key")
        });
        let srtcp_hmac = (profile.rtcp_auth_tag_len() > 0).then(|| {
            <HmacSha256 as Mac>::new_from_slice(&srtcp_auth_key[..auth_len])
                .expect("HMAC accepts derived SRTCP auth key")
        });

        Self {
            profile,
            srtp_enc_key,
            srtp_salt,
            srtp_auth_key,
            srtcp_enc_key,
            srtcp_salt,
            srtcp_auth_key,
            srtp_aes,
            srtcp_aes,
            srtp_hmac,
            srtcp_hmac,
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

    /// Encrypt a plaintext RTP packet into a caller-provided reusable buffer.
    pub(crate) fn encrypt_rtp_into(
        &self,
        plaintext_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
        mki: [u8; APPLE_MKI_LEN],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if plaintext_rtp.len() < header.header_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: header.header_len,
                actual: plaintext_rtp.len(),
            });
        }

        let auth_len = self.profile.rtp_auth_tag_len();
        let trailer_len = self.profile.roc_trailer_len(header.sequence_number);
        let total_len = plaintext_rtp.len() + APPLE_MKI_LEN + trailer_len + auth_len;
        out.clear();
        out.reserve(total_len);
        out.extend_from_slice(plaintext_rtp);

        let iv = build_srtp_iv(&self.srtp_salt, header.ssrc, roc, header.sequence_number);
        let mut cipher =
            Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.srtp_aes, (&iv).into()));
        cipher.apply_keystream(&mut out[header.header_len..]);

        // Compute HMAC-SHA256 over [header || encrypted_payload || roc_be] before appending MKI/trailer.
        let auth_tag = if auth_len > 0 {
            Some(self.compute_srtp_tag(out, roc))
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

        Ok(())
    }

    /// Encrypt a plaintext RTP packet with explicit `roc` and 2-byte `mki`.
    pub fn encrypt_rtp(
        &self,
        plaintext_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
        mki: [u8; APPLE_MKI_LEN],
    ) -> Result<Vec<u8>> {
        let auth_len = self.profile.rtp_auth_tag_len();
        let trailer_len = self.profile.roc_trailer_len(header.sequence_number);
        let mut out =
            Vec::with_capacity(plaintext_rtp.len() + APPLE_MKI_LEN + trailer_len + auth_len);
        self.encrypt_rtp_into(plaintext_rtp, header, roc, mki, &mut out)?;
        Ok(out)
    }

    /// Validate packet length and verify the SRTP authentication tag without decrypting or allocating.
    /// Returns the byte offset where the MKI begins (`authenticated_portion` length).
    pub(crate) fn verify_rtp_and_bounds(
        &self,
        encrypted_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
    ) -> Result<usize> {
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
        if auth_len > 0 {
            let auth_offset = encrypted_rtp.len() - auth_len;
            let actual_tag = &encrypted_rtp[auth_offset..];
            let expected = self.compute_srtp_tag(&encrypted_rtp[..mki_offset], roc);
            if actual_tag.ct_eq(&expected[..auth_len]).unwrap_u8() != 1 {
                return Err(FaceTimeError::AuthenticationFailed);
            }
        }
        Ok(mki_offset)
    }

    /// Decrypt an already-authenticated SRTP slice (`&encrypted_rtp[..mki_offset]`) into `out`.
    pub(crate) fn decrypt_rtp_verified_into(
        &self,
        authenticated_portion: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
        out: &mut Vec<u8>,
    ) {
        out.clear();
        out.reserve(authenticated_portion.len());
        out.extend_from_slice(authenticated_portion);
        let iv = build_srtp_iv(&self.srtp_salt, header.ssrc, roc, header.sequence_number);
        let mut cipher =
            Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.srtp_aes, (&iv).into()));
        cipher.apply_keystream(&mut out[header.header_len..]);
    }

    /// Decrypt an encrypted SRTP packet with a known `roc` (verifying HMAC-SHA256 first).
    pub fn decrypt_rtp(
        &self,
        encrypted_rtp: &[u8],
        header: &RtpHeaderInfo,
        roc: u32,
    ) -> Result<Vec<u8>> {
        let mki_offset = self.verify_rtp_and_bounds(encrypted_rtp, header, roc)?;
        let mut out = Vec::with_capacity(mki_offset);
        self.decrypt_rtp_verified_into(&encrypted_rtp[..mki_offset], header, roc, &mut out);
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
        let mut cipher =
            Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.srtcp_aes, (&iv).into()));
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

    /// Verify an encrypted SRTCP packet's bounds and auth tag, returning `(index_offset, is_encrypted, srtcp_index)`.
    pub(crate) fn verify_rtcp_and_bounds(&self, encrypted_rtcp: &[u8]) -> Result<(usize, bool, u32)> {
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

        if auth_len > 0 {
            let actual_tag = &encrypted_rtcp[auth_offset..];
            let expected = self.compute_srtcp_tag(&encrypted_rtcp[..mki_offset]);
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
        Ok((index_offset, is_encrypted, srtcp_index))
    }

    fn decrypt_rtcp_verified(
        &self,
        encrypted_rtcp: &[u8],
        index_offset: usize,
        is_encrypted: bool,
        srtcp_index: u32,
    ) -> Vec<u8> {
        let mut out = encrypted_rtcp[..index_offset].to_vec();
        if is_encrypted {
            let ssrc = u32::from_be_bytes([out[4], out[5], out[6], out[7]]);
            let iv = build_srtcp_iv(&self.srtcp_salt, ssrc, srtcp_index);
            let mut cipher =
                Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.srtcp_aes, (&iv).into()));
            cipher.apply_keystream(&mut out[RTCP_UNENCRYPTED_PREFIX_LEN..]);
        }
        out
    }

    /// Decrypt an encrypted SRTCP packet, verifying its 10B HMAC-SHA256 tag if enabled.
    pub fn decrypt_rtcp(&self, encrypted_rtcp: &[u8]) -> Result<(Vec<u8>, u32)> {
        let (index_offset, is_encrypted, srtcp_index) =
            self.verify_rtcp_and_bounds(encrypted_rtcp)?;
        let out = self.decrypt_rtcp_verified(encrypted_rtcp, index_offset, is_encrypted, srtcp_index);
        Ok((out, srtcp_index))
    }

    #[inline]
    fn compute_srtp_tag(&self, auth_portion: &[u8], roc: u32) -> [u8; 32] {
        let mut mac = self
            .srtp_hmac
            .as_ref()
            .expect("SRTP HMAC initialized for authenticated profile")
            .clone();
        mac.update(auth_portion);
        mac.update(&roc.to_be_bytes());
        mac.finalize().into_bytes().into()
    }

    #[inline]
    fn compute_srtcp_tag(&self, auth_portion: &[u8]) -> [u8; 32] {
        let mut mac = self
            .srtcp_hmac
            .as_ref()
            .expect("SRTCP HMAC initialized for authenticated profile")
            .clone();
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

/// Upper bound on distinct SSRCs tracked by a single `SrtpContext` (prevents unbounded memory
/// growth under spoofed-SSRC floods in unauthenticated Group mode).
const MAX_TRACKED_SSRCS: usize = 1024;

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

    /// Encrypt a plaintext RTP packet into `out` using a pre-parsed header and active cipher.
    pub(crate) fn encrypt_rtp_parsed_into(
        &mut self,
        plaintext_rtp: &[u8],
        header: &RtpHeaderInfo,
        mki: [u8; APPLE_MKI_LEN],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.ssrc_states.contains_key(&header.ssrc)
            && self.ssrc_states.len() >= MAX_TRACKED_SSRCS
        {
            return Err(FaceTimeError::Crypto(
                "SRTP SSRC tracking table limit exceeded".into(),
            ));
        }
        let state = self.ssrc_states.entry(header.ssrc).or_default();
        let roc = state
            .estimate_roc(header.sequence_number)
            .ok_or_else(|| FaceTimeError::Crypto("SRTP packet index overflow".into()))?;

        self.cipher
            .encrypt_rtp_into(plaintext_rtp, header, roc, mki, out)?;
        state.advance(header.sequence_number, roc);
        Ok(())
    }

    /// Encrypt a plaintext RTP packet using the active cipher and the supplied 2-byte `mki`.
    pub fn encrypt_rtp(&mut self, plaintext_rtp: &[u8], mki: [u8; APPLE_MKI_LEN]) -> Result<Vec<u8>> {
        let header = parse_rtp_header(plaintext_rtp)?;
        let auth_len = self.cipher.profile().rtp_auth_tag_len();
        let trailer_len = self.cipher.profile().roc_trailer_len(header.sequence_number);
        let mut out =
            Vec::with_capacity(plaintext_rtp.len() + APPLE_MKI_LEN + trailer_len + auth_len);
        self.encrypt_rtp_parsed_into(plaintext_rtp, &header, mki, &mut out)?;
        Ok(out)
    }

    /// Decrypt an encrypted SRTP packet into `out` using a pre-parsed header.
    pub(crate) fn decrypt_rtp_parsed_into(
        &mut self,
        encrypted_rtp: &[u8],
        header: &RtpHeaderInfo,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if let Some((legacy, _)) = &self.upgrade_cipher {
            // The HMAC proves this is a late 1:1 packet, whether fresh or replayed.
            if let res @ (Ok(()) | Err(FaceTimeError::ReplayDetected(_))) = decrypt_rtp_with_state(
                legacy,
                &mut self.ssrc_states,
                self.replay_protection,
                encrypted_rtp,
                header,
                out,
            ) {
                return res;
            }
        }

        let active_profile = self.cipher.profile();
        let registered = self
            .cipher
            .extract_rtp_mki(encrypted_rtp, header.sequence_number)
            .and_then(|mki| registered_cipher_ref(&self.mki_ciphers, active_profile, mki));
        let cipher: &SrtpCipher = match registered {
            Some(cipher) => cipher,
            // Without an auth tag nothing else would catch a packet protected by a key we do not
            // hold yet: it would be delivered as garbage. Reject unknown MKIs instead.
            None if active_profile.rtp_auth_tag_len() == 0
                && !self.mki_ciphers.is_empty() =>
            {
                return Err(FaceTimeError::Crypto(
                    "SRTP packet uses an unknown MKI".into(),
                ));
            }
            None => self.cipher.as_ref(),
        };

        decrypt_rtp_with_state(
            cipher,
            &mut self.ssrc_states,
            self.replay_protection,
            encrypted_rtp,
            header,
            out,
        )?;
        if let Some((_, grace)) = &mut self.upgrade_cipher {
            *grace -= 1;
            if *grace == 0 {
                self.upgrade_cipher = None;
            }
        }
        Ok(())
    }

    /// Decrypt an encrypted SRTP packet, resolving MKI cipher overrides and explicit ROC trailers.
    pub fn decrypt_rtp(&mut self, encrypted_rtp: &[u8]) -> Result<Vec<u8>> {
        let header = parse_rtp_header(encrypted_rtp)?;
        let mut out = Vec::new();
        self.decrypt_rtp_parsed_into(encrypted_rtp, &header, &mut out)?;
        Ok(out)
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
        if !self.ssrc_states.contains_key(&ssrc) && self.ssrc_states.len() >= MAX_TRACKED_SSRCS {
            return Err(FaceTimeError::Crypto(
                "SRTP SSRC tracking table limit exceeded".into(),
            ));
        }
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
        let active_profile = self.cipher.profile();
        let cipher: &SrtpCipher = self
            .cipher
            .extract_rtcp_mki(encrypted_rtcp)
            .and_then(|mki| registered_cipher_ref(&self.mki_ciphers, active_profile, mki))
            .unwrap_or_else(|| self.cipher.as_ref());

        // Verify bounds and HMAC strictly before replay check or AES decryption.
        let (index_offset, is_encrypted, srtcp_index) =
            cipher.verify_rtcp_and_bounds(encrypted_rtcp)?;
        if self.replay_protection
            && let Some(state) = self.ssrc_states.get(&ssrc)
            && !state.srtcp_replay.check(srtcp_index as u64)
        {
            return Err(FaceTimeError::ReplayDetected(srtcp_index as u64));
        }
        if !self.ssrc_states.contains_key(&ssrc) && self.ssrc_states.len() >= MAX_TRACKED_SSRCS {
            return Err(FaceTimeError::Crypto(
                "SRTP SSRC tracking table limit exceeded".into(),
            ));
        }

        let decrypted =
            cipher.decrypt_rtcp_verified(encrypted_rtcp, index_offset, is_encrypted, srtcp_index);
        let state = self.ssrc_states.entry(ssrc).or_default();
        if self.replay_protection {
            state.srtcp_replay.accept(srtcp_index as u64);
        }
        Ok(decrypted)
    }
}

/// Borrow the cipher registered for `mki`, ignoring entries left over from another call mode's
/// profile (their trailer layout differs, so they cannot apply to a packet framed for this one).
fn registered_cipher_ref(
    mki_ciphers: &HashMap<[u8; APPLE_MKI_LEN], Arc<SrtpCipher>>,
    active_profile: AppleSrtpProfile,
    mki: [u8; APPLE_MKI_LEN],
) -> Option<&SrtpCipher> {
    mki_ciphers
        .get(&mki)
        .filter(|c| c.profile() == active_profile)
        .map(Arc::as_ref)
}

fn decrypt_rtp_with_state(
    cipher: &SrtpCipher,
    ssrc_states: &mut HashMap<u32, SsrcState>,
    replay_protection: bool,
    encrypted_rtp: &[u8],
    header: &RtpHeaderInfo,
    out: &mut Vec<u8>,
) -> Result<()> {
    let seq = header.sequence_number;
    let roc = match cipher.extract_rtp_roc(encrypted_rtp, seq) {
        Some(explicit) => explicit,
        None => match ssrc_states.get(&header.ssrc) {
            Some(state) => state
                .estimate_roc(seq)
                .ok_or_else(|| FaceTimeError::Crypto("SRTP packet index overflow".into()))?,
            None => 0,
        },
    };

    // Authenticate strictly BEFORE replay check, AES decryption, or SSRC table mutation so
    // forged packets can neither leak replay state nor poison ROC / grow the SSRC table.
    let mki_offset = cipher.verify_rtp_and_bounds(encrypted_rtp, header, roc)?;

    let index = packet_index(roc, seq);
    if replay_protection
        && let Some(state) = ssrc_states.get(&header.ssrc)
        && !state.replay.check(index)
    {
        return Err(FaceTimeError::ReplayDetected(index));
    }
    if !ssrc_states.contains_key(&header.ssrc) && ssrc_states.len() >= MAX_TRACKED_SSRCS {
        return Err(FaceTimeError::Crypto(
            "SRTP SSRC tracking table limit exceeded".into(),
        ));
    }

    cipher.decrypt_rtp_verified_into(&encrypted_rtp[..mki_offset], header, roc, out);

    let state = ssrc_states.entry(header.ssrc).or_default();
    if replay_protection {
        state.replay.accept(index);
    }
    state.advance(seq, roc);
    Ok(())
}
