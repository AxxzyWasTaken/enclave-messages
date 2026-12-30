//! `VCControlChannelV2` SFrame encryption and decryption (`draft-omara-sframe-00`
//! AES-128-CTR + 10-byte HMAC-SHA256, default `byte[0] == 0x40` header).

use aes::Aes128Enc;
use ctr::cipher::{InnerIvInit, KeyInit, StreamCipher, StreamCipherCoreWrapper};
use ctr::{CtrCore, flavors};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use prost::Message;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{FaceTimeError, Result};
use crate::proto::avc::VcccMessageWrapper;

type Aes128CtrRef<'a> = StreamCipherCoreWrapper<CtrCore<&'a Aes128Enc, flavors::Ctr128BE>>;
type HmacSha256 = Hmac<Sha256>;

/// HKDF info prefix for `VCControlChannelV2` base key derivation from MKM/MKS.
pub const VCCC_V2_LABEL: &[u8] = b"VCControlChannelV2";

/// `draft-omara-sframe-00` salt key HKDF label.
pub const SFRAME_SALT_KEY_LABEL: &[u8] = b"SFrameSaltKey";

/// `draft-omara-sframe-00` encryption key HKDF label.
pub const SFRAME_ENC_KEY_LABEL: &[u8] = b"SFrameEncryptionKey";

/// `draft-omara-sframe-00` authentication key HKDF label.
pub const SFRAME_AUTH_KEY_LABEL: &[u8] = b"SFrameAuthenticationKey";

/// Default `VCControlChannelV2` SFrame header byte: `S=0`, `LEN=4` (4B CTR), `X=0`, `KID=0` -> `0x40`.
pub const VCCC_SFRAME_HEADER_BYTE: u8 = 0x40;

/// Truncated HMAC-SHA256 authentication tag length for `VCControlChannelV2` SFrame (80 bits).
pub const SFRAME_AUTH_TAG_LEN: usize = 10;

/// Returns `true` if the first byte indicates an Apple `VCControlChannelV2` SFrame packet (`0x40`).
pub fn is_vccc_sframe_packet(packet: &[u8]) -> bool {
    packet.first().copied() == Some(VCCC_SFRAME_HEADER_BYTE)
}

/// Returns `true` if the packet starts with an SFrame 4-byte-counter control header (`0x40..=0x47`).
pub fn is_sframe_control_packet(packet: &[u8]) -> bool {
    packet.first().is_some_and(|&b| (b & 0xf8) == VCCC_SFRAME_HEADER_BYTE)
}

/// Derived SFrame key triad for a single `(sender_uuid, receiver_uuid)` control channel direction.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SFrameKeys {
    pub base_key: [u8; 32],
    pub salt_key: [u8; 16],
    pub encryption_key: [u8; 16],
    pub authentication_key: [u8; 32],
}

impl std::fmt::Debug for SFrameKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SFrameKeys").finish_non_exhaustive()
    }
}

impl SFrameKeys {
    /// Derive `VCControlChannelV2` SFrame keys from MKM/MKS and participant AVC UUIDs:
    /// - `base = HKDF-SHA256(salt = mks, ikm = mkm, info = "VCControlChannelV2" || sender_uuid || receiver_uuid, 32)`
    /// - `salt_key = HKDF-SHA256(None, base, "SFrameSaltKey", 16)`
    /// - `encryption_key = HKDF-SHA256(None, base, "SFrameEncryptionKey", 16)`
    /// - `authentication_key = HKDF-SHA256(None, base, "SFrameAuthenticationKey", 32)`
    pub fn derive_vccc(
        mkm: &[u8; 32],
        mks: &[u8; 16],
        my_avc_uuid: &[u8],
        peer_avc_uuid: &[u8],
    ) -> Result<Self> {
        let mut info = Vec::with_capacity(VCCC_V2_LABEL.len() + my_avc_uuid.len() + peer_avc_uuid.len());
        info.extend_from_slice(VCCC_V2_LABEL);
        info.extend_from_slice(my_avc_uuid);
        info.extend_from_slice(peer_avc_uuid);

        let hk_base = Hkdf::<Sha256>::new(Some(mks), mkm);
        let mut base_key = [0u8; 32];
        hk_base
            .expand(&info, &mut base_key)
            .map_err(|e| FaceTimeError::Crypto(format!("VCControlChannelV2 HKDF failed: {e}")))?;

        Self::from_base_key(base_key)
    }

    /// Derive the three SFrame subkeys directly from a 32-byte SFrame base secret.
    pub fn from_base_key(base_key: [u8; 32]) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(None, &base_key);
        let mut salt_key = [0u8; 16];
        let mut encryption_key = [0u8; 16];
        let mut authentication_key = [0u8; 32];

        hk.expand(SFRAME_SALT_KEY_LABEL, &mut salt_key)
            .map_err(|e| FaceTimeError::Crypto(format!("SFrameSaltKey expand failed: {e}")))?;
        hk.expand(SFRAME_ENC_KEY_LABEL, &mut encryption_key)
            .map_err(|e| FaceTimeError::Crypto(format!("SFrameEncryptionKey expand failed: {e}")))?;
        hk.expand(SFRAME_AUTH_KEY_LABEL, &mut authentication_key)
            .map_err(|e| {
                FaceTimeError::Crypto(format!("SFrameAuthenticationKey expand failed: {e}"))
            })?;

        Ok(Self {
            base_key,
            salt_key,
            encryption_key,
            authentication_key,
        })
    }
}

/// Decoded SFrame header (`draft-omara-sframe-00` §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SFrameHeader {
    pub signature_present: bool,
    pub key_id: u64,
    pub counter: u64,
    pub header_len: usize,
}

impl SFrameHeader {
    /// Encode a standard `VCControlChannelV2` header into a fixed stack buffer (`([u8; 12], len)`).
    fn encode_vccc_stack(key_id: u64, counter: u32) -> Result<([u8; 12], usize)> {
        let mut out = [0u8; 12];
        if key_id <= 7 {
            // S=0, LEN=4 (0b100 << 4 = 0x40), X=0, KID=key_id
            out[0] = VCCC_SFRAME_HEADER_BYTE | (key_id as u8);
            out[1..5].copy_from_slice(&counter.to_be_bytes());
            Ok((out, 5))
        } else {
            let bytes = key_id.to_be_bytes();
            let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let kid_slice = &bytes[first_nz..];
            let klen = kid_slice.len();
            if klen > 7 {
                return Err(FaceTimeError::InvalidArgument(
                    "SFrame key_id exceeds 7 bytes".into(),
                ));
            }
            // S=0, LEN=4 (0x40), X=1 (0x08), KLEN=klen
            out[0] = VCCC_SFRAME_HEADER_BYTE | 0x08 | (klen as u8);
            out[1..1 + klen].copy_from_slice(kid_slice);
            out[1 + klen..5 + klen].copy_from_slice(&counter.to_be_bytes());
            Ok((out, 5 + klen))
        }
    }

    /// Encode a standard `VCControlChannelV2` header (`byte[0] == 0x40` for `kid = 0`, 4-byte CTR).
    pub fn encode_vccc(key_id: u64, counter: u32) -> Result<Vec<u8>> {
        let (buf, len) = Self::encode_vccc_stack(key_id, counter)?;
        Ok(buf[..len].to_vec())
    }

    /// Decode a `draft-omara-sframe-00` header from the front of a packet.
    pub fn decode(packet: &[u8]) -> Result<Self> {
        if packet.is_empty() {
            return Err(FaceTimeError::PacketTooShort {
                expected: 1,
                actual: 0,
            });
        }
        let meta = packet[0];
        let signature_present = (meta & 0x80) != 0;
        let ctr_len = ((meta >> 4) & 0x07) as usize;
        let extended_kid = (meta & 0x08) != 0;
        let k_field = (meta & 0x07) as usize;

        if ctr_len == 0 {
            return Err(FaceTimeError::MalformedPacket(
                "SFrame CTR length cannot be 0".into(),
            ));
        }

        let mut offset = 1usize;
        let key_id = if extended_kid {
            if k_field == 0 {
                return Err(FaceTimeError::MalformedPacket(
                    "SFrame extended KID length cannot be 0".into(),
                ));
            }
            if packet.len() < offset + k_field {
                return Err(FaceTimeError::PacketTooShort {
                    expected: offset + k_field,
                    actual: packet.len(),
                });
            }
            let val = decode_be_u64(&packet[offset..offset + k_field]);
            offset += k_field;
            val
        } else {
            k_field as u64
        };

        if packet.len() < offset + ctr_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: offset + ctr_len,
                actual: packet.len(),
            });
        }
        let counter = decode_be_u64(&packet[offset..offset + ctr_len]);
        offset += ctr_len;

        Ok(Self {
            signature_present,
            key_id,
            counter,
            header_len: offset,
        })
    }
}

fn decode_be_u64(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | (b as u64);
    }
    acc
}

/// Build the 128-bit AES-CTR initial counter block from `salt_key` and frame `counter`:
/// XOR the big-endian counter into the upper 96 bits (`salt_key ^ (counter << 32)`),
/// leaving the lower 32 bits as the per-block AES-CTR counter space.
fn build_sframe_iv(salt_key: &[u8; 16], counter: u64) -> [u8; 16] {
    let salt_u128 = u128::from_be_bytes(*salt_key);
    let iv_u128 = salt_u128 ^ ((counter as u128) << 32);
    iv_u128.to_be_bytes()
}

/// Stateful `VCControlChannelV2` SFrame encryptor/decryptor with replay protection.
pub struct SFrameContext {
    keys: SFrameKeys,
    aes: Aes128Enc,
    hmac_template: HmacSha256,
    key_id: u64,
    tx_counter: u32,
    rx_initialized: bool,
    rx_max_counter: u64,
    rx_bitmap: u64,
    replay_protection: bool,
}

impl std::fmt::Debug for SFrameContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SFrameContext")
            .field("key_id", &self.key_id)
            .field("tx_counter", &self.tx_counter)
            .field("replay_protection", &self.replay_protection)
            .finish_non_exhaustive()
    }
}

impl Drop for SFrameContext {
    fn drop(&mut self) {
        // Overwrite expanded AES round keys and precomputed HMAC key state before drop,
        // and fence against dead-store elimination.
        self.aes = Aes128Enc::new(&Default::default());
        self.hmac_template = <HmacSha256 as Mac>::new_from_slice(&[0u8; 32])
            .expect("HMAC accepts 32-byte zero key");
        std::hint::black_box(&self.aes);
        std::hint::black_box(&self.hmac_template);
    }
}

impl SFrameContext {
    /// Create a new SFrame context with derived [`SFrameKeys`] and key ID (usually `0` -> `0x40`).
    pub fn new(keys: SFrameKeys, key_id: u64, replay_protection: bool) -> Self {
        let aes = Aes128Enc::new((&keys.encryption_key).into());
        let hmac_template = <HmacSha256 as Mac>::new_from_slice(&keys.authentication_key)
            .expect("HMAC accepts 32-byte SFrame auth key");
        Self {
            keys,
            aes,
            hmac_template,
            key_id,
            tx_counter: 0,
            rx_initialized: false,
            rx_max_counter: 0,
            rx_bitmap: 0,
            replay_protection,
        }
    }

    /// Convenience constructor deriving `VCControlChannelV2` keys from MKM/MKS + AVC UUIDs.
    pub fn from_mkm(
        mkm: &[u8; 32],
        mks: &[u8; 16],
        my_avc_uuid: &[u8],
        peer_avc_uuid: &[u8],
        replay_protection: bool,
    ) -> Result<Self> {
        let keys = SFrameKeys::derive_vccc(mkm, mks, my_avc_uuid, peer_avc_uuid)?;
        Ok(Self::new(keys, 0, replay_protection))
    }

    /// Whether `other` protects the same direction with the same key material.
    pub(crate) fn has_same_keys(&self, other: &Self) -> bool {
        self.key_id == other.key_id
            && self.keys.base_key.ct_eq(&other.keys.base_key).unwrap_u8() == 1
    }

    /// Continue `previous`'s frame counter. AES-CTR keystream depends only on `(key, counter)`,
    /// so a replacement context must never restart at zero.
    pub(crate) fn continue_counter_from(&mut self, previous: &Self) {
        self.tx_counter = self.tx_counter.max(previous.tx_counter);
    }

    /// Encrypt a plaintext control payload with auto-incrementing frame counter and optional AAD.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let counter = self.tx_counter;
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or_else(|| FaceTimeError::Crypto("SFrame counter exhausted".into()))?;
        self.encrypt_with_counter(counter, plaintext, aad)
    }

    /// Encrypt a plaintext control payload with an explicit counter (useful for KAT/unit tests).
    pub fn encrypt_with_counter(
        &self,
        counter: u32,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        let (hdr_buf, hdr_len) = SFrameHeader::encode_vccc_stack(self.key_id, counter)?;
        let header = &hdr_buf[..hdr_len];
        let iv = build_sframe_iv(&self.keys.salt_key, counter as u64);

        let mut frame = Vec::with_capacity(hdr_len + plaintext.len() + SFRAME_AUTH_TAG_LEN);
        frame.extend_from_slice(header);
        frame.extend_from_slice(plaintext);

        let mut cipher = Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.aes, (&iv).into()));
        cipher.apply_keystream(&mut frame[hdr_len..]);

        let tag = self.compute_tag(header, aad, &frame[hdr_len..]);
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    /// Decrypt and authenticate an SFrame packet, returning `(header, plaintext)`.
    pub fn decrypt(&mut self, frame: &[u8], aad: &[u8]) -> Result<(SFrameHeader, Vec<u8>)> {
        let header = SFrameHeader::decode(frame)?;
        if header.signature_present {
            return Err(FaceTimeError::MalformedPacket(
                "SFrame multi-frame signatures are not used by VCControlChannelV2".into(),
            ));
        }
        let min_len = header.header_len + SFRAME_AUTH_TAG_LEN;
        if frame.len() < min_len {
            return Err(FaceTimeError::PacketTooShort {
                expected: min_len,
                actual: frame.len(),
            });
        }
        if header.key_id != self.key_id {
            return Err(FaceTimeError::MalformedPacket(format!(
                "SFrame key_id mismatch: expected {}, got {}",
                self.key_id, header.key_id
            )));
        }

        let tag_offset = frame.len() - SFRAME_AUTH_TAG_LEN;
        let header_bytes = &frame[..header.header_len];
        let ciphertext = &frame[header.header_len..tag_offset];
        let actual_tag = &frame[tag_offset..];

        // Authenticate strictly before checking replay so forged packets never leak replay state.
        let expected_tag = self.compute_tag(header_bytes, aad, ciphertext);
        if actual_tag.ct_eq(&expected_tag).unwrap_u8() != 1 {
            return Err(FaceTimeError::AuthenticationFailed);
        }

        if self.replay_protection && !self.check_replay(header.counter) {
            return Err(FaceTimeError::ReplayDetected(header.counter));
        }

        let iv = build_sframe_iv(&self.keys.salt_key, header.counter);
        let mut plaintext = ciphertext.to_vec();
        let mut cipher = Aes128CtrRef::from_core(CtrCore::inner_iv_init(&self.aes, (&iv).into()));
        cipher.apply_keystream(&mut plaintext);

        if self.replay_protection {
            self.accept_replay(header.counter);
        }

        Ok((header, plaintext))
    }

    fn compute_tag(
        &self,
        header_bytes: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> [u8; SFRAME_AUTH_TAG_LEN] {
        let mut mac = self.hmac_template.clone();
        mac.update(header_bytes);
        mac.update(aad);
        mac.update(ciphertext);
        let full = mac.finalize().into_bytes();
        let mut tag = [0u8; SFRAME_AUTH_TAG_LEN];
        tag.copy_from_slice(&full[..SFRAME_AUTH_TAG_LEN]);
        tag
    }

    /// Encode and SFrame-encrypt a `VcccMessageWrapper` control protobuf.
    pub fn encrypt_vccc_message(&mut self, msg: &VcccMessageWrapper) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(msg.encoded_len());
        msg.encode(&mut buf)?;
        self.encrypt(&buf, &[])
    }

    /// SFrame-decrypt and decode a `VcccMessageWrapper` control protobuf.
    pub fn decrypt_vccc_message(&mut self, frame: &[u8]) -> Result<VcccMessageWrapper> {
        let (_, plaintext) = self.decrypt(frame, &[])?;
        Ok(VcccMessageWrapper::decode(plaintext.as_slice())?)
    }

    fn check_replay(&self, counter: u64) -> bool {
        if !self.rx_initialized {
            return true;
        }
        if counter > self.rx_max_counter {
            return true;
        }
        let delta = self.rx_max_counter - counter;
        if delta >= 64 {
            return false;
        }
        (self.rx_bitmap & (1u64 << delta)) == 0
    }

    fn accept_replay(&mut self, counter: u64) {
        if !self.rx_initialized {
            self.rx_initialized = true;
            self.rx_max_counter = counter;
            self.rx_bitmap = 1;
            return;
        }
        if counter > self.rx_max_counter {
            let shift = counter - self.rx_max_counter;
            if shift >= 64 {
                self.rx_bitmap = 1;
            } else {
                self.rx_bitmap = (self.rx_bitmap << shift) | 1;
            }
            self.rx_max_counter = counter;
        } else {
            let delta = self.rx_max_counter - counter;
            if delta < 64 {
                self.rx_bitmap |= 1u64 << delta;
            }
        }
    }
}
