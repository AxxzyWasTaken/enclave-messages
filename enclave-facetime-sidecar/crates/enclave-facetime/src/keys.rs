//! AVConference key exchange, NGM QRKeying signatures, GFT-MKM wrapping,
//! AVCBlob encryption, and QuickRelay KDFs.

use aes_gcm::{
    Aes256Gcm, Nonce, Tag,
    aead::{Aead, AeadInPlace, KeyInit, Payload},
};
use aes_kw::KekAes256;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::{
    EncodedPoint, PublicKey, SecretKey,
    ecdh::diffie_hellman,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
    elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint},
};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{FaceTimeError, Result};
use crate::proto::qr::{PsidsLinkHbhEncryptedPayload, QuickRelaySignedData};

/// Domain separation prefix for `QuickRelaySignedData` NGM P-256 signatures.
pub const QR_KEYING_DOMAIN: &[u8] = b"com.apple.FaceTime.QRKeying";

/// HKDF info prefix for `GFT-MKM-Wrapping` P-256 ECDH key wrapping.
pub const GFT_MKM_WRAPPING_LABEL: &[u8] = b"GFT-MKM-Wrapping";

/// HKDF info suffix for `AVCBlob` AES-256-GCM key derivation.
pub const AVC_DATABLOB_CONTEXT: &[u8] = b"datablob-context";

/// HKDF label for QuickRelay TLS 1.3 External PSK (`QR-QUIC-V0`).
pub const QR_QUIC_V0_LABEL: &[u8] = b"QR-QUIC-V0";

/// HKDF label prefix for QuickRelay Hop-by-Hop AES-256-GCM keys (`QR-HBH-KDF`).
pub const QR_HBH_KDF_LABEL: &[u8] = b"QR-HBH-KDF";

/// HKDF label prefix for QuickRelay session / participant-ID obfuscation key.
pub const QUICKRELAY_KDF_LABEL: &[u8] = b"QuickRelay KDF";

/// Default short MKI length on the wire for Apple AVConference SRTP (`smkil = 2`).
pub const SHORT_MKI_LEN: usize = 2;

type HmacSha256 = Hmac<Sha256>;

/// Ephemeral NIST P-256 PreKey pair (`material_type = 11`, `rtmpk`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreKeyPair {
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    public_uncompressed: [u8; 65],
}

impl std::fmt::Debug for PreKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreKeyPair")
            .field("public_uncompressed_prefix", &&self.public_uncompressed[..5])
            .finish_non_exhaustive()
    }
}

impl PreKeyPair {
    /// Generate a fresh random ephemeral P-256 PreKey pair.
    pub fn generate() -> Self {
        let secret = SecretKey::random(&mut OsRng);
        Self::from_secret_key(&secret)
    }

    /// Reconstruct a PreKey pair from a raw 32-byte P-256 scalar.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let secret = SecretKey::from_slice(bytes)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid P-256 PreKey scalar: {e}")))?;
        Ok(Self::from_secret_key(&secret))
    }

    fn from_secret_key(secret: &SecretKey) -> Self {
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&secret.to_bytes());
        let public = secret.public_key();
        let encoded = public.to_encoded_point(false);
        let mut public_uncompressed = [0u8; 65];
        public_uncompressed.copy_from_slice(encoded.as_bytes());
        Self {
            secret_bytes,
            public_uncompressed,
        }
    }

    /// 65-byte uncompressed SEC1 public key (`0x04 || X(32) || Y(32)`).
    pub fn public_key_uncompressed(&self) -> [u8; 65] {
        self.public_uncompressed
    }

    /// 33-byte compressed SEC1 public key (`0x02/0x03 || X(32)`).
    pub fn public_key_compressed(&self) -> Result<[u8; 33]> {
        let pk = PublicKey::from_sec1_bytes(&self.public_uncompressed)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid P-256 public key: {e}")))?;
        let encoded = pk.to_encoded_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(encoded.as_bytes());
        Ok(out)
    }

    /// Compute the 32-byte raw P-256 ECDH shared secret with a peer's SEC1 public key.
    pub fn diffie_hellman(&self, peer_public_sec1: &[u8]) -> Result<[u8; 32]> {
        let secret = SecretKey::from_slice(&self.secret_bytes)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid local P-256 scalar: {e}")))?;
        let peer_pk = parse_uncompressed_p256(peer_public_sec1)?;
        let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pk.as_affine());
        let mut out = [0u8; 32];
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

/// Session Key Material (`material_type = 14`, `SKM`) used to encrypt `AVCBlob`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SkmMaterial {
    /// 32-byte session key material.
    pub skm: [u8; 32],
    /// 16-byte session key salt (`sks`).
    pub sks: [u8; 16],
    /// 16-byte session key identifier (`ski`).
    #[zeroize(skip)]
    pub ski: [u8; 16],
}

impl std::fmt::Debug for SkmMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SkmMaterial")
            .field("ski", &self.ski)
            .finish_non_exhaustive()
    }
}

impl SkmMaterial {
    /// Generate random 32B `skm`, 16B `sks`, and 16B `ski`.
    pub fn generate() -> Self {
        let mut skm = [0u8; 32];
        let mut sks = [0u8; 16];
        let mut ski = [0u8; 16];
        OsRng.fill_bytes(&mut skm);
        OsRng.fill_bytes(&mut sks);
        OsRng.fill_bytes(&mut ski);
        Self { skm, sks, ski }
    }

    /// Serialize into a compact 64-byte payload (`skm(32) || sks(16) || ski(16)`).
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.skm);
        out[32..48].copy_from_slice(&self.sks);
        out[48..64].copy_from_slice(&self.ski);
        out
    }

    /// Parse from the 64-byte serialized form.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(FaceTimeError::InvalidArgument(format!(
                "SKM material must be 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut skm = [0u8; 32];
        let mut sks = [0u8; 16];
        let mut ski = [0u8; 16];
        skm.copy_from_slice(&bytes[0..32]);
        sks.copy_from_slice(&bytes[32..48]);
        ski.copy_from_slice(&bytes[48..64]);
        Ok(Self { skm, sks, ski })
    }
}

/// Media Key Material (`material_type = 13`, `MKM`) used for SRTP and SFrame.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MkmMaterial {
    /// 32-byte media key material.
    pub mkm: [u8; 32],
    /// 16-byte media key salt (`mks`).
    pub mks: [u8; 16],
    /// 16-byte media key identifier (`mki`; first `smkil = 2` bytes travel on the wire).
    #[zeroize(skip)]
    pub mki: [u8; 16],
    /// Short MKI length on the wire (Apple default: 2).
    #[zeroize(skip)]
    pub smkil: usize,
    /// Ratchet generation index (0 for initial MKM).
    #[zeroize(skip)]
    pub generation: u32,
}

impl std::fmt::Debug for MkmMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MkmMaterial")
            .field("short_mki", &self.short_mki())
            .field("smkil", &self.smkil)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl MkmMaterial {
    /// Generate random 32B `mkm`, 16B `mks`, and 16B `mki` (`smkil = 2`).
    pub fn generate() -> Self {
        let mut mkm = [0u8; 32];
        let mut mks = [0u8; 16];
        let mut mki = [0u8; 16];
        OsRng.fill_bytes(&mut mkm);
        OsRng.fill_bytes(&mut mks);
        OsRng.fill_bytes(&mut mki);
        // Ensure non-zero initial short MKI so peers distinguish unset vs active MKI.
        if mki[0] == 0 && mki[1] == 0 {
            mki[1] = 1;
        }
        Self {
            mkm,
            mks,
            mki,
            smkil: SHORT_MKI_LEN,
            generation: 0,
        }
    }

    /// Construct from explicit key bytes with Apple's default `smkil = 2`.
    pub fn from_parts(mkm: [u8; 32], mks: [u8; 16], mki: [u8; 16]) -> Self {
        Self {
            mkm,
            mks,
            mki,
            smkil: SHORT_MKI_LEN,
            generation: 0,
        }
    }

    /// The 2-byte short MKI transmitted on SRTP packets (`smkil = 2`).
    pub fn short_mki(&self) -> [u8; SHORT_MKI_LEN] {
        [self.mki[0], self.mki[1]]
    }

    /// Ratchet MKM forward via `HKDF-SHA256(salt = mks, ikm = mkm, info = group_id, len = 32)`
    /// and advance the 2-byte short MKI cleanly.
    pub fn ratchet(&self, group_id: &str) -> Result<Self> {
        let mut next_mki = self.mki;
        let short = u16::from_be_bytes([next_mki[0], next_mki[1]]).wrapping_add(1);
        next_mki[0..2].copy_from_slice(&short.to_be_bytes());
        self.ratchet_with_mki(group_id, next_mki)
    }

    /// Ratchet MKM forward using an explicit 16-byte MKI.
    pub fn ratchet_with_mki(&self, group_id: &str, next_mki: [u8; 16]) -> Result<Self> {
        if group_id.is_empty() {
            return Err(FaceTimeError::InvalidArgument(
                "group_id must not be empty when ratcheting MKM".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(&self.mks), &self.mkm);
        let mut next_mkm = [0u8; 32];
        hk.expand(group_id.as_bytes(), &mut next_mkm)
            .map_err(|e| FaceTimeError::Crypto(format!("MKM HKDF ratchet failed: {e}")))?;

        Ok(Self {
            mkm: next_mkm,
            mks: self.mks,
            mki: next_mki,
            smkil: self.smkil,
            generation: self.generation.saturating_add(1),
        })
    }

    /// Derive per-SSRC SRTP master key (16B) and master salt (14B):
    /// `HKDF-SHA256(salt = mks, ikm = mkm, info = u32le(ssrc), len = 30)`.
    pub fn derive_srtp_master_key_salt(&self, ssrc: u32) -> Result<([u8; 16], [u8; 14])> {
        derive_srtp_master_key_salt(&self.mkm, &self.mks, ssrc)
    }

    /// Serialize into a compact 64-byte payload (`mkm(32) || mks(16) || mki(16)`).
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.mkm);
        out[32..48].copy_from_slice(&self.mks);
        out[48..64].copy_from_slice(&self.mki);
        out
    }

    /// Parse from the 64-byte serialized form.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(FaceTimeError::InvalidArgument(format!(
                "MKM material must be 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut mkm = [0u8; 32];
        let mut mks = [0u8; 16];
        let mut mki = [0u8; 16];
        mkm.copy_from_slice(&bytes[0..32]);
        mks.copy_from_slice(&bytes[32..48]);
        mki.copy_from_slice(&bytes[48..64]);
        Ok(Self::from_parts(mkm, mks, mki))
    }
}

/// Derive per-SSRC SRTP master key (16B) and master salt (14B) from MKM/MKS:
/// `HKDF-SHA256(salt = mks, ikm = mkm, info = u32le(ssrc), len = 30)`.
pub fn derive_srtp_master_key_salt(
    mkm: &[u8; 32],
    mks: &[u8; 16],
    ssrc: u32,
) -> Result<([u8; 16], [u8; 14])> {
    let hk = Hkdf::<Sha256>::new(Some(mks), mkm);
    let mut okm = [0u8; 30];
    hk.expand(&ssrc.to_le_bytes(), &mut okm)
        .map_err(|e| FaceTimeError::Crypto(format!("SRTP HKDF expand failed: {e}")))?;

    let mut master_key = [0u8; 16];
    let mut master_salt = [0u8; 14];
    master_key.copy_from_slice(&okm[0..16]);
    master_salt.copy_from_slice(&okm[16..30]);
    okm.zeroize();
    Ok((master_key, master_salt))
}

/// NGM P-256 device signing key used for `com.apple.FaceTime.QRKeying`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NgmSigningKey {
    secret_bytes: [u8; 32],
}

impl std::fmt::Debug for NgmSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NgmSigningKey").finish_non_exhaustive()
    }
}

impl NgmSigningKey {
    /// Generate a fresh random P-256 NGM signing key (for tests or ephemeral identities).
    pub fn generate() -> Self {
        let key = SigningKey::random(&mut OsRng);
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&key.to_bytes());
        Self { secret_bytes }
    }

    /// Construct from a raw 32-byte P-256 private scalar.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let _ = SigningKey::from_slice(bytes)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid NGM P-256 key: {e}")))?;
        Ok(Self {
            secret_bytes: *bytes,
        })
    }

    /// Export the 65-byte uncompressed SEC1 verifying public key.
    pub fn verifying_key_uncompressed(&self) -> Result<[u8; 65]> {
        let signing = SigningKey::from_slice(&self.secret_bytes)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid NGM P-256 key: {e}")))?;
        let encoded = signing.verifying_key().to_encoded_point(false);
        let mut out = [0u8; 65];
        out.copy_from_slice(encoded.as_bytes());
        Ok(out)
    }

    /// Sign QuickRelay keying material (`11=PREKEY`, `13=MKM`, `14=SKM`) over
    /// `b"com.apple.FaceTime.QRKeying" || session_id || payload`.
    pub fn sign_qr_material(
        &self,
        session_id: &[u8],
        payload: &[u8],
    ) -> Result<QuickRelaySignedData> {
        let signing = SigningKey::from_slice(&self.secret_bytes)
            .map_err(|e| FaceTimeError::Crypto(format!("invalid NGM P-256 key: {e}")))?;
        let msg = build_qr_signing_input(session_id, payload);
        let sig: Signature = signing.sign(&msg);
        let der = sig.to_der();
        Ok(QuickRelaySignedData {
            payload: payload.to_vec(),
            session_id: session_id.to_vec(),
            signature: der.as_bytes().to_vec(),
        })
    }
}

/// Verify a `QuickRelaySignedData` envelope signed by a peer's NGM P-256 public key
/// over `b"com.apple.FaceTime.QRKeying" || session_id || payload`.
pub fn verify_qr_material(
    verifying_key_sec1: &[u8],
    signed: &QuickRelaySignedData,
    expected_session_id: &[u8],
) -> Result<()> {
    if signed.session_id.len() != expected_session_id.len()
        || signed.session_id.ct_eq(expected_session_id).unwrap_u8() != 1
    {
        return Err(FaceTimeError::SignatureVerificationFailed(
            "session_id mismatch".into(),
        ));
    }

    let vk = VerifyingKey::from_sec1_bytes(verifying_key_sec1).map_err(|e| {
        FaceTimeError::SignatureVerificationFailed(format!("invalid NGM verifying key: {e}"))
    })?;

    let sig = Signature::from_der(&signed.signature)
        .or_else(|_| Signature::from_slice(&signed.signature))
        .map_err(|e| {
            FaceTimeError::SignatureVerificationFailed(format!("malformed ECDSA signature: {e}"))
        })?;

    let msg = build_qr_signing_input(&signed.session_id, &signed.payload);
    vk.verify(&msg, &sig).map_err(|e| {
        FaceTimeError::SignatureVerificationFailed(format!("ECDSA verification failed: {e}"))
    })
}

fn build_qr_signing_input(session_id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(QR_KEYING_DOMAIN.len() + session_id.len() + payload.len());
    msg.extend_from_slice(QR_KEYING_DOMAIN);
    msg.extend_from_slice(session_id);
    msg.extend_from_slice(payload);
    msg
}

/// Wrap MKM or SKM key bytes to a peer's 65-byte uncompressed P-256 PreKey using
/// `GFT-MKM-Wrapping` (P-256 ECDH + HKDF-SHA256 + RFC 3394 AES-256-KW).
///
/// Output wire layout: `eph_pub(65B) || aes256_kw_wrapped(plaintext_key)`.
pub fn wrap_mkm_for_peer(peer_prekey_uncompressed: &[u8], plaintext_key: &[u8]) -> Result<Vec<u8>> {
    let eph = PreKeyPair::generate();
    wrap_mkm_with_ephemeral(&eph, peer_prekey_uncompressed, plaintext_key)
}

/// Deterministic variant of [`wrap_mkm_for_peer`] taking an explicit ephemeral P-256 keypair.
pub fn wrap_mkm_with_ephemeral(
    ephemeral: &PreKeyPair,
    peer_prekey_uncompressed: &[u8],
    plaintext_key: &[u8],
) -> Result<Vec<u8>> {
    if peer_prekey_uncompressed.len() != 65 || peer_prekey_uncompressed[0] != 0x04 {
        return Err(FaceTimeError::InvalidArgument(
            "peer PreKey must be a 65-byte uncompressed SEC1 P-256 point (0x04 || X || Y)".into(),
        ));
    }
    if plaintext_key.len() < 16 || !plaintext_key.len().is_multiple_of(8) {
        return Err(FaceTimeError::InvalidArgument(format!(
            "AES-256-KW plaintext must be >= 16 bytes and a multiple of 8 bytes, got {}",
            plaintext_key.len()
        )));
    }

    let mut shared = ephemeral.diffie_hellman(peer_prekey_uncompressed)?;
    let eph_pub = ephemeral.public_key_uncompressed();
    let mut wrap_key = derive_gft_wrap_key(&shared, peer_prekey_uncompressed, &eph_pub)?;
    shared.zeroize();

    let kek = KekAes256::from(wrap_key);
    wrap_key.zeroize();

    let wrapped = kek
        .wrap_vec(plaintext_key)
        .map_err(|e| FaceTimeError::Crypto(format!("AES-256-KW wrap failed: {e}")))?;

    let mut out = Vec::with_capacity(65 + wrapped.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// Unwrap MKM or SKM key bytes received from a peer using our local P-256 PreKey.
pub fn unwrap_mkm_from_peer(my_prekey: &PreKeyPair, wrapped_blob: &[u8]) -> Result<Vec<u8>> {
    if wrapped_blob.len() < 65 + 24 {
        return Err(FaceTimeError::PacketTooShort {
            expected: 65 + 24,
            actual: wrapped_blob.len(),
        });
    }
    let eph_pub = &wrapped_blob[..65];
    let wrapped = &wrapped_blob[65..];
    if eph_pub[0] != 0x04 || !wrapped.len().is_multiple_of(8) {
        return Err(FaceTimeError::MalformedPacket(
            "malformed GFT-MKM-Wrapping blob".into(),
        ));
    }

    let mut shared = my_prekey.diffie_hellman(eph_pub)?;
    let my_pub = my_prekey.public_key_uncompressed();
    let mut wrap_key = derive_gft_wrap_key(&shared, &my_pub, eph_pub)?;
    shared.zeroize();

    let kek = KekAes256::from(wrap_key);
    wrap_key.zeroize();

    kek.unwrap_vec(wrapped)
        .map_err(|_| FaceTimeError::AuthenticationFailed)
}

fn derive_gft_wrap_key(
    shared_secret: &[u8; 32],
    recipient_pub_65: &[u8],
    ephemeral_pub_65: &[u8],
) -> Result<[u8; 32]> {
    // HKDF-SHA256(salt = None, ikm = shared, info = "GFT-MKM-Wrapping" || B_pub[1..65] || eph_pub[1..65], 32)
    // GFT_MKM_WRAPPING_LABEL is 16 bytes -> total 144 bytes on stack (0 heap allocations).
    let mut info = [0u8; 16 + 64 + 64];
    info[0..16].copy_from_slice(GFT_MKM_WRAPPING_LABEL);
    info[16..80].copy_from_slice(&recipient_pub_65[1..65]);
    info[80..144].copy_from_slice(&ephemeral_pub_65[1..65]);

    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut wrap_key = [0u8; 32];
    hk.expand(&info, &mut wrap_key)
        .map_err(|e| FaceTimeError::Crypto(format!("GFT-MKM-Wrapping HKDF failed: {e}")))?;
    Ok(wrap_key)
}

fn parse_uncompressed_p256(sec1: &[u8]) -> Result<PublicKey> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(FaceTimeError::InvalidArgument(format!(
            "expected 65-byte uncompressed P-256 public key, got {} bytes",
            sec1.len()
        )));
    }
    let point = EncodedPoint::from_bytes(sec1)
        .map_err(|e| FaceTimeError::Crypto(format!("invalid SEC1 point: {e}")))?;
    Option::from(PublicKey::from_encoded_point(&point))
        .ok_or_else(|| FaceTimeError::Crypto("P-256 point is not on curve".into()))
}

/// Derive the 32-byte AES-256-GCM key for `AVCBlob` (`material_type = 12`):
/// `HKDF-SHA256(salt = sks, ikm = skm, info = session_id || "datablob-context", len = 32)`.
pub fn derive_avc_blob_key(
    skm: &[u8; 32],
    sks: &[u8; 16],
    session_id: &[u8],
) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(sks), skm);
    let mut key = [0u8; 32];
    let info_len = session_id.len() + AVC_DATABLOB_CONTEXT.len();
    if info_len <= 96 {
        let mut info = [0u8; 96];
        info[..session_id.len()].copy_from_slice(session_id);
        info[session_id.len()..info_len].copy_from_slice(AVC_DATABLOB_CONTEXT);
        hk.expand(&info[..info_len], &mut key)
            .map_err(|e| FaceTimeError::Crypto(format!("AVCBlob HKDF failed: {e}")))?;
    } else {
        let mut info = Vec::with_capacity(info_len);
        info.extend_from_slice(session_id);
        info.extend_from_slice(AVC_DATABLOB_CONTEXT);
        hk.expand(&info, &mut key)
            .map_err(|e| FaceTimeError::Crypto(format!("AVCBlob HKDF failed: {e}")))?;
    }
    Ok(key)
}

/// Encrypted `AVCBlob` wire envelope (`version(1B) || nonce(12B) || ciphertext || tag(16B)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvcBlobEnvelope {
    pub version: u8,
    pub nonce: [u8; 12],
    pub ciphertext_and_tag: Vec<u8>,
}

impl AvcBlobEnvelope {
    /// Encode to wire bytes: `[version, nonce(12B), ciphertext_and_tag...]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 12 + self.ciphertext_and_tag.len());
        out.push(self.version);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext_and_tag);
        out
    }

    /// Decode from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + 12 + 16 {
            return Err(FaceTimeError::PacketTooShort {
                expected: 1 + 12 + 16,
                actual: bytes.len(),
            });
        }
        let version = bytes[0];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[1..13]);
        let ciphertext_and_tag = bytes[13..].to_vec();
        Ok(Self {
            version,
            nonce,
            ciphertext_and_tag,
        })
    }
}

/// Encrypt an `AVCBlob` payload with AES-256-GCM using a random 12-byte nonce and
/// default `[version, 0, 0, 0]` AAD.
pub fn encrypt_avc_blob(
    skm: &SkmMaterial,
    session_id: &[u8],
    version: u8,
    plaintext: &[u8],
) -> Result<AvcBlobEnvelope> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = [version, 0, 0, 0];
    encrypt_avc_blob_with_nonce_and_aad(skm, session_id, version, nonce, &aad, plaintext)
}

/// Encrypt an `AVCBlob` payload with explicit nonce and AAD (`[version, 0..0]`).
pub fn encrypt_avc_blob_with_nonce_and_aad(
    skm: &SkmMaterial,
    session_id: &[u8],
    version: u8,
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AvcBlobEnvelope> {
    let mut key = derive_avc_blob_key(&skm.skm, &skm.sks, session_id)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| FaceTimeError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    key.zeroize();

    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| FaceTimeError::Crypto(format!("AVCBlob encrypt failed: {e}")))?;

    Ok(AvcBlobEnvelope {
        version,
        nonce,
        ciphertext_and_tag: ct,
    })
}

/// Decrypt an `AVCBlob` envelope using default `[version, 0, 0, 0]` AAD.
pub fn decrypt_avc_blob(
    skm: &SkmMaterial,
    session_id: &[u8],
    envelope: &AvcBlobEnvelope,
) -> Result<Vec<u8>> {
    let aad = [envelope.version, 0, 0, 0];
    decrypt_avc_blob_with_aad(skm, session_id, envelope, &aad)
}

/// Decrypt an `AVCBlob` envelope with an explicit AAD slice.
pub fn decrypt_avc_blob_with_aad(
    skm: &SkmMaterial,
    session_id: &[u8],
    envelope: &AvcBlobEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let mut key = derive_avc_blob_key(&skm.skm, &skm.sks, session_id)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| FaceTimeError::Crypto(format!("AES-256-GCM init failed: {e}")))?;
    key.zeroize();

    cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| FaceTimeError::AuthenticationFailed)
}

/// Derived QuickRelay transport, Hop-by-Hop, and participant-ID obfuscation keys.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct QuickRelayKeys {
    /// 12-byte random salt mixed into `HKDF-SHA256(salt, qrsk)`.
    #[zeroize(skip)]
    pub salt: [u8; 12],
    /// 32-byte TLS 1.3 External PSK (`QR-QUIC-V0`).
    pub quic_psk: [u8; 32],
    /// Plaintext TLS 1.3 PSK identity (`0x00 || salt(12B) || qrst`).
    #[zeroize(skip)]
    pub quic_psk_identity: Vec<u8>,
    /// 32-byte AES-256-GCM outbound Hop-by-Hop key (`QR-HBH-KDF[0..32]`).
    pub hbh_tx_key: [u8; 32],
    /// 32-byte AES-256-GCM inbound Hop-by-Hop key (`QR-HBH-KDF[32..64]`).
    pub hbh_rx_key: [u8; 32],
    /// 32-byte QuickRelay session key prefix (`QuickRelay KDF[0..32]`).
    pub session_key: [u8; 32],
    /// 16-byte HMAC-SHA256 key for participant ID obfuscation (`QuickRelay KDF[32..48]`).
    pub id_hmac_key: [u8; 16],
}

impl std::fmt::Debug for QuickRelayKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickRelayKeys")
            .field("salt", &self.salt)
            .field("quic_psk_identity_len", &self.quic_psk_identity.len())
            .finish_non_exhaustive()
    }
}

impl QuickRelayKeys {
    /// Derive QuickRelay keys with a freshly generated random 12-byte salt.
    pub fn derive_random_salt(
        qrsk: &[u8],
        qrst: &[u8],
        qrsi: &[u8],
        qri: i64,
    ) -> Result<Self> {
        let mut salt = [0u8; 12];
        OsRng.fill_bytes(&mut salt);
        Self::derive(qrsk, salt, qrst, qrsi, qri)
    }

    /// Derive all QuickRelay KDF outputs deterministically from `(qrsk, salt, qrst, qrsi, qri)`:
    /// - `QR-QUIC-V0` (32B PSK + `0x00 || salt(12B) || qrst`)
    /// - `QR-HBH-KDF || qrsi || i64be(qri)` (64B out/in AES-256-GCM)
    /// - `QuickRelay KDF || qrsi || i64be(qri)` (48B; `[32..48]` HMAC-SHA256 ID mapping key)
    pub fn derive(
        qrsk: &[u8],
        salt: [u8; 12],
        qrst: &[u8],
        qrsi: &[u8],
        qri: i64,
    ) -> Result<Self> {
        if qrsk.is_empty() {
            return Err(FaceTimeError::InvalidArgument(
                "qrsk must not be empty".into(),
            ));
        }
        if qrst.is_empty() {
            return Err(FaceTimeError::InvalidArgument(
                "qrst session token must not be empty".into(),
            ));
        }

        let hk = Hkdf::<Sha256>::new(Some(&salt), qrsk);

        // 1. QR-QUIC-V0
        let mut quic_psk = [0u8; 32];
        hk.expand(QR_QUIC_V0_LABEL, &mut quic_psk)
            .map_err(|e| FaceTimeError::Crypto(format!("QR-QUIC-V0 expand failed: {e}")))?;

        let mut quic_psk_identity = Vec::with_capacity(1 + 12 + qrst.len());
        quic_psk_identity.push(0x00);
        quic_psk_identity.extend_from_slice(&salt);
        quic_psk_identity.extend_from_slice(qrst);

        // 2. QR-HBH-KDF
        let qri_be = qri.to_be_bytes();
        let mut hbh_info = Vec::with_capacity(QR_HBH_KDF_LABEL.len() + qrsi.len() + 8);
        hbh_info.extend_from_slice(QR_HBH_KDF_LABEL);
        hbh_info.extend_from_slice(qrsi);
        hbh_info.extend_from_slice(&qri_be);

        let mut hbh_okm = [0u8; 64];
        hk.expand(&hbh_info, &mut hbh_okm)
            .map_err(|e| FaceTimeError::Crypto(format!("QR-HBH-KDF expand failed: {e}")))?;
        let mut hbh_tx_key = [0u8; 32];
        let mut hbh_rx_key = [0u8; 32];
        hbh_tx_key.copy_from_slice(&hbh_okm[0..32]);
        hbh_rx_key.copy_from_slice(&hbh_okm[32..64]);
        hbh_okm.zeroize();

        // 3. QuickRelay KDF
        let mut session_info = Vec::with_capacity(QUICKRELAY_KDF_LABEL.len() + qrsi.len() + 8);
        session_info.extend_from_slice(QUICKRELAY_KDF_LABEL);
        session_info.extend_from_slice(qrsi);
        session_info.extend_from_slice(&qri_be);

        let mut session_okm = [0u8; 48];
        hk.expand(&session_info, &mut session_okm)
            .map_err(|e| FaceTimeError::Crypto(format!("QuickRelay KDF expand failed: {e}")))?;
        let mut session_key = [0u8; 32];
        let mut id_hmac_key = [0u8; 16];
        session_key.copy_from_slice(&session_okm[0..32]);
        id_hmac_key.copy_from_slice(&session_okm[32..48]);
        session_okm.zeroize();

        Ok(Self {
            salt,
            quic_psk,
            quic_psk_identity,
            hbh_tx_key,
            hbh_rx_key,
            session_key,
            id_hmac_key,
        })
    }

    /// Compute the 8-byte wire-obfuscated participant ID:
    /// `HMAC-SHA256(id_hmac_key, i64be(participant_id))[..8]`.
    pub fn map_participant_id_bytes(&self, participant_id: i64) -> [u8; 8] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.id_hmac_key)
            .expect("HMAC accepts 16-byte key");
        mac.update(&participant_id.to_be_bytes());
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 8];
        out.copy_from_slice(&tag[..8]);
        out
    }

    /// Same as [`Self::map_participant_id_bytes`], returned as a big-endian `u64`.
    pub fn map_participant_id(&self, participant_id: i64) -> u64 {
        u64::from_be_bytes(self.map_participant_id_bytes(participant_id))
    }

    /// Encrypt an outbound Hop-by-Hop payload (e.g. RTCP) using `hbh_tx_key` (AES-256-GCM).
    pub fn encrypt_hbh_outbound(
        &self,
        nonce: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<PsidsLinkHbhEncryptedPayload> {
        encrypt_hbh_with_key(&self.hbh_tx_key, nonce, plaintext, aad)
    }

    /// Decrypt an inbound `PSIDSLinkHBHEncryptedPayload` using `hbh_rx_key` (AES-256-GCM).
    pub fn decrypt_hbh_inbound(
        &self,
        payload: &PsidsLinkHbhEncryptedPayload,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        decrypt_hbh_with_key(&self.hbh_rx_key, payload, aad)
    }
}

/// Low-level AES-256-GCM encrypt helper producing `PsidsLinkHbhEncryptedPayload`.
pub fn encrypt_hbh_with_key(
    key: &[u8; 32],
    nonce: [u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<PsidsLinkHbhEncryptedPayload> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| FaceTimeError::Crypto(format!("HBH AES-256-GCM init failed: {e}")))?;
    let mut ciphertext = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut ciphertext)
        .map_err(|e| FaceTimeError::Crypto(format!("HBH AES-256-GCM encrypt failed: {e}")))?;
    Ok(PsidsLinkHbhEncryptedPayload {
        iv: nonce.to_vec(),
        ciphertext,
        auth_tag: tag.to_vec(),
    })
}

/// Low-level AES-256-GCM decrypt helper for `PsidsLinkHbhEncryptedPayload`.
pub fn decrypt_hbh_with_key(
    key: &[u8; 32],
    payload: &PsidsLinkHbhEncryptedPayload,
    aad: &[u8],
) -> Result<Vec<u8>> {
    if payload.iv.len() != 12 {
        return Err(FaceTimeError::MalformedPacket(format!(
            "HBH IV must be 12 bytes, got {}",
            payload.iv.len()
        )));
    }
    if payload.auth_tag.len() != 16 {
        return Err(FaceTimeError::MalformedPacket(format!(
            "HBH auth tag must be 16 bytes, got {}",
            payload.auth_tag.len()
        )));
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| FaceTimeError::Crypto(format!("HBH AES-256-GCM init failed: {e}")))?;
    let mut plaintext = payload.ciphertext.clone();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&payload.iv),
            aad,
            &mut plaintext,
            Tag::from_slice(&payload.auth_tag),
        )
        .map_err(|_| FaceTimeError::AuthenticationFailed)?;
    Ok(plaintext)
}
