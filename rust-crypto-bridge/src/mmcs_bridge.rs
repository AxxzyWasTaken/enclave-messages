//! MMCS v1/v2 attachment upload & download bridge with multi-generation PCS key
//! rotation support and bounded refresh-token recovery (`FTiMessageRequestMMCSFileRefreshToken`
//! / APNs `c = 151`).
//!
//! Security boundary:
//! - Symmetric 32-byte AES-256-CTR / MMCS v2 manifest keys and 16-byte PCS
//!   unwrapped CloudKit asset keys stay strictly inside `WiredMmcsVault` behind
//!   opaque `key_handle` identifiers (`mmcs-key-*` / `mmcs-pcs-key-*`) and are
//!   zeroized on drop.
//! - Every remote MMCS URL is validated fail-closed via BOTH
//!   `imsg::mmcs::validate_apple_mmcs_url` AND an Apple-owned domain allowlist
//!   (blocking arbitrary attacker-controlled S3/Azure buckets).
//! - MMCS v1 integrity (`0x81 || SHA1`) is MANDATORY (empty signature rejected
//!   fail-closed) and verified in constant time via `imsg::messages::ct_eq`.

use crate::error::{BridgeError, BridgeResult};
use imsg::messages::{ct_eq, random_uuid};
use imsg::mmcs::{
    decrypt_v1_attachment, unwrap_asset_key_with_keys, validate_apple_mmcs_url,
    MAX_MMCS_DOWNLOAD_BYTES,
};
use imsg::mmcs_upload::{
    compute_v1_file_sig, prepare_attachment, prepare_attachment_v2, MmcsConfig,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use zeroize::Zeroizing;

/// Maximum automatic MMCS token refresh attempts per download request.
pub const MAX_MMCS_REFRESH_ATTEMPTS: usize = 2;

/// Bounded capacity for vaulted symmetric keys / tokens / local blobs.
const MAX_VAULT_ENTRIES: usize = 2_048;

/// Total memory budget (16 MiB) for locally staged offline MMCS ciphertext blobs.
pub const MAX_LOCAL_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Strict Apple-owned MMCS host suffixes (blocks arbitrary third-party S3/Azure buckets).
const STRICT_APPLE_MMCS_SUFFIXES: &[&str] = &[
    ".icloud.com",
    ".icloud-content.com",
    ".apple-cloudkit.com",
    ".apple.com",
    ".cdn-apple.com",
    ".mzstatic.com",
];

/// Validate an MMCS asset URL strictly against `imsg::mmcs::validate_apple_mmcs_url`
/// PLUS Apple-owned host suffixes (defense-in-depth SSRF protection).
pub fn validate_apple_mmcs_url_strict(url: &str, allow_insecure_http: bool) -> BridgeResult<()> {
    validate_apple_mmcs_url(url, allow_insecure_http)
        .map_err(|e| BridgeError::Mmcs(crate::error::scrub_secrets(&e.to_string())))?;

    let trimmed = url.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| {
            if allow_insecure_http {
                trimmed.strip_prefix("http://")
            } else {
                None
            }
        })
        .ok_or_else(|| BridgeError::Mmcs("MMCS URL must use https://".into()))?;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(BridgeError::Mmcs(
            "MMCS URL must not contain userinfo".into(),
        ));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let host_allowed = STRICT_APPLE_MMCS_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix))
        || (allow_insecure_http && (host == "127.0.0.1" || host == "localhost"));
    if !host_allowed {
        return Err(BridgeError::Mmcs(format!(
            "rejected non-Apple MMCS host '{host}' (SSRF policy)"
        )));
    }
    Ok(())
}

/// Public, secret-free summary of a prepared MMCS upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedMmcsUploadSummary {
    pub version: u8,
    pub filename: String,
    pub key_handle: String,
    pub file_sig_hex: String,
    pub chunk_count: usize,
    pub plaintext_size: usize,
    pub ciphertext_size: usize,
}

/// Public, secret-free summary of a refreshed MMCS download authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmcsRefreshTokenSummary {
    pub mmcs_url: String,
    pub mmcs_owner: String,
    pub refreshed: bool,
    pub attempts: usize,
    pub token_handle: String,
    pub expires_at_unix_s: u64,
}

/// Outcome of a single MMCS download attempt before refresh-token retry logic.
#[derive(Debug)]
pub enum MmcsDownloadAttempt {
    Ok(Vec<u8>),
    TokenExpired { status_code: u16 },
    Fatal(BridgeError),
}

/// Pluggable refresh-token provider (wired to `Messenger::request_attachment_download_auth`
/// / `FTiMessageRequestMMCSFileRefreshToken` in live mode, or deterministic mock in tests).
pub trait MmcsRefreshProvider {
    fn refresh_download_token(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        signature: &[u8],
    ) -> BridgeResult<String>;
}

/// Stateful MMCS key & transfer vault keeping raw symmetric keys strictly inside Rust.
pub struct WiredMmcsVault {
    config: MmcsConfig,
    /// Opaque `key_handle` -> 32-byte MMCS v1/v2 AES-256 key (zeroized on drop).
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
    key_order: VecDeque<String>,
    /// Opaque `key_handle` -> 16-byte CloudKit PCS-unwrapped AES-128 asset key (zeroized on drop).
    pcs_asset_keys: HashMap<String, Zeroizing<[u8; 16]>>,
    pcs_key_order: VecDeque<String>,
    /// Opaque `token_handle` -> short-lived MMCS auth token (zeroized on drop).
    refresh_tokens: HashMap<String, Zeroizing<String>>,
    token_order: VecDeque<String>,
    /// Optional local ciphertext store keyed by `file_sig_hex` for offline round-trip tests
    /// (strictly bounded by both `MAX_VAULT_ENTRIES` and `MAX_LOCAL_BLOB_BYTES`).
    local_blobs: HashMap<String, Vec<u8>>,
    blob_order: VecDeque<String>,
    local_blob_bytes: usize,
}

impl Default for WiredMmcsVault {
    fn default() -> Self {
        Self::new(MmcsConfig::default())
    }
}

impl WiredMmcsVault {
    pub fn new(config: MmcsConfig) -> Self {
        Self {
            config,
            keys: HashMap::new(),
            key_order: VecDeque::new(),
            pcs_asset_keys: HashMap::new(),
            pcs_key_order: VecDeque::new(),
            refresh_tokens: HashMap::new(),
            token_order: VecDeque::new(),
            local_blobs: HashMap::new(),
            blob_order: VecDeque::new(),
            local_blob_bytes: 0,
        }
    }

    /// Replace the client identity sent with MMCS requests.
    pub fn set_config(&mut self, config: MmcsConfig) {
        self.config = config;
    }

    pub fn config(&self) -> &MmcsConfig {
        &self.config
    }

    /// Validate an MMCS asset URL strictly against Apple's host/scheme allowlist.
    pub fn validate_url(&self, url: &str) -> BridgeResult<()> {
        validate_apple_mmcs_url_strict(url, self.config.allow_insecure_http)
    }

    /// Register a 32-byte symmetric key inside the vault and return its opaque handle.
    pub fn register_key(&mut self, key: [u8; 32]) -> String {
        if self.keys.len() >= MAX_VAULT_ENTRIES {
            if let Some(oldest) = self.key_order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
        let (_, id) = random_uuid();
        let handle = format!("mmcs-key-{id}");
        self.keys.insert(handle.clone(), Zeroizing::new(key));
        self.key_order.push_back(handle.clone());
        handle
    }

    /// Retrieve a copy of a vaulted 32-byte key strictly inside Rust (e.g. for
    /// embedding in an encrypted Madrid sticker `<FILE>` attachment payload).
    pub(crate) fn copy_v1_key_internal(
        &self,
        key_handle: &str,
    ) -> BridgeResult<Zeroizing<[u8; 32]>> {
        self.keys
            .get(key_handle)
            .cloned()
            .ok_or_else(|| BridgeError::Mmcs(format!("unknown MMCS key handle '{key_handle}'")))
    }

    /// Unwrap a 24-byte CloudKit/MMCS `asset.protection_info` key across multiple
    /// rotated PCS record/zone key generations (`imsg::mmcs::unwrap_asset_key_with_keys`)
    /// and store the unwrapped 16-byte AES-128 asset key strictly inside the vault
    /// behind an opaque `key_handle`.
    pub fn unwrap_pcs_asset_key_multigen(
        &mut self,
        wrapped_asset_key: &[u8],
        candidate_zone_keys: &[Vec<u8>],
    ) -> BridgeResult<String> {
        let unwrapped: Zeroizing<[u8; 16]> =
            unwrap_asset_key_with_keys(candidate_zone_keys, wrapped_asset_key)
                .map_err(|e| BridgeError::Mmcs(crate::error::scrub_secrets(&e.to_string())))?;
        if self.pcs_asset_keys.len() >= MAX_VAULT_ENTRIES {
            if let Some(oldest) = self.pcs_key_order.pop_front() {
                self.pcs_asset_keys.remove(&oldest);
            }
        }
        let (_, id) = random_uuid();
        let handle = format!("mmcs-pcs-key-{id}");
        self.pcs_asset_keys.insert(handle.clone(), unwrapped);
        self.pcs_key_order.push_back(handle.clone());
        Ok(handle)
    }

    /// Unwrap a CloudKit MMCS chunk key using a vaulted 16-byte PCS asset key handle.
    pub fn unwrap_chunk_key_with_pcs_handle(
        &self,
        pcs_key_handle: &str,
        wrapped_chunk_key: &[u8],
    ) -> BridgeResult<Zeroizing<[u8; 16]>> {
        let asset_key = self.pcs_asset_keys.get(pcs_key_handle).ok_or_else(|| {
            BridgeError::Mmcs(format!("unknown PCS asset key handle '{pcs_key_handle}'"))
        })?;
        imsg::mmcs::unwrap_chunk_key(asset_key, wrapped_chunk_key)
            .map_err(|e| BridgeError::Mmcs(crate::error::scrub_secrets(&e.to_string())))
    }

    /// Return `true` when `key_handle` refers to a vaulted 32-byte or 16-byte asset key.
    pub fn has_key_handle(&self, key_handle: &str) -> bool {
        self.keys.contains_key(key_handle) || self.pcs_asset_keys.contains_key(key_handle)
    }

    /// Prepare an MMCS v1 (`AES-256-CTR`, 5 MiB chunks, `0x81 || SHA1` file sig)
    /// upload, retaining the symmetric key strictly inside the vault.
    pub fn prepare_v1_upload(
        &mut self,
        plaintext: &[u8],
        filename: &str,
    ) -> BridgeResult<(PreparedMmcsUploadSummary, Vec<u8>)> {
        if plaintext.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "MMCS upload plaintext cannot be empty".into(),
            ));
        }
        if plaintext.len() > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(BridgeError::FrameTooLarge {
                len: plaintext.len(),
                max: MAX_MMCS_DOWNLOAD_BYTES,
            });
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);
        let prepared = prepare_attachment(plaintext, *key);
        let handle = self.register_key(*key);
        let file_sig_hex = hex::encode(&prepared.file_sig);
        let ciphertext = prepared.ciphertext.clone();
        if ciphertext.len() <= MAX_LOCAL_BLOB_BYTES {
            let already_present = self.local_blobs.contains_key(&file_sig_hex);
            if let Some(old) = self.local_blobs.remove(&file_sig_hex) {
                self.local_blob_bytes = self.local_blob_bytes.saturating_sub(old.len());
            }
            while self.local_blobs.len() >= MAX_VAULT_ENTRIES
                || self.local_blob_bytes.saturating_add(ciphertext.len()) > MAX_LOCAL_BLOB_BYTES
            {
                if let Some(oldest) = self.blob_order.pop_front() {
                    if let Some(evicted) = self.local_blobs.remove(&oldest) {
                        self.local_blob_bytes = self.local_blob_bytes.saturating_sub(evicted.len());
                    }
                } else {
                    break;
                }
            }
            self.local_blob_bytes = self.local_blob_bytes.saturating_add(ciphertext.len());
            self.local_blobs
                .insert(file_sig_hex.clone(), ciphertext.clone());
            if !already_present {
                self.blob_order.push_back(file_sig_hex.clone());
            }
        }
        let summary = PreparedMmcsUploadSummary {
            version: 1,
            filename: filename.to_owned(),
            key_handle: handle,
            file_sig_hex,
            chunk_count: prepared.chunks.len(),
            plaintext_size: plaintext.len(),
            ciphertext_size: ciphertext.len(),
        };
        Ok((summary, ciphertext))
    }

    /// Prepare an MMCS v2 (`PCSMMCS2` manifest + encrypted chunks) upload,
    /// retaining the 32-byte manifest key strictly inside the vault.
    pub fn prepare_v2_upload(
        &mut self,
        plaintext: &[u8],
        filename: &str,
    ) -> BridgeResult<PreparedMmcsUploadSummary> {
        if plaintext.is_empty() {
            return Err(BridgeError::InvalidFieldValue(
                "MMCS v2 upload plaintext cannot be empty".into(),
            ));
        }
        if plaintext.len() > MAX_MMCS_DOWNLOAD_BYTES {
            return Err(BridgeError::FrameTooLarge {
                len: plaintext.len(),
                max: MAX_MMCS_DOWNLOAD_BYTES,
            });
        }
        let mut manifest_key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *manifest_key);
        let prepared = prepare_attachment_v2(plaintext, *manifest_key)
            .map_err(|e| BridgeError::Mmcs(crate::error::scrub_secrets(&e.to_string())))?;
        let handle = self.register_key(*manifest_key);
        let file_sig_hex = hex::encode(&prepared.file_sig);
        let ct_size: usize = prepared.chunks.iter().map(|c| c.ciphertext.len()).sum();
        Ok(PreparedMmcsUploadSummary {
            version: 2,
            filename: filename.to_owned(),
            key_handle: handle,
            file_sig_hex,
            chunk_count: prepared.chunks.len(),
            plaintext_size: plaintext.len(),
            ciphertext_size: ct_size,
        })
    }

    /// Verify mandatory `0x81 || SHA1(...)` v1 file signature in constant time
    /// (fail-closed on empty or mismatched signature!) and decrypt ciphertext
    /// using the vaulted `key_handle`.
    pub fn decrypt_v1_by_handle(
        &self,
        key_handle: &str,
        ciphertext: &[u8],
        expected_sig: &[u8],
    ) -> BridgeResult<Vec<u8>> {
        if expected_sig.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "MMCS v1 decrypt requires non-empty 0x81||SHA1 file signature".into(),
            ));
        }
        let key = self
            .keys
            .get(key_handle)
            .ok_or_else(|| BridgeError::Mmcs(format!("unknown MMCS key handle '{key_handle}'")))?;
        let computed = compute_v1_file_sig(ciphertext);
        if !ct_eq(expected_sig, computed.as_slice()) {
            return Err(BridgeError::Crypto(
                "MMCS v1 ciphertext file signature verification failed".into(),
            ));
        }
        Ok(decrypt_v1_attachment(key, ciphertext))
    }

    /// Lookup a locally staged ciphertext blob (for offline/test verification).
    pub fn get_local_blob(&self, file_sig_hex: &str) -> Option<&[u8]> {
        self.local_blobs.get(file_sig_hex).map(Vec::as_slice)
    }

    /// Record a refreshed short-lived download token behind an opaque `token_handle`.
    pub fn store_refresh_token(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        raw_token: String,
        expires_at_unix_s: u64,
    ) -> BridgeResult<MmcsRefreshTokenSummary> {
        self.validate_url(mmcs_url)?;
        if self.refresh_tokens.len() >= MAX_VAULT_ENTRIES {
            if let Some(oldest) = self.token_order.pop_front() {
                self.refresh_tokens.remove(&oldest);
            }
        }
        let (_, id) = random_uuid();
        let token_handle = format!("mmcs-tok-{id}");
        self.refresh_tokens
            .insert(token_handle.clone(), Zeroizing::new(raw_token));
        self.token_order.push_back(token_handle.clone());
        Ok(MmcsRefreshTokenSummary {
            mmcs_url: mmcs_url.to_owned(),
            mmcs_owner: mmcs_owner.to_owned(),
            refreshed: true,
            attempts: 1,
            token_handle,
            expires_at_unix_s,
        })
    }

    /// Execute a download with automatic bounded refresh-token recovery
    /// (`FTiMessageRequestMMCSFileRefreshToken` / APNs `c = 151`) when the
    /// asset's initial download token is expired (HTTP 401/403/410), enforcing
    /// `MAX_MMCS_DOWNLOAD_BYTES` and optional `expected_size`.
    #[allow(clippy::too_many_arguments)]
    pub fn download_with_refresh_recovery<F>(
        &mut self,
        mmcs_url: &str,
        mmcs_owner: &str,
        signature: &[u8],
        initial_token: &str,
        key_handle: &str,
        expected_size: Option<u64>,
        refresher: &mut dyn MmcsRefreshProvider,
        mut fetch_fn: F,
    ) -> BridgeResult<(Vec<u8>, usize)>
    where
        F: FnMut(&str, &str) -> MmcsDownloadAttempt,
    {
        self.validate_url(mmcs_url)?;
        if signature.is_empty() {
            return Err(BridgeError::SecurityViolation(
                "MMCS download requires non-empty file signature".into(),
            ));
        }
        if !self.keys.contains_key(key_handle) {
            return Err(BridgeError::Mmcs(format!(
                "unknown MMCS key handle '{key_handle}'"
            )));
        }

        let mut active_token = Zeroizing::new(initial_token.to_owned());
        let mut refresh_count = 0usize;

        loop {
            match fetch_fn(mmcs_url, &active_token) {
                MmcsDownloadAttempt::Ok(ciphertext) => {
                    if ciphertext.len() > MAX_MMCS_DOWNLOAD_BYTES {
                        return Err(BridgeError::FrameTooLarge {
                            len: ciphertext.len(),
                            max: MAX_MMCS_DOWNLOAD_BYTES,
                        });
                    }
                    let pt = self.decrypt_v1_by_handle(key_handle, &ciphertext, signature)?;
                    if let Some(exp) = expected_size {
                        if pt.len() as u64 != exp {
                            return Err(BridgeError::Mmcs(format!(
                                "MMCS plaintext size {} does not match expected_size {exp}",
                                pt.len()
                            )));
                        }
                    }
                    return Ok((pt, refresh_count));
                }
                MmcsDownloadAttempt::TokenExpired { status_code } => {
                    if refresh_count >= MAX_MMCS_REFRESH_ATTEMPTS {
                        return Err(BridgeError::Mmcs(format!(
                            "MMCS download failed after {refresh_count} token refresh retries (HTTP {status_code})"
                        )));
                    }
                    let fresh =
                        refresher.refresh_download_token(mmcs_url, mmcs_owner, signature)?;
                    active_token = Zeroizing::new(fresh);
                    refresh_count += 1;
                }
                MmcsDownloadAttempt::Fatal(err) => return Err(err),
            }
        }
    }
}
