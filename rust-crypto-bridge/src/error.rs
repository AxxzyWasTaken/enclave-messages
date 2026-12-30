//! Typed bridge errors and fail-closed secret scrubbing.
//!
//! No raw private keys, auth tokens, PCS keys, MMCS decryption keys, session
//! tokens, JWTs, URL credentials, compact-JSON secrets, or PEM blocks are
//! allowed to cross the IPC boundary in errors or logs.

use thiserror::Error;

/// Maximum UTF-8 character length of any scrubbed error message emitted over IPC.
pub const MAX_SAFE_ERROR_CHARS: usize = 512;

/// Typed failures across framing, validation, crypto, transport, and protocol layers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BridgeError {
    #[error("frame exceeds maximum size ({len} > {max} bytes)")]
    FrameTooLarge { len: usize, max: usize },

    #[error("empty frame")]
    EmptyFrame,

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u64),

    #[error("invalid JSON frame: {0}")]
    InvalidJson(String),

    #[error("unknown frame kind: {0}")]
    UnknownKind(String),

    #[error("missing required field: {0}")]
    MissingField(String),

    #[error("invalid field value: {0}")]
    InvalidFieldValue(String),

    #[error("transport disconnected: {0}")]
    Disconnected(String),

    #[error("not connected: {0}")]
    NotConnected(String),

    #[error("security policy rejected operation: {0}")]
    SecurityViolation(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("cloudkit error: {0}")]
    CloudKit(String),

    #[error("mmcs error: {0}")]
    Mmcs(String),

    #[error("sms relay error: {0}")]
    SmsRelay(String),

    #[error("io error: {0}")]
    Io(String),
}

pub type BridgeResult<T> = std::result::Result<T, BridgeError>;

impl BridgeError {
    /// Stable machine-readable error code aligned with `crypto_bridge.blood`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::EmptyFrame => "empty_frame",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::InvalidJson(_) => "invalid_json",
            Self::UnknownKind(_) => "unknown_kind",
            Self::MissingField(_) => "missing_field",
            Self::InvalidFieldValue(_) => "invalid_field_value",
            Self::Disconnected(_) => "disconnected",
            Self::NotConnected(_) => "not_connected",
            Self::SecurityViolation(_) => "security_violation",
            Self::Protocol(_) => "protocol_error",
            Self::Crypto(_) => "crypto_error",
            Self::CloudKit(_) => "cloudkit_error",
            Self::Mmcs(_) => "mmcs_error",
            Self::SmsRelay(_) => "sms_relay_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Return a secret-scrubbed, single-line, length-bounded error string safe
    /// to emit over NDJSON IPC or structured logs.
    pub fn safe_message(&self) -> String {
        scrub_secrets(&self.to_string())
    }
}

impl From<imsg::IMessageError> for BridgeError {
    fn from(err: imsg::IMessageError) -> Self {
        let safe = scrub_secrets(&err.to_string());
        match err {
            imsg::IMessageError::Crypto(_)
            | imsg::IMessageError::Tetra(_)
            | imsg::IMessageError::TetraKeyConsumed
            | imsg::IMessageError::TetraRatchetDesync { .. }
            | imsg::IMessageError::Srp(_) => Self::Crypto(safe),
            imsg::IMessageError::CloudKit(_) | imsg::IMessageError::Escrow(_) => {
                Self::CloudKit(safe)
            }
            imsg::IMessageError::Network(_) | imsg::IMessageError::Apns(_) => {
                Self::Disconnected(safe)
            }
            imsg::IMessageError::Io(_) | imsg::IMessageError::Storage(_) => Self::Io(safe),
            imsg::IMessageError::NoRecipientDevices(_)
            | imsg::IMessageError::Protocol(_)
            | imsg::IMessageError::Plist(_)
            | imsg::IMessageError::Ids(_)
            | imsg::IMessageError::Anisette(_)
            | imsg::IMessageError::Auth(_)
            | imsg::IMessageError::TwoFactorRequired
            | imsg::IMessageError::TwoFactorRejected(_)
            | imsg::IMessageError::Nac(_) => Self::Protocol(safe),
        }
    }
}

impl From<std::io::Error> for BridgeError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(scrub_secrets(&err.to_string()))
    }
}

/// Sensitive key names/substrings whose values must always be redacted.
const SENSITIVE_KEY_NAMES: &[&str] = &[
    "password",
    "passwd",
    "passcode",
    "secret",
    "token",
    "authorization",
    "auth_header",
    "x-auth",
    "bearer",
    "cookie",
    "credential",
    "api_key",
    "apikey",
    "gs_token",
    "anisette",
    "private_key",
    "privatekey",
    "priv_key",
    "signing_key",
    "decryption_key",
    "encryption_key",
    "wrapping_key",
    "aes_key",
    "auth_key",
    "group_key",
    "sender_key",
    "session_key",
    "master_key",
    "record_key",
    "channel_key",
    "key_material",
    "keymaterial",
    "key_salt",
    "keysalt",
    "pcs_key",
    "dsid",
    "session_token",
    "sessionid",
    "session_id",
    "push_token",
    "auth_token",
    "mme_auth_token",
    "x-mme-",
    "x-apple-",
    "seed",
    "mnemonic",
    "hmac",
    "skm",
    "nk",
    "mk",
];

/// Auth scheme prefixes whose immediately following token must ALSO be redacted
/// when seen after an auth header (e.g. `Authorization: Bearer <secret>`).
const AUTH_SCHEME_WORDS: &[&str] = &[
    "bearer",
    "basic",
    "digest",
    "token",
    "appleauth",
    "oauth",
    "negotiate",
    "ntlm",
    "dpop",
    "mac",
];
/// Standalone auth scheme keywords unambiguous outside an explicit `Authorization:` header.
const STANDALONE_AUTH_SCHEMES: &[&str] = &["bearer", "basic", "appleauth", "negotiate", "dpop"];

fn is_canonical_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn strip_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin]);
        out.push_str("<redacted-pem>");
        let after_begin = &rest[begin..];
        if let Some(end_rel) = after_begin.find("-----END ") {
            let tail = &after_begin[end_rel + 9..];
            if let Some(end_dashes) = tail.find("-----") {
                rest = &tail[end_dashes + 5..];
                continue;
            }
        }
        return out;
    }
    out.push_str(rest);
    out
}

/// Redact ALL inline URL credentials (`scheme://user:pass@host` -> `scheme://<redacted>@host`)
/// across a token, including passwords containing RFC 3986 `,` or `;` sub-delims
/// and multiple URLs joined inside one comma/semicolon-delimited token.
fn redact_url_userinfo(token: &str) -> String {
    if !token.contains("://") {
        return token.to_owned();
    }
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    while let Some(scheme_pos) = rest.find("://") {
        out.push_str(&rest[..scheme_pos + 3]);
        let after_scheme = &rest[scheme_pos + 3..];
        let mut base_end = after_scheme
            .find(['/', '?', '#', '"', '\'', '}', ']', ')'])
            .unwrap_or(after_scheme.len());
        if let Some(next_scheme) = after_scheme[..base_end].find("://") {
            base_end = next_scheme;
        }
        let candidate = &after_scheme[..base_end];
        let authority_end = if let Some(at_pos) = candidate.find('@') {
            // Preserve `,`/`;` inside userinfo (before `@`), stop only at `,`/`;` after host.
            let after_at = &candidate[at_pos + 1..];
            match after_at.find([',', ';']) {
                Some(delim_after_host) => at_pos + 1 + delim_after_host,
                None => base_end,
            }
        } else {
            candidate.find([',', ';']).unwrap_or(base_end)
        };
        let authority = &after_scheme[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("<redacted>@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[authority_end..];
    }
    out.push_str(rest);
    out
}

fn is_sensitive_key_atom(raw_key: &str) -> bool {
    let lower = raw_key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let norm = lower.replace('-', "_");
    if matches!(norm.as_str(), "nk" | "mk" | "skm")
        || norm.starts_with("nk_")
        || norm.starts_with("mk_")
        || norm.starts_with("skm_")
        || norm.ends_with("_nk")
        || norm.ends_with("_mk")
        || norm.ends_with("_skm")
        || norm.contains("_nk_")
        || norm.contains("_mk_")
        || norm.contains("_skm_")
    {
        return true;
    }
    SENSITIVE_KEY_NAMES.iter().any(|needle| {
        lower == *needle
            || norm == *needle
            || (needle.len() >= 4 && (lower.contains(needle) || norm.contains(needle)))
    })
}

fn is_sensitive_key_name(raw_key: &str) -> bool {
    if is_sensitive_key_atom(raw_key) {
        return true;
    }
    // Handle prefixed keys like `err:nk` or `hdr.skm` where the trailing key atom is sensitive.
    if let Some((_, tail)) = raw_key.rsplit_once([':', '.', '=']) {
        if is_sensitive_key_atom(tail) {
            return true;
        }
    }
    false
}

fn trim_token_delims(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | ',' | ';' | '.' | ':' | ')' | '(' | '[' | ']' | '{' | '}'
        )
    })
}

fn looks_like_jwt(core: &str) -> bool {
    let mut parts = core.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let is_b64u = |s: &str| {
        s.len() >= 8
            && s.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'='))
    };
    is_b64u(a) && is_b64u(b) && is_b64u(c)
}

fn looks_like_secret_hex(tok: &str) -> bool {
    let core = trim_token_delims(tok);
    if is_canonical_uuid(core) {
        return false;
    }
    let clean = core
        .strip_prefix("0x")
        .or_else(|| core.strip_prefix("0X"))
        .unwrap_or(core);
    clean.len() >= 32 && clean.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_secret_base64(tok: &str) -> bool {
    let core = trim_token_delims(tok);
    if core.is_empty()
        || core.starts_with("http://")
        || core.starts_with("https://")
        || core.starts_with("com.apple.")
        || is_canonical_uuid(core)
    {
        return false;
    }
    if looks_like_jwt(core) {
        return true;
    }
    // Base64 padding `=` may appear ONLY as 1 or 2 trailing characters (never in the middle like `guid=<uuid>`).
    let unpadded = core
        .strip_suffix("==")
        .or_else(|| core.strip_suffix('='))
        .unwrap_or(core);
    let has_padding = unpadded.len() != core.len();
    let valid_chars = !unpadded.is_empty()
        && unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'));
    if !valid_chars {
        return false;
    }
    let has_upper = unpadded.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = unpadded.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = unpadded.bytes().any(|b| b.is_ascii_digit());
    let has_b64_sym = has_padding || unpadded.bytes().any(|b| matches!(b, b'+' | b'/'));
    let has_b64url_sym = unpadded.bytes().any(|b| matches!(b, b'-' | b'_'));
    let classes = usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit);

    // Padded 16-byte (24-char) or longer base64 keys/tokens (e.g. `==` or `=`)
    if core.len() >= 22 && has_padding && classes >= 2 {
        return true;
    }
    // Unpadded 32-byte base64url (43 chars) or longer
    if core.len() >= 42 && classes >= 2 {
        return true;
    }
    // Standard base64 (`+`/`/`) >= 32 chars
    if core.len() >= 32 && has_b64_sym && classes >= 2 {
        return true;
    }
    // Unpadded 32..=41 char base64url containing `-`/`_` with mixed case + digits
    // (excludes hyphenated plain words / snake_case identifiers with no mixed case or digits).
    if core.len() >= 32 && has_b64url_sym && classes == 3 {
        return true;
    }
    false
}

/// Redact query-string / compound `k=v` pairs inside a single token (e.g. `https://h/p?a=1&token=SECRET`).
fn scrub_query_pairs(token: &str) -> Option<String> {
    if !token.contains('?') && !token.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(token.len());
    let mut changed = false;
    let mut rest = token;
    if let Some(q_pos) = token.find('?') {
        out.push_str(&token[..=q_pos]);
        rest = &token[q_pos + 1..];
    }
    for (idx, segment) in rest.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((k, v)) = segment.split_once('=') {
            if is_sensitive_key_name(k) || looks_like_secret_hex(v) || looks_like_secret_base64(v) {
                out.push_str(k);
                out.push_str("=<redacted>");
                changed = true;
                continue;
            }
        }
        out.push_str(segment);
    }
    changed.then_some(out)
}

/// Scrub a single structured sub-segment (e.g. one JSON `"k":"v"` entry or one
/// `k=v` pair), recursing boundedly into nested `k=v` values.
fn scrub_single_segment(seg: &str) -> (String, bool) {
    scrub_single_segment_depth(seg, 0)
}

fn scrub_single_segment_depth(seg: &str, depth: usize) -> (String, bool) {
    if seg.is_empty() {
        return (String::new(), false);
    }
    if let Some(scrubbed_url) = scrub_query_pairs(seg) {
        return (scrubbed_url, false);
    }
    if let Some((k, v)) = seg.split_once('=') {
        if is_sensitive_key_name(k) || looks_like_secret_hex(v) || looks_like_secret_base64(v) {
            if v.is_empty() {
                return (format!("{k}="), true);
            }
            let v_lower = trim_token_delims(v).to_ascii_lowercase();
            let redact_after =
                is_sensitive_key_name(k) && AUTH_SCHEME_WORDS.contains(&v_lower.as_str());
            return (format!("{k}=<redacted>"), redact_after);
        }
        if depth < 4 && !v.is_empty() && (v.contains(':') || v.contains('=')) {
            let (sub_v, next_flag) = scrub_single_segment_depth(v, depth + 1);
            if sub_v != v || next_flag {
                return (format!("{k}={sub_v}"), next_flag);
            }
        }
    }
    if let Some((k, v)) = seg.split_once(':') {
        // Avoid mis-splitting URLs like `https://...` where `v` starts with `//`.
        if !v.starts_with("//") && is_sensitive_key_name(k) {
            if v.is_empty() {
                return (format!("{k}:"), true);
            }
            let v_lower = trim_token_delims(v).to_ascii_lowercase();
            let trailing_close = v
                .chars()
                .rev()
                .take_while(|c| matches!(c, '}' | ']' | ')'))
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            let redact_after = AUTH_SCHEME_WORDS.contains(&v_lower.as_str());
            return (format!("{k}:<redacted>{trailing_close}"), redact_after);
        }
        // Check if value itself looks like raw key material in JSON `"field":"<hex/b64>"`
        if !v.starts_with("//") && (looks_like_secret_hex(v) || looks_like_secret_base64(v)) {
            let trailing_close = v
                .chars()
                .rev()
                .take_while(|c| matches!(c, '}' | ']' | ')'))
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            return (format!("{k}:<redacted>{trailing_close}"), false);
        }
        if depth < 4 && !v.starts_with("//") && (v.contains(':') || v.contains('=')) {
            let (sub_v, next_flag) = scrub_single_segment_depth(v, depth + 1);
            if sub_v != v || next_flag {
                return (format!("{k}:{sub_v}"), next_flag);
            }
        }
    }
    if looks_like_secret_hex(seg) || looks_like_secret_base64(seg) {
        return ("<redacted>".to_owned(), false);
    }
    (seg.to_owned(), false)
}

/// Scrub compound tokens containing comma/semicolon-separated pairs or nested
/// compact JSON objects/arrays, returning `(scrubbed, redact_next_token)`.
fn scrub_compound_token(token: &str) -> Option<(String, bool)> {
    if !token.contains([',', ';', '{', '[']) {
        return None;
    }
    let mut out = String::with_capacity(token.len());
    let mut start = 0usize;
    let mut changed = false;
    let mut redact_next_seg = false;
    for (idx, ch) in token.char_indices() {
        if matches!(ch, ',' | ';' | '{' | '[') {
            let piece = &token[start..idx];
            if redact_next_seg && !piece.is_empty() {
                out.push_str("<redacted>");
                changed = true;
                let lower = trim_token_delims(piece).to_ascii_lowercase();
                redact_next_seg = AUTH_SCHEME_WORDS.contains(&lower.as_str());
            } else {
                let (scrubbed, next_flag) = scrub_single_segment(piece);
                if scrubbed != piece {
                    changed = true;
                }
                out.push_str(&scrubbed);
                redact_next_seg = next_flag;
            }
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    let tail = &token[start..];
    let tail_redact_next = if redact_next_seg && !tail.is_empty() {
        out.push_str("<redacted>");
        changed = true;
        let lower = trim_token_delims(tail).to_ascii_lowercase();
        AUTH_SCHEME_WORDS.contains(&lower.as_str())
    } else {
        let (scrubbed_tail, tail_flag) = scrub_single_segment(tail);
        if scrubbed_tail != tail {
            changed = true;
        }
        out.push_str(&scrubbed_tail);
        tail_flag
    };
    (changed || tail_redact_next).then_some((out, tail_redact_next))
}

/// Scrub secrets, PEM blocks, URL userinfo, query-string credentials, nested
/// compact JSON / comma-joined key-value secrets, JWTs, raw hex/base64 blobs,
/// and control characters from arbitrary diagnostic text before emitting across IPC.
pub fn scrub_secrets(raw: &str) -> String {
    let no_pem = strip_pem_blocks(raw);
    let mut sanitized_tokens = Vec::new();
    let mut redact_next = false;

    for raw_token in no_pem.split_whitespace() {
        let token_owned = redact_url_userinfo(raw_token);
        let token = token_owned.as_str();

        if redact_next {
            let lower = trim_token_delims(token).to_ascii_lowercase();
            sanitized_tokens.push("<redacted>".to_owned());
            // Keep redacting the next token if this token was an auth scheme prefix (`Bearer`, `Basic`, etc.).
            redact_next = AUTH_SCHEME_WORDS.contains(&lower.as_str());
            continue;
        }

        if let Some((compound, next_flag)) = scrub_compound_token(token) {
            sanitized_tokens.push(compound);
            redact_next = next_flag;
            continue;
        }

        let lower_word = trim_token_delims(token).to_ascii_lowercase();
        if STANDALONE_AUTH_SCHEMES.contains(&lower_word.as_str()) {
            sanitized_tokens.push(token.to_owned());
            redact_next = true;
            continue;
        }

        let (scrubbed, next_flag) = scrub_single_segment(token);
        sanitized_tokens.push(scrubbed);
        redact_next = next_flag;
    }

    let joined = sanitized_tokens.join(" ");
    let mut out = String::with_capacity(joined.len().min(MAX_SAFE_ERROR_CHARS));
    let mut char_count = 0usize;
    for ch in joined.chars() {
        if ch.is_control() {
            continue;
        }
        if char_count >= MAX_SAFE_ERROR_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
        char_count += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_redacts_keys_tokens_jwt_url_userinfo_bearer_json_and_preserves_uuids() {
        let uuid = "550E8400-E29B-41D4-A716-446655440000";
        let secret_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret_b64_43 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk012345";
        let secret_b64u_36 = "AbCdEfGhIj0123456789_KlMnOpQrStUvWxY";
        let secret_aes128_b64 = "MDEyMzQ1Njc4OWFiY2RlZg==";
        let jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let msg = format!(
            "failed for guid={uuid} decryption_key={secret_hex}. Authorization: Bearer my-short-secret-tok \
             url=https://alice:hunter2@icloud.com/dl?a=1&token=supersecret,https://bob:secondpw@icloud.com/x \
             {{\"a\":\"1\",\"token\":\"json_secret_val\"}} foo=\"bar\",password=csv_secret \
             k43={secret_b64_43} k36={secret_b64u_36} k16={secret_aes128_b64} jwt={jwt} \
             my_nk=abc123 passcode=998877 \n-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----"
        );
        let scrubbed = scrub_secrets(&msg);
        assert!(
            scrubbed.contains(uuid),
            "UUID should be preserved: {scrubbed}"
        );
        assert!(!scrubbed.contains(secret_hex), "hex leaked: {scrubbed}");
        assert!(
            !scrubbed.contains("my-short-secret-tok"),
            "Bearer token leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("hunter2"),
            "URL password 1 leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("secondpw"),
            "URL password 2 leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("supersecret"),
            "query token leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("json_secret_val"),
            "compact JSON token leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("csv_secret"),
            "comma-joined password leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains(secret_b64_43),
            "43-char base64url leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains(secret_b64u_36),
            "36-char base64url leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains(secret_aes128_b64),
            "16B base64 key leaked: {scrubbed}"
        );
        assert!(!scrubbed.contains("eyJhbGci"), "JWT leaked: {scrubbed}");
        assert!(!scrubbed.contains("abc123"), "my_nk leaked: {scrubbed}");
        assert!(!scrubbed.contains("998877"), "passcode leaked: {scrubbed}");
        assert!(!scrubbed.contains("MIIB"), "PEM leaked: {scrubbed}");
        assert!(
            !scrubbed.contains('\n'),
            "newline must be stripped: {scrubbed}"
        );
    }
}
