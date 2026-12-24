//! Persistent local contact directory (`contacts.json`, `0600`), pure-Rust vCard (`.vcf`)
//! importer, and clean phone/email display formatters.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use messages_types::{ContactEntry, normalize_handle};

use crate::desktop::{ensure_dir_0700, write_atomic_0600};

/// Filename inside the state directory storing local contact mappings.
pub const CONTACTS_FILENAME: &str = "contacts.json";

/// Compute a deterministic monogram gradient index (`0..7`) for any handle URI.
pub fn color_seed_for_uri(uri: &str) -> u8 {
    let norm = normalize_handle(uri);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in norm.as_bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash % 7) as u8
}

/// Format a phone number (with or without `tel:` prefix) into a clean human-readable label.
pub fn format_phone_number(raw: &str) -> String {
    let stripped = raw.trim().strip_prefix("tel:").unwrap_or(raw.trim());
    let has_plus = stripped.starts_with('+');
    let digits: String = stripped.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return stripped.to_owned();
    }

    // US / Canada NANP: +1 (AAA) BBB-CCCC
    if digits.len() == 11 && digits.starts_with('1') {
        return format!(
            "+1 ({}) {}-{}",
            &digits[1..4],
            &digits[4..7],
            &digits[7..11]
        );
    }
    if digits.len() == 10 && !has_plus {
        return format!("+1 ({}) {}-{}", &digits[0..3], &digits[3..6], &digits[6..10]);
    }

    // Common international 2-digit country codes (UK +44, DE +49, FR +33, etc.)
    if has_plus && digits.len() >= 8 {
        let (cc_len, rest) = match &digits[..2] {
            "20" | "27" | "30" | "31" | "32" | "33" | "34" | "36" | "39" | "40" | "41" | "43"
            | "44" | "45" | "46" | "47" | "48" | "49" | "51" | "52" | "53" | "54" | "55" | "56"
            | "57" | "58" | "60" | "61" | "62" | "63" | "64" | "65" | "66" | "81" | "82" | "84"
            | "86" | "90" | "91" | "92" | "93" | "94" | "95" | "98" => (2usize, &digits[2..]),
            _ if digits.starts_with('7') => (1usize, &digits[1..]),
            _ => (3usize.min(digits.len() - 4), &digits[3usize.min(digits.len() - 4)..]),
        };
        let cc = &digits[..cc_len];
        let grouped = group_subscriber_digits(rest);
        return format!("+{cc} {grouped}");
    }

    if has_plus {
        format!("+{digits}")
    } else {
        digits
    }
}

fn group_subscriber_digits(rest: &str) -> String {
    let bytes = rest.as_bytes();
    match bytes.len() {
        0..=4 => rest.to_owned(),
        5..=7 => format!("{} {}", &rest[..3], &rest[3..]),
        8 => format!("{} {}", &rest[..4], &rest[4..]),
        9 => format!("{} {} {}", &rest[..3], &rest[3..6], &rest[6..]),
        10 => format!("{} {} {}", &rest[..3], &rest[3..6], &rest[6..]),
        _ => {
            let mut out = String::new();
            for (idx, chunk) in bytes.chunks(3).enumerate() {
                if idx > 0 {
                    out.push(' ');
                }
                out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            }
            out
        }
    }
}

/// Format an email address (with or without `mailto:` prefix) cleanly for display.
pub fn format_email_display(raw: &str) -> String {
    raw.trim()
        .strip_prefix("mailto:")
        .unwrap_or(raw.trim())
        .to_ascii_lowercase()
}

/// Format any IDS URI (`mailto:...`, `tel:...`, or raw phone/email) into a clean display label.
pub fn format_handle_display(uri: &str) -> String {
    let trimmed = uri.trim();
    if trimmed.starts_with("mailto:") || trimmed.contains('@') {
        return format_email_display(trimmed);
    }
    if trimmed.starts_with("tel:")
        || trimmed.starts_with('+')
        || trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '(' | ')' | '.'))
    {
        return format_phone_number(trimmed);
    }
    trimmed.to_owned()
}

/// Persistent local contact store backed by `$state_dir/contacts.json` (`0600`).
#[derive(Clone, Debug)]
pub struct ContactsStore {
    state_dir: PathBuf,
    entries: HashMap<String, ContactEntry>,
}

impl ContactsStore {
    /// Load `contacts.json` from `state_dir` (returns an empty store if not present yet).
    pub fn load(state_dir: impl AsRef<Path>) -> io::Result<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        let path = state_dir.join(CONTACTS_FILENAME);
        let entries = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let parsed: HashMap<String, ContactEntry> = serde_json::from_str(&raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let mut normalized = HashMap::with_capacity(parsed.len());
                for (k, mut v) in parsed {
                    let key = normalize_handle(if v.uri.trim().is_empty() { &k } else { &v.uri });
                    if key.is_empty() {
                        continue;
                    }
                    v.uri = key.clone();
                    if v.color_seed >= 7 {
                        v.color_seed = color_seed_for_uri(&key);
                    }
                    normalized.insert(key, v);
                }
                normalized
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => HashMap::new(),
            Err(err) => return Err(err),
        };
        Ok(Self { state_dir, entries })
    }

    /// Create an empty in-memory store bound to `state_dir`.
    pub fn empty(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_dir: state_dir.as_ref().to_path_buf(),
            entries: HashMap::new(),
        }
    }

    /// Path to `contacts.json`.
    pub fn path(&self) -> PathBuf {
        self.state_dir.join(CONTACTS_FILENAME)
    }

    /// Persist `contacts.json` atomically with mode `0600` inside a `0700` state directory.
    pub fn save(&self) -> io::Result<()> {
        ensure_dir_0700(&self.state_dir)?;
        let body = serde_json::to_string_pretty(&self.entries)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic_0600(&self.path(), body.as_bytes())
    }

    /// Read-only view of all stored contacts keyed by normalized IDS URI.
    pub fn entries(&self) -> &HashMap<String, ContactEntry> {
        &self.entries
    }

    /// Look up a contact by raw or normalized URI.
    pub fn get(&self, uri: &str) -> Option<&ContactEntry> {
        self.entries
            .get(uri)
            .or_else(|| self.entries.get(&normalize_handle(uri)))
    }

    /// Insert or update a contact entry, normalizing its URI and guaranteeing a valid `color_seed`.
    pub fn upsert(&mut self, mut entry: ContactEntry) -> Option<ContactEntry> {
        let key = normalize_handle(&entry.uri);
        if key.is_empty() {
            return None;
        }
        entry.uri = key.clone();
        entry.display_name = entry.display_name.trim().to_owned();
        entry.nickname = entry
            .nickname
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());
        if entry.color_seed >= 7 {
            entry.color_seed = color_seed_for_uri(&key);
        }
        self.entries.insert(key, entry.clone());
        Some(entry)
    }

    /// Remove a contact by raw or normalized URI. Returns `true` if an entry was removed.
    pub fn delete(&mut self, uri: &str) -> bool {
        let removed_exact = self.entries.remove(uri).is_some();
        let norm = normalize_handle(uri);
        let removed_norm = self.entries.remove(&norm).is_some();
        removed_exact || removed_norm
    }

    /// Resolve a user-friendly display name for `uri`, falling back to clean phone/email formatting.
    pub fn display_name_for(&self, uri: &str) -> String {
        if let Some(entry) = self.get(uri) {
            if let Some(nick) = entry.nickname.as_deref().filter(|s| !s.trim().is_empty()) {
                return nick.to_owned();
            }
            if !entry.display_name.trim().is_empty() {
                return entry.display_name.clone();
            }
        }
        format_handle_display(uri)
    }

    /// Parse a vCard (`.vcf`) document and upsert all discovered phone & email handles.
    ///
    /// Returns the number of normalized handle entries imported.
    pub fn import_vcard_str(&mut self, content: &str) -> usize {
        let unfolded = unfold_vcard_lines(content);
        let mut imported = 0usize;
        let mut in_card = false;
        let mut fn_name: Option<String> = None;
        let mut n_name: Option<String> = None;
        let mut nickname: Option<String> = None;
        let mut photo_bytes: Option<(Vec<u8>, &'static str)> = None;
        let mut handles: Vec<String> = Vec::new();

        let flush_card = |store: &mut ContactsStore,
                          fn_name: &mut Option<String>,
                          n_name: &mut Option<String>,
                          nickname: &mut Option<String>,
                          photo_bytes: &mut Option<(Vec<u8>, &'static str)>,
                          handles: &mut Vec<String>|
         -> usize {
            let display = fn_name
                .take()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| n_name.take().filter(|s| !s.trim().is_empty()));
            let nick = nickname.take().filter(|s| !s.trim().is_empty());
            let photo = photo_bytes.take();
            let mut count = 0usize;
            for raw_handle in handles.drain(..) {
                let norm = normalize_handle(&raw_handle);
                if norm.is_empty() {
                    continue;
                }
                let saved_avatar = photo.as_ref().and_then(|(bytes, ext)| {
                    store.save_avatar_bytes(&norm, bytes, ext).ok()
                });
                let existing = store.entries.get(&norm).cloned();
                let final_name = display
                    .clone()
                    .or_else(|| existing.as_ref().map(|e| e.display_name.clone()))
                    .unwrap_or_else(|| format_handle_display(&norm));
                let entry = ContactEntry {
                    uri: norm.clone(),
                    display_name: final_name,
                    nickname: nick
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|e| e.nickname.clone())),
                    avatar_path: saved_avatar
                        .or_else(|| existing.as_ref().and_then(|e| e.avatar_path.clone())),
                    color_seed: existing
                        .as_ref()
                        .map(|e| e.color_seed)
                        .unwrap_or_else(|| color_seed_for_uri(&norm)),
                };
                if store.upsert(entry).is_some() {
                    count += 1;
                }
            }
            count
        };

        for line in unfolded {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("BEGIN:VCARD") {
                in_card = true;
                fn_name = None;
                n_name = None;
                nickname = None;
                photo_bytes = None;
                handles.clear();
                continue;
            }
            if trimmed.eq_ignore_ascii_case("END:VCARD") {
                if in_card {
                    imported += flush_card(
                        self,
                        &mut fn_name,
                        &mut n_name,
                        &mut nickname,
                        &mut photo_bytes,
                        &mut handles,
                    );
                }
                in_card = false;
                continue;
            }
            if !in_card {
                continue;
            }

            let Some((lhs, raw_val)) = trimmed.split_once(':') else {
                continue;
            };
            let mut parts = lhs.split(';');
            let Some(prop_raw) = parts.next() else {
                continue;
            };
            // Strip optional vCard group prefix like `item1.EMAIL`
            let prop = prop_raw
                .rsplit('.')
                .next()
                .unwrap_or(prop_raw)
                .trim()
                .to_ascii_uppercase();
            let params: Vec<&str> = parts.collect();
            let is_qp = params.iter().any(|p| {
                let up = p.trim().to_ascii_uppercase();
                up == "QUOTED-PRINTABLE" || up == "ENCODING=QUOTED-PRINTABLE"
            });

            let decoded_val = if is_qp {
                decode_quoted_printable(raw_val)
            } else {
                unescape_vcard_value(raw_val)
            };

            match prop.as_str() {
                "FN" => {
                    let v = decoded_val.trim();
                    if !v.is_empty() {
                        fn_name = Some(v.to_owned());
                    }
                }
                "N" => {
                    // Structured name: Family;Given;Additional;Prefix;Suffix
                    let comps: Vec<&str> = raw_val.split(';').collect();
                    let given = comps
                        .get(1)
                        .map(|s| unescape_vcard_value(s))
                        .unwrap_or_default();
                    let additional = comps
                        .get(2)
                        .map(|s| unescape_vcard_value(s))
                        .unwrap_or_default();
                    let family = comps
                        .first()
                        .map(|s| unescape_vcard_value(s))
                        .unwrap_or_default();
                    let assembled = [given.trim(), additional.trim(), family.trim()]
                        .into_iter()
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !assembled.is_empty() {
                        n_name = Some(assembled);
                    }
                }
                "NICKNAME" => {
                    let first = decoded_val
                        .split(',')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !first.is_empty() {
                        nickname = Some(first.to_owned());
                    }
                }
                "TEL" => {
                    let cleaned = clean_vcard_tel(&decoded_val);
                    if !cleaned.is_empty() {
                        handles.push(cleaned);
                    }
                }
                "EMAIL" => {
                    let cleaned = decoded_val
                        .trim()
                        .strip_prefix("mailto:")
                        .or_else(|| decoded_val.trim().strip_prefix("MAILTO:"))
                        .unwrap_or(decoded_val.trim())
                        .trim();
                    if cleaned.contains('@') {
                        handles.push(cleaned.to_owned());
                    }
                }
                "PHOTO" => {
                    if photo_bytes.is_none() {
                        if let Some(parsed_photo) = decode_vcard_photo(&params, raw_val) {
                            photo_bytes = Some(parsed_photo);
                        }
                    }
                }
                _ => {}
            }
        }

        imported
    }

    /// Read a `.vcf` file from disk, import all contacts, and persist `contacts.json`.
    pub fn import_vcard_file(&mut self, path: &Path) -> io::Result<usize> {
        let raw = std::fs::read_to_string(path)?;
        let count = self.import_vcard_str(&raw);
        self.save()?;
        Ok(count)
    }

    fn save_avatar_bytes(&self, uri: &str, bytes: &[u8], ext: &str) -> io::Result<PathBuf> {
        let avatars_dir = self.state_dir.join("avatars");
        ensure_dir_0700(&avatars_dir)?;
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in uri.as_bytes() {
            h ^= u64::from(b.to_ascii_lowercase());
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let path = avatars_dir.join(format!("avatar_{h:016x}.{ext}"));
        write_atomic_0600(&path, bytes)?;
        Ok(path)
    }
}

fn decode_vcard_photo(params: &[&str], raw_val: &str) -> Option<(Vec<u8>, &'static str)> {
    let trimmed = raw_val.trim();
    let (data_b64, hint_ext) = if let Some(rest) = trimmed.strip_prefix("data:") {
        let (meta, payload) = rest.split_once(',')?;
        if !meta.to_ascii_lowercase().contains(";base64") {
            return None;
        }
        let ext = if meta.to_ascii_lowercase().contains("png") {
            "png"
        } else if meta.to_ascii_lowercase().contains("webp") {
            "webp"
        } else if meta.to_ascii_lowercase().contains("gif") {
            "gif"
        } else {
            "jpg"
        };
        (payload, ext)
    } else {
        let is_b64 = params.iter().any(|p| {
            let up = p.trim().to_ascii_uppercase();
            up == "BASE64" || up == "ENCODING=B" || up == "ENCODING=BASE64" || up == "B"
        });
        if !is_b64 {
            return None;
        }
        let ext = if params
            .iter()
            .any(|p| p.trim().to_ascii_uppercase().contains("PNG"))
        {
            "png"
        } else if params
            .iter()
            .any(|p| p.trim().to_ascii_uppercase().contains("WEBP"))
        {
            "webp"
        } else if params
            .iter()
            .any(|p| p.trim().to_ascii_uppercase().contains("GIF"))
        {
            "gif"
        } else {
            "jpg"
        };
        (trimmed, ext)
    };
    let bytes = decode_base64_loose(data_b64)?;
    if bytes.len() < 16 || bytes.len() > 8 * 1024 * 1024 {
        return None;
    }
    let ext = if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpg"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "webp"
    } else if bytes.starts_with(b"GIF8") {
        "gif"
    } else {
        hint_ext
    };
    Some((bytes, ext))
}

fn decode_base64_loose(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Unfold RFC 6350 / RFC 2426 folded lines (CRLF/LF followed by a single space or tab).
fn unfold_vcard_lines(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(cont) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
            if let Some(prev) = lines.last_mut() {
                prev.push_str(cont);
                continue;
            }
        }
        lines.push(line.to_owned());
    }
    lines
}

fn unescape_vcard_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn decode_quoted_printable(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn clean_vcard_tel(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("tel:")
        .or_else(|| trimmed.strip_prefix("TEL:"))
        .unwrap_or(trimmed);
    // Strip optional `;ext=...` or `;phone-context=...` parameters inside tel: URIs
    let before_semi = no_scheme.split(';').next().unwrap_or(no_scheme).trim();
    let has_plus = before_semi.starts_with('+');
    let digits: String = before_semi.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return String::new();
    }
    if has_plus {
        format!("+{digits}")
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let (_, id) = imsg::messages::random_uuid();
        let dir = std::env::temp_dir().join(format!("aurora-msg-contacts-{name}-{}", &id[..8]));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn contacts_store_round_trip_and_0600_permissions() {
        let dir = temp_dir("roundtrip");
        let mut store = ContactsStore::load(&dir).expect("load empty");
        assert!(store.entries().is_empty());

        store.upsert(ContactEntry {
            uri: "Alice@Example.com".to_owned(),
            display_name: "Alice Chen".to_owned(),
            nickname: Some("Ali".to_owned()),
            avatar_path: None,
            color_seed: 99, // out of range -> deterministically normalized
        });
        store.upsert(ContactEntry {
            uri: "(408) 555-0199".to_owned(),
            display_name: "Jordan Park".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 4,
        });
        store.save().expect("save contacts.json");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let fmode = std::fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(fmode, 0o600);
        }

        let reloaded = ContactsStore::load(&dir).expect("reload contacts.json");
        assert_eq!(reloaded.entries().len(), 2);
        let alice = reloaded.get("alice@example.com").expect("alice found");
        assert_eq!(alice.uri, "mailto:alice@example.com");
        assert_eq!(alice.display_name, "Alice Chen");
        assert_eq!(alice.nickname.as_deref(), Some("Ali"));
        assert!(alice.color_seed < 7);
        assert_eq!(reloaded.display_name_for("mailto:alice@example.com"), "Ali");

        let jordan = reloaded.get("tel:+14085550199").expect("jordan found");
        assert_eq!(jordan.display_name, "Jordan Park");
        assert_eq!(reloaded.display_name_for("(408) 555-0199"), "Jordan Park");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vcard_importer_parses_fn_n_tel_email_folded_lines_and_params() {
        let dir = temp_dir("vcard");
        let mut store = ContactsStore::empty(&dir);
        let vcf = concat!(
            "BEGIN:VCARD\r\n",
            "VERSION:3.0\r\n",
            "FN:Elena Ros\r\n",
            " tova\r\n",
            "NICKNAME:Lena\r\n",
            "TEL;TYPE=CELL;PREF=1:+1 (415) 555-0142\r\n",
            "item1.EMAIL;TYPE=INTERNET,HOME:Elena.Rostova@Example.COM\r\n",
            "END:VCARD\r\n",
            "BEGIN:VCARD\r\n",
            "VERSION:4.0\r\n",
            "N:Patel;Sam;;;\r\n",
            "TEL;VALUE=uri:tel:+44-20-7946-0958\r\n",
            "EMAIL:sam@example.com\r\n",
            "END:VCARD\r\n"
        );

        let imported = store.import_vcard_str(vcf);
        assert_eq!(imported, 4);

        let elena_tel = store.get("tel:+14155550142").expect("elena tel");
        assert_eq!(elena_tel.display_name, "Elena Rostova");
        assert_eq!(elena_tel.nickname.as_deref(), Some("Lena"));

        let elena_mail = store
            .get("mailto:elena.rostova@example.com")
            .expect("elena email");
        assert_eq!(elena_mail.display_name, "Elena Rostova");

        let sam_tel = store.get("tel:+442079460958").expect("sam uk tel");
        assert_eq!(sam_tel.display_name, "Sam Patel");

        let sam_mail = store.get("mailto:sam@example.com").expect("sam mail");
        assert_eq!(sam_mail.display_name, "Sam Patel");

        // Test file import round-trip
        let vcf_path = dir.join("sample.vcf");
        ensure_dir_0700(&dir).unwrap();
        std::fs::write(&vcf_path, vcf).unwrap();
        let mut store2 = ContactsStore::empty(&dir);
        assert_eq!(store2.import_vcard_file(&vcf_path).unwrap(), 4);
        let reloaded = ContactsStore::load(&dir).unwrap();
        assert_eq!(reloaded.entries().len(), 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phone_and_email_display_formatters() {
        assert_eq!(
            format_handle_display("tel:+14085550199"),
            "+1 (408) 555-0199"
        );
        assert_eq!(format_handle_display("(408) 555-0199"), "+1 (408) 555-0199");
        assert_eq!(format_handle_display("tel:+442079460958"), "+44 207 946 0958");
        assert_eq!(
            format_handle_display("mailto:Alice@Example.COM"),
            "alice@example.com"
        );
    }
}
