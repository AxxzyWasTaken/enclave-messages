//! Persistent local contact directory (`contacts.json`, `0600`), pure-Rust vCard (`.vcf`)
//! importer, and clean phone/email display formatters.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use messages_types::{ContactEntry, normalize_handle};

use crate::desktop::{
    ensure_dir_0700, run_command_with_timeout, sync_parent_dir, write_atomic_0600,
};

/// Filename inside the state directory storing local contact mappings.
pub const CONTACTS_FILENAME: &str = "contacts.json";

/// Filename inside the state directory storing the incremental iCloud CardDAV sync token (`0600`).
pub const CARDDAV_SYNC_TOKEN_FILENAME: &str = "carddav_sync_token";

const HEIC_CONVERT_TIMEOUT: Duration = Duration::from_secs(15);

/// Extract trailing 9..=10 ASCII digits of a phone-like handle without heap allocation.
pub(crate) fn phone_suffix10(raw_uri: &str) -> Option<([u8; 10], usize)> {
    let raw = raw_uri.strip_prefix("tel:").unwrap_or(raw_uri);
    if raw.contains('@') {
        return None;
    }
    let mut ring = [0u8; 10];
    let mut total = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_digit() {
            ring[total % 10] = b;
            total += 1;
        }
    }
    if total < 9 {
        return None;
    }
    let len = total.min(10);
    let mut out = [0u8; 10];
    if total <= 10 {
        out[..len].copy_from_slice(&ring[..len]);
    } else {
        let start = total % 10;
        let first = 10 - start;
        out[..first].copy_from_slice(&ring[start..10]);
        out[first..10].copy_from_slice(&ring[..start]);
    }
    Some((out, len))
}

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
    /// O(1) lowercase-normalized URI -> canonical key in `entries`.
    norm_lower: HashMap<String, String>,
    /// O(1) trailing 9..=10 phone digits -> canonical keys in `entries` (unambiguous iff len == 1).
    phone_suffix: HashMap<([u8; 10], usize), Vec<String>>,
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
        let mut store = Self {
            state_dir,
            entries,
            norm_lower: HashMap::new(),
            phone_suffix: HashMap::new(),
        };
        store.rebuild_index();
        Ok(store)
    }

    /// Create an empty in-memory store bound to `state_dir`.
    pub fn empty(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_dir: state_dir.as_ref().to_path_buf(),
            entries: HashMap::new(),
            norm_lower: HashMap::new(),
            phone_suffix: HashMap::new(),
        }
    }

    fn rebuild_index(&mut self) {
        self.norm_lower = HashMap::with_capacity(self.entries.len());
        self.phone_suffix = HashMap::with_capacity(self.entries.len());
        let keys: Vec<String> = self.entries.keys().cloned().collect();
        for key in keys {
            self.index_key(&key);
        }
    }

    fn index_key(&mut self, key: &str) {
        let nl = normalize_handle(key).to_ascii_lowercase();
        if !nl.is_empty() {
            self.norm_lower.entry(nl).or_insert_with(|| key.to_owned());
        }
        if let Some(suf) = phone_suffix10(key) {
            let bucket = self.phone_suffix.entry(suf).or_default();
            if !bucket.iter().any(|existing| existing == key) {
                bucket.push(key.to_owned());
            }
        }
    }

    fn unindex_key(&mut self, key: &str) {
        let nl = normalize_handle(key).to_ascii_lowercase();
        if self.norm_lower.get(&nl).is_some_and(|cur| cur == key) {
            self.norm_lower.remove(&nl);
            if let Some(replacement) = self
                .entries
                .keys()
                .find(|k| normalize_handle(k).to_ascii_lowercase() == nl)
                .cloned()
            {
                self.norm_lower.insert(nl, replacement);
            }
        }
        if let Some(suf) = phone_suffix10(key)
            && let Some(bucket) = self.phone_suffix.get_mut(&suf)
        {
            bucket.retain(|existing| existing != key);
            if bucket.is_empty() {
                self.phone_suffix.remove(&suf);
            }
        }
    }

    /// Path to `contacts.json`.
    pub fn path(&self) -> PathBuf {
        self.state_dir.join(CONTACTS_FILENAME)
    }

    /// State directory backing this contact store.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Load persisted optional iCloud CardDAV `sync-token` from `$state_dir/carddav_sync_token`.
    pub fn load_carddav_sync_token(&self) -> Option<String> {
        std::fs::read_to_string(self.state_dir.join(CARDDAV_SYNC_TOKEN_FILENAME))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Persist (or clear) the optional iCloud CardDAV `sync-token` at `$state_dir/carddav_sync_token` (`0600`).
    pub fn save_carddav_sync_token(&self, token: Option<&str>) -> io::Result<()> {
        let path = self.state_dir.join(CARDDAV_SYNC_TOKEN_FILENAME);
        match token.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tok) => {
                ensure_dir_0700(&self.state_dir)?;
                write_atomic_0600(&path, tok.as_bytes())
            }
            None => match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
        }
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

    /// Look up a contact by exact URI, normalized URI, case-insensitive match,
    /// or unambiguous last-10-digit phone suffix (bridging national vs E.164 CardDAV numbers)
    /// in O(1) time without linear scans or heap allocations on phone suffix extraction.
    pub fn find_contact(&self, uri: &str) -> Option<&ContactEntry> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(entry) = self.entries.get(uri) {
            return Some(entry);
        }
        let normalized = normalize_handle(uri);
        if let Some(entry) = self.entries.get(&normalized) {
            return Some(entry);
        }
        let nl = normalized.to_ascii_lowercase();
        if let Some(orig_key) = self.norm_lower.get(&nl)
            && let Some(entry) = self.entries.get(orig_key)
        {
            return Some(entry);
        }
        if let Some(suf) = phone_suffix10(&normalized)
            && let Some(bucket) = self.phone_suffix.get(&suf)
            && let [only] = bucket.as_slice()
            && let Some(entry) = self.entries.get(only)
        {
            return Some(entry);
        }
        None
    }

    /// Look up a contact by raw or normalized URI (supports unambiguous phone suffix matching).
    pub fn get(&self, uri: &str) -> Option<&ContactEntry> {
        self.find_contact(uri)
    }

    /// Merge lower-priority shared iMessage nickname data (from `com.apple.messages.nicknames`)
    /// into the contact directory without overwriting existing user or CardDAV display names or avatars.
    ///
    /// Returns `true` if any contact entry was created or updated.
    pub fn merge_nickname_fallback(
        &mut self,
        uri: &str,
        display_name: Option<&str>,
        avatar_path: Option<PathBuf>,
    ) -> bool {
        let norm = normalize_handle(uri);
        if norm.is_empty() {
            return false;
        }
        let clean_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let valid_avatar = avatar_path.filter(|p| p.exists());
        if clean_name.is_none() && valid_avatar.is_none() {
            return false;
        }

        if let Some(existing_key) = self.find_contact(&norm).map(|e| e.uri.clone()) {
            if let Some(entry) = self.entries.get_mut(&existing_key) {
                let mut changed = false;
                let existing_is_placeholder = entry.display_name.trim().is_empty()
                    || entry.display_name.eq_ignore_ascii_case(&entry.uri)
                    || entry.display_name == format_handle_display(&entry.uri);
                if existing_is_placeholder {
                    if let Some(name) = clean_name {
                        entry.display_name = name;
                        changed = true;
                    }
                }
                let has_live_avatar = entry.avatar_path.as_deref().is_some_and(Path::exists);
                if !has_live_avatar {
                    if let Some(path) = valid_avatar {
                        entry.avatar_path = Some(path);
                        changed = true;
                    }
                }
                return changed;
            }
        }

        let final_name = clean_name.unwrap_or_else(|| format_handle_display(&norm));
        let entry = ContactEntry {
            uri: norm.clone(),
            display_name: final_name,
            nickname: None,
            avatar_path: valid_avatar,
            color_seed: color_seed_for_uri(&norm),
        };
        self.upsert(entry).is_some()
    }

    /// Merge entries from another [`ContactsStore`] (e.g. background CardDAV sync) into `self`,
    /// preserving any existing user-provided avatar or nickname if the incoming entry lacks one.
    pub fn merge_synced_entries(&mut self, incoming: HashMap<String, ContactEntry>) -> usize {
        let mut merged = 0usize;
        for (k, mut entry) in incoming {
            let norm = normalize_handle(if entry.uri.trim().is_empty() {
                &k
            } else {
                &entry.uri
            });
            if norm.is_empty() {
                continue;
            }
            entry.uri = norm.clone();
            if let Some(existing) = self.entries.get(&norm) {
                if entry.nickname.is_none() {
                    entry.nickname = existing.nickname.clone();
                }
                if entry.avatar_path.is_none() {
                    entry.avatar_path = existing.avatar_path.clone();
                }
                if entry.display_name.trim().is_empty() {
                    entry.display_name = existing.display_name.clone();
                }
            }
            if self.upsert(entry).is_some() {
                merged += 1;
            }
        }
        merged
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
        self.entries.insert(key.clone(), entry.clone());
        self.index_key(&key);
        Some(entry)
    }

    /// Remove a contact by raw or normalized URI. Returns `true` if an entry was removed.
    pub fn delete(&mut self, uri: &str) -> bool {
        let removed_exact = if self.entries.remove(uri).is_some() {
            self.unindex_key(uri);
            true
        } else {
            false
        };
        let norm = normalize_handle(uri);
        let removed_norm = if self.entries.remove(&norm).is_some() {
            self.unindex_key(&norm);
            true
        } else {
            false
        };
        removed_exact || removed_norm
    }

    /// Resolve a user-friendly display name for `uri`, falling back to clean phone/email formatting.
    pub fn display_name_for(&self, uri: &str) -> String {
        if let Some(entry) = self.find_contact(uri) {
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
        self.import_vcard_with_photo_fetcher(content, |_| None)
    }

    /// Parse a vCard (`.vcf`) document and upsert all discovered phone & email handles,
    /// supporting both inline base64 `PHOTO` values and remote `PHOTO;VALUE=uri:...` URLs
    /// (such as Apple's `https://gateway.icloud.com/contacts/...` CardDAV photos).
    ///
    /// Remote photos are cached by `X-IMAGEHASH` (or URI hash) under
    /// `$state_dir/avatars/avatar_<hash>.<ext>` (`0600`), converted from HEIC to PNG when
    /// needed, and never re-downloaded if a cached file already exists on disk.
    pub fn import_vcard_with_photo_fetcher<F>(
        &mut self,
        vcf_text: &str,
        mut fetch_photo_uri: F,
    ) -> usize
    where
        F: FnMut(&str) -> Option<Vec<u8>>,
    {
        let unfolded = unfold_vcard_lines(vcf_text);
        let mut imported = 0usize;
        let mut in_card = false;
        let mut fn_name: Option<String> = None;
        let mut n_name: Option<String> = None;
        let mut nickname: Option<String> = None;
        let mut photo_bytes: Option<(Vec<u8>, &'static str)> = None;
        let mut photo_uri: Option<String> = None;
        let mut image_hash: Option<String> = None;
        let mut handles: Vec<String> = Vec::new();

        let flush_card = |store: &mut ContactsStore,
                          fn_name: &mut Option<String>,
                          n_name: &mut Option<String>,
                          nickname: &mut Option<String>,
                          photo_bytes: &mut Option<(Vec<u8>, &'static str)>,
                          photo_uri: &mut Option<String>,
                          image_hash: &mut Option<String>,
                          handles: &mut Vec<String>,
                          fetch_photo_uri: &mut F|
         -> usize {
            let display = fn_name
                .take()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| n_name.take().filter(|s| !s.trim().is_empty()));
            let nick = nickname.take().filter(|s| !s.trim().is_empty());
            let inline_photo = photo_bytes.take();
            let remote_uri = photo_uri.take();
            let img_hash = image_hash.take();

            let collected_handles: Vec<String> = handles
                .drain(..)
                .map(|h| normalize_handle(&h))
                .filter(|h| !h.is_empty())
                .collect();
            if collected_handles.is_empty() {
                return 0;
            }

            // Resolve a single shared avatar path for all handles on this card.
            let card_avatar: Option<PathBuf> = if let Some((bytes, ext)) = inline_photo {
                let cache_key = img_hash
                    .as_deref()
                    .unwrap_or_else(|| collected_handles[0].as_str());
                store.save_avatar_for_key(cache_key, &bytes, ext).ok()
            } else if let Some(uri) = remote_uri {
                let cache_key = img_hash.as_deref().unwrap_or(uri.as_str());
                if let Some(cached) = store.find_cached_avatar_for_key(cache_key) {
                    Some(cached)
                } else if let Some(bytes) = fetch_photo_uri(&uri) {
                    if (16..=imsg::carddav::MAX_CONTACT_PHOTO_BYTES).contains(&bytes.len()) {
                        let ext = detect_image_ext(&bytes, "jpg");
                        store.save_avatar_for_key(cache_key, &bytes, ext).ok()
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut count = 0usize;
            for norm in collected_handles {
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
                    avatar_path: card_avatar
                        .clone()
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
                photo_uri = None;
                image_hash = None;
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
                        &mut photo_uri,
                        &mut image_hash,
                        &mut handles,
                        &mut fetch_photo_uri,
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
                "X-IMAGEHASH" => {
                    let v = raw_val.trim();
                    if !v.is_empty() {
                        image_hash = Some(v.to_owned());
                    }
                }
                "PHOTO" => {
                    if photo_bytes.is_none() {
                        if let Some(parsed_photo) = decode_vcard_photo(&params, raw_val) {
                            photo_bytes = Some(parsed_photo);
                        } else if photo_uri.is_none() {
                            if let Some(uri) = parse_vcard_photo_uri(&params, raw_val) {
                                photo_uri = Some(uri);
                            }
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

    fn find_cached_avatar_for_key(&self, cache_key: &str) -> Option<PathBuf> {
        let avatars_dir = self.state_dir.join("avatars");
        let h = fnv1a_64_lower(cache_key);
        for ext in ["png", "jpg", "webp", "gif"] {
            let p = avatars_dir.join(format!("avatar_{h:016x}.{ext}"));
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    fn save_avatar_for_key(&self, cache_key: &str, bytes: &[u8], ext: &str) -> io::Result<PathBuf> {
        let avatars_dir = self.state_dir.join("avatars");
        ensure_dir_0700(&avatars_dir)?;
        let h = fnv1a_64_lower(cache_key);
        let path = avatars_dir.join(format!("avatar_{h:016x}.{ext}"));
        write_atomic_0600(&path, bytes)?;
        Ok(maybe_convert_heic_to_png(&path, None, bytes))
    }

    /// Save a shared iMessage nickname avatar under `$state_dir/avatars/nick_<hash>.<ext>` (`0600`),
    /// converting HEIC -> PNG when needed.
    pub fn save_nickname_avatar_bytes(&self, key: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let avatars_dir = self.state_dir.join("avatars");
        ensure_dir_0700(&avatars_dir)?;
        let h = fnv1a_64_lower(key);
        let ext = detect_image_ext(bytes, "jpg");
        let path = avatars_dir.join(format!("nick_{h:016x}.{ext}"));
        write_atomic_0600(&path, bytes)?;
        Ok(maybe_convert_heic_to_png(&path, None, bytes))
    }
}

fn fnv1a_64_lower(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Detect image file extension from magic bytes, falling back to `hint_ext`.
pub(crate) fn detect_image_ext(bytes: &[u8], hint_ext: &'static str) -> &'static str {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "png"
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpg"
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        "webp"
    } else if bytes.starts_with(b"GIF8") {
        "gif"
    } else if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(&bytes[8..12], b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1")
    {
        "heic"
    } else {
        hint_ext
    }
}

/// Convert Apple HEIC/HEIF photos into PNG (`0600`) using `heif-dec` or `ffmpeg` so inline
/// image and avatar textures decode natively.
pub(crate) fn maybe_convert_heic_to_png(
    saved: &Path,
    mime_opt: Option<&str>,
    bytes: &[u8],
) -> PathBuf {
    let is_heic_ext = saved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("heic") || e.eq_ignore_ascii_case("heif"));
    let is_heic_mime = mime_opt.is_some_and(|m| {
        let lower = m.to_ascii_lowercase();
        lower.contains("heic") || lower.contains("heif")
    });
    let resolved_heic = imsg::mmcs::resolve_media_type(
        Some(bytes),
        saved.file_name().and_then(|n| n.to_str()),
        mime_opt,
        None,
    )
    .is_some_and(|info| info.mime_type == "image/heic");
    if !(is_heic_ext || is_heic_mime || resolved_heic) {
        return saved.to_path_buf();
    }
    let png_path = saved.with_extension("png");
    if png_path.metadata().is_ok_and(|m| m.len() > 0) {
        return png_path;
    }
    let (_, uuid) = imsg::messages::random_uuid();
    let stem = saved
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("conv");
    let tmp_png = saved.with_file_name(format!(
        ".{stem}.tmp-{}-{}.png",
        std::process::id(),
        &uuid[..8]
    ));

    let try_heif = || -> bool {
        let mut cmd = std::process::Command::new("heif-dec");
        cmd.arg(saved).arg(&tmp_png);
        run_command_with_timeout(&mut cmd, HEIC_CONVERT_TIMEOUT)
            .is_ok_and(|s| s.success() && tmp_png.metadata().is_ok_and(|m| m.len() > 0))
    };
    let try_ffmpeg = || -> bool {
        let _ = std::fs::remove_file(&tmp_png);
        let mut cmd = std::process::Command::new("ffmpeg");
        cmd.args(["-y", "-loglevel", "error", "-i"])
            .arg(saved)
            .args(["-frames:v", "1"])
            .arg(&tmp_png);
        run_command_with_timeout(&mut cmd, HEIC_CONVERT_TIMEOUT)
            .is_ok_and(|s| s.success() && tmp_png.metadata().is_ok_and(|m| m.len() > 0))
    };

    if try_heif() || try_ffmpeg() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&tmp_png, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp_png, &png_path).is_ok() {
            sync_parent_dir(&png_path);
            return png_path;
        }
    }
    let _ = std::fs::remove_file(&tmp_png);
    saved.to_path_buf()
}

fn parse_vcard_photo_uri(_params: &[&str], raw_val: &str) -> Option<String> {
    let unescaped = unescape_vcard_value(raw_val)
        .replace("\\:", ":")
        .trim()
        .to_owned();
    if unescaped.starts_with("https://") {
        return Some(unescaped);
    }
    None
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
    let ext = detect_image_ext(&bytes, hint_ext);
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
    } else if digits.starts_with("00") && digits.len() > 4 {
        format!("+{}", &digits[2..])
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let (_, id) = imsg::messages::random_uuid();
        let dir = std::env::temp_dir().join(format!("enclave-msg-contacts-{name}-{}", &id[..8]));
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

    #[test]
    fn carddav_photo_uri_fetch_caching_00_tel_and_sync_token() {
        let dir = temp_dir("carddav-photo");
        let mut store = ContactsStore::empty(&dir);
        // Minimal valid 20-byte PNG-prefixed bytes (>= 16 bytes)
        let fake_png: Vec<u8> = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
            0, 0, 0, 1,
        ];
        let vcf = concat!(
            "BEGIN:VCARD\r\n",
            "VERSION:3.0\r\n",
            "FN:Lukas Weber\r\n",
            "TEL;TYPE=CELL:0049 151 23456789\r\n",
            "EMAIL:Lukas@Example.DE\r\n",
            "X-IMAGEHASH:abc123hash==\r\n",
            "PHOTO;TYPE=JPEG;VALUE=uri:https://gateway.icloud.com/contacts/123/ck/card/1?a=1&b=2\r\n",
            "END:VCARD\r\n"
        );

        let mut fetched_urls: Vec<String> = Vec::new();
        let imported = store.import_vcard_with_photo_fetcher(vcf, |url| {
            fetched_urls.push(url.to_owned());
            Some(fake_png.clone())
        });
        assert_eq!(imported, 2);
        assert_eq!(fetched_urls.len(), 1);
        assert_eq!(
            fetched_urls[0],
            "https://gateway.icloud.com/contacts/123/ck/card/1?a=1&b=2"
        );

        let tel_entry = store.find_contact("tel:+4915123456789").expect("0049 normalized to +49");
        assert_eq!(tel_entry.display_name, "Lukas Weber");
        let avatar = tel_entry.avatar_path.as_ref().expect("avatar saved");
        assert!(avatar.exists());
        assert!(avatar.to_string_lossy().ends_with(".png"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(avatar).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Re-importing same card must skip re-downloading because cached avatar file exists!
        let mut second_fetches = 0usize;
        store.import_vcard_with_photo_fetcher(vcf, |_| {
            second_fetches += 1;
            Some(fake_png.clone())
        });
        assert_eq!(second_fetches, 0, "cached avatar must not be re-downloaded");

        // Sync token round-trip with 0600 permissions
        assert_eq!(store.load_carddav_sync_token(), None);
        store
            .save_carddav_sync_token(Some("FT=-@RU=test-token"))
            .unwrap();
        assert_eq!(
            store.load_carddav_sync_token().as_deref(),
            Some("FT=-@RU=test-token")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(CARDDAV_SYNC_TOKEN_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phone_suffix_matching_and_nickname_fallback_priority() {
        let dir = temp_dir("suffix-nick");
        let mut store = ContactsStore::empty(&dir);
        store.upsert(ContactEntry {
            uri: "tel:+4915123456789".to_owned(),
            display_name: "Hannah Klein".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 2,
        });

        // National format matches unambiguous last-10-digit suffix
        let found = store.find_contact("015123456789").expect("suffix match");
        assert_eq!(found.display_name, "Hannah Klein");
        assert_eq!(store.display_name_for("tel:15123456789"), "Hannah Klein");

        // Nickname fallback must NOT overwrite CardDAV display_name, but CAN fill missing avatar
        let nick_avatar = store
            .save_nickname_avatar_bytes("nick-1", &[
                0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
            ])
            .unwrap();
        assert!(store.merge_nickname_fallback(
            "tel:+4915123456789",
            Some("Different Nick"),
            Some(nick_avatar.clone()),
        ));
        let after = store.find_contact("tel:+4915123456789").unwrap();
        assert_eq!(after.display_name, "Hannah Klein");
        assert_eq!(after.avatar_path.as_ref(), Some(&nick_avatar));

        // Ambiguous suffix (two different country codes sharing last 10 digits) returns None
        store.upsert(ContactEntry {
            uri: "tel:+4415123456789".to_owned(),
            display_name: "Other Person".to_owned(),
            nickname: None,
            avatar_path: None,
            color_seed: 3,
        });
        assert!(store.find_contact("tel:+115123456789").is_none());

        // Deleting one colliding contact restores unambiguous O(1) suffix lookup!
        assert!(store.delete("tel:+4415123456789"));
        assert_eq!(
            store
                .find_contact("tel:+115123456789")
                .map(|c| c.display_name.as_str()),
            Some("Hannah Klein")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn contacts_store_malformed_json_errors_cleanly_and_index_matches_linear_scan() {
        let dir = temp_dir("malformed-index");
        ensure_dir_0700(&dir).unwrap();
        std::fs::write(dir.join(CONTACTS_FILENAME), b"{broken json").unwrap();
        assert!(ContactsStore::load(&dir).is_err());

        // Stress insert/update/delete parity on 200 contacts.
        let mut store = ContactsStore::empty(&dir);
        for i in 0..200usize {
            store.upsert(ContactEntry {
                uri: format!("tel:+1415555{:04}", i),
                display_name: format!("User {i}"),
                nickname: None,
                avatar_path: None,
                color_seed: (i % 7) as u8,
            });
        }
        // Delete even entries, re-insert half, verify O(1) lookups match exact state.
        for i in (0..200usize).step_by(2) {
            assert!(store.delete(&format!("tel:+1415555{:04}", i)));
        }
        for i in (0..100usize).step_by(2) {
            store.upsert(ContactEntry {
                uri: format!("tel:+1415555{:04}", i),
                display_name: format!("Updated {i}"),
                nickname: None,
                avatar_path: None,
                color_seed: 1,
            });
        }
        for i in 0..200usize {
            let query = format!("(415) 555-{i:04}");
            let expected = if i % 2 == 1 {
                Some(format!("User {i}"))
            } else if i < 100 {
                Some(format!("Updated {i}"))
            } else {
                None
            };
            assert_eq!(
                store.find_contact(&query).map(|c| c.display_name.clone()),
                expected,
                "mismatch for index {i}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
