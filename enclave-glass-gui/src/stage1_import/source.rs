//! Read-only access to the Stage 1 files and the parts of their JSON the import needs.
//!
//! `store.json` also holds credentials and ratchet state. Those keys are never decoded: only the
//! `conversations` and `messages` values are looked at, and attachment keys and download URLs in
//! them are left out of the structs below.

use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::marker::PhantomData;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize as DeriveDeserialize;
use serde_json::value::RawValue;

/// Upper bound for one Stage 1 file.
pub const MAX_STAGE1_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Longest message text kept, in bytes; longer texts are cut at a character boundary.
pub const MAX_TEXT_BYTES: usize = 100_000;

/// Identity of a file's content: size, modification time and inode.
fn stamp_of(meta: &fs::Metadata) -> String {
    format!("{}:{}.{}:{}", meta.size(), meta.mtime(), meta.mtime_nsec(), meta.ino())
}

/// Stamp of a file that may not exist (`-`).
pub fn stage1_stamp(path: &Path) -> String {
    fs::metadata(path).map_or_else(|_| "-".to_owned(), |m| stamp_of(&m))
}

/// Read a Stage 1 file without ever writing to it. `Ok(None)` when it does not exist.
///
/// Stage 1 replaces its files by rename, so an open file is normally a consistent copy. If one
/// changes in place while being read, the read is repeated.
pub fn read_stage1_file(path: &Path) -> Result<Option<(Vec<u8>, String)>, String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let my_uid = fs::metadata("/proc/self").map_err(|e| format!("cannot determine own uid: {e}"))?.uid();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        match fs::metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{name}: {e}")),
            Ok(m) if !m.is_file() => return Err(format!("{name} is not a regular file")),
            Ok(_) => {}
        }
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{name}: {e}")),
        };
        let before = file.metadata().map_err(|e| format!("{name}: {e}"))?;
        if !before.is_file() || before.uid() != my_uid {
            return Err(format!("{name} is not a regular file owned by this user"));
        }
        if before.size() > MAX_STAGE1_FILE_BYTES {
            return Err(format!("{name} is larger than {} MiB", MAX_STAGE1_FILE_BYTES >> 20));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(before.size()).unwrap_or(0) + 1);
        file.by_ref()
            .take(MAX_STAGE1_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{name}: {e}"))?;
        let after = file.metadata().map_err(|e| format!("{name}: {e}"))?;
        if stamp_of(&before) == stamp_of(&after) && bytes.len() as u64 == before.size() {
            return Ok(Some((bytes, stamp_of(&before))));
        }
    }
    Err(format!("{name} kept changing while it was read"))
}

/// JSON object kept as ordered pairs; `null` and a missing value give an empty map.
pub struct Pairs<V>(pub Vec<(String, V)>);

impl<V> Default for Pairs<V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Pairs<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct PairsVisitor<V>(PhantomData<V>);
        impl<'de, V: Deserialize<'de>> Visitor<'de> for PairsVisitor<V> {
            type Value = Pairs<V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_unit<E>(self) -> Result<Pairs<V>, E> {
                Ok(Pairs(Vec::new()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs<V>, A::Error> {
                let mut out = Vec::new();
                while let Some(pair) = map.next_entry()? {
                    out.push(pair);
                }
                Ok(Pairs(out))
            }
        }
        d.deserialize_any(PairsVisitor(PhantomData))
    }
}

/// The two `store.json` maps, with every entry still undecoded so that one damaged entry cannot
/// hide the rest.
#[derive(Default)]
pub struct StoreFile<'a> {
    pub conversations: Vec<(String, &'a RawValue)>,
    pub messages: Vec<(String, &'a RawValue)>,
}

impl<'de: 'a, 'a> Deserialize<'de> for StoreFile<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct StoreVisitor<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for StoreVisitor<'a> {
            type Value = StoreFile<'a>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Stage 1 store object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StoreFile<'a>, A::Error> {
                let mut out = StoreFile::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "conversations" => out.conversations = map.next_value::<Pairs<&'de RawValue>>()?.0,
                        "messages" => out.messages = map.next_value::<Pairs<&'de RawValue>>()?.0,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(StoreVisitor(PhantomData))
    }
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct StoredConversation {
    pub display_name: Option<String>,
    pub participants: Vec<String>,
    pub group_version: Option<u64>,
    pub last_message_ns: Option<u64>,
    pub unread_count: u64,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct StoredAttachment {
    pub filename: Option<String>,
    pub mime_type: Option<String>,
    pub uti: Option<String>,
    pub size: Option<u64>,
    /// Where Stage 1 saved the file. Only the file name is used.
    pub local_path: Option<String>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct StoredReaction {
    pub sender: Option<String>,
    pub reaction_label: String,
    pub part_index: u64,
    pub removed: bool,
    pub timestamp_ns: Option<u64>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct StoredEdit {
    pub text: String,
    pub timestamp_ns: Option<u64>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct StoredMessage {
    pub chat_id: String,
    pub sender: String,
    pub text: Option<String>,
    pub subject: Option<String>,
    pub timestamp_ns: Option<u64>,
    pub is_from_me: bool,
    pub verified: Option<bool>,
    pub reply_to_guid: Option<String>,
    pub is_audio_message: bool,
    pub attachments: Vec<StoredAttachment>,
    pub reactions: Vec<StoredReaction>,
    pub edits: Vec<StoredEdit>,
    pub unsent: bool,
    pub delivered_by: Vec<IgnoredAny>,
    pub read_by: Vec<IgnoredAny>,
    pub played_by: Vec<IgnoredAny>,
    pub balloon_bundle_id: Option<String>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct ContactRecord {
    pub uri: String,
    pub display_name: String,
    pub nickname: Option<String>,
    /// Reduced to a bare file name in the avatar folder before use.
    pub avatar_path: Option<String>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct Draft {
    pub text: String,
    pub subject: Option<String>,
    /// Set while an existing message is being edited: that text is not a new draft.
    pub editing_guid: Option<String>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct UiState {
    pub pinned_chat_ids: Vec<String>,
    pub muted_chat_ids: Vec<String>,
    pub drafts: Pairs<Draft>,
}

#[derive(DeriveDeserialize, Default)]
#[serde(default)]
pub struct Config {
    pub apple_id_email: Option<String>,
    pub default_handle: Option<String>,
    pub confirmed_handles: Vec<String>,
}

/// Chat alias -> canonical chat id, from the current or the older flat file format.
pub fn parse_aliases(bytes: &[u8]) -> Result<Vec<(String, String)>, serde_json::Error> {
    #[derive(DeriveDeserialize)]
    struct Current {
        aliases: Pairs<String>,
    }
    match serde_json::from_slice::<Current>(bytes) {
        Ok(c) => Ok(c.aliases.0),
        Err(_) => serde_json::from_slice::<Pairs<String>>(bytes).map(|p| p.0),
    }
}

/// Stage 1 timestamps are Unix nanoseconds, or Cocoa-epoch values from older syncs. Returns Unix
/// nanoseconds that fit SQLite's signed integers.
pub fn unix_ns(raw: u64) -> i64 {
    const COCOA_OFFSET_S: u64 = 978_307_200;
    const NS: u64 = 1_000_000_000;
    let ns = match raw {
        0 => 0,
        1..=1_199_999_999 => (raw + COCOA_OFFSET_S).saturating_mul(NS),
        1_200_000_000..=9_999_999_999 => raw.saturating_mul(NS),
        10_000_000_000..=9_999_999_999_999 => raw.saturating_mul(1_000_000),
        10_000_000_000_000..=1_499_999_999_999_999_999 => raw + COCOA_OFFSET_S * NS,
        _ => raw,
    };
    i64::try_from(ns).unwrap_or(i64::MAX)
}

/// Drop the part prefix from a reply target (`p:0/GUID`, `bp:GUID`, `r:0:0:39:GUID`).
pub fn core_guid(raw: &str) -> &str {
    let trimmed = raw.trim();
    let prefixed = ["p:", "bp:", "r:"].iter().any(|p| trimmed.starts_with(p));
    match trimmed.rsplit_once([':', '/']) {
        Some((_, tail))
            if !tail.is_empty() && !tail.contains(char::is_whitespace) && (prefixed || tail.len() >= 16) =>
        {
            tail
        }
        _ => trimmed,
    }
}

/// Message text without NULs and attachment placeholders, cut to [`MAX_TEXT_BYTES`].
pub fn clean_text(raw: &str) -> String {
    let has_placeholder = raw.contains('\u{FFFC}');
    let mut out: String = raw.chars().filter(|c| *c != '\0' && *c != '\u{FFFC}').collect();
    if has_placeholder {
        out = out.trim().to_owned();
    }
    truncate_utf8(&mut out, MAX_TEXT_BYTES);
    out
}

/// One-line label: control characters become spaces, at most 300 bytes.
pub fn clean_line(raw: &str) -> String {
    let spaced: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut out = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8(&mut out, 300);
    out
}

pub fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// A tapback in the store's terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tapback {
    pub key: String,
    pub amt: i64,
    pub emoji: String,
}

/// Decode a Stage 1 reaction label (`Heart`, `Emoji("🔥")`, `emoji:🔥`, …).
pub fn parse_reaction(label: &str) -> Option<Tapback> {
    let label = label.trim();
    let classic = |name: &str, amt: i64| {
        Some(Tapback { key: format!("classic:{name}"), amt, emoji: String::new() })
    };
    match label.to_ascii_lowercase().as_str() {
        "heart" | "love" => return classic("heart", 2000),
        "like" => return classic("like", 2001),
        "dislike" => return classic("dislike", 2002),
        "laugh" => return classic("laugh", 2003),
        "emphasize" | "emphasis" => return classic("emphasize", 2004),
        "question" => return classic("question", 2005),
        "sticker" => {
            return Some(Tapback { key: "sticker:stage1".to_owned(), amt: 2007, emoji: String::new() })
        }
        "emoji" => return emoji_tapback("✨"),
        _ => {}
    }
    let head = label.get(..6)?;
    let rest = &label[6..];
    if head.eq_ignore_ascii_case("emoji:") {
        return emoji_tapback(rest);
    }
    if !head.eq_ignore_ascii_case("emoji(") {
        return None;
    }
    let inner = rest.strip_suffix(')')?;
    let quoted = inner.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(inner);
    emoji_tapback(&unescape_debug(quoted))
}

fn emoji_tapback(raw: &str) -> Option<Tapback> {
    let emoji = clean_line(raw);
    (!emoji.is_empty() && emoji.len() <= 64)
        .then(|| Tapback { key: format!("emoji:{emoji}"), amt: 2006, emoji })
}

/// Undo Rust's `{:?}` string escapes (`\u{200d}` in joined emoji).
fn unescape_debug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('\\') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos + 1..];
        let unicode = rest
            .strip_prefix("u{")
            .and_then(|r| r.split_once('}'))
            .and_then(|(hex, tail)| Some((char::from_u32(u32::from_str_radix(hex, 16).ok()?)?, tail)));
        if let Some((c, tail)) = unicode {
            out.push(c);
            rest = tail;
        } else if let Some(c) = rest.chars().next() {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_from_every_epoch_become_unix_ns() {
        let want = 1_766_000_000_000_000_000_i64;
        assert_eq!(unix_ns(1_766_000_000_000_000_000), want);
        assert_eq!(unix_ns(1_766_000_000), want);
        assert_eq!(unix_ns(1_766_000_000_000), want);
        assert_eq!(unix_ns(1_766_000_000 - 978_307_200), want);
        assert_eq!(unix_ns((1_766_000_000 - 978_307_200) * 1_000_000_000), want);
        assert_eq!(unix_ns(0), 0);
        assert_eq!(unix_ns(u64::MAX), i64::MAX);
    }

    #[test]
    fn reaction_labels_and_reply_targets_decode() {
        assert_eq!(parse_reaction("Heart").map(|t| t.amt), Some(2000));
        assert_eq!(parse_reaction("Emoji(\"🔥\")").map(|t| t.emoji), Some("🔥".to_owned()));
        assert_eq!(
            parse_reaction("Emoji(\"👩\\u{200d}🚀\")").map(|t| t.emoji),
            Some("👩\u{200d}🚀".to_owned())
        );
        assert_eq!(parse_reaction("emoji:🎉").map(|t| t.key), Some("emoji:🎉".to_owned()));
        assert_eq!(parse_reaction("ééé"), None);
        assert_eq!(parse_reaction(""), None);
        let guid = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";
        for raw in [format!("p:0/{guid}"), format!("bp:{guid}"), format!("r:0:0:39:{guid}"), guid.to_owned()] {
            assert_eq!(core_guid(&raw), guid);
        }
    }

    #[test]
    fn text_is_cleaned_and_capped() {
        assert_eq!(clean_text("\u{FFFC} hi\0 "), "hi");
        assert_eq!(clean_text("  keep spacing\n"), "  keep spacing\n");
        assert_eq!(clean_line("a\n\tb "), "a b");
        let long = "é".repeat(MAX_TEXT_BYTES);
        assert_eq!(clean_text(&long).len(), MAX_TEXT_BYTES);
    }

    #[test]
    fn aliases_accept_both_file_formats() -> Result<(), serde_json::Error> {
        let want = vec![("a".to_owned(), "b".to_owned())];
        assert_eq!(parse_aliases(br#"{"version":1,"backfill_complete":true,"aliases":{"a":"b"}}"#)?, want);
        assert_eq!(parse_aliases(br#"{"a":"b"}"#)?, want);
        Ok(())
    }
}
