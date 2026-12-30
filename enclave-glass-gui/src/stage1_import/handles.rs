//! Handle (`mailto:` / `tel:`) normalisation, contact lookup and "is this me" checks, following
//! the same rules as Stage 1 so imported titles and names match what it showed.

use std::collections::{BTreeMap, HashMap};

use super::source::ContactRecord;

/// Turn a typed email address or phone number into an IDS URI.
pub fn normalize_handle(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("mailto:") || trimmed.starts_with("tel:") {
        return trimmed.to_owned();
    }
    if trimmed.contains('@') {
        return format!("mailto:{}", trimmed.to_ascii_lowercase());
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    // Chat ids such as `chat123` are not phone numbers.
    if digits.is_empty() || trimmed.contains(char::is_alphabetic) {
        return trimmed.to_owned();
    }
    if !trimmed.starts_with('+') && digits.len() == 10 {
        return format!("tel:+1{digits}");
    }
    format!("tel:+{digits}")
}

/// Lowercase key used for every handle comparison and for the `contact_names` table.
pub fn handle_key(raw: &str) -> String {
    normalize_handle(raw).to_lowercase()
}

/// Last 9-10 digits of a phone handle; `None` for emails, chat ids and short codes.
fn phone_suffix(handle: &str) -> Option<String> {
    let trimmed = handle.trim();
    let is_phone = trimmed.starts_with("tel:")
        || trimmed.chars().all(|c| c.is_ascii_digit() || "+ -().".contains(c));
    if !is_phone {
        return None;
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= 9).then(|| digits[digits.len().saturating_sub(10)..].to_owned())
}

/// Readable label for a handle without a contact name.
pub fn pretty_handle(handle: &str) -> String {
    let trimmed = handle.trim();
    if trimmed.starts_with("mailto:") || trimmed.contains('@') {
        return trimmed.strip_prefix("mailto:").unwrap_or(trimmed).to_lowercase();
    }
    let looks_like_phone = trimmed.starts_with("tel:")
        || (!trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit() || "+ -().".contains(c)));
    if looks_like_phone {
        return pretty_phone(trimmed.strip_prefix("tel:").unwrap_or(trimmed));
    }
    trimmed.to_owned()
}

fn pretty_phone(raw: &str) -> String {
    let has_plus = raw.starts_with('+');
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return raw.to_owned();
    }
    let national = match digits.len() {
        11 if digits.starts_with('1') => Some(&digits[1..]),
        10 if !has_plus => Some(&digits[..]),
        _ => None,
    };
    if let Some(n) = national {
        return format!("+1 ({}) {}-{}", &n[..3], &n[3..6], &n[6..]);
    }
    if !has_plus {
        return digits;
    }
    if digits.len() < 8 {
        return format!("+{digits}");
    }
    let cc_len = if digits.starts_with('7') {
        1
    } else if TWO_DIGIT_COUNTRY_CODES.contains(&&digits[..2]) {
        2
    } else {
        3
    };
    format!("+{} {}", &digits[..cc_len], group_digits(&digits[cc_len..]))
}

const TWO_DIGIT_COUNTRY_CODES: [&str; 43] = [
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47", "48",
    "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65", "66", "81",
    "82", "84", "86", "90", "91", "92", "93", "94", "95",
];

fn group_digits(digits: &str) -> String {
    match digits.len() {
        0..=4 => digits.to_owned(),
        5..=7 => format!("{} {}", &digits[..3], &digits[3..]),
        8 => format!("{} {}", &digits[..4], &digits[4..]),
        9 | 10 => format!("{} {} {}", &digits[..3], &digits[3..6], &digits[6..]),
        _ => {
            let chars: Vec<char> = digits.chars().collect();
            chars.chunks(3).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
        }
    }
}

/// Contact names by handle, with a fallback on an unambiguous phone suffix.
#[derive(Default)]
pub struct ContactBook {
    by_key: BTreeMap<String, String>,
    /// Phone suffix -> name; `None` when two different handles share the suffix.
    by_suffix: HashMap<String, Option<String>>,
    /// Picture file names, with the same fallback.
    avatars: HashMap<String, String>,
    avatar_by_suffix: HashMap<String, Option<String>>,
}

impl ContactBook {
    pub fn new(records: Vec<(String, ContactRecord)>) -> Self {
        let mut book = Self::default();
        for (key, rec) in records {
            let uri = if rec.uri.trim().is_empty() { key } else { rec.uri };
            let handle = handle_key(&uri);
            if let (Some(file), false) = (rec.avatar_path, handle.is_empty()) {
                if let Some(suffix) = phone_suffix(&handle) {
                    book.avatar_by_suffix.entry(suffix).and_modify(|e| *e = None).or_insert_with(|| Some(file.clone()));
                }
                book.avatars.insert(handle.clone(), file);
            }
            let nickname = rec.nickname.unwrap_or_default();
            let name = [nickname.trim(), rec.display_name.trim()]
                .into_iter()
                .find(|n| !n.is_empty())
                .map(super::source::clean_line)
                .unwrap_or_default();
            // Stage 1 also stores handles it only knows by address: those are not names.
            if handle.is_empty() || name.is_empty() || handle_key(&name) == handle || name == pretty_handle(&uri) {
                continue;
            }
            if let Some(suffix) = phone_suffix(&handle) {
                book.by_suffix
                    .entry(suffix)
                    .and_modify(|e| *e = None)
                    .or_insert_with(|| Some(name.clone()));
            }
            book.by_key.insert(handle, name);
        }
        book
    }

    pub fn name_of(&self, handle: &str) -> Option<&str> {
        let key = handle_key(handle);
        if let Some(name) = self.by_key.get(&key) {
            return Some(name);
        }
        let suffix = phone_suffix(&key)?;
        self.by_suffix.get(&suffix)?.as_deref()
    }

    /// Picture file of a contact, matched like the names.
    pub fn avatar_of(&self, handle: &str) -> Option<&str> {
        let key = handle_key(handle);
        if let Some(file) = self.avatars.get(&key) {
            return Some(file);
        }
        self.avatar_by_suffix.get(&phone_suffix(&key)?)?.as_deref()
    }

    /// Contact name, or a readable form of the handle.
    pub fn label(&self, handle: &str) -> String {
        self.name_of(handle).map_or_else(|| pretty_handle(handle), str::to_owned)
    }

    pub fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.by_key.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// The user's own handles.
#[derive(Default)]
pub struct SelfHandles {
    primary: String,
    keys: Vec<String>,
    suffixes: Vec<String>,
}

impl SelfHandles {
    /// The first handle is the primary one.
    pub fn new<I: IntoIterator<Item = String>>(handles: I) -> Self {
        let mut out = Self::default();
        for raw in handles {
            let key = handle_key(&raw);
            if key.is_empty() || key.chars().any(char::is_control) || out.keys.contains(&key) {
                continue;
            }
            if out.primary.is_empty() {
                out.primary = normalize_handle(&raw);
            }
            out.suffixes.extend(phone_suffix(&key));
            out.keys.push(key);
        }
        out
    }

    pub fn primary(&self) -> Option<&str> {
        (!self.primary.is_empty()).then_some(self.primary.as_str())
    }

    pub fn contains(&self, handle: &str) -> bool {
        let key = handle_key(handle);
        !key.is_empty()
            && (self.keys.contains(&key) || phone_suffix(&key).is_some_and(|s| self.suffixes.contains(&s)))
    }

    pub fn keys(&self) -> &[String] {
        &self.keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(uri: &str, name: &str) -> (String, ContactRecord) {
        (
            uri.to_owned(),
            ContactRecord { uri: uri.to_owned(), display_name: name.to_owned(), nickname: None, avatar_path: None },
        )
    }

    #[test]
    fn handles_normalise_and_format_like_stage1() {
        assert_eq!(normalize_handle(" Ana@Example.com "), "mailto:ana@example.com");
        assert_eq!(normalize_handle("(555) 010-0123"), "tel:+15550100123");
        assert_eq!(normalize_handle("+351 910 000 001"), "tel:+351910000001");
        assert_eq!(normalize_handle("chat123"), "chat123");
        assert_eq!(pretty_handle("tel:+15550100123"), "+1 (555) 010-0123");
        assert_eq!(pretty_handle("tel:+351910000001"), "+351 910 000 001");
        assert_eq!(pretty_handle("tel:+447700900123"), "+44 770 090 0123");
        assert_eq!(pretty_handle("mailto:Ana@Example.com"), "ana@example.com");
        assert_eq!(pretty_handle("iMessage;+;chat42"), "iMessage;+;chat42");
    }

    #[test]
    fn contacts_match_by_suffix_only_when_unambiguous() {
        let book = ContactBook::new(vec![
            contact("tel:+15550100123", "Ana"),
            contact("tel:+447700900123", "Bo"),
            contact("tel:+337700900123", "Cy"),
            contact("mailto:dee@example.com", "dee@example.com"),
        ]);
        assert_eq!(book.name_of("5550100123"), Some("Ana"));
        assert_eq!(book.name_of("tel:+447700900123"), Some("Bo"));
        assert_eq!(book.name_of("tel:07700900123"), None);
        assert_eq!(book.name_of("mailto:dee@example.com"), None);
        assert_eq!(book.label("mailto:dee@example.com"), "dee@example.com");
    }

    #[test]
    fn self_handles_match_any_spelling() {
        let me = SelfHandles::new(["+1 555 010 0123".to_owned(), "Me@Example.com".to_owned()]);
        assert_eq!(me.primary(), Some("tel:+15550100123"));
        assert!(me.contains("tel:5550100123"));
        assert!(me.contains("mailto:ME@example.com"));
        assert!(!me.contains("mailto:you@example.com"));
        assert!(!me.contains(""));
    }
}
