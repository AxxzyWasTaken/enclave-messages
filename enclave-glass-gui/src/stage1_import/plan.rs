//! Turns decoded Stage 1 data into the rows the Stage 2 store should hold. Pure: no I/O.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use enclave_glass_host::is_plain_file_name;
use serde_json::json;

use super::handles::{normalize_handle, ContactBook, SelfHandles};
use super::source::{
    clean_line, clean_text, core_guid, parse_reaction, unix_ns, StoreFile, StoredAttachment, StoredConversation, StoredMessage, Tapback,
    UiState,
};

/// Bump when the mapping below changes, so that existing imports are refreshed.
pub const IMPORT_VERSION: u32 = 4;
const MAX_PINNED: usize = 9;
const MAX_ALIAS_HOPS: usize = 16;

pub struct AttachmentRow {
    pub filename: String,
    pub mime_type: String,
    pub uti: String,
    pub kind: &'static str,
    pub size_bytes: i64,
    /// File in Stage 1's attachment folder, empty when it was never downloaded.
    pub local_name: String,
    pub size_px: (u32, u32),
}

pub struct TapbackRow {
    pub sender: String,
    pub part_index: i64,
    pub tapback: Tapback,
    pub removed: bool,
    pub ts_ns: i64,
}

pub struct MessageRow {
    pub guid: String,
    pub chat_id: String,
    pub sender: String,
    pub is_from_me: bool,
    pub ts_ns: i64,
    pub text: String,
    pub subject: String,
    pub reply_to_guid: String,
    pub audio_json: String,
    pub unsent: bool,
    pub delivery: &'static str,
    /// Earlier texts, oldest first, with the time each was replaced.
    pub edits: Vec<(String, i64)>,
    pub attachments: Vec<AttachmentRow>,
    pub tapbacks: Vec<TapbackRow>,
    /// Changes whenever anything above could have changed.
    pub fingerprint: i64,
    verified: bool,
    preview: String,
}

pub struct ChatRow {
    pub chat_id: String,
    pub title: String,
    pub participants_json: String,
    pub is_group: bool,
    pub is_known: bool,
    pub encryption: &'static str,
    pub unread: i64,
    pub last_ns: i64,
    pub preview: String,
}

/// Preferences that Stage 1 keeps outside the store, keyed by canonical chat id.
#[derive(Default)]
pub struct Prefs {
    /// In display order.
    pub pinned: Vec<String>,
    pub muted: HashSet<String>,
    pub drafts: HashMap<String, (String, String)>,
}

#[derive(Default)]
pub struct Plan {
    pub chats: Vec<ChatRow>,
    /// Oldest first.
    pub messages: Vec<MessageRow>,
    /// Entries that could not be decoded.
    pub damaged: usize,
    /// Messages with nothing to show (no text, attachment, voice message or app content).
    pub empty: usize,
}

/// Chat alias table with cycle-safe lookup.
pub struct Aliases(HashMap<String, String>);

impl Aliases {
    pub fn new(pairs: Vec<(String, String)>) -> Self {
        Self(pairs.into_iter().filter(|(a, b)| !a.is_empty() && !b.is_empty() && a != b).collect())
    }

    pub fn resolve<'a>(&'a self, id: &'a str) -> &'a str {
        let mut cur = id;
        for _ in 0..MAX_ALIAS_HOPS {
            match self.0.get(cur) {
                Some(next) if next != id => cur = next,
                Some(_) => return id,
                None => return cur,
            }
        }
        id
    }
}

pub fn build_prefs(ui: UiState, aliases: &Aliases) -> Prefs {
    let mut prefs = Prefs::default();
    for id in &ui.pinned_chat_ids {
        let id = aliases.resolve(id);
        if prefs.pinned.len() < MAX_PINNED && !prefs.pinned.iter().any(|p| p == id) {
            prefs.pinned.push(id.to_owned());
        }
    }
    prefs.muted = ui.muted_chat_ids.iter().map(|id| aliases.resolve(id).to_owned()).collect();
    for (id, draft) in ui.drafts.0 {
        let text = clean_text(&draft.text);
        if draft.editing_guid.is_none() && !text.trim().is_empty() {
            let subject = clean_line(&draft.subject.unwrap_or_default());
            prefs.drafts.insert(aliases.resolve(&id).to_owned(), (text, subject));
        }
    }
    prefs
}

pub fn build_plan(store: &StoreFile<'_>, contacts: &ContactBook, me: &SelfHandles, aliases: &Aliases) -> Plan {
    let mut plan = Plan::default();

    let mut convs: BTreeMap<String, StoredConversation> = BTreeMap::new();
    for (id, raw) in &store.conversations {
        let Ok(conv) = serde_json::from_str::<StoredConversation>(raw.get()) else {
            plan.damaged += 1;
            continue;
        };
        let canonical = aliases.resolve(id);
        if usable_id(canonical) {
            merge_conversation(convs.entry(canonical.to_owned()).or_default(), conv);
        }
    }

    let mut seen: HashSet<&str> = HashSet::with_capacity(store.messages.len());
    for (guid, raw) in &store.messages {
        match serde_json::from_str::<StoredMessage>(raw.get()) {
            Ok(m) if usable_id(guid) && usable_id(&m.chat_id) && seen.insert(guid) => {
                match message_row(guid, raw.get(), m, me, aliases) {
                    Some(row) => plan.messages.push(row),
                    None => plan.empty += 1,
                }
            }
            _ => plan.damaged += 1,
        }
    }

    link_replies(&mut plan.messages);
    place_undated(&mut plan.messages);
    plan.messages.sort_by(|a, b| a.ts_ns.cmp(&b.ts_ns).then_with(|| a.guid.cmp(&b.guid)));

    // Oldest-first order: the last entry per chat is its newest message.
    let mut newest: HashMap<&str, &MessageRow> = HashMap::new();
    let mut wrote_to: HashSet<&str> = HashSet::new();
    for m in &plan.messages {
        newest.insert(&m.chat_id, m);
        if m.is_from_me {
            wrote_to.insert(&m.chat_id);
        }
        if !convs.contains_key(&m.chat_id) {
            convs.insert(m.chat_id.clone(), StoredConversation::default());
        }
        if let Some(conv) = convs.get_mut(&m.chat_id) {
            if conv.participants.is_empty() && !m.is_from_me && !m.sender.is_empty() {
                conv.participants.push(m.sender.clone());
            }
        }
    }

    plan.chats = convs
        .into_iter()
        .map(|(id, conv)| {
            let last = newest.get(id.as_str()).copied();
            let wrote = wrote_to.contains(id.as_str());
            chat_row(id, &conv, last, wrote, contacts, me)
        })
        .collect();
    plan
}

fn usable_id(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 512 && !id.contains(char::is_control)
}

fn merge_conversation(into: &mut StoredConversation, from: StoredConversation) {
    if into.display_name.as_deref().unwrap_or_default().trim().is_empty() {
        into.display_name = from.display_name;
    }
    if into.participants.len() < from.participants.len() {
        into.participants = from.participants;
    }
    into.group_version = into.group_version.max(from.group_version);
    into.last_message_ns = into.last_message_ns.max(from.last_message_ns);
    into.unread_count = into.unread_count.saturating_add(from.unread_count);
}

fn chat_row(
    chat_id: String,
    conv: &StoredConversation,
    last: Option<&MessageRow>,
    wrote: bool,
    contacts: &ContactBook,
    me: &SelfHandles,
) -> ChatRow {
    let mut others: Vec<String> = Vec::new();
    for p in &conv.participants {
        let p = p.trim();
        // "2" is a protocol placeholder that Stage 1 also hides.
        if p.is_empty() || p == "2" || p.contains(char::is_control) || me.contains(p) {
            continue;
        }
        let handle = normalize_handle(p);
        if !others.contains(&handle) {
            others.push(handle);
        }
    }
    let name = clean_line(conv.display_name.as_deref().unwrap_or_default());
    let is_group = others.len() > 1 || !name.is_empty() || conv.group_version.is_some();
    // `iMessage;-;+15550100123` -> the peer's address.
    let peer = normalize_handle(chat_id.rsplit(';').next().unwrap_or(&chat_id));
    let title = if !name.is_empty() {
        name
    } else if others.is_empty() {
        contacts.label(&peer)
    } else if is_group {
        clean_line(&others.iter().map(|p| contacts.label(p)).collect::<Vec<_>>().join(", "))
    } else {
        contacts.label(&others[0])
    };
    if others.is_empty() && !is_group && !peer.is_empty() && !me.contains(&peer) {
        others.push(peer);
    }
    let is_known = is_group || wrote || others.iter().any(|p| contacts.name_of(p).is_some());
    ChatRow {
        title: if title.trim().is_empty() { "Conversation".to_owned() } else { title },
        participants_json: json!(others).to_string(),
        is_group,
        is_known,
        encryption: if last.is_some_and(|m| m.verified) { "pq3" } else { "unknown" },
        unread: i64::try_from(conv.unread_count).unwrap_or(0).min(9_999),
        last_ns: match conv.last_message_ns.map(unix_ns) {
            Some(ns) if ns > 0 => ns,
            _ => last.map_or(0, |m| m.ts_ns),
        },
        preview: last.map(|m| m.preview.clone()).unwrap_or_default(),
        chat_id,
    }
}

fn message_row(guid: &str, raw: &str, m: StoredMessage, me: &SelfHandles, aliases: &Aliases) -> Option<MessageRow> {
    let chat_id = aliases.resolve(&m.chat_id).to_owned();
    let is_from_me = m.is_from_me || me.contains(&m.sender);
    let sender = match me.primary() {
        Some(own) if is_from_me => own.to_owned(),
        _ if m.sender.trim().is_empty() && !is_from_me => normalize_handle(&chat_id),
        _ => normalize_handle(&m.sender),
    };
    let ts_ns = m.timestamp_ns.map_or(0, unix_ns);

    let is_audio_mime = |mime: &Option<String>| mime.as_deref().is_some_and(|t| t.starts_with("audio/"));
    let is_audio = m.is_audio_message || m.attachments.iter().any(|a| is_audio_mime(&a.mime_type));
    let subject = clean_line(m.subject.as_deref().unwrap_or_default());
    let mut text = clean_text(m.text.as_deref().unwrap_or_default());
    let had_placeholder = m.text.as_deref().is_some_and(|t| t.contains('\u{FFFC}'));

    let mut attachments: Vec<AttachmentRow> = Vec::new();
    for a in m.attachments {
        let mut row = attachment_row(a);
        // Preserve audio attachment rows so Stage 2 emits AudioSource with `local_name`
        // (scene_timeline skips drawing the voice message's audio attachment as a generic file card).
        if is_audio && row.kind == "document" && row.mime_type.is_empty() {
            row.kind = "audio";
        }
        attachments.push(row);
    }

    if text.trim().is_empty() && !is_audio && !m.unsent && attachments.is_empty() {
        if let Some(bundle) = m.balloon_bundle_id.as_deref().filter(|b| !b.is_empty()) {
            text = balloon_label(bundle).to_owned();
        } else if had_placeholder && subject.is_empty() {
            text = "Attachment unavailable".to_owned();
        } else if subject.is_empty() {
            return None;
        }
    }

    let mut edits: Vec<(String, i64)> = Vec::new();
    let mut tapbacks: Vec<TapbackRow> = Vec::new();
    if m.unsent {
        text.clear();
        attachments.clear();
    } else {
        for e in m.edits {
            let old = clean_text(&e.text);
            if !old.trim().is_empty() {
                edits.push((old, e.timestamp_ns.map_or(ts_ns, unix_ns)));
            }
        }
        tapbacks = reduce_reactions(m.reactions, ts_ns, me);
    }

    let preview = if m.unsent {
        "Message unsent".to_owned()
    } else if is_audio {
        "Audio Message".to_owned()
    } else if !text.trim().is_empty() {
        clean_line(&text)
    } else {
        match attachments.first() {
            Some(a) if a.kind == "photo" => "Photo".to_owned(),
            Some(a) => a.filename.clone(),
            None => subject.clone(),
        }
    };
    let delivery = if !is_from_me {
        "delivered"
    } else if !m.played_by.is_empty() {
        "played"
    } else if !m.read_by.is_empty() {
        "read"
    } else if !m.delivered_by.is_empty() {
        "delivered"
    } else {
        "sent"
    };
    let mut hasher = DefaultHasher::new();
    (IMPORT_VERSION, me.keys(), chat_id.as_str(), raw).hash(&mut hasher);

    Some(MessageRow {
        guid: guid.to_owned(),
        chat_id,
        sender,
        is_from_me,
        ts_ns,
        text,
        subject: if m.unsent { String::new() } else { subject },
        reply_to_guid: m.reply_to_guid.as_deref().map(core_guid).unwrap_or_default().to_owned(),
        audio_json: if is_audio && !m.unsent { AUDIO_PAYLOAD.to_owned() } else { String::new() },
        unsent: m.unsent,
        delivery,
        edits,
        attachments,
        tapbacks,
        fingerprint: hasher.finish() as i64,
        verified: m.verified.unwrap_or(false),
        preview,
    })
}

/// Voice message in the daemon's stored form. Stage 1 keeps neither its length nor its levels.
const AUDIO_PAYLOAD: &str = r#"{"v":1,"kind":"text","body":{"text":""},"audio":{"duration_ms":0,"mime_type":"audio/x-caf","codec":"opus","peaks":[],"expire_after_play_s":120,"kept":true}}"#;

/// Last component of a stored path, if it is a plain file name.
pub fn bare_name(path: Option<&str>) -> Option<String> {
    let name = path?.rsplit('/').next()?;
    is_plain_file_name(name).then(|| name.to_owned())
}

fn attachment_row(a: StoredAttachment) -> AttachmentRow {
    let raw_name = a.filename.unwrap_or_default();
    let base = clean_line(raw_name.rsplit(['/', '\\']).next().unwrap_or_default());
    let mime_type = clean_line(&a.mime_type.unwrap_or_default());
    let ext = base.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let is = |family: &str, exts: &[&str]| {
        mime_type.starts_with(family) || (mime_type.is_empty() && exts.contains(&ext.as_str()))
    };
    let kind = if is("image/", &["jpg", "jpeg", "png", "heic", "heif", "gif", "webp", "tiff", "avif"]) {
        if base.to_ascii_lowercase().starts_with("screenshot") { "screenshot" } else { "photo" }
    } else if is("video/", &["mov", "mp4", "m4v", "webm"]) {
        "video"
    } else if is("audio/", &["caf", "m4a", "mp3", "amr", "wav", "ogg", "opus", "aac", "flac"]) {
        "audio"
    } else {
        "document"
    };
    AttachmentRow {
        filename: if base.is_empty() { "Attachment".to_owned() } else { base },
        mime_type,
        uti: clean_line(&a.uti.unwrap_or_default()),
        kind,
        size_bytes: i64::try_from(a.size.unwrap_or(0)).unwrap_or(i64::MAX),
        local_name: bare_name(a.local_path.as_deref()).unwrap_or_default(),
        size_px: (0, 0),
    }
}

fn balloon_label(bundle: &str) -> &'static str {
    const LABELS: [(&str, &str); 9] = [
        ("URLBalloon", "Link"),
        ("poll", "Poll"),
        ("findmy", "Shared Location"),
        ("SafetyMonitor", "Check In"),
        ("PeerPayment", "Apple Cash"),
        ("Handwriting", "Handwritten Message"),
        ("DigitalTouch", "Digital Touch Message"),
        ("AskToBuy", "Ask to Buy"),
        ("collaboration", "Shared Document"),
    ];
    let bundle = bundle.to_lowercase();
    LABELS
        .iter()
        .find(|(key, _)| bundle.contains(&key.to_lowercase()))
        .map_or("iMessage App", |(_, label)| label)
}

/// Collapse add/remove events (oldest first) to the final state per sender and reaction.
fn reduce_reactions(events: Vec<super::source::StoredReaction>, msg_ts: i64, me: &SelfHandles) -> Vec<TapbackRow> {
    let mut out: Vec<TapbackRow> = Vec::new();
    for ev in events {
        let Some(tapback) = parse_reaction(&ev.reaction_label) else { continue };
        let raw_sender = ev.sender.unwrap_or_default();
        let sender = match me.primary() {
            Some(own) if raw_sender.trim().is_empty() || me.contains(&raw_sender) => own.to_owned(),
            _ => normalize_handle(&raw_sender),
        };
        if sender.is_empty() {
            continue;
        }
        let part_index = i64::try_from(ev.part_index).unwrap_or(0);
        let ts_ns = ev.timestamp_ns.map_or(0, unix_ns).max(msg_ts);
        let found = out
            .iter_mut()
            .find(|t| t.sender == sender && t.part_index == part_index && t.tapback.key == tapback.key);
        if let Some(t) = found {
            t.removed = ev.removed;
            t.ts_ns = t.ts_ns.max(ts_ns);
        } else {
            out.push(TapbackRow { sender, part_index, tapback, removed: ev.removed, ts_ns });
        }
    }
    out
}

/// Reply targets may differ from the stored GUID in letter case only.
fn link_replies(messages: &mut [MessageRow]) {
    let by_upper: HashMap<String, String> =
        messages.iter().map(|m| (m.guid.to_uppercase(), m.guid.clone())).collect();
    for m in messages.iter_mut().filter(|m| !m.reply_to_guid.is_empty()) {
        if let Some(guid) = by_upper.get(&m.reply_to_guid.to_uppercase()) {
            m.reply_to_guid.clone_from(guid);
        }
    }
}

/// Messages without a time go to the start of their chat instead of to 1970.
fn place_undated(messages: &mut [MessageRow]) {
    if messages.iter().all(|m| m.ts_ns > 0) {
        return;
    }
    let mut oldest: HashMap<String, i64> = HashMap::new();
    for m in messages.iter().filter(|m| m.ts_ns > 0) {
        oldest.entry(m.chat_id.clone()).and_modify(|t| *t = m.ts_ns.min(*t)).or_insert(m.ts_ns);
    }
    for m in messages.iter_mut().filter(|m| m.ts_ns <= 0) {
        m.ts_ns = oldest.get(&m.chat_id).copied().unwrap_or(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_chains_resolve_and_cycles_are_harmless() {
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        let a = Aliases::new(vec![pair("a", "b"), pair("b", "c"), pair("x", "y"), pair("y", "x"), pair("s", "s")]);
        assert_eq!(a.resolve("a"), "c");
        assert_eq!(a.resolve("x"), "x");
        assert_eq!(a.resolve("s"), "s");
        assert_eq!(a.resolve("other"), "other");
    }

    #[test]
    fn attachments_are_classified_and_names_lose_their_path() {
        let of = |filename: Option<&str>, mime_type: Option<&str>| StoredAttachment {
            filename: filename.map(Into::into),
            mime_type: mime_type.map(Into::into),
            ..StoredAttachment::default()
        };
        let row = attachment_row(StoredAttachment { size: Some(7), ..of(Some("/var/x/IMG_1.HEIC"), None) });
        assert_eq!((row.kind, row.filename.as_str(), row.size_bytes), ("photo", "IMG_1.HEIC", 7));
        assert_eq!(attachment_row(of(Some("Screenshot 1.png"), None)).kind, "screenshot");
        assert_eq!(attachment_row(of(None, Some("video/quicktime"))).kind, "video");
        assert_eq!(attachment_row(of(None, None)).filename, "Attachment");
        assert_eq!(balloon_label("com.apple.messages.URLBalloonProvider"), "Link");
        assert_eq!(balloon_label("com.example.game"), "iMessage App");
    }
}
