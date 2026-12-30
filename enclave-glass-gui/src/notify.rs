//! Desktop notifications for new messages.
//!
//! One connection to `enclave-imagent` receives its events as they happen, so nothing is polled.
//! Message text goes to the notification only, never to a log.

use std::collections::{HashSet, VecDeque};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::live::Control;

const FOCUS_LOCK: &str = "gui_focused.lock";
/// Older messages are a backlog, not news.
const MAX_AGE_S: u64 = 600;
const MAX_REPLY_BYTES: u64 = 32 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY_CHARS: usize = 240;
/// Notifications shown for one batch of events; the rest are summed up.
const MAX_PER_BATCH: usize = 4;
const REMEMBERED_GUIDS: usize = 512;

fn focus_file(runtime_dir: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(runtime_dir.join(FOCUS_LOCK))
}

/// Held by a window while it has the keyboard focus.
pub struct FocusLock {
    runtime_dir: PathBuf,
    held: Option<File>,
}

impl FocusLock {
    pub fn new(runtime_dir: &Path) -> Self {
        Self { runtime_dir: runtime_dir.to_path_buf(), held: None }
    }

    pub fn set(&mut self, focused: bool) {
        if !focused {
            self.held = None;
        } else if self.held.is_none() {
            // Shared with other windows; the check in `window_focused` holds it for an instant only.
            self.held = focus_file(&self.runtime_dir).ok().filter(|f| f.lock_shared().is_ok());
        }
    }
}

/// Whether a window of this session has the focus.
fn window_focused(runtime_dir: &Path) -> bool {
    focus_file(runtime_dir).is_ok_and(|f| matches!(f.try_lock(), Err(TryLockError::WouldBlock)))
}

#[derive(Debug, PartialEq, Eq)]
struct Note {
    title: String,
    body: String,
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// One line without control characters, cut to a readable length.
fn tidy(raw: &str) -> String {
    let line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = line.chars().filter(|c| !c.is_control());
    let mut out: String = chars.by_ref().take(MAX_BODY_CHARS).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

/// Notification servers read the body as markup.
fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Contact name of a handle, else the address itself.
fn name_of(snapshot: &Value, handle: &str) -> String {
    let name = tidy(str_of(&snapshot["contact_names"], &handle.to_lowercase()));
    if name.is_empty() {
        tidy(handle.trim_start_matches("tel:").trim_start_matches("mailto:"))
    } else {
        name
    }
}

/// What to show for message `guid`, or `None` when it is not news for the user.
fn compose(snapshot: &Value, guid: &str, now_unix_s: u64) -> Option<Note> {
    let msg = snapshot["messages"].as_array()?.iter().find(|m| m["guid"] == guid)?;
    if msg["is_from_me"] == true || msg["is_unsent"] == true {
        return None;
    }
    if msg["timestamp_ns"].as_u64()? / 1_000_000_000 + MAX_AGE_S < now_unix_s {
        return None;
    }
    let chat = snapshot["chats"].as_array()?.iter().find(|c| c["id"] == msg["chat_id"])?;
    if chat["is_muted"] == true || chat["is_spam"] == true || !chat["deleted_at_unix_s"].is_null() {
        return None;
    }
    let sender = name_of(snapshot, str_of(msg, "sender"));
    if chat["is_known_sender"] != true {
        return Some(Note { title: sender, body: "New message from an unknown sender".into() });
    }
    let text = tidy(str_of(msg, "text"));
    let content = if !text.is_empty() {
        text
    } else if msg["has_audio"] == true {
        "Audio Message".into()
    } else {
        match msg["attachments"].as_array().map(Vec::as_slice) {
            Some([one]) => match str_of(one, "kind") {
                "photo" | "screenshot" => "Photo".into(),
                "video" => "Video".into(),
                _ => "Attachment".into(),
            },
            Some(many @ [_, ..]) => format!("{} attachments", many.len()),
            _ => "New message".into(),
        }
    };
    let title = tidy(str_of(chat, "display_title"));
    let is_address = title.is_empty() || title == str_of(chat, "id") || title.starts_with("tel:") || title.starts_with("mailto:");
    Some(if chat["is_group"] == true {
        let title = if is_address { "Group message".into() } else { title };
        Note { title, body: format!("{sender}: {content}") }
    } else {
        Note { title: if is_address { sender } else { title }, body: content }
    })
}

/// `(chat_id, guid)` of the new messages in one frame of events.
fn new_messages(frame: &Value) -> Vec<(String, String)> {
    let events = frame["events"].as_array().map(Vec::as_slice).unwrap_or_default();
    events
        .iter()
        .filter(|e| e["kind"] == "message_ingested")
        .map(|e| (str_of(e, "chat_id").to_owned(), str_of(e, "guid").to_owned()))
        .filter(|(chat, guid)| !chat.is_empty() && !guid.is_empty())
        .collect()
}

fn read_reply(reader: &mut impl BufRead) -> Option<Value> {
    let mut line = Vec::new();
    let n = reader.by_ref().take(MAX_REPLY_BYTES).read_until(b'\n', &mut line).ok()?;
    if n == 0 {
        return None;
    }
    serde_json::from_slice(&line).ok()
}

fn snapshot_of(socket: &Path, chat_id: &str) -> Option<Value> {
    let mut conn = UnixStream::connect(socket).ok()?;
    conn.set_read_timeout(Some(RPC_TIMEOUT)).ok()?;
    conn.set_write_timeout(Some(RPC_TIMEOUT)).ok()?;
    writeln!(conn, "{}", json!({"op": "get_snapshot", "chat_id": chat_id, "limit": 50})).ok()?;
    read_reply(&mut BufReader::new(conn)).filter(|v| v["ok"] == true)
}

fn show(note: &Note) {
    let sent = Command::new("notify-send")
        .args(["-a", "Enclave", "-i", "enclave-messages", "--"])
        .arg(&note.title)
        .arg(escape_markup(&note.body))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = sent {
        for _ in 0..100 {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

struct Notifier {
    runtime_dir: PathBuf,
    socket: PathBuf,
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl Notifier {
    fn first_time(&mut self, guid: &str) -> bool {
        if !self.seen.insert(guid.to_owned()) {
            return false;
        }
        self.order.push_back(guid.to_owned());
        if self.order.len() > REMEMBERED_GUIDS {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    fn notes_for(&mut self, frame: &Value) -> Vec<Note> {
        let fresh: Vec<_> = new_messages(frame).into_iter().filter(|(_, g)| self.first_time(g)).collect();
        if fresh.is_empty() || window_focused(&self.runtime_dir) {
            return Vec::new();
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut notes = Vec::new();
        let mut loaded: Option<(String, Value)> = None;
        for (chat, guid) in fresh {
            if loaded.as_ref().is_none_or(|(id, _)| *id != chat) {
                loaded = snapshot_of(&self.socket, &chat).map(|s| (chat, s));
            }
            notes.extend(loaded.as_ref().and_then(|(_, s)| compose(s, &guid, now)));
        }
        if notes.len() > MAX_PER_BATCH {
            let more = notes.len() - (MAX_PER_BATCH - 1);
            notes.truncate(MAX_PER_BATCH - 1);
            notes.push(Note { title: "Enclave".into(), body: format!("{more} more messages") });
        }
        notes
    }

    /// Follow the events of one daemon run. Returns when the connection ends.
    fn follow(&mut self) -> Option<()> {
        let mut conn = UnixStream::connect(&self.socket).ok()?;
        writeln!(conn, "{}", json!({"op": "subscribe", "role": "push"})).ok()?;
        let mut reader = BufReader::new(conn);
        read_reply(&mut reader).filter(|v| v["ok"] == true)?;
        while let Some(frame) = read_reply(&mut reader) {
            for note in self.notes_for(&frame) {
                show(&note);
            }
        }
        Some(())
    }
}

/// Start notifying. The thread ends after `control` stopped and the daemon is gone.
pub fn spawn(runtime_dir: &Path, control: Arc<Control>) -> Result<JoinHandle<()>, String> {
    let mut notifier = Notifier {
        runtime_dir: runtime_dir.to_path_buf(),
        socket: runtime_dir.join("imagent.sock"),
        seen: HashSet::new(),
        order: VecDeque::new(),
    };
    thread::Builder::new()
        .name("notifications".into())
        .spawn(move || {
            while !control.stopped() {
                let _ = notifier.follow();
                if control.pause(Duration::from_secs(1)) {
                    return;
                }
            }
        })
        .map_err(|e| format!("no notifications: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_600_000;

    fn snapshot(chat: Value, msg: Value) -> Value {
        let mut c = json!({"id": "tel:+15550101234", "display_title": "tel:+15550101234", "is_known_sender": true});
        let mut m = json!({"guid": "G1", "chat_id": "tel:+15550101234", "sender": "tel:+15550101234",
                           "is_from_me": false, "text": "See you at 8 <b>", "timestamp_ns": (NOW - 5) * 1_000_000_000});
        for (base, patch) in [(&mut c, chat), (&mut m, msg)] {
            if let (Some(b), Some(p)) = (base.as_object_mut(), patch.as_object()) {
                b.extend(p.clone());
            }
        }
        json!({"ok": true, "chats": [c], "messages": [m], "contact_names": {"tel:+15550101234": "Sam Rivera"}})
    }

    fn note(chat: Value, msg: Value) -> Option<(String, String)> {
        compose(&snapshot(chat, msg), "G1", NOW).map(|n| (n.title, n.body))
    }

    #[test]
    fn only_news_from_unmuted_chats_is_shown() {
        assert_eq!(note(json!({}), json!({})), Some(("Sam Rivera".into(), "See you at 8 <b>".into())));
        for chat in [json!({"is_muted": true}), json!({"is_spam": true}), json!({"deleted_at_unix_s": 5})] {
            assert_eq!(note(chat, json!({})), None);
        }
        for msg in [json!({"is_from_me": true}), json!({"is_unsent": true}), json!({"timestamp_ns": (NOW - MAX_AGE_S - 1) * 1_000_000_000}), json!({"guid": "other"})] {
            assert_eq!(note(json!({}), msg), None);
        }
    }

    #[test]
    fn groups_pictures_and_strangers_are_described() {
        let group = json!({"is_group": true, "display_title": "Weekend Hike"});
        assert_eq!(note(group, json!({"text": "Up?"})), Some(("Weekend Hike".into(), "Sam Rivera: Up?".into())));
        let photo = json!({"text": "", "attachments": [{"kind": "photo"}]});
        assert_eq!(note(json!({}), photo).map(|n| n.1).as_deref(), Some("Photo"));
        let stranger = note(json!({"is_known_sender": false}), json!({"text": "Free prize"})).expect("note");
        assert!(!stranger.1.contains("prize"));
        assert_eq!(escape_markup("a <b> & c"), "a &lt;b&gt; &amp; c");
        assert_eq!(tidy(&"x".repeat(500)).chars().count(), MAX_BODY_CHARS + 1);
    }

    #[test]
    fn a_focused_window_is_noticed() {
        let dir = std::env::temp_dir().join(format!("enclave-focus-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut lock = FocusLock::new(&dir);
        assert!(!window_focused(&dir));
        lock.set(true);
        assert!(window_focused(&dir));
        assert!(window_focused(&dir));
        lock.set(false);
        assert!(!window_focused(&dir));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
