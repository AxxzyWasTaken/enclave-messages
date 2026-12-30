//! Desktop notifications for new messages.
//!
//! One connection to `enclave-imagent` receives its events as they happen, so nothing is polled.
//! Message text goes to the notification only, never to a log.

use std::collections::{HashSet, VecDeque};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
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

const DBUS_TIMEOUT: Duration = Duration::from_secs(2);
const DBUS_MAX_REPLY_BYTES: usize = 64 * 1024;

/// Parsed Unix-domain session D-Bus endpoint from `$DBUS_SESSION_BUS_ADDRESS`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DbusUnixAddr {
    Path(PathBuf),
    Abstract(Vec<u8>),
}

fn percent_decode_bytes(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse one or more `unix:path=...` / `unix:abstract=...` entries from a D-Bus address string.
fn parse_dbus_unix_addresses(spec: &str) -> Vec<DbusUnixAddr> {
    let mut out = Vec::new();
    for entry in spec.split(';') {
        let Some(rest) = entry.trim().strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            if let Some(val) = kv.strip_prefix("path=") {
                if !val.is_empty() {
                    let decoded = percent_decode_bytes(val);
                    if let Ok(path_str) = String::from_utf8(decoded) {
                        out.push(DbusUnixAddr::Path(PathBuf::from(path_str)));
                    }
                }
            } else if let Some(val) = kv.strip_prefix("abstract=") {
                if !val.is_empty() {
                    out.push(DbusUnixAddr::Abstract(percent_decode_bytes(val)));
                }
            }
        }
    }
    out
}

fn session_bus_addresses() -> Vec<DbusUnixAddr> {
    if let Ok(spec) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        let parsed = parse_dbus_unix_addresses(&spec);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
        let bus = PathBuf::from(rt).join("bus");
        if bus.exists() {
            return vec![DbusUnixAddr::Path(bus)];
        }
    }
    Vec::new()
}

fn connect_dbus_addr(addr: &DbusUnixAddr) -> io::Result<UnixStream> {
    let stream = match addr {
        DbusUnixAddr::Path(path) => UnixStream::connect(path)?,
        DbusUnixAddr::Abstract(name) => {
            let sock = SocketAddr::from_abstract_name(name)?;
            UnixStream::connect_addr(&sock)?
        }
    };
    stream.set_read_timeout(Some(DBUS_TIMEOUT))?;
    stream.set_write_timeout(Some(DBUS_TIMEOUT))?;
    Ok(stream)
}

/// Format the D-Bus SASL `EXTERNAL` authentication request for `uid`.
fn format_sasl_external_auth(uid: u32) -> Vec<u8> {
    let uid_str = uid.to_string();
    let mut hex = String::with_capacity(uid_str.len() * 2);
    for b in uid_str.as_bytes() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0F) as usize] as char);
    }
    let mut out = Vec::with_capacity(1 + 14 + hex.len() + 2);
    out.push(0);
    out.extend_from_slice(b"AUTH EXTERNAL ");
    out.extend_from_slice(hex.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn dbus_pad(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn dbus_write_u32(buf: &mut Vec<u8>, val: u32) {
    dbus_pad(buf, 4);
    buf.extend_from_slice(&val.to_le_bytes());
}

fn dbus_write_i32(buf: &mut Vec<u8>, val: i32) {
    dbus_pad(buf, 4);
    buf.extend_from_slice(&val.to_le_bytes());
}

fn dbus_write_string(buf: &mut Vec<u8>, val: &str) -> io::Result<()> {
    let len = u32::try_from(val.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "D-Bus string exceeds u32")
    })?;
    dbus_write_u32(buf, len);
    buf.extend_from_slice(val.as_bytes());
    buf.push(0);
    Ok(())
}

fn dbus_push_header_field(fields: &mut Vec<u8>, code: u8, sig: u8, value: &str) -> io::Result<()> {
    dbus_pad(fields, 8);
    fields.push(code);
    fields.push(1);
    fields.push(sig);
    fields.push(0);
    if sig == b'g' {
        let len = u8::try_from(value.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "D-Bus signature exceeds u8")
        })?;
        fields.push(len);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    } else {
        dbus_write_string(fields, value)?;
    }
    Ok(())
}

/// Encode a little-endian D-Bus v1 `METHOD_CALL` message.
fn encode_dbus_method_call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: Option<&str>,
    body: &[u8],
) -> io::Result<Vec<u8>> {
    let body_len = u32::try_from(body.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "D-Bus body exceeds u32")
    })?;
    let mut fields = Vec::with_capacity(128);
    dbus_push_header_field(&mut fields, 1, b'o', path)?;
    dbus_push_header_field(&mut fields, 2, b's', interface)?;
    dbus_push_header_field(&mut fields, 3, b's', member)?;
    dbus_push_header_field(&mut fields, 6, b's', destination)?;
    if let Some(sig) = signature {
        dbus_push_header_field(&mut fields, 8, b'g', sig)?;
    }
    let fields_len = u32::try_from(fields.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "D-Bus header fields exceed u32")
    })?;

    let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    msg.push(b'l'); // Little-endian
    msg.push(1); // METHOD_CALL
    msg.push(0); // Flags: expect reply
    msg.push(1); // Major protocol version 1
    msg.extend_from_slice(&body_len.to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&fields_len.to_le_bytes());
    msg.extend_from_slice(&fields);
    dbus_pad(&mut msg, 8);
    msg.extend_from_slice(body);
    Ok(msg)
}

/// Encode `org.freedesktop.DBus.Hello()` with `serial`.
fn encode_dbus_hello(serial: u32) -> io::Result<Vec<u8>> {
    encode_dbus_method_call(
        serial,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        None,
        &[],
    )
}

/// Encode `org.freedesktop.Notifications.Notify(susssasa{sv}i)` directly into a D-Bus
/// binary message so message text never appears in child process `argv`.
fn encode_dbus_notify(serial: u32, note: &Note) -> io::Result<Vec<u8>> {
    let mut body = Vec::with_capacity(96 + note.title.len() + note.body.len());
    dbus_write_string(&mut body, "Enclave")?;
    dbus_write_u32(&mut body, 0); // replaces_id
    dbus_write_string(&mut body, "enclave-messages")?;
    dbus_write_string(&mut body, &note.title)?;
    dbus_write_string(&mut body, &escape_markup(&note.body))?;
    // actions: `as` (empty array of strings; 4-byte aligned length + 4-byte element align)
    dbus_write_u32(&mut body, 0);
    // hints: `a{sv}` (empty dict; 4-byte length + mandatory 8-byte element alignment padding)
    dbus_write_u32(&mut body, 0);
    dbus_pad(&mut body, 8);
    // expire_timeout: `i` (-1 = server default)
    dbus_write_i32(&mut body, -1);

    encode_dbus_method_call(
        serial,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "Notify",
        Some("susssasa{sv}i"),
        &body,
    )
}

fn read_dbus_u32(bytes: [u8; 4], little_endian: bool) -> u32 {
    if little_endian {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

/// Wait for the D-Bus `METHOD_RETURN` (or `ERROR`) matching `expected_serial`, ignoring
/// asynchronous `SIGNAL` messages such as `NameAcquired`.
fn wait_for_dbus_reply(reader: &mut impl Read, expected_serial: u32) -> io::Result<()> {
    for _ in 0..16 {
        let mut fixed = [0u8; 16];
        reader.read_exact(&mut fixed)?;
        let little_endian = match fixed[0] {
            b'l' => true,
            b'B' => false,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid D-Bus endian byte",
                ))
            }
        };
        let msg_type = fixed[1];
        let body_len = read_dbus_u32([fixed[4], fixed[5], fixed[6], fixed[7]], little_endian) as usize;
        let fields_len = read_dbus_u32([fixed[12], fixed[13], fixed[14], fixed[15]], little_endian) as usize;
        if fields_len > DBUS_MAX_REPLY_BYTES || body_len > DBUS_MAX_REPLY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus reply exceeds maximum size",
            ));
        }
        let header_total = 16usize.saturating_add(fields_len);
        let padded_header = (header_total + 7) & !7;
        let rem_header = padded_header - 16;
        let mut fields_buf = vec![0u8; rem_header];
        reader.read_exact(&mut fields_buf)?;
        let mut body_buf = vec![0u8; body_len];
        reader.read_exact(&mut body_buf)?;

        let reply_serial = extract_dbus_reply_serial(&fields_buf[..fields_len], little_endian);
        if reply_serial == Some(expected_serial) {
            return match msg_type {
                2 => Ok(()), // METHOD_RETURN
                3 => Err(io::Error::other("D-Bus notification call returned ERROR")),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected D-Bus reply message type",
                )),
            };
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "did not receive matching D-Bus reply",
    ))
}

/// Extract header field code 5 (`REPLY_SERIAL`, variant `u`) from a D-Bus `a(yv)` buffer.
fn extract_dbus_reply_serial(fields: &[u8], little_endian: bool) -> Option<u32> {
    let mut pos = 0usize;
    while pos < fields.len() {
        pos = (pos + 7) & !7;
        if pos + 4 > fields.len() {
            return None;
        }
        let code = fields[pos];
        let sig_len = fields[pos + 1] as usize;
        pos += 2;
        if pos + sig_len + 1 > fields.len() {
            return None;
        }
        let sig = &fields[pos..pos + sig_len];
        pos += sig_len + 1;
        match sig {
            b"u" => {
                pos = (pos + 3) & !3;
                if pos + 4 > fields.len() {
                    return None;
                }
                let val = read_dbus_u32(
                    [fields[pos], fields[pos + 1], fields[pos + 2], fields[pos + 3]],
                    little_endian,
                );
                pos += 4;
                if code == 5 {
                    return Some(val);
                }
            }
            b"s" | b"o" => {
                pos = (pos + 3) & !3;
                if pos + 4 > fields.len() {
                    return None;
                }
                let slen = read_dbus_u32(
                    [fields[pos], fields[pos + 1], fields[pos + 2], fields[pos + 3]],
                    little_endian,
                ) as usize;
                pos = pos.checked_add(4)?.checked_add(slen)?.checked_add(1)?;
            }
            b"g" => {
                if pos >= fields.len() {
                    return None;
                }
                let glen = fields[pos] as usize;
                pos = pos.checked_add(1)?.checked_add(glen)?.checked_add(1)?;
            }
            _ => return None,
        }
    }
    None
}

fn send_dbus_notification_over_stream(stream: &mut UnixStream, uid: u32, note: &Note) -> io::Result<()> {
    let auth = format_sasl_external_auth(uid);
    stream.write_all(&auth)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = Vec::new();
    let n = reader.by_ref().take(512).read_until(b'\n', &mut line)?;
    if n == 0 || !line.starts_with(b"OK ") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "D-Bus EXTERNAL auth rejected",
        ));
    }

    stream.write_all(b"BEGIN\r\n")?;
    stream.flush()?;

    let hello = encode_dbus_hello(1)?;
    stream.write_all(&hello)?;
    stream.flush()?;
    wait_for_dbus_reply(&mut reader, 1)?;

    let notify = encode_dbus_notify(2, note)?;
    stream.write_all(&notify)?;
    stream.flush()?;
    wait_for_dbus_reply(&mut reader, 2)?;
    Ok(())
}

/// Deliver a desktop notification directly over the session D-Bus socket
/// (`org.freedesktop.Notifications.Notify`) without spawning `notify-send`
/// or placing message text in any process `argv`.
fn show(note: &Note) {
    let uid = rustix::process::getuid().as_raw();
    for addr in session_bus_addresses() {
        let Ok(mut stream) = connect_dbus_addr(&addr) else {
            continue;
        };
        if send_dbus_notification_over_stream(&mut stream, uid, note).is_ok() {
            return;
        }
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
        // A process that another test is just starting holds a copy of the lock until it runs.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while window_focused(&dir) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!window_focused(&dir));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn parses_dbus_unix_session_addresses() {
        assert_eq!(
            parse_dbus_unix_addresses("unix:path=/run/user/1001/bus"),
            vec![DbusUnixAddr::Path(PathBuf::from("/run/user/1001/bus"))]
        );
        assert_eq!(
            parse_dbus_unix_addresses("unix:path=/tmp/my%20bus;unix:abstract=/tmp/dbus-abc"),
            vec![
                DbusUnixAddr::Path(PathBuf::from("/tmp/my bus")),
                DbusUnixAddr::Abstract(b"/tmp/dbus-abc".to_vec()),
            ]
        );
        assert!(parse_dbus_unix_addresses("tcp:host=127.0.0.1,port=1234").is_empty());
    }

    #[test]
    fn encodes_dbus_sasl_external_and_notify_wire_format_with_alignment() {
        assert_eq!(format_sasl_external_auth(1000), b"\0AUTH EXTERNAL 31303030\r\n");

        let note = Note {
            title: "Sam Rivera".into(),
            body: "Meet at 8 <b>&</b> bring coffee".into(),
        };
        let msg = encode_dbus_notify(2, &note).expect("encode notify");
        assert_eq!(msg[0], b'l');
        assert_eq!(msg[1], 1); // METHOD_CALL
        assert_eq!(msg[3], 1); // D-Bus version 1
        let body_len = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]) as usize;
        let serial = u32::from_le_bytes([msg[8], msg[9], msg[10], msg[11]]);
        let fields_len = u32::from_le_bytes([msg[12], msg[13], msg[14], msg[15]]) as usize;
        assert_eq!(serial, 2);
        let header_padded = (16 + fields_len + 7) & !7;
        assert_eq!(msg.len(), header_padded + body_len);

        let body = &msg[header_padded..];
        let mut cursor = 0usize;
        let read_str = |buf: &[u8], pos: &mut usize| -> String {
            *pos = (*pos + 3) & !3;
            let len = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
            *pos += 4;
            let s = String::from_utf8(buf[*pos..*pos + len].to_vec()).expect("utf8");
            assert_eq!(buf[*pos + len], 0, "string must be NUL-terminated");
            *pos += len + 1;
            s
        };
        assert_eq!(read_str(body, &mut cursor), "Enclave");
        cursor = (cursor + 3) & !3;
        let replaces_id = u32::from_le_bytes([body[cursor], body[cursor + 1], body[cursor + 2], body[cursor + 3]]);
        cursor += 4;
        assert_eq!(replaces_id, 0);
        assert_eq!(read_str(body, &mut cursor), "enclave-messages");
        assert_eq!(read_str(body, &mut cursor), "Sam Rivera");
        assert_eq!(read_str(body, &mut cursor), "Meet at 8 &lt;b&gt;&amp;&lt;/b&gt; bring coffee");
        // Empty `as`
        cursor = (cursor + 3) & !3;
        let actions_len = u32::from_le_bytes([body[cursor], body[cursor + 1], body[cursor + 2], body[cursor + 3]]);
        cursor += 4;
        assert_eq!(actions_len, 0);
        // Empty `a{sv}` + mandatory 8-byte alignment padding
        cursor = (cursor + 3) & !3;
        let hints_len = u32::from_le_bytes([body[cursor], body[cursor + 1], body[cursor + 2], body[cursor + 3]]);
        cursor += 4;
        assert_eq!(hints_len, 0);
        cursor = (cursor + 7) & !7;
        // expire_timeout = -1
        let timeout = i32::from_le_bytes([body[cursor], body[cursor + 1], body[cursor + 2], body[cursor + 3]]);
        cursor += 4;
        assert_eq!(timeout, -1);
        assert_eq!(cursor, body.len());
    }

    #[test]
    fn dbus_notify_round_trips_over_unix_socket() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("enclave-dbus-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let sock_path = dir.join("bus");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(conn.try_clone().expect("clone"));
            let mut nul = [0u8; 1];
            reader.read_exact(&mut nul).expect("nul");
            assert_eq!(nul[0], 0);
            let mut auth_line = String::new();
            reader.read_line(&mut auth_line).expect("auth");
            assert_eq!(auth_line, "AUTH EXTERNAL 31303030\r\n");
            conn.write_all(b"OK 0123456789abcdef\r\n").expect("ok");
            let mut begin = String::new();
            reader.read_line(&mut begin).expect("begin");
            assert_eq!(begin, "BEGIN\r\n");

            // Read Hello (serial 1) and reply with METHOD_RETURN (reply_serial = 1)
            let read_msg = |r: &mut BufReader<UnixStream>| -> (u32, Vec<u8>) {
                let mut hdr = [0u8; 16];
                r.read_exact(&mut hdr).expect("hdr");
                let blen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                let ser = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                let flen = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
                let rem = ((16 + flen + 7) & !7) - 16;
                let mut skip = vec![0u8; rem];
                r.read_exact(&mut skip).expect("fields");
                let mut body = vec![0u8; blen];
                r.read_exact(&mut body).expect("body");
                (ser, body)
            };
            let send_reply = |c: &mut UnixStream, reply_to: u32| {
                let mut fields = vec![5, 1, b'u', 0]; // REPLY_SERIAL
                fields.extend_from_slice(&reply_to.to_le_bytes());
                let mut rep = Vec::new();
                rep.extend_from_slice(&[b'l', 2, 0, 1]);
                rep.extend_from_slice(&0u32.to_le_bytes());
                rep.extend_from_slice(&(reply_to + 10).to_le_bytes());
                rep.extend_from_slice(&(fields.len() as u32).to_le_bytes());
                rep.extend_from_slice(&fields);
                dbus_pad(&mut rep, 8);
                c.write_all(&rep).expect("reply");
            };

            let (s1, _) = read_msg(&mut reader);
            assert_eq!(s1, 1);
            send_reply(&mut conn, 1);

            let (s2, notify_body) = read_msg(&mut reader);
            assert_eq!(s2, 2);
            assert!(notify_body.windows(12).any(|w| w == b"Secret hello"));
            send_reply(&mut conn, 2);
        });

        let mut client = connect_dbus_addr(&DbusUnixAddr::Path(sock_path)).expect("connect");
        let note = Note { title: "Alice".into(), body: "Secret hello".into() };
        send_dbus_notification_over_stream(&mut client, 1000, &note).expect("send notify");
        server.join().expect("server join");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dbus_wire_encoding_is_accepted_by_real_dbus_daemon() {
        use std::process::{Command, Stdio};

        if !Path::new("/usr/bin/dbus-daemon").is_file() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("enclave-real-dbus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let sock_path = dir.join("bus");
        let addr_arg = format!("unix:path={}", sock_path.display());

        let mut daemon = Command::new("/usr/bin/dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--address", &addr_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dbus-daemon");

        let mut stream = None;
        for _ in 0..50 {
            if let Ok(s) = connect_dbus_addr(&DbusUnixAddr::Path(sock_path.clone())) {
                stream = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let mut stream = stream.expect("connect to real dbus-daemon");
        let uid = rustix::process::getuid().as_raw();
        let note = Note { title: "Sam".into(), body: "Hello <b>world</b>".into() };
        // Real dbus-daemon must accept SASL EXTERNAL + Hello + well-formed Notify framing.
        // Without a notification server on the private bus, dbus-daemon returns a clean D-Bus
        // ServiceUnknown ERROR (never EOF/BrokenPipe/InvalidData from malformed framing).
        let res = send_dbus_notification_over_stream(&mut stream, uid, &note);
        let _ = daemon.kill();
        let _ = daemon.wait();
        let _ = std::fs::remove_dir_all(&dir);

        match res {
            Ok(()) => {}
            Err(err) => {
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::Other,
                    "real dbus-daemon rejected wire format or auth: {err}"
                );
            }
        }
    }
}
