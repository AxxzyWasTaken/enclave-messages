//! Importer tests on made-up data. The store is always created by the real `enclave-imagent`
//! (`build/enclave-imagent`, or `$IMAGENT_BIN`), so a schema change there shows up here.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use serde_json::{json, Value};

use super::*;

const T0: u64 = 1_766_000_000_000_000_000;
const MIN: u64 = 60_000_000_000;
const ANA: &str = "tel:+15550100001";
const BO: &str = "mailto:bo@example.com";
const ME: &str = "mailto:me@example.com";
const GROUP: &str = "0D3C1C5A-GROUP";

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "enclave-import-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).expect("scratch dir");
        Self(dir)
    }
    fn write(&self, name: &str, value: &Value) {
        // Same as Stage 1: write beside, then rename.
        let tmp = self.0.join("tmp");
        fs::write(&tmp, value.to_string()).expect("write");
        fs::rename(&tmp, self.0.join(name)).expect("rename");
    }
    fn db(&self) -> PathBuf {
        self.0.join("enclave-stage2.db")
    }
    fn import(&self) -> ImportReport {
        import_stage1(&self.0, &self.db(), None, init_db).expect("import")
    }
    fn sql<T: rusqlite::types::FromSql>(&self, sql: &str) -> T {
        let conn = Connection::open(self.db()).expect("open");
        conn.query_row(sql, [], |r| r.get(0)).unwrap_or_else(|e| panic!("{sql}: {e}"))
    }
    fn exec(&self, sql: &str) {
        Connection::open(self.db()).expect("open").execute_batch(sql).expect("exec");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn imagent_bin() -> PathBuf {
    std::env::var_os("IMAGENT_BIN").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../build/enclave-imagent"),
        PathBuf::from,
    )
}

fn init_db(path: &Path) -> Result<(), String> {
    let bin = imagent_bin();
    let status = Command::new(&bin)
        .arg("--init-db")
        .arg(path)
        .status()
        .map_err(|e| format!("{} (build it first): {e}", bin.display()))?;
    status.success().then_some(()).ok_or_else(|| "--init-db failed".to_owned())
}

fn msg(chat: &str, sender: &str, text: &str, ts: u64) -> Value {
    json!({
        "guid": "", "chat_id": chat, "sender": sender, "text": text, "subject": null, "timestamp_ns": ts,
        "is_from_me": sender == ME, "verified": null, "reply_to_guid": null, "effect_id": null,
        "is_audio_message": false, "attachments": [], "reactions": [], "edits": [], "unsent": false,
        "delivered_by": [], "read_by": [], "played_by": []
    })
}

fn with(mut base: Value, patch: Value) -> Value {
    if let (Some(b), Some(p)) = (base.as_object_mut(), patch.as_object()) {
        b.extend(p.clone());
    }
    base
}

fn conv(id: &str, name: Option<&str>, participants: &[&str], unread: u64) -> Value {
    json!({
        "id": id, "display_name": name, "participants": participants, "group_version": null,
        "group_photo_guid": null, "last_message_ns": null, "unread_count": unread
    })
}

/// A small store that uses every feature the importer maps.
fn sample_store() -> Value {
    let attachment = json!({
        "guid": "IMG_1.HEIC", "filename": "IMG_1.HEIC", "mime_type": "image/heic", "uti": "public.heic",
        "mmcs_url": "https://example.invalid/blob", "mmcs_owner": "owner", "size": 4096, "local_path": null,
        "decryption_key_hex": "DECRYPTION-KEY-MARKER"
    });
    json!({
        "schema_version": 1,
        "conversations": {
            ANA: conv(ANA, None, &[ANA, ME], 2),
            GROUP: conv(GROUP, Some("Weekend Hike"), &[ANA, BO, ME], 0),
            "iMessage;+;chat77": conv("iMessage;+;chat77", None, &[ANA, BO, ME], 1),
            BO: conv(BO, None, &[BO, "2"], 0),
            "broken": 17
        },
        "messages": {
            "M-0001": msg(ANA, ANA, "Hello there", T0),
            "M-0002": with(msg(ANA, ME, "Hi Ana", T0 + MIN), json!({
                "delivered_by": [ANA], "read_by": [ANA], "reply_to_guid": "p:0/m-0001",
                "reactions": [
                    {"sender": ANA, "reaction_label": "Heart", "part_index": 0, "removed": false, "timestamp_ns": T0 + 2 * MIN},
                    {"sender": ANA, "reaction_label": "Like", "part_index": 0, "removed": false, "timestamp_ns": T0 + 2 * MIN},
                    {"sender": ANA, "reaction_label": "Like", "part_index": 0, "removed": true, "timestamp_ns": T0 + 3 * MIN},
                    {"sender": BO, "reaction_label": "Emoji(\"🔥\")", "part_index": 0, "removed": false, "timestamp_ns": null}
                ]
            })),
            "M-0003": with(msg(ANA, ANA, "Final text", T0 + 4 * MIN), json!({
                "edits": [{"text": "First text", "part_index": 0, "timestamp_ns": T0 + 5 * MIN}]
            })),
            "M-0004": with(msg(GROUP, BO, "\u{FFFC}", T0 + 6 * MIN), json!({"attachments": [attachment, attachment]})),
            "M-0005": with(msg(GROUP, ME, "gone", T0 + 7 * MIN), json!({"unsent": true})),
            // Cocoa seconds, alias chat id.
            "M-0006": msg("iMessage;+;chat77", ANA, "From the alias", T0 / 1_000_000_000 - 978_307_200 + 600),
            "M-0007": with(msg(BO, BO, "", T0 + 8 * MIN), json!({
                "text": null, "is_audio_message": true,
                "attachments": [{"guid": "a", "filename": "Audio Message.caf", "mime_type": "audio/x-caf", "size": 10}]
            })),
            "M-0008": msg(BO, BO, "", T0 + 9 * MIN),
            "M-0009": {"guid": "M-0009", "chat_id": 5}
        },
        "sync_tokens_b64": {"zone": "SYNC-TOKEN-MARKER"},
        "messenger_state": {"tetra_sessions": "RATCHET-MARKER"}
    })
}

fn sample() -> Scratch {
    let s = Scratch::new();
    s.write(STORE, &sample_store());
    s.write(CONTACTS, &json!({
        ANA: {"uri": ANA, "display_name": "Ana Example", "nickname": null, "avatar_path": null, "color_seed": 1},
        "mailto:Bo@example.com": {"uri": "mailto:Bo@example.com", "display_name": "Bo", "color_seed": 2}
    }));
    s.write(UI_STATE, &json!({
        "pinned_chat_ids": ["iMessage;+;chat77", BO], "muted_chat_ids": [BO], "appearance": "Dark",
        "drafts": {ANA: {"text": "unfinished"}, BO: {"text": "edit", "editing_guid": "M-0007"}}
    }));
    s.write(DELETED, &json!([]));
    s.write(ALIASES, &json!({"version": 1, "backfill_complete": true, "aliases": {"iMessage;+;chat77": GROUP}}));
    s.write(CONFIG, &json!({"default_handle": ME, "service_certs": {"x": [1, 2]}}));
    s
}

fn snapshot_dir(dir: &Path) -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
    let mut out: Vec<_> = SOURCES
        .iter()
        .map(|f| dir.join(f))
        .filter(|p| p.exists())
        .map(|p| {
            let modified = fs::metadata(&p).and_then(|m| m.modified()).expect("mtime");
            (p.display().to_string(), fs::read(&p).expect("read"), modified)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn imports_every_mapped_field_and_leaves_the_sources_untouched() {
    let s = sample();
    let before = snapshot_dir(&s.0);
    let r = s.import();
    assert_eq!(snapshot_dir(&s.0), before);
    assert!(r.found && !r.up_to_date && r.warnings.is_empty(), "{r:?}");
    assert_eq!((r.changes.chats_added, r.changes.messages_added), (3, 7), "{r:?}");
    assert_eq!((r.damaged, r.empty), (2, 1));
    assert_eq!(r.self_handle.as_deref(), Some(ME));

    // Titles, names, pins, drafts.
    let title = |id: &str| s.sql::<String>(&format!("SELECT display_title FROM conversations WHERE chat_id='{id}'"));
    assert_eq!((title(ANA), title(BO), title(GROUP)), ("Ana Example".into(), "Bo".into(), "Weekend Hike".into()));
    assert_eq!(s.sql::<String>("SELECT group_concat(chat_id, ',') FROM (SELECT chat_id FROM conversations WHERE is_pinned ORDER BY pin_order)"), format!("{GROUP},{BO}"));
    assert_eq!(s.sql::<i64>("SELECT unread_count FROM conversations WHERE is_group"), 1);
    assert_eq!(s.sql::<String>("SELECT group_concat(chat_id) FROM conversations WHERE is_muted"), BO);
    assert_eq!(s.sql::<String>("SELECT group_concat(draft_text, '') FROM conversations"), "unfinished");
    assert_eq!(s.sql::<String>("SELECT participants_json FROM conversations WHERE is_group"), json!([ANA, BO]).to_string());
    assert_eq!(s.sql::<String>(&format!("SELECT last_preview FROM conversations WHERE chat_id='{BO}'")), "Audio Message");
    assert_eq!(s.sql::<String>("SELECT display_name FROM contact_names WHERE handle='mailto:bo@example.com'"), "Bo");

    // Messages.
    assert_eq!(s.sql::<i64>("SELECT ts_ns FROM messages WHERE guid='M-0006'"), (T0 + 10 * MIN) as i64);
    assert_eq!(s.sql::<String>("SELECT chat_id FROM messages WHERE guid='M-0006'"), GROUP);
    assert_eq!(s.sql::<String>("SELECT reply_to_guid || delivery_state FROM messages WHERE guid='M-0002'"), "M-0001read");
    assert_eq!(s.sql::<String>("SELECT group_concat(reaction_key || removed) FROM (SELECT * FROM tapbacks ORDER BY reaction_key)"), "classic:heart0,classic:like1,emoji:🔥0");
    assert_eq!(s.sql::<String>("SELECT m.text || '<' || e.text FROM messages m JOIN message_edits e ON e.msg_guid = m.guid"), "Final text<First text");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM attachments WHERE msg_guid='M-0004' AND kind='photo' AND size_bytes=4096"), 2);
    assert_eq!(
        s.sql::<i64>("SELECT count(*) FROM attachments WHERE msg_guid='M-0007' AND kind='audio' AND filename='Audio Message.caf'"),
        1
    );
    assert_eq!(s.sql::<String>("SELECT unsend_state || text FROM messages WHERE guid='M-0005'"), "unsent");

    // Full-text search and general health.
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'hello'"), 1);
    assert_eq!(s.sql::<String>("PRAGMA integrity_check"), "ok");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM pragma_foreign_key_check"), 0);

    // No credentials cross over.
    for entry in fs::read_dir(&s.0).expect("dir").flatten() {
        if entry.file_name().to_string_lossy().starts_with("enclave-stage2.db") {
            let bytes = fs::read(entry.path()).expect("read db");
            for marker in ["DECRYPTION-KEY-MARKER", "SYNC-TOKEN-MARKER", "RATCHET-MARKER", "example.invalid"] {
                assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()), "{marker} leaked");
            }
        }
    }
}

#[test]
fn repeats_are_instant_and_only_changes_are_applied() {
    let s = sample();
    s.import();
    let again = s.import();
    assert!(again.up_to_date);
    assert_eq!(again.self_handle.as_deref(), Some(ME));

    // Things the user did in Enclave meanwhile.
    s.exec(&format!(
        "UPDATE conversations SET unread_count = 0, draft_text = 'mine' WHERE chat_id = '{ANA}';
         UPDATE conversations SET is_muted = 0 WHERE chat_id = '{BO}';"
    ));

    // Stage 1 ran in between: a new message, an edit, an unsend, one more unread.
    let mut store = sample_store();
    store["messages"]["M-0100"] = msg(ANA, ANA, "Newer", T0 + 60 * MIN);
    store["messages"]["M-0003"]["text"] = json!("Edited again");
    store["messages"]["M-0001"]["unsent"] = json!(true);
    store["conversations"][ANA]["unread_count"] = json!(3);
    s.write(STORE, &store);
    let r = s.import();
    assert_eq!((r.changes.chats_added, r.changes.messages_added, r.changes.messages_updated), (0, 1, 2));
    assert_eq!(s.sql::<String>("SELECT text FROM messages WHERE guid='M-0003'"), "Edited again");
    assert_eq!(s.sql::<String>("SELECT unsend_state || text FROM messages WHERE guid='M-0001'"), "unsent");
    assert_eq!(
        s.sql::<String>(&format!("SELECT unread_count || draft_text || last_preview FROM conversations WHERE chat_id='{ANA}'")),
        "1mineNewer"
    );
    assert!(!s.sql::<bool>(&format!("SELECT is_muted FROM conversations WHERE chat_id='{BO}'")));
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'hello OR final'"), 0);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM message_edits"), 1);
    assert_eq!(s.sql::<String>("PRAGMA integrity_check"), "ok");
}

#[test]
fn deletions_follow_stage1_and_purged_chats_stay_gone() {
    let s = sample();
    s.write(DELETED, &json!([BO]));
    s.import();
    assert_eq!(s.sql::<String>("SELECT group_concat(chat_id) FROM conversations WHERE deleted_at_unix_s > 0"), BO);

    // Enclave purges it; a later import of the same history must not bring it back.
    s.exec(&format!("PRAGMA foreign_keys = ON; DELETE FROM conversations WHERE chat_id = '{BO}'"));
    s.write(UI_STATE, &json!({}));
    s.import();
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM conversations"), 2);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM conversations WHERE is_pinned"), 0);

    // A new message does, with only that message.
    let mut store = sample_store();
    store["messages"]["M-0200"] = msg(BO, BO, "Back again", T0 + 90 * MIN);
    s.write(STORE, &store);
    s.write(DELETED, &json!([]));
    s.import();
    assert_eq!(s.sql::<String>(&format!("SELECT group_concat(text) FROM messages WHERE chat_id='{BO}'")), "Back again");
}

#[test]
fn missing_or_damaged_side_files_keep_what_is_known() {
    let s = sample();
    s.import();
    fs::write(s.0.join(CONTACTS), "{\"half").expect("write");
    fs::remove_file(s.0.join(UI_STATE)).expect("rm");
    let mut store = sample_store();
    store["messages"]["M-0300"] = msg(ANA, ANA, "More", T0 + 61 * MIN);
    s.write(STORE, &store);
    let r = s.import();
    assert_eq!((r.changes.messages_added, r.warnings.len()), (1, 1), "{:?}", r.warnings);
    assert_eq!(s.sql::<String>(&format!("SELECT display_title FROM conversations WHERE chat_id='{ANA}'")), "Ana Example");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM conversations WHERE is_pinned"), 2);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM contact_names"), 2);

    // A damaged store is an error and changes nothing.
    fs::write(s.0.join(STORE), "{\"messages\": {\"x\"").expect("write");
    let err = import_stage1(&s.0, &s.db(), None, init_db).expect_err("damaged store");
    assert!(err.contains("store.json is not readable"), "{err}");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM messages"), 8);

    // Without Stage 1 the store simply stays as it is.
    fs::remove_file(s.0.join(STORE)).expect("rm");
    let r = s.import();
    assert!(!r.found && r.self_handle.as_deref() == Some(ME));
}

#[test]
fn refuses_unknown_schemas_and_oversized_or_special_files() {
    let s = sample();
    init_db(&s.db()).expect("init");
    s.exec("PRAGMA user_version = 99");
    assert!(import_stage1(&s.0, &s.db(), None, |_| Ok(())).is_err_and(|e| e.contains("schema version 99")));

    let big = s.0.join("big");
    fs::File::create(&big).and_then(|f| f.set_len(source::MAX_STAGE1_FILE_BYTES + 1)).expect("sparse");
    assert!(read_stage1_file(&big).is_err_and(|e| e.contains("256 MiB")));
    assert!(read_stage1_file(&s.0).is_err());
    assert!(read_stage1_file(&s.0.join("absent")).is_ok_and(|f| f.is_none()));
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_daemon(s: &Scratch, own: &str) -> (Daemon, PathBuf) {
    let sock = s.0.join("imagent.sock");
    let _ = fs::remove_file(&sock);
    let child = Command::new(imagent_bin())
        .args(["--daemon", "--view-only", "--self", own, "--socket"])
        .arg(&sock)
        .arg("--db")
        .arg(s.db())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn imagent");
    let guard = Daemon(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while UnixStream::connect(&sock).is_err() {
        assert!(Instant::now() < deadline, "imagent did not come up");
        std::thread::sleep(Duration::from_millis(10));
    }
    (guard, sock)
}

fn rpc(sock: &Path, request: &Value) -> Value {
    let mut conn = UnixStream::connect(sock).expect("connect");
    writeln!(conn, "{request}").expect("send");
    let mut line = String::new();
    BufReader::new(conn).read_line(&mut line).expect("reply");
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {}", &line[..line.len().min(400)]))
}

fn find<'a>(list: &'a Value, key: &str, want: &str) -> &'a Value {
    list.as_array()
        .and_then(|l| l.iter().find(|x| x[key] == want))
        .unwrap_or_else(|| panic!("no {key}={want} in {list}"))
}

#[test]
fn imagent_serves_the_imported_history() {
    let s = sample();
    let report = s.import();
    let (daemon, sock) = start_daemon(&s, report.self_handle.as_deref().expect("self"));

    let snap = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": "", "limit": 50}));
    assert_eq!(snap["ok"], true, "{snap}");
    assert_eq!(snap["pinned_chat_ids"], json!([GROUP, BO]));
    assert_eq!(snap["loaded_chat_id"], GROUP, "most recent chat is opened");
    assert_eq!(snap["contact_names"][ANA], "Ana Example");
    assert_eq!(find(&snap["chats"], "id", ANA)["display_title"], "Ana Example");
    let photo = find(&snap["messages"], "guid", "M-0004");
    assert_eq!(photo["attachments"][0]["filename"], "IMG_1.HEIC");

    let ana = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": ANA, "limit": 50}));
    let mine = find(&ana["messages"], "guid", "M-0002");
    assert_eq!((&mine["is_from_me"], &mine["delivery"]), (&json!(true), &json!("read")));
    assert_eq!(mine["reactions"].as_array().map(Vec::len), Some(2), "{mine}");
    assert_eq!(mine["reply_to_guid"], "M-0001");

    let bo = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": BO, "limit": 50}));
    assert_eq!(find(&bo["messages"], "guid", "M-0007")["has_audio"], true, "voice payload decodes");

    // Without a connection a send fails, says so, and is not kept for a surprise delivery later.
    let sent = rpc(&sock, &json!({"op": "send_message", "guid": "OUT-1", "chat_id": ANA, "text": "nope"}));
    assert_ne!(sent["ok"], true, "{sent}");
    let ana = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": ANA, "limit": 50}));
    assert_eq!(find(&ana["messages"], "guid", "OUT-1")["delivery"], "failed");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM outbox_escrow WHERE state = 'queued'"), 0);

    // The daemon's own writes and the next import share the database cleanly.
    rpc(&sock, &json!({"op": "mark_read", "chat_id": ANA, "local_only": true}));
    drop(daemon);
    assert_eq!(s.sql::<String>("PRAGMA integrity_check"), "ok");
    assert_eq!(s.sql::<i64>(&format!("SELECT unread_count FROM conversations WHERE chat_id='{ANA}'")), 0);
    let mut store = sample_store();
    store["messages"]["M-0400"] = msg(ANA, ANA, "After the daemon", T0 + 99 * MIN);
    s.write(STORE, &store);
    assert_eq!(s.import().changes.messages_added, 1);
    let (_daemon, sock) = start_daemon(&s, ME);
    let snap = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": "", "limit": 50}));
    assert_eq!(snap["loaded_chat_id"], ANA);
    assert_eq!(find(&snap["messages"], "guid", "M-0400")["text"], "After the daemon");
}

#[test]
fn downloaded_files_and_contact_pictures_are_linked_by_bare_name() {
    let s = sample();
    let folder = s.0.join("attachments");
    let avatars = s.0.join("avatars");
    fs::create_dir_all(&folder).expect("dir");
    fs::create_dir_all(&avatars).expect("dir");
    image::RgbImage::new(64, 48).save(folder.join("M-0001_0_lake.png")).expect("picture");
    image::RgbImage::new(8, 8).save(avatars.join("avatar_00ff.png")).expect("picture");
    fs::write(s.0.join("outside.png"), b"x").expect("file");
    let file = |name: &str, path: Option<String>| json!({
        "guid": name, "filename": name, "mime_type": "image/png", "uti": "public.png", "size": 9, "local_path": path
    });
    let mut store = sample_store();
    store["messages"]["M-0001"]["attachments"] = json!([
        file("lake.png", Some(folder.join("M-0001_0_lake.png").display().to_string())),
        file("gone.png", Some(folder.join("M-0001_1_gone.png").display().to_string())),
        file("outside.png", Some(folder.join("../outside.png").display().to_string())),
        file("never.png", None)
    ]);
    s.write(STORE, &store);
    s.write(CONTACTS, &json!({
        ANA: {"uri": ANA, "display_name": "Ana Example", "avatar_path": avatars.join("avatar_00ff.png")},
        BO: {"uri": BO, "display_name": "Bo", "avatar_path": "/etc/passwd"}
    }));
    let r = s.import();
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(
        s.sql::<String>("SELECT group_concat(filename || '=' || local_name || ':' || width_px || 'x' || height_px || ':' || mmcs_state, ' ')
                         FROM (SELECT * FROM attachments WHERE msg_guid='M-0001' ORDER BY part_index)"),
        "lake.png=M-0001_0_lake.png:64x48:available gone.png=:0x0:pending outside.png=:0x0:pending never.png=:0x0:pending"
    );
    assert_eq!(s.sql::<String>("SELECT group_concat(handle || '=' || file_name) FROM contact_avatars"), format!("{ANA}=avatar_00ff.png"));
}

#[test]
fn voice_message_audio_attachment_is_preserved_and_backfilled_on_version_bump() {
    let s = sample();
    let folder = s.0.join("attachments");
    fs::create_dir_all(&folder).expect("dir");
    let caf_file = folder.join("M-0007_0_Audio_Message.caf");
    fs::write(&caf_file, b"caff\x00\x01\x00\x00desc").expect("write caf");

    let mut store = sample_store();
    store["messages"]["M-0007"]["attachments"] = json!([{
        "guid": "a",
        "filename": "Audio Message.caf",
        "mime_type": "audio/x-caf",
        "uti": "com.apple.coreaudio-format",
        "size": 12,
        "local_path": caf_file.display().to_string()
    }]);
    s.write(STORE, &store);

    let report = s.import();
    assert!(report.warnings.is_empty(), "{report:?}");
    assert_eq!(
        s.sql::<String>(
            "SELECT filename || '=' || kind || ':' || local_name || ':' || mmcs_state
             FROM attachments WHERE msg_guid='M-0007'"
        ),
        "Audio Message.caf=audio:M-0007_0_Audio_Message.caf:available"
    );

    // Verify enclave-imagent exposes both `has_audio` and the playable attachment row.
    let (daemon, sock) = start_daemon(&s, report.self_handle.as_deref().expect("self"));
    let bo = rpc(&sock, &json!({"op": "get_snapshot", "chat_id": BO, "limit": 50}));
    let voice = find(&bo["messages"], "guid", "M-0007");
    assert_eq!(voice["has_audio"], true);
    assert_eq!(voice["attachments"][0]["kind"], "audio");
    assert_eq!(voice["attachments"][0]["local_name"], "M-0007_0_Audio_Message.caf");
    drop(daemon);

    // Simulate an older IMPORT_VERSION=3 database that lacked the audio attachment row:
    // re-importing must cleanly backfill the row without duplicating M-0007.
    s.exec(
        "DELETE FROM attachments WHERE msg_guid = 'M-0007';
         UPDATE stage1_import_messages SET fingerprint = fingerprint - 1 WHERE guid = 'M-0007';
         UPDATE stage1_import_meta SET value = '3|old' WHERE key = 'watermark';",
    );
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM attachments WHERE msg_guid='M-0007'"), 0);
    let backfill = s.import();
    assert!(!backfill.up_to_date);
    assert_eq!(backfill.changes.messages_added, 0);
    assert_eq!(backfill.changes.messages_updated, 1);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM messages WHERE guid='M-0007'"), 1);
    assert_eq!(
        s.sql::<String>(
            "SELECT kind || ':' || local_name || ':' || mmcs_state
             FROM attachments WHERE msg_guid='M-0007'"
        ),
        "audio:M-0007_0_Audio_Message.caf:available"
    );
}
