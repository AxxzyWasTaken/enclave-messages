//! Applies an import plan to `enclave-stage2.db` in one transaction.
//!
//! The store belongs to `enclave-imagent`: it creates the schema, and this module only touches rows
//! that came from Stage 1. What Stage 1 last said about a chat is remembered in
//! `stage1_import_chats`, so a later import applies what changed there and leaves everything the
//! user did in Enclave alone.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};

use super::handles::ContactBook;
use super::plan::{ChatRow, MessageRow, Plan, Prefs};

/// `user_version` written by `enclave-imagent`.
const STORE_SCHEMA_VERSION: i64 = 1;

const IMPORT_TABLES: &str = "
    CREATE TABLE IF NOT EXISTS stage1_import_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS stage1_import_messages (
        guid TEXT PRIMARY KEY, fingerprint INTEGER NOT NULL, owned INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS stage1_import_chats (
        chat_id TEXT PRIMARY KEY, title TEXT NOT NULL, participants TEXT NOT NULL, is_group INTEGER NOT NULL,
        muted INTEGER NOT NULL, deleted INTEGER NOT NULL, unread INTEGER NOT NULL, draft TEXT NOT NULL,
        last_ns INTEGER NOT NULL) WITHOUT ROWID;";

const META_WATERMARK: &str = "watermark";
const META_SELF: &str = "self_handle";
const META_PINNED: &str = "pinned";

pub struct ImportDb {
    conn: Connection,
}

/// What one import changed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Changes {
    pub chats_added: usize,
    pub messages_added: usize,
    pub messages_updated: usize,
}

/// Everything besides the plan that an import writes. `None` means the Stage 1 file was missing or
/// unreadable: what an earlier import stored is then kept.
pub struct Extras<'a> {
    pub contacts: Option<&'a ContactBook>,
    pub prefs: Option<&'a Prefs>,
    pub deleted: Option<&'a HashSet<String>>,
    pub self_handle: Option<&'a str>,
    pub watermark: &'a str,
    pub now_unix_s: i64,
}

fn sql_err(e: rusqlite::Error) -> String {
    format!("enclave-stage2.db: {e}")
}

impl ImportDb {
    /// Open an existing store. Fails when its schema is not the one this importer writes.
    pub fn open(path: &Path) -> Result<Self, String> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(path, flags).map_err(sql_err)?;
        conn.busy_timeout(Duration::from_secs(3)).map_err(sql_err)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF; PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY; PRAGMA cache_size = -65536;",
        )
        .map_err(sql_err)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(sql_err)?;
        if version != STORE_SCHEMA_VERSION {
            return Err(format!("enclave-stage2.db has schema version {version}, expected {STORE_SCHEMA_VERSION}"));
        }
        conn.set_prepared_statement_cache_capacity(48);
        Ok(Self { conn })
    }

    fn meta(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value FROM stage1_import_meta WHERE key = ?1", [key], |r| r.get(0))
            .ok()
    }

    pub fn watermark(&self) -> Option<String> {
        self.meta(META_WATERMARK)
    }

    pub fn self_handle(&self) -> Option<String> {
        self.meta(META_SELF)
    }

    /// Names stored by an earlier import.
    pub fn contact_names(&self) -> Result<Vec<(String, String)>, String> {
        let mut st = self.conn.prepare("SELECT handle, display_name FROM contact_names").map_err(sql_err)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    /// Write the whole plan, or nothing.
    pub fn apply(&mut self, plan: &Plan, extras: &Extras<'_>) -> Result<Changes, String> {
        self.apply_inner(plan, extras).map_err(sql_err)
    }

    fn apply_inner(&mut self, plan: &Plan, x: &Extras<'_>) -> rusqlite::Result<Changes> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(IMPORT_TABLES)?;
        let mut out = Changes::default();

        let known: HashMap<String, (i64, bool)> = tx
            .prepare("SELECT guid, fingerprint, owned FROM stage1_import_messages")?
            .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))?
            .collect::<Result<_, _>>()?;
        let mut newest_new: HashMap<&str, i64> = HashMap::new();
        for m in plan.messages.iter().filter(|m| !known.contains_key(&m.guid)) {
            newest_new.insert(&m.chat_id, m.ts_ns);
        }

        let mut open_chats: HashSet<&str> = HashSet::with_capacity(plan.chats.len());
        for chat in &plan.chats {
            let new_ts = newest_new.get(chat.chat_id.as_str()).copied();
            if apply_chat(&tx, chat, new_ts, x, &mut out)? {
                open_chats.insert(&chat.chat_id);
            }
        }
        for m in plan.messages.iter().filter(|m| open_chats.contains(m.chat_id.as_str())) {
            match known.get(&m.guid) {
                Some((fp, _)) if *fp == m.fingerprint => {}
                Some((_, true)) => {
                    if update_message(&tx, m)? {
                        out.messages_updated += 1;
                    }
                }
                Some((_, false)) => {}
                None => {
                    let added = insert_message(&tx, m)?;
                    out.messages_added += usize::from(added);
                }
            }
        }
        drop_absorbed_chats(&tx, plan)?;
        if let Some(prefs) = x.prefs {
            apply_pins(&tx, &prefs.pinned)?;
        }
        if let Some(contacts) = x.contacts {
            store_contact_names(&tx, plan, contacts)?;
        }
        set_meta(&tx, META_WATERMARK, x.watermark)?;
        if let Some(own) = x.self_handle {
            set_meta(&tx, META_SELF, own)?;
        }
        tx.commit()?;
        Ok(out)
    }
}

fn set_meta(tx: &Transaction<'_>, key: &str, value: &str) -> rusqlite::Result<()> {
    tx.execute("INSERT OR REPLACE INTO stage1_import_meta (key, value) VALUES (?1, ?2)", [key, value])?;
    Ok(())
}

/// What Stage 1 said about a chat at the previous import.
struct LastSeen {
    title: String,
    participants: String,
    is_group: bool,
    muted: bool,
    deleted: bool,
    unread: i64,
    draft: String,
    last_ns: i64,
}

/// Returns whether messages may be written to this chat.
fn apply_chat(
    tx: &Transaction<'_>,
    c: &ChatRow,
    newest_new_ts: Option<i64>,
    x: &Extras<'_>,
    out: &mut Changes,
) -> rusqlite::Result<bool> {
    let seen = tx
        .prepare_cached(
            "SELECT title, participants, is_group, muted, deleted, unread, draft, last_ns
             FROM stage1_import_chats WHERE chat_id = ?1",
        )?
        .query_row([&c.chat_id], |r| {
            Ok(LastSeen {
                title: r.get(0)?,
                participants: r.get(1)?,
                is_group: r.get(2)?,
                muted: r.get(3)?,
                deleted: r.get(4)?,
                unread: r.get(5)?,
                draft: r.get(6)?,
                last_ns: r.get(7)?,
            })
        })
        .optional()?;
    let exists: bool = tx
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM conversations WHERE chat_id = ?1)")?
        .query_row([&c.chat_id], |r| r.get(0))?;

    let muted = match x.prefs {
        Some(p) => p.muted.contains(&c.chat_id),
        None => seen.as_ref().is_some_and(|s| s.muted),
    };
    let deleted = match x.deleted {
        Some(d) => d.contains(&c.chat_id),
        None => seen.as_ref().is_some_and(|s| s.deleted),
    };
    let (draft, draft_subject) = match x.prefs {
        Some(p) => p.drafts.get(&c.chat_id).cloned().unwrap_or_default(),
        None => (seen.as_ref().map(|s| s.draft.clone()).unwrap_or_default(), String::new()),
    };

    if !exists {
        // Enclave purges a deleted chat for good after 30 days. Only newer messages bring it back.
        if seen.as_ref().is_some_and(|s| newest_new_ts.is_none_or(|ts| ts <= s.last_ns)) {
            return Ok(false);
        }
        tx.prepare_cached(
            "INSERT INTO conversations (chat_id, display_title, service, encryption, is_group, participants_json,
                is_known_sender, is_muted, draft_text, draft_subject, unread_count, last_message_ns, last_preview,
                deleted_at_unix_s)
             VALUES (?1, ?2, 'imessage', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?
        .execute(params![
            c.chat_id,
            c.title,
            c.encryption,
            c.is_group,
            c.participants_json,
            c.is_known,
            muted,
            draft,
            draft_subject,
            c.unread,
            c.last_ns,
            c.preview,
            deleted.then_some(x.now_unix_s),
        ])?;
        out.chats_added += 1;
    } else {
        update_chat(tx, c, seen.as_ref(), (muted, deleted), (&draft, &draft_subject), newest_new_ts, x.now_unix_s)?;
    }

    tx.prepare_cached(
        "INSERT OR REPLACE INTO stage1_import_chats
            (chat_id, title, participants, is_group, muted, deleted, unread, draft, last_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?
    .execute(params![
        c.chat_id,
        c.title,
        c.participants_json,
        c.is_group,
        muted,
        deleted,
        c.unread,
        draft,
        c.last_ns.max(newest_new_ts.unwrap_or(0)),
    ])?;
    Ok(true)
}

/// Apply only what Stage 1 changed since the last import.
fn update_chat(
    tx: &Transaction<'_>,
    c: &ChatRow,
    seen: Option<&LastSeen>,
    (muted, deleted): (bool, bool),
    (draft, draft_subject): (&str, &str),
    newest_new_ts: Option<i64>,
    now_unix_s: i64,
) -> rusqlite::Result<()> {
    let id = c.chat_id.as_str();
    tx.prepare_cached(
        "UPDATE conversations SET last_preview = ?2, last_message_ns = ?3 WHERE chat_id = ?1 AND last_message_ns <= ?3",
    )?
    .execute(params![id, c.preview, c.last_ns])?;
    if c.is_known {
        tx.prepare_cached("UPDATE conversations SET is_known_sender = 1 WHERE chat_id = ?1 AND is_known_sender = 0")?
            .execute([id])?;
    }
    if c.encryption != "unknown" {
        tx.prepare_cached("UPDATE conversations SET encryption = ?2 WHERE chat_id = ?1 AND encryption = 'unknown'")?
            .execute([id, c.encryption])?;
    }
    // New messages bring a chat back that was deleted in Enclave before they arrived.
    if let (Some(ts), false) = (newest_new_ts, deleted) {
        tx.prepare_cached("UPDATE conversations SET deleted_at_unix_s = NULL WHERE chat_id = ?1 AND deleted_at_unix_s < ?2")?
            .execute(params![id, ts / 1_000_000_000])?;
    }

    // A chat Enclave created by itself keeps its own details.
    let Some(s) = seen else { return Ok(()) };
    if s.title != c.title {
        tx.execute("UPDATE conversations SET display_title = ?2 WHERE chat_id = ?1", [id, &c.title])?;
    }
    if s.participants != c.participants_json || s.is_group != c.is_group {
        tx.execute(
            "UPDATE conversations SET participants_json = ?2, is_group = ?3 WHERE chat_id = ?1",
            params![id, c.participants_json, c.is_group],
        )?;
    }
    if s.muted != muted {
        tx.execute("UPDATE conversations SET is_muted = ?2 WHERE chat_id = ?1", params![id, muted])?;
    }
    if s.deleted != deleted {
        tx.execute(
            "UPDATE conversations SET deleted_at_unix_s = CASE WHEN ?2 THEN coalesce(deleted_at_unix_s, ?3) END WHERE chat_id = ?1",
            params![id, deleted, now_unix_s],
        )?;
    }
    if c.unread > s.unread {
        tx.execute(
            "UPDATE conversations SET unread_count = min(unread_count + ?2, ?3) WHERE chat_id = ?1",
            params![id, c.unread - s.unread, c.unread],
        )?;
    } else if c.unread < s.unread {
        tx.execute(
            "UPDATE conversations SET unread_count = min(unread_count, ?2) WHERE chat_id = ?1",
            params![id, c.unread],
        )?;
    }
    if s.draft != draft {
        tx.execute(
            "UPDATE conversations SET draft_text = ?2, draft_subject = ?3 WHERE chat_id = ?1",
            [id, draft, draft_subject],
        )?;
    }
    Ok(())
}

fn insert_message(tx: &Transaction<'_>, m: &MessageRow) -> rusqlite::Result<bool> {
    let added = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO messages (guid, chat_id, sender, is_from_me, service, ts_ns, text, subject,
                reply_to_guid, audio_json, audio_kept, unsend_state, delivery_state)
             VALUES (?1, ?2, ?3, ?4, 'imessage', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?
        .execute(params![
            m.guid,
            m.chat_id,
            m.sender,
            m.is_from_me,
            m.ts_ns,
            m.text,
            m.subject,
            m.reply_to_guid,
            m.audio_json,
            !m.audio_json.is_empty(),
            unsend_tag(m),
            m.delivery,
        ])?
        == 1;
    if added {
        write_parts(tx, m)?;
    }
    remember_message(tx, m, added)?;
    Ok(added)
}

fn update_message(tx: &Transaction<'_>, m: &MessageRow) -> rusqlite::Result<bool> {
    let current: Option<(String, String)> = tx
        .prepare_cached("SELECT unsend_state, delivery_state FROM messages WHERE guid = ?1")?
        .query_row([&m.guid], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((unsend, delivery)) = current else {
        return Ok(false);
    };
    // An unsent message stays unsent, and its content stays gone.
    let changed = unsend == "active";
    if changed {
        let delivery = if delivery_rank(m.delivery) > delivery_rank(&delivery) { m.delivery } else { &delivery };
        tx.prepare_cached(
            "UPDATE messages SET chat_id = ?2, sender = ?3, is_from_me = ?4, ts_ns = ?5, text = ?6, subject = ?7,
                reply_to_guid = ?8, audio_json = ?9, unsend_state = ?10, delivery_state = ?11 WHERE guid = ?1",
        )?
        .execute(params![
            m.guid,
            m.chat_id,
            m.sender,
            m.is_from_me,
            m.ts_ns,
            m.text,
            m.subject,
            m.reply_to_guid,
            m.audio_json,
            unsend_tag(m),
            delivery,
        ])?;
        // Preserve any attachments already downloaded by Enclave 2 that Stage 1 still marked pending.
        let mut preserved: HashMap<i64, (String, u32, u32)> = HashMap::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT part_index, local_name, width_px, height_px FROM attachments WHERE msg_guid = ?1 AND local_name != ''",
            )?;
            let rows = stmt.query_map([&m.guid], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2).unwrap_or(0),
                    r.get::<_, u32>(3).unwrap_or(0),
                ))
            })?;
            for row in rows {
                let (idx, local_name, w, h) = row?;
                preserved.insert(idx, (local_name, w, h));
            }
        }
        tx.prepare_cached("DELETE FROM message_edits WHERE msg_guid = ?1")?.execute([&m.guid])?;
        tx.prepare_cached("DELETE FROM attachments WHERE msg_guid = ?1")?.execute([&m.guid])?;
        write_parts(tx, m)?;
        for (idx, (local_name, w, h)) in preserved {
            tx.prepare_cached(
                "UPDATE attachments
                 SET local_name = CASE WHEN local_name = '' THEN ?3 ELSE local_name END,
                     width_px = CASE WHEN width_px = 0 THEN ?4 ELSE width_px END,
                     height_px = CASE WHEN height_px = 0 THEN ?5 ELSE height_px END,
                     mmcs_state = CASE WHEN local_name = '' THEN 'available' ELSE mmcs_state END
                 WHERE msg_guid = ?1 AND part_index = ?2",
            )?
            .execute(params![m.guid, idx, local_name, w, h])?;
        }
    }
    remember_message(tx, m, true)?;
    Ok(changed)
}

fn write_parts(tx: &Transaction<'_>, m: &MessageRow) -> rusqlite::Result<()> {
    for (i, (text, at_ns)) in (1_i64..).zip(&m.edits) {
        tx.prepare_cached(
            "INSERT INTO message_edits (msg_guid, edit_seq, text, edited_at_ns) VALUES (?1, ?2, ?3, ?4)",
        )?
        .execute(params![m.guid, i, text, at_ns])?;
    }
    for (i, a) in (0_i64..).zip(&m.attachments) {
        // Stage 1 often uses the file name as the attachment id, so build a unique one. No download
        // address or key is imported, and the transfer is marked blocked.
        tx.prepare_cached(
            "INSERT OR IGNORE INTO attachments
                (guid, msg_guid, part_index, filename, mime_type, uti, kind, size_bytes, auto_download_blocked,
                 local_name, width_px, height_px, mmcs_state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12)",
        )?
        .execute(params![
            format!("{}:{i}", m.guid),
            m.guid,
            i,
            a.filename,
            a.mime_type,
            a.uti,
            a.kind,
            a.size_bytes,
            a.local_name,
            a.size_px.0,
            a.size_px.1,
            if a.local_name.is_empty() { "pending" } else { "available" },
        ])?;
    }
    for t in &m.tapbacks {
        tx.prepare_cached(
            "INSERT INTO tapbacks (target_guid, part_index, sender, reaction_key, amt, emoji, removed, ts_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (target_guid, part_index, sender, reaction_key)
             DO UPDATE SET removed = excluded.removed, ts_ns = excluded.ts_ns WHERE excluded.ts_ns >= ts_ns",
        )?
        .execute(params![
            m.guid,
            t.part_index,
            t.sender,
            t.tapback.key,
            t.tapback.amt,
            t.tapback.emoji,
            t.removed,
            t.ts_ns,
        ])?;
    }
    Ok(())
}

fn remember_message(tx: &Transaction<'_>, m: &MessageRow, owned: bool) -> rusqlite::Result<()> {
    tx.prepare_cached("INSERT OR REPLACE INTO stage1_import_messages (guid, fingerprint, owned) VALUES (?1, ?2, ?3)")?
        .execute(params![m.guid, m.fingerprint, owned])?;
    Ok(())
}

fn unsend_tag(m: &MessageRow) -> &'static str {
    if m.unsent {
        "unsent"
    } else {
        "active"
    }
}

fn delivery_rank(tag: &str) -> u8 {
    match tag {
        "sent" => 1,
        "delivered" => 2,
        "read" => 3,
        "played" | "saved" => 4,
        _ => 0,
    }
}

/// Remove chats imported earlier that Stage 1 has since merged into another one.
fn drop_absorbed_chats(tx: &Transaction<'_>, plan: &Plan) -> rusqlite::Result<()> {
    let current: HashSet<&str> = plan.chats.iter().map(|c| c.chat_id.as_str()).collect();
    let imported: Vec<String> = tx
        .prepare("SELECT chat_id FROM stage1_import_chats")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in imported.iter().filter(|id| !current.contains(id.as_str())) {
        tx.execute(
            "DELETE FROM conversations WHERE chat_id = ?1
                AND NOT EXISTS (SELECT 1 FROM messages WHERE messages.chat_id = ?1)",
            [id],
        )?;
    }
    Ok(())
}

/// Follow Stage 1's pins when they changed there. Chats pinned only in Enclave stay, after them.
fn apply_pins(tx: &Transaction<'_>, pinned: &[String]) -> rusqlite::Result<()> {
    let joined = pinned.join("\n");
    let before: Option<String> = tx
        .query_row("SELECT value FROM stage1_import_meta WHERE key = ?1", [META_PINNED], |r| r.get(0))
        .optional()?;
    if before.as_deref() == Some(joined.as_str()) {
        return Ok(());
    }
    for id in before.iter().flat_map(|b| b.split('\n')).filter(|id| !pinned.iter().any(|p| p == id)) {
        tx.execute("UPDATE conversations SET is_pinned = 0, pin_order = -1 WHERE chat_id = ?1", [id])?;
    }
    tx.execute("UPDATE conversations SET pin_order = pin_order + ?1 WHERE is_pinned = 1", [pinned.len() as i64])?;
    for (i, id) in (0_i64..).zip(pinned) {
        tx.execute("UPDATE conversations SET is_pinned = 1, pin_order = ?2 WHERE chat_id = ?1", params![id, i])?;
    }
    set_meta(tx, META_PINNED, &joined)
}

/// Names and pictures for the handles that appear in a chat, and all other names (the daemon looks them up
/// by exact handle, so alternative spellings of a number are stored too).
fn store_contact_names(tx: &Transaction<'_>, plan: &Plan, contacts: &ContactBook) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM contact_names", [])?;
    let mut put = tx.prepare("INSERT OR REPLACE INTO contact_names (handle, display_name) VALUES (?1, ?2)")?;
    for (handle, name) in contacts.entries() {
        put.execute([handle, name])?;
    }
    let mut seen: HashSet<String> = HashSet::new();
    let participants = plan
        .chats
        .iter()
        .flat_map(|c| serde_json::from_str::<Vec<String>>(&c.participants_json).unwrap_or_default());
    let senders = plan
        .messages
        .iter()
        .flat_map(|m| std::iter::once(&m.sender).chain(m.tapbacks.iter().map(|t| &t.sender)));
    for handle in participants {
        seen.insert(handle.to_lowercase());
    }
    for handle in senders {
        if !seen.contains(handle.as_str()) {
            seen.insert(handle.to_lowercase());
        }
    }
    for handle in &seen {
        if let Some(name) = contacts.name_of(handle) {
            put.execute([handle.as_str(), name])?;
        }
    }
    tx.execute("DELETE FROM contact_avatars", [])?;
    let mut put = tx.prepare("INSERT OR REPLACE INTO contact_avatars (handle, file_name) VALUES (?1, ?2)")?;
    for handle in &seen {
        if let Some(file) = contacts.avatar_of(handle) {
            put.execute([handle.as_str(), file])?;
        }
    }
    Ok(())
}
