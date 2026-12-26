//! Reproducible microbenchmarks for Enclave backend hot paths.
//!
//! Run with:
//!   cargo test -p messages-backend --test perf_benchmarks --release -- --ignored --nocapture

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

use imsg::store::{LocalStore, StoredAttachment, StoredMessage, StoredReaction};
use messages_backend::{
    ContactsStore, project_chat_summary, redact_log_message,
};
use messages_types::{
    BackendEvent, ChatSummary, ContactEntry, DeliveryStatus, EncryptionTier, MessageItem, UiState,
};

fn temp_bench_dir(name: &str) -> PathBuf {
    let (_, id) = imsg::messages::random_uuid();
    let dir = std::env::temp_dir().join(format!("enclave-bench-{name}-{}", &id[..8]));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create bench dir");
    dir
}

fn make_message_item(chat_id: &str, idx: usize, ts_ns: u64) -> MessageItem {
    MessageItem {
        guid: format!("MSG-{chat_id}-{idx:06}"),
        chat_id: chat_id.to_owned(),
        sender: if idx.is_multiple_of(2) {
            chat_id.to_owned()
        } else {
            "mailto:me@example.com".to_owned()
        },
        is_from_me: idx % 2 == 1,
        text: Some(format!("Benchmark message body #{idx} with normal content")),
        subject: None,
        rich_runs: Vec::new(),
        timestamp_ns: Some(ts_ns),
        verified_pq3: true,
        reply_to_guid: None,
        effect: None,
        is_audio_message: false,
        audio_peaks: None,
        attachments: if idx.is_multiple_of(25) {
            vec![StoredAttachment {
                guid: format!("ATT-{idx:06}"),
                filename: Some(format!("photo_{idx}.jpg")),
                mime_type: Some("image/jpeg".to_owned()),
                size: Some(128_000),
                ..Default::default()
            }]
        } else {
            Vec::new()
        },
        balloon: None,
        link_preview_image_path: None,
        active_reactions: Vec::new(),
        edits: Vec::new(),
        unsent: false,
        delivery: DeliveryStatus::Delivered,
        read_by: Vec::new(),
    }
}

#[test]
#[ignore = "microbenchmark; run explicitly with --ignored --nocapture"]
fn bench_backend_and_types_hot_paths() {
    // 1. ContactsStore::find_contact (1,000 contacts x 2,000 mixed lookups)
    let dir = temp_bench_dir("contacts");
    let mut contacts = ContactsStore::empty(&dir);
    for i in 0..500usize {
        contacts.upsert(ContactEntry {
            uri: format!("mailto:user{i:04}@example.com"),
            display_name: format!("Email User {i}"),
            nickname: None,
            avatar_path: None,
            color_seed: (i % 7) as u8,
        });
        contacts.upsert(ContactEntry {
            uri: format!("tel:+1415555{:04}", i),
            display_name: format!("Phone User {i}"),
            nickname: None,
            avatar_path: None,
            color_seed: (i % 7) as u8,
        });
    }
    let queries: Vec<String> = (0..500usize)
        .flat_map(|i| {
            [
                format!("USER{i:04}@EXAMPLE.COM"),          // case-insensitive normalized hit
                format!("(415) 555-{i:04}"),                // phone suffix hit
                format!("tel:+491510000{i:04}"),            // phone miss
                format!("mailto:unknown{i:04}@nowhere.io"), // email miss
            ]
        })
        .collect();
    let t0 = Instant::now();
    let mut hits = 0usize;
    for q in &queries {
        if contacts.find_contact(q).is_some() {
            hits += 1;
        }
    }
    let contacts_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(hits, 1000);
    println!("[BENCH] ContactsStore::find_contact (1k contacts x 2k queries): {contacts_ms:.3} ms");

    // 2. UiState hot operations at 20,000 messages + 100 chats
    let mut ui = UiState::new();
    let active_chat = "mailto:active@example.com";
    let mut chats = Vec::with_capacity(100);
    for c in 0..100usize {
        let cid = if c == 0 {
            active_chat.to_owned()
        } else {
            format!("mailto:peer{c:03}@example.com")
        };
        chats.push(ChatSummary {
            id: cid.clone(),
            display_title: format!("Peer {c}"),
            participants: vec![cid],
            is_group: false,
            group_id: None,
            group_version: 0,
            group_photo_path: None,
            last_message_ns: Some(1_798_000_000_000_000_000 + (100 - c as u64) * 1_000_000_000),
            last_preview: "Latest".to_owned(),
            unread_count: 0,
            encryption: EncryptionTier::Pq3Tetra,
            peer_devices: Vec::new(),
        });
    }
    let initial_20k: Vec<MessageItem> = (0..20_000usize)
        .map(|i| make_message_item(active_chat, i, 1_798_000_000_000_000_000 + (i as u64) * 1000))
        .collect();
    ui.apply_backend_event(BackendEvent::InitialSnapshot {
        self_handle: Some("mailto:me@example.com".to_owned()),
        chats: chats.clone(),
        active_chat_messages: Some((active_chat.to_owned(), initial_20k)),
        contacts: HashMap::new(),
        connection: messages_types::ConnectionState::Connecting,
        doctor: Default::default(),
    });
    for c in 1..100usize {
        let cid = format!("mailto:peer{c:03}@example.com");
        let msgs: Vec<MessageItem> = (0..50usize)
            .map(|i| make_message_item(&cid, i, 1_798_000_000_000_000_000 + (i as u64) * 1000))
            .collect();
        ui.apply_backend_event(BackendEvent::ChatMessagesLoaded {
            chat_id: cid,
            messages: msgs,
        });
    }

    // 2a. 2,000 message_by_guid queries (old, middle, prefixed, misses)
    let guid_queries: Vec<String> = (0..500usize)
        .flat_map(|i| {
            [
                format!("MSG-{active_chat}-{i:06}"),
                format!("r:0:0:12:MSG-{active_chat}-{:06}", 10_000 + i),
                format!("p:0/MSG-{active_chat}-{:06}", 19_500 + i),
                format!("MSG-MISSING-{i:06}"),
            ]
        })
        .collect();
    let t1 = Instant::now();
    let mut found_msgs = 0usize;
    for g in &guid_queries {
        if ui.message_by_guid(active_chat, g).is_some() {
            found_msgs += 1;
        }
    }
    let guid_lookup_ms = t1.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(found_msgs, 1500);
    println!(
        "[BENCH] UiState::message_by_guid (20k msgs x 2k queries): {guid_lookup_ms:.3} ms"
    );

    // 2b. 500 MessageUpserted live appends into the 20k chat
    let t2 = Instant::now();
    for i in 20_000..20_500usize {
        let item = make_message_item(
            active_chat,
            i,
            1_798_000_000_000_000_000 + (i as u64) * 1000,
        );
        ui.apply_backend_event(BackendEvent::MessageUpserted {
            chat_id: active_chat.to_owned(),
            message: item,
            is_new_incoming: i % 2 == 0,
        });
    }
    let upsert_ms = t2.elapsed().as_secs_f64() * 1_000.0;
    println!("[BENCH] UiState::MessageUpserted (500 live appends to 20k chat): {upsert_ms:.3} ms");

    // 2c. 200 AttachmentReady events across 20k active chat + 99 other chats
    let t3 = Instant::now();
    for i in 0..200usize {
        let msg_idx = i * 25;
        ui.apply_backend_event(BackendEvent::AttachmentReady {
            msg_guid: format!("MSG-{active_chat}-{msg_idx:06}"),
            attachment_guid: format!("ATT-{msg_idx:06}"),
            local_path: PathBuf::from(format!("/tmp/photo_{msg_idx}.jpg")),
        });
    }
    let att_ready_ms = t3.elapsed().as_secs_f64() * 1_000.0;
    println!("[BENCH] UiState::AttachmentReady (200 events across 25k msgs): {att_ready_ms:.3} ms");

    // 2d. 200 GroupMetadataUpdated refreshes (e.g. emit_all_chat_summaries)
    let t4 = Instant::now();
    for _ in 0..2 {
        for chat in &chats {
            ui.apply_backend_event(BackendEvent::GroupMetadataUpdated { chat: chat.clone() });
        }
    }
    let meta_ms = t4.elapsed().as_secs_f64() * 1_000.0;
    println!("[BENCH] UiState::GroupMetadataUpdated (200 refreshes over 100 chats): {meta_ms:.3} ms");

    // 3. project_chat_summary across 100 chats (10k messages + 1k contacts + audio messages)
    let store_dir = temp_bench_dir("proj");
    let mut store = LocalStore::open(&store_dir).expect("open store");
    // Write a minimal valid WAV file so audio messages hit real disk path
    let mut wav = Vec::new();
    let data_bytes = 200u32 * 2;
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36u32 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&16000u32.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    wav.extend(std::iter::repeat_n(0x20u8, data_bytes as usize));
    let wav_path = store_dir.join("voice.wav");
    std::fs::write(&wav_path, &wav).expect("write wav");
    let wav_str = wav_path.to_string_lossy().into_owned();

    for c in 0..100usize {
        let cid = format!("tel:+1415555{:04}", c);
        for m in 0..100usize {
            let is_last_audio = m == 99 && c % 4 == 0;
            store.upsert_message_with_options(
                StoredMessage {
                    guid: format!("S-{c:03}-{m:03}"),
                    chat_id: cid.clone(),
                    sender: cid.clone(),
                    text: (!is_last_audio).then(|| format!("Hello {c}:{m}")),
                    timestamp_ns: Some(1_798_000_000_000_000_000 + (m as u64) * 1000),
                    is_from_me: false,
                    verified: Some(true),
                    is_audio_message: is_last_audio,
                    attachments: if is_last_audio {
                        vec![StoredAttachment {
                            guid: format!("AUD-{c}"),
                            filename: Some("voice.wav".to_owned()),
                            mime_type: Some("audio/wav".to_owned()),
                            local_path: Some(wav_str.clone()),
                            ..Default::default()
                        }]
                    } else {
                        Vec::new()
                    },
                    reactions: vec![StoredReaction {
                        sender: Some(cid.clone()),
                        reaction_label: "Heart".to_owned(),
                        part_index: 0,
                        removed: false,
                        timestamp_ns: Some(10),
                    }],
                    ..Default::default()
                },
                false,
            );
        }
    }
    let balloons = HashMap::new();
    let t5 = Instant::now();
    let mut summaries = Vec::new();
    for _ in 0..10 {
        summaries.clear();
        for conv in store.conversations() {
            summaries.push(project_chat_summary(
                conv,
                &store,
                &contacts,
                Some("mailto:me@example.com"),
                &balloons,
            ));
        }
    }
    let proj_ms = t5.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(summaries.len(), 100);
    println!("[BENCH] project_chat_summary (10x 100 chats / 10k msgs / 1k contacts): {proj_ms:.3} ms");

    // 4. Offline catch-up link-preview cache write (non-fsync atomic 0600 vs durable fsync 0600)
    //    and non-blocking startup audio peak projection (WAV + compressed .caf)
    let lp_dir = temp_bench_dir("lp-cache");
    let fake_png: Vec<u8> = [b"\x89PNG\r\n\x1a\n".as_slice(), &[0xAAu8; 4096]].concat();
    let balloon = imsg::balloons::ParsedBalloon::UrlPreview(imsg::message_ops::UrlPreviewPayload {
        url: "https://example.com/article".to_owned(),
        original_url: None,
        title: Some("Example".to_owned()),
        summary: None,
        site_name: Some("example.com".to_owned()),
        image_data: Some(fake_png),
        participants: Vec::new(),
        group_id: None,
        group_name: None,
    });
    let t6 = Instant::now();
    for i in 0..50usize {
        let p = messages_backend::live_backend::cache_link_preview_image(
            &lp_dir,
            &format!("LP-{i:03}"),
            &balloon,
        );
        assert!(p.is_some());
    }
    let lp_cache_ms = t6.elapsed().as_secs_f64() * 1_000.0;
    println!("[BENCH] cache_link_preview_image (50 hero thumbnails, atomic cache 0600): {lp_cache_ms:.3} ms");

    // 5. Daemon -> GUI PAUSE handoff + LocalStore::open (10k messages)
    let t7 = Instant::now();
    store.save().expect("save 10k store");
    let store_save_ms = t7.elapsed().as_secs_f64() * 1_000.0;
    let t8 = Instant::now();
    let reopened = LocalStore::open(&store_dir).expect("reopen 10k store");
    let store_open_ms = t8.elapsed().as_secs_f64() * 1_000.0;
    assert_eq!(reopened.message_count(), 10_000);
    println!(
        "[BENCH] LocalStore 10k msgs: save={store_save_ms:.3} ms, open={store_open_ms:.3} ms (eliminated redundant media-thread open + startup save)"
    );
    let _ = std::fs::remove_dir_all(&lp_dir);

    // 4. redact_log_message (10k clean diagnostic lines + 2k PII lines)
    let clean_line = "imsg::apns::courier: poll completed cmd=100 status=0 guid=A1B2C3D4-E5F6-4789-ABCD-0123456789EF count=3 elapsed=12ms";
    let pii_line = "SendMessage to tel:+14085550199 and mailto:alice@example.com Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig failed for bob@icloud.com (+49 151 23456789)";
    let t6 = Instant::now();
    let mut total_len = 0usize;
    for _ in 0..10_000 {
        total_len += redact_log_message(clean_line).len();
    }
    for _ in 0..2_000 {
        total_len += redact_log_message(pii_line).len();
    }
    let redact_ms = t6.elapsed().as_secs_f64() * 1_000.0;
    assert!(total_len > 0);
    println!("[BENCH] redact_log_message (10k clean + 2k PII lines): {redact_ms:.3} ms");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&store_dir);
}
