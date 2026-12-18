use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, params};

use super::*;
use crate::{AccountConfig, ServerConfig, TlsMode, smtp_client::PreparedMail};

fn sample_account(id: &str, email: &str, display: &str) -> AccountConfig {
    let server = ServerConfig {
        host: format!("imap.{id}.example.test"),
        port: 993,
        username: email.to_owned(),
        tls: TlsMode::Tls,
    };
    AccountConfig {
        id: id.to_owned(),
        email: email.to_owned(),
        display_name: display.to_owned(),
        imap: server.clone(),
        smtp: server,
        imap_security: TlsMode::Tls,
        smtp_security: TlsMode::Tls,
        provider_id: None,
        requires_imap_id: false,
        smtp_auto_saves_sent: true,
        disable_sent_copy: false,
    }
}

fn move_db_files(src_db: &Path, dst_dir: &Path) {
    let name = src_db.file_name().unwrap();
    let src_str = src_db.as_os_str().to_string_lossy().into_owned();
    let dst_base = dst_dir.join(name);
    let dst_str = dst_base.as_os_str().to_string_lossy().into_owned();
    for (src, dst) in [
        (src_db.to_path_buf(), dst_base),
        (
            PathBuf::from(format!("{src_str}-wal")),
            PathBuf::from(format!("{dst_str}-wal")),
        ),
        (
            PathBuf::from(format!("{src_str}-shm")),
            PathBuf::from(format!("{dst_str}-shm")),
        ),
    ] {
        if src.exists() {
            for attempt in 0..50 {
                match std::fs::rename(&src, &dst) {
                    Ok(()) => break,
                    Err(e) if attempt < 49 && e.raw_os_error() == Some(32) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("rename {} -> {} failed: {e}", src.display(), dst.display()),
                }
            }
        }
    }
}

fn copy_db_files(src_db: &Path, dst_dir: &Path) {
    let name = src_db.file_name().unwrap();
    let src_str = src_db.as_os_str().to_string_lossy().into_owned();
    let dst_base = dst_dir.join(name);
    let dst_str = dst_base.as_os_str().to_string_lossy().into_owned();
    for (src, dst) in [
        (src_db.to_path_buf(), dst_base),
        (
            PathBuf::from(format!("{src_str}-wal")),
            PathBuf::from(format!("{dst_str}-wal")),
        ),
        (
            PathBuf::from(format!("{src_str}-shm")),
            PathBuf::from(format!("{dst_str}-shm")),
        ),
    ] {
        if src.exists() {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

fn read_meta_str(db_path: &Path, key: &str) -> String {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let raw: Vec<u8> = conn
        .query_row("SELECT value FROM storage_meta WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .unwrap();
    String::from_utf8(raw).unwrap()
}

fn scan_db_files(db_path: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    let base = db_path.as_os_str().to_string_lossy();
    for path in [
        db_path.to_path_buf(),
        PathBuf::from(format!("{base}-wal")),
        PathBuf::from(format!("{base}-shm")),
    ] {
        if let Ok(bytes) = std::fs::read(&path) {
            all.extend_from_slice(&bytes);
        }
    }
    all
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Builds a genuine legacy v7 plaintext database with rich synthetic data across all tables.
fn create_legacy_v7_db(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    let conn = initialize(conn).unwrap();
    let cfg = sample_account("legacy", "legacy@sentinel.test", "LegacyUser");
    let cfg_json = serde_json::to_string(&cfg).unwrap();
    conn.execute(
        "INSERT INTO accounts VALUES (?1, ?2, ?3)",
        params![cfg.id, cfg.email, cfg.display_name],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO account_profiles VALUES (?1, ?2, NULL)",
        params![cfg.id, cfg_json],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO desktop_values VALUES ('active-account', ?1)",
        [cfg_json],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO folders(id,account_id,display_name,remote_name,uid_validity) VALUES ('in','legacy','收件箱','INBOX',1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO messages(id,folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,plain_text,html,recipients,to_addresses,message_id,thread_id)
         VALUES (1,'in',1,100,'LEGACY_V7_SUBJECT','LegacySender','legacy-peer@sentinel.test',0,1,'LEGACY_V7_BODY','LEGACY_V7_PLAIN','<p>LEGACY_V7_HTML</p>','legacy@sentinel.test','legacy@sentinel.test','mid1@sentinel.test','m:mid1@sentinel.test')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO thread_aliases VALUES ('legacy','mid1@sentinel.test','m:mid1@sentinel.test')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO inline_images(message_id,part,label,width,height,rgba,content_id) VALUES (1,1,'LEGACY_V7_IMG',1,1,?,'cid-v7')",
        [b"LEGACY_V7_RGBA".as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO attachments VALUES (1,2,'LEGACY_V7_FILE.pdf','application/pdf',42)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO message_auth VALUES (1, '{\"headers\":[{\"Received\":{\"from\":\"mx.sentinel.test\",\"by\":null}}]}')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO known_contacts VALUES ('legacy','legacy-contact@sentinel.test',0)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO drafts VALUES ('legacy',0,'LEGACY_V7_DRAFT')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outbox(account_id,subject,message_id,reverse_path,recipients,mime,state,error)
         VALUES ('legacy','LEGACY_V7_OUTBOX_SUBJ','<legacy-v7@mid>','rev@sentinel.test','rcpt@sentinel.test',?,'pending','LEGACY_V7_OUTBOX_ERR')",
        [b"LEGACY_V7_OUTBOX_MIME".as_slice()],
    )
    .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
}

/// Builds an authentic S6 v8 encrypted database using a path-derived scope key (`db-v1:`).
fn create_s6_v8_encrypted_db(db_path: &Path, keys: &dyn KeyProvider, legacy_key: &crypto::DataKey) {
    let scope_id = scope_id_for_path(db_path).unwrap();
    keys.store_key(&scope_id, legacy_key).unwrap();
    let cipher = crypto::StorageCipher::new(legacy_key).unwrap();

    let conn = Connection::open(db_path).unwrap();
    let conn = initialize(conn).unwrap();

    let cfg = sample_account("s6-acct", "s6@sentinel.test", "S6User");
    let cfg_json = serde_json::to_string(&cfg).unwrap();
    conn.execute(
        "INSERT INTO accounts VALUES (?1, ?2, ?3)",
        params![
            cfg.id,
            cipher
                .encrypt_str(&crypto::account_aad("email", &cfg.id), &cfg.email)
                .unwrap(),
            cipher
                .encrypt_str(
                    &crypto::account_aad("display_name", &cfg.id),
                    &cfg.display_name
                )
                .unwrap(),
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO account_profiles VALUES (?1, ?2, NULL)",
        params![
            cfg.id,
            cipher
                .encrypt_str(&crypto::profile_aad("config", &cfg.id), &cfg_json)
                .unwrap(),
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO desktop_values VALUES ('active-account', ?1)",
        [cipher
            .encrypt_str(&crypto::desktop_value_aad("active-account"), &cfg_json)
            .unwrap()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO folders(id,account_id,display_name,remote_name,uid_validity) VALUES ('s6-in','s6-acct','收件箱','INBOX',1)",
        [],
    )
    .unwrap();
    let tid = format!("m:{}", cipher.blind_index("msg_id", "s6-mid@sentinel.test"));
    conn.execute(
        "INSERT INTO messages(id,folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,recipients,thread_id)
         VALUES (1,'s6-in',1,123,'','','',0,1,?,?,?)",
        params![
            cipher
                .encrypt_str(&crypto::message_aad("readable_text", "s6-in", 1), "S6_BODY")
                .unwrap(),
            cipher
                .encrypt_str(&crypto::message_aad("recipients", "s6-in", 1), "s6@sentinel.test")
                .unwrap(),
            tid,
        ],
    )
    .unwrap();
    conn.execute(
        "UPDATE messages SET subject=?2, sender_name=?3, sender_address=?4 WHERE id=1",
        params![
            1i64,
            cipher
                .encrypt_str(&crypto::message_aad("subject", "s6-in", 1), "S6_SUBJECT")
                .unwrap(),
            cipher
                .encrypt_str(&crypto::message_aad("sender_name", "s6-in", 1), "S6Sender")
                .unwrap(),
            cipher
                .encrypt_str(
                    &crypto::message_aad("sender_address", "s6-in", 1),
                    "peer@s6.test"
                )
                .unwrap(),
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO drafts VALUES ('s6-acct', 0, ?1)",
        [cipher
            .encrypt_str(&crypto::draft_aad("s6-acct", 0), "S6_PRESERVED_DRAFT")
            .unwrap()],
    )
    .unwrap();
    let mid_key = cipher.blind_index("outbox_mid", "<s6-out@sentinel.test>");
    conn.execute(
        "INSERT INTO outbox(account_id,subject,message_id,message_id_enc,reverse_path,recipients,mime,state,error)
         VALUES ('s6-acct',?1,?2,?3,NULL,?4,?5,'pending',?6)",
        params![
            cipher
                .encrypt_str(&crypto::outbox_aad("subject", "s6-acct", &mid_key), "S6_OUT")
                .unwrap(),
            mid_key,
            cipher
                .encrypt_str(
                    &crypto::outbox_aad("message_id", "s6-acct", &mid_key),
                    "<s6-out@sentinel.test>"
                )
                .unwrap(),
            cipher
                .encrypt_str(
                    &crypto::outbox_aad("recipients", "s6-acct", &mid_key),
                    "rcpt@s6.test"
                )
                .unwrap(),
            cipher
                .encrypt_bytes(
                    &crypto::outbox_aad("mime", "s6-acct", &mid_key),
                    b"S6_OUTBOX_MIME"
                )
                .unwrap(),
            cipher
                .encrypt_str(&crypto::outbox_aad("error", "s6-acct", &mid_key), "")
                .unwrap(),
        ],
    )
    .unwrap();
    let key_check = cipher
        .encrypt_bytes("v1|storage_meta|key_check", b"maru-storage-v1-ok")
        .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('encryption_version', X'01')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('key_check', ?1)",
        [key_check],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", 8).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
}

#[tokio::test]
async fn s8_repro_restore_original_db_after_recreating_at_same_path() {
    let dir = tempfile::tempdir().unwrap();
    let active_path = dir.path().join("mail.sqlite");
    let backup_dir = dir.path().join("backup");
    let db_b_dir = dir.path().join("db_b");
    std::fs::create_dir_all(&backup_dir).unwrap();
    std::fs::create_dir_all(&db_b_dir).unwrap();
    let keys = Arc::new(MemoryKeyProvider::default());

    {
        let db_a = Storage::open_with_key_provider(&active_path, keys.clone())
            .await
            .unwrap();
        db_a.save_account("acct-a", "a@example.test", "Account A")
            .await
            .unwrap();
        db_a.save_folder(Folder {
            id: "acct-a|INBOX".into(),
            account_id: "acct-a".into(),
            display_name: "收件箱".into(),
            remote_name: "INBOX".into(),
        })
        .await
        .unwrap();
        db_a.seed_cached_message(CachedMessageSeed {
            folder_id: "acct-a|INBOX".into(),
            uid: 1,
            date: 100,
            subject: "DB A Subject".into(),
            readable_text: Some("DB A Body".into()),
            ..Default::default()
        })
        .await
        .unwrap();
        db_a.save_draft("acct-a".into(), Some("DRAFT_FROM_DB_A".into()))
            .await
            .unwrap();
        db_a.checkpoint_truncate().await.unwrap();
    }

    {
        let db_a_reopen = Storage::open_with_key_provider(&active_path, keys.clone())
            .await
            .expect("original reopen must succeed");
        assert_eq!(
            db_a_reopen.draft("acct-a".into()).await.unwrap().as_deref(),
            Some("DRAFT_FROM_DB_A")
        );
        db_a_reopen.checkpoint_truncate().await.unwrap();
    }

    move_db_files(&active_path, &backup_dir);

    {
        let db_b = Storage::open_with_key_provider(&active_path, keys.clone())
            .await
            .unwrap();
        db_b.save_account("acct-b", "b@example.test", "Account B")
            .await
            .unwrap();
        db_b.save_draft("acct-b".into(), Some("DRAFT_FROM_DB_B".into()))
            .await
            .unwrap();
        db_b.checkpoint_truncate().await.unwrap();
    }

    move_db_files(&active_path, &db_b_dir);
    move_db_files(&backup_dir.join("mail.sqlite"), dir.path());

    let restored_a = Storage::open_with_key_provider(&active_path, keys.clone())
        .await
        .expect("restoring original DB A at same path must decrypt");
    assert_eq!(
        restored_a.draft("acct-a".into()).await.unwrap().as_deref(),
        Some("DRAFT_FROM_DB_A")
    );
    drop(restored_a);

    let reopened_b = Storage::open_with_key_provider(db_b_dir.join("mail.sqlite"), keys)
        .await
        .expect("DB B moved to another path must also remain decryptable");
    assert_eq!(
        reopened_b.draft("acct-b".into()).await.unwrap().as_deref(),
        Some("DRAFT_FROM_DB_B")
    );
}

#[tokio::test]
async fn database_rename_move_and_multiple_dbs_under_single_key_provider() {
    let dir = tempfile::tempdir().unwrap();
    let dir1 = dir.path().join("one");
    let dir2 = dir.path().join("two");
    let dir3 = dir.path().join("three");
    std::fs::create_dir_all(&dir1).unwrap();
    std::fs::create_dir_all(&dir2).unwrap();
    std::fs::create_dir_all(&dir3).unwrap();
    let keys = Arc::new(MemoryKeyProvider::default());

    let path1 = dir1.join("first.sqlite");
    let path2 = dir2.join("second.sqlite");

    {
        let db1 = Storage::open_with_key_provider(&path1, keys.clone())
            .await
            .unwrap();
        db1.save_account("a1", "a1@example.test", "A1")
            .await
            .unwrap();
        db1.save_draft("a1".into(), Some("FIRST_DB_DRAFT".into()))
            .await
            .unwrap();
        db1.checkpoint_truncate().await.unwrap();

        let db2 = Storage::open_with_key_provider(&path2, keys.clone())
            .await
            .unwrap();
        db2.save_account("a2", "a2@example.test", "A2")
            .await
            .unwrap();
        db2.save_draft("a2".into(), Some("SECOND_DB_DRAFT".into()))
            .await
            .unwrap();
        db2.checkpoint_truncate().await.unwrap();
    }
    assert_eq!(keys.key_count(), 2);

    move_db_files(&path1, &dir3);
    let moved_path1 = dir3.join("renamed.sqlite");
    for attempt in 0..50 {
        match std::fs::rename(dir3.join("first.sqlite"), &moved_path1) {
            Ok(()) => break,
            Err(e) if attempt < 49 && e.raw_os_error() == Some(32) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("rename failed: {e}"),
        }
    }

    let db1_moved = Storage::open_with_key_provider(&moved_path1, keys.clone())
        .await
        .unwrap();
    assert_eq!(
        db1_moved.draft("a1".into()).await.unwrap().as_deref(),
        Some("FIRST_DB_DRAFT")
    );
    let db2_reopened = Storage::open_with_key_provider(&path2, keys).await.unwrap();
    assert_eq!(
        db2_reopened.draft("a2".into()).await.unwrap().as_deref(),
        Some("SECOND_DB_DRAFT")
    );
}

#[tokio::test]
async fn s6_v8_encrypted_db_upgrades_in_place_reusing_key_and_preserves_backup_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("s6.sqlite");
    let backup_dir = dir.path().join("s6_backup");
    std::fs::create_dir_all(&backup_dir).unwrap();

    let keys = Arc::new(MemoryKeyProvider::default());
    let legacy_key = crypto::DataKey::generate().unwrap();
    create_s6_v8_encrypted_db(&db_path, keys.as_ref(), &legacy_key);
    let legacy_scope = scope_id_for_path(&db_path).unwrap();

    copy_db_files(&db_path, &backup_dir);

    let wrong_keys = Arc::new(MemoryKeyProvider::default());
    wrong_keys
        .store_key(&legacy_scope, &crypto::DataKey::generate().unwrap())
        .unwrap();
    let bytes_before = std::fs::read(&db_path).unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&db_path, wrong_keys).await,
        Err(StorageError::KeyMismatch)
    ));
    assert_eq!(std::fs::read(&db_path).unwrap(), bytes_before);

    {
        let db = Storage::open_with_key_provider(&db_path, keys.clone())
            .await
            .unwrap();
        let ver: i64 = db
            .call(|c| Ok(c.query_row("PRAGMA user_version", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(ver, 9);
        assert_eq!(
            db.draft("s6-acct".into()).await.unwrap().as_deref(),
            Some("S6_PRESERVED_DRAFT")
        );
        let body = db.body_state("s6-acct", 1).await.unwrap().body.unwrap();
        assert_eq!(body.subject.as_deref(), Some("S6_SUBJECT"));
        assert_eq!(body.readable_text, "S6_BODY");
        let delivery = db
            .claim_delivery("s6-acct".into(), 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivery.mail.mime, b"S6_OUTBOX_MIME");
        db.checkpoint_truncate().await.unwrap();
    }

    let new_key_id = read_meta_str(&db_path, "key_id");
    let new_db_id = read_meta_str(&db_path, "database_id");
    assert!(crypto::is_valid_key_id(&new_key_id));
    assert!(crypto::is_valid_database_id(&new_db_id));
    assert_eq!(
        keys.load_key(&new_key_id).unwrap().unwrap().as_bytes(),
        legacy_key.as_bytes()
    );
    assert!(keys.contains_key(&legacy_scope));

    let discarded = dir.path().join("discarded");
    std::fs::create_dir_all(&discarded).unwrap();
    move_db_files(&db_path, &discarded);
    copy_db_files(&backup_dir.join("s6.sqlite"), dir.path());

    let restored_s6 = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    assert_eq!(
        restored_s6
            .draft("s6-acct".into())
            .await
            .unwrap()
            .as_deref(),
        Some("S6_PRESERVED_DRAFT")
    );
    let list = restored_s6
        .list("s6-acct", "s6-in", "", 0, 10)
        .await
        .unwrap();
    assert_eq!(list[0].subject, "S6_SUBJECT");
    assert!(list[0].starred);
}

#[tokio::test]
async fn legacy_v7_plaintext_migrates_to_v9_and_preserves_all_entities() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("v7.sqlite");
    create_legacy_v7_db(&db_path);

    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();
    assert_eq!(db.profiles().await.unwrap().len(), 1);
    assert_eq!(db.profiles().await.unwrap()[0].0.id, "legacy");
    let list = db.list("legacy", "in", "", 0, 10).await.unwrap();
    assert_eq!(list[0].subject, "LEGACY_V7_SUBJECT");
    assert!(list[0].starred);
    let body = db.body_state("legacy", 1).await.unwrap().body.unwrap();
    assert_eq!(body.readable_text, "LEGACY_V7_BODY");
    assert_eq!(body.plain_text.as_deref(), Some("LEGACY_V7_PLAIN"));
    assert_eq!(body.html.as_deref(), Some("<p>LEGACY_V7_HTML</p>"));
    assert_eq!(body.inline_images[0].rgba, b"LEGACY_V7_RGBA");
    assert_eq!(
        body.attachments[0].filename.as_deref(),
        Some("LEGACY_V7_FILE.pdf")
    );
    assert!(body.auth_trace.is_some());
    assert!(
        db.is_known_sender("legacy", "legacy-contact@sentinel.test")
            .await
            .unwrap()
    );
    assert_eq!(
        db.draft("legacy".into()).await.unwrap().as_deref(),
        Some("LEGACY_V7_DRAFT")
    );
    let delivery = db
        .claim_delivery("legacy".into(), 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delivery.mail.mime, b"LEGACY_V7_OUTBOX_MIME");
    db.checkpoint_truncate().await.unwrap();
    drop(db);

    let disk = scan_db_files(&db_path);
    for needle in [
        b"LEGACY_V7_SUBJECT".as_slice(),
        b"LEGACY_V7_BODY",
        b"LEGACY_V7_DRAFT",
        b"LEGACY_V7_OUTBOX_MIME",
        b"legacy-contact@sentinel.test",
    ] {
        assert!(!contains_subslice(&disk, needle));
    }
}

#[tokio::test]
async fn key_provider_unavailable_never_reinitializes_or_overwrites() {
    struct UnavailableProvider {
        fail_load: bool,
        fail_store: bool,
        writes: AtomicUsize,
    }
    impl KeyProvider for UnavailableProvider {
        fn load_key(
            &self,
            _scope_id: &str,
        ) -> std::result::Result<Option<crypto::DataKey>, KeyError> {
            if self.fail_load {
                Err(KeyError::Unavailable)
            } else {
                Ok(None)
            }
        }
        fn store_key(
            &self,
            _scope_id: &str,
            _key: &crypto::DataKey,
        ) -> std::result::Result<(), KeyError> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            if self.fail_store {
                Err(KeyError::Unavailable)
            } else {
                Ok(())
            }
        }
        fn delete_key(&self, _scope_id: &str) -> std::result::Result<(), KeyError> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("locked_keyring.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    {
        let db = Storage::open_with_key_provider(&db_path, keys.clone())
            .await
            .unwrap();
        db.save_account("a", "a@example.test", "A").await.unwrap();
        db.save_draft("a".into(), Some("KEEP_ME".into()))
            .await
            .unwrap();
        db.checkpoint_truncate().await.unwrap();
    }
    let snapshot = std::fs::read(&db_path).unwrap();

    let unavailable = Arc::new(UnavailableProvider {
        fail_load: true,
        fail_store: true,
        writes: AtomicUsize::new(0),
    });
    assert!(matches!(
        Storage::open_with_key_provider(&db_path, unavailable.clone()).await,
        Err(StorageError::KeyStoreUnavailable)
    ));
    assert_eq!(unavailable.writes.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(&db_path).unwrap(), snapshot);

    let reopened = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    assert_eq!(
        reopened.draft("a".into()).await.unwrap().as_deref(),
        Some("KEEP_ME")
    );
}

#[tokio::test]
async fn missing_wrong_key_corrupted_db_metadata_and_unsupported_version_fail_closed_safely() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemoryKeyProvider::default());

    let db_a_path = dir.path().join("valid_a.sqlite");
    {
        let db_a = Storage::open_with_key_provider(&db_a_path, keys.clone())
            .await
            .unwrap();
        db_a.save_account("a", "a@example.test", "A").await.unwrap();
        db_a.checkpoint_truncate().await.unwrap();
    }
    let valid_key_id_a = read_meta_str(&db_a_path, "key_id");
    let valid_key_a_bytes = *keys.load_key(&valid_key_id_a).unwrap().unwrap().as_bytes();

    let garbage_path = dir.path().join("garbage.sqlite");
    let garbage = b"not a sqlite database file at all 1234567890";
    std::fs::write(&garbage_path, garbage).unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&garbage_path, keys.clone()).await,
        Err(StorageError::DatabaseCorrupted)
    ));
    assert_eq!(std::fs::read(&garbage_path).unwrap(), garbage);

    let foreign_path = dir.path().join("foreign.sqlite");
    {
        let conn = Connection::open(&foreign_path).unwrap();
        conn.execute("CREATE TABLE stranger(x INTEGER)", [])
            .unwrap();
    }
    assert!(matches!(
        Storage::open_with_key_provider(&foreign_path, keys.clone()).await,
        Err(StorageError::DatabaseCorrupted)
    ));

    let db_b_path = dir.path().join("victim_b.sqlite");
    {
        let db_b = Storage::open_with_key_provider(&db_b_path, keys.clone())
            .await
            .unwrap();
        db_b.save_account("b", "b@example.test", "B").await.unwrap();
        db_b.save_draft("b".into(), Some("VICTIM_DRAFT".into()))
            .await
            .unwrap();
        db_b.checkpoint_truncate().await.unwrap();
    }
    let key_id_b = read_meta_str(&db_b_path, "key_id");
    let db_b_snapshot = std::fs::read(&db_b_path).unwrap();

    let empty_keys = Arc::new(MemoryKeyProvider::default());
    assert!(matches!(
        Storage::open_with_key_provider(&db_b_path, empty_keys).await,
        Err(StorageError::MissingKey)
    ));
    assert_eq!(std::fs::read(&db_b_path).unwrap(), db_b_snapshot);

    let wrong_keys = Arc::new(MemoryKeyProvider::default());
    wrong_keys
        .store_key(&key_id_b, &crypto::DataKey::generate().unwrap())
        .unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&db_b_path, wrong_keys).await,
        Err(StorageError::KeyMismatch)
    ));
    assert_eq!(std::fs::read(&db_b_path).unwrap(), db_b_snapshot);

    let crafted_path = dir.path().join("crafted.sqlite");
    std::fs::copy(&db_b_path, &crafted_path).unwrap();
    {
        let conn = Connection::open(&crafted_path).unwrap();
        conn.execute(
            "UPDATE storage_meta SET value=?1 WHERE key='key_id'",
            [valid_key_id_a.as_bytes()],
        )
        .unwrap();
    }
    assert!(matches!(
        Storage::open_with_key_provider(&crafted_path, keys.clone()).await,
        Err(StorageError::KeyMismatch)
    ));
    assert_eq!(
        keys.load_key(&valid_key_id_a).unwrap().unwrap().as_bytes(),
        &valid_key_a_bytes
    );

    for (meta_key, bad_val) in [
        ("database_id", b"../evil".as_slice()),
        ("key_id", b"db-v2:injected".as_slice()),
        ("encryption_version", b"\x01".as_slice()),
    ] {
        let bad_meta_path = dir.path().join(format!("bad_{meta_key}.sqlite"));
        std::fs::copy(&db_b_path, &bad_meta_path).unwrap();
        {
            let conn = Connection::open(&bad_meta_path).unwrap();
            conn.execute(
                "UPDATE storage_meta SET value=?1 WHERE key=?2",
                params![bad_val, meta_key],
            )
            .unwrap();
        }
        assert!(matches!(
            Storage::open_with_key_provider(&bad_meta_path, keys.clone()).await,
            Err(StorageError::CorruptedMetadata)
        ));
    }

    let future_path = dir.path().join("future.sqlite");
    std::fs::copy(&db_b_path, &future_path).unwrap();
    {
        let conn = Connection::open(&future_path).unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
    }
    let future_snap = std::fs::read(&future_path).unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&future_path, keys.clone()).await,
        Err(StorageError::Schema(99))
    ));
    assert_eq!(std::fs::read(&future_path).unwrap(), future_snap);

    let db_a_still_ok = Storage::open_with_key_provider(&db_a_path, keys)
        .await
        .unwrap();
    assert!(db_a_still_ok.profiles().await.unwrap().is_empty());
}

#[tokio::test]
async fn key_store_failure_and_sqlite_commit_failure_rollback_and_crash_recovery() {
    struct FailStoreProvider {
        inner: MemoryKeyProvider,
        fail_store: bool,
    }
    impl KeyProvider for FailStoreProvider {
        fn load_key(
            &self,
            scope_id: &str,
        ) -> std::result::Result<Option<crypto::DataKey>, KeyError> {
            self.inner.load_key(scope_id)
        }
        fn store_key(
            &self,
            scope_id: &str,
            key: &crypto::DataKey,
        ) -> std::result::Result<(), KeyError> {
            if self.fail_store {
                Err(KeyError::Unavailable)
            } else {
                self.inner.store_key(scope_id, key)
            }
        }
        fn delete_key(&self, scope_id: &str) -> std::result::Result<(), KeyError> {
            self.inner.delete_key(scope_id)
        }
    }

    let dir = tempfile::tempdir().unwrap();

    let s6_path = dir.path().join("s6_fail_store.sqlite");
    let legacy_key = crypto::DataKey::generate().unwrap();
    let seed_provider = MemoryKeyProvider::default();
    create_s6_v8_encrypted_db(&s6_path, &seed_provider, &legacy_key);
    let legacy_scope = scope_id_for_path(&s6_path).unwrap();
    let fail_store_only = Arc::new(FailStoreProvider {
        inner: seed_provider,
        fail_store: true,
    });
    assert!(matches!(
        Storage::open_with_key_provider(&s6_path, fail_store_only.clone()).await,
        Err(StorageError::KeyStoreUnavailable)
    ));
    assert!(fail_store_only.inner.contains_key(&legacy_scope));
    assert_eq!(fail_store_only.inner.key_count(), 1);

    {
        let conn = Connection::open(&s6_path).unwrap();
        conn.execute(
            "CREATE TRIGGER abort_v2_upgrade BEFORE INSERT ON storage_meta
             WHEN NEW.key='key_check'
             BEGIN SELECT RAISE(ABORT, 'simulated commit failure'); END;",
            [],
        )
        .unwrap();
    }
    let recovery_keys = Arc::new(MemoryKeyProvider::default());
    recovery_keys.store_key(&legacy_scope, &legacy_key).unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&s6_path, recovery_keys.clone()).await,
        Err(StorageError::Sqlite(_))
    ));
    assert_eq!(recovery_keys.key_count(), 1);
    assert!(recovery_keys.contains_key(&legacy_scope));

    {
        let conn = Connection::open(&s6_path).unwrap();
        conn.execute("DROP TRIGGER abort_v2_upgrade", []).unwrap();
    }
    let orphan_k2 = crypto::generate_key_id().unwrap();
    recovery_keys
        .store_key(&orphan_k2, &crypto::DataKey::generate().unwrap())
        .unwrap();

    let (res1, res2) = tokio::join!(
        Storage::open_with_key_provider(&s6_path, recovery_keys.clone()),
        Storage::open_with_key_provider(&s6_path, recovery_keys.clone()),
    );
    let db1 = res1.unwrap();
    let db2 = res2.unwrap();
    assert_eq!(
        db1.draft("s6-acct".into()).await.unwrap().as_deref(),
        Some("S6_PRESERVED_DRAFT")
    );
    assert_eq!(
        db2.draft("s6-acct".into()).await.unwrap().as_deref(),
        Some("S6_PRESERVED_DRAFT")
    );
    assert!(recovery_keys.contains_key(&orphan_k2));
    assert!(recovery_keys.contains_key(&legacy_scope));

    let v7_path = dir.path().join("v7_abort.sqlite");
    create_legacy_v7_db(&v7_path);
    {
        let conn = Connection::open(&v7_path).unwrap();
        conn.execute(
            "CREATE TRIGGER abort_v7_migrate BEFORE INSERT ON storage_meta
             WHEN NEW.key='key_check'
             BEGIN SELECT RAISE(ABORT, 'simulated v7 commit failure'); END;",
            [],
        )
        .unwrap();
    }
    let v7_keys = Arc::new(MemoryKeyProvider::default());
    assert!(matches!(
        Storage::open_with_key_provider(&v7_path, v7_keys.clone()).await,
        Err(StorageError::Sqlite(_))
    ));
    assert_eq!(v7_keys.key_count(), 0);
    {
        let conn = Connection::open(&v7_path).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 7);
        conn.execute("DROP TRIGGER abort_v7_migrate", []).unwrap();
    }
    let v7_ok = Storage::open_with_key_provider(&v7_path, v7_keys.clone())
        .await
        .unwrap();
    assert_eq!(v7_keys.key_count(), 1);
    assert_eq!(
        v7_ok.draft("legacy".into()).await.unwrap().as_deref(),
        Some("LEGACY_V7_DRAFT")
    );
}

#[tokio::test]
async fn clear_cache_and_remove_account_preserve_keys_drafts_outbox_and_other_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("lifecycle.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();

    for id in ["acct-1", "acct-2"] {
        let cfg = sample_account(id, &format!("{id}@example.test"), id);
        db.save_profile(&cfg, None, id == "acct-1").await.unwrap();
        db.save_folder(Folder {
            id: format!("{id}|INBOX"),
            account_id: id.into(),
            display_name: "收件箱".into(),
            remote_name: "INBOX".into(),
        })
        .await
        .unwrap();
        db.seed_cached_message(CachedMessageSeed {
            folder_id: format!("{id}|INBOX"),
            uid: 1,
            date: 100,
            subject: format!("Subject {id}"),
            readable_text: Some(format!("Body {id}")),
            ..Default::default()
        })
        .await
        .unwrap();
        db.enqueue_mail(
            id.into(),
            format!("Outbox {id}"),
            format!("Queued {id}"),
            PreparedMail {
                message_id: format!("<{id}@example.test>"),
                reverse_path: None,
                recipients: vec!["to@example.test".into()],
                mime: format!("MIME-{id}").into_bytes(),
            },
        )
        .await
        .unwrap();
        db.save_draft(id.into(), Some(format!("Draft {id}")))
            .await
            .unwrap();
    }

    db.clear_local_cache().await.unwrap();
    assert_eq!(keys.key_count(), 1);
    for id in ["acct-1", "acct-2"] {
        assert_eq!(
            db.draft(id.into()).await.unwrap().as_deref(),
            Some(format!("Draft {id}").as_str())
        );
        assert_eq!(db.outbox(id.into()).await.unwrap().len(), 1);
    }

    db.remove_account("acct-1").await.unwrap();
    assert_eq!(keys.key_count(), 1);
    assert!(db.draft("acct-1".into()).await.unwrap().is_none());
    assert_eq!(
        db.draft("acct-2".into()).await.unwrap().as_deref(),
        Some("Draft acct-2")
    );
    assert_eq!(db.outbox("acct-2".into()).await.unwrap().len(), 1);
    assert_eq!(db.profiles().await.unwrap().len(), 1);
    assert_eq!(db.profiles().await.unwrap()[0].0.id, "acct-2");
}

#[cfg(windows)]
fn current_process_working_set_bytes() -> Option<(usize, usize)> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    unsafe extern "system" {
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmemcounters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }
    let mut pmc = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess().cast(), &mut pmc, pmc.cb) };
    (ok != 0).then_some((pmc.working_set_size, pmc.peak_working_set_size))
}

#[tokio::test]
async fn large_outbox_and_multi_draft_migration_bounded_memory_and_lossless() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("large_outbox.sqlite");

    let mut expected_mimes: BTreeMap<i64, Vec<u8>> = BTreeMap::new();
    let mut expected_drafts: BTreeMap<i64, String> = BTreeMap::new();

    {
        let conn = Connection::open(&db_path).unwrap();
        let conn = initialize(conn).unwrap();
        conn.execute(
            "INSERT INTO accounts VALUES ('bulk', 'bulk@sentinel.test', 'Bulk')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO folders(id,account_id,display_name,remote_name) VALUES ('f','bulk','Inbox','INBOX')",
            [],
        )
        .unwrap();

        for i in 0..17usize {
            let size = if i == 16 { 4 * 1024 * 1024 } else { 512 * 1024 };
            let mut mime = format!("Subject: BULK_OUTBOX_{i}\r\n\r\n").into_bytes();
            let pattern = format!("SENTINEL_OUTBOX_BLOCK_{i:02}_").into_bytes();
            while mime.len() < size {
                mime.extend_from_slice(&pattern);
            }
            mime.truncate(size);
            let mid = format!("<bulk-{i}@sentinel.test>");
            let row_id: i64 = conn
                .query_row(
                    "INSERT INTO outbox(account_id,subject,message_id,recipients,mime,state,error)
                     VALUES ('bulk',?1,?2,'rcpt@sentinel.test',?,'pending','') RETURNING id",
                    params![format!("Bulk {i}"), mid, mime],
                    |r| r.get(0),
                )
                .unwrap();
            expected_mimes.insert(row_id, mime);
        }

        for slot in 0..8i64 {
            let payload = format!(
                "{{\"to\":\"peer@sentinel.test\",\"subject\":\"Draft {slot}\",\"body\":\"{}\"}}",
                "DRAFT_BODY_CHUNK_".repeat(4096)
            );
            expected_drafts.insert(slot, payload.clone());
            conn.execute(
                "INSERT INTO drafts(account_id,slot,payload) VALUES ('bulk',?1,?2)",
                params![slot, payload],
            )
            .unwrap();
        }
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    #[cfg(windows)]
    let ws_before = current_process_working_set_bytes();
    #[cfg(windows)]
    let t0 = std::time::Instant::now();

    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    #[cfg(windows)]
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    #[cfg(windows)]
    if let (Some((ws0, peak0)), Some((ws1, peak1))) =
        (ws_before, current_process_working_set_bytes())
    {
        let ws_delta_mib = (ws1 as f64 - ws0 as f64) / (1024.0 * 1024.0);
        let peak_delta_mib = (peak1 as f64 - peak0 as f64) / (1024.0 * 1024.0);
        println!(
            "s8_large_outbox_migration: elapsed_ms={elapsed_ms:.2}, ws_before={:.2} MiB, ws_after={:.2} MiB, ws_delta={ws_delta_mib:+.2} MiB, peak_delta={peak_delta_mib:+.2} MiB",
            ws0 as f64 / (1024.0 * 1024.0),
            ws1 as f64 / (1024.0 * 1024.0),
        );
    }

    let actual_mimes = db.inspect_outbox_mime("bulk").await.unwrap();
    assert_eq!(actual_mimes.len(), expected_mimes.len());
    for (idx, expected) in expected_mimes.values().enumerate() {
        assert_eq!(&actual_mimes[idx], expected, "outbox MIME {idx} mismatch");
    }
    for (slot, expected_draft) in &expected_drafts {
        let actual: String = db
            .call_ctx({
                let slot = *slot;
                move |ctx| {
                    ctx.db.query_row(
                        "SELECT payload FROM drafts WHERE account_id='bulk' AND slot=?1",
                        [slot],
                        |r| Ok(ctx.cipher.read_str(r, 0, &crypto::draft_aad("bulk", slot))),
                    )?
                }
            })
            .await
            .unwrap();
        assert_eq!(&actual, expected_draft);
    }
    db.checkpoint_truncate().await.unwrap();
    drop(db);

    let disk = scan_db_files(&db_path);
    assert!(!contains_subslice(&disk, b"SENTINEL_OUTBOX_BLOCK_00_"));
    assert!(!contains_subslice(&disk, b"DRAFT_BODY_CHUNK_"));
}

#[tokio::test]
async fn oversized_outbox_or_draft_record_fails_cleanly_without_losing_data() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("budget_exceeded.sqlite");
    let big_mime = vec![b'X'; 2 * 1024 * 1024];
    {
        let conn = Connection::open(&db_path).unwrap();
        let conn = initialize(conn).unwrap();
        conn.execute(
            "INSERT INTO accounts VALUES ('a', 'a@sentinel.test', 'A')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO outbox(account_id,subject,message_id,recipients,mime,state,error)
             VALUES ('a','Big','<big@sentinel.test>','to@sentinel.test',?,'pending','')",
            [&big_mime],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    let keys = Arc::new(MemoryKeyProvider::default());
    let tight_limits = super::migrate::MigrationLimits {
        batch_max_rows: 16,
        batch_max_bytes: 512 * 1024,
        max_record_bytes: 512 * 1024,
    };
    let err = Storage::open_with_limits(&db_path, keys.clone(), tight_limits)
        .await
        .err()
        .expect("oversized record must hit migration budget");
    assert!(matches!(
        err,
        StorageError::MigrationBudgetExceeded {
            table: "outbox",
            ..
        }
    ));
    assert_eq!(keys.key_count(), 0);

    {
        let conn = Connection::open(&db_path).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 7);
    }

    let recovered = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    let mimes = recovered.inspect_outbox_mime("a").await.unwrap();
    assert_eq!(mimes.len(), 1);
    assert_eq!(mimes[0], big_mime);
}
