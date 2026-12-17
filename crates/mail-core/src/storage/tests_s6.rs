use super::*;
use crate::{
    AccountConfig, ServerConfig, TlsMode,
    parser::{InlineImage, ParsedAttachment, ParsedMail},
    smtp_client::PreparedMail,
};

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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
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

#[tokio::test]
async fn disk_bytes_contain_zero_plaintext_for_all_sensitive_fields() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("mail.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();

    let cfg = sample_account(
        "acct-s6",
        "alice-secret@sentinel.test",
        "AliceSecretDisplay",
    );
    db.save_profile(&cfg, None, true).await.unwrap();
    db.save_folder(Folder {
        id: "acct-s6|INBOX".into(),
        account_id: "acct-s6".into(),
        display_name: "收件箱".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.save_folder(Folder {
        id: "acct-s6|Sent".into(),
        account_id: "acct-s6".into(),
        display_name: "已发送".into(),
        remote_name: "Sent".into(),
    })
    .await
    .unwrap();
    db.set_folder_uid_validity("acct-s6", 1).await.unwrap();

    let mut delta_mail = ParsedMail {
        subject: Some("SENTINEL_SUBJECT_ALPHA_9182".into()),
        sender_name: Some("SENTINEL_SENDER_NAME_8391".into()),
        sender_address: Some("sender-sentinel@secret-domain.test".into()),
        reply_address: Some("reply-sentinel@secret-domain.test".into()),
        recipients: "peer-sentinel@secret-domain.test".into(),
        to_addresses: vec!["peer-sentinel@secret-domain.test".into()],
        cc_addresses: vec!["cc-sentinel@secret-domain.test".into()],
        message_id: Some("<mid-sentinel@secret-domain.test>".into()),
        plain_text: Some("SENTINEL_PLAIN_BODY_7410".into()),
        html: Some("<p>SENTINEL_HTML_BODY_6529</p>".into()),
        readable_text: "SENTINEL_READABLE_BODY_5638".into(),
        has_rich_html: true,
        budget_degradation: None,
        inline_images: vec![InlineImage {
            part: 1,
            label: "SENTINEL_INLINE_LABEL_4721".into(),
            width: 8,
            height: 1,
            rgba: b"SENTINEL_RGBA_BYTES_3847_PADDING".to_vec(),
            content_id: Some("SENTINEL_CID_2910@secret.test".into()),
            original_size: Some((8, 1)),
        }],
        attachments: vec![ParsedAttachment {
            content_index: 2,
            filename: Some("SENTINEL_FILENAME_1029.pdf".into()),
            mime_type: "application/pdf".into(),
            size_bytes: 512,
            size_estimated: false,
        }],
        auth_trace: Some(crate::security::AuthTrace {
            headers: vec![crate::security::TraceHeader::Received {
                from: Some("mx-sentinel.secret.test".into()),
                by: None,
            }],
        }),
        thread: Default::default(),
        legacy_cache: false,
    };
    delta_mail.thread.message_id = Some("mid-sentinel@secret-domain.test".into());

    let msg_id = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "acct-s6|Sent".into(),
            uid: 1,
            date: 1_700_000_000,
            subject: "temp".into(),
            sender_name: "temp".into(),
            sender_address: "temp@example.test".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    db.save_body("acct-s6", msg_id, delta_mail.clone(), Default::default())
        .await
        .unwrap();

    let outbox_id = db
        .enqueue_mail(
            "acct-s6".into(),
            "SENTINEL_OUTBOX_SUBJECT_7733".into(),
            "SENTINEL_QUEUED_DRAFT_6622".into(),
            PreparedMail {
                message_id: "<SENTINEL_OUTBOX_MID@secret.test>".into(),
                reverse_path: Some("rev-sentinel@secret.test".into()),
                recipients: vec!["rcpt-sentinel@secret.test".into()],
                mime: b"Subject: SENTINEL_OUTBOX_MIME_5511\r\n\r\nSENTINEL_MIME_BODY_4400".to_vec(),
            },
        )
        .await
        .unwrap();
    db.save_draft("acct-s6".into(), Some("SENTINEL_DRAFT_PAYLOAD_8844".into()))
        .await
        .unwrap();
    let _ = db.claim_delivery("acct-s6".into(), 10).await.unwrap();
    db.delivery_failed(
        "acct-s6",
        outbox_id,
        DeliveryStage::Smtp,
        None,
        "SENTINEL_OUTBOX_ERROR_3399".into(),
    )
    .await
    .unwrap();

    db.checkpoint_truncate().await.unwrap();
    drop(db);

    let disk = scan_db_files(&db_path);
    let sentinels: &[&[u8]] = &[
        b"alice-secret@sentinel.test",
        b"AliceSecretDisplay",
        b"SENTINEL_SUBJECT_ALPHA_9182",
        b"SENTINEL_SENDER_NAME_8391",
        b"sender-sentinel@secret-domain.test",
        b"reply-sentinel@secret-domain.test",
        b"peer-sentinel@secret-domain.test",
        b"cc-sentinel@secret-domain.test",
        b"mid-sentinel@secret-domain.test",
        b"SENTINEL_PLAIN_BODY_7410",
        b"SENTINEL_HTML_BODY_6529",
        b"SENTINEL_READABLE_BODY_5638",
        b"SENTINEL_INLINE_LABEL_4721",
        b"SENTINEL_RGBA_BYTES_3847_PADDING",
        b"SENTINEL_CID_2910@secret.test",
        b"SENTINEL_FILENAME_1029.pdf",
        b"mx-sentinel.secret.test",
        b"SENTINEL_DRAFT_PAYLOAD_8844",
        b"SENTINEL_OUTBOX_SUBJECT_7733",
        b"SENTINEL_QUEUED_DRAFT_6622",
        b"SENTINEL_OUTBOX_MID@secret.test",
        b"rev-sentinel@secret.test",
        b"rcpt-sentinel@secret.test",
        b"SENTINEL_OUTBOX_MIME_5511",
        b"SENTINEL_MIME_BODY_4400",
        b"SENTINEL_OUTBOX_ERROR_3399",
    ];
    for needle in sentinels {
        assert!(
            !contains_subslice(&disk, needle),
            "plaintext sentinel leaked to disk: {}",
            String::from_utf8_lossy(needle)
        );
    }

    // Reopen and verify lossless decryption across all fields.
    let reopened = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    let loaded = reopened
        .body_state("acct-s6", msg_id)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(loaded.subject, delta_mail.subject);
    assert_eq!(loaded.plain_text, delta_mail.plain_text);
    assert_eq!(loaded.html, delta_mail.html);
    assert_eq!(loaded.readable_text, delta_mail.readable_text);
    assert_eq!(loaded.inline_images, delta_mail.inline_images);
    assert_eq!(loaded.attachments, delta_mail.attachments);
    assert_eq!(loaded.auth_trace, delta_mail.auth_trace);
    assert_eq!(
        reopened.draft("acct-s6".into()).await.unwrap().as_deref(),
        Some("SENTINEL_DRAFT_PAYLOAD_8844")
    );
    let outbox = reopened.outbox("acct-s6".into()).await.unwrap();
    assert_eq!(outbox[0].subject, "SENTINEL_OUTBOX_SUBJECT_7733");
    assert_eq!(outbox[0].error, "SENTINEL_OUTBOX_ERROR_3399");
    assert!(
        reopened
            .is_known_sender("acct-s6", "peer-sentinel@secret-domain.test")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn tampered_ciphertext_and_cross_row_aad_copy_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("tamper.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();
    db.save_account("a", "a@example.test", "A").await.unwrap();
    db.save_folder(Folder {
        id: "in".into(),
        account_id: "a".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.set_folder_uid_validity("a", 1).await.unwrap();
    let id1 = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "in".into(),
            uid: 1,
            date: 10,
            subject: "One".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let id2 = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "in".into(),
            uid: 2,
            date: 20,
            subject: "Two".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Cross-row ciphertext swap triggers AAD failure.
    db.call(move |conn| {
        let blob: Vec<u8> =
            conn.query_row("SELECT subject FROM messages WHERE id=?1", [id1], |r| {
                r.get(0)
            })?;
        conn.execute(
            "UPDATE messages SET subject=?2 WHERE id=?1",
            params![id2, blob],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    assert!(matches!(
        db.list("a", "in", "", 0, 10).await,
        Err(StorageError::DecryptionFailed)
    ));

    // Bit-flip on ciphertext/tag also fails closed.
    db.call(move |conn| {
        let mut blob: Vec<u8> =
            conn.query_row("SELECT subject FROM messages WHERE id=?1", [id1], |r| {
                r.get(0)
            })?;
        let last = blob.len() - 1;
        blob[last] ^= 0x80;
        conn.execute(
            "UPDATE messages SET subject=?2 WHERE id=?1",
            params![id1, blob],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    assert!(matches!(
        db.list("a", "in", "", 0, 10).await,
        Err(StorageError::DecryptionFailed)
    ));
}

#[tokio::test]
async fn missing_or_wrong_key_refuses_to_open_without_overwriting_db() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("locked.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();
    db.save_account("a", "a@example.test", "A").await.unwrap();
    db.save_folder(Folder {
        id: "in".into(),
        account_id: "a".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.set_folder_uid_validity("a", 1).await.unwrap();
    db.seed_cached_message(CachedMessageSeed {
        folder_id: "in".into(),
        uid: 1,
        date: 100,
        subject: "Locked body".into(),
        readable_text: Some("Important offline body".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    db.save_draft("a".into(), Some("important draft".into()))
        .await
        .unwrap();
    db.checkpoint_truncate().await.unwrap();
    drop(db);

    // Wait briefly if the async SQLite worker thread is still releasing the file handle on Windows,
    // then snapshot bytes and read `key_id` read-only.
    let key_id: String = {
        let conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let raw: Vec<u8> = conn
            .query_row(
                "SELECT value FROM storage_meta WHERE key='key_id'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        String::from_utf8(raw).unwrap()
    };
    let before = std::fs::read(&db_path).unwrap();

    // Missing key
    let empty_keys = Arc::new(MemoryKeyProvider::default());
    assert!(matches!(
        Storage::open_with_key_provider(&db_path, empty_keys).await,
        Err(StorageError::MissingKey)
    ));
    assert_eq!(std::fs::read(&db_path).unwrap(), before);

    // Wrong key
    let wrong_keys = Arc::new(MemoryKeyProvider::default());
    wrong_keys
        .store_key(&key_id, &crypto::DataKey::generate().unwrap())
        .unwrap();
    assert!(matches!(
        Storage::open_with_key_provider(&db_path, wrong_keys).await,
        Err(StorageError::KeyMismatch)
    ));
    assert_eq!(std::fs::read(&db_path).unwrap(), before);

    // Original key still works
    let ok = Storage::open_with_key_provider(&db_path, keys)
        .await
        .unwrap();
    assert_eq!(
        ok.draft("a".into()).await.unwrap().as_deref(),
        Some("important draft")
    );
}

#[tokio::test]
async fn migrates_legacy_v7_plaintext_db_atomically_and_wipes_old_pages() {
    struct FailingStoreKeyProvider;
    impl KeyProvider for FailingStoreKeyProvider {
        fn load_key(
            &self,
            _scope_id: &str,
        ) -> std::result::Result<Option<crypto::DataKey>, KeyError> {
            Ok(None)
        }
        fn store_key(
            &self,
            _scope_id: &str,
            _key: &crypto::DataKey,
        ) -> std::result::Result<(), KeyError> {
            Err(KeyError::Unavailable)
        }
        fn delete_key(&self, _scope_id: &str) -> std::result::Result<(), KeyError> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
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
            "INSERT INTO folders(id,account_id,display_name,remote_name,uid_validity) VALUES ('in','legacy','收件箱','INBOX',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages(id,folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,plain_text,html,recipients,to_addresses)
             VALUES (1,'in',1,100,'LEGACY_PLAINTEXT_SUBJECT','LegacySender','legacy-peer@sentinel.test',0,0,'LEGACY_PLAINTEXT_BODY','LEGACY_PLAIN','<p>LEGACY_HTML</p>','legacy@sentinel.test','legacy@sentinel.test')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO inline_images(message_id,part,label,width,height,rgba,content_id) VALUES (1,1,'LEGACY_IMG_LABEL',1,1,?,'legacy-cid')",
            [b"LEGACY_RGBA_1234".as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachments VALUES (1,2,'LEGACY_ATTACHMENT.pdf','application/pdf',42)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_auth VALUES (1, '{\"headers\":[{\"Received\":{\"from\":\"LEGACY_AUTH_HOP\",\"by\":null}}]}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO known_contacts VALUES ('legacy','legacy-contact@sentinel.test',0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO drafts VALUES ('legacy',0,'LEGACY_DRAFT_PAYLOAD')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO outbox(account_id,subject,message_id,reverse_path,recipients,mime,state,error)
             VALUES ('legacy','LEGACY_OUTBOX_SUBJ','<legacy@mid>','rev@sentinel.test','rcpt@sentinel.test',?,'pending','LEGACY_OUTBOX_ERR')",
            [b"LEGACY_OUTBOX_MIME".as_slice()],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // Confirm legacy file actually contains plaintext before migration.
    let pre_disk = scan_db_files(&db_path);
    assert!(contains_subslice(&pre_disk, b"LEGACY_PLAINTEXT_BODY"));

    // Failed key persistence must not corrupt the legacy v7 database.
    assert!(matches!(
        Storage::open_with_key_provider(&db_path, Arc::new(FailingStoreKeyProvider)).await,
        Err(StorageError::KeyStoreUnavailable)
    ));
    {
        let conn = Connection::open(&db_path).unwrap();
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 7);
    }

    // Successful migration to v9.
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();
    let (ver, secure_delete, temp_store, db_id, key_id): (i64, i64, i64, String, String) = db
        .call(|conn| {
            let db_id: Vec<u8> = conn.query_row(
                "SELECT value FROM storage_meta WHERE key='database_id'",
                [],
                |r| r.get(0),
            )?;
            let key_id: Vec<u8> = conn.query_row(
                "SELECT value FROM storage_meta WHERE key='key_id'",
                [],
                |r| r.get(0),
            )?;
            Ok((
                conn.query_row("PRAGMA user_version", [], |r| r.get(0))?,
                conn.query_row("PRAGMA secure_delete", [], |r| r.get(0))?,
                conn.query_row("PRAGMA temp_store", [], |r| r.get(0))?,
                String::from_utf8(db_id).unwrap(),
                String::from_utf8(key_id).unwrap(),
            ))
        })
        .await
        .unwrap();
    assert_eq!(ver, 9);
    assert!(crypto::is_valid_database_id(&db_id));
    assert!(crypto::is_valid_key_id(&key_id));
    assert!(keys.contains_key(&key_id));
    assert_eq!(secure_delete, 1);
    assert_eq!(temp_store, 2);

    let body = db.body_state("legacy", 1).await.unwrap().body.unwrap();
    assert_eq!(body.subject.as_deref(), Some("LEGACY_PLAINTEXT_SUBJECT"));
    assert_eq!(body.readable_text, "LEGACY_PLAINTEXT_BODY");
    assert_eq!(body.inline_images[0].rgba, b"LEGACY_RGBA_1234");
    assert_eq!(
        body.attachments[0].filename.as_deref(),
        Some("LEGACY_ATTACHMENT.pdf")
    );
    assert!(body.auth_trace.is_some());
    assert!(
        db.is_known_sender("legacy", "legacy-contact@sentinel.test")
            .await
            .unwrap()
    );
    assert_eq!(
        db.draft("legacy".into()).await.unwrap().as_deref(),
        Some("LEGACY_DRAFT_PAYLOAD")
    );
    let outbox = db.outbox("legacy".into()).await.unwrap();
    assert_eq!(outbox[0].subject, "LEGACY_OUTBOX_SUBJ");
    assert_eq!(outbox[0].error, "LEGACY_OUTBOX_ERR");
    let delivery = db
        .claim_delivery("legacy".into(), 0)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delivery.mail.mime, b"LEGACY_OUTBOX_MIME");
    drop(db);

    let post_disk = scan_db_files(&db_path);
    for needle in [
        b"LEGACY_PLAINTEXT_SUBJECT".as_slice(),
        b"LEGACY_PLAINTEXT_BODY",
        b"LEGACY_HTML",
        b"LEGACY_RGBA_1234",
        b"LEGACY_ATTACHMENT.pdf",
        b"LEGACY_AUTH_HOP",
        b"legacy-contact@sentinel.test",
        b"LEGACY_DRAFT_PAYLOAD",
        b"LEGACY_OUTBOX_SUBJ",
        b"LEGACY_OUTBOX_MIME",
        b"LEGACY_OUTBOX_ERR",
    ] {
        assert!(
            !contains_subslice(&post_disk, needle),
            "old plaintext remnant remained after migration: {}",
            String::from_utf8_lossy(needle)
        );
    }
}

#[tokio::test]
async fn remove_account_erases_all_account_data_and_preserves_other_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("remove.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();

    for (id, email) in [
        ("acct-a", "remove-a@sentinel.test"),
        ("acct-b", "keep-b@sentinel.test"),
    ] {
        let cfg = sample_account(id, email, id);
        db.save_profile(&cfg, None, id == "acct-a").await.unwrap();
        db.save_folder(Folder {
            id: format!("{id}|INBOX"),
            account_id: id.into(),
            display_name: "INBOX".into(),
            remote_name: "INBOX".into(),
        })
        .await
        .unwrap();
        db.set_desktop_value(DesktopKey::Trash(id), Some("Trash".into()))
            .await
            .unwrap();
        db.seed_cached_message(CachedMessageSeed {
            folder_id: format!("{id}|INBOX"),
            uid: 1,
            date: 100,
            subject: format!("Subject {id}"),
            readable_text: Some(format!("Body {id}")),
            inline_images: vec![(1, "img".into(), 1, 1, vec![1, 2, 3, 4], None, None, None)],
            attachments: vec![(1, Some(format!("{id}.pdf")), "application/pdf".into(), 10)],
            ..Default::default()
        })
        .await
        .unwrap();
        db.save_draft(id.into(), Some(format!("Draft {id}")))
            .await
            .unwrap();
        db.record_known_contact_for_test(id, &format!("peer-{id}@example.test"))
            .await
            .unwrap();
    }

    db.remove_account("acct-a").await.unwrap();
    let summary = db.cache_summary().await.unwrap();
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.body_count, 1);
    assert_eq!(summary.draft_count, 1);
    assert_eq!(db.profiles().await.unwrap().len(), 1);
    assert_eq!(db.profiles().await.unwrap()[0].0.id, "acct-b");
    assert!(db.draft("acct-a".into()).await.unwrap().is_none());
    assert_eq!(
        db.draft("acct-b".into()).await.unwrap().as_deref(),
        Some("Draft acct-b")
    );
    drop(db);

    let disk = scan_db_files(&db_path);
    assert!(!contains_subslice(&disk, b"remove-a@sentinel.test"));
    assert!(!contains_subslice(&disk, b"acct-a"));
}

#[tokio::test]
async fn cache_retention_prunes_only_expired_bodies_and_preserves_drafts_outbox() {
    let db = Storage::open(":memory:").await.unwrap();
    db.save_account("a", "a@example.test", "A").await.unwrap();
    db.save_folder(Folder {
        id: "in".into(),
        account_id: "a".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.set_folder_uid_validity("a", 1).await.unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_id = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "in".into(),
            uid: 1,
            date: now - 60 * 86_400,
            subject: "Old mail".into(),
            readable_text: Some("Old cached body".into()),
            inline_images: vec![(1, "old".into(), 1, 1, vec![9; 4], None, None, None)],
            attachments: vec![(1, Some("old.txt".into()), "text/plain".into(), 5)],
            ..Default::default()
        })
        .await
        .unwrap();
    let recent_id = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "in".into(),
            uid: 2,
            date: now - 2 * 86_400,
            subject: "Recent mail".into(),
            readable_text: Some("Recent cached body".into()),
            inline_images: vec![(1, "new".into(), 1, 1, vec![7; 4], None, None, None)],
            ..Default::default()
        })
        .await
        .unwrap();
    db.enqueue_mail(
        "a".into(),
        "Keep outbox".into(),
        "queued".into(),
        PreparedMail {
            message_id: "<out@example.test>".into(),
            reverse_path: None,
            recipients: vec!["to@example.test".into()],
            mime: b"raw".to_vec(),
        },
    )
    .await
    .unwrap();
    db.save_draft("a".into(), Some("Keep draft".into()))
        .await
        .unwrap();

    assert_eq!(db.cache_retention_days().await.unwrap(), (0, false));
    let pruned_on_set = db.set_cache_retention_days(30).await.unwrap();
    assert_eq!(pruned_on_set, 1);
    assert_eq!(db.cache_retention_days().await.unwrap(), (30, false));
    assert_eq!(db.prune_expired_cache_at(now).await.unwrap(), 0);

    assert!(db.body_state("a", old_id).await.unwrap().body.is_none());
    let recent_body = db.body_state("a", recent_id).await.unwrap().body.unwrap();
    assert_eq!(recent_body.readable_text, "Recent cached body");
    assert_eq!(recent_body.inline_images.len(), 1);
    let summary = db.cache_summary().await.unwrap();
    assert_eq!(summary.message_count, 2);
    assert_eq!(summary.body_count, 1);
    assert_eq!(summary.draft_count, 1);
    assert_eq!(summary.pending_outbox_count, 1);
    assert_eq!(
        db.draft("a".into()).await.unwrap().as_deref(),
        Some("Keep draft")
    );
}

#[tokio::test]
async fn clear_local_cache_erases_mail_caches_and_preserves_accounts_drafts_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("clear.sqlite");
    let keys = Arc::new(MemoryKeyProvider::default());
    let db = Storage::open_with_key_provider(&db_path, keys.clone())
        .await
        .unwrap();

    let cfg = sample_account("a", "me@example.test", "Me");
    db.save_profile(&cfg, None, true).await.unwrap();
    db.save_folder(Folder {
        id: "a|INBOX".into(),
        account_id: "a".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.seed_cached_message(CachedMessageSeed {
        folder_id: "a|INBOX".into(),
        uid: 1,
        date: 100,
        subject: "CLEAR_CACHE_SENTINEL_SUBJECT".into(),
        readable_text: Some("CLEAR_CACHE_SENTINEL_BODY".into()),
        inline_images: vec![(1, "img".into(), 1, 1, vec![1, 2, 3, 4], None, None, None)],
        ..Default::default()
    })
    .await
    .unwrap();
    db.record_known_contact_for_test("a", "peer@example.test")
        .await
        .unwrap();
    db.enqueue_mail(
        "a".into(),
        "Preserved outbox".into(),
        "queued".into(),
        PreparedMail {
            message_id: "<preserved@example.test>".into(),
            reverse_path: None,
            recipients: vec!["to@example.test".into()],
            mime: b"raw-mime".to_vec(),
        },
    )
    .await
    .unwrap();
    db.save_draft("a".into(), Some("Preserved draft".into()))
        .await
        .unwrap();
    db.save_draft_in("a".into(), DraftSlot::Link, Some("Preserved link".into()))
        .await
        .unwrap();

    db.clear_local_cache().await.unwrap();
    let summary = db.cache_summary().await.unwrap();
    assert_eq!(summary.message_count, 0);
    assert_eq!(summary.body_count, 0);
    assert_eq!(summary.body_bytes, 0);
    assert_eq!(summary.draft_count, 2);
    assert_eq!(summary.pending_outbox_count, 1);
    assert!(db.folders("a").await.unwrap().is_empty());
    assert_eq!(db.profiles().await.unwrap().len(), 1);
    assert_eq!(
        db.draft("a".into()).await.unwrap().as_deref(),
        Some("Preserved draft")
    );
    assert_eq!(
        db.draft_in("a".into(), DraftSlot::Link)
            .await
            .unwrap()
            .as_deref(),
        Some("Preserved link")
    );
    assert_eq!(db.outbox("a".into()).await.unwrap().len(), 1);
    drop(db);

    let disk = scan_db_files(&db_path);
    assert!(!contains_subslice(&disk, b"CLEAR_CACHE_SENTINEL_SUBJECT"));
    assert!(!contains_subslice(&disk, b"CLEAR_CACHE_SENTINEL_BODY"));
}

#[tokio::test]
async fn unread_conversation_page_filters_read_messages() {
    let db = Storage::open(":memory:").await.unwrap();
    db.save_account("a", "a@example.test", "A").await.unwrap();
    db.save_folder(Folder {
        id: "in".into(),
        account_id: "a".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    db.set_folder_uid_validity("a", 1).await.unwrap();

    db.seed_cached_message(CachedMessageSeed {
        folder_id: "in".into(),
        uid: 1,
        date: 100,
        subject: "Read thread".into(),
        seen: true,
        thread_id: Some("t-read".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    let unread_id = db
        .seed_cached_message(CachedMessageSeed {
            folder_id: "in".into(),
            uid: 2,
            date: 200,
            subject: "Unread thread".into(),
            seen: false,
            thread_id: Some("t-unread".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    let unread_only = db
        .conversation_page(Some(("a", "in")), "", true, 0, 20)
        .await
        .unwrap();
    assert_eq!(unread_only.len(), 1);
    assert_eq!(unread_only[0].header.id, unread_id);
    assert!(!unread_only[0].header.seen);
}
