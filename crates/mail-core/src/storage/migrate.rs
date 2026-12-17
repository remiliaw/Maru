//! Database identity verification, safe version upgrades (v7/v8 -> v9), and bounded-memory migration.

use std::path::Path;

use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, types::ValueRef,
};
use zeroize::Zeroize;

use super::{
    Result, StorageError, compact_and_harden, crypto,
    crypto::{DataKey, KeyError, KeyProvider, StorageCipher},
    normalize_contact,
};

const KEY_CHECK_AAD_V1: &str = "v1|storage_meta|key_check";
const KEY_CHECK_MAGIC_V1: &[u8] = b"maru-storage-v1-ok";
const KEY_CHECK_MAGIC_V2: &[u8] = b"maru-storage-v2-ok";
const ENC_VERSION_V1: u8 = 1;
const ENC_VERSION_V2: u8 = 2;
const KEY_ALLOC_ATTEMPTS: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct MigrationLimits {
    pub batch_max_rows: usize,
    pub batch_max_bytes: usize,
    pub max_record_bytes: usize,
}

impl Default for MigrationLimits {
    fn default() -> Self {
        Self {
            batch_max_rows: 64,
            batch_max_bytes: 4 * 1024 * 1024,
            max_record_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Default)]
struct StorageMeta {
    encryption_version: Option<Vec<u8>>,
    database_id: Option<Vec<u8>>,
    key_id: Option<Vec<u8>>,
    key_check: Option<Vec<u8>>,
}

impl StorageMeta {
    fn has_any_encryption_fields(&self) -> bool {
        self.encryption_version.is_some()
            || self.database_id.is_some()
            || self.key_id.is_some()
            || self.key_check.is_some()
    }
}

fn map_key_load_error(err: KeyError) -> StorageError {
    match err {
        KeyError::Unavailable | KeyError::StorageFailure => StorageError::KeyStoreUnavailable,
        KeyError::Invalid => StorageError::KeyMismatch,
    }
}

fn map_key_store_error(err: KeyError) -> StorageError {
    match err {
        KeyError::Unavailable | KeyError::StorageFailure => StorageError::KeyStoreUnavailable,
        KeyError::Invalid => StorageError::CryptoFailed,
    }
}

fn read_storage_meta(db: &Connection) -> Result<StorageMeta> {
    let has_meta: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='storage_meta')",
        [],
        |r| r.get(0),
    )?;
    if !has_meta {
        return Err(StorageError::CorruptedMetadata);
    }
    let read_opt = |key: &str| -> Result<Option<Vec<u8>>> {
        Ok(db
            .query_row("SELECT value FROM storage_meta WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    };
    Ok(StorageMeta {
        encryption_version: read_opt("encryption_version")?,
        database_id: read_opt("database_id")?,
        key_id: read_opt("key_id")?,
        key_check: read_opt("key_check")?,
    })
}

fn parse_meta_utf8_id(raw: Option<Vec<u8>>) -> Result<String> {
    let Some(bytes) = raw else {
        return Err(StorageError::CorruptedMetadata);
    };
    String::from_utf8(bytes).map_err(|_| StorageError::CorruptedMetadata)
}

fn allocate_unused_key_id(keys: &dyn KeyProvider) -> Result<String> {
    for _ in 0..KEY_ALLOC_ATTEMPTS {
        let candidate = crypto::generate_key_id()?;
        if keys
            .load_key(&candidate)
            .map_err(map_key_load_error)?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(StorageError::CryptoFailed)
}

fn verify_v9_and_finish(
    db: &mut Connection,
    keys: &dyn KeyProvider,
    meta: StorageMeta,
) -> Result<StorageCipher> {
    let enc_ver = match meta.encryption_version.as_deref() {
        Some([v]) if *v > ENC_VERSION_V2 => return Err(StorageError::Schema(i64::from(*v))),
        Some([ENC_VERSION_V2]) => ENC_VERSION_V2,
        _ => return Err(StorageError::CorruptedMetadata),
    };
    let _ = enc_ver;

    let database_id = parse_meta_utf8_id(meta.database_id)?;
    if !crypto::is_valid_database_id(&database_id) {
        return Err(StorageError::CorruptedMetadata);
    }
    let key_id = parse_meta_utf8_id(meta.key_id)?;
    if !crypto::is_valid_key_id(&key_id) {
        return Err(StorageError::CorruptedMetadata);
    }
    let Some(check_blob) = meta.key_check else {
        return Err(StorageError::CorruptedMetadata);
    };
    if check_blob.len() < crypto::MAGIC.len() + crypto::NONCE_LEN + crypto::TAG_LEN {
        return Err(StorageError::CorruptedMetadata);
    }

    let key = keys
        .load_key(&key_id)
        .map_err(map_key_load_error)?
        .ok_or(StorageError::MissingKey)?;
    let cipher = StorageCipher::new(&key)?;
    let aad = crypto::key_check_v2_aad(&database_id, &key_id);
    let plain = cipher
        .decrypt_bytes(&aad, &check_blob)
        .map_err(|_| StorageError::KeyMismatch)?;
    if plain.as_slice() != KEY_CHECK_MAGIC_V2 {
        return Err(StorageError::KeyMismatch);
    }

    post_unlock_maintenance(db, &cipher)?;
    Ok(cipher)
}

fn upgrade_v8_to_v9(
    db: &mut Connection,
    keys: &dyn KeyProvider,
    legacy_scope_id: &str,
    meta: StorageMeta,
) -> Result<StorageCipher> {
    match meta.encryption_version.as_deref() {
        Some([v]) if *v > ENC_VERSION_V2 => return Err(StorageError::Schema(i64::from(*v))),
        Some([ENC_VERSION_V1]) => {}
        _ => return Err(StorageError::CorruptedMetadata),
    }
    if meta.database_id.is_some() || meta.key_id.is_some() {
        return Err(StorageError::CorruptedMetadata);
    }
    let Some(check_blob) = meta.key_check else {
        return Err(StorageError::CorruptedMetadata);
    };
    if check_blob.len() < crypto::MAGIC.len() + crypto::NONCE_LEN + crypto::TAG_LEN {
        return Err(StorageError::CorruptedMetadata);
    }

    let legacy_key = keys
        .load_key(legacy_scope_id)
        .map_err(map_key_load_error)?
        .ok_or(StorageError::MissingKey)?;
    let cipher = StorageCipher::new(&legacy_key)?;
    let plain = cipher
        .decrypt_bytes(KEY_CHECK_AAD_V1, &check_blob)
        .map_err(|_| StorageError::KeyMismatch)?;
    if plain.as_slice() != KEY_CHECK_MAGIC_V1 {
        return Err(StorageError::KeyMismatch);
    }

    // Decryption with the S6 key succeeded. Allocate a fresh decoupled identity and
    // store the same valid 256-bit key under `db-v2:<new_key_id>`. Never delete `legacy_scope_id`
    // so pre-upgrade S6 backups remain recoverable.
    let new_db_id = crypto::generate_database_id()?;
    let new_key_id = allocate_unused_key_id(keys)?;
    keys.store_key(&new_key_id, &legacy_key)
        .map_err(map_key_store_error)?;

    enum CommitOutcome {
        Upgraded,
        AlreadyV9,
    }

    let commit_res = (|| -> Result<CommitOutcome> {
        let key_check_v2 = cipher.encrypt_bytes(
            &crypto::key_check_v2_aad(&new_db_id, &new_key_id),
            KEY_CHECK_MAGIC_V2,
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if current_ver == 9 {
            return Ok(CommitOutcome::AlreadyV9);
        }
        if current_ver != 8 {
            return Err(StorageError::CorruptedMetadata);
        }
        write_v2_meta(&tx, &new_db_id, &new_key_id, &key_check_v2)?;
        tx.pragma_update(None, "user_version", 9)?;
        tx.commit()?;
        Ok(CommitOutcome::Upgraded)
    })();

    match commit_res {
        Ok(CommitOutcome::Upgraded) => {
            post_unlock_maintenance(db, &cipher)?;
            Ok(cipher)
        }
        Ok(CommitOutcome::AlreadyV9) => {
            // Another process completed the upgrade before our transaction acquired the lock;
            // clean up only the key created by this aborted attempt.
            let _ = keys.delete_key(&new_key_id);
            let refreshed = read_storage_meta(db)?;
            verify_v9_and_finish(db, keys, refreshed)
        }
        Err(err) => {
            let _ = keys.delete_key(&new_key_id);
            Err(err)
        }
    }
}

pub(super) fn unlock_or_migrate(
    db: &mut Connection,
    keys: &dyn KeyProvider,
    legacy_scope_id: &str,
    db_path: Option<&Path>,
    limits: MigrationLimits,
) -> Result<StorageCipher> {
    let user_version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if !(0..=9).contains(&user_version) {
        return Err(StorageError::Schema(user_version));
    }

    let meta = read_storage_meta(db)?;

    if user_version == 9 {
        return verify_v9_and_finish(db, keys, meta);
    }

    if user_version == 8 {
        return upgrade_v8_to_v9(db, keys, legacy_scope_id, meta);
    }

    if user_version != 7 {
        return Err(StorageError::Schema(user_version));
    }

    if meta.has_any_encryption_fields() {
        return Err(StorageError::CorruptedMetadata);
    }

    // Legacy v7 plaintext (or newly created empty v7) database: allocate fresh decoupled
    // database_id/key_id and persist the new key before migrating atomically to v9.
    let new_db_id = crypto::generate_database_id()?;
    let new_key_id = allocate_unused_key_id(keys)?;
    let key = DataKey::generate()?;
    keys.store_key(&new_key_id, &key)
        .map_err(map_key_store_error)?;
    let cipher = StorageCipher::new(&key)?;

    enum V7Outcome {
        Migrated(bool),
        AlreadyV8,
        AlreadyV9,
    }

    let migrate_res = (|| -> Result<V7Outcome> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if current_ver == 9 {
            return Ok(V7Outcome::AlreadyV9);
        }
        if current_ver == 8 {
            return Ok(V7Outcome::AlreadyV8);
        }
        if current_ver != 7 {
            return Err(StorageError::Schema(current_ver));
        }

        let had_legacy = migrate_v7_tables(&tx, &cipher, limits)?;

        let key_check = cipher.encrypt_bytes(
            &crypto::key_check_v2_aad(&new_db_id, &new_key_id),
            KEY_CHECK_MAGIC_V2,
        )?;
        write_v2_meta(&tx, &new_db_id, &new_key_id, &key_check)?;
        tx.pragma_update(None, "user_version", 9)?;
        tx.commit()?;
        Ok(V7Outcome::Migrated(had_legacy))
    })();

    let had_legacy = match migrate_res {
        Ok(V7Outcome::Migrated(had)) => had,
        Ok(V7Outcome::AlreadyV9) => {
            let _ = keys.delete_key(&new_key_id);
            let refreshed = read_storage_meta(db)?;
            return verify_v9_and_finish(db, keys, refreshed);
        }
        Ok(V7Outcome::AlreadyV8) => {
            let _ = keys.delete_key(&new_key_id);
            let refreshed = read_storage_meta(db)?;
            return upgrade_v8_to_v9(db, keys, legacy_scope_id, refreshed);
        }
        Err(err) => {
            let _ = keys.delete_key(&new_key_id);
            return Err(err);
        }
    };

    if had_legacy {
        compact_and_harden(db, db_path)?;
    }
    post_unlock_maintenance(db, &cipher)?;
    Ok(cipher)
}

fn write_v2_meta(
    tx: &Transaction<'_>,
    database_id: &str,
    key_id: &str,
    key_check: &[u8],
) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('encryption_version', ?1)",
        [&[ENC_VERSION_V2][..]],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('database_id', ?1)",
        [database_id.as_bytes()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('key_id', ?1)",
        [key_id.as_bytes()],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('key_check', ?1)",
        [key_check],
    )?;
    Ok(())
}

fn post_unlock_maintenance(db: &mut Connection, cipher: &StorageCipher) -> Result<()> {
    let trimmed = super::cache::trim_to_budget(db)?;
    let pruned = super::cache::prune_expired_now(db, cipher)?;
    if trimmed || pruned > 0 {
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    Ok(())
}

fn check_record_budget(
    table: &'static str,
    raw_bytes: i64,
    limits: MigrationLimits,
) -> Result<usize> {
    let bytes = u64::try_from(raw_bytes.max(0)).unwrap_or(u64::MAX);
    let limit = limits.max_record_bytes as u64;
    if bytes > limit {
        return Err(StorageError::MigrationBudgetExceeded {
            table,
            record_bytes: bytes,
            limit_bytes: limit,
        });
    }
    Ok(bytes as usize)
}

fn migrate_v7_tables(
    tx: &Transaction<'_>,
    cipher: &StorageCipher,
    limits: MigrationLimits,
) -> Result<bool> {
    let mut had_legacy = false;
    let batch_limit = i64::try_from(limits.batch_max_rows.max(1)).unwrap_or(64);

    // 1. accounts (cursor by rowid, bounded by batch_max_rows & batch_max_bytes)
    {
        let mut last_rowid = 0i64;
        let mut sel = tx.prepare(
            "SELECT rowid, id, email, display_name FROM accounts WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut upd = tx.prepare("UPDATE accounts SET email=?2, display_name=?3 WHERE rowid=?1")?;
        loop {
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            {
                let mut rows = sel.query(params![last_rowid, batch_limit])?;
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let id = legacy_str(row, 1)?;
                    let email = legacy_str(row, 2)?;
                    let name = legacy_str(row, 3)?;
                    let rec_bytes = id.len() + email.len() + name.len();
                    if rec_bytes > limits.max_record_bytes {
                        return Err(StorageError::MigrationBudgetExceeded {
                            table: "accounts",
                            record_bytes: rec_bytes as u64,
                            limit_bytes: limits.max_record_bytes as u64,
                        });
                    }
                    last_rowid = rowid;
                    batch_bytes = batch_bytes.saturating_add(rec_bytes);
                    batch.push((rowid, id, email, name));
                    if batch_bytes >= limits.batch_max_bytes {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                break;
            }
            had_legacy = true;
            for (rowid, id, mut email, mut name) in batch {
                let email_enc = cipher.encrypt_str(&crypto::account_aad("email", &id), &email)?;
                let name_enc =
                    cipher.encrypt_str(&crypto::account_aad("display_name", &id), &name)?;
                email.zeroize();
                name.zeroize();
                upd.execute(params![rowid, email_enc, name_enc])?;
            }
        }
    }

    // 2. account_profiles (cursor by rowid, bounded by batch_max_rows & batch_max_bytes)
    {
        let mut last_rowid = 0i64;
        let mut sel = tx.prepare(
            "SELECT rowid, account_id, config, oauth FROM account_profiles WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut upd =
            tx.prepare("UPDATE account_profiles SET config=?2, oauth=?3 WHERE rowid=?1")?;
        loop {
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            {
                let mut rows = sel.query(params![last_rowid, batch_limit])?;
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let id = legacy_str(row, 1)?;
                    let cfg = legacy_str(row, 2)?;
                    let oauth = legacy_opt_str(row, 3)?;
                    let rec_bytes = id.len() + cfg.len() + oauth.as_deref().map_or(0, str::len);
                    if rec_bytes > limits.max_record_bytes {
                        return Err(StorageError::MigrationBudgetExceeded {
                            table: "account_profiles",
                            record_bytes: rec_bytes as u64,
                            limit_bytes: limits.max_record_bytes as u64,
                        });
                    }
                    last_rowid = rowid;
                    batch_bytes = batch_bytes.saturating_add(rec_bytes);
                    batch.push((rowid, id, cfg, oauth));
                    if batch_bytes >= limits.batch_max_bytes {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                break;
            }
            had_legacy = true;
            for (rowid, id, mut cfg, mut oauth) in batch {
                let cfg_enc = cipher.encrypt_str(&crypto::profile_aad("config", &id), &cfg)?;
                let oauth_enc =
                    cipher.encrypt_opt_str(&crypto::profile_aad("oauth", &id), oauth.as_deref())?;
                cfg.zeroize();
                if let Some(ref mut o) = oauth {
                    o.zeroize();
                }
                upd.execute(params![rowid, cfg_enc, oauth_enc])?;
            }
        }
    }

    // 3. desktop_values (cursor by rowid, pre-checked size)
    {
        let mut last_rowid = 0i64;
        let mut sel = tx.prepare(
            "SELECT rowid, length(CAST(key AS BLOB)) + length(CAST(value AS BLOB))
             FROM desktop_values WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut fetch = tx.prepare("SELECT key, value FROM desktop_values WHERE rowid=?1")?;
        let mut upd = tx.prepare("UPDATE desktop_values SET value=?2 WHERE rowid=?1")?;
        loop {
            let ids = {
                let mut rows = sel.query(params![last_rowid, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let bytes = check_record_budget("desktop_values", row.get(1)?, limits)?;
                    list.push((rowid, bytes));
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for (rowid, _) in ids {
                last_rowid = rowid;
                let (k, mut v) = fetch.query_row([rowid], |row| {
                    Ok((legacy_str(row, 0)?, legacy_str(row, 1)?))
                })?;
                let enc = cipher.encrypt_str(&crypto::desktop_value_aad(&k), &v)?;
                v.zeroize();
                upd.execute(params![rowid, enc])?;
            }
        }
    }

    // 4. messages (key-window cursor, pre-checked size in SQL, single-record fetch/encrypt/zeroize)
    {
        let mut last_msg_id = 0i64;
        let mut id_sel = tx.prepare(
            "SELECT id,
                length(CAST(subject AS BLOB)) + length(CAST(sender_name AS BLOB))
                + length(CAST(sender_address AS BLOB))
                + coalesce(length(CAST(readable_text AS BLOB)), 0)
                + coalesce(length(CAST(plain_text AS BLOB)), 0)
                + coalesce(length(CAST(html AS BLOB)), 0)
                + length(CAST(recipients AS BLOB))
                + coalesce(length(CAST(reply_address AS BLOB)), 0)
                + coalesce(length(CAST(message_id_header AS BLOB)), 0)
                + coalesce(length(CAST(references_json AS BLOB)), 0)
                + coalesce(length(CAST(to_addresses AS BLOB)), 0)
                + coalesce(length(CAST(cc_addresses AS BLOB)), 0)
             FROM messages WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let mut fetch = tx.prepare(
            "SELECT folder_id, uid, subject, sender_name, sender_address,
                    readable_text, plain_text, html, recipients, reply_address,
                    message_id_header, references_json, to_addresses, cc_addresses,
                    message_id, in_reply_to, thread_id, subject_key
             FROM messages WHERE id=?1",
        )?;
        let mut msg_upd = tx.prepare(
            "UPDATE messages SET subject=?2, sender_name=?3, sender_address=?4,
             readable_text=?5, plain_text=?6, html=?7, recipients=?8, reply_address=?9,
             message_id_header=?10, references_json=?11, to_addresses=?12, cc_addresses=?13,
             message_id=?14, in_reply_to=?15, thread_id=?16, subject_key=?17 WHERE id=?1",
        )?;
        loop {
            let ids = {
                let mut rows = id_sel.query(params![last_msg_id, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let _ = check_record_budget("messages", row.get(1)?, limits)?;
                    list.push(id);
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for id in ids {
                last_msg_id = id;
                let (
                    folder_id,
                    uid,
                    mut subject,
                    mut sender_name,
                    mut sender_address,
                    mut readable_text,
                    mut plain_text,
                    mut html,
                    mut recipients,
                    mut reply_address,
                    mut message_id_header,
                    mut references_json,
                    mut to_addresses,
                    mut cc_addresses,
                    message_id,
                    in_reply_to,
                    thread_id,
                    subject_key,
                ) = fetch.query_row([id], |row| {
                    Ok((
                        legacy_str(row, 0)?,
                        row.get::<_, u32>(1)?,
                        legacy_str(row, 2)?,
                        legacy_str(row, 3)?,
                        legacy_str(row, 4)?,
                        legacy_opt_str(row, 5)?,
                        legacy_opt_str(row, 6)?,
                        legacy_opt_str(row, 7)?,
                        legacy_str(row, 8)?,
                        legacy_opt_str(row, 9)?,
                        legacy_opt_str(row, 10)?,
                        legacy_opt_str(row, 11)?,
                        legacy_opt_str(row, 12)?,
                        legacy_opt_str(row, 13)?,
                        legacy_opt_str(row, 14)?,
                        legacy_opt_str(row, 15)?,
                        legacy_opt_str(row, 16)?,
                        legacy_opt_str(row, 17)?,
                    ))
                })?;

                let msg_id_hash = message_id
                    .as_deref()
                    .map(|v| cipher.blind_index("msg_id", v));
                let reply_hash = in_reply_to
                    .as_deref()
                    .map(|v| cipher.blind_index("msg_id", v));
                let tid_hash = rekey_thread_id(cipher, thread_id);
                let sk_hash = subject_key.map(|s| {
                    if s.is_empty() {
                        String::new()
                    } else {
                        cipher.blind_index("subject_key", &s)
                    }
                });

                let subject_enc = cipher
                    .encrypt_str(&crypto::message_aad("subject", &folder_id, uid), &subject)?;
                let name_enc = cipher.encrypt_str(
                    &crypto::message_aad("sender_name", &folder_id, uid),
                    &sender_name,
                )?;
                let addr_enc = cipher.encrypt_str(
                    &crypto::message_aad("sender_address", &folder_id, uid),
                    &sender_address,
                )?;
                let readable_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("readable_text", &folder_id, uid),
                    readable_text.as_deref(),
                )?;
                let plain_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("plain_text", &folder_id, uid),
                    plain_text.as_deref(),
                )?;
                let html_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("html", &folder_id, uid),
                    html.as_deref(),
                )?;
                let rec_enc = cipher.encrypt_str(
                    &crypto::message_aad("recipients", &folder_id, uid),
                    &recipients,
                )?;
                let reply_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("reply_address", &folder_id, uid),
                    reply_address.as_deref(),
                )?;
                let mid_hdr_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("message_id_header", &folder_id, uid),
                    message_id_header.as_deref(),
                )?;
                let ref_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("references_json", &folder_id, uid),
                    references_json.as_deref(),
                )?;
                let to_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("to_addresses", &folder_id, uid),
                    to_addresses.as_deref(),
                )?;
                let cc_enc = cipher.encrypt_opt_str(
                    &crypto::message_aad("cc_addresses", &folder_id, uid),
                    cc_addresses.as_deref(),
                )?;

                subject.zeroize();
                sender_name.zeroize();
                sender_address.zeroize();
                if let Some(ref mut s) = readable_text {
                    s.zeroize();
                }
                if let Some(ref mut s) = plain_text {
                    s.zeroize();
                }
                if let Some(ref mut s) = html {
                    s.zeroize();
                }
                recipients.zeroize();
                if let Some(ref mut s) = reply_address {
                    s.zeroize();
                }
                if let Some(ref mut s) = message_id_header {
                    s.zeroize();
                }
                if let Some(ref mut s) = references_json {
                    s.zeroize();
                }
                if let Some(ref mut s) = to_addresses {
                    s.zeroize();
                }
                if let Some(ref mut s) = cc_addresses {
                    s.zeroize();
                }
                drop((readable_text, plain_text, html));

                msg_upd.execute(params![
                    id,
                    subject_enc,
                    name_enc,
                    addr_enc,
                    readable_enc,
                    plain_enc,
                    html_enc,
                    rec_enc,
                    reply_enc,
                    mid_hdr_enc,
                    ref_enc,
                    to_enc,
                    cc_enc,
                    msg_id_hash,
                    reply_hash,
                    tid_hash,
                    sk_hash
                ])?;
            }
        }
    }

    // 5. thread_aliases (batched cursor into in-transaction staging table)
    {
        let has_aliases: bool =
            tx.query_row("SELECT EXISTS(SELECT 1 FROM thread_aliases)", [], |r| {
                r.get(0)
            })?;
        if has_aliases {
            had_legacy = true;
            tx.execute_batch(
                "CREATE TABLE _migrate_thread_aliases (
                    account_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    PRIMARY KEY(account_id, message_id)
                );",
            )?;
            {
                let mut last_rowid = 0i64;
                let mut sel = tx.prepare(
                    "SELECT rowid, account_id, message_id, thread_id FROM thread_aliases
                     WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
                )?;
                let mut ins = tx.prepare(
                    "INSERT OR REPLACE INTO _migrate_thread_aliases(account_id, message_id, thread_id)
                     VALUES (?1, ?2, ?3)",
                )?;
                loop {
                    let mut batch = Vec::new();
                    let mut batch_bytes = 0usize;
                    {
                        let mut rows = sel.query(params![last_rowid, batch_limit])?;
                        while let Some(row) = rows.next()? {
                            let rowid: i64 = row.get(0)?;
                            let acc = legacy_str(row, 1)?;
                            let mid = legacy_str(row, 2)?;
                            let tid = legacy_str(row, 3)?;
                            let rec_bytes = acc.len() + mid.len() + tid.len();
                            if rec_bytes > limits.max_record_bytes {
                                return Err(StorageError::MigrationBudgetExceeded {
                                    table: "thread_aliases",
                                    record_bytes: rec_bytes as u64,
                                    limit_bytes: limits.max_record_bytes as u64,
                                });
                            }
                            last_rowid = rowid;
                            batch_bytes = batch_bytes.saturating_add(rec_bytes);
                            batch.push((acc, mid, tid));
                            if batch_bytes >= limits.batch_max_bytes {
                                break;
                            }
                        }
                    }
                    if batch.is_empty() {
                        break;
                    }
                    for (account_id, mid, tid) in batch {
                        let mid_hash = cipher.blind_index("msg_id", &mid);
                        let tid_hash = rekey_thread_id(cipher, Some(tid)).unwrap_or_default();
                        ins.execute(params![account_id, mid_hash, tid_hash])?;
                    }
                }
            }
            tx.execute_batch(
                "DELETE FROM thread_aliases;
                 INSERT OR REPLACE INTO thread_aliases(account_id, message_id, thread_id)
                 SELECT account_id, message_id, thread_id FROM _migrate_thread_aliases;
                 DROP TABLE _migrate_thread_aliases;",
            )?;
        }
    }

    // 6. inline_images (cursor by rowid, pre-checked size, single-row fetch/encrypt/zeroize)
    {
        let mut last_rowid = 0i64;
        let mut id_sel = tx.prepare(
            "SELECT rowid, length(CAST(label AS BLOB)) + length(rgba) + coalesce(length(CAST(content_id AS BLOB)), 0)
             FROM inline_images WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut fetch = tx.prepare(
            "SELECT message_id, part, label, rgba, content_id FROM inline_images WHERE rowid=?1",
        )?;
        let mut upd =
            tx.prepare("UPDATE inline_images SET label=?2, rgba=?3, content_id=?4 WHERE rowid=?1")?;
        loop {
            let ids = {
                let mut rows = id_sel.query(params![last_rowid, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let _ = check_record_budget("inline_images", row.get(1)?, limits)?;
                    list.push(rowid);
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for rowid in ids {
                last_rowid = rowid;
                let (msg_id, part, mut label, mut rgba, mut cid) =
                    fetch.query_row([rowid], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, u32>(1)?,
                            legacy_str(row, 2)?,
                            legacy_bytes(row, 3)?,
                            legacy_opt_str(row, 4)?,
                        ))
                    })?;
                let label_enc =
                    cipher.encrypt_str(&crypto::inline_image_aad("label", msg_id, part), &label)?;
                let rgba_enc =
                    cipher.encrypt_bytes(&crypto::inline_image_aad("rgba", msg_id, part), &rgba)?;
                let cid_enc = cipher.encrypt_opt_str(
                    &crypto::inline_image_aad("content_id", msg_id, part),
                    cid.as_deref(),
                )?;
                label.zeroize();
                rgba.zeroize();
                if let Some(ref mut c) = cid {
                    c.zeroize();
                }
                drop(rgba);
                upd.execute(params![rowid, label_enc, rgba_enc, cid_enc])?;
            }
        }
    }

    // 7. attachments (cursor by rowid, bounded by batch_max_rows & batch_max_bytes)
    {
        let mut last_rowid = 0i64;
        let mut sel = tx.prepare(
            "SELECT rowid, message_id, content_index, filename FROM attachments WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut upd = tx.prepare("UPDATE attachments SET filename=?2 WHERE rowid=?1")?;
        loop {
            let mut batch = Vec::new();
            let mut batch_bytes = 0usize;
            {
                let mut rows = sel.query(params![last_rowid, batch_limit])?;
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let msg_id: i64 = row.get(1)?;
                    let idx: u32 = row.get(2)?;
                    let filename = legacy_opt_str(row, 3)?;
                    let rec_bytes = filename.as_deref().map_or(0, str::len);
                    if rec_bytes > limits.max_record_bytes {
                        return Err(StorageError::MigrationBudgetExceeded {
                            table: "attachments",
                            record_bytes: rec_bytes as u64,
                            limit_bytes: limits.max_record_bytes as u64,
                        });
                    }
                    last_rowid = rowid;
                    batch_bytes = batch_bytes.saturating_add(rec_bytes);
                    batch.push((rowid, msg_id, idx, filename));
                    if batch_bytes >= limits.batch_max_bytes {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                break;
            }
            had_legacy = true;
            for (rowid, msg_id, idx, mut filename) in batch {
                let enc = cipher.encrypt_opt_str(
                    &crypto::attachment_aad("filename", msg_id, idx),
                    filename.as_deref(),
                )?;
                if let Some(ref mut f) = filename {
                    f.zeroize();
                }
                upd.execute(params![rowid, enc])?;
            }
        }
    }

    // 8. message_auth (cursor by message_id, pre-checked size)
    {
        let mut last_id = 0i64;
        let mut id_sel = tx.prepare(
            "SELECT message_id, length(CAST(auth_json AS BLOB))
             FROM message_auth WHERE message_id > ?1 ORDER BY message_id LIMIT ?2",
        )?;
        let mut fetch = tx.prepare("SELECT auth_json FROM message_auth WHERE message_id=?1")?;
        let mut upd = tx.prepare("UPDATE message_auth SET auth_json=?2 WHERE message_id=?1")?;
        loop {
            let ids = {
                let mut rows = id_sel.query(params![last_id, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let msg_id: i64 = row.get(0)?;
                    let _ = check_record_budget("message_auth", row.get(1)?, limits)?;
                    list.push(msg_id);
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for msg_id in ids {
                last_id = msg_id;
                let mut json = fetch.query_row([msg_id], |row| legacy_str(row, 0))?;
                let enc = cipher.encrypt_str(&crypto::auth_aad(msg_id), &json)?;
                json.zeroize();
                upd.execute(params![msg_id, enc])?;
            }
        }
    }

    // 9. drafts (cursor by rowid, pre-checked size in SQL, single-row fetch/encrypt/zeroize)
    {
        let mut last_rowid = 0i64;
        let mut id_sel = tx.prepare(
            "SELECT rowid, length(CAST(payload AS BLOB)) FROM drafts WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let mut fetch =
            tx.prepare("SELECT account_id, slot, payload FROM drafts WHERE rowid=?1")?;
        let mut upd = tx.prepare("UPDATE drafts SET payload=?2 WHERE rowid=?1")?;
        loop {
            let ids = {
                let mut rows = id_sel.query(params![last_rowid, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let _ = check_record_budget("drafts", row.get(1)?, limits)?;
                    list.push(rowid);
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for rowid in ids {
                last_rowid = rowid;
                let (account_id, slot, mut payload) = fetch.query_row([rowid], |row| {
                    Ok((
                        legacy_str(row, 0)?,
                        row.get::<_, i64>(1)?,
                        legacy_str(row, 2)?,
                    ))
                })?;
                let enc = cipher.encrypt_str(&crypto::draft_aad(&account_id, slot), &payload)?;
                payload.zeroize();
                drop(payload);
                upd.execute(params![rowid, enc])?;
            }
        }
    }

    // 10. outbox (cursor by id, pre-checked MIME + metadata size in SQL, single-row fetch/encrypt/zeroize)
    {
        let mut last_id = 0i64;
        let mut id_sel = tx.prepare(
            "SELECT id,
                length(CAST(subject AS BLOB)) + length(CAST(message_id AS BLOB))
                + coalesce(length(CAST(reverse_path AS BLOB)), 0)
                + length(CAST(recipients AS BLOB))
                + coalesce(length(mime), 0)
                + length(CAST(error AS BLOB))
             FROM outbox WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let mut fetch = tx.prepare(
            "SELECT account_id, subject, message_id, reverse_path, recipients, mime, error
             FROM outbox WHERE id=?1",
        )?;
        let mut upd = tx.prepare(
            "UPDATE outbox SET subject=?2, message_id=?3, message_id_enc=?4, reverse_path=?5,
             recipients=?6, mime=?7, error=?8 WHERE id=?1",
        )?;
        loop {
            let ids = {
                let mut rows = id_sel.query(params![last_id, batch_limit])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let _ = check_record_budget("outbox", row.get(1)?, limits)?;
                    list.push(id);
                }
                list
            };
            if ids.is_empty() {
                break;
            }
            had_legacy = true;
            for id in ids {
                last_id = id;
                let (account_id, mut subject, mut mid, mut rev, mut rec, mut mime, mut err) = fetch
                    .query_row([id], |row| {
                        Ok((
                            legacy_str(row, 0)?,
                            legacy_str(row, 1)?,
                            legacy_str(row, 2)?,
                            legacy_opt_str(row, 3)?,
                            legacy_str(row, 4)?,
                            legacy_opt_bytes(row, 5)?,
                            legacy_str(row, 6)?,
                        ))
                    })?;

                let mid_key = cipher.blind_index("outbox_mid", &mid);
                let subject_enc = cipher.encrypt_str(
                    &crypto::outbox_aad("subject", &account_id, &mid_key),
                    &subject,
                )?;
                let mid_enc = cipher.encrypt_str(
                    &crypto::outbox_aad("message_id", &account_id, &mid_key),
                    &mid,
                )?;
                let rev_enc = cipher.encrypt_opt_str(
                    &crypto::outbox_aad("reverse_path", &account_id, &mid_key),
                    rev.as_deref(),
                )?;
                let rec_enc = cipher.encrypt_str(
                    &crypto::outbox_aad("recipients", &account_id, &mid_key),
                    &rec,
                )?;
                let mime_enc = cipher.encrypt_opt_bytes(
                    &crypto::outbox_aad("mime", &account_id, &mid_key),
                    mime.as_deref(),
                )?;
                let err_enc = cipher
                    .encrypt_str(&crypto::outbox_aad("error", &account_id, &mid_key), &err)?;

                subject.zeroize();
                mid.zeroize();
                if let Some(ref mut r) = rev {
                    r.zeroize();
                }
                rec.zeroize();
                if let Some(ref mut m) = mime {
                    m.zeroize();
                }
                err.zeroize();
                drop(mime);

                upd.execute(params![
                    id,
                    subject_enc,
                    mid_key,
                    mid_enc,
                    rev_enc,
                    rec_enc,
                    mime_enc,
                    err_enc
                ])?;
            }
        }
    }

    // 11. known_contacts (batched cursor into in-transaction staging table)
    {
        let has_contacts: bool =
            tx.query_row("SELECT EXISTS(SELECT 1 FROM known_contacts)", [], |r| {
                r.get(0)
            })?;
        if has_contacts {
            had_legacy = true;
            tx.execute_batch(
                "CREATE TABLE _migrate_known_contacts (
                    account_id TEXT NOT NULL,
                    address TEXT NOT NULL,
                    last_seen INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(account_id, address)
                );",
            )?;
            {
                let mut last_rowid = 0i64;
                let mut sel = tx.prepare(
                    "SELECT rowid, account_id, address, last_seen FROM known_contacts
                     WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
                )?;
                let mut ins = tx.prepare(
                    "INSERT OR IGNORE INTO _migrate_known_contacts(account_id, address, last_seen)
                     VALUES (?1, ?2, ?3)",
                )?;
                loop {
                    let mut batch = Vec::new();
                    let mut batch_bytes = 0usize;
                    {
                        let mut rows = sel.query(params![last_rowid, batch_limit])?;
                        while let Some(row) = rows.next()? {
                            let rowid: i64 = row.get(0)?;
                            let acc = legacy_str(row, 1)?;
                            let addr = legacy_str(row, 2)?;
                            let last_seen: i64 = row.get(3)?;
                            let rec_bytes = acc.len() + addr.len();
                            if rec_bytes > limits.max_record_bytes {
                                return Err(StorageError::MigrationBudgetExceeded {
                                    table: "known_contacts",
                                    record_bytes: rec_bytes as u64,
                                    limit_bytes: limits.max_record_bytes as u64,
                                });
                            }
                            last_rowid = rowid;
                            batch_bytes = batch_bytes.saturating_add(rec_bytes);
                            batch.push((acc, addr, last_seen));
                            if batch_bytes >= limits.batch_max_bytes {
                                break;
                            }
                        }
                    }
                    if batch.is_empty() {
                        break;
                    }
                    for (account_id, mut addr, last_seen) in batch {
                        let mut norm =
                            normalize_contact(&addr).unwrap_or_else(|| addr.to_ascii_lowercase());
                        let token =
                            cipher.blind_index("known_contact", &format!("{account_id}\0{norm}"));
                        addr.zeroize();
                        norm.zeroize();
                        ins.execute(params![account_id, token, last_seen])?;
                    }
                }
            }
            tx.execute_batch(
                "DELETE FROM known_contacts;
                 INSERT OR IGNORE INTO known_contacts(account_id, address, last_seen)
                 SELECT account_id, address, last_seen FROM _migrate_known_contacts;
                 DROP TABLE _migrate_known_contacts;",
            )?;
        }
    }

    Ok(had_legacy)
}

fn legacy_str(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<String> {
    match row.get_ref(idx)? {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
                rusqlite::Error::InvalidColumnType(idx, "utf8".into(), rusqlite::types::Type::Blob)
            })
        }
        other => Err(rusqlite::Error::InvalidColumnType(
            idx,
            "text".into(),
            other.data_type(),
        )),
    }
}

fn legacy_opt_str(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<Option<String>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => std::str::from_utf8(bytes)
            .map(|s| Some(s.to_owned()))
            .map_err(|_| {
                rusqlite::Error::InvalidColumnType(idx, "utf8".into(), rusqlite::types::Type::Blob)
            }),
        other => Err(rusqlite::Error::InvalidColumnType(
            idx,
            "opt_text".into(),
            other.data_type(),
        )),
    }
}

fn legacy_bytes(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<Vec<u8>> {
    match row.get_ref(idx)? {
        ValueRef::Blob(bytes) | ValueRef::Text(bytes) => Ok(bytes.to_vec()),
        other => Err(rusqlite::Error::InvalidColumnType(
            idx,
            "blob".into(),
            other.data_type(),
        )),
    }
}

fn legacy_opt_bytes(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<Option<Vec<u8>>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) | ValueRef::Text(bytes) => Ok(Some(bytes.to_vec())),
        other => Err(rusqlite::Error::InvalidColumnType(
            idx,
            "opt_blob".into(),
            other.data_type(),
        )),
    }
}

fn rekey_thread_id(cipher: &StorageCipher, raw: Option<String>) -> Option<String> {
    raw.map(|value| {
        if let Some(rest) = value.strip_prefix("s:") {
            if rest.is_empty() {
                "s:".into()
            } else {
                format!("s:{}", cipher.blind_index("subject_key", rest))
            }
        } else if let Some(rest) = value.strip_prefix("m:") {
            format!("m:{}", cipher.blind_index("msg_id", rest))
        } else {
            value
        }
    })
}
