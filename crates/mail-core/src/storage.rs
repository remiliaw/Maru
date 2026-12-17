//! SQLite cache owned by a dedicated worker.
#[cfg(test)]
mod benchmark;
mod cache;
mod crypto;
use crate::imap_client::parts::Section;
mod delivery;
mod permissions;
mod profiles;
#[cfg(test)]
mod tests_s6;
mod threads;
pub use cache::RETENTION_PRESETS;
pub use crypto::{KeyError, KeyProvider, KeyringKeyProvider, MemoryKeyProvider, scope_id_for_path};
pub use delivery::{Delivery, DeliveryStage, DraftSlot, OutboxItem, OutboxState};
pub use permissions::{ensure_private_directory, harden_private_file};
use std::{
    collections::HashMap,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, types::ValueRef};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

use crate::{
    Folder,
    imap_client::FolderDelta,
    parser::{ParsedAttachment, ParsedMail},
};

const SCHEMA: &str = "
CREATE TABLE accounts (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT NOT NULL,
    display_name TEXT NOT NULL
);
CREATE TABLE folders (
    id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    remote_name TEXT NOT NULL,
    uid_validity INTEGER,
    last_synced_uid INTEGER NOT NULL DEFAULT 0,
    revision INTEGER NOT NULL DEFAULT 0,
    UNIQUE(account_id, remote_name)
);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967295),
    date INTEGER NOT NULL,
    subject TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    sender_address TEXT NOT NULL,
    seen INTEGER NOT NULL,
    starred INTEGER NOT NULL,
    readable_text TEXT,
    plain_text TEXT,
    html TEXT,
    UNIQUE(folder_id, uid)
);
CREATE INDEX messages_folder_date ON messages(folder_id, date DESC, uid DESC);
CREATE TABLE attachments (
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    content_index INTEGER NOT NULL,
    filename TEXT,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    PRIMARY KEY(message_id, content_index)
);
PRAGMA user_version = 1;";

const DESKTOP_SCHEMA: &str = "
ALTER TABLE messages ADD recipients TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD reply_address TEXT;
ALTER TABLE messages ADD message_id_header TEXT;
CREATE INDEX messages_folder_unread ON messages(folder_id) WHERE seen=0;
CREATE TABLE desktop_values (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
PRAGMA user_version = 2;";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite 缓存操作失败")]
    Sqlite(#[from] rusqlite::Error),
    #[error("SQLite 缓存版本不支持（{0}）")]
    Schema(i64),
    #[error("SQLite 缓存无法启用 WAL")]
    JournalMode,
    #[error("SQLite Worker 无法启动或已退出")]
    Worker,
    #[error("找不到缓存中的文件夹或邮件")]
    NotFound,
    #[error("文件夹缓存已经更新，请重新读取")]
    Stale,
    #[error("本地账号配置无效")]
    Profile,
    #[error("发件箱已满，请先处理现有邮件")]
    OutboxFull,
    #[error(
        "无法解锁本地加密缓存：系统凭据库中缺少对应的数据库密钥。原有缓存文件未被覆盖，请恢复系统凭据或在确认无需本地草稿/发件箱后手动移除数据目录中的 mail.sqlite* 文件以安全重置"
    )]
    MissingKey,
    #[error(
        "无法解锁本地加密缓存：数据库密钥校验失败或缓存文件已被篡改。原有缓存文件未被覆盖，请先备份或确认后手动移除 mail.sqlite* 文件以安全重置"
    )]
    KeyMismatch,
    #[error("本地加密缓存解密失败，数据可能已损坏或被篡改")]
    DecryptionFailed,
    #[error("无法访问系统凭据库以获取本地缓存密钥")]
    KeyStoreUnavailable,
    #[error("无法设置本地数据目录或数据库文件的安全访问权限")]
    PermissionFailed,
    #[error("本地加密组件初始化或运算失败")]
    CryptoFailed,
}

pub(crate) struct StorageContext {
    pub db: Connection,
    pub cipher: crypto::StorageCipher,
    pub path: Option<PathBuf>,
}

type Result<T> = std::result::Result<T, StorageError>;
type Job = Box<dyn FnOnce(&mut StorageContext) + Send>;

#[derive(Clone)]
pub struct Storage {
    jobs: mpsc::Sender<Job>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CachedHeader {
    pub id: i64,
    pub uid: u32,
    /// Unix timestamp in seconds, zero if the server supplied no usable date.
    pub date: i64,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub seen: bool,
    pub starred: bool,
    pub body_cached: bool,
    pub snippet: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InboxItem {
    pub account_id: String,
    pub folder_id: String,
    pub header: CachedHeader,
    pub thread_count: u32,
}

pub enum DesktopKey<'a> {
    ActiveAccount,
    KeepInTray,
    CacheRetentionDays,
    Trash(&'a str),
}

impl DesktopKey<'_> {
    fn key(&self) -> String {
        match self {
            Self::ActiveAccount => "active-account".into(),
            Self::KeepInTray => "keep-in-tray".into(),
            Self::CacheRetentionDays => "cache-retention-days".into(),
            Self::Trash(account) => format!("trash:{account}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheSummary {
    pub message_count: u64,
    pub body_count: u64,
    pub body_bytes: u64,
    pub draft_count: u64,
    pub pending_outbox_count: u64,
}

pub type InlineImageSeed = (
    u32,
    String,
    u32,
    u32,
    Vec<u8>,
    Option<String>,
    Option<u32>,
    Option<u32>,
);

#[derive(Clone, Debug, Default)]
pub struct CachedMessageSeed {
    pub folder_id: String,
    pub uid: u32,
    pub date: i64,
    pub subject: String,
    pub sender_name: String,
    pub sender_address: String,
    pub reply_address: Option<String>,
    pub seen: bool,
    pub starred: bool,
    pub readable_text: Option<String>,
    pub plain_text: Option<String>,
    pub html: Option<String>,
    pub recipients: String,
    pub to_addresses: Option<String>,
    pub cc_addresses: Option<String>,
    pub message_id_header: Option<String>,
    pub thread_id: Option<String>,
    pub attachments: Vec<(u32, Option<String>, String, u64)>,
    pub inline_images: Vec<InlineImageSeed>,
}

pub struct CachedFolder {
    pub folder: Folder,
    pub unread: u32,
}

pub(crate) struct FolderState {
    pub folder_id: String,
    pub account_id: String,
    pub remote_name: String,
    pub validity: Option<u32>,
    pub high_uid: u32,
    pub revision: i64,
    pub uids: Vec<u32>,
    next_scan: Option<u32>,
}

pub(crate) struct BodyState {
    pub account_id: String,
    pub remote_name: String,
    pub validity: u32,
    pub uid: u32,
    pub body: Option<ParsedMail>,
}

pub(crate) struct MessageLocation {
    pub account_id: String,
    pub remote_name: String,
    pub validity: u32,
    pub uid: u32,
}

fn default_key_provider(is_memory: bool) -> Arc<dyn KeyProvider> {
    if is_memory {
        return Arc::new(MemoryKeyProvider::default());
    }
    #[cfg(test)]
    {
        static TEST_KEYS: std::sync::OnceLock<Arc<MemoryKeyProvider>> = std::sync::OnceLock::new();
        return TEST_KEYS
            .get_or_init(|| Arc::new(MemoryKeyProvider::default()))
            .clone();
    }
    #[cfg(not(test))]
    {
        Arc::new(KeyringKeyProvider)
    }
}

impl Storage {
    /// Opens or migrates a persistent encrypted cache. All database I/O stays on its worker.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let keys = default_key_provider(path_ref == Path::new(":memory:"));
        Self::open_with_key_provider(path_ref, keys).await
    }

    /// Opens or migrates a cache using an explicit key provider (used by tests to stay isolated
    /// from the OS credential store).
    pub async fn open_with_key_provider(
        path: impl AsRef<Path>,
        keys: Arc<dyn KeyProvider>,
    ) -> Result<Self> {
        let path: PathBuf = path.as_ref().into();
        let is_memory = path == Path::new(":memory:");
        let db_path = (!is_memory).then(|| path.clone());
        let scope_id = scope_id_for_path(&path)?;
        let (jobs, mut receiver) = mpsc::channel::<Job>(32);
        let (ready, initialized) = oneshot::channel();
        thread::Builder::new()
            .name("maru-sqlite".into())
            .spawn(move || {
                let open_result = (|| -> Result<StorageContext> {
                    if let Some(ref p) = db_path {
                        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                            permissions::ensure_private_directory(parent)?;
                        }
                        if std::fs::symlink_metadata(p).is_ok() {
                            permissions::harden_private_file(p)?;
                        }
                    }
                    let db = Connection::open(&path)?;
                    let mut db = initialize(db)?;
                    let cipher =
                        unlock_or_migrate(&mut db, keys.as_ref(), &scope_id, db_path.as_deref())?;
                    if let Some(ref p) = db_path {
                        permissions::harden_database_files(p)?;
                    }
                    Ok(StorageContext {
                        db,
                        cipher,
                        path: db_path,
                    })
                })();
                match open_result {
                    Ok(mut ctx) => {
                        if ready.send(Ok(())).is_ok() {
                            while let Some(job) = receiver.blocking_recv() {
                                job(&mut ctx);
                            }
                        }
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                    }
                }
            })
            .map_err(|_| StorageError::Worker)?;
        initialized.await.map_err(|_| StorageError::Worker)??;
        Ok(Self { jobs })
    }

    async fn call<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.call_ctx(move |ctx| job(&mut ctx.db)).await
    }

    async fn call_ctx<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut StorageContext) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        self.jobs
            .send(Box::new(move |ctx| {
                if !reply.is_closed() {
                    let _ = reply.send(job(ctx));
                }
            }))
            .await
            .map_err(|_| StorageError::Worker)?;
        answer.await.map_err(|_| StorageError::Worker)?
    }

    pub async fn save_account(&self, id: &str, email: &str, display_name: &str) -> Result<()> {
        let (id, email, name) = (id.to_owned(), email.to_owned(), display_name.to_owned());
        self.call_ctx(move |ctx| {
            let email_enc = ctx
                .cipher
                .encrypt_str(&crypto::account_aad("email", &id), &email)?;
            let name_enc = ctx
                .cipher
                .encrypt_str(&crypto::account_aad("display_name", &id), &name)?;
            ctx.db.execute(
                "INSERT INTO accounts VALUES (?1,?2,?3) ON CONFLICT(id)
                DO UPDATE SET email=excluded.email, display_name=excluded.display_name",
                params![id, email_enc, name_enc],
            )?;
            Ok(())
        })
        .await
    }

    /// Registers a folder ID scoped to a specific account and remote mailbox.
    pub async fn save_folder(&self, folder: Folder) -> Result<()> {
        self.save_folders(vec![folder]).await
    }

    /// Register a complete discovery batch atomically, preserving sync cursors.
    pub async fn save_folders(&self, folders: Vec<Folder>) -> Result<()> {
        if folders.is_empty() {
            return Ok(());
        }
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            {
                let mut upsert = tx.prepare(
                    "INSERT INTO folders(id,account_id,display_name,remote_name) VALUES (?1,?2,?3,?4)
                     ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name
                     WHERE folders.account_id=excluded.account_id AND folders.remote_name=excluded.remote_name",
                )?;
                for folder in folders {
                    let updated = upsert.execute(params![
                        folder.id, folder.account_id, folder.display_name, folder.remote_name,
                    ])?;
                    if updated == 0 {
                        return Err(StorageError::Stale);
                    }
                }
            }
            tx.commit()?;
            Ok(())
        }).await
    }

    /// Searches only already cached bodies, plus all cached subjects and senders.
    /// The empty query reads the indexed, newest-first list. Search terms are literal.
    pub async fn list(
        &self,
        account_id: &str,
        folder_id: &str,
        query: &str,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<CachedHeader>> {
        self.list_filtered(account_id, folder_id, query, false, offset, limit)
            .await
    }

    pub async fn list_filtered(
        &self,
        account_id: &str,
        folder_id: &str,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<CachedHeader>> {
        Ok(self
            .folder_page(account_id, folder_id, query, unread, offset, limit)
            .await?
            .into_iter()
            .map(|item| item.header)
            .collect())
    }

    pub async fn folder_page(
        &self,
        account_id: &str,
        folder_id: &str,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        self.search(
            Some((account_id, Some(folder_id))),
            query,
            unread,
            offset,
            limit,
            false,
        )
        .await
    }

    /// Searches all cached folders of one account, including downloaded text.
    pub async fn search_account(
        &self,
        account: &str,
        query: &str,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        self.search(Some((account, None)), query, false, offset, limit, false)
            .await
    }

    /// Explicit cross-account read. Each row carries the account and folder needed to open it.
    pub async fn unified_inbox(
        &self,
        query: &str,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        self.unified_inbox_filtered(query, false, offset, limit)
            .await
    }

    pub async fn unified_inbox_filtered(
        &self,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        self.search(None, query, unread, offset, limit, false).await
    }

    async fn search(
        &self,
        scope: Option<(&str, Option<&str>)>,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
        conversations: bool,
    ) -> Result<Vec<InboxItem>> {
        let account = scope.map(|(account, _)| account.to_owned());
        let folder = scope.and_then(|(_, folder)| folder.map(str::to_owned));
        let order = if folder.is_some() {
            "m.date DESC,m.uid DESC"
        } else {
            "m.date DESC,m.id DESC"
        };
        let query_trimmed = query.trim().to_owned();
        self.call_ctx(move |ctx| {
            let mut base_args: Vec<rusqlite::types::Value> = Vec::new();
            let predicate = match (&account, &folder) {
                (Some(acc), Some(fol)) => {
                    base_args.push(acc.clone().into());
                    base_args.push(fol.clone().into());
                    "f.account_id=?1 AND f.id=?2"
                }
                (Some(acc), None) => {
                    base_args.push(acc.clone().into());
                    "f.account_id=?1"
                }
                (None, _) => "f.remote_name='INBOX' COLLATE NOCASE",
            };
            let columns = "m.id,m.uid,m.date,m.subject,m.sender_name,m.sender_address,
                m.seen,m.starred,m.readable_text,f.account_id,f.id";
            let unread_clause = if unread { " AND m.seen=0" } else { "" };

            if query_trimmed.is_empty() {
                let p_limit = base_args.len() + 1;
                let p_offset = base_args.len() + 2;
                let sql = if conversations && folder.is_some() && !unread && offset < 1000 {
                    format!(
                        "WITH page AS (
                            SELECT m.id AS row_id, m.date AS stamp, m.thread_id AS thread
                            FROM messages m JOIN folders f ON f.id=m.folder_id
                            WHERE {predicate} AND (m.thread_id IS NULL OR m.id=(
                                SELECT t.id FROM messages t WHERE t.thread_id=m.thread_id AND t.folder_id=?2
                                ORDER BY t.date DESC,t.id DESC LIMIT 1))
                            ORDER BY m.date DESC,m.id DESC LIMIT ?{p_limit} OFFSET ?{p_offset}
                        )
                        SELECT {columns}, CASE WHEN page.thread IS NULL THEN 1 ELSE
                            (SELECT COUNT(*) FROM messages t WHERE t.thread_id=page.thread AND t.folder_id=?2) END
                        FROM page JOIN messages m ON m.id=page.row_id JOIN folders f ON f.id=m.folder_id
                        ORDER BY page.stamp DESC,page.row_id DESC"
                    )
                } else if conversations {
                    format!(
                        "WITH ranked AS (
                            SELECT m.id AS row_id,m.date AS stamp,
                                COUNT(*) OVER (thread ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS total,
                                ROW_NUMBER() OVER thread AS pos
                            FROM messages m JOIN folders f ON f.id=m.folder_id
                            WHERE {predicate}{unread_clause}
                            WINDOW thread AS (PARTITION BY f.account_id,coalesce(m.thread_id,'local:'||m.id)
                                              ORDER BY m.date DESC,m.id DESC)
                        ), page AS (
                            SELECT row_id,stamp,total FROM ranked WHERE pos=1
                            ORDER BY stamp DESC,row_id DESC LIMIT ?{p_limit} OFFSET ?{p_offset}
                        )
                        SELECT {columns},page.total FROM page
                        JOIN messages m ON m.id=page.row_id JOIN folders f ON f.id=m.folder_id
                        ORDER BY page.stamp DESC,page.row_id DESC"
                    )
                } else {
                    format!(
                        "SELECT {columns},1 FROM messages m JOIN folders f ON f.id=m.folder_id
                         WHERE {predicate}{unread_clause} ORDER BY {order} LIMIT ?{p_limit} OFFSET ?{p_offset}"
                    )
                };
                base_args.push(i64::from(limit.min(500)).into());
                base_args.push(i64::from(offset).into());
                let mut stmt = ctx.db.prepare(&sql)?;
                let mut rows = stmt.query(rusqlite::params_from_iter(base_args))?;
                let mut items = Vec::new();
                while let Some(row) = rows.next()? {
                    let count: u32 = row.get(11)?;
                    items.push(decrypt_inbox_item(&ctx.cipher, row, count)?);
                }
                return Ok(items);
            }

            let needle_lower = query_trimmed.to_lowercase();
            let page_limit = limit.min(500) as usize;
            let page_offset = offset as usize;
            let mut aad_buf = String::with_capacity(64);

            if !conversations {
                let sql = format!(
                    "SELECT {columns} FROM messages m JOIN folders f ON f.id=m.folder_id
                     WHERE {predicate}{unread_clause} ORDER BY {order}"
                );
                let mut stmt = ctx.db.prepare(&sql)?;
                let mut rows = stmt.query(rusqlite::params_from_iter(base_args))?;
                let mut matched = 0usize;
                let mut items = Vec::with_capacity(page_limit.min(80));
                while let Some(row) = rows.next()? {
                    let uid: u32 = row.get(1)?;
                    let folder_id: String = row.get(10)?;
                    if !match_fields_lazy(
                        &ctx.cipher,
                        row,
                        &folder_id,
                        uid,
                        3,
                        4,
                        5,
                        8,
                        &needle_lower,
                        &mut aad_buf,
                    )? {
                        continue;
                    }
                    if matched < page_offset {
                        matched += 1;
                        continue;
                    }
                    items.push(decrypt_inbox_item(&ctx.cipher, row, 1)?);
                    if items.len() >= page_limit {
                        break;
                    }
                }
                return Ok(items);
            }

            // Streaming conversation search: evaluate predicate per row without loading whole
            // table into memory, keep representative ID and count per conversation, then fetch
            // and decrypt only the requested page of representatives.
            let sql = format!(
                "SELECT m.id,m.uid,m.subject,m.sender_name,m.sender_address,m.readable_text,f.account_id,f.id,m.thread_id
                 FROM messages m JOIN folders f ON f.id=m.folder_id
                 WHERE {predicate}{unread_clause} ORDER BY m.date DESC,m.id DESC"
            );
            let mut stmt = ctx.db.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(base_args))?;
            let mut seen_threads: HashMap<(String, String), usize> = HashMap::new();
            let mut groups: Vec<(i64, u32)> = Vec::new();
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let uid: u32 = row.get(1)?;
                let account_id: String = row.get(6)?;
                let folder_id: String = row.get(7)?;
                if !match_fields_lazy(&ctx.cipher, row, &folder_id, uid, 2, 3, 4, 5, &needle_lower, &mut aad_buf)? {
                    continue;
                }
                let thread_key = row
                    .get::<_, Option<String>>(8)?
                    .unwrap_or_else(|| format!("local:{id}"));
                if let Some(&idx) = seen_threads.get(&(account_id.clone(), thread_key.clone())) {
                    groups[idx].1 += 1;
                } else {
                    let idx = groups.len();
                    seen_threads.insert((account_id, thread_key), idx);
                    groups.push((id, 1));
                }
            }
            drop(rows);
            drop(stmt);

            let mut fetch = ctx.db.prepare(&format!(
                "SELECT {columns} FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1"
            ))?;
            let mut items = Vec::with_capacity(page_limit.min(80));
            for &(row_id, total) in groups.iter().skip(page_offset).take(page_limit) {
                let mut rows = fetch.query([row_id])?;
                if let Some(row) = rows.next()? {
                    items.push(decrypt_inbox_item(&ctx.cipher, row, total)?);
                }
            }
            Ok(items)
        })
        .await
    }

    pub(crate) async fn folder_state(&self, account: &str, folder_id: &str) -> Result<FolderState> {
        let account = account.to_owned();
        let folder_id = folder_id.to_owned();
        self.call(move |db| {
            // Keep the cursor and UID list from the same snapshot, including
            // when a second process is using this database.
            let tx = db.transaction()?;
            let (account_id, remote_name, validity, high_uid, revision) = tx.query_row(
                "SELECT account_id,remote_name,uid_validity,last_synced_uid,revision FROM folders WHERE id=?1 AND account_id=?2",
                params![folder_id,account], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            ).optional()?.ok_or(StorageError::NotFound)?;
            // Keep recent messages current while rotating through older cached
            // UIDs. Advance the cursor only when this snapshot is committed.
            let mut uids = tx.prepare("SELECT uid FROM messages WHERE folder_id=?1 ORDER BY uid DESC LIMIT 10001")?
                .query_map([&folder_id], |row| row.get(0))?.collect::<rusqlite::Result<Vec<u32>>>()?;
            let mut next_scan = None;
            if uids.len() > 10_000 {
                uids.truncate(8000);
                let mut older = tx.prepare("SELECT uid FROM messages WHERE folder_id=?1 AND uid<?2
                    AND uid>coalesce((SELECT after_uid FROM folder_scan WHERE folder_id=?1),0)
                    ORDER BY uid LIMIT 2001")?
                    .query_map(params![folder_id,uids[7999]], |row| row.get(0))?
                    .collect::<rusqlite::Result<Vec<u32>>>()?;
                if older.len() > 2000 {
                    older.truncate(2000);
                    next_scan = older.last().copied();
                }
                uids.extend(older.into_iter().rev());
            }
            uids.reverse();
            tx.commit()?;
            Ok(FolderState { folder_id, account_id, remote_name, validity, high_uid, revision, uids, next_scan })
        }).await
    }

    pub async fn desktop_value(&self, key: DesktopKey<'_>) -> Result<Option<String>> {
        let key = key.key();
        self.call_ctx(move |ctx| read_desktop_value_sync(&ctx.db, &ctx.cipher, &key))
            .await
    }

    /// Desktop preferences and drafts only. Credentials belong in the keyring.
    pub async fn set_desktop_value(
        &self,
        key: DesktopKey<'_>,
        value: Option<String>,
    ) -> Result<()> {
        let key = key.key();
        self.call_ctx(move |ctx| {
            if let Some(value) = value {
                let encrypted = ctx
                    .cipher
                    .encrypt_str(&crypto::desktop_value_aad(&key), &value)?;
                ctx.db.execute(
                    "INSERT INTO desktop_values VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    params![key, encrypted],
                )?;
            } else {
                ctx.db.execute("DELETE FROM desktop_values WHERE key=?1", [key])?;
            }
            Ok(())
        })
        .await
    }

    /// Legacy caches may use a local ID unrelated to the IMAP mailbox name.
    pub(crate) async fn inbox_id(&self, account: &str) -> Result<Option<String>> {
        let account = account.to_owned();
        self.call(move |db| {
            Ok(db.query_row(
                "SELECT id FROM folders WHERE account_id=?1 AND remote_name='INBOX' COLLATE NOCASE
                 ORDER BY display_name,id LIMIT 1",
                [account], |row| row.get(0),
            ).optional()?)
        })
        .await
    }

    /// Match the sum of per-folder badges without loading and sorting folder metadata.
    pub async fn unread_by_account(&self) -> Result<std::collections::HashMap<String, u64>> {
        self.call(|db| {
            let mut statement = db.prepare(
                "SELECT account_id, SUM((SELECT count(*) FROM messages
                 WHERE folder_id=folders.id AND seen=0)) FROM folders GROUP BY account_id",
            )?;
            let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn folders(&self, account_id: &str) -> Result<Vec<CachedFolder>> {
        let account_id = account_id.to_owned();
        self.call(move |db| {
            let mut statement = db.prepare("SELECT id,account_id,display_name,remote_name,
                (SELECT count(*) FROM messages WHERE folder_id=folders.id AND seen=0)
                FROM folders WHERE account_id=?1 ORDER BY upper(remote_name)='INBOX' DESC, display_name,id")?;
            Ok(statement.query_map([account_id], |row| Ok(CachedFolder {
                folder: Folder { id:row.get(0)?, account_id:row.get(1)?,display_name:row.get(2)?,remote_name:row.get(3)? },
                unread: row.get(4)?,
            }))?.collect::<rusqlite::Result<_>>()?)
        }).await
    }

    pub async fn message_seen(&self, account: &str, id: i64) -> Result<Option<bool>> {
        let account = account.to_owned();
        self.call(move |db| {
            Ok(db
                .query_row("SELECT m.seen FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1 AND f.account_id=?2", params![id,account], |row| {
                    row.get(0)
                })
                .optional()?)
        })
        .await
    }

    pub(crate) async fn finish_mutation(
        &self,
        account: &str,
        id: i64,
        seen: Option<bool>,
    ) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE folders SET revision=revision+1
                WHERE id=(SELECT folder_id FROM messages WHERE id=?1) AND account_id=?2",
                params![id, account],
            )?;
            if changed == 0 {
                return Err(StorageError::Stale);
            }
            if let Some(seen) = seen {
                tx.execute("UPDATE messages SET seen=?2 WHERE id=?1", params![id, seen])?;
            } else {
                tx.execute("DELETE FROM messages WHERE id=?1", [id])?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn finish_batch(
        &self,
        account: &str,
        remote: String,
        validity: u32,
        ids: Vec<i64>,
        seen: Option<bool>,
    ) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let folder = tx
                .query_row(
                    "UPDATE folders SET revision=revision+1 WHERE account_id=?1 AND remote_name=?2
                AND uid_validity=?3 RETURNING id",
                    params![account, remote, validity],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .ok_or(StorageError::Stale)?;
            let sql = if seen.is_some() {
                "UPDATE messages SET seen=?3 WHERE id=?1 AND folder_id=?2"
            } else {
                "DELETE FROM messages WHERE id=?1 AND folder_id=?2 AND ?3 IS NULL"
            };
            {
                let mut statement = tx.prepare(sql)?;
                for id in ids {
                    statement.execute(params![id, folder, seen])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn apply_delta(&self, state: FolderState, delta: FolderDelta) -> Result<()> {
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE folders SET uid_validity=?2,last_synced_uid=?3,revision=revision+1 WHERE id=?1 AND revision=?4 AND account_id=?5 AND uid_validity IS ?6",
                params![state.folder_id, delta.validity, delta.high_uid, state.revision, state.account_id, state.validity],
            )?;
            if updated == 0 {
                return Err(StorageError::Stale);
            }
            if state.validity != Some(delta.validity) {
                tx.execute("DELETE FROM messages WHERE folder_id=?1", [&state.folder_id])?;
            } else if !delta.removed.is_empty() {
                let mut remove = tx.prepare("DELETE FROM messages WHERE folder_id=?1 AND uid=?2")?;
                for uid in delta.removed {
                    remove.execute(params![state.folder_id, uid])?;
                }
            }
            if let Some(cursor) = state.next_scan.filter(|_| state.validity == Some(delta.validity)) {
                tx.execute(
                    "INSERT INTO folder_scan(folder_id,after_uid) VALUES(?1,?2)
                     ON CONFLICT(folder_id) DO UPDATE SET after_uid=excluded.after_uid",
                    params![state.folder_id, cursor],
                )?;
            } else {
                tx.execute("DELETE FROM folder_scan WHERE folder_id=?1", [&state.folder_id])?;
            }
            if !delta.headers.is_empty() {
                let mut indexer = threads::ThreadIndexer::new(&tx, Some(&ctx.cipher))?;
                let mut header = tx.prepare(
                    "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,recipients)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                     ON CONFLICT(folder_id,uid) DO UPDATE SET date=excluded.date,subject=excluded.subject,
                     sender_name=excluded.sender_name,sender_address=excluded.sender_address,seen=excluded.seen,starred=excluded.starred RETURNING id",
                )?;
                for item in delta.headers {
                    let subject = item.subject.as_deref().unwrap_or_default();
                    let subject_enc = ctx
                        .cipher
                        .encrypt_str(&crypto::message_aad("subject", &state.folder_id, item.uid), subject)?;
                    let from_name_enc = ctx.cipher.encrypt_str(
                        &crypto::message_aad("sender_name", &state.folder_id, item.uid),
                        item.from_name.as_deref().unwrap_or_default(),
                    )?;
                    let from_addr_enc = ctx.cipher.encrypt_str(
                        &crypto::message_aad("sender_address", &state.folder_id, item.uid),
                        item.from_address.as_deref().unwrap_or_default(),
                    )?;
                    let empty_rec = ctx.cipher.encrypt_str(
                        &crypto::message_aad("recipients", &state.folder_id, item.uid),
                        "",
                    )?;
                    let id = header.query_row(
                        params![
                            state.folder_id,
                            item.uid,
                            item.date.map_or(0, |date| date.timestamp()),
                            subject_enc,
                            from_name_enc,
                            from_addr_enc,
                            item.seen,
                            item.starred,
                            empty_rec
                        ],
                        |r| r.get(0),
                    )?;
                    indexer.index(
                        &state.account_id,
                        &state.folder_id,
                        item.uid,
                        id,
                        subject,
                        &item.thread,
                    )?;
                }
            }
            if !delta.flags.is_empty() {
                let mut flags = tx.prepare(
                    "UPDATE messages SET seen=?3,starred=?4
                     WHERE folder_id=?1 AND uid=?2 AND (seen<>?3 OR starred<>?4)",
                )?;
                for item in delta.flags {
                    flags.execute(params![state.folder_id, item.uid, item.seen, item.starred])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn locate_message(
        &self,
        account: &str,
        message_id: i64,
    ) -> Result<MessageLocation> {
        let account = account.to_owned();
        self.call(move |db| {
            db.query_row(
                "SELECT f.account_id,f.remote_name,f.uid_validity,m.uid
                FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1 AND f.account_id=?2",
                params![message_id,account],
                |row| {
                    Ok(MessageLocation {
                        account_id: row.get(0)?,
                        remote_name: row.get(1)?,
                        validity: row.get(2)?,
                        uid: row.get(3)?,
                    })
                },
            )
            .optional()?
            .ok_or(StorageError::NotFound)
        })
        .await
    }

    pub(crate) async fn body_state(&self, account: &str, message_id: i64) -> Result<BodyState> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let tx = ctx.db.transaction()?;
            let (account_id, remote_name, validity, uid, mut body) = {
                let mut stmt = tx.prepare(
                    "SELECT f.account_id,f.remote_name,f.uid_validity,m.uid,m.folder_id,m.subject,m.sender_name,
                     m.sender_address,m.readable_text,m.plain_text,m.html,m.recipients,m.reply_address,m.message_id_header,m.references_json,m.to_addresses,m.cc_addresses
                     FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1 AND f.account_id=?2",
                )?;
                let mut rows = stmt.query(params![message_id, account])?;
                let Some(row) = rows.next()? else {
                    return Err(StorageError::NotFound);
                };
                let account_id: String = row.get(0)?;
                let remote_name: String = row.get(1)?;
                let validity: u32 = row.get(2)?;
                let uid: u32 = row.get(3)?;
                let folder_id: String = row.get(4)?;
                let text = ctx
                    .cipher
                    .read_opt_str(row, 8, &crypto::message_aad("readable_text", &folder_id, uid))?;
                let body = if let Some(readable_text) = text {
                    let subject = ctx
                        .cipher
                        .read_str(row, 5, &crypto::message_aad("subject", &folder_id, uid))?;
                    let sender_name = ctx.cipher.read_str(
                        row,
                        6,
                        &crypto::message_aad("sender_name", &folder_id, uid),
                    )?;
                    let sender_address = ctx.cipher.read_str(
                        row,
                        7,
                        &crypto::message_aad("sender_address", &folder_id, uid),
                    )?;
                    let plain_text = ctx
                        .cipher
                        .read_opt_str(row, 9, &crypto::message_aad("plain_text", &folder_id, uid))?;
                    let html = ctx
                        .cipher
                        .read_opt_str(row, 10, &crypto::message_aad("html", &folder_id, uid))?;
                    let recipients = ctx
                        .cipher
                        .read_str(row, 11, &crypto::message_aad("recipients", &folder_id, uid))?;
                    let reply_address = ctx.cipher.read_opt_str(
                        row,
                        12,
                        &crypto::message_aad("reply_address", &folder_id, uid),
                    )?;
                    let message_id_header = ctx.cipher.read_opt_str(
                        row,
                        13,
                        &crypto::message_aad("message_id_header", &folder_id, uid),
                    )?;
                    let thread_raw = ctx.cipher.read_opt_str(
                        row,
                        14,
                        &crypto::message_aad("references_json", &folder_id, uid),
                    )?;
                    let to = ctx.cipher.read_opt_str(
                        row,
                        15,
                        &crypto::message_aad("to_addresses", &folder_id, uid),
                    )?;
                    let cc = ctx.cipher.read_opt_str(
                        row,
                        16,
                        &crypto::message_aad("cc_addresses", &folder_id, uid),
                    )?;
                    let thread = thread_raw
                        .as_deref()
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or_default();
                    let addresses = |s: &str, sep| {
                        s.split(sep)
                            .filter(|item| !item.is_empty())
                            .map(str::to_owned)
                            .collect()
                    };
                    let to_addresses = to
                        .as_deref()
                        .map_or_else(|| addresses(&recipients, '、'), |s| addresses(s, '\n'));
                    let cc_addresses = cc.as_deref().map_or_else(Vec::new, |s| addresses(s, '\n'));
                    Some(ParsedMail {
                        subject: nonempty(subject),
                        sender_name: nonempty(sender_name),
                        sender_address: nonempty(sender_address),
                        plain_text,
                        recipients,
                        to_addresses,
                        cc_addresses,
                        thread,
                        inline_images: vec![],
                        legacy_cache: to.is_none(),
                        reply_address,
                        message_id: message_id_header,
                        auth_trace: None,
                        has_rich_html: html.is_some(),
                        budget_degradation: None,
                        html,
                        readable_text,
                        attachments: vec![],
                    })
                } else {
                    None
                };
                (account_id, remote_name, validity, uid, body)
            };
            if let Some(body) = &mut body {
                let auth_aad = crypto::auth_aad(message_id);
                let raw_auth = tx
                    .query_row(
                        "SELECT auth_json FROM message_auth WHERE message_id=?1",
                        [message_id],
                        |row| Ok(ctx.cipher.read_str(row, 0, &auth_aad)),
                    )
                    .optional()?
                    .transpose()?;
                body.auth_trace = raw_auth.and_then(|raw| serde_json::from_str(&raw).ok());

                {
                    let mut stmt = tx.prepare(
                        "SELECT part,label,width,height,rgba,content_id,original_width,original_height
                         FROM inline_images WHERE message_id=?1 ORDER BY part",
                    )?;
                    let mut rows = stmt.query([message_id])?;
                    while let Some(r) = rows.next()? {
                        let part: u32 = r.get(0)?;
                        let label = ctx
                            .cipher
                            .read_str(r, 1, &crypto::inline_image_aad("label", message_id, part))?;
                        let rgba = ctx
                            .cipher
                            .read_bytes(r, 4, &crypto::inline_image_aad("rgba", message_id, part))?;
                        let content_id = ctx.cipher.read_opt_str(
                            r,
                            5,
                            &crypto::inline_image_aad("content_id", message_id, part),
                        )?;
                        body.inline_images.push(crate::parser::InlineImage {
                            part,
                            label,
                            width: r.get(2)?,
                            height: r.get(3)?,
                            rgba,
                            content_id,
                            original_size: r.get::<_, Option<u32>>(6)?.zip(r.get(7)?),
                        });
                    }
                }
                cache::touch(&tx, message_id)?;
                {
                    let mut stmt = tx.prepare(
                        "SELECT content_index,filename,mime_type,size_bytes,coalesce(base64,0)
                         FROM attachments LEFT JOIN attachment_sections USING(message_id,content_index)
                         WHERE message_id=?1 ORDER BY content_index",
                    )?;
                    let mut rows = stmt.query([message_id])?;
                    while let Some(row) = rows.next()? {
                        let content_index: u32 = row.get(0)?;
                        let filename = ctx.cipher.read_opt_str(
                            row,
                            1,
                            &crypto::attachment_aad("filename", message_id, content_index),
                        )?;
                        body.attachments.push(ParsedAttachment {
                            content_index,
                            filename,
                            mime_type: row.get(2)?,
                            size_bytes: row.get(3)?,
                            size_estimated: row.get(4)?,
                        });
                    }
                }
            }
            tx.commit()?;
            Ok(BodyState {
                account_id,
                remote_name,
                validity,
                uid,
                body,
            })
        })
        .await
    }

    pub(crate) async fn section(
        &self,
        account: &str,
        id: i64,
        part: u32,
    ) -> Result<Option<(Section, Option<String>, String)>> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let mut stmt = ctx.db.prepare(
                "SELECT s.path,s.octets,s.base64,a.filename,a.mime_type
                 FROM attachment_sections s JOIN attachments a USING(message_id,content_index)
                 JOIN messages m ON m.id=s.message_id JOIN folders f ON f.id=m.folder_id
                 WHERE f.account_id=?1 AND s.message_id=?2 AND s.content_index=?3",
            )?;
            let mut rows = stmt.query(params![account, id, part])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let filename =
                ctx.cipher
                    .read_opt_str(r, 3, &crypto::attachment_aad("filename", id, part))?;
            Ok(Some((
                Section {
                    path: r.get(0)?,
                    octets: r.get(1)?,
                    base64: r.get(2)?,
                },
                filename,
                r.get(4)?,
            )))
        })
        .await
    }

    pub(crate) async fn save_body(
        &self,
        account: &str,
        id: i64,
        mail: ParsedMail,
        sections: std::collections::BTreeMap<u32, Section>,
    ) -> Result<ParsedMail> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some((folder_id, uid, remote_name, display_name)) = tx
                .query_row(
                    "SELECT m.folder_id, m.uid, f.remote_name, f.display_name
                     FROM messages m JOIN folders f ON f.id=m.folder_id
                     WHERE m.id=?1 AND f.account_id=?2",
                    params![id, account],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                        ))
                    },
                )
                .optional()?
            else {
                return Err(StorageError::Stale);
            };
            let readable_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("readable_text", &folder_id, uid),
                &mail.readable_text,
            )?;
            let plain_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("plain_text", &folder_id, uid),
                mail.plain_text.as_deref(),
            )?;
            let html_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("html", &folder_id, uid),
                mail.html.as_deref(),
            )?;
            let subject_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("subject", &folder_id, uid),
                mail.subject.as_deref().unwrap_or_default(),
            )?;
            let sender_name_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("sender_name", &folder_id, uid),
                mail.sender_name.as_deref().unwrap_or_default(),
            )?;
            let sender_addr_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("sender_address", &folder_id, uid),
                mail.sender_address.as_deref().unwrap_or_default(),
            )?;
            let recipients_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("recipients", &folder_id, uid),
                &mail.recipients,
            )?;
            let reply_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("reply_address", &folder_id, uid),
                mail.reply_address.as_deref(),
            )?;
            let message_id_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("message_id_header", &folder_id, uid),
                mail.message_id.as_deref(),
            )?;
            let to_joined = mail.to_addresses.join("\n");
            let to_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("to_addresses", &folder_id, uid),
                &to_joined,
            )?;
            let cc_joined = mail.cc_addresses.join("\n");
            let cc_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("cc_addresses", &folder_id, uid),
                &cc_joined,
            )?;
            tx.execute(
                "UPDATE messages SET readable_text=?2,plain_text=?3,html=?4,subject=?5,sender_name=?6,sender_address=?7,
                 recipients=?8,reply_address=?9,message_id_header=?10,to_addresses=?11,cc_addresses=?12 WHERE id=?1",
                params![
                    id,
                    readable_enc,
                    plain_enc,
                    html_enc,
                    subject_enc,
                    sender_name_enc,
                    sender_addr_enc,
                    recipients_enc,
                    reply_enc,
                    message_id_enc,
                    to_enc,
                    cc_enc
                ],
            )?;
            threads::ThreadIndexer::new(&tx, Some(&ctx.cipher))?.index(
                &account,
                &folder_id,
                uid,
                id,
                mail.subject.as_deref().unwrap_or_default(),
                &mail.thread,
            )?;
            tx.execute("DELETE FROM inline_images WHERE message_id=?1", [id])?;
            for image in &mail.inline_images {
                let (original_width, original_height) = image.original_size.unzip();
                let label_enc = ctx.cipher.encrypt_str(
                    &crypto::inline_image_aad("label", id, image.part),
                    &image.label,
                )?;
                let rgba_enc = ctx.cipher.encrypt_bytes(
                    &crypto::inline_image_aad("rgba", id, image.part),
                    &image.rgba,
                )?;
                let cid_enc = ctx.cipher.encrypt_opt_str(
                    &crypto::inline_image_aad("content_id", id, image.part),
                    image.content_id.as_deref(),
                )?;
                tx.execute(
                    "INSERT INTO inline_images (message_id,part,label,width,height,rgba,content_id,original_width,original_height)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![
                        id,
                        image.part,
                        label_enc,
                        image.width,
                        image.height,
                        rgba_enc,
                        cid_enc,
                        original_width,
                        original_height
                    ],
                )?;
            }
            tx.execute("DELETE FROM attachments WHERE message_id=?1", [id])?;
            {
                let mut insert = tx.prepare("INSERT INTO attachments VALUES (?1,?2,?3,?4,?5)")?;
                for item in &mail.attachments {
                    let fname_enc = ctx.cipher.encrypt_opt_str(
                        &crypto::attachment_aad("filename", id, item.content_index),
                        item.filename.as_deref(),
                    )?;
                    insert.execute(params![
                        id,
                        item.content_index,
                        fname_enc,
                        item.mime_type,
                        item.size_bytes
                    ])?;
                }
            }
            for (part, section) in sections {
                tx.execute(
                    "INSERT INTO attachment_sections VALUES(?1,?2,?3,?4,?5)",
                    params![id, part, section.path, section.octets, section.base64],
                )?;
            }
            if let Some(trace) = &mail.auth_trace
                && let Ok(json) = serde_json::to_string(trace)
            {
                let auth_enc = ctx.cipher.encrypt_str(&crypto::auth_aad(id), &json)?;
                tx.execute(
                    "INSERT OR REPLACE INTO message_auth(message_id, auth_json) VALUES (?1, ?2)",
                    params![id, auth_enc],
                )?;
            } else {
                tx.execute("DELETE FROM message_auth WHERE message_id=?1", [id])?;
            }
            if is_sent_folder(&remote_name, &display_name) {
                record_known_contacts(
                    &tx,
                    &ctx.cipher,
                    &account,
                    mail.to_addresses.iter().chain(&mail.cc_addresses),
                )?;
            }
            cache::record(&tx, id, &mail)?;
            tx.commit()?;
            Ok(mail)
        })
        .await
    }

    /// Checks strictly within `account_id` whether `sender_address` is the account itself
    /// or an address the user has previously sent mail to (local outbox/sent/known contacts).
    pub async fn is_known_sender(&self, account_id: &str, sender_address: &str) -> Result<bool> {
        let (clean, _) = crate::security::sanitize_email_address(sender_address);
        let addr = clean.to_ascii_lowercase();
        if addr.is_empty() || !addr.contains('@') {
            return Ok(false);
        }
        let account_id = account_id.to_owned();
        self.call_ctx(move |ctx| {
            let own_row: Option<String> = {
                let mut stmt = ctx
                    .db
                    .prepare("SELECT email FROM accounts WHERE id=?1 LIMIT 1")?;
                let mut rows = stmt.query([&account_id])?;
                if let Some(row) = rows.next()? {
                    Some(
                        ctx.cipher
                            .read_str(row, 0, &crypto::account_aad("email", &account_id))?,
                    )
                } else {
                    None
                }
            };
            if own_row
                .as_deref()
                .is_some_and(|email| email.eq_ignore_ascii_case(&addr))
            {
                return Ok(true);
            }
            let contact_token = ctx
                .cipher
                .blind_index("known_contact", &format!("{account_id}\0{addr}"));
            let known: Option<i64> = ctx
                .db
                .query_row(
                    "SELECT 1 FROM known_contacts WHERE account_id=?1 AND address=?2 LIMIT 1",
                    params![account_id, contact_token],
                    |r| r.get(0),
                )
                .optional()?;
            if known.is_some() {
                return Ok(true);
            }
            let mut outbox = ctx
                .db
                .prepare("SELECT message_id, recipients FROM outbox WHERE account_id=?1 LIMIT 500")?;
            let mut rows = outbox.query([&account_id])?;
            while let Some(row) = rows.next()? {
                let mid_key: String = row.get(0)?;
                let recipients = ctx.cipher.read_str(
                    row,
                    1,
                    &crypto::outbox_aad("recipients", &account_id, &mid_key),
                )?;
                if recipients
                    .lines()
                    .any(|line| normalize_contact(line).as_deref() == Some(addr.as_str()))
                {
                    return Ok(true);
                }
            }
            let mut sent = ctx.db.prepare(
                "SELECT m.folder_id, m.uid, m.to_addresses, m.cc_addresses, m.recipients
                 FROM messages m JOIN folders f ON f.id=m.folder_id
                 WHERE f.account_id=?1 AND (
                     lower(f.remote_name) IN ('sent','sent messages','sent items','sent mail','已发送','已发送邮件','[gmail]/sent mail')
                     OR f.display_name='已发送'
                 )
                 ORDER BY m.date DESC LIMIT 5000",
            )?;
            let mut sent_rows = sent.query([&account_id])?;
            while let Some(row) = sent_rows.next()? {
                let folder_id: String = row.get(0)?;
                let uid: u32 = row.get(1)?;
                let to = ctx
                    .cipher
                    .read_opt_str(row, 2, &crypto::message_aad("to_addresses", &folder_id, uid))?;
                let cc = ctx
                    .cipher
                    .read_opt_str(row, 3, &crypto::message_aad("cc_addresses", &folder_id, uid))?;
                let recipients = ctx
                    .cipher
                    .read_str(row, 4, &crypto::message_aad("recipients", &folder_id, uid))?;
                for field in [to.as_deref(), cc.as_deref(), Some(recipients.as_str())]
                    .into_iter()
                    .flatten()
                {
                    if field
                        .split(['\n', ',', '、', ';'])
                        .any(|item| normalize_contact(item).as_deref() == Some(addr.as_str()))
                    {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        })
        .await
    }

    pub async fn cache_summary(&self) -> Result<CacheSummary> {
        self.call(|db| {
            let message_count: u64 =
                db.query_row("SELECT count(*) FROM messages", [], |r| r.get(0))?;
            let body_count: u64 =
                db.query_row("SELECT count(*) FROM body_cache", [], |r| r.get(0))?;
            let body_bytes: u64 = db.query_row(
                "SELECT coalesce((SELECT bytes FROM cache_usage WHERE id=1), 0)",
                [],
                |r| r.get(0),
            )?;
            let draft_count: u64 = db.query_row(
                "SELECT count(*) FROM drafts WHERE slot IN (0, -1)",
                [],
                |r| r.get(0),
            )?;
            let pending_outbox_count: u64 = db.query_row(
                "SELECT count(*) FROM outbox WHERE state <> 'done'",
                [],
                |r| r.get(0),
            )?;
            Ok(CacheSummary {
                message_count,
                body_count,
                body_bytes,
                draft_count,
                pending_outbox_count,
            })
        })
        .await
    }

    pub async fn cache_retention_days(&self) -> Result<(u32, bool)> {
        self.call_ctx(|ctx| cache::effective_retention_days(&ctx.db, &ctx.cipher))
            .await
    }

    pub async fn set_cache_retention_days(&self, days: u32) -> Result<u64> {
        let clamped = days.min(3650);
        self.call_ctx(move |ctx| {
            let key = DesktopKey::CacheRetentionDays.key();
            if clamped == 0 {
                ctx.db
                    .execute("DELETE FROM desktop_values WHERE key=?1", [&key])?;
            } else {
                let enc = ctx
                    .cipher
                    .encrypt_str(&crypto::desktop_value_aad(&key), &clamped.to_string())?;
                ctx.db.execute(
                    "INSERT INTO desktop_values VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    params![key, enc],
                )?;
            }
            let pruned = cache::prune_expired_now(&mut ctx.db, &ctx.cipher)?;
            if pruned > 0 {
                ctx.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            }
            Ok(pruned)
        })
        .await
    }

    pub async fn prune_expired_cache(&self) -> Result<u64> {
        self.call_ctx(|ctx| {
            let pruned = cache::prune_expired_now(&mut ctx.db, &ctx.cipher)?;
            if pruned > 0 {
                ctx.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            }
            Ok(pruned)
        })
        .await
    }

    pub async fn prune_expired_cache_at(&self, now_unix: i64) -> Result<u64> {
        self.call_ctx(move |ctx| {
            let (days, _) = cache::effective_retention_days(&ctx.db, &ctx.cipher)?;
            let pruned = cache::prune_expired(&mut ctx.db, days, now_unix)?;
            if pruned > 0 {
                ctx.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            }
            Ok(pruned)
        })
        .await
    }

    /// Safely clears all re-syncable local caches (headers, bodies, HTML, thumbnails,
    /// attachments metadata, auth traces, contacts, folders and sync cursors) while preserving
    /// accounts, profiles, encryption metadata, drafts, and outbox delivery queues.
    pub async fn clear_local_cache(&self) -> Result<()> {
        self.call_ctx(|ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "DELETE FROM inline_images;
                 DELETE FROM attachment_sections;
                 DELETE FROM attachments;
                 DELETE FROM message_auth;
                 DELETE FROM body_cache;
                 DELETE FROM messages;
                 DELETE FROM thread_aliases;
                 DELETE FROM folder_scan;
                 DELETE FROM folders;
                 DELETE FROM known_contacts;
                 DELETE FROM desktop_values WHERE key LIKE 'trash:%';
                 UPDATE cache_usage SET bytes=0 WHERE id=1;",
            )?;
            tx.commit()?;
            compact_and_harden(&ctx.db, ctx.path.as_deref())?;
            Ok(())
        })
        .await
    }

    pub async fn checkpoint_truncate(&self) -> Result<()> {
        self.call(|db| {
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        })
        .await
    }

    #[doc(hidden)]
    pub async fn set_folder_uid_validity(&self, account_id: &str, validity: u32) -> Result<()> {
        let account_id = account_id.to_owned();
        self.call(move |db| {
            db.execute(
                "UPDATE folders SET uid_validity=?2 WHERE account_id=?1",
                params![account_id, validity],
            )?;
            Ok(())
        })
        .await
    }

    #[doc(hidden)]
    pub async fn seed_cached_message(&self, seed: CachedMessageSeed) -> Result<i64> {
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let subject_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("subject", &seed.folder_id, seed.uid),
                &seed.subject,
            )?;
            let sender_name_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("sender_name", &seed.folder_id, seed.uid),
                &seed.sender_name,
            )?;
            let sender_addr_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("sender_address", &seed.folder_id, seed.uid),
                &seed.sender_address,
            )?;
            let reply_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("reply_address", &seed.folder_id, seed.uid),
                seed.reply_address.as_deref(),
            )?;
            let readable_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("readable_text", &seed.folder_id, seed.uid),
                seed.readable_text.as_deref(),
            )?;
            let plain_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("plain_text", &seed.folder_id, seed.uid),
                seed.plain_text.as_deref(),
            )?;
            let html_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("html", &seed.folder_id, seed.uid),
                seed.html.as_deref(),
            )?;
            let recipients_enc = ctx.cipher.encrypt_str(
                &crypto::message_aad("recipients", &seed.folder_id, seed.uid),
                &seed.recipients,
            )?;
            let to_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("to_addresses", &seed.folder_id, seed.uid),
                seed.to_addresses.as_deref(),
            )?;
            let cc_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("cc_addresses", &seed.folder_id, seed.uid),
                seed.cc_addresses.as_deref(),
            )?;
            let mid_enc = ctx.cipher.encrypt_opt_str(
                &crypto::message_aad("message_id_header", &seed.folder_id, seed.uid),
                seed.message_id_header.as_deref(),
            )?;
            let id: i64 = tx.query_row(
                "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,reply_address,
                 seen,starred,readable_text,plain_text,html,recipients,to_addresses,cc_addresses,message_id_header,thread_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17) RETURNING id",
                params![
                    seed.folder_id,
                    seed.uid,
                    seed.date,
                    subject_enc,
                    sender_name_enc,
                    sender_addr_enc,
                    reply_enc,
                    seed.seen,
                    seed.starred,
                    readable_enc,
                    plain_enc,
                    html_enc,
                    recipients_enc,
                    to_enc,
                    cc_enc,
                    mid_enc,
                    seed.thread_id
                ],
                |r| r.get(0),
            )?;
            for (content_index, filename, mime_type, size_bytes) in seed.attachments {
                let fname_enc = ctx.cipher.encrypt_opt_str(
                    &crypto::attachment_aad("filename", id, content_index),
                    filename.as_deref(),
                )?;
                tx.execute(
                    "INSERT INTO attachments VALUES (?1,?2,?3,?4,?5)",
                    params![id, content_index, fname_enc, mime_type, size_bytes],
                )?;
            }
            let mut img_bytes = 0usize;
            for (part, label, w, h, rgba, cid, ow, oh) in seed.inline_images {
                img_bytes += rgba.len();
                let label_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::inline_image_aad("label", id, part), &label)?;
                let rgba_enc = ctx
                    .cipher
                    .encrypt_bytes(&crypto::inline_image_aad("rgba", id, part), &rgba)?;
                let cid_enc = ctx.cipher.encrypt_opt_str(
                    &crypto::inline_image_aad("content_id", id, part),
                    cid.as_deref(),
                )?;
                tx.execute(
                    "INSERT INTO inline_images(message_id,part,label,width,height,rgba,content_id,original_width,original_height)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![id, part, label_enc, w, h, rgba_enc, cid_enc, ow, oh],
                )?;
            }
            if let Some(ref rt) = seed.readable_text {
                let bytes = rt.len()
                    + seed.plain_text.as_deref().map_or(0, str::len)
                    + seed.html.as_deref().map_or(0, str::len)
                    + img_bytes;
                tx.execute(
                    "INSERT INTO body_cache VALUES(?1,?2,(SELECT coalesce(max(accessed),0)+1 FROM body_cache))",
                    params![id, bytes as i64],
                )?;
            }
            tx.commit()?;
            Ok(id)
        })
        .await
    }

    #[doc(hidden)]
    pub async fn record_known_contact_for_test(
        &self,
        account_id: &str,
        address: &str,
    ) -> Result<()> {
        let account_id = account_id.to_owned();
        let addr_vec = vec![address.to_owned()];
        self.call_ctx(move |ctx| {
            record_known_contacts(&ctx.db, &ctx.cipher, &account_id, &addr_vec)
        })
        .await
    }

    #[doc(hidden)]
    pub async fn inspect_outbox_mime(&self, account_id: &str) -> Result<Vec<Vec<u8>>> {
        let account_id = account_id.to_owned();
        self.call_ctx(move |ctx| {
            let mut stmt = ctx
                .db
                .prepare("SELECT message_id, mime FROM outbox WHERE account_id=?1 ORDER BY id")?;
            let mut rows = stmt.query([&account_id])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let mid_key: String = row.get(0)?;
                if let Some(mime) = ctx.cipher.read_opt_bytes(
                    row,
                    1,
                    &crypto::outbox_aad("mime", &account_id, &mid_key),
                )? {
                    out.push(mime);
                }
            }
            Ok(out)
        })
        .await
    }
}

fn is_sent_folder(remote_name: &str, display_name: &str) -> bool {
    display_name == "已发送"
        || matches!(
            remote_name.trim().to_ascii_lowercase().as_str(),
            "sent"
                | "sent messages"
                | "sent items"
                | "sent mail"
                | "已发送"
                | "已发送邮件"
                | "[gmail]/sent mail"
        )
}

pub(super) fn normalize_contact(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .rsplit_once('<')
        .map_or(raw.trim(), |(_, right)| right.trim_end_matches('>'));
    let (clean, _) = crate::security::sanitize_email_address(trimmed);
    let addr = clean.to_ascii_lowercase();
    (!addr.is_empty() && addr.contains('@')).then_some(addr)
}

pub(super) fn record_known_contacts<'a>(
    tx: &rusqlite::Connection,
    cipher: &crypto::StorageCipher,
    account_id: &str,
    addresses: impl IntoIterator<Item = &'a String>,
) -> Result<()> {
    let mut insert = tx.prepare(
        "INSERT OR IGNORE INTO known_contacts(account_id, address, last_seen) VALUES (?1, ?2, 0)",
    )?;
    for raw in addresses {
        if let Some(addr) = normalize_contact(raw) {
            let token = cipher.blind_index("known_contact", &format!("{account_id}\0{addr}"));
            insert.execute(params![account_id, token])?;
        }
    }
    Ok(())
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn snippet_from(readable_text: &str) -> String {
    readable_text.chars().take(240).collect()
}

fn read_desktop_value_sync(
    db: &Connection,
    cipher: &crypto::StorageCipher,
    key: &str,
) -> Result<Option<String>> {
    let mut stmt = db.prepare("SELECT value FROM desktop_values WHERE key=?1")?;
    let mut rows = stmt.query([key])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    cipher
        .read_str(row, 0, &crypto::desktop_value_aad(key))
        .map(Some)
}

fn decrypt_inbox_item(
    cipher: &crypto::StorageCipher,
    row: &rusqlite::Row<'_>,
    thread_count: u32,
) -> Result<InboxItem> {
    let id: i64 = row.get(0)?;
    let uid: u32 = row.get(1)?;
    let date: i64 = row.get(2)?;
    let account_id: String = row.get(9)?;
    let folder_id: String = row.get(10)?;
    let subject = cipher.read_str(row, 3, &crypto::message_aad("subject", &folder_id, uid))?;
    let sender_name =
        cipher.read_str(row, 4, &crypto::message_aad("sender_name", &folder_id, uid))?;
    let sender_address = cipher.read_str(
        row,
        5,
        &crypto::message_aad("sender_address", &folder_id, uid),
    )?;
    let seen: bool = row.get(6)?;
    let starred: bool = row.get(7)?;
    let readable = cipher.read_opt_str(
        row,
        8,
        &crypto::message_aad("readable_text", &folder_id, uid),
    )?;
    let (body_cached, snippet) = match readable {
        Some(text) => (true, snippet_from(&text)),
        None => (false, String::new()),
    };
    Ok(InboxItem {
        account_id,
        folder_id,
        header: CachedHeader {
            id,
            uid,
            date,
            subject,
            sender_name,
            sender_address,
            seen,
            starred,
            body_cached,
            snippet,
        },
        thread_count,
    })
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| {
            w.iter()
                .zip(n.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        });
    }
    haystack.to_lowercase().contains(needle_lower)
}

#[allow(clippy::too_many_arguments)]
fn match_fields_lazy(
    cipher: &crypto::StorageCipher,
    row: &rusqlite::Row<'_>,
    folder_id: &str,
    uid: u32,
    subject_idx: usize,
    name_idx: usize,
    addr_idx: usize,
    body_idx: usize,
    needle_lower: &str,
    aad_buf: &mut String,
) -> Result<bool> {
    for (col, idx, optional) in [
        ("subject", subject_idx, false),
        ("sender_name", name_idx, false),
        ("sender_address", addr_idx, false),
        ("readable_text", body_idx, true),
    ] {
        aad_buf.clear();
        let _ = write!(aad_buf, "v1|messages|{col}|{folder_id}|{uid}");
        let hit = if optional {
            cipher
                .read_opt_str(row, idx, aad_buf)?
                .is_some_and(|text| contains_ci(&text, needle_lower))
        } else {
            let text = cipher.read_str(row, idx, aad_buf)?;
            contains_ci(&text, needle_lower)
        };
        if hit {
            return Ok(true);
        }
    }
    Ok(false)
}

fn compact_and_harden(db: &Connection, db_path: Option<&Path>) -> Result<()> {
    db.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
    if let Some(path) = db_path {
        permissions::harden_database_files(path)?;
    }
    Ok(())
}

fn initialize(mut db: Connection) -> Result<Connection> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "cache_size", -4096)?;
    db.pragma_update(None, "temp_store", "MEMORY")?;
    db.pragma_update(None, "secure_delete", "ON")?;
    db.pragma_update(None, "foreign_keys", true)?;
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !matches!(mode.as_str(), "wal" | "memory") {
        return Err(StorageError::JournalMode);
    }
    let current_version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if current_version > 8 {
        return Err(StorageError::Schema(current_version));
    }
    if current_version == 8 {
        return Ok(db);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? {
        0 => {
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch(DESKTOP_SCHEMA)?;
        }
        1 => tx.execute_batch(DESKTOP_SCHEMA)?,
        2..=8 => {}
        version => return Err(StorageError::Schema(version)),
    }
    if tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 2 {
        tx.execute_batch(delivery::SCHEMA)?;
    }
    if tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 3 {
        tx.execute_batch(profiles::SCHEMA)?;
    }
    if tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 4 {
        threads::migrate(&tx)?;
    }
    if tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 5 {
        tx.execute_batch(
            "ALTER TABLE inline_images ADD content_id TEXT; PRAGMA user_version = 6;",
        )?;
    }
    if tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? == 6 {
        tx.execute_batch(
            "ALTER TABLE inline_images ADD original_width INTEGER;
             ALTER TABLE inline_images ADD original_height INTEGER;
             PRAGMA user_version = 7;",
        )?;
    }
    // Additive changes keep v7 caches readable by earlier builds. The
    // folder prefix also serves badge counts, so retire the narrower index.
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS messages_unread_order
             ON messages(folder_id, date DESC, uid DESC) WHERE seen=0;
         DROP INDEX IF EXISTS messages_folder_unread;
         CREATE TABLE IF NOT EXISTS attachment_sections (
             message_id INTEGER NOT NULL, content_index INTEGER NOT NULL,
             path TEXT NOT NULL, octets INTEGER NOT NULL, base64 INTEGER NOT NULL,
             PRIMARY KEY(message_id,content_index),
             FOREIGN KEY(message_id,content_index) REFERENCES attachments(message_id,content_index) ON DELETE CASCADE
         );
         CREATE TABLE IF NOT EXISTS folder_scan (
             folder_id TEXT PRIMARY KEY NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
             after_uid INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS message_auth (
             message_id INTEGER PRIMARY KEY NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
             auth_json TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS known_contacts (
             account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
             address TEXT NOT NULL,
             last_seen INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY(account_id, address)
         );
         CREATE TABLE IF NOT EXISTS storage_meta (
             key TEXT PRIMARY KEY NOT NULL,
             value BLOB NOT NULL
         );",
    )?;
    let has_mid_enc: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('outbox') WHERE name='message_id_enc')",
        [],
        |r| r.get(0),
    )?;
    if !has_mid_enc {
        tx.execute("ALTER TABLE outbox ADD message_id_enc BLOB", [])?;
    }
    cache::initialize(&tx)?;
    tx.commit()?;
    Ok(db)
}

fn map_key_error_for_load(err: KeyError) -> StorageError {
    match err {
        KeyError::Unavailable => StorageError::KeyStoreUnavailable,
        KeyError::Invalid | KeyError::StorageFailure => StorageError::KeyMismatch,
    }
}

fn legacy_str(row: &rusqlite::Row<'_>, idx: usize) -> Result<String> {
    match row.get_ref(idx)? {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| StorageError::Profile),
        _ => Err(StorageError::Profile),
    }
}

fn legacy_opt_str(row: &rusqlite::Row<'_>, idx: usize) -> Result<Option<String>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => std::str::from_utf8(bytes)
            .map(|s| Some(s.to_owned()))
            .map_err(|_| StorageError::Profile),
        _ => Err(StorageError::Profile),
    }
}

fn legacy_bytes(row: &rusqlite::Row<'_>, idx: usize) -> Result<Vec<u8>> {
    match row.get_ref(idx)? {
        ValueRef::Blob(bytes) | ValueRef::Text(bytes) => Ok(bytes.to_vec()),
        _ => Err(StorageError::Profile),
    }
}

fn legacy_opt_bytes(row: &rusqlite::Row<'_>, idx: usize) -> Result<Option<Vec<u8>>> {
    match row.get_ref(idx)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(bytes) | ValueRef::Text(bytes) => Ok(Some(bytes.to_vec())),
        _ => Err(StorageError::Profile),
    }
}

fn rekey_thread_id(cipher: &crypto::StorageCipher, raw: Option<String>) -> Option<String> {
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

fn unlock_or_migrate(
    db: &mut Connection,
    keys: &dyn KeyProvider,
    scope_id: &str,
    db_path: Option<&Path>,
) -> Result<crypto::StorageCipher> {
    const KEY_CHECK_AAD: &str = "v1|storage_meta|key_check";
    const KEY_CHECK_MAGIC: &[u8] = b"maru-storage-v1-ok";

    let user_version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let enc_version: Option<Vec<u8>> = db
        .query_row(
            "SELECT value FROM storage_meta WHERE key='encryption_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;

    if user_version >= 8 || enc_version.is_some() {
        let key = keys
            .load_key(scope_id)
            .map_err(map_key_error_for_load)?
            .ok_or(StorageError::MissingKey)?;
        let cipher = crypto::StorageCipher::new(&key)?;
        let check_blob: Vec<u8> = db
            .query_row(
                "SELECT value FROM storage_meta WHERE key='key_check'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StorageError::KeyMismatch)?;
        let plain = cipher
            .decrypt_bytes(KEY_CHECK_AAD, &check_blob)
            .map_err(|_| StorageError::KeyMismatch)?;
        if plain.as_slice() != KEY_CHECK_MAGIC {
            return Err(StorageError::KeyMismatch);
        }
        let trimmed = cache::trim_to_budget(db)?;
        let pruned = cache::prune_expired_now(db, &cipher)?;
        if trimmed || pruned > 0 {
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }
        return Ok(cipher);
    }

    // Legacy v7 plaintext (or newly created empty v7) database: generate & persist key first,
    // then atomically encrypt all existing rows in one transaction.
    let key = crypto::DataKey::generate()?;
    keys.store_key(scope_id, &key).map_err(|e| match e {
        KeyError::Unavailable => StorageError::KeyStoreUnavailable,
        KeyError::Invalid | KeyError::StorageFailure => StorageError::CryptoFailed,
    })?;
    let cipher = crypto::StorageCipher::new(&key)?;

    let migrate_res = (|| -> Result<bool> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut had_legacy = false;

        // 1. accounts
        let account_rows = {
            let mut stmt = tx.prepare("SELECT id, email, display_name FROM accounts")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    legacy_str(row, 0)?,
                    legacy_str(row, 1)?,
                    legacy_str(row, 2)?,
                ));
            }
            items
        };
        if !account_rows.is_empty() {
            had_legacy = true;
            let mut upd =
                tx.prepare("UPDATE accounts SET email=?2, display_name=?3 WHERE id=?1")?;
            for (id, email, name) in account_rows {
                upd.execute(params![
                    id,
                    cipher.encrypt_str(&crypto::account_aad("email", &id), &email)?,
                    cipher.encrypt_str(&crypto::account_aad("display_name", &id), &name)?
                ])?;
            }
        }

        // 2. account_profiles
        let profile_rows = {
            let mut stmt = tx.prepare("SELECT account_id, config, oauth FROM account_profiles")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    legacy_str(row, 0)?,
                    legacy_str(row, 1)?,
                    legacy_opt_str(row, 2)?,
                ));
            }
            items
        };
        if !profile_rows.is_empty() {
            had_legacy = true;
            let mut upd =
                tx.prepare("UPDATE account_profiles SET config=?2, oauth=?3 WHERE account_id=?1")?;
            for (id, cfg, oauth) in profile_rows {
                upd.execute(params![
                    id,
                    cipher.encrypt_str(&crypto::profile_aad("config", &id), &cfg)?,
                    cipher.encrypt_opt_str(&crypto::profile_aad("oauth", &id), oauth.as_deref())?
                ])?;
            }
        }

        // 3. desktop_values
        let desktop_rows = {
            let mut stmt = tx.prepare("SELECT key, value FROM desktop_values")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((legacy_str(row, 0)?, legacy_str(row, 1)?));
            }
            items
        };
        if !desktop_rows.is_empty() {
            had_legacy = true;
            let mut upd = tx.prepare("UPDATE desktop_values SET value=?2 WHERE key=?1")?;
            for (k, v) in desktop_rows {
                upd.execute(params![
                    k,
                    cipher.encrypt_str(&crypto::desktop_value_aad(&k), &v)?
                ])?;
            }
        }

        // 4. messages (batched inside the single atomic transaction to bound migration memory)
        {
            let mut last_msg_id = 0i64;
            let mut msg_select = tx.prepare(
                "SELECT id, folder_id, uid, subject, sender_name, sender_address,
                 readable_text, plain_text, html, recipients, reply_address,
                 message_id_header, references_json, to_addresses, cc_addresses,
                 message_id, in_reply_to, thread_id, subject_key
                 FROM messages WHERE id > ?1 ORDER BY id LIMIT 200",
            )?;
            let mut msg_upd = tx.prepare(
                "UPDATE messages SET subject=?2, sender_name=?3, sender_address=?4,
                 readable_text=?5, plain_text=?6, html=?7, recipients=?8, reply_address=?9,
                 message_id_header=?10, references_json=?11, to_addresses=?12, cc_addresses=?13,
                 message_id=?14, in_reply_to=?15, thread_id=?16, subject_key=?17 WHERE id=?1",
            )?;
            loop {
                let msg_rows = {
                    let mut rows = msg_select.query([last_msg_id])?;
                    let mut items = Vec::new();
                    while let Some(row) = rows.next()? {
                        items.push((
                            row.get::<_, i64>(0)?,
                            legacy_str(row, 1)?,
                            row.get::<_, u32>(2)?,
                            legacy_str(row, 3)?,
                            legacy_str(row, 4)?,
                            legacy_str(row, 5)?,
                            legacy_opt_str(row, 6)?,
                            legacy_opt_str(row, 7)?,
                            legacy_opt_str(row, 8)?,
                            legacy_str(row, 9)?,
                            legacy_opt_str(row, 10)?,
                            legacy_opt_str(row, 11)?,
                            legacy_opt_str(row, 12)?,
                            legacy_opt_str(row, 13)?,
                            legacy_opt_str(row, 14)?,
                            legacy_opt_str(row, 15)?,
                            legacy_opt_str(row, 16)?,
                            legacy_opt_str(row, 17)?,
                            legacy_opt_str(row, 18)?,
                        ));
                    }
                    items
                };
                if msg_rows.is_empty() {
                    break;
                }
                had_legacy = true;
                for (
                    id,
                    folder_id,
                    uid,
                    subject,
                    sender_name,
                    sender_address,
                    readable_text,
                    plain_text,
                    html,
                    recipients,
                    reply_address,
                    message_id_header,
                    references_json,
                    to_addresses,
                    cc_addresses,
                    message_id,
                    in_reply_to,
                    thread_id,
                    subject_key,
                ) in msg_rows
                {
                    last_msg_id = id;
                    let msg_id_hash = message_id
                        .as_deref()
                        .map(|v| cipher.blind_index("msg_id", v));
                    let reply_hash = in_reply_to
                        .as_deref()
                        .map(|v| cipher.blind_index("msg_id", v));
                    let tid_hash = rekey_thread_id(&cipher, thread_id);
                    let sk_hash = subject_key.map(|s| {
                        if s.is_empty() {
                            String::new()
                        } else {
                            cipher.blind_index("subject_key", &s)
                        }
                    });
                    msg_upd.execute(params![
                        id,
                        cipher.encrypt_str(
                            &crypto::message_aad("subject", &folder_id, uid),
                            &subject
                        )?,
                        cipher.encrypt_str(
                            &crypto::message_aad("sender_name", &folder_id, uid),
                            &sender_name
                        )?,
                        cipher.encrypt_str(
                            &crypto::message_aad("sender_address", &folder_id, uid),
                            &sender_address
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("readable_text", &folder_id, uid),
                            readable_text.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("plain_text", &folder_id, uid),
                            plain_text.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("html", &folder_id, uid),
                            html.as_deref()
                        )?,
                        cipher.encrypt_str(
                            &crypto::message_aad("recipients", &folder_id, uid),
                            &recipients
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("reply_address", &folder_id, uid),
                            reply_address.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("message_id_header", &folder_id, uid),
                            message_id_header.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("references_json", &folder_id, uid),
                            references_json.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("to_addresses", &folder_id, uid),
                            to_addresses.as_deref()
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::message_aad("cc_addresses", &folder_id, uid),
                            cc_addresses.as_deref()
                        )?,
                        msg_id_hash,
                        reply_hash,
                        tid_hash,
                        sk_hash
                    ])?;
                }
            }
        }

        // 5. thread_aliases
        let alias_rows = {
            let mut stmt =
                tx.prepare("SELECT account_id, message_id, thread_id FROM thread_aliases")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    legacy_str(row, 0)?,
                    legacy_str(row, 1)?,
                    legacy_str(row, 2)?,
                ));
            }
            items
        };
        if !alias_rows.is_empty() {
            had_legacy = true;
            tx.execute("DELETE FROM thread_aliases", [])?;
            let mut ins = tx.prepare(
                "INSERT OR REPLACE INTO thread_aliases(account_id, message_id, thread_id) VALUES (?1, ?2, ?3)",
            )?;
            for (account_id, mid, tid) in alias_rows {
                let mid_hash = cipher.blind_index("msg_id", &mid);
                let tid_hash = rekey_thread_id(&cipher, Some(tid)).unwrap_or_default();
                ins.execute(params![account_id, mid_hash, tid_hash])?;
            }
        }

        // 6. inline_images (batched inside the single atomic transaction to bound migration memory)
        {
            let mut last_img_msg = 0i64;
            let mut last_img_part = -1i64;
            let mut img_select = tx.prepare(
                "SELECT message_id, part, label, rgba, content_id
                 FROM inline_images
                 WHERE message_id > ?1 OR (message_id = ?1 AND part > ?2)
                 ORDER BY message_id, part LIMIT 100",
            )?;
            let mut img_upd = tx.prepare(
                "UPDATE inline_images SET label=?3, rgba=?4, content_id=?5 WHERE message_id=?1 AND part=?2",
            )?;
            loop {
                let img_rows = {
                    let mut rows = img_select.query(params![last_img_msg, last_img_part])?;
                    let mut items = Vec::new();
                    while let Some(row) = rows.next()? {
                        items.push((
                            row.get::<_, i64>(0)?,
                            row.get::<_, u32>(1)?,
                            legacy_str(row, 2)?,
                            legacy_bytes(row, 3)?,
                            legacy_opt_str(row, 4)?,
                        ));
                    }
                    items
                };
                if img_rows.is_empty() {
                    break;
                }
                had_legacy = true;
                for (msg_id, part, label, rgba, cid) in img_rows {
                    last_img_msg = msg_id;
                    last_img_part = i64::from(part);
                    img_upd.execute(params![
                        msg_id,
                        part,
                        cipher.encrypt_str(
                            &crypto::inline_image_aad("label", msg_id, part),
                            &label
                        )?,
                        cipher.encrypt_bytes(
                            &crypto::inline_image_aad("rgba", msg_id, part),
                            &rgba
                        )?,
                        cipher.encrypt_opt_str(
                            &crypto::inline_image_aad("content_id", msg_id, part),
                            cid.as_deref()
                        )?
                    ])?;
                }
            }
        }

        // 7. attachments
        let att_rows = {
            let mut stmt =
                tx.prepare("SELECT message_id, content_index, filename FROM attachments")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    row.get::<_, i64>(0)?,
                    row.get::<_, u32>(1)?,
                    legacy_opt_str(row, 2)?,
                ));
            }
            items
        };
        if !att_rows.is_empty() {
            had_legacy = true;
            let mut upd = tx.prepare(
                "UPDATE attachments SET filename=?3 WHERE message_id=?1 AND content_index=?2",
            )?;
            for (msg_id, idx, filename) in att_rows {
                upd.execute(params![
                    msg_id,
                    idx,
                    cipher.encrypt_opt_str(
                        &crypto::attachment_aad("filename", msg_id, idx),
                        filename.as_deref()
                    )?
                ])?;
            }
        }

        // 8. message_auth
        let auth_rows = {
            let mut stmt = tx.prepare("SELECT message_id, auth_json FROM message_auth")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((row.get::<_, i64>(0)?, legacy_str(row, 1)?));
            }
            items
        };
        if !auth_rows.is_empty() {
            had_legacy = true;
            let mut upd = tx.prepare("UPDATE message_auth SET auth_json=?2 WHERE message_id=?1")?;
            for (msg_id, json) in auth_rows {
                upd.execute(params![
                    msg_id,
                    cipher.encrypt_str(&crypto::auth_aad(msg_id), &json)?
                ])?;
            }
        }

        // 9. drafts
        let draft_rows = {
            let mut stmt = tx.prepare("SELECT account_id, slot, payload FROM drafts")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    legacy_str(row, 0)?,
                    row.get::<_, i64>(1)?,
                    legacy_str(row, 2)?,
                ));
            }
            items
        };
        if !draft_rows.is_empty() {
            had_legacy = true;
            let mut upd =
                tx.prepare("UPDATE drafts SET payload=?3 WHERE account_id=?1 AND slot=?2")?;
            for (account_id, slot, payload) in draft_rows {
                upd.execute(params![
                    account_id,
                    slot,
                    cipher.encrypt_str(&crypto::draft_aad(&account_id, slot), &payload)?
                ])?;
            }
        }

        // 10. outbox
        let outbox_rows = {
            let mut stmt = tx.prepare(
                "SELECT id, account_id, subject, message_id, reverse_path, recipients, mime, error FROM outbox",
            )?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    row.get::<_, i64>(0)?,
                    legacy_str(row, 1)?,
                    legacy_str(row, 2)?,
                    legacy_str(row, 3)?,
                    legacy_opt_str(row, 4)?,
                    legacy_str(row, 5)?,
                    legacy_opt_bytes(row, 6)?,
                    legacy_str(row, 7)?,
                ));
            }
            items
        };
        if !outbox_rows.is_empty() {
            had_legacy = true;
            let mut upd = tx.prepare(
                "UPDATE outbox SET subject=?2, message_id=?3, message_id_enc=?4, reverse_path=?5,
                 recipients=?6, mime=?7, error=?8 WHERE id=?1",
            )?;
            for (id, account_id, subject, mid, rev, rec, mime, err) in outbox_rows {
                let mid_key = cipher.blind_index("outbox_mid", &mid);
                upd.execute(params![
                    id,
                    cipher.encrypt_str(
                        &crypto::outbox_aad("subject", &account_id, &mid_key),
                        &subject
                    )?,
                    mid_key,
                    cipher.encrypt_str(
                        &crypto::outbox_aad("message_id", &account_id, &mid_key),
                        &mid
                    )?,
                    cipher.encrypt_opt_str(
                        &crypto::outbox_aad("reverse_path", &account_id, &mid_key),
                        rev.as_deref()
                    )?,
                    cipher.encrypt_str(
                        &crypto::outbox_aad("recipients", &account_id, &mid_key),
                        &rec
                    )?,
                    cipher.encrypt_opt_bytes(
                        &crypto::outbox_aad("mime", &account_id, &mid_key),
                        mime.as_deref()
                    )?,
                    cipher
                        .encrypt_str(&crypto::outbox_aad("error", &account_id, &mid_key), &err)?
                ])?;
            }
        }

        // 11. known_contacts
        let contact_rows = {
            let mut stmt =
                tx.prepare("SELECT account_id, address, last_seen FROM known_contacts")?;
            let mut rows = stmt.query([])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                items.push((
                    legacy_str(row, 0)?,
                    legacy_str(row, 1)?,
                    row.get::<_, i64>(2)?,
                ));
            }
            items
        };
        if !contact_rows.is_empty() {
            had_legacy = true;
            tx.execute("DELETE FROM known_contacts", [])?;
            let mut ins = tx.prepare(
                "INSERT OR IGNORE INTO known_contacts(account_id, address, last_seen) VALUES (?1, ?2, ?3)",
            )?;
            for (account_id, addr, last_seen) in contact_rows {
                let norm = normalize_contact(&addr).unwrap_or_else(|| addr.to_ascii_lowercase());
                let token = cipher.blind_index("known_contact", &format!("{account_id}\0{norm}"));
                ins.execute(params![account_id, token, last_seen])?;
            }
        }

        let key_check = cipher.encrypt_bytes(KEY_CHECK_AAD, KEY_CHECK_MAGIC)?;
        tx.execute(
            "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('encryption_version', X'01')",
            [],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO storage_meta(key, value) VALUES ('key_check', ?1)",
            [key_check],
        )?;
        tx.pragma_update(None, "user_version", 8)?;
        tx.commit()?;
        Ok(had_legacy)
    })();

    let had_legacy = match migrate_res {
        Ok(had) => had,
        Err(err) => {
            let _ = keys.delete_key(scope_id);
            return Err(err);
        }
    };

    if had_legacy {
        compact_and_harden(db, db_path)?;
    }
    let pruned = cache::prune_expired_now(db, &cipher)?;
    if pruned > 0 {
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    Ok(cipher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountConfig, providers::SecurityMode};

    #[tokio::test]
    async fn old_uid_rotation_advances_only_after_a_successful_commit() {
        let db = Storage::open(":memory:").await.unwrap();
        db.call(|db| {
            db.execute_batch("INSERT INTO accounts VALUES ('a','','');
                INSERT INTO folders(id,account_id,display_name,remote_name,uid_validity,last_synced_uid)
                VALUES ('in','a','','INBOX',7,12001);
                WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM n WHERE i<12001)
                INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
                SELECT 'in',i,i,'','','',0,0 FROM n;")?;
            Ok(())
        }).await.unwrap();
        let delta = || FolderDelta {
            validity: 7,
            high_uid: 12001,
            headers: vec![],
            flags: vec![],
            removed: vec![],
        };
        let first = db.folder_state("a", "in").await.unwrap();
        assert_eq!(first.uids.len(), 10000);
        assert_eq!(&first.uids[1999..2001], &[2000, 4002]);
        let stale = db.folder_state("a", "in").await.unwrap();
        assert_eq!(stale.uids, first.uids);
        db.apply_delta(first, delta()).await.unwrap();
        let mut conflict = delta();
        conflict.removed.push(1);
        assert!(matches!(
            db.apply_delta(stale, conflict).await,
            Err(StorageError::Stale)
        ));
        let second = db.folder_state("a", "in").await.unwrap();
        assert_eq!(&second.uids[..2], &[2001, 2002]);
        assert!(second.uids.windows(2).all(|w| w[0] < w[1]));
        db.apply_delta(second, delta()).await.unwrap();
        let third = db.folder_state("a", "in").await.unwrap();
        assert_eq!(third.uids.len(), 8001);
        assert_eq!(third.uids[0], 4001);
        db.apply_delta(third, delta()).await.unwrap();
        assert_eq!(db.folder_state("a", "in").await.unwrap().uids[0], 1);
    }

    #[tokio::test]
    async fn flag_sync_only_writes_changed_messages() {
        use crate::imap_client::MessageFlags;
        let db = Storage::open(":memory:").await.unwrap();
        db.call(|db| {
            db.execute_batch("INSERT INTO accounts VALUES ('a','','');
                INSERT INTO folders(id,account_id,display_name,remote_name,uid_validity,last_synced_uid)
                    VALUES ('in','a','','INBOX',7,3);
                INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
                    VALUES ('in',1,1,'','','',0,0),('in',2,2,'','','',0,0),('in',3,3,'','','',1,0);
                CREATE TEMP TABLE writes(uid INTEGER);
                CREATE TEMP TRIGGER track_flags AFTER UPDATE OF seen,starred ON messages
                    BEGIN INSERT INTO writes VALUES(NEW.uid); END;")?;
            Ok(())
        }).await.unwrap();
        for _ in 0..2 {
            let state = db.folder_state("a", "in").await.unwrap();
            db.apply_delta(
                state,
                FolderDelta {
                    validity: 7,
                    high_uid: 3,
                    headers: vec![],
                    removed: vec![],
                    flags: (1..=3)
                        .map(|uid| MessageFlags {
                            uid,
                            seen: uid != 1,
                            starred: uid == 3,
                        })
                        .collect(),
                },
            )
            .await
            .unwrap();
        }
        let writes = db
            .call(|db| {
                let mut stmt = db.prepare("SELECT uid FROM writes ORDER BY uid")?;
                Ok(stmt
                    .query_map([], |r| r.get::<_, u32>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?)
            })
            .await
            .unwrap();
        assert_eq!(writes, [2, 3]);
    }

    #[tokio::test]
    async fn discovery_batch_rolls_back_conflicts_and_preserves_cursor() {
        let db = Storage::open(":memory:").await.unwrap();
        db.save_account("a", "a@example.test", "a").await.unwrap();
        let folder = |id: &str, name: &str| Folder {
            id: id.into(),
            account_id: "a".into(),
            display_name: name.into(),
            remote_name: name.into(),
        };
        db.save_folder(folder("in", "INBOX")).await.unwrap();
        db.call(|db| {
            db.execute(
                "UPDATE folders SET uid_validity=7,last_synced_uid=89,revision=3",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let mut renamed = folder("in", "INBOX");
        renamed.display_name = "Inbox renamed".into();
        let mut batch = vec![renamed, folder("sent", "Sent")];
        batch.push(folder("in", "Other"));
        assert!(matches!(
            db.save_folders(batch.clone()).await,
            Err(StorageError::Stale)
        ));
        let rows = db.folders("a").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].folder.display_name, "INBOX");
        batch.pop();
        db.save_folders(batch).await.unwrap();
        let rows = db.folders("a").await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].folder.display_name, "Inbox renamed");
        let state = db.folder_state("a", "in").await.unwrap();
        assert_eq!(
            (state.validity, state.high_uid, state.revision),
            (Some(7), 89, 3)
        );
    }

    #[tokio::test]
    async fn isolated_cache_and_ordered_unified_pages() {
        let db = Storage::open(":memory:").await.unwrap();
        for (id, account, remote) in [
            ("a-in", "a", "INBOX"),
            ("b-in", "b", "inbox"),
            ("a-sent", "a", "Sent"),
        ] {
            db.save_account(account, "local@example.test", account)
                .await
                .unwrap();
            db.save_folder(Folder {
                id: id.into(),
                account_id: account.into(),
                display_name: remote.into(),
                remote_name: remote.into(),
            })
            .await
            .unwrap();
        }
        db.set_folder_uid_validity("a", 1).await.unwrap();
        db.set_folder_uid_validity("b", 1).await.unwrap();
        for (folder_id, uid, date, subject, seen, readable_text) in [
            ("a-in", 1, 20, "first", false, Some("发票 10%")),
            ("b-in", 1, 20, "second", false, Some("发票 20%")),
            ("a-in", 2, 10, "older", true, None),
            ("a-sent", 1, 30, "sent", true, Some("发票")),
        ] {
            db.seed_cached_message(CachedMessageSeed {
                folder_id: folder_id.into(),
                uid,
                date,
                subject: subject.into(),
                seen,
                readable_text: readable_text.map(str::to_owned),
                ..Default::default()
            })
            .await
            .unwrap();
        }
        assert_eq!(
            db.unread_by_account().await.unwrap(),
            [("a".to_owned(), 1), ("b".to_owned(), 1)].into()
        );
        assert_eq!(db.inbox_id("a").await.unwrap().as_deref(), Some("a-in"));
        assert_eq!(db.inbox_id("b").await.unwrap().as_deref(), Some("b-in"));
        assert!(db.inbox_id("missing").await.unwrap().is_none());
        let page = db.folder_page("a", "a-in", "", false, 1, 1).await.unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].account_id, "a");
        assert_eq!(page[0].folder_id, "a-in");
        assert_eq!(page[0].header.subject, "older");
        assert_eq!(page[0].thread_count, 1);
        let all = db.unified_inbox("", 0, 10).await.unwrap();
        assert_eq!(
            all.iter()
                .map(|r| (&*r.account_id, &*r.header.subject))
                .collect::<Vec<_>>(),
            [("b", "second"), ("a", "first"), ("a", "older")]
        );
        assert_eq!(db.unified_inbox("", 1, 1).await.unwrap(), all[1..2]);
        assert_eq!(db.unified_inbox("发票", 0, 10).await.unwrap(), all[..2]);
        assert_eq!(
            db.search_account("a", "发票", 0, 10).await.unwrap().len(),
            2
        );
        assert_eq!(db.search_account("b", "%", 0, 10).await.unwrap(), all[..1]);
        assert!(db.list("b", "a-in", "", 0, 10).await.unwrap().is_empty());
        assert_eq!(
            db.unified_inbox_filtered("", true, 1, 1).await.unwrap(),
            all[1..2]
        );
        assert_eq!(
            db.folder_page("a", "a-in", "10%", true, 0, 10)
                .await
                .unwrap(),
            all[1..2]
        );
        assert!(
            db.folder_page("a", "a-in", "older", true, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let id = all[1].header.id;
        assert!(db.message_seen("b", id).await.unwrap().is_none());
        assert!(matches!(
            db.body_state("b", id).await,
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            db.finish_mutation("b", id, None).await,
            Err(StorageError::Stale)
        ));
        assert_eq!(db.message_seen("a", id).await.unwrap(), Some(false));
        db.call(|db| {
            db.execute("UPDATE messages SET seen=0 WHERE folder_id!='b-in'", [])?;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            db.unread_by_account().await.unwrap(),
            [("a".to_owned(), 3), ("b".to_owned(), 1)].into()
        );
        db.remove_account("a").await.unwrap();
        assert_eq!(db.unified_inbox("", 0, 10).await.unwrap(), all[..1]);
    }

    #[test]
    fn upgrades_unread_index_on_existing_v7_cache() {
        let db = initialize(Connection::open_in_memory().unwrap()).unwrap();
        db.execute_batch("DROP INDEX messages_unread_order;
            CREATE INDEX messages_folder_unread ON messages(folder_id) WHERE seen=0;
            INSERT INTO accounts VALUES ('a','a@example.test','A');
            INSERT INTO folders(id,account_id,display_name,remote_name) VALUES ('f','a','Inbox','INBOX');
            INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
            VALUES ('f',2,10,'cached','','',0,0), ('f',3,10,'read','','',1,0);").unwrap();
        let db = initialize(initialize(db).unwrap()).unwrap();
        let uid: u32 = db
            .query_row(
                "SELECT uid FROM messages INDEXED BY messages_unread_order
            WHERE folder_id='f' AND seen=0 ORDER BY date DESC,uid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(uid, 2);
        let count: i64 = db
            .query_row("SELECT count(*) FROM messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn adds_content_ids_without_discarding_cached_inline_images() {
        let db = initialize(Connection::open_in_memory().unwrap()).unwrap();
        db.execute_batch(
            "ALTER TABLE inline_images DROP COLUMN content_id;
             ALTER TABLE inline_images DROP COLUMN original_width;
             ALTER TABLE inline_images DROP COLUMN original_height;
             PRAGMA user_version = 5;
             INSERT INTO accounts(id,email,display_name) VALUES ('a','a@example.test','A');
             INSERT INTO folders(id,account_id,display_name,remote_name) VALUES ('inbox','a','Inbox','INBOX');
             INSERT INTO messages(id,folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
                VALUES (1,'inbox',1,0,'Message','','',0,0);
             INSERT INTO inline_images VALUES (1,3,'Before upgrade',2,2,zeroblob(16));",
        )
        .unwrap();
        let db = initialize(db).unwrap();
        let preserved = db
            .query_row(
                "SELECT label,rgba,content_id,original_width,original_height FROM inline_images WHERE message_id=1 AND part=3",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<u32>>(3)?,
                        row.get::<_, Option<u32>>(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            preserved,
            ("Before upgrade".into(), vec![0; 16], None, None, None)
        );
    }

    #[test]
    fn upgrades_legacy_account_settings_without_touching_existing_cache_rows() {
        const ID: &str = "member@163.com|imap.163.com|993|false";
        const OLD: &str = r#"{
            "id":"member@163.com|imap.163.com|993|false",
            "display_name":"Existing","email":"member@163.com",
            "imap":{"host":"imap.163.com","port":993,"username":"member@163.com","tls":"Implicit"},
            "smtp":{"host":"smtp.163.com","port":587,"username":"member@163.com","tls":"StartTlsRequired"}
        }"#;
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute(
            "INSERT INTO accounts VALUES (?1, 'member@163.com', 'Existing')",
            [ID],
        )
        .unwrap();
        db.execute("INSERT INTO folders(id,account_id,display_name,remote_name) VALUES ('inbox',?1,'Existing Inbox','INBOX')", [ID]).unwrap();
        db.execute("INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
            VALUES ('inbox',9,0,'Cached','','',0,0)", []).unwrap();
        db.execute_batch(DESKTOP_SCHEMA).unwrap();
        db.execute(
            "INSERT INTO desktop_values VALUES ('active-account',?1)",
            [OLD],
        )
        .unwrap();

        db.execute(
            "INSERT INTO desktop_values VALUES (?1,'legacy draft')",
            [format!("draft:{ID}")],
        )
        .unwrap();
        // Simulate opening an existing v2 profile with the old account and draft.
        let db = initialize(db).unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 7);
        let draft: String = db
            .query_row(
                "SELECT payload FROM drafts WHERE account_id=?1 AND slot=0",
                [ID],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(draft, "legacy draft");
        let copies: i64 = db
            .query_row(
                "SELECT count(*) FROM desktop_values WHERE key LIKE 'draft:%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(copies, 0);
        let load = || {
            db.query_row(
                "SELECT value FROM desktop_values WHERE key='active-account'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
        };
        let old = load();
        assert_eq!(old, OLD);
        let config: AccountConfig = serde_json::from_str(&old).unwrap();
        assert_eq!(
            (config.id.as_str(), config.display_name.as_str()),
            (ID, "Existing")
        );
        assert_eq!(config.imap_security, SecurityMode::Tls);
        assert_eq!(config.smtp_security, SecurityMode::StartTls);
        assert_eq!(config.smtp.port, 587);
        assert_eq!(config.provider_id.as_deref(), Some("netease-163"));
        assert!(config.requires_imap_id);
        assert!(!config.smtp_auto_saves_sent);

        db.execute(
            "UPDATE desktop_values SET value=?1 WHERE key='active-account'",
            [serde_json::to_string(&config).unwrap()],
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<AccountConfig>(&load()).unwrap(),
            config
        );
        let cached: (String, String, u32) = db.query_row(
            "SELECT a.id,m.subject,m.uid FROM accounts a JOIN folders f ON f.account_id=a.id JOIN messages m ON m.folder_id=f.id",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(cached, (ID.into(), "Cached".into(), 9));
    }

    #[tokio::test]
    async fn s5_upgrades_legacy_v7_db_and_isolates_known_contacts_and_auth() {
        let db = initialize(Connection::open_in_memory().unwrap()).unwrap();
        db.execute_batch(
            "DROP TABLE message_auth;
             DROP TABLE known_contacts;
             INSERT INTO accounts VALUES ('a','a@example.test','A'),('b','b@example.test','B');
             INSERT INTO folders(id,account_id,display_name,remote_name) VALUES
                ('a-in','a','收件箱','INBOX'),
                ('a-sent','a','已发送','Sent'),
                ('b-in','b','收件箱','INBOX');
             INSERT INTO messages(id,folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,to_addresses)
                VALUES
                (1,'a-in',1,10,'Old Mail','Peer','stranger@evil.test',0,0,'Hello','a@example.test'),
                (2,'a-sent',1,20,'Sent Mail','A','a@example.test',1,0,'Body','friend@example.test');
             INSERT INTO attachments VALUES (1,1,'doc.pdf','application/pdf',42);
             INSERT INTO drafts VALUES ('a',0,'draft-payload');",
        )
        .unwrap();
        let upgraded = initialize(db).unwrap();
        let version: i64 = upgraded
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);
        let msg_count: i64 = upgraded
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(msg_count, 2);
        let draft: String = upgraded
            .query_row("SELECT payload FROM drafts WHERE account_id='a'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(draft, "draft-payload");
        drop(upgraded);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s5.sqlite");
        let storage = Storage::open(&path).await.unwrap();
        storage
            .save_account("a", "a@example.test", "A")
            .await
            .unwrap();
        storage
            .save_account("b", "b@example.test", "B")
            .await
            .unwrap();
        storage
            .save_folders(vec![
                Folder {
                    id: "a-in".into(),
                    account_id: "a".into(),
                    display_name: "收件箱".into(),
                    remote_name: "INBOX".into(),
                },
                Folder {
                    id: "a-sent".into(),
                    account_id: "a".into(),
                    display_name: "已发送".into(),
                    remote_name: "Sent".into(),
                },
                Folder {
                    id: "b-in".into(),
                    account_id: "b".into(),
                    display_name: "收件箱".into(),
                    remote_name: "INBOX".into(),
                },
            ])
            .await
            .unwrap();

        let parsed = crate::parser::parse_mail(
            b"Authentication-Results: mx.qq.com; spf=pass; dkim=pass; dmarc=pass\r\nFrom: Friend <friend@example.test>\r\nTo: a@example.test\r\nSubject: Hi\r\n\r\nHello",
        )
        .unwrap();
        assert!(parsed.auth_trace.is_some());

        storage.set_folder_uid_validity("a", 1).await.unwrap();
        storage.set_folder_uid_validity("b", 1).await.unwrap();
        let id_in = storage
            .seed_cached_message(CachedMessageSeed {
                folder_id: "a-in".into(),
                uid: 1,
                date: 100,
                subject: "Hi".into(),
                sender_name: "Friend".into(),
                sender_address: "friend@example.test".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let id_sent = storage
            .seed_cached_message(CachedMessageSeed {
                folder_id: "a-sent".into(),
                uid: 1,
                date: 110,
                subject: "Out".into(),
                sender_name: "A".into(),
                sender_address: "a@example.test".into(),
                seen: true,
                ..Default::default()
            })
            .await
            .unwrap();

        storage
            .save_body("a", id_in, parsed.clone(), Default::default())
            .await
            .unwrap();
        let loaded = storage.body_state("a", id_in).await.unwrap().body.unwrap();
        assert_eq!(loaded.auth_trace, parsed.auth_trace);

        // Before sending to friend@example.test, they are unknown even though they sent us an INBOX mail.
        assert!(
            !storage
                .is_known_sender("a", "friend@example.test")
                .await
                .unwrap()
        );
        assert!(
            storage
                .is_known_sender("a", "A@example.test")
                .await
                .unwrap()
        );
        assert!(
            !storage
                .is_known_sender("b", "a@example.test")
                .await
                .unwrap()
        );

        // Saving a Sent message records its recipients in known_contacts strictly for account "a".
        let mut sent_mail = parsed;
        sent_mail.to_addresses = vec!["Friend@Example.Test".into()];
        sent_mail.cc_addresses = vec!["cc-peer@example.test".into()];
        storage
            .save_body("a", id_sent, sent_mail, Default::default())
            .await
            .unwrap();

        assert!(
            storage
                .is_known_sender("a", "friend@example.test")
                .await
                .unwrap()
        );
        assert!(
            storage
                .is_known_sender("a", "cc-peer@example.test")
                .await
                .unwrap()
        );
        assert!(
            !storage
                .is_known_sender("b", "friend@example.test")
                .await
                .unwrap()
        );
        assert!(
            !storage
                .is_known_sender("a", "stranger@evil.test")
                .await
                .unwrap()
        );
    }
}
