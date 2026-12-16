//! SQLite cache owned by a dedicated worker.
#[cfg(test)]
mod benchmark;
mod cache;
use crate::imap_client::parts::Section;
mod delivery;
mod profiles;
mod threads;
pub use delivery::{Delivery, DeliveryStage, DraftSlot, OutboxItem, OutboxState};
use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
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
}

type Result<T> = std::result::Result<T, StorageError>;
type Job = Box<dyn FnOnce(&mut Connection) + Send>;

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

fn header(row: &rusqlite::Row<'_>) -> rusqlite::Result<CachedHeader> {
    Ok(CachedHeader {
        id: row.get(0)?,
        uid: row.get(1)?,
        date: row.get(2)?,
        subject: row.get(3)?,
        sender_name: row.get(4)?,
        sender_address: row.get(5)?,
        seen: row.get(6)?,
        starred: row.get(7)?,
        body_cached: row.get(8)?,
        snippet: row.get(9)?,
    })
}

pub enum DesktopKey<'a> {
    ActiveAccount,
    KeepInTray,
    Trash(&'a str),
}

impl DesktopKey<'_> {
    fn key(&self) -> String {
        match self {
            Self::ActiveAccount => "active-account".into(),
            Self::KeepInTray => "keep-in-tray".into(),
            Self::Trash(account) => format!("trash:{account}"),
        }
    }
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

impl Storage {
    /// Opens or migrates a persistent cache. All database I/O stays on its worker.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path: PathBuf = path.as_ref().into();
        let (jobs, mut receiver) = mpsc::channel::<Job>(32);
        let (ready, initialized) = oneshot::channel();
        thread::Builder::new()
            .name("maru-sqlite".into())
            .spawn(move || {
                match Connection::open(path)
                    .map_err(StorageError::from)
                    .and_then(initialize)
                {
                    Ok(mut connection) => {
                        if ready.send(Ok(())).is_ok() {
                            while let Some(job) = receiver.blocking_recv() {
                                job(&mut connection);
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
        let (reply, answer) = oneshot::channel();
        self.jobs
            .send(Box::new(move |db| {
                if !reply.is_closed() {
                    let _ = reply.send(job(db));
                }
            }))
            .await
            .map_err(|_| StorageError::Worker)?;
        answer.await.map_err(|_| StorageError::Worker)?
    }

    pub async fn save_account(&self, id: &str, email: &str, display_name: &str) -> Result<()> {
        let (id, email, name) = (id.to_owned(), email.to_owned(), display_name.to_owned());
        self.call(move |db| {
            db.execute(
                "INSERT INTO accounts VALUES (?1,?2,?3) ON CONFLICT(id)
                DO UPDATE SET email=excluded.email, display_name=excluded.display_name",
                params![id, email, name],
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
        let predicate = match (&account, &folder) {
            (_, Some(_)) => "f.account_id=?1 AND f.id=?2",
            (Some(_), None) => "f.account_id=?1",
            (None, None) => "f.remote_name='INBOX' COLLATE NOCASE",
        };
        let order = if folder.is_some() {
            "m.date DESC,m.uid DESC"
        } else {
            "m.date DESC,m.id DESC"
        };
        let query = query.trim();
        let pattern = (!query.is_empty()).then(|| {
            format!(
                "%{}%",
                query
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        });
        self.call(move |db| {
            let columns = "m.id,m.uid,m.date,m.subject,m.sender_name,m.sender_address,
                m.seen,m.starred,m.readable_text IS NOT NULL,
                coalesce(substr(m.readable_text,1,240),''),f.account_id,f.id";
            // Keep the partial index predicate visible to SQLite at prepare time.
            let unread_clause = if unread { " AND m.seen=0" } else { "" };
            let matching = format!(r"FROM messages m JOIN folders f ON f.id=m.folder_id
                WHERE {predicate}{unread_clause} AND (?3 IS NULL OR
                m.subject LIKE ?3 ESCAPE '\' OR m.sender_name LIKE ?3 ESCAPE '\' OR
                m.sender_address LIKE ?3 ESCAPE '\' OR m.readable_text LIKE ?3 ESCAPE '\')");
            // Rank only IDs and dates. Fetch headers and body previews after pagination.
            let sql = if conversations && folder.is_some() && pattern.is_none() && !unread && offset<1000 {
                // Read in date order and stop as soon as the page is full. The
                // thread index finds the newest row and counts only this folder.
                format!("WITH page AS (
                    SELECT m.id AS row_id, m.date AS stamp, m.thread_id AS thread
                    FROM messages m JOIN folders f ON f.id=m.folder_id
                    WHERE {predicate} AND (m.thread_id IS NULL OR m.id=(
                        SELECT t.id FROM messages t WHERE t.thread_id=m.thread_id AND t.folder_id=?2
                        ORDER BY t.date DESC,t.id DESC LIMIT 1))
                    ORDER BY m.date DESC,m.id DESC LIMIT ?4 OFFSET ?5
                )
                SELECT {columns}, CASE WHEN page.thread IS NULL THEN 1 ELSE
                    (SELECT COUNT(*) FROM messages t WHERE t.thread_id=page.thread AND t.folder_id=?2) END
                FROM page JOIN messages m ON m.id=page.row_id JOIN folders f ON f.id=m.folder_id
                ORDER BY page.stamp DESC,page.row_id DESC")
            } else if conversations {
                format!("WITH ranked AS (
                    SELECT m.id AS row_id,m.date AS stamp,
                        COUNT(*) OVER (thread ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) AS total,
                        ROW_NUMBER() OVER thread AS pos
                    {matching}
                    WINDOW thread AS (PARTITION BY f.account_id,coalesce(m.thread_id,'local:'||m.id)
                                      ORDER BY m.date DESC,m.id DESC)
                ), page AS (
                    SELECT row_id,stamp,total FROM ranked WHERE pos=1
                    ORDER BY stamp DESC,row_id DESC LIMIT ?4 OFFSET ?5
                )
                SELECT {columns},page.total FROM page
                JOIN messages m ON m.id=page.row_id JOIN folders f ON f.id=m.folder_id
                ORDER BY page.stamp DESC,page.row_id DESC")
            } else {
                format!("SELECT {columns},1 {matching} ORDER BY {order} LIMIT ?4 OFFSET ?5")
            };
            let mut stmt=db.prepare(&sql)?;
            Ok(stmt.query_map(params![account,folder,pattern,limit.min(500),offset], |r| Ok(InboxItem { account_id:r.get(10)?, folder_id:r.get(11)?, header:header(r)?,thread_count:r.get(12)? }))?.collect::<rusqlite::Result<_>>()?)
        }).await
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
        self.call(move |db| {
            Ok(db
                .query_row(
                    "SELECT value FROM desktop_values WHERE key=?1",
                    [key],
                    |row| row.get(0),
                )
                .optional()?)
        })
        .await
    }

    /// Desktop preferences and drafts only. Credentials belong in the keyring.
    pub async fn set_desktop_value(
        &self,
        key: DesktopKey<'_>,
        value: Option<String>,
    ) -> Result<()> {
        let key = key.key();
        self.call(move |db| {
            if let Some(value) = value {
                db.execute("INSERT INTO desktop_values VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key,value])?;
            } else {
                db.execute("DELETE FROM desktop_values WHERE key=?1", [key])?;
            }
            Ok(())
        }).await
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
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE folders SET uid_validity=?2,last_synced_uid=?3,revision=revision+1 WHERE id=?1 AND revision=?4 AND account_id=?5 AND uid_validity IS ?6",
                params![state.folder_id, delta.validity, delta.high_uid, state.revision, state.account_id, state.validity],
            )?;
            if updated == 0 { return Err(StorageError::Stale); }
            if state.validity != Some(delta.validity) {
                tx.execute("DELETE FROM messages WHERE folder_id=?1", [&state.folder_id])?;
            } else if !delta.removed.is_empty() {
                let mut remove = tx.prepare("DELETE FROM messages WHERE folder_id=?1 AND uid=?2")?;
                for uid in delta.removed {
                    remove.execute(params![state.folder_id, uid])?;
                }
            }
            if let Some(cursor) = state.next_scan.filter(|_| state.validity == Some(delta.validity)) {
                tx.execute("INSERT INTO folder_scan(folder_id,after_uid) VALUES(?1,?2)
                    ON CONFLICT(folder_id) DO UPDATE SET after_uid=excluded.after_uid", params![state.folder_id,cursor])?;
            } else {
                tx.execute("DELETE FROM folder_scan WHERE folder_id=?1", [&state.folder_id])?;
            }
            if !delta.headers.is_empty() {
                let mut indexer = threads::ThreadIndexer::new(&tx)?;
                let mut header = tx.prepare(
                    "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                     ON CONFLICT(folder_id,uid) DO UPDATE SET date=excluded.date,subject=excluded.subject,
                     sender_name=excluded.sender_name,sender_address=excluded.sender_address,seen=excluded.seen,starred=excluded.starred RETURNING id",
                )?;
                for item in delta.headers {
                    let subject=item.subject.as_deref().unwrap_or_default();
                    let id=header.query_row(params![state.folder_id,item.uid,item.date.map_or(0, |date| date.timestamp()),
                        subject,item.from_name.unwrap_or_default(),item.from_address.unwrap_or_default(),item.seen,item.starred],|r|r.get(0))?;
                    indexer.index(&state.account_id,id,subject,&item.thread)?;
                }
            }
            if !delta.flags.is_empty() {
                let mut flags = tx.prepare("UPDATE messages SET seen=?3,starred=?4
                    WHERE folder_id=?1 AND uid=?2 AND (seen<>?3 OR starred<>?4)")?;
                for item in delta.flags {
                    flags.execute(params![state.folder_id,item.uid,item.seen,item.starred])?;
                }
            }
            tx.commit()?;
            Ok(())
        }).await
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
        self.call(move |db| {
            let tx = db.transaction()?;
            let (account_id, remote_name, validity, uid, mut body) = tx.query_row(
                "SELECT f.account_id,f.remote_name,f.uid_validity,m.uid,m.subject,m.sender_name,
                 m.sender_address,m.readable_text,m.plain_text,m.html,m.recipients,m.reply_address,m.message_id_header,m.references_json,m.to_addresses,m.cc_addresses
                 FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1 AND f.account_id=?2",
                params![message_id,account], |row| {
                    let text: Option<String> = row.get(7)?;
                    let body = if let Some(readable_text) = text {
                        let html: Option<String> = row.get(9)?;
                        let recipients:String=row.get(10)?;
                        let to:Option<String>=row.get(14)?;
                        let cc:Option<String>=row.get(15)?;
                        let thread_raw:Option<String>=row.get(13)?;
                        let thread=thread_raw.as_deref().and_then(|s|serde_json::from_str(s).ok()).unwrap_or_default();
                        let addresses=|s:&str,sep|s.split(sep).filter(|item|!item.is_empty()).map(str::to_owned).collect();
                        let to_addresses=to.as_deref().map_or_else(||addresses(&recipients,'、'),|s|addresses(s,'\n'));
                        let cc_addresses=cc.as_deref().map_or_else(Vec::new,|s|addresses(s,'\n'));
                        Some(ParsedMail { subject: nonempty(row.get(4)?), sender_name: nonempty(row.get(5)?),
                            sender_address: nonempty(row.get(6)?), plain_text: row.get(8)?,
                            recipients, to_addresses,cc_addresses,thread,inline_images:vec![],legacy_cache:to.is_none(), reply_address:row.get(11)?, message_id:row.get(12)?,
                            has_rich_html: html.is_some(), html, readable_text, attachments: vec![] })
                    } else { None };
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, body))
                },
            ).optional()?.ok_or(StorageError::NotFound)?;
            if let Some(body) = &mut body {
                body.inline_images=tx.prepare("SELECT part,label,width,height,rgba,content_id,original_width,original_height FROM inline_images WHERE message_id=?1 ORDER BY part")?
                    .query_map([message_id],|r| Ok(crate::parser::InlineImage{
                        part:r.get(0)?,label:r.get(1)?,width:r.get(2)?,height:r.get(3)?,
                        rgba:r.get(4)?,content_id:r.get(5)?,
                        original_size:r.get::<_, Option<u32>>(6)?.zip(r.get(7)?),
                    }))?
                    .collect::<rusqlite::Result<_>>()?;
                cache::touch(&tx, message_id)?;
                body.attachments = tx.prepare("SELECT content_index,filename,mime_type,size_bytes,coalesce(base64,0)
                    FROM attachments LEFT JOIN attachment_sections USING(message_id,content_index)
                    WHERE message_id=?1 ORDER BY content_index")?.query_map([message_id], |row| Ok(ParsedAttachment {
                        content_index: row.get(0)?, filename: row.get(1)?, mime_type: row.get(2)?, size_bytes: row.get(3)?, size_estimated:row.get(4)?,
                    }))?.collect::<rusqlite::Result<_>>()?;
            }
            tx.commit()?;
            Ok(BodyState { account_id, remote_name, validity, uid, body })
        }).await
    }

    pub(crate) async fn section(
        &self,
        account: &str,
        id: i64,
        part: u32,
    ) -> Result<Option<(Section, Option<String>, String)>> {
        let account = account.to_owned();
        self.call(move |db| {
            Ok(db
                .query_row(
                    "SELECT s.path,s.octets,s.base64,a.filename,a.mime_type
            FROM attachment_sections s JOIN attachments a USING(message_id,content_index)
            JOIN messages m ON m.id=s.message_id JOIN folders f ON f.id=m.folder_id
            WHERE f.account_id=?1 AND s.message_id=?2 AND s.content_index=?3",
                    params![account, id, part],
                    |r| {
                        Ok((
                            Section {
                                path: r.get(0)?,
                                octets: r.get(1)?,
                                base64: r.get(2)?,
                            },
                            r.get(3)?,
                            r.get(4)?,
                        ))
                    },
                )
                .optional()?)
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
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE messages SET readable_text=?2,plain_text=?3,html=?4,subject=?5,sender_name=?6,sender_address=?7,
                 recipients=?8,reply_address=?9,message_id_header=?10,to_addresses=?12,cc_addresses=?13 WHERE id=?1 AND folder_id IN (SELECT id FROM folders WHERE account_id=?11)",
                params![id,mail.readable_text,mail.plain_text,mail.html,mail.subject.as_deref().unwrap_or_default(),
                    mail.sender_name.as_deref().unwrap_or_default(),mail.sender_address.as_deref().unwrap_or_default(),
                    mail.recipients,mail.reply_address,mail.message_id,account,mail.to_addresses.join("\n"),mail.cc_addresses.join("\n")],
            )?;
            // AUTOINCREMENT preserves the old ID's retirement across a UIDVALIDITY reset.
            if updated == 0 { return Err(StorageError::Stale); }
            threads::ThreadIndexer::new(&tx)?.index(&account,id,mail.subject.as_deref().unwrap_or_default(),&mail.thread)?;
            tx.execute("DELETE FROM inline_images WHERE message_id=?1",[id])?;
            for image in &mail.inline_images {
                let (original_width, original_height) = image.original_size.unzip();
                tx.execute("INSERT INTO inline_images (message_id,part,label,width,height,rgba,content_id,original_width,original_height)
                            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![id,image.part,image.label,image.width,image.height,image.rgba,image.content_id,original_width,original_height])?;
            }
            tx.execute("DELETE FROM attachments WHERE message_id=?1", [id])?;
            {
                let mut insert = tx.prepare("INSERT INTO attachments VALUES (?1,?2,?3,?4,?5)")?;
                for item in &mail.attachments {
                    insert.execute(params![id,item.content_index,item.filename,item.mime_type,item.size_bytes])?;
                }
            }
            for (part,section) in sections {
                tx.execute("INSERT INTO attachment_sections VALUES(?1,?2,?3,?4,?5)",params![id,part,section.path,section.octets,section.base64])?;
            }
            cache::record(&tx,id,&mail)?;
            tx.commit()?;
            Ok(mail)
        }).await
    }
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn initialize(mut db: Connection) -> Result<Connection> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "cache_size", -4096)?;
    db.pragma_update(None, "temp_store", "FILE")?;
    db.pragma_update(None, "foreign_keys", true)?;
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !matches!(mode.as_str(), "wal" | "memory") {
        return Err(StorageError::JournalMode);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match tx.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))? {
        0 => {
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch(DESKTOP_SCHEMA)?;
        }
        1 => tx.execute_batch(DESKTOP_SCHEMA)?,
        2..=7 => {}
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
         );",
    )?;
    cache::initialize(&tx)?;
    tx.commit()?;
    Ok(db)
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
        db.call(|db|{
            db.execute_batch("UPDATE folders SET uid_validity=1;
                INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text)
                VALUES ('a-in',1,20,'first','','',0,0,'发票 10%'),('b-in',1,20,'second','','',0,0,'发票 20%'),
                ('a-in',2,10,'older','','',1,0,NULL),('a-sent',1,30,'sent','','',1,0,'发票');")?;
            Ok(())
        }).await.unwrap();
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
}
