//! SQLite cache owned by a dedicated worker.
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
        self.call(move |db| {
            let updated = db.execute("INSERT INTO folders(id,account_id,display_name,remote_name) VALUES (?1,?2,?3,?4)
                ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name
                WHERE folders.account_id=excluded.account_id AND folders.remote_name=excluded.remote_name",
                params![folder.id, folder.account_id, folder.display_name, folder.remote_name])?;
            if updated == 0 { return Err(StorageError::Stale); }
            Ok(())
        }).await
    }

    /// Searches only already cached bodies, plus all cached subjects and senders.
    /// The empty query reads the indexed, newest-first list. Search terms are literal.
    pub async fn list(
        &self,
        folder_id: &str,
        query: &str,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<CachedHeader>> {
        self.list_filtered(folder_id, query, false, offset, limit)
            .await
    }

    pub async fn list_filtered(
        &self,
        folder_id: &str,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<CachedHeader>> {
        let folder = folder_id.to_owned();
        let query = query.trim();
        let pattern = (!query.is_empty()).then(|| {
            let literal = query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{literal}%")
        });
        self.call(move |db| {
            let mut statement = db.prepare(
                "SELECT id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text IS NOT NULL,
                    coalesce(substr(readable_text,1,240),'')
                 FROM messages WHERE folder_id=?1 AND (NOT ?5 OR seen=0) AND (?2 IS NULL OR
                    subject LIKE ?2 ESCAPE '\\' OR sender_name LIKE ?2 ESCAPE '\\'
                    OR sender_address LIKE ?2 ESCAPE '\\' OR readable_text LIKE ?2 ESCAPE '\\')
                 ORDER BY date DESC, uid DESC LIMIT ?3 OFFSET ?4",
            )?;
            Ok(statement.query_map(params![folder,pattern,limit,offset,unread], |row| Ok(CachedHeader {
                id: row.get(0)?, uid: row.get(1)?, date: row.get(2)?, subject: row.get(3)?,
                sender_name: row.get(4)?, sender_address: row.get(5)?, seen: row.get(6)?,
                starred: row.get(7)?, body_cached: row.get(8)?, snippet:row.get(9)?,
            }))?.collect::<rusqlite::Result<_>>()?)
        }).await
    }

    pub(crate) async fn folder_state(&self, folder_id: &str) -> Result<FolderState> {
        let folder_id = folder_id.to_owned();
        self.call(move |db| {
            // Keep the cursor and UID list from the same snapshot, including
            // when a second process is using this database.
            let tx = db.transaction()?;
            let (account_id, remote_name, validity, high_uid, revision) = tx.query_row(
                "SELECT account_id,remote_name,uid_validity,last_synced_uid,revision FROM folders WHERE id=?1",
                [&folder_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            ).optional()?.ok_or(StorageError::NotFound)?;
            let uids = tx.prepare("SELECT uid FROM messages WHERE folder_id=?1 ORDER BY uid")?
                .query_map([&folder_id], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
            tx.commit()?;
            Ok(FolderState { folder_id, account_id, remote_name, validity, high_uid, revision, uids })
        }).await
    }

    pub async fn desktop_value(&self, key: String) -> Result<Option<String>> {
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
    pub async fn set_desktop_value(&self, key: String, value: Option<String>) -> Result<()> {
        self.call(move |db| {
            if let Some(value) = value {
                db.execute("INSERT INTO desktop_values VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key,value])?;
            } else {
                db.execute("DELETE FROM desktop_values WHERE key=?1", [key])?;
            }
            Ok(())
        }).await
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

    pub async fn message_seen(&self, id: i64) -> Result<Option<bool>> {
        self.call(move |db| {
            Ok(db
                .query_row("SELECT seen FROM messages WHERE id=?1", [id], |row| {
                    row.get(0)
                })
                .optional()?)
        })
        .await
    }

    pub(crate) async fn finish_mutation(&self, id: i64, seen: Option<bool>) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE folders SET revision=revision+1
                WHERE id=(SELECT folder_id FROM messages WHERE id=?1)",
                [id],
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

    pub(crate) async fn apply_delta(&self, state: FolderState, delta: FolderDelta) -> Result<()> {
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE folders SET uid_validity=?2,last_synced_uid=?3,revision=revision+1 WHERE id=?1 AND revision=?4",
                params![state.folder_id, delta.validity, delta.high_uid, state.revision],
            )?;
            if updated == 0 { return Err(StorageError::Stale); }
            if state.validity != Some(delta.validity) {
                tx.execute("DELETE FROM messages WHERE folder_id=?1", [&state.folder_id])?;
            }
            {
                let mut header = tx.prepare(
                    "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                     ON CONFLICT(folder_id,uid) DO UPDATE SET date=excluded.date,subject=excluded.subject,
                     sender_name=excluded.sender_name,sender_address=excluded.sender_address,seen=excluded.seen,starred=excluded.starred",
                )?;
                for item in delta.headers {
                    header.execute(params![state.folder_id,item.uid,item.date.map_or(0, |date| date.timestamp()),
                        item.subject.unwrap_or_default(),item.from_name.unwrap_or_default(),
                        item.from_address.unwrap_or_default(),item.seen,item.starred])?;
                }
                let mut flags = tx.prepare("UPDATE messages SET seen=?3,starred=?4 WHERE folder_id=?1 AND uid=?2")?;
                for item in delta.flags {
                    flags.execute(params![state.folder_id,item.uid,item.seen,item.starred])?;
                }
            }
            tx.commit()?;
            Ok(())
        }).await
    }

    pub(crate) async fn locate_message(&self, message_id: i64) -> Result<MessageLocation> {
        self.call(move |db| {
            db.query_row(
                "SELECT f.account_id,f.remote_name,f.uid_validity,m.uid
                FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1",
                [message_id],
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

    pub(crate) async fn body_state(&self, message_id: i64) -> Result<BodyState> {
        self.call(move |db| {
            let tx = db.transaction()?;
            let (account_id, remote_name, validity, uid, mut body) = tx.query_row(
                "SELECT f.account_id,f.remote_name,f.uid_validity,m.uid,m.subject,m.sender_name,
                 m.sender_address,m.readable_text,m.plain_text,m.html,m.recipients,m.reply_address,m.message_id_header
                 FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id=?1",
                [message_id], |row| {
                    let text: Option<String> = row.get(7)?;
                    let body = if let Some(readable_text) = text {
                        let html: Option<String> = row.get(9)?;
                        Some(ParsedMail { subject: nonempty(row.get(4)?), sender_name: nonempty(row.get(5)?),
                            sender_address: nonempty(row.get(6)?), plain_text: row.get(8)?,
                            recipients:row.get(10)?, reply_address:row.get(11)?, message_id:row.get(12)?,
                            has_rich_html: html.is_some(), html, readable_text, attachments: vec![] })
                    } else { None };
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, body))
                },
            ).optional()?.ok_or(StorageError::NotFound)?;
            if let Some(body) = &mut body {
                body.attachments = tx.prepare("SELECT content_index,filename,mime_type,size_bytes FROM attachments
                    WHERE message_id=?1 ORDER BY content_index")?.query_map([message_id], |row| Ok(ParsedAttachment {
                        content_index: row.get(0)?, filename: row.get(1)?, mime_type: row.get(2)?, size_bytes: row.get(3)?,
                    }))?.collect::<rusqlite::Result<_>>()?;
            }
            tx.commit()?;
            Ok(BodyState { account_id, remote_name, validity, uid, body })
        }).await
    }

    pub(crate) async fn save_body(&self, id: i64, mail: ParsedMail) -> Result<ParsedMail> {
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE messages SET readable_text=?2,plain_text=?3,html=?4,subject=?5,sender_name=?6,sender_address=?7,
                 recipients=?8,reply_address=?9,message_id_header=?10 WHERE id=?1",
                params![id,mail.readable_text,mail.plain_text,mail.html,mail.subject.as_deref().unwrap_or_default(),
                    mail.sender_name.as_deref().unwrap_or_default(),mail.sender_address.as_deref().unwrap_or_default(),
                    mail.recipients,mail.reply_address,mail.message_id],
            )?;
            // AUTOINCREMENT preserves the old ID's retirement across a UIDVALIDITY reset.
            if updated == 0 { return Err(StorageError::Stale); }
            tx.execute("DELETE FROM attachments WHERE message_id=?1", [id])?;
            {
                let mut insert = tx.prepare("INSERT INTO attachments VALUES (?1,?2,?3,?4,?5)")?;
                for item in &mail.attachments {
                    insert.execute(params![id,item.content_index,item.filename,item.mime_type,item.size_bytes])?;
                }
            }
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
        2 => {}
        version => return Err(StorageError::Schema(version)),
    }
    tx.commit()?;
    Ok(db)
}
