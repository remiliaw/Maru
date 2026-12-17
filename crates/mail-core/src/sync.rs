//! Incremental IMAP synchronization and on-demand message loading.
use std::path::{Path, PathBuf};
mod batch;
use crate::imap_client::parts::{Payload, Preview};
pub use batch::{BatchAction, BatchResult, MAX_BATCH};
use thiserror::Error;

use crate::{
    ServiceError,
    attachments::{self, AttachmentError, SavedAttachment},
    imap_client::{FolderDelta, ImapClient, MessageChange},
    parser::{ParseError, ParsedMail, parse_mail},
    storage::{Storage, StorageError},
};

#[derive(Debug, Error)]
pub enum SyncError {
    #[error(transparent)]
    Imap(#[from] ServiceError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Parse(#[from] ParseError),
    #[error(transparent)]
    Attachment(#[from] AttachmentError),
    #[error("缓存中的对象属于另一邮箱账户")]
    AccountMismatch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub uid_validity: u32,
    pub last_synced_uid: u32,
    pub headers_fetched: usize,
    pub flags_fetched: usize,
    pub removed_count: usize,
    pub rebuilt: bool,
    pub new_unread: Option<NewUnread>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NewUnread {
    pub count: usize,
    pub sender: String,
    pub subject: String,
}

pub struct OpenedMail {
    pub mail: ParsedMail,
    /// A miss saved a new body and may have changed the list preview or thread.
    pub cache_hit: bool,
}

#[derive(Clone)]
pub struct SyncEngine {
    storage: Storage,
    imap: ImapClient,
}

impl SyncEngine {
    pub async fn save_attachment_as(
        &self,
        id: i64,
        part_id: u32,
        path: PathBuf,
    ) -> Result<SavedAttachment, SyncError> {
        let directory = attachments::validate_destination(&path)?.to_owned();
        if let Some((file, _)) = self.download_file(id, part_id, directory).await? {
            return Ok(tokio::task::spawn_blocking(move || {
                attachments::persist_as_checked(file, &path)
            })
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)??);
        }
        let raw = self.attachment_source(id).await?;
        Ok(
            tokio::task::spawn_blocking(move || attachments::save_as_checked(&raw, part_id, &path))
                .await
                .map_err(|_| ServiceError::WorkerUnavailable)??,
        )
    }
    /// Writes the selected MIME part to a caller-selected directory without overwriting an existing file.
    pub async fn save_attachment(
        &self,
        id: i64,
        part_id: u32,
        directory: &Path,
    ) -> Result<PathBuf, SyncError> {
        Ok(self
            .save_attachment_checked(id, part_id, directory)
            .await?
            .path)
    }

    pub async fn save_attachment_checked(
        &self,
        id: i64,
        part_id: u32,
        directory: &Path,
    ) -> Result<SavedAttachment, SyncError> {
        attachments::validate_directory(directory)?;
        if let Some((file, name)) = self
            .download_file(id, part_id, directory.to_owned())
            .await?
        {
            let dir = directory.to_owned();
            return Ok(tokio::task::spawn_blocking(move || {
                attachments::persist_checked(file, &dir, &name)
            })
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)??);
        }
        let raw = self.attachment_source(id).await?;
        let directory = directory.to_owned();
        Ok(tokio::task::spawn_blocking(move || {
            attachments::save_checked(&raw, part_id, &directory)
        })
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)??)
    }

    async fn download_file(
        &self,
        id: i64,
        part: u32,
        dir: PathBuf,
    ) -> Result<Option<(tempfile::NamedTempFile, String)>, SyncError> {
        let Some((section, name, _)) = self
            .storage
            .section(&self.imap.account_id, id, part)
            .await?
        else {
            return Ok(None);
        };
        let loc = self
            .storage
            .locate_message(&self.imap.account_id, id)
            .await?;
        let Payload::File(file) = self.imap.download(&loc, section, Some(dir)).await? else {
            return Err(ServiceError::Protocol.into());
        };
        Ok(Some((file, name.unwrap_or_default())))
    }

    pub async fn forward_attachments(
        &self,
        id: i64,
        selected: Vec<u32>,
    ) -> Result<Vec<crate::smtp_client::ForwardedAttachment>, SyncError> {
        use crate::smtp_client::{ForwardedAttachment, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENTS};
        if selected.is_empty() {
            return Ok(vec![]);
        }
        if selected.len() > MAX_ATTACHMENTS {
            return Err(ServiceError::AttachmentLimit.into());
        }
        let mut parts = std::collections::BTreeMap::new();
        for &part in &selected {
            if let Some(section) = self
                .storage
                .section(&self.imap.account_id, id, part)
                .await?
                && parts.insert(part, section).is_some()
            {
                return Err(ServiceError::AttachmentChanged.into());
            }
        }
        if parts.len() == selected.len() {
            let loc = self
                .storage
                .locate_message(&self.imap.account_id, id)
                .await?;
            let mut forwarded = Vec::new();
            let mut left = MAX_ATTACHMENT_BYTES;
            for (_, (section, name, mime)) in parts {
                if section.estimated_size() > left + 2 {
                    return Err(ServiceError::AttachmentLimit.into());
                }
                let Payload::Bytes(bytes) = self.imap.download(&loc, section, None).await? else {
                    return Err(ServiceError::Protocol.into());
                };
                left = left
                    .checked_sub(bytes.len() as u64)
                    .ok_or(ServiceError::AttachmentLimit)?;
                forwarded.push(ForwardedAttachment::new(
                    name.as_deref(),
                    Some(&mime),
                    bytes,
                ));
            }
            return Ok(forwarded);
        }
        let raw = self.attachment_source(id).await?;
        Ok(tokio::task::spawn_blocking(move || {
            crate::smtp_client::forward_attachments(&raw, &selected)
        })
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)??)
    }

    async fn attachment_source(&self, id: i64) -> Result<Vec<u8>, SyncError> {
        let state = self
            .storage
            .locate_message(&self.imap.account_id, id)
            .await?;
        if state.account_id != self.imap.account_id {
            return Err(SyncError::AccountMismatch);
        }
        Ok(self
            .imap
            .fetch_raw_at(&state.remote_name, state.uid, Some(state.validity))
            .await?)
    }
    pub async fn set_seen(&self, id: i64, seen: bool) -> Result<(), SyncError> {
        self.mutate(id, MessageChange::Seen(seen), Some(seen)).await
    }

    pub async fn delete_message(&self, id: i64, trash: Option<String>) -> Result<(), SyncError> {
        self.mutate(id, MessageChange::Delete { trash }, None).await
    }

    async fn mutate(
        &self,
        id: i64,
        change: MessageChange,
        seen: Option<bool>,
    ) -> Result<(), SyncError> {
        let state = self
            .storage
            .locate_message(&self.imap.account_id, id)
            .await?;
        if state.account_id != self.imap.account_id {
            return Err(SyncError::AccountMismatch);
        }
        self.imap
            .change_message(state.remote_name, vec![state.uid], state.validity, change)
            .await?;
        self.storage
            .finish_mutation(&self.imap.account_id, id, seen)
            .await?;
        Ok(())
    }
    pub fn new(storage: Storage, imap: ImapClient) -> Self {
        Self { storage, imap }
    }

    pub async fn sync_folder(&self, folder_id: &str) -> Result<SyncReport, SyncError> {
        synchronize(&self.storage, &self.imap, folder_id).await
    }

    /// Fetch details missing from a body cached before conversation/media indexing.
    pub async fn refresh_message_details(&self, id: i64) -> Result<ParsedMail, SyncError> {
        let state = self
            .storage
            .locate_message(&self.imap.account_id, id)
            .await?;
        load_body(
            &self.storage,
            &self.imap,
            id,
            &state.remote_name,
            state.uid,
            state.validity,
        )
        .await
    }

    /// A cached body can open offline. Uncached bodies are fetched with the
    /// expected UIDVALIDITY and stored before being returned.
    pub async fn open_message(&self, message_id: i64) -> Result<ParsedMail, SyncError> {
        Ok(self.open_message_with_status(message_id).await?.mail)
    }

    pub async fn open_message_with_status(&self, message_id: i64) -> Result<OpenedMail, SyncError> {
        open_message(&self.storage, &self.imap, message_id).await
    }
}

trait MailboxSource {
    fn account_id(&self) -> &str;
    async fn delta(
        &self,
        folder: &str,
        cursor: Option<(u32, u32)>,
        cached: Vec<u32>,
    ) -> Result<FolderDelta, ServiceError>;
    async fn preview(&self, folder: &str, uid: u32, validity: u32)
    -> Result<Preview, ServiceError>;
}

impl MailboxSource for ImapClient {
    fn account_id(&self) -> &str {
        &self.account_id
    }

    async fn delta(
        &self,
        folder: &str,
        cursor: Option<(u32, u32)>,
        cached: Vec<u32>,
    ) -> Result<FolderDelta, ServiceError> {
        self.folder_delta(folder, cursor, cached).await
    }

    async fn preview(
        &self,
        folder: &str,
        uid: u32,
        validity: u32,
    ) -> Result<Preview, ServiceError> {
        ImapClient::preview(self, folder, uid, validity).await
    }
}

async fn synchronize(
    storage: &Storage,
    source: &impl MailboxSource,
    folder: &str,
) -> Result<SyncReport, SyncError> {
    let mut state = storage.folder_state(source.account_id(), folder).await?;
    if state.account_id != source.account_id() {
        return Err(SyncError::AccountMismatch);
    }
    let cursor = state.validity.map(|validity| (validity, state.high_uid));
    let cached = std::mem::take(&mut state.uids);
    let delta = source.delta(&state.remote_name, cursor, cached).await?;
    let new_unread = cursor
        .filter(|(validity, _)| *validity == delta.validity)
        .filter(|_| state.remote_name.eq_ignore_ascii_case("INBOX"))
        .and_then(|(_, prev_uid)| {
            let mut unread = delta
                .headers
                .iter()
                .filter(|header| header.uid > prev_uid && !header.seen);
            let first = unread.next()?;
            Some(NewUnread {
                count: 1 + unread.count(),
                sender: first
                    .from_name
                    .as_ref()
                    .or(first.from_address.as_ref())
                    .cloned()
                    .unwrap_or_default(),
                subject: first.subject.clone().unwrap_or_default(),
            })
        });
    let report = SyncReport {
        new_unread,
        uid_validity: delta.validity,
        last_synced_uid: delta.high_uid,
        headers_fetched: delta.headers.len(),
        flags_fetched: delta.flags.len(),
        removed_count: delta.removed.len(),
        rebuilt: state
            .validity
            .is_some_and(|previous| previous != delta.validity),
    };
    storage.apply_delta(state, delta).await?;
    Ok(report)
}

async fn open_message(
    storage: &Storage,
    source: &impl MailboxSource,
    id: i64,
) -> Result<OpenedMail, SyncError> {
    let state = storage.body_state(source.account_id(), id).await?;
    if state.account_id != source.account_id() {
        return Err(SyncError::AccountMismatch);
    }
    if let Some(body) = state.body {
        return Ok(OpenedMail {
            mail: body,
            cache_hit: true,
        });
    }
    Ok(OpenedMail {
        mail: load_body(
            storage,
            source,
            id,
            &state.remote_name,
            state.uid,
            state.validity,
        )
        .await?,
        cache_hit: false,
    })
}

async fn load_body(
    storage: &Storage,
    source: &impl MailboxSource,
    id: i64,
    folder: &str,
    uid: u32,
    validity: u32,
) -> Result<ParsedMail, SyncError> {
    let Preview { raw, sections } = source.preview(folder, uid, validity).await?;
    let mut mail = tokio::task::spawn_blocking(move || parse_mail(&raw))
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)??;
    for item in &mut mail.attachments {
        if let Some(section) = sections.get(&item.content_index) {
            item.size_bytes = section.estimated_size();
            item.size_estimated = section.base64;
        }
    }
    Ok(storage
        .save_body(source.account_id(), id, mail, sections)
        .await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Folder,
        imap_client::{ImapHeader, MessageFlags},
    };
    use chrono::DateTime;
    use rusqlite::Connection;
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
    };

    struct Response {
        cursor: Option<(u32, u32)>,
        cached: Vec<u32>,
        delta: Result<FolderDelta, ServiceError>,
    }

    struct FakeSource {
        responses: RefCell<VecDeque<Response>>,
        body_fetches: Cell<u32>,
    }

    impl MailboxSource for FakeSource {
        fn account_id(&self) -> &str {
            "account"
        }
        async fn delta(
            &self,
            folder: &str,
            cursor: Option<(u32, u32)>,
            cached: Vec<u32>,
        ) -> Result<FolderDelta, ServiceError> {
            let next = self.responses.borrow_mut().pop_front().unwrap();
            assert_eq!(
                (folder, cursor, cached),
                ("INBOX", next.cursor, next.cached)
            );
            next.delta
        }
        async fn preview(
            &self,
            folder: &str,
            uid: u32,
            validity: u32,
        ) -> Result<Preview, ServiceError> {
            assert_eq!((folder, uid, validity), ("INBOX", 100, 7));
            self.body_fetches.set(self.body_fetches.get() + 1);
            let raw = include_bytes!("../tests/fixtures/attachment.eml").to_vec();
            let index = parse_mail(&raw).unwrap().attachments[0].content_index;
            let mut sections = std::collections::BTreeMap::new();
            sections.insert(
                index,
                crate::imap_client::parts::Section {
                    path: "2".into(),
                    octets: 8,
                    base64: true,
                },
            );
            Ok(Preview { raw, sections })
        }
    }

    fn header(uid: u32) -> ImapHeader {
        ImapHeader {
            thread: Default::default(),
            uid,
            subject: Some(format!("Subject {uid}")),
            from_address: Some("sender@example.com".into()),
            from_name: None,
            date: DateTime::from_timestamp(i64::from(uid), 0),
            seen: false,
            starred: false,
        }
    }

    fn batch(validity: u32, high_uid: u32, uids: &[u32]) -> FolderDelta {
        FolderDelta {
            validity,
            high_uid,
            headers: uids.iter().copied().map(header).collect(),
            flags: vec![],
            removed: vec![],
        }
    }

    #[tokio::test]
    async fn remote_move_and_delete_are_scoped_to_the_original_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("move.sqlite");
        let db = Storage::open(&path).await.unwrap();
        for (account, id, name) in [
            ("account", "in", "INBOX"),
            ("account", "archive", "Archive"),
            ("other", "other-in", "INBOX"),
        ] {
            db.save_account(account, "local@example.test", account)
                .await
                .unwrap();
            db.save_folder(Folder {
                id: id.into(),
                account_id: account.into(),
                remote_name: name.into(),
                display_name: name.into(),
            })
            .await
            .unwrap();
            let state = db.folder_state(account, id).await.unwrap();
            db.apply_delta(state, batch(7, 100, &[98, 99, 100]))
                .await
                .unwrap();
        }
        let mut delta = batch(7, 101, &[101]);
        delta.removed = vec![99, 100];
        let source = FakeSource {
            responses: RefCell::new(
                [Response {
                    cursor: Some((7, 100)),
                    cached: vec![98, 99, 100],
                    delta: Ok(delta),
                }]
                .into(),
            ),
            body_fetches: Cell::new(0),
        };
        let old = db.list("account", "in", "", 0, 1).await.unwrap()[0].id;
        open_message(&db, &source, old).await.unwrap();
        let report = synchronize(&db, &source, "in").await.unwrap();
        assert_eq!(report.removed_count, 2);
        assert_eq!(db.message_seen("account", old).await.unwrap(), None);
        let state = db.folder_state("account", "archive").await.unwrap();
        let mut moved = batch(7, 155, &[155]);
        moved.headers[0].subject = Some("Subject 100".into());
        db.apply_delta(state, moved).await.unwrap();
        let reopened = Storage::open(&path).await.unwrap();
        assert_eq!(
            reopened.folder_state("account", "in").await.unwrap().uids,
            [98, 101]
        );
        assert_eq!(
            reopened
                .folder_state("account", "archive")
                .await
                .unwrap()
                .uids,
            [98, 99, 100, 155]
        );
        assert_eq!(
            reopened
                .folder_state("other", "other-in")
                .await
                .unwrap()
                .uids,
            [98, 99, 100]
        );
    }

    #[tokio::test]
    #[ignore = "manual IMAP header batch benchmark"]
    async fn index_header_batch() {
        let db = Storage::open(":memory:").await.unwrap();
        db.save_account("a", "a@example.test", "a").await.unwrap();
        for run in 0..5 {
            let folder = run.to_string();
            db.save_folder(Folder {
                id: folder.clone(),
                account_id: "a".into(),
                display_name: folder.clone(),
                remote_name: folder.clone(),
            })
            .await
            .unwrap();
            let state = db.folder_state("a", &folder).await.unwrap();
            let mut delta = batch(1, 2000, &(1..=2000).collect::<Vec<_>>());
            for item in &mut delta.headers {
                item.thread.message_id = Some(format!("{run}-{}@example.test", item.uid));
            }
            let start = std::time::Instant::now();
            db.apply_delta(state, delta).await.unwrap();
            println!("2,000 headers: {:?}", start.elapsed());
            assert_eq!(
                db.folder_state("a", &folder).await.unwrap().uids.len(),
                2000
            );
        }
    }

    #[test]
    fn incremental_cache_survives_replays_errors_and_uid_reuse() {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let directory = tempfile::tempdir().unwrap();
                let path = directory.path().join("cache.sqlite");
                let db = Storage::open(&path).await.unwrap();
                db.save_account("account", "me@example.com", "Me")
                    .await
                    .unwrap();
                let folder = Folder {
                    id: "inbox".into(),
                    account_id: "account".into(),
                    display_name: "Inbox".into(),
                    remote_name: "INBOX".into(),
                };
                db.save_folder(folder.clone()).await.unwrap();
                assert!(
                    db.save_folder(Folder {
                        id: "unknown".into(),
                        account_id: "missing".into(),
                        ..folder.clone()
                    })
                    .await
                    .is_err()
                );
                db.save_account("other", "other@example.com", "Other")
                    .await
                    .unwrap();
                db.save_folder(Folder {
                    id: "other-inbox".into(),
                    account_id: "other".into(),
                    ..folder
                })
                .await
                .unwrap();
                let first = Response {
                    cursor: None,
                    cached: vec![],
                    delta: Ok(batch(7, 100, &[99, 100])),
                };
                let mut increment = batch(7, 101, &[101]);
                increment.flags.push(MessageFlags {
                    uid: 100,
                    seen: true,
                    starred: true,
                });
                let second = Response {
                    cursor: Some((7, 100)),
                    cached: vec![99, 100],
                    delta: Ok(increment),
                };
                let failed = Response {
                    cursor: Some((7, 101)),
                    cached: vec![99, 100, 101],
                    delta: Err(ServiceError::Timeout),
                };
                let reset = Response {
                    cursor: Some((7, 101)),
                    cached: vec![99, 100, 101],
                    delta: Ok(batch(8, 100, &[100])),
                };
                let source = FakeSource {
                    responses: RefCell::new([first, second, failed, reset].into()),
                    body_fetches: Cell::new(0),
                };

                let initial = synchronize(&db, &source, "inbox").await.unwrap();
                assert!(initial.new_unread.is_none());
                assert_eq!(
                    (
                        initial.uid_validity,
                        initial.last_synced_uid,
                        initial.rebuilt
                    ),
                    (7, 100, false)
                );
                let first_id = db.list("account", "inbox", "", 0, 1).await.unwrap()[0].id;
                let first = open_message(&db, &source, first_id).await.unwrap();
                assert!(!first.cache_hit);
                let cached = first.mail;
                let reopened = Storage::open(&path).await.unwrap();
                let again = open_message(&reopened, &source, first_id).await.unwrap();
                assert!(again.cache_hit);
                assert_eq!(again.mail, cached);
                let item = &cached.attachments[0];
                assert!(item.size_estimated);
                let part = item.content_index;
                let (remote, name, _) = reopened
                    .section("account", first_id, part)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(remote.path, "2");
                assert_eq!(name, item.filename);
                assert!(
                    reopened
                        .section("other", first_id, part)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(source.body_fetches.get(), 1);
                assert_eq!(
                    db.list("account", "inbox", "preferRED plain", 0, 10)
                        .await
                        .unwrap()
                        .len(),
                    1
                );
                assert_eq!(
                    db.list("account", "inbox", "SENDER@EXAMPLE.COM", 0, 10)
                        .await
                        .unwrap()
                        .len(),
                    2
                );
                assert!(
                    db.list("other", "other-inbox", "", 0, 10)
                        .await
                        .unwrap()
                        .is_empty()
                );
                assert!(matches!(
                    synchronize(&db, &source, "other-inbox").await,
                    Err(SyncError::Storage(StorageError::NotFound))
                ));

                let stale = db.folder_state("account", "inbox").await.unwrap();
                let incremental = synchronize(&db, &source, "inbox").await.unwrap();
                assert_eq!(
                    incremental.new_unread,
                    Some(NewUnread {
                        count: 1,
                        sender: "sender@example.com".into(),
                        subject: "Subject 101".into(),
                    })
                );
                assert!(matches!(
                    db.apply_delta(stale, batch(7, 100, &[100])).await,
                    Err(StorageError::Stale)
                ));
                let mut replay = batch(7, 101, &[101]);
                replay.flags.push(MessageFlags {
                    uid: 100,
                    seen: true,
                    starred: true,
                });
                db.apply_delta(db.folder_state("account", "inbox").await.unwrap(), replay)
                    .await
                    .unwrap();
                let found = db.list("account", "inbox", "", 0, 10).await.unwrap();
                assert_eq!(
                    found.iter().map(|item| item.uid).collect::<Vec<_>>(),
                    [101, 100, 99]
                );
                assert!(found[1].seen && found[1].starred && found[1].body_cached);
                assert_eq!(found[1].id, first_id);

                let invalid = batch(8, 102, &[102, 0]);
                assert!(
                    db.apply_delta(db.folder_state("account", "inbox").await.unwrap(), invalid)
                        .await
                        .is_err()
                );
                assert_eq!(db.list("account", "inbox", "", 0, 10).await.unwrap(), found);
                assert!(matches!(
                    synchronize(&db, &source, "inbox").await,
                    Err(SyncError::Imap(ServiceError::Timeout))
                ));
                let rebuilt = synchronize(&db, &source, "inbox").await.unwrap();
                assert!(rebuilt.rebuilt && rebuilt.new_unread.is_none());
                let reset = db.list("account", "inbox", "", 0, 10).await.unwrap();
                assert_eq!(reset.len(), 1);
                assert_eq!(reset[0].uid, 100);
                assert_ne!(first_id, reset[0].id);
                assert!(!reset[0].body_cached);
                assert!(matches!(
                    db.save_body("account", first_id, cached, Default::default())
                        .await,
                    Err(StorageError::Stale)
                ));
                let inspect = Connection::open(path).unwrap();
                let mode: String = inspect
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                    .unwrap();
                let attachments: u32 = inspect
                    .query_row("SELECT count(*) FROM attachments", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(mode, "wal");
                assert_eq!(attachments, 0);
                assert!(
                    db.section("account", first_id, part)
                        .await
                        .unwrap()
                        .is_none()
                );
            });
    }
}
