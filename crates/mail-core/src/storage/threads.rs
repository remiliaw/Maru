use super::*;
use crate::mail_headers::{ThreadHeaders, normalize_id};

pub(super) const SCHEMA: &str = "
ALTER TABLE messages ADD message_id TEXT;
ALTER TABLE messages ADD in_reply_to TEXT;
ALTER TABLE messages ADD references_json TEXT;
ALTER TABLE messages ADD thread_id TEXT;
ALTER TABLE messages ADD subject_key TEXT;
ALTER TABLE messages ADD to_addresses TEXT;
ALTER TABLE messages ADD cc_addresses TEXT;
CREATE INDEX messages_message_id ON messages(message_id);
CREATE INDEX messages_in_reply_to ON messages(in_reply_to);
CREATE INDEX messages_thread ON messages(thread_id,date,id);
CREATE INDEX messages_subject_key ON messages(subject_key);
CREATE TABLE thread_aliases (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    PRIMARY KEY(account_id,message_id)
);
CREATE INDEX thread_aliases_thread ON thread_aliases(account_id,thread_id);
CREATE TABLE inline_images (
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    part INTEGER NOT NULL,
    label TEXT NOT NULL,
    width INTEGER NOT NULL,
    height INTEGER NOT NULL,
    rgba BLOB NOT NULL,
    PRIMARY KEY(message_id,part)
);";

pub(super) fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch(SCHEMA)?;
    let mut select = db.prepare(
        "SELECT m.id,f.account_id,m.subject,m.message_id_header
        FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.id>?1 ORDER BY m.id LIMIT 500",
    )?;
    let mut indexer = ThreadIndexer::new(db)?;
    let mut last = 0;
    loop {
        let rows = select
            .query_map([last], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if rows.is_empty() {
            break;
        }
        for (id, account, subject, message_id) in rows {
            indexer.index(
                &account,
                id,
                &subject,
                &ThreadHeaders {
                    message_id: message_id.as_deref().and_then(normalize_id),
                    ..Default::default()
                },
            )?;
            last = id;
        }
    }
    db.pragma_update(None, "user_version", 5)?;
    Ok(())
}

fn subject_key(subject: &str) -> (String, bool) {
    let mut normalized = subject.trim();
    while let Some((prefix, rest)) = normalized.split_once(':') {
        if !["re", "fw", "fwd"]
            .iter()
            .any(|value| prefix.trim().eq_ignore_ascii_case(value))
        {
            break;
        }
        normalized = rest.trim_start();
    }
    let reply = normalized != subject.trim();
    let key = normalized
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    (key, reply)
}

/// Prepared once per batch, within the transaction that owns the headers.
pub(super) struct ThreadIndexer<'db> {
    resolve: rusqlite::Statement<'db>,
    candidates: rusqlite::Statement<'db>,
    merge_messages: rusqlite::Statement<'db>,
    merge_aliases: rusqlite::Statement<'db>,
    alias: rusqlite::Statement<'db>,
    save: rusqlite::Statement<'db>,
}

impl<'db> ThreadIndexer<'db> {
    pub(super) fn new(db: &'db Connection) -> Result<Self> {
        Ok(Self {
            resolve: db.prepare("SELECT thread_id FROM thread_aliases WHERE account_id=?1 AND message_id=?2")?,
            candidates: db.prepare("SELECT DISTINCT m.thread_id FROM messages m JOIN folders f ON f.id=m.folder_id
                WHERE f.account_id=?1 AND m.subject_key=?2 AND m.thread_id LIKE 'm:%' LIMIT 2")?,
            merge_messages: db.prepare("UPDATE messages SET thread_id=?3 WHERE thread_id=?2 AND folder_id IN (SELECT id FROM folders WHERE account_id=?1)")?,
            merge_aliases: db.prepare("UPDATE thread_aliases SET thread_id=?3 WHERE account_id=?1 AND thread_id=?2")?,
            alias: db.prepare("INSERT INTO thread_aliases VALUES (?1,?2,?3)
                ON CONFLICT(account_id,message_id) DO UPDATE SET thread_id=excluded.thread_id
                WHERE thread_aliases.thread_id<>excluded.thread_id")?,
            save: db.prepare("UPDATE messages SET message_id=?2,in_reply_to=?3,references_json=?4,thread_id=?5,subject_key=?6 WHERE id=?1")?,
        })
    }

    fn merge(&mut self, account: &str, from: &str, into: &str) -> Result<()> {
        if from != into {
            self.merge_messages.execute(params![account, from, into])?;
            self.merge_aliases.execute(params![account, from, into])?;
        }
        Ok(())
    }

    pub(super) fn index(
        &mut self,
        account: &str,
        row: i64,
        subject: &str,
        headers: &ThreadHeaders,
    ) -> Result<()> {
        let (subject, reply) = subject_key(subject);
        let fallback = format!("s:{subject}");
        let parent_ids = headers.references.iter().chain(&headers.in_reply_to);
        let ids = parent_ids.clone().chain(headers.message_id.iter());
        let mut known = Vec::new();
        for id in ids.clone() {
            if let Some(key) = self
                .resolve
                .query_row(params![account, id], |r| r.get::<_, String>(0))
                .optional()?
                && !known.contains(&key)
            {
                known.push(key);
            }
        }
        let parent = parent_ids.clone().next();
        let root = parent.or(headers.message_id.as_ref());
        let key = if parent.is_some() {
            known
                .iter()
                .find(|id| id.starts_with("m:"))
                .cloned()
                .or_else(|| root.map(|id| format!("m:{id}")))
        } else if let Some(key) = known.first() {
            Some(key.clone())
        } else if reply || root.is_none() {
            let candidates = self
                .candidates
                .query_map(params![account, subject], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            match candidates.as_slice() {
                [key] if !subject.is_empty() => Some(key.clone()),
                _ if !subject.is_empty() => Some(fallback.clone()),
                _ => root.map(|id| format!("m:{id}")),
            }
        } else {
            root.map(|id| format!("m:{id}"))
        }
        .unwrap_or_else(|| format!("local:{row}"));
        for previous in known {
            self.merge(account, &previous, &key)?;
        }
        if parent.is_none() && !reply && !subject.is_empty() && key.starts_with("m:") {
            self.merge(account, &fallback, &key)?;
        }
        for id in ids {
            self.alias.execute(params![account, id, key])?;
        }
        // Message-ID and In-Reply-To are indexed as individual identifiers; keep
        // complete chains for constructing replies without re-fetching headers.
        self.save.execute(params![
            row,
            headers.message_id,
            headers.in_reply_to.first(),
            serde_json::to_string(headers).map_err(|_| StorageError::Profile)?,
            key,
            subject
        ])?;
        Ok(())
    }
}

impl Storage {
    /// A representative (latest matching message) and visible message count per conversation.
    /// The unified view still separates accounts even when their Message-IDs match.
    pub async fn conversation_page(
        &self,
        folder: Option<(&str, &str)>,
        query: &str,
        unread: bool,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        self.search(
            folder.map(|(account, folder)| (account, Some(folder))),
            query,
            unread,
            offset,
            limit,
            true,
        )
        .await
    }

    /// History across all cached folders for the selected message, scoped to the account.
    pub async fn conversation_history(
        &self,
        account: &str,
        message: i64,
        offset: u32,
        limit: u32,
    ) -> Result<Vec<InboxItem>> {
        let account = account.to_owned();
        self.call(move|db|{
            let mut stmt=db.prepare("SELECT m.id,m.uid,m.date,m.subject,m.sender_name,m.sender_address,m.seen,m.starred,
                m.readable_text IS NOT NULL,coalesce(substr(m.readable_text,1,240),''),f.account_id,f.id
                FROM messages m JOIN folders f ON f.id=m.folder_id
                WHERE f.account_id=?1 AND (m.id=?2 OR m.thread_id =(
                    SELECT origin.thread_id FROM messages origin JOIN folders own ON own.id=origin.folder_id
                    WHERE origin.id=?2 AND own.account_id=?1))
                ORDER BY m.date DESC,m.id DESC LIMIT ?3 OFFSET ?4")?;
            Ok(stmt.query_map(params![account,message,limit.min(500),offset],|r| Ok(InboxItem{
                account_id:r.get(10)?,folder_id:r.get(11)?,header:header(r)?,thread_count:1,
            }))?.collect::<rusqlite::Result<_>>()?)
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap_client::{FolderDelta, ImapHeader};

    #[tokio::test]
    async fn reference_chain_merges_out_of_order_without_cross_account_or_subject_collisions() {
        let db = Storage::open(":memory:").await.unwrap();
        for (account, folder, remote) in [
            ("a", "a-in", "INBOX"),
            ("a", "a-sent", "Sent"),
            ("b", "b-in", "INBOX"),
        ] {
            db.save_account(account, "a@example.test", account)
                .await
                .unwrap();
            db.save_folder(Folder {
                id: folder.into(),
                account_id: account.into(),
                display_name: remote.into(),
                remote_name: remote.into(),
            })
            .await
            .unwrap();
        }
        let make =
            |uid: u32, subject: &str, id: &str, parent: Option<&str>, refs: &[&str]| ImapHeader {
                uid,
                subject: Some(subject.into()),
                from_address: None,
                from_name: None,
                date: chrono::DateTime::from_timestamp(i64::from(uid), 0),
                seen: false,
                starred: false,
                thread: ThreadHeaders {
                    message_id: Some(id.into()),
                    in_reply_to: parent.into_iter().map(str::to_owned).collect(),
                    references: refs.iter().map(|id| (*id).into()).collect(),
                },
            };
        let child = make(3, "Re: Release", "c@local", Some("b@local"), &[]);
        let parent = make(2, "Re: Release", "b@local", Some("a@local"), &["a@local"]);
        let root = make(1, "Release", "a@local", None, &[]);
        let other = make(4, "Release", "other@local", None, &[]);
        let fallback = make(5, "Fwd:  Notes ", "notes-fwd@local", None, &[]);
        let notes = make(6, "Notes", "notes@local", None, &[]);
        for (account, folder, headers) in [
            ("a", "a-in", vec![child, root, other, fallback, notes]),
            ("a", "a-sent", vec![parent]),
            ("b", "b-in", vec![make(1, "Release", "a@local", None, &[])]),
        ] {
            db.apply_delta(
                db.folder_state(account, folder).await.unwrap(),
                FolderDelta {
                    validity: 1,
                    high_uid: 6,
                    headers,
                    flags: vec![],
                    removed: vec![],
                },
            )
            .await
            .unwrap();
        }
        let scoped = db
            .conversation_page(Some(("a", "a-in")), "", false, 0, 20)
            .await
            .unwrap();
        assert_eq!(
            scoped
                .iter()
                .map(|row| row.thread_count)
                .collect::<Vec<_>>(),
            [2, 1, 2]
        );
        assert_eq!(
            db.conversation_page(Some(("a", "a-in")), "", false, 1, 2)
                .await
                .unwrap(),
            scoped[1..]
        );
        let newest = scoped
            .iter()
            .find(|row| row.header.uid == 3)
            .unwrap()
            .header
            .id;
        let history = db.conversation_history("a", newest, 0, 20).await.unwrap();
        assert_eq!(
            history.iter().map(|row| row.header.uid).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        assert_eq!(history[1].folder_id, "a-sent");
        assert!(
            db.conversation_history("b", newest, 0, 20)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.conversation_page(None, "", false, 0, 20)
                .await
                .unwrap()
                .len(),
            4
        );
        let single = db
            .conversation_page(Some(("a", "a-in")), "release", true, 1, 1)
            .await
            .unwrap();
        assert_eq!(single[0].header.id, newest);
        assert_eq!(
            db.conversation_history("a", newest, 1, 1).await.unwrap()[0]
                .header
                .uid,
            2
        );
        // With tied timestamps the highest row ID wins. Fetch its own preview
        // even when the remaining rows only match via a body search.
        db.call(|db| {
            db.execute(
                "UPDATE messages SET date=42, thread_id='shared', readable_text='100% '||id
                 WHERE folder_id IN ('a-in','b-in')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
        let rows = db
            .conversation_page(None, "100%", false, 0, 10)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].header.id > rows[1].header.id);
        for row in &rows {
            let scoped = db
                .conversation_page(Some((&row.account_id, &row.folder_id)), "", false, 0, 10)
                .await
                .unwrap();
            assert_eq!(scoped.as_slice(), std::slice::from_ref(row));
        }
        for row in &rows {
            let expected = db
                .search_account(&row.account_id, "100%", 0, 1)
                .await
                .unwrap();
            assert_eq!(row.header, expected[0].header);
            assert_eq!(row.header.snippet, format!("100% {}", row.header.id));
            assert_eq!(row.thread_count, if row.account_id == "a" { 5 } else { 1 });
        }
        assert_eq!(
            db.conversation_page(None, "100%", false, 1, 1)
                .await
                .unwrap(),
            rows[1..]
        );
        let root = history[2].header.id;
        assert!(matches!(
            db.finish_batch("a", "INBOX".into(), 99, vec![newest, root], Some(true))
                .await,
            Err(StorageError::Stale)
        ));
        assert_eq!(db.message_seen("a", root).await.unwrap(), Some(false));
        db.finish_batch("a", "INBOX".into(), 1, vec![newest, root], Some(true))
            .await
            .unwrap();
        assert_eq!(db.message_seen("a", root).await.unwrap(), Some(true));
        assert_eq!(db.message_seen("a", newest).await.unwrap(), Some(true));
        assert_eq!(
            db.message_seen("a", history[1].header.id).await.unwrap(),
            Some(false)
        );
    }
}
