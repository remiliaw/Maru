use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{Result, Storage, StorageError};
use crate::smtp_client::PreparedMail;

pub(super) const SCHEMA: &str = "
CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    subject TEXT NOT NULL,
    message_id TEXT NOT NULL,
    reverse_path TEXT,
    recipients TEXT NOT NULL,
    mime BLOB,
    state TEXT NOT NULL CHECK(state IN ('pending','sending','retry','attention','sent_copy','copying','copy_attention','done')),
    attempts INTEGER NOT NULL DEFAULT 0,
    due INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    UNIQUE(account_id,message_id)
);
CREATE INDEX outbox_due ON outbox(account_id,state,due,id);
CREATE TABLE drafts (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    slot INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL,
    PRIMARY KEY(account_id,slot)
);
INSERT INTO drafts(account_id,slot,payload)
    SELECT a.id,0,d.value FROM desktop_values d JOIN accounts a ON d.key='draft:' || a.id;
DELETE FROM desktop_values WHERE key IN (SELECT 'draft:' || account_id FROM drafts);
PRAGMA user_version = 3;";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxState {
    Pending,
    Sending,
    Retry,
    Attention,
    SentCopy,
    Copying,
    CopyAttention,
    Done,
}

impl OutboxState {
    fn read(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Self> {
        match row.get_ref(index)?.as_str()? {
            "pending" => Ok(Self::Pending),
            "sending" => Ok(Self::Sending),
            "retry" => Ok(Self::Retry),
            "attention" => Ok(Self::Attention),
            "sent_copy" => Ok(Self::SentCopy),
            "copying" => Ok(Self::Copying),
            "copy_attention" => Ok(Self::CopyAttention),
            "done" => Ok(Self::Done),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

pub struct OutboxItem {
    pub id: i64,
    pub subject: String,
    pub state: OutboxState,
    pub error: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryStage {
    Smtp,
    SentCopy,
}

impl DeliveryStage {
    fn active(self) -> &'static str {
        match self {
            Self::Smtp => "sending",
            Self::SentCopy => "copying",
        }
    }
}

pub struct Delivery {
    pub id: i64,
    pub stage: DeliveryStage,
    pub mail: PreparedMail,
    pub attempts: u32,
}

const LEASE_SECONDS: i64 = 300;

#[derive(Clone, Copy)]
pub enum DraftSlot {
    Regular,
    Link,
}

impl DraftSlot {
    fn value(self) -> i64 {
        match self {
            Self::Regular => 0,
            Self::Link => -1,
        }
    }
}

impl Storage {
    pub async fn draft(&self, account: String) -> Result<Option<String>> {
        self.draft_in(account, DraftSlot::Regular).await
    }

    pub async fn draft_in(&self, account: String, slot: DraftSlot) -> Result<Option<String>> {
        self.call(move |db| {
            Ok(db
                .query_row(
                    "SELECT payload FROM drafts WHERE account_id=?1 AND slot=?2",
                    params![account, slot.value()],
                    |row| row.get(0),
                )
                .optional()?)
        })
        .await
    }

    pub async fn save_draft(&self, account: String, payload: Option<String>) -> Result<()> {
        self.save_draft_in(account, DraftSlot::Regular, payload)
            .await
    }

    pub async fn save_draft_in(
        &self,
        account: String,
        slot: DraftSlot,
        payload: Option<String>,
    ) -> Result<()> {
        self.call(move |db| {
            if let Some(payload) = payload {
                db.execute(
                    "INSERT INTO drafts(account_id,slot,payload) VALUES (?1,?2,?3)
                     ON CONFLICT(account_id,slot) DO UPDATE SET payload=excluded.payload",
                    params![account, slot.value(), payload],
                )?;
            } else {
                db.execute(
                    "DELETE FROM drafts WHERE account_id=?1 AND slot=?2",
                    params![account, slot.value()],
                )?;
            }
            Ok(())
        })
        .await
    }

    pub async fn enqueue_mail(
        &self,
        account: String,
        subject: String,
        draft: String,
        mail: PreparedMail,
    ) -> Result<i64> {
        self.enqueue_from_draft(&account, &account, subject, draft, mail)
            .await
    }

    pub async fn enqueue_from_draft(
        &self,
        account: &str,
        draft_account: &str,
        subject: String,
        draft: String,
        mail: PreparedMail,
    ) -> Result<i64> {
        self.enqueue_from_slot(
            account,
            draft_account,
            DraftSlot::Regular,
            subject,
            draft,
            mail,
        )
        .await
    }

    pub async fn enqueue_from_slot(
        &self,
        account: &str,
        draft_account: &str,
        slot: DraftSlot,
        subject: String,
        draft: String,
        mail: PreparedMail,
    ) -> Result<i64> {
        let account = account.to_owned();
        let draft_account = draft_account.to_owned();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (items, bytes): (i64, i64) = tx.query_row(
                "SELECT count(*),coalesce(sum(length(mime)),0) FROM outbox WHERE account_id=?1 AND mime IS NOT NULL",
                [&account], |row| Ok((row.get(0)?,row.get(1)?)),
            )?;
            let incoming = i64::try_from(mail.mime.len()).map_err(|_| StorageError::OutboxFull)?;
            if items >= 100 || bytes.saturating_add(incoming) > 128 * 1024 * 1024 {
                return Err(StorageError::OutboxFull);
            }
            let id = tx.query_row(
                "INSERT INTO outbox(account_id,subject,message_id,reverse_path,recipients,mime,state)
                 VALUES (?1,?2,?3,?4,?5,?6,'pending') RETURNING id",
                params![account,subject,mail.message_id,mail.reverse_path,mail.recipients.join("\n"),mail.mime],
                |row| row.get(0),
            )?;
            tx.execute("INSERT INTO drafts(account_id,slot,payload) VALUES (?1,?2,?3)",params![account,id,draft])?;
            tx.execute("DELETE FROM drafts WHERE account_id=?1 AND slot=?2", params![draft_account,slot.value()])?;
            tx.commit()?;
            Ok(id)
        }).await
    }

    pub async fn outbox(&self, account: String) -> Result<Vec<OutboxItem>> {
        self.call(move |db| {
            let mut statement = db.prepare(
                "SELECT id,subject,state,error FROM outbox WHERE account_id=?1
                 ORDER BY state='done',id DESC LIMIT 100",
            )?;
            let rows = statement.query_map([account], |row| {
                Ok(OutboxItem {
                    id: row.get(0)?,
                    subject: row.get(1)?,
                    state: OutboxState::read(row, 2)?,
                    error: row.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Read-only hint for the scheduler. Include expired leases so interrupted
    /// SMTP sends and Sent copies still go through recovery in claim_delivery.
    pub async fn due_delivery_accounts(
        &self,
        now: i64,
    ) -> Result<std::collections::HashSet<String>> {
        self.call(move |db| {
            let mut statement = db.prepare(
                "SELECT id FROM accounts WHERE EXISTS (
                     SELECT 1 FROM outbox WHERE account_id=accounts.id
                     AND state IN ('pending','retry','sent_copy','sending','copying') AND due<=?1
                 )",
            )?;
            let rows = statement.query_map([now], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn claim_delivery(&self, account: String, now: i64) -> Result<Option<Delivery>> {
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE outbox SET state=CASE state WHEN 'sending' THEN 'attention' ELSE 'sent_copy' END,
                 error=CASE state WHEN 'sending' THEN '上次 SMTP 投递中断，需确认是否已送达' ELSE '' END
                 WHERE account_id=?1 AND state IN ('sending','copying') AND due<=?2",
                params![account,now],
            )?;
            let delivery = tx.query_row(
                "SELECT id,state,message_id,reverse_path,recipients,mime,attempts FROM outbox
                 WHERE account_id=?1 AND state IN ('pending','retry','sent_copy') AND due<=?2
                 ORDER BY id LIMIT 1",
                params![account,now],
                |row| {
                    let stage = if OutboxState::read(row, 1)? == OutboxState::SentCopy {
                        DeliveryStage::SentCopy
                    } else {
                        DeliveryStage::Smtp
                    };
                    let recipients: String = row.get(4)?;
                    Ok(Delivery {
                        id: row.get(0)?,
                        stage,
                        mail: PreparedMail {
                            message_id: row.get(2)?,
                            reverse_path: row.get(3)?,
                            recipients: recipients.lines().map(str::to_owned).collect(),
                            mime: row.get(5)?,
                        },
                        attempts: row.get(6)?,
                    })
                },
            ).optional()?;
            if let Some(delivery) = &delivery {
                tx.execute("UPDATE outbox SET state=?2,due=?3 WHERE id=?1",
                    params![delivery.id,delivery.stage.active(),now.saturating_add(LEASE_SECONDS)])?;
            }
            tx.commit()?;
            Ok(delivery)
        }).await
    }

    /// Record SMTP acceptance before attempting IMAP. Once accepted, later
    /// retries can only work on the Sent copy.
    pub async fn delivery_accepted(&self, account: &str, id: i64, keep_copy: bool) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let account: String = tx
                .query_row(
                    "SELECT account_id FROM outbox WHERE id=?1 AND account_id=?2 AND state='sending'",
                    params![id,account],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(StorageError::Stale)?;
            tx.execute(
                "DELETE FROM drafts WHERE account_id=?1 AND slot=?2",
                params![account, id],
            )?;
            if keep_copy {
                tx.execute(
                    "UPDATE outbox SET state='sent_copy',due=0,attempts=0,error='' WHERE id=?1",
                    [id],
                )?;
            } else {
                finish(&tx, &account, id, "sending")?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn delivery_copied(&self, account: &str, id: i64) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            finish(&tx, &account, id, "copying")?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn delivery_failed(
        &self,
        account: &str,
        id: i64,
        stage: DeliveryStage,
        retry_at: Option<i64>,
        error: String,
    ) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db| {
            let next = match (stage, retry_at) {
                (DeliveryStage::Smtp, Some(_)) => "retry",
                (DeliveryStage::Smtp, None) => "attention",
                (DeliveryStage::SentCopy, Some(_)) => "sent_copy",
                (DeliveryStage::SentCopy, None) => "copy_attention",
            };
            let updated = db.execute(
                "UPDATE outbox SET state=?3,due=?4,error=?5,attempts=attempts+1 WHERE id=?1 AND state=?2 AND account_id=?6",
                params![id,stage.active(),next,retry_at.unwrap_or_default(),error,account],
            )?;
            if updated != 1 {
                return Err(StorageError::Stale);
            }
            Ok(())
        }).await
    }

    pub async fn retry_delivery(&self, account: String, id: i64, confirm: bool) -> Result<()> {
        self.call(move |db| {
            let updated = db.execute(
                "UPDATE outbox SET state=CASE state WHEN 'attention' THEN 'retry'
                 WHEN 'copy_attention' THEN 'sent_copy' ELSE state END,due=0
                 WHERE account_id=?1 AND id=?2 AND (state IN ('retry','sent_copy','copy_attention')
                 OR (?3 AND state='attention'))",
                params![account, id, confirm],
            )?;
            if updated != 1 {
                return Err(StorageError::Stale);
            }
            Ok(())
        })
        .await
    }
}

fn finish(db: &rusqlite::Connection, account: &str, id: i64, expected: &str) -> Result<()> {
    let updated = db.execute(
        "UPDATE outbox SET state='done',mime=NULL,reverse_path=NULL,recipients='',error='',due=0
         WHERE id=?1 AND state=?2 AND account_id=?3",
        params![id, expected, account],
    )?;
    if updated != 1 {
        return Err(StorageError::Stale);
    }
    db.execute(
        "DELETE FROM outbox WHERE account_id=?1
         AND state='done' AND id NOT IN (SELECT id FROM outbox WHERE state='done'
         AND account_id=?1 ORDER BY id DESC LIMIT 20)",
        [account],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sending_from_another_account_moves_only_the_composed_draft() {
        let db = Storage::open(":memory:").await.unwrap();
        for account in ["recipient", "sender"] {
            db.save_account(account, "account@example.test", account)
                .await
                .unwrap();
            db.save_draft(account.into(), Some(account.into()))
                .await
                .unwrap();
        }
        assert!(db.due_delivery_accounts(0).await.unwrap().is_empty());
        let prepared = PreparedMail {
            message_id: "<fixture@example.test>".into(),
            reverse_path: Some("sender@example.test".into()),
            recipients: vec!["to@example.test".into()],
            mime: b"Subject: Cross-account\r\n\r\nFixture\r\n".to_vec(),
        };
        let id = db
            .enqueue_from_draft(
                "sender",
                "recipient",
                "Cross-account".into(),
                "queued reply".into(),
                prepared,
            )
            .await
            .unwrap();
        assert_eq!(
            db.due_delivery_accounts(0).await.unwrap(),
            ["sender".to_owned()].into()
        );
        assert!(db.draft("recipient".into()).await.unwrap().is_none());
        assert_eq!(
            db.draft("sender".into()).await.unwrap().as_deref(),
            Some("sender")
        );
        assert!(
            db.claim_delivery("recipient".into(), 0)
                .await
                .unwrap()
                .is_none()
        );
        let delivery = db
            .claim_delivery("sender".into(), 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivery.id, id);
        assert_eq!(
            delivery.mail.reverse_path.as_deref(),
            Some("sender@example.test")
        );
    }

    #[test]
    fn draft_lifecycle_and_durable_delivery_retry() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("queue.sqlite");
            let db = Storage::open(&path).await.unwrap();
            let account = || "account".to_owned();
            db.save_account("account", "me@example.test", "Me")
                .await
                .unwrap();
            db.save_draft(account(), Some("old draft".into()))
                .await
                .unwrap();
            assert_eq!(
                db.draft(account()).await.unwrap().as_deref(),
                Some("old draft")
            );
            let mail = PreparedMail {
                message_id: "<fixture@example.test>".into(),
                reverse_path: Some("me@example.test".into()),
                recipients: vec!["you@example.test".into()],
                mime: b"Message-ID: <fixture@example.test>\r\n\r\nFixture\r\n".to_vec(),
            };
            let id = db
                .enqueue_mail(account(), "Fixture".into(), "queued draft".into(), mail)
                .await
                .unwrap();
            assert!(db.draft(account()).await.unwrap().is_none());
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::Pending
            );
            db.save_draft(account(), Some("new draft".into()))
                .await
                .unwrap();
            let first = db.claim_delivery(account(), 10).await.unwrap().unwrap();
            assert_eq!((first.id, first.stage), (id, DeliveryStage::Smtp));
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::Sending
            );
            assert!(db.claim_delivery(account(), 11).await.unwrap().is_none());
            db.delivery_failed(
                "account",
                id,
                DeliveryStage::Smtp,
                Some(20),
                "offline".into(),
            )
            .await
            .unwrap();
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::Retry
            );

            let db = Storage::open(&path).await.unwrap();
            assert!(db.claim_delivery(account(), 19).await.unwrap().is_none());
            assert!(db.due_delivery_accounts(19).await.unwrap().is_empty());
            assert!(
                db.due_delivery_accounts(20)
                    .await
                    .unwrap()
                    .contains("account")
            );
            let next = db.claim_delivery(account(), 20).await.unwrap().unwrap();
            assert!(
                db.due_delivery_accounts(20 + LEASE_SECONDS - 1)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                db.due_delivery_accounts(20 + LEASE_SECONDS)
                    .await
                    .unwrap()
                    .contains("account")
            );
            assert_eq!(next.mail.mime, first.mail.mime);
            assert_eq!(next.mail.message_id, first.mail.message_id);
            assert!(
                db.claim_delivery(account(), 20 + LEASE_SECONDS)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::Attention
            );
            assert!(matches!(
                db.retry_delivery(account(), id, false).await,
                Err(StorageError::Stale)
            ));
            assert!(db.due_delivery_accounts(400).await.unwrap().is_empty());
            db.retry_delivery(account(), id, true).await.unwrap();
            assert_eq!(
                db.claim_delivery(account(), 400)
                    .await
                    .unwrap()
                    .unwrap()
                    .stage,
                DeliveryStage::Smtp
            );
            assert!(matches!(
                db.delivery_accepted("other", id, true).await,
                Err(StorageError::Stale)
            ));
            assert!(matches!(
                db.delivery_failed("other", id, DeliveryStage::Smtp, None, String::new())
                    .await,
                Err(StorageError::Stale)
            ));
            db.delivery_accepted("account", id, true).await.unwrap();
            assert!(
                db.due_delivery_accounts(400)
                    .await
                    .unwrap()
                    .contains("account")
            );
            assert_eq!(
                db.draft(account()).await.unwrap().as_deref(),
                Some("new draft")
            );

            assert_eq!(
                db.claim_delivery(account(), 400)
                    .await
                    .unwrap()
                    .unwrap()
                    .stage,
                DeliveryStage::SentCopy
            );
            db.delivery_failed(
                "account",
                id,
                DeliveryStage::SentCopy,
                None,
                "folder unavailable".into(),
            )
            .await
            .unwrap();
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::CopyAttention
            );
            db.retry_delivery(account(), id, false).await.unwrap();
            assert_eq!(
                db.claim_delivery(account(), 401)
                    .await
                    .unwrap()
                    .unwrap()
                    .stage,
                DeliveryStage::SentCopy
            );
            assert!(
                db.due_delivery_accounts(401 + LEASE_SECONDS)
                    .await
                    .unwrap()
                    .contains("account")
            );
            db.delivery_copied("account", id).await.unwrap();
            assert!(db.due_delivery_accounts(999).await.unwrap().is_empty());
            assert_eq!(
                db.outbox(account()).await.unwrap()[0].state,
                OutboxState::Done
            );
            assert!(db.claim_delivery(account(), 999).await.unwrap().is_none());
            db.save_draft(account(), None).await.unwrap();
            assert!(db.draft(account()).await.unwrap().is_none());
        });
    }
}
