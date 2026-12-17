use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::{Result, Storage, StorageError, crypto};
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
        self.call_ctx(move |ctx| {
            let aad = crypto::draft_aad(&account, slot.value());
            ctx.db
                .query_row(
                    "SELECT payload FROM drafts WHERE account_id=?1 AND slot=?2",
                    params![account, slot.value()],
                    |row| Ok(ctx.cipher.read_str(row, 0, &aad)),
                )
                .optional()?
                .transpose()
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
        self.call_ctx(move |ctx| {
            if let Some(payload) = payload {
                let encrypted = ctx
                    .cipher
                    .encrypt_str(&crypto::draft_aad(&account, slot.value()), &payload)?;
                ctx.db.execute(
                    "INSERT INTO drafts(account_id,slot,payload) VALUES (?1,?2,?3)
                     ON CONFLICT(account_id,slot) DO UPDATE SET payload=excluded.payload",
                    params![account, slot.value(), encrypted],
                )?;
            } else {
                ctx.db.execute(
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
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (items, bytes): (i64, i64) = tx.query_row(
                "SELECT count(*),coalesce(sum(length(mime)),0) FROM outbox WHERE account_id=?1 AND mime IS NOT NULL",
                [&account],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let incoming = i64::try_from(mail.mime.len()).map_err(|_| StorageError::OutboxFull)?;
            if items >= 100 || bytes.saturating_add(incoming) > 128 * 1024 * 1024 {
                return Err(StorageError::OutboxFull);
            }
            let mid_key = ctx.cipher.blind_index("outbox_mid", &mail.message_id);
            let subject_enc = ctx
                .cipher
                .encrypt_str(&crypto::outbox_aad("subject", &account, &mid_key), &subject)?;
            let message_id_enc = ctx.cipher.encrypt_str(
                &crypto::outbox_aad("message_id", &account, &mid_key),
                &mail.message_id,
            )?;
            let reverse_enc = ctx.cipher.encrypt_opt_str(
                &crypto::outbox_aad("reverse_path", &account, &mid_key),
                mail.reverse_path.as_deref(),
            )?;
            let recipients_joined = mail.recipients.join("\n");
            let recipients_enc = ctx.cipher.encrypt_str(
                &crypto::outbox_aad("recipients", &account, &mid_key),
                &recipients_joined,
            )?;
            let mime_enc = ctx
                .cipher
                .encrypt_bytes(&crypto::outbox_aad("mime", &account, &mid_key), &mail.mime)?;
            let error_enc = ctx
                .cipher
                .encrypt_str(&crypto::outbox_aad("error", &account, &mid_key), "")?;

            let id = tx.query_row(
                "INSERT INTO outbox(account_id,subject,message_id,reverse_path,recipients,mime,state,error,message_id_enc)
                 VALUES (?1,?2,?3,?4,?5,?6,'pending',?7,?8) RETURNING id",
                params![
                    account,
                    subject_enc,
                    mid_key,
                    reverse_enc,
                    recipients_enc,
                    mime_enc,
                    error_enc,
                    message_id_enc
                ],
                |row| row.get(0),
            )?;
            super::record_known_contacts(&tx, &ctx.cipher, &account, &mail.recipients)?;
            let draft_enc = ctx
                .cipher
                .encrypt_str(&crypto::draft_aad(&account, id), &draft)?;
            tx.execute(
                "INSERT INTO drafts(account_id,slot,payload) VALUES (?1,?2,?3)",
                params![account, id, draft_enc],
            )?;
            tx.execute(
                "DELETE FROM drafts WHERE account_id=?1 AND slot=?2",
                params![draft_account, slot.value()],
            )?;
            tx.commit()?;
            Ok(id)
        })
        .await
    }

    pub async fn outbox(&self, account: String) -> Result<Vec<OutboxItem>> {
        self.call_ctx(move |ctx| {
            let mut statement = ctx.db.prepare(
                "SELECT id,message_id,subject,state,error FROM outbox WHERE account_id=?1
                 ORDER BY state='done',id DESC LIMIT 100",
            )?;
            let mut rows = statement.query([&account])?;
            let mut items = Vec::new();
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let mid_key: String = row.get(1)?;
                let subject = ctx.cipher.read_str(
                    row,
                    2,
                    &crypto::outbox_aad("subject", &account, &mid_key),
                )?;
                let state = OutboxState::read(row, 3)?;
                let error = ctx.cipher.read_str(
                    row,
                    4,
                    &crypto::outbox_aad("error", &account, &mid_key),
                )?;
                items.push(OutboxItem {
                    id,
                    subject,
                    state,
                    error,
                });
            }
            Ok(items)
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
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let expired = {
                let mut stmt = tx.prepare(
                    "SELECT id,message_id,state FROM outbox
                     WHERE account_id=?1 AND state IN ('sending','copying') AND due<=?2",
                )?;
                stmt.query_map(params![account, now], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        OutboxState::read(r, 2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            for (id, mid_key, state) in expired {
                let (next_state, err_text) = if state == OutboxState::Sending {
                    ("attention", "上次 SMTP 投递中断，需确认是否已送达")
                } else {
                    ("sent_copy", "")
                };
                let err_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::outbox_aad("error", &account, &mid_key), err_text)?;
                tx.execute(
                    "UPDATE outbox SET state=?2,error=?3 WHERE id=?1",
                    params![id, next_state, err_enc],
                )?;
            }
            let delivery = {
                let mut stmt = tx.prepare(
                    "SELECT id,state,message_id,message_id_enc,reverse_path,recipients,mime,attempts FROM outbox
                     WHERE account_id=?1 AND state IN ('pending','retry','sent_copy') AND due<=?2
                     ORDER BY id LIMIT 1",
                )?;
                let mut rows = stmt.query(params![account, now])?;
                if let Some(row) = rows.next()? {
                    let stage = if OutboxState::read(row, 1)? == OutboxState::SentCopy {
                        DeliveryStage::SentCopy
                    } else {
                        DeliveryStage::Smtp
                    };
                    let mid_key: String = row.get(2)?;
                    let message_id = ctx.cipher.read_str(
                        row,
                        3,
                        &crypto::outbox_aad("message_id", &account, &mid_key),
                    )?;
                    let reverse_path = ctx.cipher.read_opt_str(
                        row,
                        4,
                        &crypto::outbox_aad("reverse_path", &account, &mid_key),
                    )?;
                    let recipients_raw = ctx.cipher.read_str(
                        row,
                        5,
                        &crypto::outbox_aad("recipients", &account, &mid_key),
                    )?;
                    let mime = ctx.cipher.read_bytes(
                        row,
                        6,
                        &crypto::outbox_aad("mime", &account, &mid_key),
                    )?;
                    Some(Delivery {
                        id: row.get(0)?,
                        stage,
                        mail: PreparedMail {
                            message_id,
                            reverse_path,
                            recipients: recipients_raw.lines().map(str::to_owned).collect(),
                            mime,
                        },
                        attempts: row.get(7)?,
                    })
                } else {
                    None
                }
            };
            if let Some(delivery) = &delivery {
                tx.execute(
                    "UPDATE outbox SET state=?2,due=?3 WHERE id=?1",
                    params![
                        delivery.id,
                        delivery.stage.active(),
                        now.saturating_add(LEASE_SECONDS)
                    ],
                )?;
            }
            tx.commit()?;
            Ok(delivery)
        })
        .await
    }

    /// Record SMTP acceptance before attempting IMAP. Once accepted, later
    /// retries can only work on the Sent copy.
    pub async fn delivery_accepted(&self, account: &str, id: i64, keep_copy: bool) -> Result<()> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mid_key: String = tx
                .query_row(
                    "SELECT message_id FROM outbox WHERE id=?1 AND account_id=?2 AND state='sending'",
                    params![id, account],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(StorageError::Stale)?;
            tx.execute(
                "DELETE FROM drafts WHERE account_id=?1 AND slot=?2",
                params![account, id],
            )?;
            if keep_copy {
                let err_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::outbox_aad("error", &account, &mid_key), "")?;
                tx.execute(
                    "UPDATE outbox SET state='sent_copy',due=0,attempts=0,error=?2 WHERE id=?1",
                    params![id, err_enc],
                )?;
            } else {
                finish(&tx, &ctx.cipher, &account, id, "sending")?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn delivery_copied(&self, account: &str, id: i64) -> Result<()> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            finish(&tx, &ctx.cipher, &account, id, "copying")?;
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
        self.call_ctx(move |ctx| {
            let next = match (stage, retry_at) {
                (DeliveryStage::Smtp, Some(_)) => "retry",
                (DeliveryStage::Smtp, None) => "attention",
                (DeliveryStage::SentCopy, Some(_)) => "sent_copy",
                (DeliveryStage::SentCopy, None) => "copy_attention",
            };
            let Some(mid_key) = ctx
                .db
                .query_row(
                    "SELECT message_id FROM outbox WHERE id=?1 AND state=?2 AND account_id=?3",
                    params![id, stage.active(), account],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            else {
                return Err(StorageError::Stale);
            };
            let err_enc = ctx
                .cipher
                .encrypt_str(&crypto::outbox_aad("error", &account, &mid_key), &error)?;
            let updated = ctx.db.execute(
                "UPDATE outbox SET state=?3,due=?4,error=?5,attempts=attempts+1 WHERE id=?1 AND state=?2 AND account_id=?6",
                params![id, stage.active(), next, retry_at.unwrap_or_default(), err_enc, account],
            )?;
            if updated != 1 {
                return Err(StorageError::Stale);
            }
            Ok(())
        })
        .await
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

fn finish(
    db: &rusqlite::Connection,
    cipher: &super::crypto::StorageCipher,
    account: &str,
    id: i64,
    expected: &str,
) -> Result<()> {
    let Some(mid_key) = db
        .query_row(
            "SELECT message_id FROM outbox WHERE id=?1 AND state=?2 AND account_id=?3",
            params![id, expected, account],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    else {
        return Err(StorageError::Stale);
    };
    let empty_recipients = cipher.encrypt_str(
        &super::crypto::outbox_aad("recipients", account, &mid_key),
        "",
    )?;
    let empty_error =
        cipher.encrypt_str(&super::crypto::outbox_aad("error", account, &mid_key), "")?;
    let updated = db.execute(
        "UPDATE outbox SET state='done',mime=NULL,reverse_path=NULL,message_id_enc=NULL,recipients=?4,error=?5,due=0
         WHERE id=?1 AND state=?2 AND account_id=?3",
        params![id, expected, account, empty_recipients, empty_error],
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
