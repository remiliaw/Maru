use super::*;
use mail_core::storage::{Delivery, DeliveryStage, OutboxState};

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |value| {
            i64::try_from(value.as_secs()).unwrap_or(i64::MAX)
        })
}

impl Backend {
    pub(super) async fn discard_draft(&mut self) {
        let Some(active) = &mut self.composer else {
            return;
        };
        if let Err(error) = self
            .db
            .save_draft_in(active.owner.clone(), active.slot, None)
            .await
        {
            self.status(format!("无法丢弃草稿：{error}"));
            return;
        }
        active.draft = Draft::default();
        active.draft_dirty = false;
        self.show_draft_attachments();
        post(&self.ui, |window| window.set_modal(0));
    }

    pub(super) async fn save_tray_preference(&self, enabled: bool) {
        let value = enabled.then(|| "1".into());
        match self
            .db
            .set_desktop_value(DesktopKey::KeepInTray, value)
            .await
        {
            Ok(()) => post(&self.ui, move |window| window.set_keep_in_tray(enabled)),
            Err(error) => self.status(format!("无法保存托盘设置：{error}")),
        }
    }

    pub(super) async fn update_outbox(&self) {
        let Some(active) = &self.active else { return };
        let items = match self.db.outbox(active.config.id.clone()).await {
            Ok(items) => items,
            Err(error) => {
                self.status(format!("无法读取发件箱：{error}"));
                return;
            }
        };
        let rows = items
            .into_iter()
            .map(|item| {
                use OutboxState::*;
                let label = match item.state {
                    Pending => "待发送",
                    Sending => "发送中",
                    Retry => "等待重试",
                    Attention => "需要确认",
                    SentCopy => "已发送 · 等待留底",
                    Copying => "已发送 · 正在留底",
                    CopyAttention => "已发送 · 留底需处理",
                    Done => "已完成",
                };
                let status = if item.error.is_empty() {
                    label.into()
                } else {
                    format!("{label} · {}", item.error)
                };
                OutboxRow {
                    id: item.id.to_string().into(),
                    subject: if item.subject.is_empty() {
                        "（无主题）".into()
                    } else {
                        item.subject.into()
                    },
                    status: status.into(),
                    retryable: matches!(item.state, Retry | Attention | SentCopy | CopyAttention),
                    confirm: item.state == Attention,
                    copy_only: matches!(item.state, SentCopy | CopyAttention),
                }
            })
            .collect();
        post(&self.ui, move |window| window.set_outbox_rows(model(rows)));
    }

    pub(super) async fn retry_delivery(&mut self, id: i64, confirm: bool) {
        let Some(active) = &self.active else { return };
        if let Err(error) = self
            .db
            .retry_delivery(active.config.id.clone(), id, confirm)
            .await
        {
            self.status(format!("无法重试发件任务：{error}"));
            return;
        }
        self.next_delivery = tokio::time::Instant::now();
        self.start_delivery().await;
    }

    pub(super) async fn start_delivery(&mut self) {
        if self.sending
            || self.profiles.is_empty()
            || tokio::time::Instant::now() < self.next_delivery
        {
            return;
        }
        self.next_delivery = tokio::time::Instant::now() + Duration::from_secs(5);
        let now = now_seconds();
        let due = match self.db.due_delivery_accounts(now).await {
            Ok(due) if due.is_empty() => return,
            Ok(due) => due,
            Err(error) => {
                self.status(format!("无法检查发件箱：{error}"));
                return;
            }
        };
        for _ in 0..self.profiles.len() {
            self.delivery_cursor %= self.profiles.len();
            let (config, _) = &self.profiles[self.delivery_cursor];
            self.delivery_cursor += 1;
            if !due.contains(&config.id)
                || self.reauthorize.contains(&config.id)
                || self.login.as_ref().is_some_and(|(id, _)| id == &config.id)
            {
                continue;
            }
            let (Some(imap), Some(auth)) = (self.imap_for(&config.id), self.auth_for(&config.id))
            else {
                continue;
            };
            let delivery = match self.db.claim_delivery(config.id.clone(), now).await {
                Ok(Some(delivery)) => delivery,
                Ok(None) => continue,
                Err(error) => {
                    self.status(format!("无法启动发件任务：{error}"));
                    continue;
                }
            };
            let db = self.db.clone();
            let store = self.accounts.credentials();
            let config = config.clone();
            self.sending = true;
            self.tasks.spawn(async move {
                Completion::Sent(deliver(db, config, imap, auth, store, delivery).await)
            });
            self.update_outbox().await;
            break;
        }
    }
}

async fn deliver(
    db: Storage,
    config: AccountConfig,
    imap: ImapClient,
    auth: AuthMethod,
    store: Arc<dyn CredentialStore>,
    task: Delivery,
) -> Result<&'static str> {
    let copy = !config.disable_sent_copy && !config.smtp_auto_saves_sent;
    let result = match task.stage {
        DeliveryStage::Smtp => {
            send_prepared(
                &config.smtp,
                &config.id,
                store,
                auth,
                &task.mail,
                files::TRANSFER_DEADLINE,
            )
            .await
        }
        DeliveryStage::SentCopy if copy => {
            imap.save_sent_copy(task.mail.message_id, task.mail.mime)
                .await
        }
        DeliveryStage::SentCopy => Ok(()),
    };
    match result {
        Ok(()) => match task.stage {
            DeliveryStage::Smtp => {
                db.delivery_accepted(&config.id, task.id, copy).await?;
                Ok(if copy {
                    "邮件已发送，正在安排留底"
                } else {
                    "邮件已发送"
                })
            }
            DeliveryStage::SentCopy => {
                db.delivery_copied(&config.id, task.id).await?;
                Ok("发件任务已完成")
            }
        },
        Err(error) => {
            let retry = matches!(
                error,
                ServiceError::Timeout
                    | ServiceError::Network(_)
                    | ServiceError::WorkerUnavailable
                    | ServiceError::SmtpRejected(400..=499)
            );
            let retry_at =
                retry.then(|| now_seconds().saturating_add(5_i64 << task.attempts.min(6)));
            db.delivery_failed(&config.id, task.id, task.stage, retry_at, error.to_string())
                .await?;
            Ok(match task.stage {
                DeliveryStage::Smtp if retry => "发件失败，已安排重试",
                DeliveryStage::Smtp => "请在发件箱处理投递失败",
                DeliveryStage::SentCopy if retry => "邮件已发送，留底将在网络恢复后重试",
                DeliveryStage::SentCopy => "邮件已发送，留底需要处理",
            })
        }
    }
}
