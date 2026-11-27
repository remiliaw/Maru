use std::{
    env,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use chrono::DateTime;
use mail_core::{
    AccountConfig, Folder, ServiceError,
    credentials::{AuthMethod, KeyringCredentialStore, Secret},
    imap_client::{FolderKind, ImapClient},
    parser::{HtmlExports, ParsedAttachment, ParsedMail},
    smtp_client::{OutgoingAttachment, PlainTextMail, attachment_total, send_with_attachments},
    storage::{CachedHeader, Storage},
    sync::{SyncEngine, SyncError},
};
use serde::{Deserialize, Serialize};
use slint::{ModelRc, VecModel};
use tokio::{sync::mpsc, task::JoinSet};

use crate::{
    AccountForm, AppWindow, AttachmentRow, DraftForm, FolderRow, MailRow, Reading, account, files,
    poll::PollSchedule,
};

pub enum BackendCommand {
    Folder(String),
    Filter(String, bool),
    Page(i32),
    Open(i64),
    Sync,
    Compose,
    Reply(i64),
    Seen(i64, bool),
    Delete(i64),
    Browser(i64),
    Verify(AccountForm, Secret),
    Save(AccountForm, Secret),
    Draft(DraftForm),
    Send(DraftForm),
    AddAttachments,
    RemoveAttachment(usize),
    SaveAttachment(i64, u32),
}

enum Completion {
    Verified(Box<Result<account::VerifiedAccount>>),
    Synced {
        folder: String,
        result: Result<Option<String>>,
    },
    Opened {
        id: i64,
        result: Box<Result<ParsedMail>>,
    },
    Mutated {
        id: i64,
        seen: Option<bool>,
        result: Result<()>,
    },
    Sent(Result<(), ServiceError>),
    Browser(Result<()>),
    Picked(Result<Vec<OutgoingAttachment>>),
    Downloaded(Result<Option<PathBuf>>),
}

const PAGE: u32 = 80;
const DRAFT_PREFIX: &str = "draft:";

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Draft {
    to: String,
    cc: String,
    subject: String,
    body: String,
    reply_id: String,
    #[serde(default)]
    delivery_pending: bool,
    #[serde(default)]
    attachments: Vec<OutgoingAttachment>,
}

impl From<DraftForm> for Draft {
    fn from(value: DraftForm) -> Self {
        Self {
            to: value.to.into(),
            cc: value.cc.into(),
            subject: value.subject.into(),
            body: value.body.into(),
            reply_id: value.reply_id.into(),
            delivery_pending: false,
            attachments: Vec::new(),
        }
    }
}

impl From<&Draft> for DraftForm {
    fn from(value: &Draft) -> Self {
        Self {
            to: value.to.as_str().into(),
            cc: value.cc.as_str().into(),
            subject: value.subject.as_str().into(),
            body: value.body.as_str().into(),
            reply_id: value.reply_id.as_str().into(),
        }
    }
}

struct ActiveAccount {
    config: AccountConfig,
    imap: ImapClient,
    engine: SyncEngine,
    trash: Option<String>,
    draft: Draft,
    draft_dirty: bool,
}

/// The reading pane owns its text. The worker keeps only what its actions need.
struct OpenedActions {
    has_rich_html: bool,
    attachments: Vec<ParsedAttachment>,
    sender_address: Option<String>,
    reply_address: Option<String>,
    subject: Option<String>,
    message_id: Option<String>,
}

struct Backend {
    ui: slint::Weak<AppWindow>,
    db: Storage,
    tasks: JoinSet<Completion>,
    active: Option<ActiveAccount>,
    verified: Option<account::VerifiedAccount>,
    folders: Vec<Folder>,
    folder: String,
    query: String,
    unread: bool,
    offset: u32,
    headers: Vec<CachedHeader>,
    selection: Option<i64>,
    opened: Option<OpenedActions>,
    open_task: Option<tokio::task::AbortHandle>,
    syncing: bool,
    mutating: bool,
    sending: bool,
    exports: Arc<Mutex<HtmlExports>>,
    exporting: bool,
    file_busy: bool,
    poll: PollSchedule,
    discover_on_poll: bool,
}

pub async fn run(ui: slint::Weak<AppWindow>, mut commands: mpsc::Receiver<BackendCommand>) {
    post(&ui, |window| window.set_account_form(account::form(None)));
    let result = async {
        let dir = data_directory()?;
        std::fs::create_dir_all(&dir).context("无法创建邮箱数据目录")?;
        Storage::open(dir.join("mail.sqlite"))
            .await
            .context("无法打开本地邮箱")
    }
    .await;
    let db = match result {
        Ok(db) => db,
        Err(error) => {
            post(&ui, move |window| {
                window.set_status(format!("{error:#}").into())
            });
            return;
        }
    };
    let mut backend = Backend {
        ui,
        db,
        tasks: JoinSet::new(),
        active: None,
        verified: None,
        folders: vec![],
        folder: String::new(),
        query: String::new(),
        unread: false,
        offset: 0,
        headers: vec![],
        selection: None,
        opened: None,
        open_task: None,
        syncing: false,
        mutating: false,
        sending: false,
        exports: Arc::new(Mutex::default()),
        exporting: false,
        file_busy: false,
        poll: PollSchedule::from_environment(),
        discover_on_poll: true,
    };
    if let Err(error) = backend.restore().await {
        backend.status(format!("无法恢复账号：{error:#}"));
    }
    let mut timer = tokio::time::interval(Duration::from_millis(550));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => backend.handle(command).await,
                None => break,
            },
            finished = backend.tasks.join_next(), if !backend.tasks.is_empty() => {
                if let Some(Ok(finished)) = finished { backend.finish(finished).await; }
            },
            _ = timer.tick() => {
                if let Err(error) = backend.flush_draft().await { backend.status(format!("草稿保存失败：{error:#}")); }
                if backend.poll.is_due(tokio::time::Instant::now(), SystemTime::now()) {
                    backend.start_sync(backend.discover_on_poll);
                }
            }
        }
    }
    if let Err(error) = backend.flush_draft().await {
        tracing::warn!(%error, "draft flush failed on close");
    }
    backend.tasks.shutdown().await;
}

fn data_directory() -> Result<PathBuf> {
    if let Some(directory) = env::var_os("MARU_DATA_DIR").filter(|value| !value.is_empty()) {
        return Ok(directory.into());
    }
    if cfg!(target_os = "windows") {
        return Ok(
            PathBuf::from(env::var_os("LOCALAPPDATA").context("无法定位本地应用数据目录")?)
                .join("Maru"),
        );
    }
    let home = || {
        env::var_os("HOME")
            .map(PathBuf::from)
            .context("无法定位用户目录")
    };
    if cfg!(target_os = "macos") {
        return Ok(home()?.join("Library/Application Support/Maru"));
    }
    Ok(env::var_os("XDG_DATA_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map_or_else(|| home().map(|home| home.join(".local/share")), Ok)?
        .join("maru"))
}

fn post(ui: &slint::Weak<AppWindow>, update: impl FnOnce(AppWindow) + Send + 'static) {
    let _ = ui.upgrade_in_event_loop(update);
}

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

fn folder_id(account: &str, remote: &str) -> String {
    format!("{account}|{remote}")
}

fn folders_for(
    account: &str,
    remote: Vec<mail_core::imap_client::ImapFolder>,
) -> (Vec<Folder>, Option<String>) {
    let mut trash = None;
    let folders = remote
        .into_iter()
        .filter(|folder| folder.selectable)
        .map(|folder| {
            let remote_name = if folder.kind == FolderKind::Inbox {
                "INBOX".into()
            } else {
                folder.remote_name
            };
            if folder.kind == FolderKind::Trash {
                trash = Some(remote_name.clone());
            }
            let display_name = match folder.kind {
                FolderKind::Inbox => "收件箱".into(),
                FolderKind::Sent => "已发送".into(),
                FolderKind::Trash => "废纸篓".into(),
                FolderKind::Drafts => "草稿箱".into(),
                FolderKind::Archive => "归档".into(),
                FolderKind::Other => folder.display_name,
            };
            Folder {
                id: folder_id(account, &remote_name),
                account_id: account.into(),
                display_name,
                remote_name,
            }
        })
        .collect();
    (folders, trash)
}

fn display_date(date: i64, format: &str) -> String {
    if date == 0 {
        return String::new();
    }
    DateTime::from_timestamp(date, 0)
        .map_or_else(String::new, |date| date.format(format).to_string())
}

fn sender(header: &CachedHeader) -> &str {
    if !header.sender_name.is_empty() {
        &header.sender_name
    } else if !header.sender_address.is_empty() {
        &header.sender_address
    } else {
        "未知发件人"
    }
}

fn subject(header: &CachedHeader) -> &str {
    if header.subject.trim().is_empty() {
        "（无主题）"
    } else {
        &header.subject
    }
}

impl Backend {
    async fn handle(&mut self, command: BackendCommand) {
        match command {
            BackendCommand::Folder(folder)
                if self.folder != folder && self.folders.iter().any(|item| item.id == folder) =>
            {
                self.clear_open();
                self.folder = folder;
                self.offset = 0;
                self.refresh_or_status().await;
                self.start_sync(false);
            }
            BackendCommand::Folder(_) => {}
            BackendCommand::Filter(query, unread) => {
                self.query = query;
                self.unread = unread;
                self.offset = 0;
                self.refresh_or_status().await;
            }
            BackendCommand::Page(direction) => {
                self.offset = if direction < 0 {
                    self.offset.saturating_sub(PAGE)
                } else {
                    self.offset.saturating_add(PAGE)
                };
                self.refresh_or_status().await;
            }
            BackendCommand::Open(id) => self.open(id),
            BackendCommand::Sync => self.start_sync(true),
            BackendCommand::Compose => self.compose(),
            BackendCommand::Reply(id) if self.selection == Some(id) => self.reply(),
            BackendCommand::Reply(_) => {}
            BackendCommand::Seen(id, seen) => self.mutate(id, Some(seen)),
            BackendCommand::Delete(id) => self.mutate(id, None),
            BackendCommand::Browser(id) if self.selection == Some(id) && !self.exporting => {
                if self.opened.as_ref().is_some_and(|mail| mail.has_rich_html)
                    && let Some(active) = &self.active
                {
                    self.exporting = true;
                    let exports = self.exports.clone();
                    let engine = active.engine.clone();
                    self.tasks.spawn(async move {
                        let result = async {
                            let mail = engine.open_message(id).await?;
                            tokio::task::spawn_blocking(move || -> Result<()> {
                                let mut exports = exports
                                    .lock()
                                    .map_err(|_| anyhow::anyhow!("无法访问临时 HTML 文件"))?;
                                exports.open_in_browser(&mail, false)?;
                                Ok(())
                            })
                            .await?
                        }
                        .await;
                        Completion::Browser(result)
                    });
                }
            }
            BackendCommand::Browser(_) => {}
            BackendCommand::Verify(form, secret) => {
                self.verified = None;
                match account::parse(&form) {
                    Ok(config) => {
                        self.tasks.spawn(async move {
                            Completion::Verified(Box::new(account::verify(config, secret).await))
                        });
                    }
                    Err(error) => self.account_notice(false, format!("{error:#}")),
                }
            }
            BackendCommand::Save(form, secret) => {
                if let Err(error) = self.save_account(form, &secret).await {
                    self.account_notice(false, format!("{error:#}"));
                }
            }
            BackendCommand::Draft(form) => {
                if let Some(active) = &mut self.active {
                    let mut draft = Draft::from(form);
                    draft.delivery_pending = active.draft.delivery_pending;
                    draft.attachments = active.draft.attachments.clone();
                    active.draft_dirty |= draft != active.draft;
                    active.draft = draft;
                }
            }
            BackendCommand::Send(form) => {
                if let Err(error) = self.send(form).await {
                    post(&self.ui, move |window| {
                        window.set_sending(false);
                        window.set_send_notice(format!("{error:#}").into());
                    });
                }
            }
            BackendCommand::AddAttachments if !self.sending && !self.file_busy => {
                self.set_file_busy(true);
                self.tasks
                    .spawn(async { Completion::Picked(files::select_files().await) });
            }
            BackendCommand::RemoveAttachment(index) if !self.sending && !self.file_busy => {
                if let Some(active) = &mut self.active
                    && index < active.draft.attachments.len()
                {
                    active.draft.attachments.remove(index);
                    active.draft_dirty = true;
                    self.show_draft_attachments();
                }
            }
            BackendCommand::SaveAttachment(id, part)
                if !self.file_busy && self.selection == Some(id) =>
            {
                if let Some(active) = &self.active
                    && let Some(item) = self.opened.as_ref().and_then(|mail| {
                        mail.attachments
                            .iter()
                            .find(|item| item.content_index == part)
                    })
                {
                    let filename = item.filename.clone().unwrap_or_default();
                    let engine = active.engine.clone();
                    self.set_file_busy(true);
                    self.tasks.spawn(async move {
                        Completion::Downloaded(files::save_file(engine, id, part, filename).await)
                    });
                }
            }
            BackendCommand::AddAttachments
            | BackendCommand::RemoveAttachment(_)
            | BackendCommand::SaveAttachment(..) => {}
        }
    }

    async fn finish(&mut self, done: Completion) {
        match done {
            Completion::Verified(result) => match *result {
                Ok(verified) => {
                    self.verified = Some(verified);
                    self.account_notice(true, "IMAP 和 SMTP 连接均通过");
                }
                Err(error) => self.account_notice(false, format!("{error:#}")),
            },
            Completion::Synced { folder, result } => {
                self.syncing = false;
                let delay = self
                    .poll
                    .completed(tokio::time::Instant::now(), result.is_ok());
                post(&self.ui, |window| window.set_syncing(false));
                match result {
                    Ok(trash) => {
                        self.discover_on_poll = false;
                        if let Some(active) = &mut self.active {
                            active.trash = trash;
                        }
                        self.status("同步完成");
                    }
                    Err(error) => {
                        let offline = error.chain().any(|cause| {
                            let service = cause.downcast_ref::<ServiceError>().or_else(|| {
                                match cause.downcast_ref::<SyncError>() {
                                    Some(SyncError::Imap(error)) => Some(error),
                                    _ => None,
                                }
                            });
                            matches!(
                                service,
                                Some(
                                    ServiceError::Timeout
                                        | ServiceError::Network(_)
                                        | ServiceError::WorkerUnavailable
                                )
                            )
                        });
                        let prefix = if offline {
                            "离线 · 本地缓存可用"
                        } else {
                            "同步失败"
                        };
                        self.status(format!("{prefix}，{} 秒后重试\n{error:#}", delay.as_secs()));
                    }
                }
                self.refresh_or_status().await;
                if self.folder != folder && !self.discover_on_poll {
                    self.start_sync(false);
                }
            }
            Completion::Opened { id, result } if self.selection == Some(id) => {
                post(&self.ui, |window| window.set_loading(false));
                match *result {
                    Ok(mail) => {
                        let text = mail.readable_text;
                        let recipients = mail.recipients;
                        let rich = mail.has_rich_html;
                        let replyable =
                            mail.reply_address.is_some() || mail.sender_address.is_some();
                        let attachments = mail
                            .attachments
                            .iter()
                            .map(|item| AttachmentRow {
                                name: item.filename.as_deref().unwrap_or("未命名附件").into(),
                                id: item.content_index.to_string().into(),
                                detail: format!(
                                    "{}  ·  {}",
                                    item.mime_type,
                                    files::size_label(item.size_bytes)
                                )
                                .into(),
                            })
                            .collect();
                        self.opened = Some(OpenedActions {
                            has_rich_html: rich,
                            attachments: mail.attachments,
                            sender_address: mail.sender_address,
                            reply_address: mail.reply_address,
                            subject: mail.subject,
                            message_id: mail.message_id,
                        });
                        post(&self.ui, move |window| {
                            let mut reading = window.get_reading();
                            reading.text = text.into();
                            reading.recipients = recipients.into();
                            reading.rich = rich;
                            reading.replyable = replyable;
                            window.set_reading(reading);
                            window.set_attachments(model(attachments));
                        });
                        self.refresh_or_status().await;
                    }
                    Err(error) => post(&self.ui, move |window| {
                        window.set_read_error(format!("{error:#}").into())
                    }),
                }
            }
            Completion::Opened { .. } => {}
            Completion::Mutated { id, seen, result } => {
                self.mutating = false;
                post(&self.ui, |window| window.set_mutating(false));
                match result {
                    Ok(()) => {
                        if self.selection == Some(id) {
                            if let Some(seen) = seen {
                                post(&self.ui, move |window| window.set_unread(!seen));
                            } else {
                                self.clear_open();
                            }
                        }
                        if seen.is_none() {
                            self.status("已删除邮件");
                        }
                        self.refresh_or_status().await;
                        if seen.is_none() {
                            self.start_sync(false);
                        }
                    }
                    Err(error) => self.status(format!("邮件操作失败：{error:#}")),
                }
            }
            Completion::Sent(result) => {
                self.sending = false;
                let sent = result.is_ok();
                if let Some(active) = &mut self.active {
                    if sent {
                        active.draft = Draft::default();
                    } else {
                        active.draft.delivery_pending =
                            matches!(&result, Err(ServiceError::DeliveryUnknown));
                    }
                    active.draft_dirty = true;
                }
                let persisted = self.flush_draft().await;
                let notice = result
                    .err()
                    .map(|error| error.to_string())
                    .unwrap_or_default();
                post(&self.ui, move |window| {
                    window.set_sending(false);
                    window.set_send_notice(notice.into());
                    if sent {
                        window.set_modal(0);
                    }
                });
                if let Err(error) = persisted {
                    self.status(format!("更新草稿失败：{error:#}"));
                } else if sent {
                    self.status("邮件已发送");
                }
                self.show_draft_attachments();
            }
            Completion::Browser(result) => {
                self.exporting = false;
                if let Err(error) = result {
                    self.status(format!("无法打开原版：{error:#}"));
                }
            }
            Completion::Picked(result) => {
                self.set_file_busy(false);
                let result = result.and_then(|files| self.add_attachments(files));
                if let Err(error) = result {
                    post(&self.ui, move |window| {
                        window.set_send_notice(format!("{error:#}").into())
                    });
                } else {
                    self.show_draft_attachments();
                }
            }
            Completion::Downloaded(result) => {
                self.set_file_busy(false);
                match result {
                    Ok(Some(path)) => self.status(format!(
                        "附件已保存 · {}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    )),
                    Ok(None) => {}
                    Err(error) => self.status(format!("无法保存附件：{error:#}")),
                }
            }
        }
    }

    fn clear_open(&mut self) {
        if let Some(task) = self.open_task.take() {
            task.abort();
        }
        self.selection = None;
        self.opened = None;
        post(&self.ui, |window| {
            window.set_reading(Reading::default());
            window.set_attachments(model(Vec::new()));
            window.set_loading(false);
            window.set_read_error(Default::default());
        });
    }

    fn open(&mut self, id: i64) {
        let Some(active) = &self.active else { return };
        let Some(header) = self.headers.iter().find(|header| header.id == id) else {
            return;
        };
        let reading = Reading {
            id: id.to_string().into(),
            subject: subject(header).into(),
            sender: sender(header).into(),
            date: display_date(header.date, "%Y/%m/%d %H:%M UTC").into(),
            ..Reading::default()
        };
        let unread = !header.seen;
        let engine = active.engine.clone();
        self.clear_open();
        self.selection = Some(id);
        post(&self.ui, move |window| {
            window.set_reading(reading);
            window.set_unread(unread);
            window.set_loading(true);
        });
        self.open_task = Some(self.tasks.spawn(async move {
            Completion::Opened {
                id,
                result: Box::new(engine.open_message(id).await.map_err(Into::into)),
            }
        }));
    }

    fn start_sync(&mut self, discover: bool) {
        let Some(active) = &self.active else { return };
        if self.syncing || self.mutating {
            return;
        }
        let folder = self.folder.clone();
        let account = active.config.id.clone();
        let db = self.db.clone();
        let engine = active.engine.clone();
        let imap = active.imap.clone();
        let previous_trash = active.trash.clone();
        self.syncing = true;
        post(&self.ui, |window| {
            window.set_syncing(true);
            window.set_status("同步邮件…".into());
        });
        self.tasks.spawn(async move {
            let result = async {
                let trash = if discover {
                    let (items, trash) = folders_for(&account, imap.list_folders().await?);
                    for item in items {
                        db.save_folder(item).await?;
                    }
                    db.set_desktop_value(format!("trash:{account}"), trash.clone())
                        .await?;
                    trash
                } else {
                    previous_trash
                };
                engine.sync_folder(&folder).await?;
                let inbox = folder_id(&account, "INBOX");
                if inbox != folder {
                    engine.sync_folder(&inbox).await?;
                }
                Ok(trash)
            }
            .await;
            Completion::Synced { folder, result }
        });
    }

    fn mutate(&mut self, id: i64, seen: Option<bool>) {
        let Some(active) = &self.active else { return };
        if self.selection != Some(id) || self.mutating {
            return;
        }
        if self.syncing {
            self.status("同步中。完成后可修改邮件状态。");
            return;
        }
        self.mutating = true;
        post(&self.ui, |window| window.set_mutating(true));
        let engine = active.engine.clone();
        let trash = active.trash.clone();
        self.tasks.spawn(async move {
            let result = match seen {
                Some(seen) => engine.set_seen(id, seen).await,
                None => engine.delete_message(id, trash).await,
            }
            .map_err(Into::into);
            Completion::Mutated { id, seen, result }
        });
    }

    fn account_notice(&self, valid: bool, notice: impl Into<String>) {
        let notice = notice.into();
        post(&self.ui, move |window| {
            window.set_account_busy(false);
            window.set_account_valid(valid);
            window.set_account_notice(notice.into());
        });
    }

    async fn save_account(&mut self, form: AccountForm, supplied: &Secret) -> Result<()> {
        let parsed = account::parse(&form)?;
        let verified = self
            .verified
            .take()
            .filter(|tested| {
                tested.account == parsed && tested.supplied.expose() == supplied.expose()
            })
            .context("请先测试当前账号设置")?;
        self.flush_draft().await?;
        let config = account::save(&self.db, verified).await?;
        self.tasks.shutdown().await;
        self.syncing = false;
        self.mutating = false;
        self.exporting = false;
        self.set_file_busy(false);
        self.activate(config).await?;
        post(&self.ui, |window| {
            window.set_account_busy(false);
            window.set_account_valid(false);
            window.set_mutating(false);
            window.set_modal(0);
        });
        Ok(())
    }

    fn compose(&self) {
        let Some(active) = &self.active else { return };
        let form = DraftForm::from(&active.draft);
        let pending = active.draft.delivery_pending;
        self.show_draft_attachments();
        post(&self.ui, move |window| {
            window.set_draft(form);
            window.set_send_notice(if pending {
                "上一次投递结果未知。请确认是否已送达后再发送。".into()
            } else {
                Default::default()
            });
            window.set_modal(2);
        });
    }

    fn reply(&mut self) {
        let Some(mail) = &self.opened else { return };
        let Some(active) = &mut self.active else {
            return;
        };
        let Some(to) = mail.reply_address.as_ref().or(mail.sender_address.as_ref()) else {
            return;
        };
        let title = mail.subject.as_deref().unwrap_or_default();
        let subject = if title
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("re:"))
        {
            title.to_owned()
        } else {
            format!("Re: {title}")
        };
        let reply_id = mail
            .message_id
            .as_deref()
            .and_then(valid_reply_id)
            .unwrap_or_default();
        let draft = Draft {
            to: to.to_owned(),
            subject,
            reply_id,
            ..Draft::default()
        };
        if active.draft != Draft::default()
            && (draft.reply_id.is_empty() || active.draft.reply_id != draft.reply_id)
        {
            self.status("请先完成当前草稿，再回复其他邮件");
            return;
        }
        if active.draft == Draft::default() {
            active.draft = draft;
            active.draft_dirty = true;
        }
        self.compose();
    }

    async fn flush_draft(&mut self) -> Result<()> {
        if let Some(active) = &mut self.active
            && active.draft_dirty
        {
            let value = if active.draft == Draft::default() {
                None
            } else {
                Some(serde_json::to_string(&active.draft)?)
            };
            self.db
                .set_desktop_value(format!("{DRAFT_PREFIX}{}", active.config.id), value)
                .await?;
            active.draft_dirty = false;
        }
        Ok(())
    }

    async fn send(&mut self, form: DraftForm) -> Result<()> {
        if self.sending {
            return Ok(());
        }
        let active = self.active.as_mut().context("请先配置邮箱账号")?;
        ensure!(!self.file_busy, "请先完成文件选择");
        let mut draft = Draft::from(form);
        draft.attachments = active.draft.attachments.clone();
        let attachments = draft.attachments.clone();
        attachment_total(&attachments)?;
        let to = addresses(&draft.to);
        let cc = addresses(&draft.cc);
        ensure!(!to.is_empty(), "请输入至少一位收件人的邮箱地址");
        let mail = PlainTextMail {
            from: active.config.email.clone(),
            to,
            cc,
            subject: draft.subject.clone(),
            body: draft.body.clone(),
            in_reply_to: valid_reply_id(&draft.reply_id),
        };
        let account = active.config.clone();
        draft.delivery_pending = true;
        active.draft = draft;
        active.draft_dirty = true;
        self.flush_draft().await?;
        self.sending = true;
        self.tasks.spawn(async move {
            Completion::Sent(
                send_with_attachments(
                    &account.smtp,
                    &account.id,
                    Arc::new(KeyringCredentialStore),
                    AuthMethod::Password,
                    mail,
                    attachments,
                    files::TRANSFER_DEADLINE,
                )
                .await,
            )
        });
        Ok(())
    }
    fn status(&self, status: impl Into<String>) {
        let status = status.into();
        post(&self.ui, move |window| window.set_status(status.into()));
    }

    async fn restore(&mut self) -> Result<()> {
        if let Some(value) = self
            .db
            .desktop_value(account::ACTIVE_ACCOUNT.into())
            .await?
        {
            self.activate(serde_json::from_str(&value)?).await?;
        } else {
            self.status("添加账号以开始同步");
        }
        Ok(())
    }

    async fn activate(&mut self, config: AccountConfig) -> Result<()> {
        let imap = account::client(&config)?;
        let engine = SyncEngine::new(self.db.clone(), imap.clone());
        let draft = self
            .db
            .desktop_value(format!("{DRAFT_PREFIX}{}", config.id))
            .await?
            .map(|value| serde_json::from_str(&value))
            .transpose()?
            .unwrap_or_default();
        let trash = self
            .db
            .desktop_value(format!("trash:{}", config.id))
            .await?;
        let folder = folder_id(&config.id, "INBOX");
        self.db
            .save_folder(Folder {
                id: folder.clone(),
                account_id: config.id.clone(),
                display_name: "收件箱".into(),
                remote_name: "INBOX".into(),
            })
            .await?;
        self.clear_open();
        self.folder = folder;
        self.offset = 0;
        self.discover_on_poll = true;
        let form = account::form(Some(&config));
        let email = config.email.clone();
        self.active = Some(ActiveAccount {
            config,
            imap,
            engine,
            trash,
            draft,
            draft_dirty: false,
        });
        post(&self.ui, move |window| {
            window.set_account(email.into());
            window.set_account_form(form);
        });
        self.refresh().await?;
        self.start_sync(true);
        Ok(())
    }

    async fn refresh(&mut self) -> Result<()> {
        let Some(active) = &self.active else {
            return Ok(());
        };
        let folders = self.db.folders(&active.config.id).await?;
        let rows: Vec<_> = folders
            .iter()
            .map(|row| FolderRow {
                id: row.folder.id.as_str().into(),
                name: row.folder.display_name.as_str().into(),
                unread: if row.unread < 1 {
                    Default::default()
                } else if row.unread > 99 {
                    "99+".into()
                } else {
                    row.unread.to_string().into()
                },
            })
            .collect();
        self.folders = folders.into_iter().map(|row| row.folder).collect();
        let name = self
            .folders
            .iter()
            .find(|folder| folder.id == self.folder)
            .map(|folder| folder.display_name.clone())
            .unwrap_or_default();
        let mut headers = self
            .db
            .list_filtered(
                &self.folder,
                &self.query,
                self.unread,
                self.offset,
                PAGE + 1,
            )
            .await?;
        if headers.is_empty() && self.offset > 0 {
            self.offset = 0;
            headers = self
                .db
                .list_filtered(&self.folder, &self.query, self.unread, 0, PAGE + 1)
                .await?;
        }
        let more = headers.len() > PAGE as usize;
        headers.truncate(PAGE as usize);
        let back = self.offset > 0;
        let messages = headers
            .iter()
            .map(|header| MailRow {
                id: header.id.to_string().into(),
                sender: sender(header).into(),
                subject: subject(header).into(),
                date: display_date(header.date, "%m/%d %H:%M").into(),
                unread: !header.seen,
                snippet: if header.body_cached {
                    header
                        .snippet
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .into()
                } else {
                    "打开以读取正文".into()
                },
            })
            .collect();
        self.headers = headers;
        let folder = self.folder.clone();
        let permanent = active
            .trash
            .as_ref()
            .is_none_or(|trash| folder_id(&active.config.id, trash) == folder);
        let unread = if let Some(id) = self.selection {
            match self.db.message_seen(id).await? {
                Some(seen) => Some(!seen),
                None => {
                    self.clear_open();
                    None
                }
            }
        } else {
            None
        };
        post(&self.ui, move |window| {
            window.set_folders(model(rows));
            window.set_messages(model(messages));
            window.set_more(more);
            window.set_back(back);
            window.set_folder_id(folder.into());
            window.set_folder_name(name.into());
            window.set_delete_permanent(permanent);
            if let Some(unread) = unread {
                window.set_unread(unread);
            }
        });
        Ok(())
    }

    async fn refresh_or_status(&mut self) {
        if let Err(error) = self.refresh().await {
            self.status(format!("无法读取本地邮件：{error:#}"));
        }
    }

    fn set_file_busy(&mut self, busy: bool) {
        self.file_busy = busy;
        post(&self.ui, move |window| window.set_file_busy(busy));
    }

    fn add_attachments(&mut self, files: Vec<OutgoingAttachment>) -> Result<()> {
        let active = self.active.as_mut().context("请先配置邮箱账号")?;
        let mut updated = active.draft.attachments.clone();
        for file in files {
            if let Some(existing) = updated
                .iter_mut()
                .find(|existing| existing.path == file.path)
            {
                *existing = file;
            } else {
                updated.push(file);
            }
        }
        attachment_total(&updated)?;
        if updated != active.draft.attachments {
            active.draft.attachments = updated;
            active.draft_dirty = true;
            post(&self.ui, |window| {
                window.set_send_notice(Default::default())
            });
        }
        Ok(())
    }

    fn show_draft_attachments(&self) {
        let Some(active) = &self.active else { return };
        let rows = active
            .draft
            .attachments
            .iter()
            .map(|file| AttachmentRow {
                id: Default::default(),
                name: file.filename().into(),
                detail: files::size_label(file.size_bytes).into(),
            })
            .collect();
        let total = attachment_total(&active.draft.attachments).map_or_else(
            |_| "附件超出发送限制".into(),
            |bytes| format!("附件合计 {} / 16 MiB", files::size_label(bytes)),
        );
        post(&self.ui, move |window| {
            window.set_draft_attachments(model(rows));
            window.set_attachment_total(total.into());
        });
    }
}

fn addresses(text: &str) -> Vec<String> {
    text.split([',', '，', ';', '；'])
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .map(str::to_owned)
        .collect()
}

fn valid_reply_id(value: &str) -> Option<String> {
    let value = value.trim().trim_start_matches('<').trim_end_matches('>');
    let (left, right) = value.split_once('@')?;
    (!left.is_empty()
        && !right.is_empty()
        && !value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "<>".contains(c)))
    .then(|| format!("<{value}>"))
}
