use std::{
    collections::{HashMap, HashSet},
    env,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use chrono::DateTime;
use mail_core::{
    AccountConfig, BackendEvent, Folder, OAuthPhase, OAuthProvider, ServiceError, SyncStatus,
    credentials::{AuthMethod, CredentialStore, Secret},
    imap_client::{FolderKind, ImapClient},
    oauth::Grant,
    parser::{
        HtmlExports, InlineImage, MailLink, ParsedAttachment, ParsedMail, RemotePicture,
        SessionPictures, prepare_reader,
    },
    smtp_client::{
        MailOptions, OutgoingAttachment, PlainTextMail, attachment_total,
        prepare_mail_with_options, send_prepared,
    },
    storage::{CachedHeader, DesktopKey, DraftSlot, InboxItem, Storage},
    sync::{BatchAction, BatchResult, MAX_BATCH, SyncEngine, SyncError},
};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, VecModel};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

use crate::{
    AccountForm, AccountRow, AppWindow, AttachmentRow, DraftForm, FolderRow, MailRow, OutboxRow,
    Reading, account, files, poll::PollSchedule,
};

mod accounts;
mod css_layout;
mod delivery;
mod reading_tools;

/// The UI overwrites the pending dimensions until the backend takes them.
/// Only the empty-to-full transition needs a slot in the command queue.
#[derive(Default)]
pub struct PendingSize(Mutex<Option<(i32, i32, f32)>>);

impl PendingSize {
    pub fn update(&self, width: i32, height: i32, scale: f32) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((width, height, scale))
            .is_none()
    }

    pub fn take(&self) -> Option<(i32, i32, f32)> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

pub enum BackendCommand {
    ReaderSuspended(bool),
    ReadingSize(Arc<PendingSize>),
    ReadingTheme(bool),
    Activation(Option<crate::mailto::Activation>),
    ModalChanged(i32),
    LinkDraft,
    ThreadView(bool),
    HistoryOpen(i64),
    HistoryPage(i32),
    ComposeReply(i64, i32),
    InlineImage(i64, u32),
    InspectLink(i64, usize),
    OpenLink,
    MultiSelect(bool),
    ToggleSelection(i64),
    Batch(BatchAction),
    AccountView(String),
    AccountSettings(bool),
    RemoveAccount,
    Authorize(AccountForm),
    CancelAuthorization,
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
    LoadRemoteImages(i64),
    Verify(AccountForm, Secret),
    Save(AccountForm, Secret),
    Draft(DraftForm),
    Send(DraftForm),
    DiscardDraft,
    ShowOutbox,
    RetryDelivery(i64, bool),
    KeepInTray(bool),
    AddAttachments,
    RemoveAttachment(usize),
    SaveAttachment(i64, u32),
}

enum Completion {
    Ignored,
    Batch(BatchResult),
    Image(Result<()>),
    Link(Result<()>),
    Authorized(Box<(AccountConfig, OAuthProvider, Result<Grant>)>),
    Verified(Box<Result<account::VerifiedAccount>>),
    Synced {
        folder: String,
        generation: u64,
        result: Result<Option<String>>,
    },
    Opened {
        id: i64,
        session: Weak<()>,
        result: Box<Result<RenderedMail>>,
    },
    Mutated {
        id: i64,
        seen: Option<bool>,
        result: Result<()>,
    },
    Sent(Result<&'static str>),
    Browser {
        id: i64,
        result: Result<()>,
    },
    RemoteImages {
        session: Weak<()>,
        pictures: Arc<Vec<RemotePicture>>,
    },
    Picked(Result<Vec<OutgoingAttachment>>),
    Downloaded(Result<Option<PathBuf>>),
}

const PAGE: u32 = 80;

struct RenderedMail {
    cache_hit: bool,
    markup: mail_core::parser::LayoutMarkup,
    mail: ParsedMail,
    links: Vec<MailLink>,
    history: Vec<InboxItem>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Draft {
    to: String,
    cc: String,
    subject: String,
    body: String,
    reply_id: String,
    #[serde(default)]
    sender_id: String,
    #[serde(default)]
    delivery_pending: bool,
    #[serde(default)]
    attachments: Vec<OutgoingAttachment>,
    #[serde(default)]
    markdown: bool,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    forward: Option<ForwardSource>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ForwardSource {
    account: String,
    id: i64,
    attachments: Vec<ParsedAttachment>,
}

impl Draft {
    fn is_empty(&self) -> bool {
        self.to.is_empty()
            && self.cc.is_empty()
            && self.subject.is_empty()
            && self.body.is_empty()
            && self.reply_id.is_empty()
            && self.attachments.is_empty()
            && self.forward.is_none()
    }

    // Only the editable fields come from Slint. Keep attachment and thread
    // metadata in place, and reuse each String allocation while typing.
    fn update_form(&mut self, form: DraftForm) -> bool {
        let mut changed = self.markdown != form.markdown;
        self.markdown = form.markdown;
        for (field, value) in [
            (&mut self.to, form.to),
            (&mut self.cc, form.cc),
            (&mut self.subject, form.subject),
            (&mut self.body, form.body),
            (&mut self.reply_id, form.reply_id),
            (&mut self.sender_id, form.sender_id),
        ] {
            if field.as_str() != value.as_str() {
                value.as_str().clone_into(field);
                changed = true;
            }
        }
        changed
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
            sender_id: value.sender_id.as_str().into(),
            markdown: value.markdown,
            forwarding: value.forward.is_some(),
        }
    }
}

struct ActiveAccount {
    auth: AuthMethod,
    config: AccountConfig,
    imap: ImapClient,
    trash: Option<String>,
}

struct ComposeState {
    slot: DraftSlot,
    owner: String,
    draft: Draft,
    draft_dirty: bool,
}

/// The reading pane owns its text. The worker keeps only what its actions need.
struct OpenedActions {
    layout: Arc<mail_core::parser::LayoutMarkup>,
    has_rich_html: bool,
    attachments: Vec<ParsedAttachment>,
    sender_address: Option<String>,
    reply_address: Option<String>,
    subject: Option<String>,
    message_id: Option<String>,
    thread: mail_core::mail_headers::ThreadHeaders,
    to_addresses: Vec<String>,
    cc_addresses: Vec<String>,
    text: slint::SharedString,
    links: Vec<MailLink>,
    inline_images: Arc<Vec<InlineImage>>,
    remote_pixels: Arc<Vec<RemotePicture>>,
    remote_urls: Vec<String>,
}

struct Backend {
    reader_suspended: bool,
    layout_worker: css_layout::Worker,
    viewport: css_layout::Viewport,
    resize_deadline: Option<tokio::time::Instant>,
    reading_dark: bool,
    ui: slint::Weak<AppWindow>,
    db: Storage,
    tasks: JoinSet<Completion>,
    active: Option<ActiveAccount>,
    composer: Option<ComposeState>,
    pending_links: std::collections::VecDeque<crate::mailto::Activation>,
    modal: i32,
    profiles: Vec<(AccountConfig, Option<OAuthProvider>)>,
    account_states: HashMap<String, SyncStatus>,
    reauthorize: HashSet<String>,
    aggregate: bool,
    threaded: bool,
    multi_select: bool,
    batch_selection: HashMap<i64, String>,
    history: Vec<InboxItem>,
    history_more: bool,
    history_offset: u32,
    approved_link: Option<String>,
    // Only the backend owns the session. Old work cannot keep a reading alive.
    reading_session: Arc<()>,
    picture_cache: Arc<SessionPictures>,
    remote_loading: bool,
    page: Vec<InboxItem>,
    selection_owner: Option<(String, String)>,
    settings_account: Option<String>,
    login: Option<(String, Option<oneshot::Sender<()>>)>,
    delivery_cursor: usize,
    verified: Option<account::VerifiedAccount>,
    folders: Vec<Folder>,
    folder: String,
    query: String,
    unread: bool,
    offset: u32,
    selection: Option<i64>,
    opened: Option<OpenedActions>,
    open_task: Option<tokio::task::AbortHandle>,
    syncing: bool,
    resume_sync: bool,
    sync_task: Option<tokio::task::AbortHandle>,
    sync_generation: u64,
    mutating: bool,
    sending: bool,
    exports: Arc<Mutex<HtmlExports>>,
    exporting: bool,
    file_busy: bool,
    poll: PollSchedule,
    accounts: mail_core::scheduler::AccountScheduler,
    discover_on_poll: bool,
    next_delivery: tokio::time::Instant,
}

pub async fn run(ui: slint::Weak<AppWindow>, commands: mpsc::Receiver<BackendCommand>) {
    post(&ui, |window| window.set_account_form(account::form(None)));
    let result = async {
        let dir = data_directory()?;
        std::fs::create_dir_all(&dir).context("无法创建邮箱数据目录")?;
        Storage::open(dir.join("mail.sqlite"))
            .await
            .context("无法打开本地邮箱")
            .map(|db| (db, dir.join(".env")))
    }
    .await;
    let (db, oauth_env_file) = match result {
        Ok(opened) => opened,
        Err(error) => {
            post(&ui, move |window| {
                window.set_status(format!("{error:#}").into())
            });
            return;
        }
    };
    run_with_storage(ui, commands, db, Some(oauth_env_file)).await;
}

pub(super) async fn run_with_storage(
    ui: slint::Weak<AppWindow>,
    mut commands: mpsc::Receiver<BackendCommand>,
    db: Storage,
    oauth_env_file: Option<PathBuf>,
) {
    let poll = PollSchedule::from_environment();
    let accounts = mail_core::scheduler::AccountScheduler::new(db.clone(), poll.interval())
        .with_oauth_env_file(oauth_env_file);
    #[cfg(test)]
    let accounts = accounts.with_credentials(Arc::new(
        mail_core::credentials::MemoryCredentialStore::default(),
    ));
    let mut account_events = accounts.subscribe();
    let mut backend = Backend {
        reader_suspended: false,
        layout_worker: css_layout::Worker::default(),
        viewport: css_layout::Viewport::default(),
        resize_deadline: None,
        reading_dark: false,
        ui,
        db,
        tasks: JoinSet::new(),
        active: None,
        composer: None,
        pending_links: Default::default(),
        modal: 0,
        profiles: vec![],
        account_states: HashMap::new(),
        reauthorize: HashSet::new(),
        aggregate: false,
        threaded: true,
        multi_select: false,
        batch_selection: HashMap::new(),
        history: vec![],
        history_more: false,
        history_offset: 0,
        approved_link: None,
        reading_session: Arc::new(()),
        picture_cache: Arc::default(),
        remote_loading: false,
        page: Vec::new(),
        selection_owner: None,
        settings_account: None,
        login: None,
        delivery_cursor: 0,
        verified: None,
        folders: vec![],
        folder: String::new(),
        query: String::new(),
        unread: false,
        offset: 0,
        selection: None,
        opened: None,
        open_task: None,
        syncing: false,
        resume_sync: false,
        sync_task: None,
        sync_generation: 0,
        mutating: false,
        sending: false,
        exports: Arc::new(Mutex::default()),
        exporting: false,
        file_busy: false,
        poll,
        accounts,
        discover_on_poll: true,
        next_delivery: tokio::time::Instant::now(),
    };
    if let Err(error) = backend.restore().await {
        backend.status(format!("无法恢复账号：{error:#}"));
    }
    let mut last_check = tokio::time::Instant::now();
    loop {
        // Keep sleep/resume detection below PollSchedule's 10 s wall-clock gap.
        // Use absolute deadlines so frequent UI commands cannot postpone a save.
        let dirty = backend.composer.as_ref().is_some_and(|c| c.draft_dirty);
        let mut check = last_check
            + if dirty {
                Duration::from_millis(550)
            } else {
                Duration::from_secs(5)
            };
        if !backend.sending && !backend.profiles.is_empty() {
            check = check.min(backend.next_delivery);
        }
        if backend.active.is_some() && !backend.syncing && !backend.mutating {
            check = check.min(backend.poll.deadline());
        }
        let resize = backend.resize_deadline;
        tokio::select! {
            _ = async {
                if let Some(deadline) = resize {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if resize.is_some() => backend.reflow(),
            event = account_events.recv() => {
                if let Ok(event) = event { backend.account_event(event).await; }
            }
            command = commands.recv() => match command {
                Some(command) => backend.handle(command).await,
                None => break,
            },
            finished = backend.tasks.join_next(), if !backend.tasks.is_empty() => {
                if let Some(Ok(finished)) = finished { backend.finish(finished).await; }
            },
            _ = tokio::time::sleep_until(check) => {
                if let Err(error) = backend.flush_draft().await { backend.status(format!("草稿保存失败：{error:#}")); }
                backend.start_delivery().await;
                last_check = tokio::time::Instant::now();
                if backend.poll.is_due(last_check, SystemTime::now()) {
                    backend.start_sync(backend.discover_on_poll);
                }
            }
        }
    }
    if let Err(error) = backend.flush_draft().await {
        tracing::warn!(%error, "draft flush failed on close");
    }
    // Give a claimed delivery time to persist its SMTP result on orderly exit.
    while backend.sending {
        match backend.tasks.join_next().await {
            Some(Ok(Completion::Sent(_))) | None => break,
            _ => {}
        }
    }
    backend.tasks.shutdown().await;
}

pub(super) fn data_directory() -> Result<PathBuf> {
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
            BackendCommand::ReaderSuspended(hidden) => {
                if self.reader_suspended != hidden {
                    self.reader_suspended = hidden;
                    if hidden {
                        self.resize_deadline = None;
                        self.layout_worker.suspend();
                        post(&self.ui, |window| {
                            window.set_page_strips(Default::default());
                            window.set_page_regions(Default::default());
                        });
                    } else {
                        self.reflow();
                    }
                }
            }
            BackendCommand::ReadingSize(pending) => {
                let Some((w, h, scale)) = pending.take() else {
                    return;
                };
                if !(0.5..=8.0).contains(&scale) {
                    return;
                }
                let size = css_layout::Viewport {
                    width: w.clamp(1, 32768),
                    height: h.clamp(1, 32768),
                    scale,
                };
                if size != self.viewport {
                    let previous = std::mem::replace(&mut self.viewport, size);
                    if self.opened.is_some() && previous.scale == scale {
                        // Keep the last frame while dragging. Invalidate in-flight work
                        // once and only launch a helper after the last resize event.
                        if self.resize_deadline.is_none() {
                            self.layout_worker.invalidate_size();
                        }
                        self.resize_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(60));
                    } else {
                        self.reflow();
                    }
                }
            }
            BackendCommand::ReadingTheme(dark) => {
                if dark != self.reading_dark {
                    self.reading_dark = dark;
                    self.reflow();
                }
            }
            BackendCommand::Activation(value) => {
                post(&self.ui, |window| {
                    let _ = window.show();
                    window.window().set_minimized(false);
                    window.invoke_reader_suspended(false);
                });
                if let Some(value) = value {
                    if self.pending_links.len() < 8 {
                        self.pending_links.push_back(value);
                        self.next_mailto(true).await;
                    } else {
                        self.status("邮件链接等待队列已满");
                    }
                }
            }
            BackendCommand::ModalChanged(modal) => {
                self.modal = modal;
                if modal == 0 {
                    self.next_mailto(false).await;
                }
            }
            BackendCommand::LinkDraft => {
                if let Err(error) = self.open_link_draft().await {
                    self.status(error.to_string());
                }
            }

            BackendCommand::ThreadView(grouped) => {
                self.threaded = grouped;
                self.offset = 0;
                self.refresh_list().await;
            }
            BackendCommand::MultiSelect(enabled) => {
                self.multi_select = enabled;
                self.batch_selection.clear();
                self.offset = 0;
                self.refresh_list().await;
            }
            BackendCommand::ToggleSelection(id) => self.toggle_batch_selection(id),
            BackendCommand::Batch(action) => self.start_batch(action),
            BackendCommand::HistoryOpen(id) => self.open_history(id),
            BackendCommand::HistoryPage(direction) => self.page_history(direction).await,
            BackendCommand::ComposeReply(id, mode) if self.selection == Some(id) => {
                if let Some((owner, _)) = &self.selection_owner {
                    self.begin_compose(owner.clone(), Some(mode)).await;
                }
            }
            BackendCommand::ComposeReply(..) => {}
            BackendCommand::InlineImage(id, part) if self.selection == Some(id) => {
                self.open_inline_image(part)
            }
            BackendCommand::InlineImage(..) => {}
            BackendCommand::InspectLink(id, index) if self.selection == Some(id) => {
                self.inspect_link(index)
            }
            BackendCommand::InspectLink(..) => {}
            BackendCommand::OpenLink => self.open_link(),
            BackendCommand::LoadRemoteImages(id) => self.load_remote_images(id),
            BackendCommand::AccountView(id) => {
                if let Err(error) = self.select_view(id).await {
                    self.status(error.to_string());
                }
            }
            BackendCommand::AccountSettings(add) => self.settings(add),
            BackendCommand::RemoveAccount => {
                if let Err(error) = self.remove_account().await {
                    self.account_notice(false, error.to_string());
                }
            }
            BackendCommand::Authorize(form) => {
                if let Err(error) = self.authorize(&form) {
                    post(&self.ui, |window| window.set_authorizing(false));
                    self.account_notice(false, error.to_string());
                }
            }
            BackendCommand::CancelAuthorization => {
                if let Some((_, slot)) = &mut self.login
                    && let Some(cancel) = slot.take()
                {
                    let _ = cancel.send(());
                }
            }
            BackendCommand::Folder(folder)
                if self.folder != folder && self.folders.iter().any(|item| item.id == folder) =>
            {
                self.clear_open();
                self.batch_selection.clear();
                self.folder = folder;
                self.offset = 0;
                if self.syncing {
                    self.stop_sync_for_switch();
                }
                self.refresh_or_status().await;
                self.start_sync(self.discover_on_poll);
            }
            BackendCommand::Folder(_) => {}
            BackendCommand::Filter(query, unread) => {
                self.query = query;
                self.unread = unread;
                self.offset = 0;
                self.refresh_list().await;
            }
            BackendCommand::Page(direction) => {
                self.offset = if direction < 0 {
                    self.offset.saturating_sub(PAGE)
                } else {
                    self.offset.saturating_add(PAGE)
                };
                self.refresh_list().await;
            }
            BackendCommand::Open(id) => self.open(id),
            BackendCommand::Sync => self.sync_view().await,
            BackendCommand::Compose => {
                if let Some(active) = &self.active {
                    self.begin_compose(active.config.id.clone(), None).await;
                }
            }
            BackendCommand::Reply(id) if self.selection == Some(id) => {
                if let Some((id, _)) = &self.selection_owner {
                    self.begin_compose(id.clone(), Some(0)).await;
                }
            }
            BackendCommand::Reply(_) => {}
            BackendCommand::Seen(id, seen) => self.mutate(id, Some(seen)),
            BackendCommand::Delete(id) => self.mutate(id, None),
            BackendCommand::Browser(id) if self.selection == Some(id) && !self.exporting => {
                if self.opened.as_ref().is_some_and(|mail| mail.has_rich_html) {
                    let Some(engine) = self.selection_engine() else {
                        post(&self.ui, |window| {
                            window.set_browser_error("无法读取此账号的缓存邮件".into());
                        });
                        return;
                    };
                    self.exporting = true;
                    post(&self.ui, |window| {
                        window.set_browser_busy(true);
                        window.set_browser_error(Default::default());
                    });
                    let exports = self.exports.clone();
                    let cache = self.picture_cache.clone();
                    let session = Arc::downgrade(&self.reading_session);
                    self.tasks.spawn(async move {
                        let result = async {
                            let mail = engine.open_message(id).await.context("无法读取邮件正文")?;
                            tokio::task::spawn_blocking(move || -> Result<()> {
                                let mut exports = exports
                                    .lock()
                                    .map_err(|_| anyhow::anyhow!("无法启动邮件预览"))?;
                                exports.open_browser_preview(&mail, session, cache)?;
                                Ok(())
                            })
                            .await?
                        }
                        .await;
                        Completion::Browser { id, result }
                    });
                }
            }
            BackendCommand::Browser(_) => {}
            BackendCommand::Verify(form, secret) => {
                self.verified = None;
                if secret.expose().is_empty() && self.settings_account.is_none() {
                    self.account_notice(false, "请输入应用密码或授权码");
                    return;
                }
                let saved = self.accounts.credentials();
                match self.parse_password_settings(&form) {
                    Ok(config) => {
                        self.tasks.spawn(async move {
                            Completion::Verified(Box::new(
                                account::verify(config, secret, saved).await,
                            ))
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
                if let Some(active) = &mut self.composer {
                    active.draft_dirty |= active.draft.update_form(form);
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
            BackendCommand::DiscardDraft => self.discard_draft().await,
            BackendCommand::ShowOutbox => {
                self.update_outbox().await;
                post(&self.ui, |window| window.set_modal(4));
            }
            BackendCommand::RetryDelivery(id, confirm) => self.retry_delivery(id, confirm).await,
            BackendCommand::KeepInTray(enabled) => self.save_tray_preference(enabled).await,
            BackendCommand::AddAttachments if !self.file_busy => {
                self.set_file_busy(true);
                self.tasks
                    .spawn(async { Completion::Picked(files::select_files().await) });
            }
            BackendCommand::RemoveAttachment(index) if !self.file_busy => {
                if let Some(active) = &mut self.composer {
                    if index < active.draft.attachments.len() {
                        active.draft.attachments.remove(index);
                    } else if let Some(source) = &mut active.draft.forward {
                        let index = index - active.draft.attachments.len();
                        if index < source.attachments.len() {
                            source.attachments.remove(index);
                        }
                    }
                    active.draft_dirty = true;
                    self.show_draft_attachments();
                }
            }
            BackendCommand::SaveAttachment(id, part)
                if !self.file_busy && self.selection == Some(id) =>
            {
                if let Some(engine) = self.selection_engine()
                    && let Some(item) = self.opened.as_ref().and_then(|mail| {
                        mail.attachments
                            .iter()
                            .find(|item| item.content_index == part)
                    })
                {
                    let filename = item.filename.clone().unwrap_or_default();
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
            Completion::Ignored => {}
            Completion::Batch(result) => self.finish_batch(result).await,
            Completion::Image(result) | Completion::Link(result) => {
                if let Err(error) = result {
                    self.status(format!("无法打开：{error}"));
                }
            }
            Completion::Authorized(result) => {
                let (config, provider, result) = *result;
                self.finish_authorization(config, provider, result).await;
            }
            Completion::Verified(result) => match *result {
                Ok(verified) => {
                    self.verified = Some(verified);
                    self.account_notice(true, "IMAP 和 SMTP 连接均通过");
                }
                Err(error) => self.account_notice(false, format!("{error:#}")),
            },
            Completion::Synced {
                folder,
                generation,
                result,
            } => {
                if generation != self.sync_generation {
                    return;
                }
                self.sync_task = None;
                self.syncing = false;
                if let Some(active) = &self.active {
                    let status = result.as_ref().map_or_else(
                        |error| SyncStatus::Failed {
                            message: error.to_string(),
                        },
                        |_| SyncStatus::Idle,
                    );
                    self.account_states.insert(active.config.id.clone(), status);
                }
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
                if !self.aggregate && self.folder != folder && !self.discover_on_poll {
                    self.start_sync(false);
                }
            }
            Completion::Opened {
                id,
                session,
                result,
            } if session.strong_count() != 0 && self.selection == Some(id) => {
                post(&self.ui, |window| window.set_loading(false));
                match *result {
                    Ok(rendered) => {
                        let RenderedMail {
                            cache_hit,
                            markup,
                            mail,
                            links,
                            history,
                        } = rendered;
                        let images = Arc::new(mail.inline_images);
                        let mut seen = HashSet::new();
                        let remote_urls: Vec<_> = markup
                            .images
                            .iter()
                            .filter_map(|image| image.remote.as_ref())
                            .filter(|url| seen.insert(url.as_str()))
                            .take(6)
                            .cloned()
                            .collect();
                        let remaining = remote_urls.len() as i32;
                        let legacy = mail.legacy_cache
                            || (images.iter().any(|image| {
                                image.content_id.is_none() || image.original_size.is_none()
                            }) && mail.html.as_ref().is_some_and(|html| {
                                html.as_bytes()
                                    .windows(4)
                                    .any(|value| value.eq_ignore_ascii_case(b"cid:"))
                            }));
                        let text = slint::SharedString::from(mail.readable_text);
                        self.history_more = history.len() > reading_tools::HISTORY_PAGE;
                        self.history = history
                            .into_iter()
                            .take(reading_tools::HISTORY_PAGE)
                            .collect();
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
                                detail: format!("{}  ·  {}", item.mime_type, attachment_size(item))
                                    .into(),
                            })
                            .collect();
                        self.layout_worker.cancel();
                        self.opened = Some(OpenedActions {
                            layout: Arc::new(markup),
                            has_rich_html: rich,
                            attachments: mail.attachments,
                            sender_address: mail.sender_address,
                            reply_address: mail.reply_address,
                            subject: mail.subject,
                            message_id: mail.message_id,
                            thread: mail.thread,
                            to_addresses: mail.to_addresses,
                            cc_addresses: mail.cc_addresses,
                            inline_images: images,
                            remote_pixels: Arc::default(),
                            remote_urls,
                            links,
                            text: text.clone(),
                        });
                        post(&self.ui, move |window| {
                            let mut reading = window.get_reading();
                            reading.text = text;
                            reading.recipients = recipients.into();
                            reading.rich = rich;
                            reading.replyable = replyable;
                            window.set_reading(reading);
                            window.set_attachments(model(attachments));
                            window.set_css_width(0.);
                            window.set_css_height(0.);
                            window.set_page_regions(Default::default());
                            window.set_page_strips(Default::default());
                            window.set_render_notice(Default::default());
                            window.set_remote_images_remaining(remaining);
                        });
                        self.reflow();
                        self.publish_reading_tools();
                        if cache_hit {
                            match self.selection_update().await {
                                Ok(update) => post(&self.ui, move |window| update(&window)),
                                Err(error) => self.status(format!("无法读取邮件状态：{error:#}")),
                            }
                        } else {
                            self.refresh_or_status().await;
                        }
                        if legacy {
                            self.enrich_reader(id);
                        }
                    }
                    Err(error) => post(&self.ui, move |window| {
                        window.set_read_error(format!("{error:#}").into())
                    }),
                }
            }
            Completion::Opened { .. } => {}
            Completion::RemoteImages { session, pictures } => {
                if session.strong_count() != 0 {
                    self.finish_remote_images(pictures);
                }
            }
            Completion::Mutated { id, seen, result } => {
                let refresh = result.is_ok() && seen.is_none();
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
                    }
                    Err(error) => self.status(format!("邮件操作失败：{error:#}")),
                }
                self.finish_mutation(refresh);
            }
            Completion::Sent(result) => {
                self.sending = false;
                match result {
                    Ok(status) => self.status(status),
                    Err(error) => self.status(format!("发件箱处理失败：{error:#}")),
                }
                self.update_outbox().await;
            }
            Completion::Browser { id, result } => {
                self.exporting = false;
                let error = result.err().filter(|_| self.selection == Some(id));
                post(&self.ui, move |window| {
                    window.set_browser_busy(false);
                    if let Some(error) = error {
                        window.set_browser_error(format!("无法打开原版：{error:#}").into());
                    }
                });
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
        self.selection_owner = None;
        self.opened = None;
        self.resize_deadline = None;
        self.layout_worker.cancel();
        self.history.clear();
        self.history_more = false;
        self.history_offset = 0;
        self.approved_link = None;
        self.reading_session = Arc::new(());
        self.picture_cache = Arc::default();
        self.remote_loading = false;
        post(&self.ui, |window| {
            window.set_reading(Reading::default());
            window.set_css_width(0.);
            window.set_css_height(0.);
            window.set_page_strips(Default::default());
            window.set_page_regions(Default::default());
            window.set_render_notice(Default::default());
            window.set_remote_images_remaining(0);
            window.set_remote_images_loading(false);
            window.set_remote_images_notice(Default::default());
            window.set_attachments(model(Vec::new()));
            window.set_inline_images(model(Vec::new()));
            window.set_links(model(Vec::new()));
            window.set_history(model(Vec::new()));
            window.set_history_more(false);
            window.set_history_back(false);
            window.set_loading(false);
            window.set_read_error(Default::default());
            window.set_browser_error(Default::default());
        });
    }

    fn open(&mut self, id: i64) {
        let Some(item) = self.page.iter().find(|item| item.header.id == id) else {
            return;
        };
        let owner = (item.account_id.clone(), item.folder_id.clone());
        let reading = Self::preview(&item.header);
        let unread = !item.header.seen;
        self.open_known(owner, reading, id, unread);
    }

    fn preview(header: &CachedHeader) -> Reading {
        Reading {
            id: header.id.to_string().into(),
            subject: subject(header).into(),
            sender: sender(header).into(),
            date: display_date(header.date, "%Y/%m/%d %H:%M UTC").into(),
            ..Reading::default()
        }
    }

    fn open_known(&mut self, owner: (String, String), reading: Reading, id: i64, unread: bool) {
        let Some(engine) = self.engine(&owner.0) else {
            self.status("该账号的连接配置不可用");
            return;
        };
        let account = owner.0.clone();
        self.clear_open();
        self.selection_owner = Some(owner);
        self.selection = Some(id);
        post(&self.ui, move |window| {
            window.set_reading(reading);
            window.set_unread(unread);
            window.set_delete_permanent(true);
            window.set_loading(true);
        });
        let db = self.db.clone();
        let session = Arc::downgrade(&self.reading_session);
        self.open_task = Some(self.tasks.spawn(async move {
            let result = async {
                let opened = engine.open_message_with_status(id).await?;
                render_mail(&db, &account, id, opened, session.clone()).await
            }
            .await;
            Completion::Opened {
                id,
                session,
                result: Box::new(result),
            }
        }));
    }

    fn enrich_reader(&mut self, id: i64) {
        let Some((account, _)) = self.selection_owner.clone() else {
            return;
        };
        let Some(engine) = self.selection_engine() else {
            return;
        };
        let db = self.db.clone();
        let session = Arc::downgrade(&self.reading_session);
        self.open_task = Some(self.tasks.spawn(async move {
            let result = async {
                let mail = engine.refresh_message_details(id).await?;
                let opened = mail_core::sync::OpenedMail {
                    mail,
                    cache_hit: false,
                };
                render_mail(&db, &account, id, opened, session.clone()).await
            }
            .await;
            match result {
                Ok(rendered) => Completion::Opened {
                    id,
                    session,
                    result: Box::new(Ok(rendered)),
                },
                Err(_) => Completion::Ignored,
            }
        }));
    }

    fn start_sync(&mut self, discover: bool) {
        let Some(active) = &self.active else { return };
        if self.mutating {
            self.resume_sync = true;
            self.discover_on_poll |= discover;
            return;
        }
        if self.syncing {
            return;
        }
        self.discover_on_poll |= discover;
        let account = active.config.id.clone();
        let folder = if self.aggregate {
            folder_id(&account, "INBOX")
        } else {
            self.folder.clone()
        };
        let db = self.db.clone();
        let engine = SyncEngine::new(self.db.clone(), active.imap.clone());
        let imap = active.imap.clone();
        let previous_trash = active.trash.clone();
        self.syncing = true;
        let generation = self.sync_generation;
        self.account_states
            .insert(account.clone(), SyncStatus::Syncing);
        self.publish_account_status(&account);
        post(&self.ui, |window| {
            window.set_syncing(true);
            window.set_status("同步邮件…".into());
        });
        self.sync_task = Some(self.tasks.spawn(async move {
            let result = async {
                let trash = if discover {
                    let (items, trash) = folders_for(&account, imap.list_folders().await?);
                    db.save_folders(items).await?;
                    db.set_desktop_value(DesktopKey::Trash(&account), trash.clone())
                        .await?;
                    trash
                } else {
                    previous_trash
                };
                let inbox = folder_id(&account, "INBOX");
                // Refresh the selected folder first. Even if it fails, keep
                // inbox polling and notifications alive.
                let selected = if folder != inbox {
                    Some(engine.sync_folder(&folder).await)
                } else {
                    None
                };
                let report = engine.sync_folder(&inbox).await?;
                if let Some(new) = report.new_unread {
                    crate::notifications::show(new).await;
                }
                selected.transpose()?;
                Ok(trash)
            }
            .await;
            Completion::Synced {
                folder,
                generation,
                result,
            }
        }));
    }

    fn stop_sync_for_switch(&mut self) {
        self.resume_sync = false;
        self.sync_generation = self.sync_generation.wrapping_add(1);
        if let Some(task) = self.sync_task.take() {
            task.abort();
        }
        self.syncing = false;
        post(&self.ui, |window| window.set_syncing(false));
    }

    // A foreground write invalidates the sync snapshot. Cancel only the
    // read task and resume from committed cursors after the write completes.
    fn begin_mutation(&mut self, affects_active: bool) {
        if self.syncing && affects_active {
            self.stop_sync_for_switch();
            self.resume_sync = true;
        }
        self.mutating = true;
        post(&self.ui, |window| window.set_mutating(true));
    }

    fn finish_mutation(&mut self, refresh: bool) {
        self.mutating = false;
        post(&self.ui, |window| window.set_mutating(false));
        if std::mem::take(&mut self.resume_sync) || refresh {
            self.start_sync(self.discover_on_poll);
        }
    }

    fn mutate(&mut self, id: i64, seen: Option<bool>) {
        let Some(engine) = self.selection_engine() else {
            return;
        };
        let Some((account, _)) = self.selection_owner.clone() else {
            return;
        };
        if self.selection != Some(id) || self.mutating {
            return;
        }
        self.begin_mutation(
            self.active
                .as_ref()
                .is_some_and(|active| active.config.id == account),
        );
        let db = self.db.clone();
        self.tasks.spawn(async move {
            let result = async {
                if let Some(seen) = seen {
                    engine.set_seen(id, seen).await?;
                } else {
                    let trash = db.desktop_value(DesktopKey::Trash(&account)).await?;
                    engine.delete_message(id, trash).await?;
                }
                Ok(())
            }
            .await;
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

    fn parse_password_settings(&self, form: &AccountForm) -> Result<AccountConfig> {
        let mut config = account::parse(form)?;
        self.identify_settings(&mut config)?;
        Ok(config)
    }

    async fn save_account(&mut self, form: AccountForm, supplied: &Secret) -> Result<()> {
        ensure!(
            !self.sending && self.login.is_none() && !self.mutating && !self.file_busy,
            "请等待当前操作完成"
        );
        if form.oauth_mode != 0 {
            let (mut config, provider) = account::parse_oauth(&form)?;
            ensure!(self.settings_account.is_some(), "请先完成浏览器授权");
            self.identify_settings(&mut config)?;
            self.commit_settings(config, Some(provider), None).await?;
        } else {
            let parsed = self.parse_password_settings(&form)?;
            let verified = self
                .verified
                .take()
                .filter(|tested| {
                    tested.account == parsed && tested.supplied.expose() == supplied.expose()
                })
                .context("请先测试当前账号设置")?;
            let grant = (!supplied.expose().is_empty())
                .then(|| Grant::password(&parsed, &verified.supplied));
            self.commit_settings(parsed, None, grant).await?;
        }
        post(&self.ui, |window| {
            window.set_account_busy(false);
            window.set_account_valid(false);
            window.set_mutating(false);
            window.set_modal(0);
        });
        Ok(())
    }

    async fn next_mailto(&mut self, open_setup: bool) {
        if self.modal != 0 || self.pending_links.is_empty() {
            return;
        }
        let Some(active) = &self.active else {
            if open_setup {
                self.modal = 1;
                self.settings(true);
            }
            self.status("添加邮箱后可打开等待中的邮件链接");
            return;
        };
        let owner = active.config.id.clone();
        if let Err(error) = self.flush_draft().await {
            self.status(error.to_string());
            return;
        }
        match self.db.draft_in(owner.clone(), DraftSlot::Link).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                self.status("请先处理已有的链接草稿");
                return;
            }
            Err(error) => {
                self.status(error.to_string());
                return;
            }
        }
        if let Some(value) = self.pending_links.pop_front() {
            let draft = Draft {
                sender_id: owner.clone(),
                to: value.to,
                cc: value.cc,
                subject: value.subject,
                body: value.body,
                ..Default::default()
            };
            self.composer = Some(ComposeState {
                owner,
                slot: DraftSlot::Link,
                draft,
                draft_dirty: true,
            });
            self.modal = 2;
            self.compose();
        }
    }

    async fn open_link_draft(&mut self) -> Result<()> {
        self.flush_draft().await?;
        let owner = self
            .active
            .as_ref()
            .context("请先配置邮箱账号")?
            .config
            .id
            .clone();
        let payload = self
            .db
            .draft_in(owner.clone(), DraftSlot::Link)
            .await?
            .context("没有链接草稿")?;
        let mut draft: Draft = serde_json::from_str(&payload)?;
        if !self
            .profiles
            .iter()
            .any(|(config, _)| config.id == draft.sender_id)
        {
            draft.sender_id = owner.clone();
        }
        self.composer = Some(ComposeState {
            owner,
            slot: DraftSlot::Link,
            draft,
            draft_dirty: false,
        });
        self.modal = 2;
        self.compose();
        Ok(())
    }

    fn compose(&mut self) {
        self.modal = 2;
        let Some(active) = &self.composer else { return };
        let form = DraftForm::from(&active.draft);
        let pending = active.draft.delivery_pending;
        let index = self
            .profiles
            .iter()
            .position(|(config, _)| config.id == active.draft.sender_id)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1);
        self.show_draft_attachments();
        post(&self.ui, move |window| {
            window.set_sender_index(index);
            window.set_draft(form);
            window.set_send_notice(if pending {
                "上一次投递结果未知。请确认是否已送达后再发送。".into()
            } else {
                Default::default()
            });
            window.set_modal(2);
        });
    }

    fn reply(&mut self, mode: i32) {
        let Some(mail) = &self.opened else { return };
        let Some(active) = &mut self.composer else {
            return;
        };
        let Some(id) = self.selection else { return };
        let sender = mail
            .reply_address
            .as_deref()
            .or(mail.sender_address.as_deref());
        let title = mail.subject.as_deref().unwrap_or_default();
        let mut draft = Draft {
            sender_id: active.owner.clone(),
            ..Draft::default()
        };
        if mode == 2 {
            draft.subject = if title
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("fwd:"))
            {
                title.into()
            } else {
                format!("Fwd: {title}")
            };
            draft.body = format!(
                "\n\n---------- 转发邮件 ----------\n发件人：{}\n主题：{}\n\n{}",
                mail.sender_address.as_deref().unwrap_or_default(),
                title,
                mail.text
            );
            draft.forward = Some(ForwardSource {
                account: active.owner.clone(),
                id,
                attachments: mail.attachments.clone(),
            });
        } else {
            let (to, cc) = if mode == 1 {
                let own = self
                    .profiles
                    .iter()
                    .find(|(config, _)| config.id == active.owner)
                    .map_or("", |(config, _)| config.email.as_str());
                mail_core::mail_headers::reply_all(
                    sender,
                    &mail.to_addresses,
                    &mail.cc_addresses,
                    own,
                )
            } else {
                let Some(sender) = sender else { return };
                (vec![sender.into()], vec![])
            };
            draft.to = to.join(", ");
            draft.cc = cc.join(", ");
            draft.subject = if title
                .get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("re:"))
            {
                title.into()
            } else {
                format!("Re: {title}")
            };
            draft.reply_id = mail
                .message_id
                .as_deref()
                .and_then(valid_reply_id)
                .unwrap_or_default();
            draft.references = mail.thread.reply_references();
        }
        if !active.draft.is_empty() {
            let same_forward = active
                .draft
                .forward
                .as_ref()
                .zip(draft.forward.as_ref())
                .is_some_and(|(old, new)| old.id == new.id && old.account == new.account);
            let same_reply = !draft.reply_id.is_empty() && active.draft.reply_id == draft.reply_id;
            if !same_forward && !same_reply {
                self.status("请先完成当前草稿，再回复或转发其他邮件");
                return;
            }
            if mode == 1 {
                active.draft.to = draft.to;
                active.draft.cc = draft.cc;
            }
            active.draft.sender_id = active.owner.clone();
        } else {
            active.draft = draft;
        }
        active.draft_dirty = true;
        self.compose();
    }

    async fn flush_draft(&mut self) -> Result<()> {
        if let Some(active) = &mut self.composer
            && active.draft_dirty
        {
            let value = if active.draft.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&active.draft)?)
            };
            self.db
                .save_draft_in(active.owner.clone(), active.slot, value)
                .await?;
            active.draft_dirty = false;
        }
        Ok(())
    }

    async fn send(&mut self, form: DraftForm) -> Result<()> {
        let active = self.composer.as_mut().context("请先配置邮箱账号")?;
        ensure!(!self.file_busy, "请先完成文件选择");
        attachment_total(&active.draft.attachments)?;
        let to = addresses(form.to.as_str());
        let cc = addresses(form.cc.as_str());
        ensure!(
            !to.is_empty() || !cc.is_empty(),
            "请输入至少一位收件人的邮箱地址"
        );
        let sender = self
            .profiles
            .iter()
            .find(|(config, _)| config.id == form.sender_id.as_str())
            .map(|(config, _)| config)
            .context("请选择可用的发件账号")?;
        // Keep the updated draft available if MIME preparation or enqueueing fails.
        active.draft.update_form(form);
        active.draft.delivery_pending = false;
        active.draft_dirty = true;
        let active = self.composer.as_ref().context("请先配置邮箱账号")?;
        let draft = &active.draft;
        let mail = PlainTextMail {
            from: sender.email.clone(),
            to,
            cc,
            subject: draft.subject.clone(),
            body: draft.body.clone(),
            in_reply_to: valid_reply_id(&draft.reply_id),
        };
        let mut options = MailOptions {
            markdown: draft.markdown,
            references: draft.references.clone(),
            ..Default::default()
        };
        if let Some(source) = &draft.forward
            && !source.attachments.is_empty()
        {
            let engine = self.engine(&source.account).context("原邮件账号已不可用")?;
            let ids = source
                .attachments
                .iter()
                .map(|part| part.content_index)
                .collect();
            options.forwarded = engine.forward_attachments(source.id, ids).await?;
        }
        let prepared = prepare_mail_with_options(mail, draft.attachments.clone(), options).await?;
        self.db
            .enqueue_from_slot(
                &sender.id,
                &active.owner,
                active.slot,
                draft.subject.clone(),
                serde_json::to_string(draft)?,
                prepared,
            )
            .await?;
        if let Some(active) = &mut self.composer {
            active.draft = Draft::default();
            active.draft_dirty = false;
        }
        self.next_delivery = tokio::time::Instant::now();
        post(&self.ui, |window| {
            window.set_sending(false);
            window.set_send_notice(Default::default());
            window.set_modal(0);
        });
        self.status("已加入发件箱");
        self.update_outbox().await;
        self.start_delivery().await;
        Ok(())
    }
    fn status(&self, status: impl Into<String>) {
        let status = status.into();
        post(&self.ui, move |window| window.set_status(status.into()));
    }

    async fn restore(&mut self) -> Result<()> {
        let keep_in_tray = self
            .db
            .desktop_value(DesktopKey::KeepInTray)
            .await?
            .as_deref()
            == Some("1");
        post(&self.ui, move |window| {
            window.set_keep_in_tray(keep_in_tray)
        });
        self.refresh_profiles().await?;
        // The desktop copy selects an ID only. Use one profile for both protocols.
        let selected = self
            .db
            .desktop_value(DesktopKey::ActiveAccount)
            .await?
            .and_then(|raw| serde_json::from_str::<AccountConfig>(&raw).ok())
            .map(|c| c.id);
        if let Some((config, _)) = self
            .profiles
            .iter()
            .find(|(c, _)| Some(&c.id) == selected.as_ref())
            .or(self.profiles.first())
            .cloned()
        {
            self.activate(config).await?;
        } else {
            self.status("添加账号以开始同步");
        }
        Ok(())
    }

    async fn activate(&mut self, config: AccountConfig) -> Result<()> {
        let auth = self.accounts.desktop_foreground(&config).await?;
        let imap = account::client(&config, self.accounts.credentials(), auth.clone())?;
        self.poll = PollSchedule::from_environment();
        let trash = self.db.desktop_value(DesktopKey::Trash(&config.id)).await?;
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
        self.batch_selection.clear();
        self.discover_on_poll = true;
        let form = account::form(Some(&config));
        let email = config.email.clone();
        self.active = Some(ActiveAccount {
            auth,
            config,
            imap,
            trash,
        });
        post(&self.ui, move |window| {
            window.set_account(email.into());
            window.set_account_form(form);
        });
        self.refresh().await?;
        self.update_outbox().await;
        self.next_delivery = tokio::time::Instant::now();
        self.start_sync(true);
        Ok(())
    }

    // Filters, paging and grouping do not change folders or the open message.
    async fn refresh_list(&mut self) {
        match self.list_update().await {
            Ok(update) => post(&self.ui, update),
            Err(error) => self.status(format!("无法读取本地邮件：{error:#}")),
        }
    }

    async fn list_update(&mut self) -> Result<impl FnOnce(AppWindow) + Send + use<>> {
        let account = self
            .active
            .as_ref()
            .map_or("", |active| active.config.id.as_str());
        let load = async |offset| -> Result<Vec<InboxItem>> {
            if self.threaded && !self.multi_select {
                let folder = (!self.aggregate).then_some((account, self.folder.as_str()));
                Ok(self
                    .db
                    .conversation_page(folder, &self.query, self.unread, offset, PAGE + 1)
                    .await?)
            } else if self.aggregate {
                Ok(self
                    .db
                    .unified_inbox_filtered(&self.query, self.unread, offset, PAGE + 1)
                    .await?)
            } else {
                Ok(self
                    .db
                    .folder_page(
                        account,
                        &self.folder,
                        &self.query,
                        self.unread,
                        offset,
                        PAGE + 1,
                    )
                    .await?)
            }
        };
        let mut headers = load(self.offset).await?;
        if headers.is_empty() && self.offset > 0 {
            headers = load(0).await?;
            self.offset = 0;
        }
        let more = headers.len() > PAGE as usize;
        headers.truncate(PAGE as usize);
        let back = self.offset > 0;
        let messages = headers
            .iter()
            .map(|item| {
                let header = &item.header;
                MailRow {
                    source: if self.aggregate {
                        self.profiles
                            .iter()
                            .find(|(cfg, _)| cfg.id == item.account_id)
                            .map_or("", |(cfg, _)| cfg.email.as_str())
                            .into()
                    } else {
                        Default::default()
                    },
                    id: header.id.to_string().into(),
                    sender: sender(header).into(),
                    subject: subject(header).into(),
                    date: display_date(header.date, "%m/%d %H:%M").into(),
                    unread: !header.seen,
                    checked: self.batch_selection.contains_key(&header.id),
                    thread_count: i32::try_from(item.thread_count).unwrap_or(i32::MAX),
                    snippet: if header.body_cached {
                        let mut preview = String::with_capacity(header.snippet.len());
                        for word in header.snippet.split_whitespace() {
                            if !preview.is_empty() {
                                preview.push(' ');
                            }
                            preview.push_str(word);
                        }
                        preview.into()
                    } else {
                        "打开以读取正文".into()
                    },
                }
            })
            .collect();
        self.page = headers;
        let multi_select = self.multi_select;
        let selection_count = i32::try_from(self.batch_selection.len()).unwrap_or(i32::MAX);
        Ok(move |window: AppWindow| {
            window.set_multi_select(multi_select);
            window.set_selection_count(selection_count);
            window.set_messages(model(messages));
            window.set_more(more);
            window.set_back(back);
        })
    }

    async fn selection_update(&mut self) -> Result<impl FnOnce(&AppWindow) + Send + use<>> {
        let permanent = if let Some((owner, selected_folder)) = &self.selection_owner {
            self.db
                .desktop_value(DesktopKey::Trash(owner))
                .await?
                .is_none_or(|trash| folder_id(owner, &trash) == *selected_folder)
        } else {
            true
        };
        let unread = if let Some(id) = self.selection
            && let Some((owner, _)) = &self.selection_owner
        {
            match self.db.message_seen(owner, id).await? {
                Some(seen) => Some(!seen),
                None => {
                    self.clear_open();
                    None
                }
            }
        } else {
            None
        };
        Ok(move |window: &AppWindow| {
            window.set_delete_permanent(permanent);
            if let Some(unread) = unread {
                window.set_unread(unread);
            }
        })
    }

    async fn refresh(&mut self) -> Result<()> {
        let folders = if self.aggregate {
            vec![]
        } else {
            let account = self
                .active
                .as_ref()
                .map_or("", |active| active.config.id.as_str());
            self.db.folders(account).await?
        };
        let rows = folders
            .iter()
            .map(|row| FolderRow {
                id: row.folder.id.as_str().into(),
                name: row.folder.display_name.as_str().into(),
                unread: if row.unread == 0 {
                    Default::default()
                } else {
                    row.unread.to_string().into()
                },
            })
            .collect();
        self.folders = folders.into_iter().map(|row| row.folder).collect();
        let name = if self.aggregate {
            "全部收件箱".into()
        } else {
            self.folders
                .iter()
                .find(|folder| folder.id == self.folder)
                .map(|folder| folder.display_name.clone())
                .unwrap_or_default()
        };
        let folder = self.folder.clone();
        let update_selection = self.selection_update().await?;
        let configured = !self.profiles.is_empty();
        let account_label = self
            .active
            .as_ref()
            .map(|active| active.config.email.clone())
            .unwrap_or_default();
        self.publish_accounts().await?;
        let update_list = self.list_update().await?;
        post(&self.ui, move |window| {
            window.set_configured(configured);
            window.set_account(account_label.into());
            window.set_folders(model(rows));
            window.set_folder_id(folder.into());
            window.set_folder_name(name.into());
            update_selection(&window);
            update_list(window);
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
        let active = self.composer.as_mut().context("请先配置邮箱账号")?;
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
        let Some(active) = &self.composer else { return };
        let mut rows: Vec<_> = active
            .draft
            .attachments
            .iter()
            .map(|file| AttachmentRow {
                id: Default::default(),
                name: file.filename().into(),
                detail: files::size_label(file.size_bytes).into(),
            })
            .collect();
        if let Some(source) = &active.draft.forward {
            rows.extend(source.attachments.iter().map(|item| AttachmentRow {
                id: Default::default(),
                name: item.filename.as_deref().unwrap_or("原邮件附件").into(),
                detail: format!("原邮件 · {}", attachment_size(item)).into(),
            }));
        }
        let total = attachment_total(&active.draft.attachments).map_or_else(
            |_| "附件超出发送限制".into(),
            |bytes| {
                let bytes = active
                    .draft
                    .forward
                    .iter()
                    .flat_map(|source| &source.attachments)
                    .fold(bytes, |total, item| total.saturating_add(item.size_bytes));
                format!("附件合计 {} / 16 MiB", files::size_label(bytes))
            },
        );
        post(&self.ui, move |window| {
            window.set_draft_attachments(model(rows));
            window.set_attachment_total(total.into());
        });
    }
}

async fn render_mail(
    db: &Storage,
    account: &str,
    id: i64,
    opened: mail_core::sync::OpenedMail,
    session: Weak<()>,
) -> Result<RenderedMail> {
    let history = db
        .conversation_history(account, id, 0, reading_tools::HISTORY_PAGE as u32 + 1)
        .await?;
    tokio::task::spawn_blocking(move || {
        ensure!(session.strong_count() != 0, "阅读会话已结束");
        let mail_core::sync::OpenedMail { mail, cache_hit } = opened;
        let (links, markup) = prepare_reader(
            mail.plain_text.as_deref(),
            mail.html.as_deref(),
            &mail.inline_images,
        );
        let markup = markup
            .unwrap_or_else(|| mail_core::parser::LayoutMarkup::plain_text(&mail.readable_text));
        Ok(RenderedMail {
            cache_hit,
            markup,
            mail,
            links,
            history,
        })
    })
    .await?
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

fn attachment_size(item: &mail_core::parser::ParsedAttachment) -> String {
    let label = files::size_label(item.size_bytes);
    if item.size_estimated {
        format!("约 {label}")
    } else {
        label
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_form_preserves_attachment_and_thread_metadata() {
        let mut draft = Draft {
            delivery_pending: true,
            attachments: vec![OutgoingAttachment {
                path: "fixture.pdf".into(),
                size_bytes: 42,
            }],
            references: vec!["<parent@example.test>".into()],
            forward: Some(ForwardSource {
                account: "fixture".into(),
                id: 3,
                attachments: vec![ParsedAttachment {
                    filename: None,
                    mime_type: "application/pdf".into(),
                    size_bytes: 123,
                    size_estimated: false,
                    content_index: 4,
                }],
            }),
            ..Draft::default()
        };
        let mut expected = draft.clone();
        let mut form = DraftForm::from(&draft);
        assert!(!draft.update_form(form.clone()));
        form.body = "更新正文".into();
        form.markdown = true;
        assert!(draft.update_form(form.clone()));
        expected.body = "更新正文".into();
        expected.markdown = true;
        assert!(draft == expected);
        assert!(!draft.update_form(form));
    }
}
