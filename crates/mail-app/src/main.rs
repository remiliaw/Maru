#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod backend;
mod files;
#[cfg(windows)]
mod icon;
mod instance;
#[cfg(test)]
mod integration_tests;
mod mailto;
mod notifications;
mod poll;
#[cfg(windows)]
mod windows_theme;

use std::thread;

use anyhow::{Context, Result, anyhow};
use mail_core::credentials::Secret;
use slint::{CloseRequestResponse, ComponentHandle};
use tokio::{runtime::Builder, sync::mpsc};

use backend::BackendCommand;

slint::include_modules!();

fn connect(window: &AppWindow, commands: mpsc::Sender<BackendCommand>) {
    let ui = window.as_weak();
    let bind = move |command| {
        if let Err(error) = commands.try_send(command) {
            let message = match &error {
                mpsc::error::TrySendError::Full(_) => "后台正忙，请稍后重试",
                mpsc::error::TrySendError::Closed(_) => "后台服务已停止",
            };
            if let Some(window) = ui.upgrade() {
                window.set_status(message.into());
                match error.into_inner() {
                    BackendCommand::ReadingSize(pending) => {
                        pending.take();
                    }
                    BackendCommand::Send(_) => {
                        window.set_sending(false);
                        window.set_send_notice(message.into());
                    }
                    BackendCommand::Verify(..)
                    | BackendCommand::Save(..)
                    | BackendCommand::Authorize(..)
                    | BackendCommand::RemoveAccount => {
                        window.set_authorizing(false);
                        window.set_account_busy(false);
                        window.set_account_notice(message.into());
                    }
                    BackendCommand::ClearLocalCache => {
                        window.set_cache_busy(false);
                    }
                    _ => {}
                }
            }
        }
    };
    let handlers = bind.clone();
    window.on_choose_folder(move |id| handlers(BackendCommand::Folder(id.into())));
    let handlers = bind.clone();
    // Coalesce edits before they consume backend queue slots. Clearing the
    // search or changing the unread filter should still take effect immediately.
    let search_timer = slint::Timer::default();
    let unread_filter = std::cell::Cell::new(false);
    window.on_filter_mail(move |query, unread| {
        let filter_changed = unread_filter.replace(unread) != unread;
        if query.is_empty() || filter_changed {
            search_timer.stop();
            handlers(BackendCommand::Filter(query.into(), unread));
        } else {
            let send = handlers.clone();
            search_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(150),
                move || send(BackendCommand::Filter(query.as_str().to_owned(), unread)),
            );
        }
    });
    let handlers = bind.clone();
    window.on_mail_page(move |direction| handlers(BackendCommand::Page(direction)));
    let handlers = bind.clone();
    window.on_sync_mail(move || handlers(BackendCommand::Sync));
    let handlers = bind.clone();
    window.on_compose(move || handlers(BackendCommand::Compose));
    let handlers = bind.clone();
    window.on_select_mail(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::Open(id));
        }
    });
    let handlers = bind.clone();
    window.on_reader_suspended(move |hidden| handlers(BackendCommand::ReaderSuspended(hidden)));
    let handlers = bind.clone();
    let pending = std::sync::Arc::new(backend::PendingSize::default());
    window.on_reading_size(move |w, h, scale| {
        if pending.update(w, h, scale) {
            handlers(BackendCommand::ReadingSize(pending.clone()));
        }
    });
    let handlers = bind.clone();
    window.on_reading_theme_changed(move |dark| handlers(BackendCommand::ReadingTheme(dark)));
    bind(BackendCommand::ReadingTheme(window.get_reading_dark()));
    let handlers = bind.clone();
    window.on_reply_mail(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::Reply(id));
        }
    });
    let handlers = bind.clone();
    window.on_mark_mail(move |id, seen| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::Seen(id, seen));
        }
    });
    let handlers = bind.clone();
    window.on_delete_mail(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::Delete(id));
        }
    });
    let handlers = bind.clone();
    window.on_show_html(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::Browser(id));
        }
    });
    let handlers = bind.clone();
    window.on_load_remote_images(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::LoadRemoteImages(id));
        }
    });
    let handlers = bind.clone();
    window.on_verify_account(move |form, secret| {
        handlers(BackendCommand::Verify(form, Secret::new(secret.into())))
    });
    let handlers = bind.clone();
    window.on_save_account(move |form, secret| {
        handlers(BackendCommand::Save(form, Secret::new(secret.into())))
    });
    let handlers = bind.clone();
    window.on_draft_changed(move |draft| handlers(BackendCommand::Draft(draft)));
    let handlers = bind.clone();
    window.on_choose_attachments(move || handlers(BackendCommand::AddAttachments));
    let handlers = bind.clone();
    window.on_remove_attachment(move |index| {
        if let Ok(index) = usize::try_from(index) {
            handlers(BackendCommand::RemoveAttachment(index));
        }
    });
    let handlers = bind.clone();
    window.on_save_attachment(move |id, part| {
        if let (Ok(id), Ok(part)) = (id.parse(), part.parse()) {
            handlers(BackendCommand::SaveAttachment(id, part));
        }
    });
    let handlers = bind.clone();
    window.on_confirm_save_attachment(move || handlers(BackendCommand::ConfirmSaveAttachment));
    let handlers = bind.clone();
    window.on_cancel_save_attachment(move || handlers(BackendCommand::CancelSaveAttachment));
    let handlers = bind.clone();
    window.on_discard_draft(move || handlers(BackendCommand::DiscardDraft));
    let handlers = bind.clone();
    window.on_show_outbox(move || handlers(BackendCommand::ShowOutbox));
    let handlers = bind.clone();
    window.on_retry_delivery(move |id, confirm| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::RetryDelivery(id, confirm));
        }
    });
    let handlers = bind.clone();
    window.on_keep_in_tray_changed(move |enabled| handlers(BackendCommand::KeepInTray(enabled)));
    let handlers = bind.clone();
    window.on_account_view(move |id| handlers(BackendCommand::AccountView(id.into())));
    let handlers = bind.clone();
    window.on_account_settings(move |add| handlers(BackendCommand::AccountSettings(add)));
    let handlers = bind.clone();
    window.on_remove_account(move || handlers(BackendCommand::RemoveAccount));
    let handlers = bind.clone();
    window.on_authorize_account(move |form| handlers(BackendCommand::Authorize(form)));
    let handlers = bind.clone();
    window.on_cancel_authorization(move || handlers(BackendCommand::CancelAuthorization));
    let handlers = bind.clone();
    window.on_thread_view(move |grouped| handlers(BackendCommand::ThreadView(grouped)));
    let handlers = bind.clone();
    window.on_history_open(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::HistoryOpen(id));
        }
    });
    let handlers = bind.clone();
    window.on_history_page(move |direction| handlers(BackendCommand::HistoryPage(direction)));
    let handlers = bind.clone();
    window.on_compose_reply(move |id, mode| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::ComposeReply(id, mode));
        }
    });
    let handlers = bind.clone();
    window.on_inline_open(move |id, part| {
        if let (Ok(id), Ok(part)) = (id.parse(), part.parse()) {
            handlers(BackendCommand::InlineImage(id, part));
        }
    });
    let handlers = bind.clone();
    window.on_inspect_link(move |id, index| {
        if let (Ok(id), Ok(index)) = (id.parse(), usize::try_from(index)) {
            handlers(BackendCommand::InspectLink(id, index));
        }
    });
    let handlers = bind.clone();
    window.on_open_link(move || handlers(BackendCommand::OpenLink));
    let handlers = bind.clone();
    window.on_multi_select_changed(move |enabled| handlers(BackendCommand::MultiSelect(enabled)));
    let handlers = bind.clone();
    window.on_toggle_selection(move |id| {
        if let Ok(id) = id.parse() {
            handlers(BackendCommand::ToggleSelection(id));
        }
    });
    let handlers = bind.clone();
    window.on_batch_mail(move |action| {
        use mail_core::sync::BatchAction;
        let action = match action {
            0 => BatchAction::Seen(true),
            1 => BatchAction::Seen(false),
            2 => BatchAction::Archive,
            3 => BatchAction::Delete,
            _ => return,
        };
        handlers(BackendCommand::Batch(action));
    });
    let handlers = bind.clone();
    window.on_open_cache_privacy(move || handlers(BackendCommand::ShowCachePrivacy));
    let handlers = bind.clone();
    window.on_cache_retention_changed(move |index| {
        if let Ok(idx) = usize::try_from(index)
            && let Some(&days) = mail_core::storage::RETENTION_PRESETS.get(idx)
        {
            handlers(BackendCommand::SetCacheRetention(days));
        }
    });
    let handlers = bind.clone();
    window.on_clear_local_cache(move || handlers(BackendCommand::ClearLocalCache));
    let handlers = bind.clone();
    window.on_modal_changed(move |modal| handlers(BackendCommand::ModalChanged(modal)));
    let handlers = bind.clone();
    window.on_link_draft(move || handlers(BackendCommand::LinkDraft));
    window.on_send_mail(move |draft| bind(BackendCommand::Send(draft)));
}

fn configure_tray(window: &AppWindow) -> Result<MaruTray> {
    let tray = MaruTray::new().context("创建系统托盘失败")?;
    let weak = window.as_weak();
    tray.on_open(move || {
        if let Some(window) = weak.upgrade()
            && window.show().is_ok()
        {
            #[cfg(windows)]
            icon::apply_taskbar(&window);
            window.window().set_minimized(false);
            window.invoke_reader_suspended(false);
        }
    });
    let weak = window.as_weak();
    tray.on_sync(move || {
        if let Some(window) = weak.upgrade() {
            window.invoke_sync_mail();
        }
    });
    tray.on_exit(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = window.as_weak();
    window.window().on_close_requested(move || {
        if let Some(window) = weak.upgrade().filter(|w| w.get_keep_in_tray()) {
            window.invoke_reader_suspended(true);
        } else {
            let _ = slint::quit_event_loop();
        }
        CloseRequestResponse::HideWindow
    });
    Ok(tray)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|error| anyhow!("初始化日志失败：{error}"))?;
    let uri = std::env::args_os().skip(1).find_map(|arg| {
        let value = arg.into_string().ok()?;
        value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mailto:"))
            .then_some(value)
    });
    let activation = uri.as_deref().map(mailto::parse).transpose()?;
    let instance = match instance::start(&backend::data_directory()?, uri.as_deref())? {
        instance::Startup::Forwarded => return Ok(()),
        instance::Startup::Primary(instance) => instance,
    };
    #[cfg(windows)]
    icon::configure_app_user_model_id();
    let window = AppWindow::new().context("创建主窗口失败")?;
    #[cfg(windows)]
    window.set_use_small_window_icon(true);
    window.set_provider_names(account::provider_names());
    window.on_update_provider(account::update_provider);
    let (commands, receiver) = mpsc::channel(64);
    connect(&window, commands.clone());
    if let Some(activation) = activation {
        commands
            .try_send(BackendCommand::Activation(Some(activation)))
            .map_err(|_| anyhow!("无法打开邮件链接"))?;
    }
    let mut listener = instance
        .listen(move |value| commands.try_send(BackendCommand::Activation(value)).is_ok())?;
    let tray = configure_tray(&window)?;
    #[cfg(windows)]
    windows_theme::connect(&window);
    window.show().context("显示主窗口失败")?;
    #[cfg(windows)]
    {
        windows_theme::apply(&window);
        // The first show can queue native window creation for the event loop.
        let weak = window.as_weak();
        slint::invoke_from_event_loop(move || {
            if let Some(window) = weak.upgrade() {
                icon::apply_taskbar(&window);
            }
        })
        .context("安排任务栏图标更新失败")?;
    }

    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .context("创建后台运行时失败")?;
    let weak = window.as_weak();
    let worker = thread::Builder::new()
        .name("maru-backend".into())
        .spawn(move || runtime.block_on(backend::run(weak, receiver)))
        .context("启动后台线程失败")?;
    let result = slint::run_event_loop_until_quit();
    let _instance_guard = listener.stop();
    drop(tray);
    let _ = window.hide();
    drop(window);
    worker.join().map_err(|_| anyhow!("后台线程意外终止"))?;
    result.context("窗口事件循环失败")
}
