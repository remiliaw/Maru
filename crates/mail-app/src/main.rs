#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod backend;
mod files;
mod poll;

use std::thread;

use anyhow::{Context, Result, anyhow};
use mail_core::credentials::Secret;
use slint::ComponentHandle;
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
                    BackendCommand::Send(_) => {
                        window.set_sending(false);
                        window.set_send_notice(message.into());
                    }
                    BackendCommand::Verify(..) | BackendCommand::Save(..) => {
                        window.set_account_busy(false);
                        window.set_account_notice(message.into());
                    }
                    _ => {}
                }
            }
        }
    };
    let handlers = bind.clone();
    window.on_choose_folder(move |id| handlers(BackendCommand::Folder(id.into())));
    let handlers = bind.clone();
    window.on_filter_mail(move |query, unread| {
        handlers(BackendCommand::Filter(query.into(), unread))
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
    window.on_send_mail(move |draft| bind(BackendCommand::Send(draft)));
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|error| anyhow!("初始化日志失败：{error}"))?;
    let window = AppWindow::new().context("创建主窗口失败")?;
    let (commands, receiver) = mpsc::channel(64);
    connect(&window, commands);

    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .context("创建后台运行时失败")?;
    let weak = window.as_weak();
    let worker = thread::Builder::new()
        .name("maru-backend".into())
        .spawn(move || runtime.block_on(backend::run(weak, receiver)))
        .context("启动后台线程失败")?;
    let result = window.run();
    drop(window);
    worker.join().map_err(|_| anyhow!("后台线程意外终止"))?;
    result.context("窗口事件循环失败")
}
