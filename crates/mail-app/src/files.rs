use std::{path::PathBuf, time::Duration};

use anyhow::{Result, ensure};
use mail_core::{
    attachments::{SavedAttachment, safe_filename},
    smtp_client::OutgoingAttachment,
    sync::SyncEngine,
};
use rfd::AsyncFileDialog;

#[cfg(test)]
type SaveDialogHook = Box<dyn FnMut(String) -> Option<PathBuf> + Send>;

#[cfg(test)]
static SAVE_DIALOG_HOOK: std::sync::Mutex<Option<SaveDialogHook>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) fn set_save_dialog_hook(hook: Option<SaveDialogHook>) {
    *SAVE_DIALOG_HOOK.lock().unwrap_or_else(|e| e.into_inner()) = hook;
}

pub(crate) const TRANSFER_DEADLINE: Duration = Duration::from_secs(90);

pub async fn select_files() -> Result<Vec<OutgoingAttachment>> {
    let Some(selection) = AsyncFileDialog::new()
        .set_title("添加附件")
        .pick_files()
        .await
    else {
        return Ok(Vec::new());
    };
    ensure!(
        selection.len() <= mail_core::smtp_client::MAX_ATTACHMENTS,
        "每封邮件最多 12 个附件"
    );
    let paths: Vec<PathBuf> = selection
        .into_iter()
        .map(|file| file.path().to_owned())
        .collect();
    Ok(tokio::task::spawn_blocking(move || {
        paths
            .into_iter()
            .map(OutgoingAttachment::inspect)
            .collect::<Result<_, _>>()
    })
    .await??)
}

pub async fn save_file(
    engine: SyncEngine,
    id: i64,
    part: u32,
    filename: String,
) -> Result<Option<SavedAttachment>> {
    let suggestion = safe_filename(&filename);
    #[cfg(test)]
    let hooked = {
        let mut guard = SAVE_DIALOG_HOOK.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_mut().map(|hook| hook(suggestion.clone()))
    };
    #[cfg(test)]
    let selected = if let Some(choice) = hooked {
        choice
    } else {
        let initial = AsyncFileDialog::new()
            .set_title("保存邮件附件")
            .set_file_name(suggestion);
        initial
            .save_file()
            .await
            .map(|selection| selection.path().to_owned())
    };
    #[cfg(not(test))]
    let selected = {
        let initial = AsyncFileDialog::new()
            .set_title("保存邮件附件")
            .set_file_name(suggestion);
        initial
            .save_file()
            .await
            .map(|selection| selection.path().to_owned())
    };
    let Some(path) = selected else {
        return Ok(None);
    };
    let exists = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || path.try_exists()).await??
    };
    ensure!(!exists, "目标文件已存在，请选择另一个文件名");
    Ok(Some(engine.save_attachment_as(id, part, path).await?))
}

pub fn size_label(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}
