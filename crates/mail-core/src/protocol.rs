use thiserror::Error;

use crate::{Folder, MailDetail, MailSummary, SyncStatus};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MailError {
    #[error("找不到文件夹")]
    FolderNotFound,
    #[error("找不到邮件")]
    MessageNotFound,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BackendCommand {
    ListMail { folder_id: String, query: String },
    OpenMail { id: String },
}

#[derive(Debug, PartialEq, Eq)]
pub enum BackendEvent {
    MailListed {
        folder: Folder,
        items: Vec<MailSummary>,
    },
    MailOpened(MailDetail),
    SyncStatusChanged(SyncStatus),
    Failed(MailError),
}
