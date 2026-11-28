use thiserror::Error;

use crate::{Folder, MailDetail, MailSummary, SyncStatus};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MailError {
    #[error("找不到文件夹")]
    FolderNotFound,
    #[error("找不到邮件")]
    MessageNotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendCommand {
    AddAccount {
        config: Box<crate::AccountConfig>,
        oauth: Option<OAuthProvider>,
    },
    SwitchAccount {
        account_id: String,
    },
    RemoveAccount {
        account_id: String,
    },
    StartOAuth {
        account_id: String,
    },
    CancelOAuth {
        account_id: String,
    },
    SyncAccount {
        account_id: String,
    },
    ListMail {
        folder_id: String,
        query: String,
    },
    OpenMail {
        id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendEvent {
    AccountAdded {
        account_id: String,
    },
    AccountSwitched {
        account_id: String,
    },
    AccountRemoved {
        account_id: String,
    },
    AccountSync {
        account_id: String,
        status: SyncStatus,
        retry_in_seconds: Option<u64>,
    },
    OAuthProgress {
        account_id: String,
        phase: OAuthPhase,
    },
    ReauthorizationRequired {
        account_id: String,
    },
    AccountError {
        account_id: String,
        message: String,
    },
    MailListed {
        folder: Folder,
        items: Vec<MailSummary>,
    },
    MailOpened(MailDetail),
    SyncStatusChanged(SyncStatus),
    Failed(MailError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OAuthProvider {
    Google,
    Microsoft,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthPhase {
    WaitingForBrowser,
    ExchangingCode,
    Authorized,
    Cancelled,
    TimedOut,
    Failed,
}
