use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsMode {
    Implicit,
    StartTlsRequired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub tls: TlsMode,
}

/// The account ID identifies the keyring entries. Secrets never belong in this model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub imap: ServerConfig,
    pub smtp: ServerConfig,
}

/// Folder and message IDs are opaque, locally unique cache keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub account_id: String,
    pub display_name: String,
    pub remote_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSummary {
    pub id: String,
    pub folder_id: String,
    pub sender: String,
    pub subject: String,
    pub snippet: String,
    pub received_at: DateTime<Utc>,
    pub unread: bool,
}

impl MailSummary {
    pub fn matches_search(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        query.is_empty()
            || self.sender.to_lowercase().contains(&query)
            || self.subject.to_lowercase().contains(&query)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub id: String,
    /// Untrusted display label, never a destination path.
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailDetail {
    pub summary: MailSummary,
    pub recipients: Vec<String>,
    pub body_text: String,
    pub attachments: Vec<AttachmentMeta>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncStatus {
    Idle,
    Syncing,
    Failed { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_matches_sender_or_subject_and_ignores_case_and_outer_spaces() {
        let mail = MailSummary {
            id: "a".into(),
            folder_id: "inbox".into(),
            sender: "Kim".into(),
            subject: "周五 Review".into(),
            snippet: "正文片段".into(),
            received_at: DateTime::UNIX_EPOCH,
            unread: true,
        };
        for query in ["", "   ", " kiM ", "周五", "review"] {
            assert!(mail.matches_search(query));
        }
        assert!(!mail.matches_search("正文"));
    }
}
