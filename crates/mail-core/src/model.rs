use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::providers::{SecurityMode, detect_provider_by_email, requires_imap_id_for_host};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub tls: SecurityMode,
}

/// The account ID identifies the keyring entries. Secrets never belong in this model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredAccountConfig")]
pub struct AccountConfig {
    pub id: String,
    pub display_name: String,
    pub email: String,
    pub imap: ServerConfig,
    pub smtp: ServerConfig,
    pub provider_id: Option<String>,
    pub imap_security: SecurityMode,
    pub smtp_security: SecurityMode,
    pub requires_imap_id: bool,
    pub smtp_auto_saves_sent: bool,
    pub disable_sent_copy: bool,
}

// Existing desktop profiles store the protocol settings as JSON in desktop_values.
// Older payloads only carry the security modes inside the server configurations.
#[derive(Deserialize)]
struct StoredAccountConfig {
    id: String,
    display_name: String,
    email: String,
    imap: ServerConfig,
    smtp: ServerConfig,
    provider_id: Option<String>,
    imap_security: Option<SecurityMode>,
    smtp_security: Option<SecurityMode>,
    requires_imap_id: Option<bool>,
    smtp_auto_saves_sent: Option<bool>,
    #[serde(default)]
    disable_sent_copy: bool,
}

impl From<StoredAccountConfig> for AccountConfig {
    fn from(stored: StoredAccountConfig) -> Self {
        let mut imap = stored.imap;
        let mut smtp = stored.smtp;
        imap.tls = stored.imap_security.unwrap_or(imap.tls);
        smtp.tls = stored.smtp_security.unwrap_or(smtp.tls);
        let legacy_preset = detect_provider_by_email(&stored.email).filter(|preset| {
            preset.imap_host.eq_ignore_ascii_case(&imap.host)
                && preset.smtp_host.eq_ignore_ascii_case(&smtp.host)
        });
        let provider_id =
            if stored.requires_imap_id.is_none() && stored.smtp_auto_saves_sent.is_none() {
                stored
                    .provider_id
                    .or_else(|| legacy_preset.map(|preset| preset.id.into()))
            } else {
                stored.provider_id
            };
        Self {
            id: stored.id,
            display_name: stored.display_name,
            email: stored.email,
            provider_id,
            imap_security: imap.tls,
            smtp_security: smtp.tls,
            requires_imap_id: stored
                .requires_imap_id
                .unwrap_or_else(|| requires_imap_id_for_host(&imap.host)),
            smtp_auto_saves_sent: stored
                .smtp_auto_saves_sent
                .unwrap_or_else(|| legacy_preset.is_some_and(|preset| preset.smtp_auto_saves_sent)),
            disable_sent_copy: stored.disable_sent_copy,
            imap,
            smtp,
        }
    }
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
