use super::*;
use crate::{imap_client::FolderKind, storage::DesktopKey};
use std::collections::BTreeMap;

pub const MAX_BATCH: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchAction {
    Seen(bool),
    Archive,
    Delete,
}

#[derive(Default)]
pub struct BatchResult {
    pub applied: Vec<i64>,
    pub failed: Vec<(i64, String)>,
}

impl SyncEngine {
    /// Apply one UID set per source mailbox and commit that mailbox only after
    /// the server acknowledges the change. Errors remain attributed to their rows.
    pub async fn batch(&self, ids: Vec<i64>, action: BatchAction) -> BatchResult {
        let mut result = BatchResult::default();
        let account = &self.imap.account_id;
        if ids.len() > MAX_BATCH {
            result.failed = ids
                .into_iter()
                .map(|id| (id, "一次最多处理 500 封邮件".into()))
                .collect();
            return result;
        }
        let destination = self.batch_destination(action).await;
        let destination = match destination {
            Ok(target) => target,
            Err(error) => {
                result.failed = ids.into_iter().map(|id| (id, error.to_string())).collect();
                return result;
            }
        };
        let mut groups: BTreeMap<(String, u32), Vec<(i64, u32)>> = BTreeMap::new();
        for id in ids {
            match self.storage.locate_message(account, id).await {
                Ok(state) => groups
                    .entry((state.remote_name, state.validity))
                    .or_default()
                    .push((id, state.uid)),
                Err(error) => result.failed.push((id, error.to_string())),
            }
        }
        for ((folder, validity), items) in groups {
            let ids = items.iter().map(|(id, _)| *id).collect::<Vec<_>>();
            let change = match action {
                BatchAction::Seen(seen) => MessageChange::Seen(seen),
                BatchAction::Delete => MessageChange::Delete {
                    trash: destination.clone(),
                },
                BatchAction::Archive => {
                    let Some(target) = destination.clone() else {
                        continue;
                    };
                    if target == folder {
                        result.applied.extend(ids);
                        continue;
                    }
                    MessageChange::Archive { target }
                }
            };
            let uids = items.into_iter().map(|(_, uid)| uid).collect();
            let seen = if let BatchAction::Seen(seen) = action {
                Some(seen)
            } else {
                None
            };
            let applied = async {
                self.imap
                    .change_message(folder.clone(), uids, validity, change)
                    .await?;
                self.storage
                    .finish_batch(account, folder, validity, ids.clone(), seen)
                    .await?;
                Ok::<_, SyncError>(())
            }
            .await;
            match applied {
                Ok(()) => result.applied.extend(ids),
                Err(error) => result
                    .failed
                    .extend(ids.into_iter().map(|id| (id, error.to_string()))),
            }
        }
        result
    }

    async fn batch_destination(&self, action: BatchAction) -> Result<Option<String>, SyncError> {
        let kind = match action {
            BatchAction::Seen(_) => return Ok(None),
            BatchAction::Archive => FolderKind::Archive,
            BatchAction::Delete => {
                if let Some(trash) = self
                    .storage
                    .desktop_value(DesktopKey::Trash(&self.imap.account_id))
                    .await?
                {
                    return Ok(Some(trash));
                }
                FolderKind::Trash
            }
        };
        let target = self
            .imap
            .action_folders()
            .await?
            .into_iter()
            .find(|folder| folder.selectable && folder.kind == kind)
            .map(|folder| folder.remote_name);
        if target.is_none() && kind == FolderKind::Archive {
            return Err(ServiceError::ArchiveFolderUnavailable.into());
        }
        Ok(target)
    }
}
