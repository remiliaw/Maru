//! Account workers share a SQLite actor but never share a network queue or retry timer.
mod poll;
pub use poll::PollSchedule;

use crate::{
    AccountConfig, BackendCommand, BackendEvent, Folder, OAuthProvider, ServiceError, SyncStatus,
    credentials::{AuthMethod, CredentialService, CredentialStore, KeyringCredentialStore},
    imap_client::ImapClient,
    oauth::{Binding, Grant, OAuthAccount, OAuthConfig, OAuthError},
    storage::{Storage, StorageError},
    sync::{SyncEngine, SyncError},
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error("找不到指定邮箱账号")]
    Missing,
    #[error("邮箱账号已经存在")]
    Duplicate,
    #[error("邮箱账号没有配置 OAuth 授权")]
    NotOAuth,
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Service(#[from] ServiceError),
    #[error(transparent)]
    OAuth(#[from] OAuthError),
}

struct Account {
    config: AccountConfig,
    imap: ImapClient,
    provider: Option<OAuthProvider>,
    auth: AuthMethod,
    wake: mpsc::Sender<()>,
    worker: JoinHandle<()>,
    login: Option<(oneshot::Sender<()>, JoinHandle<()>)>,
}

impl Drop for Account {
    fn drop(&mut self) {
        self.worker.abort();
        if let Some((_, task)) = self.login.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests;

pub struct AccountScheduler {
    db: Storage,
    credentials: Arc<dyn CredentialStore>,
    events: broadcast::Sender<BackendEvent>,
    accounts: BTreeMap<String, Account>,
    selected: Option<String>,
    interval: Duration,
    oauth_env_file: Option<PathBuf>,
}

impl AccountScheduler {
    pub fn new(db: Storage, interval: Duration) -> Self {
        Self {
            db,
            credentials: Arc::new(KeyringCredentialStore),
            events: broadcast::channel(256).0,
            accounts: BTreeMap::new(),
            selected: None,
            interval: interval.clamp(Duration::from_secs(1), Duration::from_secs(3600)),
            oauth_env_file: None,
        }
    }

    pub fn credentials(&self) -> Arc<dyn CredentialStore> {
        self.credentials.clone()
    }

    pub fn with_credentials(mut self, store: Arc<dyn CredentialStore>) -> Self {
        self.credentials = store;
        self
    }

    pub fn with_oauth_env_file(mut self, path: Option<PathBuf>) -> Self {
        self.oauth_env_file = path;
        self
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BackendEvent> {
        self.events.subscribe()
    }
    pub fn selected(&self) -> Option<&str> {
        self.selected.as_deref()
    }
    /// The SMTP caller uses the same credential lifecycle (including refresh rotation) as IMAP.
    pub fn authentication(&self, id: &str) -> Result<AuthMethod, SchedulerError> {
        Ok(self
            .accounts
            .get(id)
            .ok_or(SchedulerError::Missing)?
            .auth
            .clone())
    }

    pub fn imap(&self, id: &str) -> Option<ImapClient> {
        self.accounts.get(id).map(|entry| entry.imap.clone())
    }

    pub fn oauth_account(
        &self,
        config: &AccountConfig,
        provider: OAuthProvider,
    ) -> Result<Arc<OAuthAccount>, OAuthError> {
        let oauth = OAuthConfig::from_env(provider).or_else(|error| {
            self.oauth_env_file.as_deref().map_or(Err(error), |path| {
                OAuthConfig::from_env_file(provider, path)
            })
        })?;
        OAuthAccount::new(config, self.credentials.clone(), oauth, self.events.clone())
            .map(Arc::new)
    }

    pub async fn trusted(
        &self,
        profile: &AccountConfig,
        provider: Option<OAuthProvider>,
    ) -> Result<bool, OAuthError> {
        Binding::new(profile, provider)
            .trusted(self.credentials.clone())
            .await
    }

    pub async fn save_authorized(
        &self,
        config: &AccountConfig,
        provider: Option<OAuthProvider>,
        grant: Option<Grant>,
    ) -> Result<(), SchedulerError> {
        Grant::persist(
            &self.db,
            self.credentials.clone(),
            config,
            provider,
            grant,
            true,
        )
        .await
    }

    pub async fn restore(&mut self) -> Result<(), SchedulerError> {
        let selected = self
            .db
            .desktop_value(crate::storage::DesktopKey::ActiveAccount)
            .await?
            .and_then(|raw| serde_json::from_str::<AccountConfig>(&raw).ok())
            .map(|config| config.id);
        self.restore_workers(None).await?;
        self.selected = selected
            .filter(|id| self.accounts.contains_key(id))
            .or_else(|| self.accounts.keys().next().cloned());
        Ok(())
    }

    async fn restore_workers(
        &mut self,
        foreground: Option<&AccountConfig>,
    ) -> Result<Option<OAuthProvider>, SchedulerError> {
        let mut current = None;
        for (config, provider) in self.db.profiles().await? {
            let id = config.id.clone();
            if let Some(expected) = foreground
                && expected.id == id
            {
                if expected != &config {
                    return Err(StorageError::Profile.into());
                }
                current = Some(provider);
                continue;
            }
            if self
                .accounts
                .get(&id)
                .is_some_and(|a| a.config == config && a.provider == provider)
            {
                continue;
            }
            if let Some(old) = self.accounts.remove(&id) {
                old.imap.retire();
            }
            match self.worker(config, provider) {
                Ok(entry) => {
                    let _ = entry.wake.try_send(());
                    self.accounts.insert(id, entry);
                }
                Err(err) => {
                    let _ = self.events.send(BackendEvent::AccountError {
                        account_id: id,
                        message: err.to_string(),
                    });
                }
            }
        }
        if foreground.is_some() && current.is_none() {
            return Err(SchedulerError::Missing);
        }
        Ok(current.flatten())
    }

    fn auth(&self, config: &AccountConfig, provider: Option<OAuthProvider>) -> AuthMethod {
        match provider {
            Some(provider) => self
                .oauth_account(config, provider)
                .map_or(AuthMethod::UnconfiguredOAuth, AuthMethod::ManagedOAuth),
            None => AuthMethod::BoundPassword(Arc::new(Binding::new(config, None))),
        }
    }

    /// The desktop owns foreground folder discovery and notifications. Let the other accounts
    /// keep polling their own inbox, without starting a second sync for the visible account.
    pub async fn desktop_foreground(
        &mut self,
        config: &AccountConfig,
    ) -> Result<AuthMethod, SchedulerError> {
        self.accounts.remove(&config.id);
        let provider = self.restore_workers(Some(config)).await?;
        Ok(self.auth(config, provider))
    }

    fn worker(
        &self,
        config: AccountConfig,
        provider: Option<OAuthProvider>,
    ) -> Result<Account, SchedulerError> {
        let auth = self.auth(&config, provider);
        let imap = ImapClient::spawn_with_client_id(
            config.imap.clone(),
            config.id.clone(),
            self.credentials.clone(),
            auth.clone(),
            Duration::from_secs(18),
            config.requires_imap_id,
        )?;
        let engine = SyncEngine::new(self.db.clone(), imap.clone());
        let db = self.db.clone();
        let id = config.id.clone();
        let folder = Folder {
            id: format!("{id}|INBOX"),
            account_id: id.clone(),
            remote_name: "INBOX".into(),
            display_name: "收件箱".into(),
        };
        let (wake, mut rx) = mpsc::channel(1);
        let interval = self.interval;
        let events = self.events.clone();
        let worker = tokio::spawn(async move {
            if rx.recv().await.is_none() {
                return;
            }
            poll_account(&id, interval, events, rx, || async {
                // A migrated cache may use a different local ID for this remote folder.
                let folder_id = if let Some(existing) = db.inbox_id(&id).await? {
                    existing
                } else {
                    db.save_folder(folder.clone()).await?;
                    folder.id.clone()
                };
                engine.sync_folder(&folder_id).await?;
                Ok(())
            })
            .await
        });
        Ok(Account {
            config,
            imap,
            provider,
            auth,
            wake,
            worker,
            login: None,
        })
    }

    /// Route account commands from the UI command channel. Reading and opening mail are
    /// returned to the caller's view controller, which owns selection and pagination.
    pub async fn handle(
        &mut self,
        command: BackendCommand,
    ) -> Result<Option<BackendCommand>, SchedulerError> {
        use BackendCommand::*;
        match command {
            AddAccount { config, oauth } => {
                let id = config.id.clone();
                if self.accounts.contains_key(&id) {
                    return Err(SchedulerError::Duplicate);
                }
                let select = self.selected.is_none();
                let entry = self.worker(*config, oauth)?;
                self.db.save_profile(&entry.config, oauth, select).await?;
                let _ = entry.wake.try_send(());
                self.accounts.insert(id.clone(), entry);
                let _ = self.events.send(BackendEvent::AccountAdded {
                    account_id: id.clone(),
                });
                if select {
                    self.selected = Some(id.clone());
                    let _ = self
                        .events
                        .send(BackendEvent::AccountSwitched { account_id: id });
                }
            }
            SwitchAccount { account_id } => self.select(account_id).await?,
            RemoveAccount { account_id } => {
                if !self.accounts.contains_key(&account_id)
                    && !self
                        .db
                        .profiles()
                        .await?
                        .iter()
                        .any(|(config, _)| config.id == account_id)
                {
                    return Err(SchedulerError::Missing);
                }
                let mut entry = self.accounts.remove(&account_id);
                if let Some((cancel, task)) = entry.as_mut().and_then(|e| e.login.take()) {
                    let _ = cancel.send(());
                    task.await.map_err(|_| ServiceError::WorkerUnavailable)?;
                }
                if let Some(entry) = &entry {
                    entry.worker.abort();
                    entry.imap.retire();
                    if let AuthMethod::ManagedOAuth(oauth) = &entry.auth {
                        oauth.forget().await?;
                    }
                }
                if !entry
                    .as_ref()
                    .is_some_and(|entry| matches!(entry.auth, AuthMethod::ManagedOAuth(_)))
                {
                    OAuthAccount::clear_saved(account_id.clone(), self.credentials.clone()).await?;
                }
                let id = account_id.clone();
                let store = self.credentials.clone();
                tokio::task::spawn_blocking(move || {
                    for service in [CredentialService::Imap, CredentialService::Smtp] {
                        store.delete(&id, service)?;
                    }
                    Ok::<_, ServiceError>(())
                })
                .await
                .map_err(|_| ServiceError::WorkerUnavailable)??;
                self.db.remove_account(&account_id).await?;
                let switch = self.selected.as_ref() == Some(&account_id);
                let _ = self
                    .events
                    .send(BackendEvent::AccountRemoved { account_id });
                if switch {
                    self.selected = None;
                    if let Some(id) = self.accounts.keys().next().cloned() {
                        self.select(id).await?;
                    }
                }
            }
            StartOAuth { account_id } => {
                let entry = self
                    .accounts
                    .get_mut(&account_id)
                    .ok_or(SchedulerError::Missing)?;
                let AuthMethod::ManagedOAuth(oauth) = &entry.auth else {
                    return Err(SchedulerError::NotOAuth);
                };
                if entry
                    .login
                    .as_ref()
                    .is_some_and(|(_, task)| !task.is_finished())
                {
                    return Ok(None);
                }
                let oauth = oauth.clone();
                let db = self.db.clone();
                let config = entry.config.clone();
                let provider = entry.provider;
                let store = self.credentials.clone();
                let wake = entry.wake.clone();
                let events = self.events.clone();
                let (cancel, rx) = oneshot::channel();
                entry.login = Some((
                    cancel,
                    tokio::spawn(async move {
                        let result = async {
                            let grant = oauth
                                .authorize_until(async {
                                    let _ = rx.await;
                                })
                                .await?;
                            Grant::persist(&db, store, &config, provider, Some(grant), false).await
                        }
                        .await;
                        match result {
                            Ok(()) => {
                                let _ = wake.try_send(());
                            }
                            Err(err) => {
                                let _ = events.send(BackendEvent::AccountError {
                                    account_id,
                                    message: err.to_string(),
                                });
                            }
                        }
                    }),
                ));
            }
            CancelOAuth { account_id } => {
                let entry = self
                    .accounts
                    .get_mut(&account_id)
                    .ok_or(SchedulerError::Missing)?;
                if let Some((cancel, task)) = entry.login.take() {
                    let _ = cancel.send(());
                    task.await.map_err(|_| ServiceError::WorkerUnavailable)?;
                }
            }
            SyncAccount { account_id } => {
                let entry = self
                    .accounts
                    .get(&account_id)
                    .ok_or(SchedulerError::Missing)?;
                if entry.wake.is_closed() {
                    return Err(ServiceError::WorkerUnavailable.into());
                }
                let _ = entry.wake.try_send(());
            }
            other => return Ok(Some(other)),
        }
        Ok(None)
    }

    async fn select(&mut self, id: String) -> Result<(), SchedulerError> {
        let entry = self.accounts.get(&id).ok_or(SchedulerError::Missing)?;
        self.db
            .select_profile(&entry.config, entry.provider)
            .await?;
        self.selected = Some(id.clone());
        let _ = self
            .events
            .send(BackendEvent::AccountSwitched { account_id: id });
        Ok(())
    }
}

async fn poll_account<F: Future<Output = Result<(), SyncError>>>(
    id: &str,
    interval: Duration,
    events: broadcast::Sender<BackendEvent>,
    mut wake: mpsc::Receiver<()>,
    mut sync: impl FnMut() -> F,
) {
    let mut schedule = PollSchedule::new(interval, Instant::now(), SystemTime::now());
    let publish = |status, retry| {
        let _ = events.send(BackendEvent::AccountSync {
            account_id: id.into(),
            status,
            retry_in_seconds: retry,
        });
    };
    loop {
        publish(SyncStatus::Syncing, None);
        let result = sync().await;
        let delay = schedule.completed(Instant::now(), result.is_ok());
        let wait = match result {
            Ok(()) => {
                publish(SyncStatus::Idle, None);
                Some(delay)
            }
            Err(err) => {
                let paused = matches!(
                    err,
                    SyncError::Imap(
                        ServiceError::Authentication
                            | ServiceError::OAuthConfiguration
                            | ServiceError::ReauthorizationRequired
                            | ServiceError::MissingCredential
                    )
                );
                publish(
                    SyncStatus::Failed {
                        message: err.to_string(),
                    },
                    (!paused).then_some(delay.as_secs()),
                );
                (!paused).then_some(delay)
            }
        };
        tokio::select! {
            _=async {match wait {Some(delay)=>tokio::time::sleep(delay).await,None=>std::future::pending().await}}=>{},
            signal=wake.recv()=>if signal.is_none(){return;},
        }
    }
}
