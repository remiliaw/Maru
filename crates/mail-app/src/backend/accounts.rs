use super::*;
use mail_core::BackendCommand as AccountCommand;
use slint::Model;

impl Backend {
    pub(super) async fn refresh_profiles(&mut self) -> Result<()> {
        self.profiles = self.db.profiles().await?;
        for (config, provider) in &self.profiles {
            if matches!(self.accounts.trusted(config, *provider).await, Ok(false)) {
                self.reauthorize.insert(config.id.clone());
            }
        }
        self.publish_accounts().await
    }

    fn account_label(&self, id: &str) -> &'static str {
        if self.reauthorize.contains(id) {
            return "需要重新授权";
        }
        match self.account_states.get(id) {
            Some(SyncStatus::Syncing) => "同步中",
            Some(SyncStatus::Failed { .. }) => "同步异常",
            Some(SyncStatus::Idle) => "同步完成",
            None => "等待同步",
        }
    }

    pub(super) fn publish_account_status(&self, id: &str) {
        let Some(index) = self.profiles.iter().position(|(config, _)| config.id == id) else {
            return;
        };
        let state = self.account_label(id);
        let id = id.to_owned();
        post(&self.ui, move |window| {
            let rows = window.get_account_rows();
            if let Some(mut row) = rows.row_data(index)
                && row.id == id.as_str()
                && row.state != state
            {
                row.state = state.into();
                rows.set_row_data(index, row);
            }
        });
    }

    pub(super) async fn publish_accounts(&self) -> Result<()> {
        let counts = self.db.unread_by_account().await?;
        let mut rows = Vec::with_capacity(self.profiles.len());
        for (config, _) in &self.profiles {
            let unread = counts.get(&config.id).copied().unwrap_or_default();
            let state = self.account_label(&config.id);
            rows.push(AccountRow {
                id: config.id.as_str().into(),
                email: config.email.as_str().into(),
                unread: unread.to_string().into(),
                state: state.into(),
            });
        }
        let selected = if self.aggregate {
            String::new()
        } else {
            self.active
                .as_ref()
                .map_or_else(String::new, |active| active.config.id.clone())
        };
        let senders = rows.iter().map(|row| row.email.clone()).collect();
        post(&self.ui, move |window| {
            window.set_sender_names(model(senders));
            window.set_account_rows(model(rows));
            window.set_selected_account(selected.into());
        });
        Ok(())
    }

    pub(super) fn settings(&mut self, add: bool) {
        self.verified = None;
        self.settings_account = self
            .active
            .as_ref()
            .filter(|_| !add)
            .map(|active| active.config.id.clone());
        let saved = self
            .profiles
            .iter()
            .find(|(config, _)| Some(&config.id) == self.settings_account.as_ref());
        let mut form = account::form(saved.map(|(config, _)| config));
        if let Some((_, Some(provider))) = saved {
            form.oauth_mode = match provider {
                OAuthProvider::Microsoft => 1,
                OAuthProvider::Google => 2,
            };
        }
        form.needs_authorization = saved.is_some_and(|(c, _)| self.reauthorize.contains(&c.id));
        let editing = saved.is_some();
        let managed = saved.is_some_and(|(_, provider)| provider.is_some());
        post(&self.ui, move |window| {
            window.set_account_form(form);
            window.set_account_editing(editing);
            window.set_account_managed(managed);
            window.set_account_valid(false);
            window.set_account_notice(Default::default());
            window.set_modal(1);
        });
    }

    pub(super) async fn select_view(&mut self, id: String) -> Result<()> {
        if id.is_empty() {
            self.aggregate = true;
            self.batch_selection.clear();
            self.clear_open();
            self.offset = 0;
            return self.refresh().await;
        }
        let (config, provider) = self
            .profiles
            .iter()
            .find(|(config, _)| config.id == id)
            .cloned()
            .context("账号已删除")?;
        let changed = self
            .active
            .as_ref()
            .is_none_or(|active| active.config.id != id);
        if changed {
            self.switch_foreground(config, provider).await?;
        } else if self.aggregate {
            self.aggregate = false;
            self.batch_selection.clear();
            self.clear_open();
            self.offset = 0;
            self.refresh().await?;
        }
        Ok(())
    }

    async fn switch_foreground(
        &mut self,
        config: AccountConfig,
        provider: Option<OAuthProvider>,
    ) -> Result<()> {
        ensure!(
            !self.mutating && !self.file_busy && self.login.is_none(),
            "请等待当前操作完成"
        );
        self.flush_draft().await?;
        self.stop_sync_for_switch();
        self.aggregate = false;
        self.db.select_profile(&config, provider).await?;
        self.activate(config).await
    }

    pub(super) async fn reset_view_tasks(&mut self) {
        self.stop_sync_for_switch();
        self.tasks.shutdown().await;
        self.mutating = false;
        self.exporting = false;
        self.clear_open();
        self.set_file_busy(false);
        post(&self.ui, |window| {
            window.set_mutating(false);
            window.set_syncing(false);
        });
    }

    pub(super) async fn sync_view(&mut self) {
        if self.aggregate {
            for (config, _) in &self.profiles {
                if self.accounts.imap(&config.id).is_some() {
                    let _ = self
                        .accounts
                        .handle(AccountCommand::SyncAccount {
                            account_id: config.id.clone(),
                        })
                        .await;
                }
            }
        }
        self.start_sync(true);
    }

    pub(super) fn imap_for(&self, id: &str) -> Option<ImapClient> {
        self.active
            .as_ref()
            .filter(|active| active.config.id == id)
            .map(|active| active.imap.clone())
            .or_else(|| self.accounts.imap(id))
    }

    pub(super) fn auth_for(&self, id: &str) -> Option<AuthMethod> {
        self.active
            .as_ref()
            .filter(|active| active.config.id == id)
            .map(|active| active.auth.clone())
            .or_else(|| self.accounts.authentication(id).ok())
    }

    pub(super) fn engine(&self, id: &str) -> Option<SyncEngine> {
        self.imap_for(id)
            .map(|imap| SyncEngine::new(self.db.clone(), imap))
    }

    pub(super) fn selection_engine(&self) -> Option<SyncEngine> {
        self.selection_owner
            .as_ref()
            .and_then(|(id, _)| self.engine(id))
    }

    pub(super) async fn begin_compose(&mut self, owner: String, reply: Option<i32>) {
        let result = async {
            self.flush_draft().await?;
            let mut draft: Draft = self
                .db
                .draft(owner.clone())
                .await?
                .map(|raw| serde_json::from_str(&raw))
                .transpose()?
                .unwrap_or_default();
            if !self
                .profiles
                .iter()
                .any(|(config, _)| config.id == draft.sender_id)
            {
                draft.sender_id = owner.clone();
            }
            self.composer = Some(ComposeState {
                slot: DraftSlot::Regular,
                owner,
                draft,
                draft_dirty: false,
            });
            if let Some(mode) = reply {
                self.reply(mode);
            } else {
                self.compose();
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            self.status(format!("无法打开草稿：{error}"));
        }
    }

    pub(super) fn identify_settings(&self, config: &mut AccountConfig) -> Result<()> {
        if let Some(id) = &self.settings_account {
            let (saved, _) = self
                .profiles
                .iter()
                .find(|(c, _)| &c.id == id)
                .context("账号已删除")?;
            config.display_name.clone_from(&saved.display_name);
            config.id.clone_from(id);
        } else {
            ensure!(
                !self
                    .profiles
                    .iter()
                    .any(|(c, _)| c.id.eq_ignore_ascii_case(&config.id)),
                "此账号已存在，请在账号设置中编辑"
            );
        }
        Ok(())
    }

    pub(super) async fn commit_settings(
        &mut self,
        config: AccountConfig,
        provider: Option<OAuthProvider>,
        grant: Option<Grant>,
    ) -> Result<()> {
        self.flush_draft().await?;
        self.accounts
            .save_authorized(&config, provider, grant)
            .await?;
        if let Some(active) = &self.active
            && active.config.id == config.id
        {
            active.imap.retire();
        }
        self.reset_view_tasks().await;
        self.verified = None;
        self.reauthorize.remove(&config.id);
        self.refresh_profiles().await?;
        self.aggregate = false;
        self.activate(config).await
    }

    pub(super) fn authorize(&mut self, form: &AccountForm) -> Result<()> {
        ensure!(self.login.is_none(), "授权正在进行");
        ensure!(!self.mutating && !self.file_busy, "请等待当前操作完成");
        let (mut config, provider) = account::parse_oauth(form)?;
        self.identify_settings(&mut config)?;
        let oauth = self.accounts.oauth_account(&config, provider)?;
        let (cancel, rx) = oneshot::channel();
        self.login = Some((config.id.clone(), Some(cancel)));
        self.tasks.spawn(async move {
            let result = oauth
                .authorize_until(async {
                    let _ = rx.await;
                })
                .await
                .map_err(Into::into);
            Completion::Authorized(Box::new((config, provider, result)))
        });
        Ok(())
    }

    pub(super) async fn finish_authorization(
        &mut self,
        config: AccountConfig,
        provider: OAuthProvider,
        result: Result<Grant>,
    ) {
        self.login = None;
        post(&self.ui, |window| {
            window.set_authorizing(false);
            window.set_auth_exchanging(false);
        });
        let result = async {
            let grant = result?;
            ensure!(
                !self.sending && !self.mutating && !self.file_busy,
                "请等待当前操作完成"
            );
            self.commit_settings(config, Some(provider), Some(grant))
                .await?;
            post(&self.ui, |window| window.set_modal(0));
            Ok::<_, anyhow::Error>(())
        }
        .await;
        match result {
            Ok(()) => self.account_notice(false, "授权完成"),
            Err(error) => self.account_notice(false, error.to_string()),
        }
    }

    pub(super) async fn account_event(&mut self, event: BackendEvent) {
        let id = match event {
            BackendEvent::AccountSync {
                account_id, status, ..
            } => {
                let completed = matches!(status, SyncStatus::Idle);
                self.account_states.insert(account_id.clone(), status);
                if completed {
                    // Only a successful background sync changes cached messages.
                    if self.aggregate
                        || self
                            .active
                            .as_ref()
                            .is_some_and(|active| active.config.id == account_id)
                    {
                        self.refresh_or_status().await;
                    } else if let Err(error) = self.publish_accounts().await {
                        self.status(format!("无法更新邮箱列表：{error:#}"));
                    }
                    return;
                }
                account_id
            }
            BackendEvent::ReauthorizationRequired { account_id } => {
                self.reauthorize.insert(account_id.clone());
                account_id
            }
            BackendEvent::AccountError {
                account_id,
                message,
            } => {
                self.account_states
                    .insert(account_id.clone(), SyncStatus::Failed { message });
                account_id
            }
            BackendEvent::OAuthProgress { account_id, phase }
                if self.login.as_ref().is_some_and(|(id, _)| *id == account_id) =>
            {
                let message = match phase {
                    OAuthPhase::WaitingForBrowser => "请在系统浏览器完成登录授权",
                    OAuthPhase::ExchangingCode => "正在交换登录令牌…",
                    _ => return,
                };
                post(&self.ui, move |window| {
                    window.set_auth_exchanging(phase == OAuthPhase::ExchangingCode);
                    window.set_account_notice(message.into());
                });
                return;
            }
            _ => return,
        };
        self.publish_account_status(&id);
    }

    pub(super) async fn remove_account(&mut self) -> Result<()> {
        let id = self.settings_account.clone().context("账号已删除")?;
        ensure!(
            !self.sending && self.login.is_none() && !self.mutating && !self.file_busy,
            "请等待当前操作完成"
        );
        self.flush_draft().await?;
        self.reset_view_tasks().await;
        // The scheduler clears the saved tokens and cascades the account's SQLite rows.
        self.accounts
            .handle(AccountCommand::RemoveAccount {
                account_id: id.clone(),
            })
            .await?;
        if let Some(active) = &self.active {
            active.imap.retire();
        }
        self.composer = None;
        self.account_states.remove(&id);
        self.reauthorize.remove(&id);
        self.aggregate = false;
        self.active = None;
        self.refresh_profiles().await?;
        if let Some((config, provider)) = self.profiles.first().cloned() {
            self.switch_foreground(config, provider).await?;
        } else {
            self.refresh().await?;
            self.status("添加账号以开始同步");
        }
        post(&self.ui, |window| {
            window.set_modal(0);
            window.set_account_busy(false);
        });
        Ok(())
    }
}
