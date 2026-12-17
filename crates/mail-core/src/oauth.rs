//! Native-app authorization and account-bound credentials for IMAP and SMTP.
mod binding;
mod callback;
#[cfg(test)]
pub(crate) mod tests;
mod vault;
use binding::Material;
pub use binding::{Binding, Grant};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::{net::TcpListener, sync::broadcast, task::spawn_blocking};
use url::Url;

use crate::{
    BackendEvent, OAuthPhase, OAuthProvider, ServerConfig, ServiceError,
    credentials::{CredentialError, CredentialService, CredentialStore, Secret},
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OAuthError {
    #[error("桌面应用的 OAuth 配置无效")]
    Configuration,
    #[error("缺少 {0}。请在 Maru 数据目录的 .env 中配置桌面应用的 OAuth Client ID。")]
    MissingClientId(&'static str),
    #[error("无法读取 OAuth 配置。请检查 Maru 数据目录中的 .env 文件。")]
    ConfigurationFile,
    #[error("无法生成安全随机数")]
    Random,
    #[error("无法打开系统浏览器")]
    Browser,
    #[error("无法接收本地授权回调")]
    Callback,
    #[error("授权回调 state 校验失败")]
    State,
    #[error("用户已取消授权")]
    Cancelled,
    #[error("等待授权超时")]
    Timeout,
    #[error("服务商拒绝授权或令牌响应无效")]
    Rejected,
    #[error("无法连接令牌服务")]
    Transport,
    #[error("邮箱需要重新授权")]
    Reauthorize,
    #[error(transparent)]
    Vault(#[from] CredentialError),
}

impl OAuthProvider {
    fn endpoints(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Microsoft => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send",
            ),
            Self::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://mail.google.com/",
            ),
        }
    }

    pub fn accepts(self, service: CredentialService, host: &str) -> bool {
        let hosts: &[&str] = match (self, service) {
            (Self::Microsoft, CredentialService::Imap) => &["outlook.office365.com"],
            (Self::Microsoft, CredentialService::Smtp) => {
                &["smtp.office365.com", "smtp-mail.outlook.com"]
            }
            (Self::Google, CredentialService::Imap) => &["imap.gmail.com", "imap.googlemail.com"],
            (Self::Google, CredentialService::Smtp) => &["smtp.gmail.com", "smtp.googlemail.com"],
            (_, CredentialService::OAuth) => &[],
        };
        hosts
            .iter()
            .any(|allowed| host.eq_ignore_ascii_case(allowed))
    }
}

#[derive(Clone)]
pub struct OAuthConfig {
    pub provider: OAuthProvider,
    pub client_id: String,
    pub client_secret: Option<Secret>,
}

impl OAuthConfig {
    pub fn from_env(provider: OAuthProvider) -> Result<Self, OAuthError> {
        let (id_key, secret_key) = Self::keys(provider);
        Self::from_values(
            provider,
            std::env::var(id_key).ok(),
            secret_key.and_then(|key| std::env::var(key).ok()),
        )
    }

    pub(crate) fn from_env_file(provider: OAuthProvider, path: &Path) -> Result<Self, OAuthError> {
        let (id_key, secret_key) = Self::keys(provider);
        let entries = match dotenvy::from_path_iter(path) {
            Ok(entries) => entries,
            Err(dotenvy::Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(OAuthError::MissingClientId(id_key));
            }
            Err(_) => return Err(OAuthError::ConfigurationFile),
        };
        let mut id = None;
        let mut secret = None;
        for entry in entries {
            let (key, value) = entry.map_err(|_| OAuthError::ConfigurationFile)?;
            if key == id_key {
                id = Some(value);
            } else if secret_key == Some(key.as_str()) {
                secret = Some(value);
            }
        }
        Self::from_values(provider, id, secret)
    }

    fn keys(provider: OAuthProvider) -> (&'static str, Option<&'static str>) {
        match provider {
            OAuthProvider::Microsoft => ("MARU_MICROSOFT_CLIENT_ID", None),
            OAuthProvider::Google => ("MARU_GOOGLE_CLIENT_ID", Some("MARU_GOOGLE_CLIENT_SECRET")),
        }
    }

    fn from_values(
        provider: OAuthProvider,
        id: Option<String>,
        secret: Option<String>,
    ) -> Result<Self, OAuthError> {
        let client_id = id
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| OAuthError::MissingClientId(Self::keys(provider).0))?;
        Ok(Self {
            provider,
            client_id,
            client_secret: secret.filter(|value| !value.is_empty()).map(Secret::new),
        })
    }
}

fn nonce() -> Result<String, OAuthError> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|_| OAuthError::Random)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(random))
}

fn challenge(verifier: &str) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn authorization_url(
    config: &OAuthConfig,
    redirect: &str,
    verifier: &str,
    state: &str,
    email: &str,
) -> Result<Url, OAuthError> {
    let (authorize, _, scope) = config.provider.endpoints();
    let mut url = Url::parse(authorize).map_err(|_| OAuthError::Configuration)?;
    let mut params = url.query_pairs_mut();
    params
        .append_pair("client_id", &config.client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", redirect)
        .append_pair("scope", scope)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &challenge(verifier))
        .append_pair("state", state)
        .append_pair("login_hint", email);
    if config.provider == OAuthProvider::Google {
        params
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");
    }
    drop(params);
    Ok(url)
}

#[derive(Serialize, Deserialize)]
struct Tokens {
    access: String,
    refresh: String,
    expires: u64,
    client_id: String,
    provider: OAuthProvider,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    token_type: String,
    refresh_token: Option<String>,
    expires_in: u64,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl TokenReply {
    fn tokens(self, config: &OAuthConfig, previous: Option<String>) -> Result<Tokens, OAuthError> {
        let valid =
            |token: &String| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic());
        if !self.token_type.eq_ignore_ascii_case("bearer")
            || !valid(&self.access_token)
            || self.expires_in == 0
        {
            return Err(OAuthError::Rejected);
        }
        Ok(Tokens {
            access: self.access_token,
            refresh: self
                .refresh_token
                .or(previous)
                .filter(valid)
                .ok_or(OAuthError::Reauthorize)?,
            expires: now().saturating_add(self.expires_in),
            provider: config.provider,
            client_id: config.client_id.clone(),
        })
    }
}

/// Share one handle between an account's IMAP, SMTP and authorization workers.
/// The per-account lock serializes refresh rotation and vault writes on blocking workers.
pub struct OAuthAccount {
    account: String,
    binding: Binding,
    config: OAuthConfig,
    store: Arc<dyn CredentialStore>,
    events: broadcast::Sender<BackendEvent>,
    retired: Mutex<bool>,
    #[cfg(test)]
    test_endpoint: Option<String>,
}

impl fmt::Debug for OAuthAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthAccount")
    }
}

impl OAuthAccount {
    pub fn new(
        profile: &crate::AccountConfig,
        store: Arc<dyn CredentialStore>,
        config: OAuthConfig,
        events: broadcast::Sender<BackendEvent>,
    ) -> Result<Self, OAuthError> {
        let account = profile.id.clone();
        if config.client_id.trim().is_empty()
            || account.trim().is_empty()
            || account.chars().any(char::is_control)
            || !config
                .provider
                .accepts(CredentialService::Imap, &profile.imap.host)
            || !config
                .provider
                .accepts(CredentialService::Smtp, &profile.smtp.host)
            || !profile.imap.username.eq_ignore_ascii_case(&profile.email)
            || !profile.smtp.username.eq_ignore_ascii_case(&profile.email)
        {
            return Err(OAuthError::Configuration);
        }
        Ok(Self {
            account,
            binding: Binding::new(profile, Some(config.provider)),
            config,
            store,
            events,
            retired: Mutex::new(false),
            #[cfg(test)]
            test_endpoint: None,
        })
    }

    pub(crate) fn reauthorize(&self) -> ServiceError {
        let _ = self.events.send(BackendEvent::ReauthorizationRequired {
            account_id: self.account.clone(),
        });
        ServiceError::ReauthorizationRequired
    }

    fn progress(&self, phase: OAuthPhase) {
        let _ = self.events.send(BackendEvent::OAuthProgress {
            account_id: self.account.clone(),
            phase,
        });
    }

    pub async fn authorize_until(
        self: &Arc<Self>,
        cancel: impl Future<Output = ()>,
    ) -> Result<Grant, OAuthError> {
        let result = self
            .browser_flow(cancel, |url| open::that_detached(url.as_str()))
            .await;
        let phase = match &result {
            Ok(_) => OAuthPhase::Authorized,
            Err(OAuthError::Cancelled) => OAuthPhase::Cancelled,
            Err(OAuthError::Timeout) => OAuthPhase::TimedOut,
            Err(_) => OAuthPhase::Failed,
        };
        self.progress(phase);
        result
    }

    async fn browser_flow(
        self: &Arc<Self>,
        cancel: impl Future<Output = ()>,
        open_browser: impl FnOnce(Url) -> std::io::Result<()> + Send + 'static,
    ) -> Result<Grant, OAuthError> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| OAuthError::Callback)?;
        let addr = listener.local_addr().map_err(|_| OAuthError::Callback)?;
        let redirect = format!("http://{addr}/");
        let verifier = nonce()?;
        let state = nonce()?;
        let url = authorization_url(
            &self.config,
            &redirect,
            &verifier,
            &state,
            &self.binding.email,
        )?;
        spawn_blocking(move || open_browser(url))
            .await
            .map_err(|_| OAuthError::Browser)?
            .map_err(|_| OAuthError::Browser)?;
        self.progress(OAuthPhase::WaitingForBrowser);
        let code = tokio::select! { biased;
            _ = cancel => return Err(OAuthError::Cancelled),
            code = callback::receive(listener, &state, Duration::from_secs(180)) => code?,
        };
        self.progress(OAuthPhase::ExchangingCode);
        let this = self.clone();
        spawn_blocking(move || {
            let guard = this.retired.lock().map_err(|_| OAuthError::Callback)?;
            if *guard {
                return Err(OAuthError::Cancelled);
            }

            let tokens = this
                .request(vec![
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", &redirect),
                    ("code_verifier", &verifier),
                ])?
                .tokens(&this.config, None)?;
            Ok(Grant {
                binding: this.binding.clone(),
                material: Material::OAuth(tokens),
            })
        })
        .await
        .map_err(|_| OAuthError::Transport)?
    }

    fn request<'a>(&'a self, mut form: Vec<(&str, &'a str)>) -> Result<TokenReply, OAuthError> {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let endpoint = self.config.provider.endpoints().1;
        #[cfg(test)]
        let endpoint = self.test_endpoint.as_deref().unwrap_or(endpoint);
        let agent = ureq::Agent::config_builder()
            .https_only(!cfg!(test))
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        form.push(("client_id", &self.config.client_id));
        if let Some(secret) = &self.config.client_secret {
            form.push(("client_secret", secret.expose()));
        }
        let mut response = agent.post(endpoint).send_form(form).map_err(|e| match e {
            ureq::Error::StatusCode(400..=499) => OAuthError::Rejected,
            _ => OAuthError::Transport,
        })?;
        if !response.status().is_success() {
            return Err(OAuthError::Rejected);
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_vec()
            .map_err(|_| OAuthError::Transport)?;
        serde_json::from_slice(&body).map_err(|_| OAuthError::Rejected)
    }

    fn access(&self) -> Result<Secret, OAuthError> {
        let guard = self
            .retired
            .lock()
            .map_err(|_| CredentialError::StorageFailure)?;
        if *guard {
            return Err(OAuthError::Cancelled);
        }
        let _vault_lock = vault::lock(&self.account)?;
        let tokens = self
            .binding
            .load(self.store.as_ref())?
            .into_tokens()
            .filter(|t| t.provider == self.config.provider && t.client_id == self.config.client_id)
            .ok_or(OAuthError::Reauthorize)?;
        if tokens.expires > now().saturating_add(60) {
            return Ok(Secret::new(tokens.access));
        }
        let fresh = self
            .request(vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", &tokens.refresh),
            ])?
            .tokens(&self.config, Some(tokens.refresh))?;
        let secret = Secret::new(fresh.access.clone());
        vault::save(
            self.store.as_ref(),
            &self.account,
            &Grant {
                binding: self.binding.clone(),
                material: Material::OAuth(fresh),
            },
        )?;
        Ok(secret)
    }

    pub(crate) async fn protocol_token(
        self: &Arc<Self>,
        account: &str,
        service: CredentialService,
        server: &ServerConfig,
    ) -> Result<Secret, ServiceError> {
        if !self.binding.accepts(account, service, server)
            || !self.config.provider.accepts(service, &server.host)
            || !server.username.eq_ignore_ascii_case(&self.binding.email)
        {
            return Err(ServiceError::InvalidServer);
        }
        let this = self.clone();
        match spawn_blocking(move || this.access())
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)?
        {
            Ok(secret) => Ok(secret),
            Err(OAuthError::Vault(err)) => Err(err.into()),
            Err(_) => Err(self.reauthorize()),
        }
    }

    pub async fn clear_saved(
        account: String,
        store: Arc<dyn CredentialStore>,
    ) -> Result<(), OAuthError> {
        spawn_blocking(move || {
            {
                let _lock = vault::lock(&account)?;
                vault::clear(store.as_ref(), &account)?;
            }
            vault::remove_lock(&account);
            Ok(())
        })
        .await
        .map_err(|_| OAuthError::Transport)?
    }

    pub async fn forget(self: &Arc<Self>) -> Result<(), OAuthError> {
        let this = self.clone();
        spawn_blocking(move || {
            let mut retired = this
                .retired
                .lock()
                .map_err(|_| CredentialError::StorageFailure)?;
            {
                let _vault_lock = vault::lock(&this.account)?;
                *retired = true;
                vault::clear(this.store.as_ref(), &this.account)?;
            }
            vault::remove_lock(&this.account);
            Ok(())
        })
        .await
        .map_err(|_| OAuthError::Transport)?
    }
}
