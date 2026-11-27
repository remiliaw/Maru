use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use mail_core::{
    AccountConfig, ServerConfig, TlsMode,
    credentials::{
        AuthMethod, CredentialService, CredentialStore, KeyringCredentialStore,
        MemoryCredentialStore, Secret,
    },
    imap_client::ImapClient,
    smtp_client,
    storage::Storage,
};

use crate::AccountForm;

pub const DEADLINE: Duration = Duration::from_secs(18);
pub const ACTIVE_ACCOUNT: &str = "active-account";

pub fn form(account: Option<&AccountConfig>) -> AccountForm {
    account.map_or_else(
        || AccountForm {
            imap_port: "993".into(),
            smtp_port: "465".into(),
            ..Default::default()
        },
        |account| AccountForm {
            email: account.email.as_str().into(),
            imap_host: account.imap.host.as_str().into(),
            smtp_host: account.smtp.host.as_str().into(),
            imap_port: account.imap.port.to_string().into(),
            smtp_port: account.smtp.port.to_string().into(),
            imap_starttls: account.imap.tls == TlsMode::StartTlsRequired,
            smtp_starttls: account.smtp.tls == TlsMode::StartTlsRequired,
        },
    )
}

pub fn parse(form: &AccountForm) -> Result<AccountConfig> {
    let email = form.email.trim();
    let (user, domain) = email.split_once('@').context("请输入完整邮箱地址")?;
    ensure!(
        !user.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !email
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "<>,;|".contains(c)),
        "请输入有效的邮箱地址"
    );
    let server = |host: &str, port: &str, starttls, label| -> Result<ServerConfig> {
        let host = host.trim().to_ascii_lowercase();
        ensure!(
            !host.is_empty()
                && !host.contains("://")
                && !host
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || "/|@".contains(c)),
            "{label} 需要服务器地址"
        );
        let port = port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .with_context(|| format!("{label} 端口必须在 1 到 65535 之间"))?;
        let tls = if starttls {
            TlsMode::StartTlsRequired
        } else {
            TlsMode::Implicit
        };
        Ok(ServerConfig {
            host,
            port,
            username: email.into(),
            tls,
        })
    };
    let imap = server(&form.imap_host, &form.imap_port, form.imap_starttls, "IMAP")?;
    let smtp = server(&form.smtp_host, &form.smtp_port, form.smtp_starttls, "SMTP")?;
    let id = format!("{email}|{}|{}|{}", imap.host, imap.port, form.imap_starttls);
    Ok(AccountConfig {
        id,
        display_name: user.into(),
        email: email.into(),
        imap,
        smtp,
    })
}

pub fn client(account: &AccountConfig) -> Result<ImapClient> {
    Ok(ImapClient::spawn(
        account.imap.clone(),
        account.id.clone(),
        Arc::new(KeyringCredentialStore),
        AuthMethod::Password,
        DEADLINE,
    )?)
}

pub struct VerifiedAccount {
    pub account: AccountConfig,
    pub supplied: Secret,
}

pub async fn verify(account: AccountConfig, supplied: Secret) -> Result<VerifiedAccount> {
    let memory = Arc::new(MemoryCredentialStore::default());
    for service in [CredentialService::Imap, CredentialService::Smtp] {
        let secret = if supplied.expose().is_empty() {
            let id = account.id.clone();
            tokio::task::spawn_blocking(move || KeyringCredentialStore.get(&id, service))
                .await??
                .context("请输入此邮箱的应用密码或授权码")?
        } else {
            supplied.clone()
        };
        memory.save(&account.id, service, &secret)?;
    }
    let imap = ImapClient::spawn(
        account.imap.clone(),
        account.id.clone(),
        memory.clone(),
        AuthMethod::Password,
        DEADLINE,
    )?;
    tokio::try_join!(
        async { imap.check_connection().await.context("IMAP 测试失败") },
        async {
            smtp_client::check_connection(
                &account.smtp,
                &account.id,
                memory,
                AuthMethod::Password,
                DEADLINE,
            )
            .await
            .context("SMTP 测试失败")
        },
    )?;
    Ok(VerifiedAccount { account, supplied })
}

pub async fn save(storage: &Storage, verified: VerifiedAccount) -> Result<AccountConfig> {
    let VerifiedAccount { account, supplied } = verified;
    let encoded = serde_json::to_string(&account)?;
    storage
        .save_account(&account.id, &account.email, &account.display_name)
        .await?;
    let previous = if supplied.expose().is_empty() {
        None
    } else {
        let id = account.id.clone();
        Some(tokio::task::spawn_blocking(move || update_credentials(&id, &supplied)).await??)
    };
    if let Err(error) = storage
        .set_desktop_value(ACTIVE_ACCOUNT.into(), Some(encoded))
        .await
    {
        if let Some(previous) = previous {
            let id = account.id.clone();
            tokio::task::spawn_blocking(move || restore_credentials(&id, previous)).await??;
        }
        return Err(error.into());
    }
    Ok(account)
}

fn update_credentials(id: &str, supplied: &Secret) -> Result<[Option<Secret>; 2]> {
    let keyring = KeyringCredentialStore;
    let previous = [
        keyring.get(id, CredentialService::Imap)?,
        keyring.get(id, CredentialService::Smtp)?,
    ];
    keyring.save(id, CredentialService::Imap, supplied)?;
    if let Err(error) = keyring.save(id, CredentialService::Smtp, supplied) {
        restore_credentials(id, previous)?;
        return Err(error.into());
    }
    Ok(previous)
}

fn restore_credentials(id: &str, previous: [Option<Secret>; 2]) -> Result<()> {
    let keyring = KeyringCredentialStore;
    let [imap, smtp] = previous;
    let restore = |service, value: Option<Secret>| match value {
        Some(value) => keyring.save(id, service, &value),
        None => keyring.delete(id, service),
    };
    let first = restore(CredentialService::Imap, imap);
    let second = restore(CredentialService::Smtp, smtp);
    first?;
    second?;
    Ok(())
}
