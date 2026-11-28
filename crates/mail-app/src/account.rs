use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use mail_core::{
    AccountConfig, OAuthProvider, ServerConfig,
    credentials::{
        AuthMethod, CredentialService, CredentialStore, KeyringCredentialStore,
        MemoryCredentialStore, Secret,
    },
    imap_client::ImapClient,
    providers::{
        AuthMethod as PresetAuth, ProviderPreset, SecurityMode, detect_provider_by_email,
        list_all_presets, requires_imap_id_for_host,
    },
    smtp_client,
    storage::Storage,
};

use slint::{ModelRc, SharedString, VecModel};

use crate::AccountForm;

pub const DEADLINE: Duration = Duration::from_secs(18);

pub fn provider_names() -> ModelRc<SharedString> {
    let names = std::iter::once("自动识别")
        .chain(list_all_presets().iter().map(|preset| preset.display_name))
        .map(SharedString::from)
        .collect::<Vec<_>>();
    ModelRc::new(VecModel::from(names))
}

fn selected_provider(form: &AccountForm) -> Option<&'static ProviderPreset> {
    if form.provider_choice == 0 {
        return detect_provider_by_email(&form.email);
    }
    let index = usize::try_from(form.provider_choice).ok()?.checked_sub(1)?;
    list_all_presets().get(index)
}

pub fn update_provider(mut form: AccountForm, selection_changed: bool) -> AccountForm {
    let preset = selected_provider(&form);
    form.preset_matched = preset.is_some_and(|preset| !preset.is_custom());
    form.provider_name = preset.map_or("", |preset| preset.display_name).into();
    form.auth_hint = preset
        .map_or(
            "请手动填写服务器，并使用服务商提供的应用密码或授权码。",
            |preset| preset.auth_hint,
        )
        .into();
    form.oauth_available = preset.is_some_and(|preset| matches!(preset.id, "gmail" | "outlook"));
    if preset.is_some_and(|preset| preset.id == "gmail") {
        form.auth_hint = "可在浏览器中授权 Google 邮箱，也可使用已启用的应用密码。".into();
    }
    form.oauth_required =
        preset.is_some_and(|preset| preset.auth_method == PresetAuth::OAuth2Required);

    if form.oauth_required {
        form.auth_hint = "使用系统浏览器登录 Microsoft 邮箱（OAuth2）。".into();
    }

    if selection_changed {
        // Choosing Custom is a convenient way to edit the current settings.
        form.manual_servers = preset.is_some_and(ProviderPreset::is_custom);
    }
    if !form.manual_servers {
        let defaults = preset.filter(|preset| !preset.is_custom());
        form.imap_host = defaults.map_or("", |preset| preset.imap_host).into();
        form.smtp_host = defaults.map_or("", |preset| preset.smtp_host).into();
        form.imap_port = defaults
            .map_or(993, |preset| preset.imap_port)
            .to_string()
            .into();
        form.smtp_port = defaults
            .map_or(465, |preset| preset.smtp_port)
            .to_string()
            .into();
        form.imap_starttls =
            defaults.is_some_and(|preset| preset.imap_security == SecurityMode::StartTls);
        form.smtp_starttls =
            defaults.is_some_and(|preset| preset.smtp_security == SecurityMode::StartTls);
    }
    form
}

pub fn form(account: Option<&AccountConfig>) -> AccountForm {
    let Some(account) = account else {
        return update_provider(AccountForm::default(), false);
    };
    let detected = detect_provider_by_email(&account.email);
    let provider_choice = account
        .provider_id
        .as_deref()
        .and_then(|id| {
            if detected.is_some_and(|preset| preset.id == id) {
                return None;
            }
            let index = list_all_presets()
                .iter()
                .position(|preset| preset.id == id)?;
            i32::try_from(index + 1).ok()
        })
        .unwrap_or_default();
    let mut saved = AccountForm {
        email: account.email.as_str().into(),
        provider_choice,
        imap_host: account.imap.host.as_str().into(),
        smtp_host: account.smtp.host.as_str().into(),
        imap_port: account.imap.port.to_string().into(),
        smtp_port: account.smtp.port.to_string().into(),
        imap_starttls: account.imap_security == SecurityMode::StartTls,
        smtp_starttls: account.smtp_security == SecurityMode::StartTls,
        disable_sent_copy: account.disable_sent_copy,
        ..Default::default()
    };
    saved.manual_servers = selected_provider(&saved).is_none_or(|preset| {
        preset.is_custom()
            || !preset.imap_host.eq_ignore_ascii_case(&account.imap.host)
            || !preset.smtp_host.eq_ignore_ascii_case(&account.smtp.host)
            || preset.imap_port != account.imap.port
            || preset.smtp_port != account.smtp.port
            || preset.imap_security != account.imap_security
            || preset.smtp_security != account.smtp_security
    });
    update_provider(saved, false)
}

pub fn parse(form: &AccountForm) -> Result<AccountConfig> {
    ensure!(
        !form.oauth_required && form.oauth_mode == 0,
        "请选择在浏览器中进行 OAuth2 授权"
    );
    parse_servers(form)
}

pub fn parse_oauth(form: &AccountForm) -> Result<(AccountConfig, OAuthProvider)> {
    let config = parse_servers(form)?;
    let provider = match (form.oauth_mode, config.provider_id.as_deref()) {
        (1, _) => OAuthProvider::Microsoft,
        (2, _) | (0, Some("gmail")) => OAuthProvider::Google,
        (0, Some("outlook")) => OAuthProvider::Microsoft,
        _ => anyhow::bail!("请选择 Microsoft 或 Google 授权"),
    };
    ensure!(
        provider.accepts(CredentialService::Imap, &config.imap.host)
            && provider.accepts(CredentialService::Smtp, &config.smtp.host),
        "请填写该服务商的 IMAP 和 SMTP 主机"
    );
    Ok((config, provider))
}

fn parse_servers(form: &AccountForm) -> Result<AccountConfig> {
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
    let preset = selected_provider(form);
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
            SecurityMode::StartTls
        } else {
            SecurityMode::Tls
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
        provider_id: preset.map(|preset| preset.id.into()),
        imap_security: imap.tls,
        smtp_security: smtp.tls,
        disable_sent_copy: form.disable_sent_copy,
        requires_imap_id: preset.is_some_and(|preset| preset.requires_imap_id)
            || requires_imap_id_for_host(&imap.host),
        smtp_auto_saves_sent: preset.is_some_and(|preset| preset.smtp_auto_saves_sent)
            && preset.is_some_and(|preset| preset.smtp_host.eq_ignore_ascii_case(&smtp.host)),
        imap,
        smtp,
    })
}

pub fn client(account: &AccountConfig, auth: AuthMethod) -> Result<ImapClient> {
    imap_client(account, Arc::new(KeyringCredentialStore), auth)
}

fn imap_client(
    account: &AccountConfig,
    credentials: Arc<dyn CredentialStore>,
    auth: AuthMethod,
) -> Result<ImapClient> {
    Ok(ImapClient::spawn_with_client_id(
        account.imap.clone(),
        account.id.clone(),
        credentials,
        auth,
        DEADLINE,
        account.requires_imap_id,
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
    let imap = imap_client(&account, memory.clone(), AuthMethod::Password)?;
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
    let previous = if supplied.expose().is_empty() {
        None
    } else {
        let id = account.id.clone();
        Some(tokio::task::spawn_blocking(move || update_credentials(&id, &supplied)).await??)
    };
    if let Err(error) = storage.save_profile(&account, None, true).await {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_presets_and_falls_back_to_empty_manual_servers() {
        let mut fields = form(None);
        fields.email = " Member@ICLOUD.COM ".into();
        fields = update_provider(fields, false);
        assert!(fields.preset_matched);
        assert_eq!(fields.imap_host, "imap.mail.me.com");
        assert!(!fields.imap_starttls && fields.smtp_starttls);
        assert_eq!(fields.smtp_port, "587");
        assert_eq!(
            parse(&fields).unwrap().provider_id.as_deref(),
            Some("icloud")
        );

        fields.email = "member@unlisted.example".into();
        fields = update_provider(fields, false);
        assert!(
            !fields.preset_matched && fields.imap_host.is_empty() && fields.smtp_host.is_empty()
        );

        fields.provider_choice = 1 + list_all_presets()
            .iter()
            .position(|p| p.id == "tencent-exmail")
            .unwrap() as i32;
        fields = update_provider(fields, true);
        assert_eq!(fields.imap_host, "imap.exmail.qq.com");
        assert_eq!(
            parse(&fields).unwrap().provider_id.as_deref(),
            Some("tencent-exmail")
        );
    }

    #[test]
    fn oauth_button_supports_preset_and_manual_provider_without_disabling_gmail_password() {
        let gmail = update_provider(
            AccountForm {
                email: "member@gmail.com".into(),
                ..form(None)
            },
            false,
        );
        assert!(gmail.oauth_available && !gmail.oauth_required);
        assert!(parse(&gmail).is_ok());
        assert_eq!(parse_oauth(&gmail).unwrap().1, OAuthProvider::Google);
        let outlook = update_provider(
            AccountForm {
                email: "member@outlook.com".into(),
                ..form(None)
            },
            false,
        );
        assert!(outlook.oauth_available && outlook.oauth_required);
        assert_eq!(parse_oauth(&outlook).unwrap().1, OAuthProvider::Microsoft);
        let manual = AccountForm {
            email: "member@company.example".into(),
            oauth_mode: 1,
            manual_servers: true,
            smtp_host: "smtp.office365.com".into(),
            ..outlook
        };
        assert_eq!(parse_oauth(&manual).unwrap().1, OAuthProvider::Microsoft);
        let wrong = AccountForm {
            smtp_host: "smtp.example.net".into(),
            ..manual
        };
        assert!(parse_oauth(&wrong).is_err());
    }

    #[test]
    fn manual_edits_survive_email_changes_and_oauth_cannot_use_passwords() {
        let mut fields = form(None);
        fields.email = "member@163.com".into();
        fields = update_provider(fields, false);
        assert!(parse(&fields).unwrap().requires_imap_id);
        fields.manual_servers = true;
        fields.imap_host = "imap.manual.example".into();
        fields.smtp_port = "2465".into();
        fields.email = "member@outlook.com".into();
        fields = update_provider(fields, false);
        assert_eq!(fields.imap_host, "imap.manual.example");
        assert_eq!(fields.smtp_port, "2465");
        assert!(fields.oauth_required && fields.auth_hint.contains("OAuth2"));
        assert!(parse(&fields).unwrap_err().to_string().contains("OAuth2"));
    }
}
