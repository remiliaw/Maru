#![cfg(feature = "mail-protocols")]

use std::{
    collections::HashMap,
    error::Error,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use mail_core::{
    ServerConfig, TlsMode,
    credentials::{AuthMethod, CredentialService, CredentialStore, MemoryCredentialStore, Secret},
    imap_client::{FolderKind, ImapClient},
    smtp_client::{PlainTextMail, send_plain_text},
};
use tokio::runtime::Builder;

#[test]
#[ignore = "uses real credentials and sends a test email to the configured account"]
fn real_mail_round_trip() -> Result<(), Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let values = dotenvy::from_path_iter(&path)
        .map_err(|_| "无法打开项目根目录的 .env")?
        .collect::<Result<HashMap<_, _>, _>>()
        .map_err(|_| ".env 语法无效")?;
    let required = |key: &'static str| {
        values
            .get(key)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!(".env 缺少 {key}"))
    };
    let user = required("MAIL_USER")?;
    let server = |host, tls, port, auth| -> Result<_, Box<dyn Error>> {
        let (mode, default_port) = match values.get(tls).map(String::as_str) {
            None | Some("implicit") => (
                TlsMode::Implicit,
                if host == "MAIL_IMAP_HOST" { 993 } else { 465 },
            ),
            Some("starttls") => (
                TlsMode::StartTlsRequired,
                if host == "MAIL_IMAP_HOST" { 143 } else { 587 },
            ),
            _ => return Err(format!("无效的 {tls}").into()),
        };
        let auth_method = match values.get(auth).map(String::as_str) {
            None | Some("password") => AuthMethod::Password,
            Some("xoauth2") => AuthMethod::Xoauth2,
            _ => return Err(format!("无效的 {auth}").into()),
        };
        let port = values
            .get(port)
            .map(|value| value.parse::<u16>())
            .transpose()?
            .unwrap_or(default_port);
        Ok((
            ServerConfig {
                host: required(host)?.clone(),
                port,
                username: user.clone(),
                tls: mode,
            },
            auth_method,
        ))
    };
    let (imap, imap_auth) = server(
        "MAIL_IMAP_HOST",
        "MAIL_IMAP_TLS",
        "MAIL_IMAP_PORT",
        "MAIL_IMAP_AUTH",
    )?;
    let (smtp, smtp_auth) = server(
        "MAIL_SMTP_HOST",
        "MAIL_SMTP_TLS",
        "MAIL_SMTP_PORT",
        "MAIL_SMTP_AUTH",
    )?;
    let address = values.get("MAIL_ADDRESS").unwrap_or(user);
    let store = Arc::new(MemoryCredentialStore::default());
    let secret = Secret::new(required("MAIL_PASS")?.clone());
    let account_id = "manual-integration";
    store.save(account_id, CredentialService::Imap, &secret)?;
    store.save(account_id, CredentialService::Smtp, &secret)?;
    drop(secret);
    let deadline = Duration::from_secs(20);
    let imap = ImapClient::spawn(imap, account_id.into(), store.clone(), imap_auth, deadline)?;
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        imap.check_connection().await?;
        let inbox = imap
            .list_folders()
            .await?
            .into_iter()
            .find(|folder| folder.kind == FolderKind::Inbox && folder.selectable)
            .ok_or("服务器未列出可读的收件箱")?;
        let subject = format!(
            "Maru M1 round trip {}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        );
        const BODY: &str = "Maru M1 round-trip test message.";
        send_plain_text(
            &smtp,
            account_id,
            store,
            smtp_auth,
            PlainTextMail {
                from: address.clone(),
                to: vec![address.clone()],
                cc: vec![],
                subject: subject.clone(),
                body: BODY.into(),
                in_reply_to: None,
            },
            deadline,
        )
        .await?;
        let wait_for_delivery = async {
            loop {
                let headers = imap.recent_headers(&inbox.remote_name, 50).await?;
                if let Some(header) = headers
                    .into_iter()
                    .find(|header| header.subject.as_deref() == Some(subject.as_str()))
                {
                    let raw = imap.fetch_raw(&inbox.remote_name, header.uid).await?;
                    assert!(
                        raw.windows(BODY.len()).any(|part| part == BODY.as_bytes()),
                        "收到测试邮件，但缺少预期正文"
                    );
                    return Ok::<_, mail_core::ServiceError>(());
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(90), wait_for_delivery)
            .await
            .map_err(|_| "SMTP 已接受测试邮件，但 90 秒内未在收件箱找到")??;
        Ok(())
    })
}
