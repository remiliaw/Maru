mod format;

use std::{
    error::Error,
    fs::File,
    io::{self, Read},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use lettre::{
    Message,
    message::{Attachment, Mailbox, MultiPart, SinglePart, header::ContentType},
    transport::smtp::{
        Error as SmtpError,
        authentication::{Credentials, Mechanism},
        client::{AsyncSmtpConnection, TlsParameters, TlsVersion},
        extension::ClientId,
    },
};
use tokio::{task::spawn_blocking, time::timeout};

use crate::{
    ServerConfig, ServiceError,
    credentials::{AuthMethod, CredentialService, CredentialStore},
    providers::SecurityMode,
    service_error::{network_error, validate_server},
};

pub struct PlainTextMail {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub body: String,
    /// A message ID including its angle brackets, e.g. `<id@example.com>`.
    pub in_reply_to: Option<String>,
}

/// One prepared submission. The envelope and immutable MIME can be persisted
/// together so every retry and Sent copy uses the original Message-ID and bytes.
pub struct PreparedMail {
    pub message_id: String,
    pub reverse_path: Option<String>,
    pub recipients: Vec<String>,
    pub mime: Vec<u8>,
}

#[derive(Default)]
pub struct MailOptions {
    pub markdown: bool,
    pub references: Vec<String>,
    pub forwarded: Vec<ForwardedAttachment>,
}

pub struct ForwardedAttachment {
    filename: String,
    content_type: String,
    bytes: Vec<u8>,
}

impl ForwardedAttachment {
    pub(crate) fn new(name: Option<&str>, mime: Option<&str>, bytes: Vec<u8>) -> Self {
        let filename = name
            .unwrap_or_default()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>();
        let content_type = mime
            .filter(|value| ContentType::parse(value).is_ok())
            .unwrap_or("application/octet-stream")
            .to_owned();
        Self {
            filename: if filename.trim().is_empty() {
                "attachment".into()
            } else {
                filename
            },
            content_type,
            bytes,
        }
    }
}

/// Decode the selected parts of the original message without creating files.
pub fn forward_attachments(
    raw: &[u8],
    selected: &[u32],
) -> Result<Vec<ForwardedAttachment>, ServiceError> {
    let message = mail_parser::MessageParser::default()
        .parse(raw)
        .ok_or(ServiceError::InvalidMessage)?;
    if selected.len() > MAX_ATTACHMENTS {
        return Err(ServiceError::AttachmentLimit);
    }
    let mut total = 0_u64;
    let mut decoded = Vec::with_capacity(selected.len());
    for part in message
        .attachments()
        .filter(|part| selected.contains(&part.id()))
    {
        total = total.saturating_add(part.decoded_len() as u64);
        if total > MAX_ATTACHMENT_BYTES {
            return Err(ServiceError::AttachmentLimit);
        }
        let mime = part
            .content_type()
            .and_then(|kind| Some(format!("{}/{}", kind.ctype(), kind.subtype()?)));
        decoded.push(ForwardedAttachment::new(
            part.attachment_name(),
            mime.as_deref(),
            part.decoded().into_owned(),
        ));
    }
    if decoded.len() != selected.len() {
        return Err(ServiceError::AttachmentChanged);
    }
    Ok(decoded)
}

pub const MAX_ATTACHMENTS: usize = 12;
pub const MAX_ATTACHMENT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutgoingAttachment {
    pub path: PathBuf,
    pub size_bytes: u64,
}

impl OutgoingAttachment {
    /// Call from a worker. The bytes are only loaded when sending.
    pub fn inspect(path: PathBuf) -> Result<Self, ServiceError> {
        let meta = path
            .metadata()
            .map_err(|_| ServiceError::AttachmentChanged)?;
        if !path.is_absolute()
            || !meta.is_file()
            || path
                .file_name()
                .is_none_or(|name| name.to_string_lossy().chars().any(char::is_control))
        {
            return Err(ServiceError::AttachmentChanged);
        }
        Ok(Self {
            path,
            size_bytes: meta.len(),
        })
    }

    pub fn filename(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "attachment".into())
    }
}

pub fn attachment_total(files: &[OutgoingAttachment]) -> Result<u64, ServiceError> {
    if files.len() > MAX_ATTACHMENTS {
        return Err(ServiceError::AttachmentLimit);
    }
    let size = files
        .iter()
        .map(|file| file.size_bytes)
        .fold(0_u64, u64::saturating_add);
    if size > MAX_ATTACHMENT_BYTES {
        return Err(ServiceError::AttachmentLimit);
    }
    Ok(size)
}

/// Sends exactly once using a Tokio runtime with I/O and time enabled.
/// An interrupted submission can leave delivery unknown. The caller decides
/// whether to retry after checking the mailbox.
pub async fn send_plain_text(
    server: &ServerConfig,
    account_id: &str,
    store: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    mail: PlainTextMail,
    deadline: Duration,
) -> Result<(), ServiceError> {
    send_with_attachments(server, account_id, store, auth, mail, vec![], deadline).await
}

pub async fn send_with_attachments(
    server: &ServerConfig,
    account_id: &str,
    store: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    mail: PlainTextMail,
    files: Vec<OutgoingAttachment>,
    deadline: Duration,
) -> Result<(), ServiceError> {
    let prepared = prepare_mail(mail, files).await?;
    send_prepared(server, account_id, store, auth, &prepared, deadline).await
}

pub async fn prepare_mail(
    mail: PlainTextMail,
    files: Vec<OutgoingAttachment>,
) -> Result<PreparedMail, ServiceError> {
    prepare_mail_with_options(mail, files, MailOptions::default()).await
}

pub async fn prepare_mail_with_options(
    mail: PlainTextMail,
    files: Vec<OutgoingAttachment>,
    options: MailOptions,
) -> Result<PreparedMail, ServiceError> {
    spawn_blocking(move || {
        let message = build_message(mail, &files, options)?;
        let envelope = message.envelope();
        Ok(PreparedMail {
            message_id: message
                .headers()
                .get_raw("Message-ID")
                .ok_or(ServiceError::InvalidMessage)?
                .into(),
            reverse_path: envelope.from().map(ToString::to_string),
            recipients: envelope.to().iter().map(ToString::to_string).collect(),
            mime: message.formatted(),
        })
    })
    .await
    .map_err(|_| ServiceError::WorkerUnavailable)?
}

pub async fn send_prepared(
    server: &ServerConfig,
    account_id: &str,
    store: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    prepared: &PreparedMail,
    deadline: Duration,
) -> Result<(), ServiceError> {
    let parse = |address: &str| address.parse().map_err(|_| ServiceError::InvalidMessage);
    let envelope = lettre::address::Envelope::new(
        prepared.reverse_path.as_deref().map(parse).transpose()?,
        prepared
            .recipients
            .iter()
            .map(|address| parse(address))
            .collect::<Result<_, _>>()?,
    )
    .map_err(|_| ServiceError::InvalidMessage)?;
    let start = tokio::time::Instant::now();
    let mut connection = connect_authenticated(server, account_id, store, auth, deadline).await?;
    let remaining = deadline
        .checked_sub(start.elapsed())
        .ok_or(ServiceError::Timeout)?;
    timeout(remaining, connection.send(&envelope, &prepared.mime))
        .await
        .map_err(|_| ServiceError::DeliveryUnknown)?
        .map_err(|error| map_smtp(&error, Phase::Send))?;
    // SMTP has already acknowledged DATA. QUIT cannot change that result.
    let _ = timeout(Duration::from_millis(500), connection.quit()).await;
    Ok(())
}

pub async fn check_connection(
    server: &ServerConfig,
    account_id: &str,
    store: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    deadline: Duration,
) -> Result<(), ServiceError> {
    let mut connection = connect_authenticated(server, account_id, store, auth, deadline).await?;
    let _ = timeout(Duration::from_millis(500), connection.quit()).await;
    Ok(())
}

async fn connect_authenticated(
    server: &ServerConfig,
    account_id: &str,
    store: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    deadline: Duration,
) -> Result<AsyncSmtpConnection, ServiceError> {
    validate_server(server, deadline)?;
    let secret = auth
        .secret(account_id, CredentialService::Smtp, server, store)
        .await?;
    if secret.expose().is_empty() || secret.expose().chars().any(char::is_control) {
        return Err(ServiceError::InvalidCredential);
    }
    let credentials = Credentials::new(server.username.clone(), secret.expose().to_owned());
    let tls = TlsParameters::builder(server.host.clone())
        .set_min_tls_version(TlsVersion::Tlsv12)
        .build_native()
        .map_err(|_| ServiceError::Tls)?;
    timeout(
        deadline,
        authenticate(server, deadline, tls, &auth, &credentials),
    )
    .await
    .map_err(|_| ServiceError::Timeout)?
    .map_err(|e| auth.auth_error(e))
}

async fn authenticate(
    server: &ServerConfig,
    deadline: Duration,
    tls: TlsParameters,
    auth: &AuthMethod,
    credentials: &Credentials,
) -> Result<AsyncSmtpConnection, ServiceError> {
    let (implicit, upgrade) = match server.tls {
        SecurityMode::Tls => (Some(tls), None),
        SecurityMode::StartTls => (None, Some(tls)),
    };
    let hello = ClientId::default();
    let mut connection = AsyncSmtpConnection::connect_tokio1(
        (server.host.as_str(), server.port),
        Some(deadline),
        &hello,
        implicit,
        None,
    )
    .await
    .map_err(|error| map_smtp(&error, Phase::Connect))?;
    if let Some(tls) = upgrade {
        connection
            .starttls(tls, &hello)
            .await
            .map_err(|error| map_smtp(&error, Phase::StartTls))?;
    }
    authenticate_session(&mut connection, auth, credentials).await?;
    Ok(connection)
}

async fn authenticate_session(
    connection: &mut AsyncSmtpConnection,
    auth: &AuthMethod,
    credentials: &Credentials,
) -> Result<(), ServiceError> {
    let mechanisms = if auth.is_password() {
        &[Mechanism::Plain, Mechanism::Login][..]
    } else {
        &[Mechanism::Xoauth2][..]
    };
    let reply = connection
        .auth(mechanisms, credentials)
        .await
        .map_err(|error| map_smtp(&error, Phase::Auth))?;
    if !reply.has_code(235) {
        return Err(ServiceError::Authentication);
    }
    Ok(())
}

fn build_message(
    mail: PlainTextMail,
    files: &[OutgoingAttachment],
    options: MailOptions,
) -> Result<Message, ServiceError> {
    fn valid_header(value: &str) -> bool {
        !value.contains(['\0', '\r', '\n'])
    }

    fn mailbox(address: &str) -> Result<Mailbox, ServiceError> {
        if !valid_header(address) {
            return Err(ServiceError::InvalidMessage);
        }
        address.parse().map_err(|_| ServiceError::InvalidMessage)
    }

    if !valid_header(&mail.subject) || mail.to.is_empty() && mail.cc.is_empty() {
        return Err(ServiceError::InvalidMessage);
    }
    let mut builder = Message::builder()
        .from(mailbox(&mail.from)?)
        .message_id(None)
        .subject(mail.subject);
    for address in mail.to {
        builder = builder.to(mailbox(&address)?);
    }
    for address in mail.cc {
        builder = builder.cc(mailbox(&address)?);
    }
    if let Some(id) = mail.in_reply_to {
        let valid_id = id
            .strip_prefix('<')
            .and_then(|id| id.strip_suffix('>'))
            .is_some_and(|id| {
                !id.chars()
                    .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>'))
                    && id
                        .split_once('@')
                        .is_some_and(|(left, right)| !left.is_empty() && !right.is_empty())
            });
        if !valid_id {
            return Err(ServiceError::InvalidMessage);
        }
        builder = builder.in_reply_to(id);
    }
    if !options.references.is_empty() {
        let ids = options
            .references
            .iter()
            .take(51)
            .filter_map(|id| crate::mail_headers::normalize_id(id))
            .map(|id| format!("<{id}>"))
            .collect::<Vec<_>>()
            .join(" ");
        if !ids.is_empty() {
            builder = builder.references(ids);
        }
    }
    let total = options
        .forwarded
        .iter()
        .fold(attachment_total(files)?, |total, part| {
            total.saturating_add(part.bytes.len() as u64)
        });
    if files.len() + options.forwarded.len() > MAX_ATTACHMENTS || total > MAX_ATTACHMENT_BYTES {
        return Err(ServiceError::AttachmentLimit);
    }
    let html = options.markdown.then(|| format::markdown(&mail.body));
    let mut mixed = match (files.is_empty() && options.forwarded.is_empty(), html) {
        (true, None) => {
            return builder
                .singlepart(SinglePart::plain(mail.body))
                .map_err(|_| ServiceError::InvalidMessage);
        }
        (true, Some(html)) => {
            return builder
                .multipart(MultiPart::alternative_plain_html(mail.body, html))
                .map_err(|_| ServiceError::InvalidMessage);
        }
        (false, None) => MultiPart::mixed().singlepart(SinglePart::plain(mail.body)),
        (false, Some(html)) => {
            MultiPart::mixed().multipart(MultiPart::alternative_plain_html(mail.body, html))
        }
    };
    for part in options.forwarded {
        let kind =
            ContentType::parse(&part.content_type).map_err(|_| ServiceError::InvalidMessage)?;
        mixed = mixed.singlepart(Attachment::new(part.filename).body(part.bytes, kind));
    }
    for file in files {
        if OutgoingAttachment::inspect(file.path.clone())? != *file {
            return Err(ServiceError::AttachmentChanged);
        }
        let handle = File::open(&file.path).map_err(|_| ServiceError::AttachmentChanged)?;
        let metadata = handle
            .metadata()
            .map_err(|_| ServiceError::AttachmentChanged)?;
        if !metadata.is_file() || metadata.len() != file.size_bytes {
            return Err(ServiceError::AttachmentChanged);
        }
        // attachment_total has bounded the size. Leave room for the extra
        // byte that detects growth between the metadata check and the read.
        let mut bytes = Vec::with_capacity(file.size_bytes as usize + 1);
        handle
            .take(file.size_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ServiceError::AttachmentChanged)?;
        if bytes.len() as u64 != file.size_bytes {
            return Err(ServiceError::AttachmentChanged);
        }
        let filename = file.filename();
        let kind = match file
            .path
            .extension()
            .and_then(|value| value.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("pdf") => "application/pdf",
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("zip") => "application/zip",
            Some("txt") => "text/plain",
            _ => "application/octet-stream",
        };
        let content_type = ContentType::parse(kind).map_err(|_| ServiceError::InvalidMessage)?;
        mixed = mixed.singlepart(Attachment::new(filename).body(bytes, content_type));
    }
    builder
        .multipart(mixed)
        .map_err(|_| ServiceError::InvalidMessage)
}

#[derive(Clone, Copy)]
enum Phase {
    Connect,
    StartTls,
    Auth,
    Send,
}

fn map_smtp(error: &SmtpError, phase: Phase) -> ServiceError {
    let io = std::iter::successors(error.source(), |&source| source.source())
        .find_map(|source| source.downcast_ref::<io::Error>());
    if matches!(phase, Phase::Send) && (io.is_some() || error.is_response() || error.is_timeout()) {
        return ServiceError::DeliveryUnknown;
    }
    if error.is_timeout() {
        return ServiceError::Timeout;
    }
    if error.is_tls() {
        return ServiceError::Tls;
    }
    if let Some(io) = io {
        return network_error(io);
    }
    match phase {
        Phase::StartTls => ServiceError::Tls,
        Phase::Auth => ServiceError::Authentication,
        _ => error.status().map_or(ServiceError::Protocol, |code| {
            ServiceError::SmtpRejected(code.into())
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{MemoryCredentialStore, Secret};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        runtime::Builder,
    };

    #[cfg(feature = "mail-services")]
    #[tokio::test]
    async fn reauthorized_password_logs_in_to_mock_smtp() {
        use base64::Engine as _;
        let (auth, user, secret) = crate::oauth::tests::reauthorized(CredentialService::Smtp).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wire = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut server = BufReader::new(stream);
            server.write_all(b"220 localhost ready\r\n").await.unwrap();
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("EHLO "));
            server
                .write_all(b"250-localhost\r\n250 AUTH PLAIN\r\n")
                .await
                .unwrap();
            line.clear();
            server.read_line(&mut line).await.unwrap();
            let sasl = line.trim_end().strip_prefix("AUTH PLAIN ").unwrap();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(sasl)
                .unwrap();
            assert!(decoded == format!("\0{user}\0{}", secret.expose()).as_bytes());
            server.write_all(b"235 authenticated\r\n").await.unwrap();
        };
        let client = async {
            let mut connection = AsyncSmtpConnection::connect_tokio1(
                addr,
                Some(Duration::from_secs(3)),
                &ClientId::default(),
                None,
                None,
            )
            .await
            .unwrap();
            authenticate_session(
                &mut connection,
                &auth,
                &Credentials::new(user.clone(), secret.expose().into()),
            )
            .await
            .unwrap();
        };
        tokio::join!(client, wire);
    }

    #[tokio::test]
    async fn xoauth2_uses_bearer_even_when_plain_is_advertised() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = format!("{:?}", std::time::SystemTime::now());
        let wire = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut server = BufReader::new(stream);
            server.write_all(b"220 localhost ready\r\n").await.unwrap();
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("EHLO "));
            server
                .write_all(b"250-localhost\r\n250 AUTH PLAIN XOAUTH2\r\n")
                .await
                .unwrap();
            line.clear();
            server.read_line(&mut line).await.unwrap();
            use base64::Engine as _;
            let sasl = line.trim_end().strip_prefix("AUTH XOAUTH2 ").unwrap();
            assert_eq!(
                base64::engine::general_purpose::STANDARD
                    .decode(sasl)
                    .unwrap(),
                format!("user=user\x01auth=Bearer {token}\x01\x01").as_bytes()
            );
            server.write_all(b"235 authenticated\r\n").await.unwrap();
        };
        let client = async {
            let mut connection = AsyncSmtpConnection::connect_tokio1(
                addr,
                Some(Duration::from_secs(3)),
                &ClientId::default(),
                None,
                None,
            )
            .await
            .unwrap();
            authenticate_session(
                &mut connection,
                &AuthMethod::Xoauth2,
                &Credentials::new("user".into(), token.clone()),
            )
            .await
            .unwrap();
        };
        tokio::join!(client, wire);
    }

    #[test]
    fn markdown_uses_alternative_and_forwarded_mime_keeps_original_bytes() {
        let raw = include_bytes!("../tests/fixtures/attachment.eml");
        let source = mail_parser::MessageParser::default().parse(raw).unwrap();
        let part = source.attachments().next().unwrap().id();
        let mut mail = draft();
        mail.body="# A title\n\n**bold**\n\n<script>alert(1)</script>\n\n[bad](javascript:alert%281%29)\n\n![alt](https://remote.example.test/x)".into();
        let wire = build_message(
            mail,
            &[],
            MailOptions {
                markdown: true,
                references: vec!["root@example.test".into(), "previous@example.test".into()],
                forwarded: forward_attachments(raw, &[part]).unwrap(),
            },
        )
        .unwrap()
        .formatted();
        let text = String::from_utf8_lossy(&wire);
        assert!(text.contains("multipart/mixed") && text.contains("multipart/alternative"));
        let parsed = mail_parser::MessageParser::default().parse(&wire).unwrap();
        let html = parsed.html_body().next().unwrap().text().unwrap();
        assert!(
            html.contains("<h1>A title</h1>")
                && html.contains("<strong>bold</strong>")
                && html.contains("style=")
        );
        assert!(
            !html.contains("<script")
                && !html.contains("href=\"javascript:")
                && !html.contains("<img")
        );
        assert!(
            parsed
                .text_body()
                .next()
                .unwrap()
                .text()
                .unwrap()
                .contains("**bold**")
        );
        let binary = parsed.attachments().next().unwrap();
        assert_eq!(binary.attachment_name(), Some("报告.bin"));
        assert_eq!(&*binary.decoded(), [0, 1, 2, 255]);
        assert_eq!(
            parsed.references().unwrap().iter().collect::<Vec<_>>(),
            ["root@example.test", "previous@example.test"]
        );
        let wire = build_message(draft(), &[], MailOptions::default())
            .unwrap()
            .formatted();
        assert!(!String::from_utf8_lossy(&wire).contains("multipart/alternative"));
    }

    fn draft() -> PlainTextMail {
        PlainTextMail {
            from: "sender@example.com".into(),
            to: vec!["recipient@example.com".into()],
            cc: vec!["copy@example.org".into()],
            subject: "Testing".into(),
            body: "Plain text".into(),
            in_reply_to: Some("<original@example.com>".into()),
        }
    }

    #[test]
    fn produces_plain_text_with_both_recipient_types_and_reply_header() {
        let message = build_message(draft(), &[], MailOptions::default()).unwrap();
        let data = String::from_utf8(message.formatted()).unwrap();
        assert!(data.contains("To: recipient@example.com\r\n"));
        assert!(data.contains("Cc: copy@example.org\r\n"));
        assert!(data.contains("Subject: Testing\r\n"));
        assert!(data.contains("In-Reply-To: <original@example.com>\r\n"));
        assert!(data.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(data.contains("\r\n\r\nPlain text"));
        assert_eq!(message.envelope().to().len(), 2);

        let mut invalid = draft();
        invalid.in_reply_to = Some("<original@example.com>\r\nBcc: other@example.org".into());
        assert!(matches!(
            build_message(invalid, &[], MailOptions::default()),
            Err(ServiceError::InvalidMessage)
        ));
    }

    #[test]
    fn rejects_missing_starttls_before_authentication_and_maps_smtp_status() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let store = Arc::new(MemoryCredentialStore::default());
            store
                .save(
                    "local",
                    CredentialService::Smtp,
                    &Secret::new(address.to_string()),
                )
                .unwrap();
            let server = ServerConfig {
                host: address.ip().to_string(),
                port: address.port(),
                username: "local".into(),
                tls: SecurityMode::StartTls,
            };
            let mock = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                socket.write_all(b"220 localhost ready\r\n").await.unwrap();
                let mut command = String::new();
                socket.read_line(&mut command).await.unwrap();
                assert!(command.starts_with("EHLO "));
                socket
                    .write_all(b"250-localhost\r\n250 AUTH PLAIN\r\n")
                    .await
                    .unwrap();
                command.clear();
                assert_eq!(socket.read_line(&mut command).await.unwrap(), 0);
                let (mut socket, _) = listener.accept().await.unwrap();
                socket
                    .write_all(b"535 Authentication rejected\r\n")
                    .await
                    .unwrap();
            });
            let deadline = Duration::from_secs(3);
            assert_eq!(
                send_plain_text(
                    &server,
                    "local",
                    store,
                    AuthMethod::Password,
                    draft(),
                    deadline
                )
                .await,
                Err(ServiceError::Tls),
            );
            let error = AsyncSmtpConnection::connect_tokio1(
                address,
                Some(deadline),
                &ClientId::default(),
                None,
                None,
            )
            .await
            .err()
            .expect("SMTP rejection");
            assert_eq!(map_smtp(&error, Phase::Auth), ServiceError::Authentication);
            assert_eq!(
                map_smtp(&error, Phase::Send),
                ServiceError::SmtpRejected(535)
            );
            mock.await.unwrap();
        });
    }
    #[cfg(feature = "mail-services")]
    #[test]
    fn round_trips_binary_attachments_and_rejects_changed_files() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("报告.pdf");
        std::fs::write(&path, [0, 255, 42, 10]).unwrap();
        let selected = OutgoingAttachment::inspect(path.clone()).unwrap();
        let wire = build_message(
            draft(),
            std::slice::from_ref(&selected),
            MailOptions::default(),
        )
        .unwrap()
        .formatted();
        let parsed = mail_parser::MessageParser::default().parse(&wire).unwrap();
        let part = parsed.attachments().next().unwrap();
        assert_eq!(part.attachment_name(), Some("报告.pdf"));
        assert_eq!(part.content_type().unwrap().subtype(), Some("pdf"));
        assert_eq!(part.decoded().as_ref(), [0, 255, 42, 10]);
        assert_eq!(parsed.subject(), Some("Testing"));
        assert_eq!(attachment_total(std::slice::from_ref(&selected)), Ok(4));
        assert_eq!(
            attachment_total(&vec![selected.clone(); MAX_ATTACHMENTS + 1]),
            Err(ServiceError::AttachmentLimit)
        );
        std::fs::write(path, [1, 2]).unwrap();
        assert!(matches!(
            build_message(draft(), &[selected], MailOptions::default()),
            Err(ServiceError::AttachmentChanged)
        ));
    }
}
