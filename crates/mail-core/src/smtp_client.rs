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
    ServerConfig, ServiceError, TlsMode,
    credentials::{AuthMethod, CredentialService, CredentialStore},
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
    let (envelope, wire) = spawn_blocking(move || {
        let message = build_message(mail, &files)?;
        Ok::<_, ServiceError>((message.envelope().clone(), message.formatted()))
    })
    .await
    .map_err(|_| ServiceError::WorkerUnavailable)??;
    let start = tokio::time::Instant::now();
    let mut connection = connect_authenticated(server, account_id, store, auth, deadline).await?;
    let remaining = deadline
        .checked_sub(start.elapsed())
        .ok_or(ServiceError::Timeout)?;
    timeout(remaining, connection.send(&envelope, &wire))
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
    let account_id = account_id.to_owned();
    let secret = spawn_blocking(move || store.get(&account_id, CredentialService::Smtp))
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)??
        .ok_or(ServiceError::MissingCredential)?;
    if secret.expose().is_empty() || secret.expose().chars().any(char::is_control) {
        return Err(ServiceError::InvalidCredential);
    }
    let credentials = Credentials::new(server.username.clone(), secret.expose().to_owned());
    let mechanisms = match auth {
        AuthMethod::Password => &[Mechanism::Plain, Mechanism::Login][..],
        AuthMethod::Xoauth2 => &[Mechanism::Xoauth2][..],
    };
    let tls = TlsParameters::builder(server.host.clone())
        .set_min_tls_version(TlsVersion::Tlsv12)
        .build_native()
        .map_err(|_| ServiceError::Tls)?;
    timeout(
        deadline,
        authenticate(server, deadline, tls, mechanisms, &credentials),
    )
    .await
    .map_err(|_| ServiceError::Timeout)?
}

async fn authenticate(
    server: &ServerConfig,
    deadline: Duration,
    tls: TlsParameters,
    mechanisms: &[Mechanism],
    credentials: &Credentials,
) -> Result<AsyncSmtpConnection, ServiceError> {
    let (implicit, upgrade) = match server.tls {
        TlsMode::Implicit => (Some(tls), None),
        TlsMode::StartTlsRequired => (None, Some(tls)),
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
    let reply = connection
        .auth(mechanisms, credentials)
        .await
        .map_err(|error| map_smtp(&error, Phase::Auth))?;
    if !reply.has_code(235) {
        return Err(ServiceError::Authentication);
    }
    Ok(connection)
}

fn build_message(
    mail: PlainTextMail,
    files: &[OutgoingAttachment],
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
    let plain = SinglePart::plain(mail.body);
    if files.is_empty() {
        return builder
            .singlepart(plain)
            .map_err(|_| ServiceError::InvalidMessage);
    }
    attachment_total(files)?;
    let mut mixed = MultiPart::mixed().singlepart(plain);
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
        let mut bytes = Vec::new();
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
    if matches!(phase, Phase::Send) && (io.is_some() || error.is_response()) {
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
        let message = build_message(draft(), &[]).unwrap();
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
            build_message(invalid, &[]),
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
                tls: TlsMode::StartTlsRequired,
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
        let wire = build_message(draft(), std::slice::from_ref(&selected))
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
            build_message(draft(), &[selected]),
            Err(ServiceError::AttachmentChanged)
        ));
    }
}
