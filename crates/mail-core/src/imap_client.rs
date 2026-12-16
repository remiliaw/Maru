use std::{collections::BTreeMap, sync::Arc, thread, time::Duration};

use async_imap::{
    Authenticator, Client, Session,
    error::Error as ImapError,
    imap_proto::{
        AttributeValue, Capability, MailboxDatum, MessageSection, Response, ResponseCode,
        SectionPath, Status,
    },
    types::{Flag, NameAttribute},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use chrono::{DateTime, Utc};
use mail_parser::MessageParser;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    runtime::Builder,
    sync::{mpsc, oneshot},
    time::{Instant, timeout, timeout_at},
};
use tokio_native_tls::{TlsConnector, native_tls};

use crate::{
    ServerConfig, ServiceError,
    credentials::{AuthMethod, CredentialService, CredentialStore, Secret},
    providers::{SecurityMode, requires_imap_id_for_host},
    service_error::{network_error, validate_server},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderKind {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Archive,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImapFolder {
    /// Use this exact wire name in subsequent IMAP calls.
    pub remote_name: String,
    pub display_name: String,
    pub delimiter: Option<String>,
    pub kind: FolderKind,
    pub selectable: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ImapHeader {
    pub thread: crate::mail_headers::ThreadHeaders,
    pub uid: u32,
    pub subject: Option<String>,
    pub from_address: Option<String>,
    pub from_name: Option<String>,
    pub date: Option<DateTime<Utc>>,
    pub seen: bool,
    pub starred: bool,
}

#[cfg(feature = "mail-services")]
#[derive(Debug)]
pub(crate) struct FolderDelta {
    pub validity: u32,
    pub high_uid: u32,
    pub headers: Vec<ImapHeader>,
    pub flags: Vec<MessageFlags>,
    pub removed: Vec<u32>,
}

#[cfg(feature = "mail-services")]
#[derive(Debug)]
pub(crate) struct MessageFlags {
    pub uid: u32,
    pub seen: bool,
    pub starred: bool,
}

type Result<T> = std::result::Result<T, ServiceError>;
type Reply<T> = oneshot::Sender<Result<T>>;

enum Request {
    #[cfg(feature = "mail-services")]
    Change(String, Vec<u32>, u32, MessageChange, Reply<()>),
    Check(Reply<()>),
    Folders {
        interactive: bool,
        reply: Reply<Vec<ImapFolder>>,
    },
    SentCopy(String, Vec<u8>, Reply<()>),
    Recent {
        folder: String,
        limit: u32,
        reply: Reply<Vec<ImapHeader>>,
    },
    #[cfg(feature = "mail-services")]
    Preview(String, u32, u32, Reply<parts::Preview>),
    #[cfg(feature = "mail-services")]
    Download(
        String,
        u32,
        u32,
        parts::Section,
        Option<std::path::PathBuf>,
        Reply<parts::Payload>,
    ),
    Raw {
        folder: String,
        uid: u32,
        validity: Option<u32>,
        reply: Reply<Vec<u8>>,
    },
    #[cfg(feature = "mail-services")]
    Delta {
        folder: String,
        cursor: Option<(u32, u32)>,
        cached: Vec<u32>,
        reply: Reply<FolderDelta>,
    },
}

#[cfg(feature = "mail-services")]
pub(crate) enum MessageChange {
    Seen(bool),
    Delete { trash: Option<String> },
    Archive { target: String },
}

/// One runtime per account. Interactive reads and changes need not wait for
/// background discovery, flag scans or sent-copy uploads.
#[derive(Clone)]
pub struct ImapClient {
    shutdown: tokio::sync::broadcast::Sender<()>,
    requests: mpsc::Sender<Request>,
    background: mpsc::Sender<Request>,
    #[cfg(feature = "mail-services")]
    pub(crate) account_id: String,
}

impl ImapClient {
    #[cfg(feature = "mail-services")]
    pub(crate) async fn change_message(
        &self,
        folder: String,
        uids: Vec<u32>,
        validity: u32,
        change: MessageChange,
    ) -> Result<()> {
        self.request(|reply| Request::Change(folder, uids, validity, change, reply))
            .await
    }
    pub fn spawn(
        server: ServerConfig,
        account_id: String,
        credentials: Arc<dyn CredentialStore>,
        auth: AuthMethod,
        deadline: Duration,
    ) -> Result<Self> {
        let requires_imap_id = requires_imap_id_for_host(&server.host);
        Self::spawn_with_client_id(
            server,
            account_id,
            credentials,
            auth,
            deadline,
            requires_imap_id,
        )
    }

    pub fn spawn_with_client_id(
        server: ServerConfig,
        account_id: String,
        credentials: Arc<dyn CredentialStore>,
        auth: AuthMethod,
        deadline: Duration,
        requires_imap_id: bool,
    ) -> Result<Self> {
        validate_server(&server, deadline)?;
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()
            .map_err(|_| ServiceError::Tls)?;
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ServiceError::WorkerUnavailable)?;
        let (requests, receiver) = mpsc::channel(16);
        let (background, sync) = mpsc::channel(8);
        #[cfg(feature = "mail-services")]
        let client_account_id = account_id.clone();
        let worker = Worker {
            server,
            account_id,
            credentials,
            auth,
            deadline,
            tls: tls.into(),
            requires_imap_id,
        };
        let (shutdown, mut stop) = tokio::sync::broadcast::channel(1);
        thread::Builder::new()
            .name("maru-imap".into())
            .spawn(move || {
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = stop.recv() => {},
                        _ = async {tokio::join!(biased; worker.run(receiver), worker.run(sync));} => {},
                    }
                })
            })
            .map_err(|_| ServiceError::WorkerUnavailable)?;
        Ok(Self {
            shutdown,
            requests,
            background,
            #[cfg(feature = "mail-services")]
            account_id: client_account_id,
        })
    }

    /// Retire both queues and cached sessions, including outstanding client clones.
    pub fn retire(&self) {
        let _ = self.shutdown.send(());
    }

    pub async fn check_connection(&self) -> Result<()> {
        self.request(Request::Check).await
    }

    pub async fn list_folders(&self) -> Result<Vec<ImapFolder>> {
        self.request(|reply| Request::Folders {
            interactive: false,
            reply,
        })
        .await
    }

    #[cfg(feature = "mail-services")]
    pub(crate) async fn action_folders(&self) -> Result<Vec<ImapFolder>> {
        self.request(|reply| Request::Folders {
            interactive: true,
            reply,
        })
        .await
    }

    /// Find the server's Sent folder and add the MIME only if its Message-ID
    /// is absent. This also makes retries after interrupted APPEND safe.
    pub async fn save_sent_copy(&self, message_id: String, mime: Vec<u8>) -> Result<()> {
        self.request(|reply| Request::SentCopy(message_id, mime, reply))
            .await
    }

    /// Fetches at most `limit` headers, newest mailbox sequence first.
    pub async fn recent_headers(&self, folder: &str, limit: u32) -> Result<Vec<ImapHeader>> {
        validate_folder(folder)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.request(|reply| Request::Recent {
            folder: folder.into(),
            limit,
            reply,
        })
        .await
    }

    /// Fetches exact RFC822 bytes without marking the message as read.
    pub async fn fetch_raw(&self, folder: &str, uid: u32) -> Result<Vec<u8>> {
        self.fetch_raw_at(folder, uid, None).await
    }

    pub(crate) async fn fetch_raw_at(
        &self,
        folder: &str,
        uid: u32,
        validity: Option<u32>,
    ) -> Result<Vec<u8>> {
        validate_folder(folder)?;
        if uid == 0 {
            return Err(ServiceError::InvalidMailbox);
        }
        self.request(|reply| Request::Raw {
            folder: folder.into(),
            uid,
            validity,
            reply,
        })
        .await
    }

    #[cfg(feature = "mail-services")]
    pub(crate) async fn folder_delta(
        &self,
        folder: &str,
        cursor: Option<(u32, u32)>,
        cached: Vec<u32>,
    ) -> Result<FolderDelta> {
        validate_folder(folder)?;
        self.request(|reply| Request::Delta {
            folder: folder.into(),
            cursor,
            cached,
            reply,
        })
        .await
    }

    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Request) -> Result<T> {
        let (reply, response) = oneshot::channel();
        let request = command(reply);
        let queue = match &request {
            Request::Folders {
                interactive: false, ..
            }
            | Request::SentCopy(..) => &self.background,
            #[cfg(feature = "mail-services")]
            Request::Delta { .. } | Request::Download(..) => &self.background,
            _ => &self.requests,
        };
        queue
            .send(request)
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)?;
        response
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)?
    }
}

struct Worker {
    server: ServerConfig,
    account_id: String,
    credentials: Arc<dyn CredentialStore>,
    auth: AuthMethod,
    deadline: Duration,
    tls: TlsConnector,
    requires_imap_id: bool,
}

type TlsSession = Session<tokio_native_tls::TlsStream<TcpStream>>;

const IDLE_LIMIT: Duration = Duration::from_secs(45);

/// Take exclusive ownership before awaiting. A cancelled read, failed command
/// or timeout drops the socket, including any partially received literal.
struct Idle<S> {
    session: S,
    since: Instant,
}

async fn read_reusing<S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send, T>(
    idle: &mut Option<Idle<Session<S>>>,
    connect: impl Future<Output = Result<Session<S>>>,
    deadline: Duration,
    operation: impl AsyncFn(&mut Session<S>) -> Result<T>,
) -> Result<T> {
    timeout(deadline, async {
        if let Some(mut cached) = idle.take().filter(|c| c.since.elapsed() < IDLE_LIMIT) {
            // Check for silent disconnects after sleep without adding a
            // round trip to every click. The probe shares the read deadline.
            let live = cached.since.elapsed() < Duration::from_secs(5)
                || matches!(
                    timeout(
                        Duration::from_secs(2),
                        run_tagged(&mut cached.session, "NOOP", |_| {})
                    )
                    .await,
                    Ok(Ok(()))
                );
            if live {
                match operation(&mut cached.session).await {
                    Ok(value) => {
                        cached.since = Instant::now();
                        *idle = Some(cached);
                        return Ok(value);
                    }
                    // Replay a read only once, with a fresh login and the original deadline.
                    Err(ServiceError::Network(_) | ServiceError::Timeout) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let mut session = connect.await?;
        let value = operation(&mut session).await?;
        *idle = Some(Idle {
            session,
            since: Instant::now(),
        });
        Ok(value)
    })
    .await
    .map_err(|_| ServiceError::Timeout)?
}

async fn deliver_read<T>(mut reply: Reply<T>, download: impl Future<Output = Result<T>>) {
    tokio::select! {
        biased;
        _ = reply.closed() => {}
        result = download => { let _ = reply.send(result); }
    }
}

impl Worker {
    async fn run(&self, mut requests: mpsc::Receiver<Request>) {
        let mut idle: Option<Idle<TlsSession>> = None;
        let long = self.deadline.max(Duration::from_secs(90));
        loop {
            let next = if let Some(cached) = &idle {
                match timeout_at(cached.since + IDLE_LIMIT, requests.recv()).await {
                    Ok(next) => next,
                    Err(_) => {
                        if let Some(mut cached) = idle.take() {
                            let _ =
                                timeout(Duration::from_millis(500), cached.session.logout()).await;
                        }
                        continue;
                    }
                }
            } else {
                requests.recv().await
            };
            let Some(request) = next else { break };
            match request {
                #[cfg(feature = "mail-services")]
                Request::Change(folder, uids, validity, change, reply) => {
                    idle = None;
                    self.once(reply, self.deadline, async |session| {
                        change_message(session, &folder, &uids, validity, change).await
                    })
                    .await
                }
                Request::Check(reply) => {
                    idle = None;
                    self.once(reply, self.deadline, async |session| {
                        session
                            .noop()
                            .await
                            .map_err(|error| map_imap(error, Phase::Command))
                    })
                    .await
                }
                Request::Folders { reply, .. } => {
                    self.read(&mut idle, reply, self.deadline, async |session| {
                        folders(session).await
                    })
                    .await
                }
                Request::SentCopy(message_id, mime, reply) => {
                    idle = None;
                    self.once(reply, long, async |session| {
                        let sent = folders(session)
                            .await?
                            .into_iter()
                            .find(|folder| folder.selectable && folder.kind == FolderKind::Sent)
                            .ok_or(ServiceError::SentFolderUnavailable)?;
                        append_if_absent(session, &sent.remote_name, &message_id, &mime).await
                    })
                    .await
                }
                Request::Recent {
                    folder,
                    limit,
                    reply,
                } => {
                    self.read(&mut idle, reply, self.deadline, async |session| {
                        recent(session, &folder, limit).await
                    })
                    .await
                }
                #[cfg(feature = "mail-services")]
                Request::Preview(folder, uid, validity, reply) => {
                    self.read(&mut idle, reply, long, async |session| {
                        parts::preview(session, &folder, uid, validity).await
                    })
                    .await
                }
                #[cfg(feature = "mail-services")]
                Request::Download(folder, uid, validity, section, dir, reply) => {
                    self.read(
                        &mut idle,
                        reply,
                        long.max(Duration::from_secs(300)),
                        async |session| {
                            parts::download(
                                session,
                                &folder,
                                uid,
                                validity,
                                &section,
                                dir.as_deref(),
                            )
                            .await
                        },
                    )
                    .await
                }
                Request::Raw {
                    folder,
                    uid,
                    validity,
                    reply,
                } => {
                    self.read(&mut idle, reply, long, async |session| {
                        raw_at(session, &folder, uid, validity).await
                    })
                    .await
                }
                #[cfg(feature = "mail-services")]
                Request::Delta {
                    folder,
                    cursor,
                    cached,
                    reply,
                } => {
                    self.read(&mut idle, reply, self.deadline, async |session| {
                        folder_delta(session, &folder, cursor, &cached).await
                    })
                    .await
                }
            }
        }
    }

    async fn login(&self) -> Result<TlsSession> {
        let secret = self
            .auth
            .secret(
                &self.account_id,
                CredentialService::Imap,
                &self.server,
                self.credentials.clone(),
            )
            .await?;
        timeout(self.deadline, self.connect(&secret))
            .await
            .map_err(|_| ServiceError::Timeout)?
    }

    async fn read<T>(
        &self,
        idle: &mut Option<Idle<TlsSession>>,
        reply: Reply<T>,
        deadline: Duration,
        operation: impl AsyncFn(&mut TlsSession) -> Result<T>,
    ) {
        deliver_read(reply, read_reusing(idle, self.login(), deadline, operation)).await;
    }

    // Credential checks and writes always use fresh sessions. A failed
    // STORE, MOVE or APPEND is never automatically replayed here.
    async fn once<T>(
        &self,
        reply: Reply<T>,
        deadline: Duration,
        operation: impl AsyncFnOnce(&mut TlsSession) -> Result<T>,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = timeout(deadline, async {
            let mut session = self.login().await?;
            let value = operation(&mut session).await?;
            Ok((value, session))
        })
        .await
        .unwrap_or(Err(ServiceError::Timeout));
        match result {
            Ok((value, mut session)) => {
                let _ = reply.send(Ok(value));
                let _ = timeout(Duration::from_millis(500), session.logout()).await;
            }
            Err(error) => {
                let _ = reply.send(Err(error));
            }
        }
    }

    async fn connect(&self, secret: &Secret) -> Result<TlsSession> {
        let secret = secret.expose();
        if secret.is_empty() || secret.chars().any(char::is_control) {
            return Err(ServiceError::InvalidCredential);
        }
        let server = &self.server;
        let mut tcp = TcpStream::connect((server.host.as_str(), server.port))
            .await
            .map_err(|error| network_error(&error))?;
        if server.tls == SecurityMode::StartTls {
            let mut clear = Client::new(tcp);
            read_greeting(&mut clear).await?;
            clear
                .run_command_and_check_ok("STARTTLS", None)
                .await
                .map_err(|error| map_imap(error, Phase::StartTls))?;
            // Drops the pre-TLS parser and any plaintext buffered in it.
            tcp = clear.into_inner();
        }
        let tls = self
            .tls
            .connect(&server.host, tcp)
            .await
            .map_err(|_| ServiceError::Tls)?;
        let mut client = Client::new(tls);
        if server.tls == SecurityMode::Tls {
            read_greeting(&mut client).await?;
        }
        let mut session =
            authenticate_session(client, &self.auth, &server.username, secret).await?;
        identify_client(&mut session, self.requires_imap_id).await?;
        Ok(session)
    }
}

async fn authenticate_session<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    client: Client<T>,
    auth: &AuthMethod,
    username: &str,
    secret: &str,
) -> Result<Session<T>> {
    if auth.is_password() {
        client.login(username, secret).await
    } else {
        client
            .authenticate(
                "XOAUTH2",
                OAuthChallenge(Some(format!(
                    "user={}\x01auth=Bearer {secret}\x01\x01",
                    username
                ))),
            )
            .await
    }
    .map_err(|(error, _)| auth.auth_error(map_imap(error, Phase::Auth)))
}

struct OAuthChallenge(Option<String>);

impl Authenticator for OAuthChallenge {
    type Response = String;

    fn process(&mut self, _: &[u8]) -> String {
        // An OAuth error challenge must receive an empty response.
        self.0.take().unwrap_or_default()
    }
}

async fn read_greeting<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    client: &mut Client<T>,
) -> Result<()> {
    match client.read_response().await {
        Ok(Some(response))
            if matches!(
                response.parsed(),
                Response::Data {
                    status: Status::Ok,
                    ..
                }
            ) =>
        {
            Ok(())
        }
        Ok(Some(_)) => Err(ServiceError::Protocol),
        Ok(None) => Err(ServiceError::Network(std::io::ErrorKind::UnexpectedEof)),
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            Err(ServiceError::Protocol)
        }
        Err(error) => Err(network_error(&error)),
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Auth,
    StartTls,
    Command,
}

fn map_imap(error: ImapError, phase: Phase) -> ServiceError {
    use std::io::ErrorKind;
    match error {
        ImapError::Io(error) if error.kind() == ErrorKind::InvalidData => ServiceError::Protocol,
        ImapError::Io(error) => network_error(&error),
        ImapError::ConnectionLost => ServiceError::Network(ErrorKind::UnexpectedEof),
        ImapError::No(_) | ImapError::Bad(_) => match phase {
            Phase::Auth => ServiceError::Authentication,
            Phase::StartTls => ServiceError::Tls,
            Phase::Command => ServiceError::Rejected,
        },
        ImapError::Validate(_) if matches!(phase, Phase::Auth) => ServiceError::InvalidCredential,
        _ => ServiceError::Protocol,
    }
}

fn validate_folder(folder: &str) -> Result<()> {
    if folder.is_empty() || folder.chars().any(char::is_control) {
        return Err(ServiceError::InvalidMailbox);
    }
    Ok(())
}

async fn identify_client<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    required: bool,
) -> Result<()> {
    if required {
        // async-imap 0.12's id() drops the tagged result. Check it so that a
        // rejection fails the connection test before the first mailbox command.
        const ID: &str = concat!(
            "ID (\"name\" \"Maru\" \"version\" \"",
            env!("CARGO_PKG_VERSION"),
            "\" \"vendor\" \"Maru\")",
        );
        run_tagged(session, ID, |_| {}).await?;
    }
    Ok(())
}

async fn folders<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
) -> Result<Vec<ImapFolder>> {
    let mut special_use = false;
    run_tagged(session, "CAPABILITY", |response| {
        if let Response::Capabilities(capabilities) = response {
            special_use |= capabilities.iter().any(|cap|
                matches!(cap, Capability::Atom(name) if name.eq_ignore_ascii_case("SPECIAL-USE")));
        }
    })
    .await?;
    let command = if special_use {
        "LIST \"\" \"*\" RETURN (SPECIAL-USE)"
    } else {
        "LIST \"\" \"*\""
    };
    let mut folders = Vec::new();
    run_tagged(session, command, |response| {
        if let Response::MailboxData(MailboxDatum::List(name)) = response {
            let display_name = decode_mailbox_name(&name.name);
            folders.push(ImapFolder {
                kind: folder_kind(&name.name, &display_name, name.delimiter.as_deref(), &name.name_attributes),
                display_name,
                remote_name: name.name.to_string(),
                delimiter: name.delimiter.as_deref().map(str::to_owned),
                selectable: !name.name_attributes.contains(&NameAttribute::NoSelect)
                    && !name.name_attributes.iter().any(|attr|
                        matches!(attr, NameAttribute::Extension(value) if value.eq_ignore_ascii_case("\\NonExistent"))),
            });
        }
    }).await?;
    Ok(folders)
}

fn decode_mailbox_name(name: &str) -> String {
    let mut decoded = String::new();
    let mut remaining = name;
    while let Some((text, shifted)) = remaining.split_once('&') {
        let Some((encoded, rest)) = shifted.split_once('-') else {
            return name.into();
        };
        decoded.push_str(text);
        if encoded.is_empty() {
            decoded.push('&');
        } else {
            let Ok(bytes) = STANDARD_NO_PAD.decode(encoded.replace(',', "/")) else {
                return name.into();
            };
            let (pairs, remainder) = bytes.as_chunks::<2>();
            if !remainder.is_empty() {
                return name.into();
            }
            let units: Vec<_> = pairs.iter().copied().map(u16::from_be_bytes).collect();
            let Ok(text) = String::from_utf16(&units) else {
                return name.into();
            };
            decoded.push_str(&text);
        }
        remaining = rest;
    }
    decoded.push_str(remaining);
    decoded
}

fn folder_kind(
    wire: &str,
    display: &str,
    delimiter: Option<&str>,
    attrs: &[NameAttribute<'_>],
) -> FolderKind {
    use FolderKind::*;
    if wire.eq_ignore_ascii_case("INBOX") {
        return Inbox;
    }
    for attribute in attrs {
        match attribute {
            NameAttribute::Sent => return Sent,
            NameAttribute::Drafts => return Drafts,
            NameAttribute::Trash => return Trash,
            NameAttribute::Archive => return Archive,
            NameAttribute::Junk | NameAttribute::Flagged => return Other,
            _ => {}
        }
    }
    if attrs.contains(&NameAttribute::All) {
        return Archive;
    }
    let leaf = delimiter
        .filter(|separator| !separator.is_empty())
        .and_then(|separator| display.rsplit_once(separator).map(|(_, leaf)| leaf))
        .unwrap_or(display);
    // Servers without SPECIAL-USE commonly use these names.
    match leaf.to_ascii_lowercase().as_str() {
        "sent" | "sent messages" | "sent items" | "sent mail" | "已发送" | "已发送邮件"
        | "寄件備份" | "寄件備份郵件" => Sent,
        "draft" | "drafts" | "草稿" | "草稿箱" => Drafts,
        "trash" | "deleted" | "deleted items" | "deleted messages" | "已删除" | "已删除邮件"
        | "垃圾桶" | "廢紙簍" => Trash,
        "archive" | "archives" | "all mail" | "归档" | "封存" | "所有邮件" => Archive,
        _ => Other,
    }
}

async fn recent<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    limit: u32,
) -> Result<Vec<ImapHeader>> {
    let last = examine(session, folder).await?.exists;
    recent_selected(session, last, limit).await
}

async fn recent_selected<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    last: u32,
    limit: u32,
) -> Result<Vec<ImapHeader>> {
    if last == 0 || limit == 0 {
        return Ok(Vec::new());
    }
    let first = last.saturating_sub(limit - 1).max(1);
    let command = format!("FETCH {first}:{last} (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])");
    let mut headers = BTreeMap::new();
    let parser = MessageParser::default();
    run_tagged(session, &command, |response| {
        if let Response::Fetch(sequence, attrs) = response
            && (first..=last).contains(sequence)
            && let Some(header) = parse_header(&parser, attrs)
        {
            headers.insert(header.uid, header);
        }
    })
    .await?;
    Ok(headers.into_values().rev().take(limit as usize).collect())
}

fn fetch_uid(attrs: &[AttributeValue<'_>]) -> Option<u32> {
    attrs.iter().find_map(|attr| match attr {
        AttributeValue::Uid(uid) if *uid > 0 => Some(*uid),
        _ => None,
    })
}

fn parse_header(parser: &MessageParser, attrs: &[AttributeValue<'_>]) -> Option<ImapHeader> {
    let uid = fetch_uid(attrs)?;
    let header = attrs.iter().find_map(|attr| match attr {
        AttributeValue::BodySection {
            section: Some(SectionPath::Full(MessageSection::Header)),
            index: None,
            data: Some(bytes),
        }
        | AttributeValue::Rfc822Header(Some(bytes)) => Some(bytes.as_ref()),
        _ => None,
    })?;
    let message = parser.parse_headers(header);
    let from = message
        .as_ref()
        .and_then(|message| message.from())
        .and_then(|list| list.first());
    let mut seen = false;
    let mut starred = false;
    let mut internal_date = None;
    for attr in attrs {
        match attr {
            AttributeValue::Flags(flags) => {
                for flag in flags {
                    let flag = Flag::from(flag.as_ref());
                    seen |= flag == Flag::Seen;
                    starred |= flag == Flag::Flagged;
                }
            }
            AttributeValue::InternalDate(date) => {
                internal_date = DateTime::parse_from_str(date.trim(), "%d-%b-%Y %H:%M:%S %z")
                    .ok()
                    .map(|date| date.with_timezone(&Utc));
            }
            _ => {}
        }
    }
    Some(ImapHeader {
        thread: message
            .as_ref()
            .map(|m| {
                crate::mail_headers::ThreadHeaders::new(
                    m.message_id(),
                    m.in_reply_to(),
                    m.references(),
                )
            })
            .unwrap_or_default(),
        uid,
        subject: message
            .as_ref()
            .and_then(|message| message.subject())
            .map(str::to_owned),
        from_address: from
            .as_ref()
            .and_then(|from| from.address())
            .map(str::to_owned),
        from_name: from
            .as_ref()
            .and_then(|from| from.name())
            .map(str::to_owned),
        date: message
            .as_ref()
            .and_then(|message| message.date())
            .and_then(|date| DateTime::from_timestamp(date.to_timestamp(), 0))
            .or(internal_date),
        seen,
        starred,
    })
}

#[cfg(test)]
async fn raw<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
) -> Result<Vec<u8>> {
    raw_at(session, folder, uid, None).await
}

async fn raw_at<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    uid: u32,
    validity: Option<u32>,
) -> Result<Vec<u8>> {
    let mailbox = examine(session, folder).await?;
    if validity.is_some() && validity != mailbox.validity {
        return Err(ServiceError::MailboxChanged);
    }
    raw_selected(session, uid).await
}

async fn raw_selected<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    uid: u32,
) -> Result<Vec<u8>> {
    const LIMIT: usize = 64 * 1024 * 1024;
    let command = format!(
        "UID FETCH {uid} (UID RFC822.SIZE BODY.PEEK[]<0.{}>)",
        LIMIT + 1
    );
    let mut body = None;
    let mut too_large = false;
    run_tagged(session, &command, |response| {
        if let Response::Fetch(_, attrs) = response
            && fetch_uid(attrs) == Some(uid)
        {
            too_large |= attrs.iter().any(
                |attr| matches!(attr, AttributeValue::Rfc822Size(size) if *size as usize > LIMIT),
            );
            let bytes = attrs.iter().find_map(|attr| match attr {
                AttributeValue::BodySection {
                    section: None,
                    index: Some(0) | None,
                    data: Some(bytes),
                }
                | AttributeValue::Rfc822(Some(bytes)) => Some(bytes),
                _ => None,
            });
            if let Some(bytes) = bytes {
                too_large |= bytes.len() > LIMIT;
                if !too_large {
                    body = Some(bytes.to_vec());
                }
            }
        }
    })
    .await?;
    if too_large {
        return Err(ServiceError::MessageTooLarge);
    }
    body.ok_or(ServiceError::MessageNotFound)
}

struct SelectedMailbox {
    exists: u32,
    validity: Option<u32>,
    #[cfg(feature = "mail-services")]
    next_uid: Option<u32>,
}

async fn examine<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
) -> Result<SelectedMailbox> {
    select_mailbox(session, folder, false).await
}

async fn select_mailbox<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    write: bool,
) -> Result<SelectedMailbox> {
    validate_folder(folder)?;
    let folder = quoted_folder(folder);
    let verb = if write { "SELECT" } else { "EXAMINE" };
    let mut read_only = false;
    let mut exists = None;
    let mut validity = None;
    #[cfg(feature = "mail-services")]
    let mut next_uid = None;
    run_tagged(
        session,
        &format!("{verb} {folder}"),
        |response| match response {
            Response::MailboxData(MailboxDatum::Exists(count)) => exists = Some(*count),
            Response::Data { outcome, .. } | Response::Done { outcome, .. } => match outcome.code {
                Some(ResponseCode::UidValidity(value)) if value > 0 => validity = Some(value),
                Some(ResponseCode::ReadOnly) => read_only = true,
                #[cfg(feature = "mail-services")]
                Some(ResponseCode::UidNext(value)) if value > 0 => {
                    next_uid = Some(value);
                }
                _ => {}
            },
            _ => {}
        },
    )
    .await?;
    if write && read_only {
        return Err(ServiceError::Rejected);
    }
    Ok(SelectedMailbox {
        exists: exists.ok_or(ServiceError::Protocol)?,
        validity,
        #[cfg(feature = "mail-services")]
        next_uid,
    })
}

fn quoted_folder(folder: &str) -> String {
    format!("\"{}\"", folder.replace('\\', "\\\\").replace('"', "\\\""))
}

async fn append_if_absent<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    message_id: &str,
    mime: &[u8],
) -> Result<()> {
    if !message_id.starts_with('<')
        || !message_id.ends_with('>')
        || !message_id.contains('@')
        || message_id.chars().any(char::is_control)
    {
        return Err(ServiceError::InvalidMessage);
    }
    select_mailbox(session, folder, false).await?;
    let mut search_result = None;
    run_tagged(
        session,
        &format!("UID SEARCH HEADER Message-ID {}", quoted_folder(message_id)),
        |response| {
            if let Response::MailboxData(MailboxDatum::Search(uids)) = response {
                search_result = Some(!uids.is_empty());
            }
        },
    )
    .await?;
    if !search_result.ok_or(ServiceError::Protocol)? {
        session
            .append(folder, Some("(\\Seen)"), None, mime)
            .await
            .map_err(|error| map_imap(error, Phase::Command))?;
    }
    Ok(())
}

#[cfg(feature = "mail-services")]
async fn change_message<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    uids: &[u32],
    validity: u32,
    change: MessageChange,
) -> Result<()> {
    if uids.is_empty() || uids.contains(&0) {
        return Err(ServiceError::InvalidMailbox);
    }
    let uid = uids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mailbox = select_mailbox(session, folder, true).await?;
    if mailbox.validity != Some(validity) {
        return Err(ServiceError::MailboxChanged);
    }
    match change {
        MessageChange::Seen(seen) => {
            let sign = if seen { '+' } else { '-' };
            run_tagged(
                session,
                &format!("UID STORE {uid} {sign}FLAGS.SILENT (\\Seen)"),
                |_| {},
            )
            .await
        }
        change => {
            let trash = match change {
                MessageChange::Delete { trash } => trash,
                MessageChange::Archive { target } => {
                    if target == folder {
                        return Ok(());
                    }
                    Some(target)
                }
                MessageChange::Seen(_) => return Err(ServiceError::InvalidMailbox),
            };
            let mut move_supported = false;
            let mut uidplus = false;
            run_tagged(session, "CAPABILITY", |response| {
                if let Response::Capabilities(values) = response {
                    for value in values {
                        if let Capability::Atom(value) = value {
                            let rev2 = value.eq_ignore_ascii_case("IMAP4rev2");
                            move_supported |= value.eq_ignore_ascii_case("MOVE") || rev2;
                            uidplus |= value.eq_ignore_ascii_case("UIDPLUS") || rev2;
                        }
                    }
                }
            })
            .await?;
            if let Some(target) = trash.as_deref().filter(|target| *target != folder) {
                validate_folder(target)?;
                let target = quoted_folder(target);
                if move_supported {
                    return run_tagged(session, &format!("UID MOVE {uid} {target}"), |_| {}).await;
                }
                if !uidplus {
                    return Err(ServiceError::SafeDeleteUnavailable);
                }
                run_tagged(session, &format!("UID COPY {uid} {target}"), |_| {}).await?;
            } else if !uidplus {
                return Err(ServiceError::SafeDeleteUnavailable);
            }
            run_tagged(
                session,
                &format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)"),
                |_| {},
            )
            .await?;
            run_tagged(session, &format!("UID EXPUNGE {uid}"), |_| {}).await
        }
    }
}

// folder_state supplies at most 10,000 sorted UIDs. Keep each encoded set
// within the former worst case of 250 ten-digit UIDs and 249 commas.
#[cfg(feature = "mail-services")]
fn flag_set(uids: &[u32]) -> (String, usize) {
    use std::fmt::Write;
    let mut set = String::new();
    let mut start = 0;
    while start < uids.len() {
        let mut end = start;
        while end + 1 < uids.len() && uids[end].checked_add(1) == Some(uids[end + 1]) {
            end += 1;
        }
        let before = set.len();
        if before != 0 {
            set.push(',');
        }
        let _ = write!(set, "{}", uids[start]);
        if end != start {
            let _ = write!(set, ":{}", uids[end]);
        }
        if set.len() > 2749 {
            set.truncate(before);
            break;
        }
        start = end + 1;
    }
    (set, start)
}

#[cfg(feature = "mail-services")]
async fn fetch_cached_flags<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    mut cached: &[u32],
    flags: &mut Vec<MessageFlags>,
) -> Result<()> {
    while !cached.is_empty() {
        let (set, count) = flag_set(cached);
        let before = flags.len();
        match fetch_flag_set(session, &set, &cached[..count], flags).await {
            Ok(()) => cached = &cached[count..],
            Err(ServiceError::Rejected) if set.contains(':') || count > 250 => {
                // A server may impose a UID count limit. Discard any partial
                // responses to the rejected command before retrying explicitly.
                flags.truncate(before);
                for batch in cached.chunks(250) {
                    let explicit = batch
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    fetch_flag_set(session, &explicit, batch, flags).await?;
                }
                break;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(feature = "mail-services")]
async fn fetch_flag_set<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    set: &str,
    uids: &[u32],
    flags: &mut Vec<MessageFlags>,
) -> Result<()> {
    run_tagged(
        session,
        &format!("UID FETCH {set} (UID FLAGS)"),
        |response| {
            if let Response::Fetch(_, attrs) = response
                && let Some(uid) = fetch_uid(attrs)
                && uids.binary_search(&uid).is_ok()
                && let Some(values) = attrs.iter().find_map(|attr| match attr {
                    AttributeValue::Flags(values) => Some(values),
                    _ => None,
                })
            {
                flags.push(MessageFlags {
                    uid,
                    seen: values
                        .iter()
                        .any(|flag| Flag::from(flag.as_ref()) == Flag::Seen),
                    starred: values
                        .iter()
                        .any(|flag| Flag::from(flag.as_ref()) == Flag::Flagged),
                });
            }
        },
    )
    .await
}

/// A missing FLAGS response alone is not evidence of deletion. Ask for
/// exactly the absent UIDs and require a complete, unambiguous SEARCH reply.
#[cfg(feature = "mail-services")]
async fn confirmed_missing<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    cached: &[u32],
    flags: &[MessageFlags],
) -> Result<Vec<u32>> {
    let mut present: Vec<_> = flags.iter().map(|row| row.uid).collect();
    present.sort_unstable();
    if present == cached {
        return Ok(Vec::new());
    }
    let missing: Vec<_> = cached
        .iter()
        .copied()
        .filter(|uid| present.binary_search(uid).is_err())
        .collect();
    let mut pending = missing.as_slice();
    let mut removed = Vec::new();
    while !pending.is_empty() {
        let (set, count) = flag_set(pending);
        let (batch, rest) = pending.split_at(count);
        let mut found = None;
        let mut ambiguous = false;
        let result = run_tagged(session, &format!("UID SEARCH UID {set}"), |response| {
            if let Response::MailboxData(MailboxDatum::Search(ids)) = response {
                if found.is_some() || ids.iter().any(|uid| batch.binary_search(uid).is_err()) {
                    ambiguous = true;
                } else {
                    found = Some(ids.clone());
                }
            }
        })
        .await;
        // Servers without this search capability can still sync new mail.
        match result {
            Err(ServiceError::Rejected) => return Ok(Vec::new()),
            Err(error) => return Err(error),
            Ok(()) if ambiguous => return Ok(Vec::new()),
            Ok(()) => {}
        }
        let Some(mut found) = found else {
            return Ok(Vec::new());
        };
        found.sort_unstable();
        removed.extend(
            batch
                .iter()
                .copied()
                .filter(|uid| found.binary_search(uid).is_err()),
        );
        pending = rest;
    }
    Ok(removed)
}

#[cfg(feature = "mail-services")]
async fn folder_delta<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    folder: &str,
    cursor: Option<(u32, u32)>,
    cached: &[u32],
) -> Result<FolderDelta> {
    let mailbox = examine(session, folder).await?;
    let validity = mailbox.validity.ok_or(ServiceError::Protocol)?;
    let upper = mailbox.next_uid.map(|uid| uid - 1);
    let Some((_, last)) = cursor.filter(|(epoch, _)| *epoch == validity) else {
        let headers = recent_selected(session, mailbox.exists, 100).await?;
        let high_uid = upper.unwrap_or_default().max(
            headers
                .iter()
                .map(|header| header.uid)
                .max()
                .unwrap_or_default(),
        );
        return Ok(FolderDelta {
            validity,
            high_uid,
            headers,
            flags: vec![],
            removed: vec![],
        });
    };
    const MAX_HEADERS: usize = 2000;
    let mut headers = BTreeMap::new();
    let mut flags = Vec::new();
    // Bound pending header and flag allocations even after a long offline interval.
    let target = upper.map(|uid| uid.min(last.saturating_add(MAX_HEADERS as u32)));
    if let Some(first) = last.checked_add(1)
        && first <= target.unwrap_or(u32::MAX)
    {
        let end = target.unwrap_or(u32::MAX);
        let command = format!("UID FETCH {first}:{end} (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])");
        let parser = MessageParser::default();
        run_tagged(session, &command, |response| {
            if let Response::Fetch(_, attrs) = response
                && let Some(header) = parse_header(&parser, attrs)
                && (first..=end).contains(&header.uid)
            {
                headers.insert(header.uid, header);
                if headers.len() > MAX_HEADERS {
                    headers.pop_last();
                }
            }
        })
        .await?;
    }
    fetch_cached_flags(session, cached, &mut flags).await?;
    let removed = confirmed_missing(session, cached, &flags).await?;
    if !removed.is_empty() && examine(session, folder).await?.validity != Some(validity) {
        return Err(ServiceError::MailboxChanged);
    }
    let high_uid = last
        .max(target.unwrap_or_default())
        .max(headers.last_key_value().map_or(0, |(&uid, _)| uid));
    Ok(FolderDelta {
        validity,
        high_uid,
        headers: headers.into_values().collect(),
        flags,
        removed,
    })
}

// The high-level async-imap 0.12 LIST/FETCH streams discard tagged NO/BAD
// replies. Consume the parsed responses through the matching tagged status.
async fn run_tagged<T: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug + Send>(
    session: &mut Session<T>,
    command: &str,
    mut on_data: impl FnMut(&Response<'_>),
) -> Result<()> {
    use std::io::ErrorKind;
    let expected = session
        .run_command(command)
        .await
        .map_err(|error| map_imap(error, Phase::Command))?;
    while let Some(response) = session
        .read_response()
        .await
        .map_err(|error| map_imap(error.into(), Phase::Command))?
    {
        match response.parsed() {
            Response::Done { status, tag, .. } if *tag == expected => {
                return match status {
                    Status::Ok => {
                        on_data(response.parsed());
                        Ok(())
                    }
                    Status::No | Status::Bad => Err(ServiceError::Rejected),
                    _ => Err(ServiceError::Protocol),
                };
            }
            Response::Done { .. } => return Err(ServiceError::Protocol),
            Response::Data {
                status: Status::Bye,
                ..
            } => return Err(ServiceError::Network(ErrorKind::UnexpectedEof)),
            response => on_data(response),
        }
    }
    Err(ServiceError::Network(ErrorKind::UnexpectedEof))
}

#[cfg(feature = "mail-services")]
pub(crate) mod parts;
#[cfg(test)]
mod session_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::MemoryCredentialStore;
    use std::io::{self, ErrorKind};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
        net::TcpListener,
    };

    #[cfg(feature = "mail-services")]
    #[tokio::test]
    async fn reauthorized_password_logs_in_to_mock_imap() {
        let (auth, user, secret) = crate::oauth::tests::reauthorized(CredentialService::Imap).await;
        let (client, server) = tokio::io::duplex(2048);
        let wire = async {
            let mut server = BufReader::new(server);
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            assert!(
                line.contains(" LOGIN ") && line.contains(&user) && line.contains(secret.expose())
            );
            let tag = line.split_whitespace().next().unwrap();
            server
                .write_all(format!("{tag} OK authenticated\r\n").as_bytes())
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(
            authenticate_session(Client::new(client), &auth, &user, secret.expose()),
            wire
        );
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn xoauth2_continuation_sends_bearer_and_acknowledges_error() {
        let value = format!("{:?}", std::time::SystemTime::now());
        let (client, server) = tokio::io::duplex(2048);
        let wire = async {
            let mut server = BufReader::new(server);
            let mut line = String::new();
            server.read_line(&mut line).await.unwrap();
            let tag = line.split_whitespace().next().unwrap().to_owned();
            assert!(line.ends_with(" AUTHENTICATE XOAUTH2\r\n"));
            server.write_all(b"+ \r\n").await.unwrap();
            line.clear();
            server.read_line(&mut line).await.unwrap();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(line.trim_end())
                .unwrap();
            assert_eq!(
                bytes,
                format!("user=user\x01auth=Bearer {value}\x01\x01").as_bytes()
            );
            server.write_all(b"+ e30=\r\n").await.unwrap();
            line.clear();
            server.read_line(&mut line).await.unwrap();
            assert_eq!(line, "\r\n");
            server
                .write_all(format!("{tag} NO denied\r\n").as_bytes())
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(
            authenticate_session(Client::new(client), &AuthMethod::Xoauth2, "user", &value),
            wire
        );
        assert!(matches!(result, Err(ServiceError::Authentication)));
    }

    #[test]
    fn classifies_errors_by_imap_phase() {
        assert_eq!(
            map_imap(ImapError::No(String::new()), Phase::Auth),
            ServiceError::Authentication
        );
        assert_eq!(
            map_imap(ImapError::Bad(String::new()), Phase::StartTls),
            ServiceError::Tls
        );
        assert_eq!(
            map_imap(ImapError::No(String::new()), Phase::Command),
            ServiceError::Rejected
        );
        assert_eq!(
            map_imap(io::Error::from(ErrorKind::TimedOut).into(), Phase::Auth),
            ServiceError::Timeout
        );
        assert_eq!(
            map_imap(ImapError::ConnectionLost, Phase::Auth),
            ServiceError::Network(ErrorKind::UnexpectedEof)
        );
        assert_eq!(
            map_imap(
                io::Error::from(ErrorKind::InvalidData).into(),
                Phase::Command
            ),
            ServiceError::Protocol
        );
    }

    #[test]
    fn normalizes_folder_aliases_and_server_attributes() {
        let encoded = "&XfJT0ZAB-";
        assert_eq!(decode_mailbox_name(encoded), "已发送");
        assert_eq!(decode_mailbox_name("A&-B"), "A&B");
        assert_eq!(decode_mailbox_name("A&bad"), "A&bad");
        assert_eq!(folder_kind("inbox", "inbox", None, &[]), FolderKind::Inbox);
        assert_eq!(
            folder_kind("Other/INBOX", "Other/INBOX", Some("/"), &[]),
            FolderKind::Other
        );
        assert_eq!(folder_kind(encoded, "已发送", None, &[]), FolderKind::Sent);
        assert_eq!(
            folder_kind("INBOX.Drafts", "INBOX.Drafts", Some("."), &[]),
            FolderKind::Drafts
        );
        assert_eq!(
            folder_kind("Deleted Items", "Deleted Items", None, &[]),
            FolderKind::Trash
        );
        assert_eq!(
            folder_kind("Sent", "Sent", None, &[NameAttribute::Archive]),
            FolderKind::Archive
        );
        assert_eq!(
            folder_kind(
                "[Gmail]/All Mail",
                "[Gmail]/All Mail",
                Some("/"),
                &[NameAttribute::All]
            ),
            FolderKind::Archive
        );
    }

    #[tokio::test]
    async fn cancelled_raw_read_drops_partial_literal() {
        let (client, server) = tokio::io::duplex(2048);
        let (reply, receiver) = oneshot::channel();
        let download = async move {
            let mut client = Client::new(client);
            read_greeting(&mut client).await?;
            let mut session = client
                .login("local", format!("{:?}", std::time::SystemTime::now()))
                .await
                .unwrap();
            raw_at(&mut session, "INBOX", 9, Some(1)).await
        };
        let wire = async move {
            let mut server = BufReader::new(server);
            server.write_all(b"* OK ready\r\n").await.unwrap();
            let (tag, _) = read_command(&mut server).await;
            server
                .write_all(format!("{tag} OK done\r\n").as_bytes())
                .await
                .unwrap();
            let (tag, cmd) = read_command(&mut server).await;
            assert_eq!(cmd, "EXAMINE \"INBOX\"");
            server
                .write_all(
                    format!("* 1 EXISTS\r\n* OK [UIDVALIDITY 1]\r\n{tag} OK done\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let (_, cmd) = read_command(&mut server).await;
            assert!(cmd.starts_with("UID FETCH 9 "));
            server
                .write_all(b"* 1 FETCH (UID 9 BODY[]<0> {9000}\r\n")
                .await
                .unwrap();
            // More than the duplex capacity forces the client to start reading.
            server.write_all(&[b'x'; 4096]).await.unwrap();
            drop(receiver);
            assert_eq!(server.read_line(&mut String::new()).await.unwrap(), 0);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(deliver_read(reply, download), wire);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_raw_read_closes_the_socket_and_unblocks_the_queue() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let store = Arc::new(MemoryCredentialStore::default());
        store
            .save(
                "local",
                CredentialService::Imap,
                &Secret::new(address.to_string()),
            )
            .unwrap();
        let client = ImapClient::spawn(
            ServerConfig {
                host: address.ip().to_string(),
                port: address.port(),
                username: "local".into(),
                tls: SecurityMode::StartTls,
            },
            "local".into(),
            store,
            AuthMethod::Password,
            Duration::from_secs(30),
        )
        .unwrap();
        timeout(Duration::from_secs(5), async {
            let reader = client.clone();
            let first = tokio::spawn(async move { reader.fetch_raw("INBOX", 1).await });
            let (socket, _) = listener.accept().await.unwrap();
            let mut stalled = BufReader::new(socket);
            stalled.write_all(b"* OK waiting\r\n").await.unwrap();
            assert_eq!(read_command(&mut stalled).await.1, "STARTTLS");
            let second = tokio::spawn(async move { client.fetch_raw("INBOX", 2).await });
            let start = std::time::Instant::now();
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            assert_eq!(stalled.read_line(&mut String::new()).await.unwrap(), 0);
            let (socket, _) = listener.accept().await.unwrap();
            let mut next = BufReader::new(socket);
            next.write_all(b"* OK ready\r\n").await.unwrap();
            let (tag, command) = read_command(&mut next).await;
            assert_eq!(command, "STARTTLS");
            println!("cancel to next command: {:?}", start.elapsed());
            next.write_all(format!("{tag} NO refused\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(second.await.unwrap(), Err(ServiceError::Tls));
        })
        .await
        .unwrap();
    }

    #[test]
    fn starttls_refusal_and_timeout_never_send_a_login() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let store = Arc::new(MemoryCredentialStore::default());
            store
                .save(
                    "local",
                    CredentialService::Imap,
                    &Secret::new(format!("{address}")),
                )
                .unwrap();
            let client = ImapClient::spawn(
                ServerConfig {
                    host: address.ip().to_string(),
                    port: address.port(),
                    username: "local".into(),
                    tls: SecurityMode::StartTls,
                },
                "local".into(),
                store,
                AuthMethod::Password,
                Duration::from_secs(1),
            )
            .unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                socket.write_all(b"* OK Ready\r\n").await.unwrap();
                let (tag, command) = read_command(&mut socket).await;
                assert_eq!(command, "STARTTLS");
                socket
                    .write_all(format!("{tag} NO STARTTLS unavailable\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut next = String::new();
                assert_eq!(socket.read_line(&mut next).await.unwrap(), 0);
                let (_stalled, _) = listener.accept().await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
            });
            assert_eq!(client.check_connection().await, Err(ServiceError::Tls));
            let result = client.check_connection().await;
            if server.is_finished() {
                server.await.unwrap();
            } else {
                server.abort();
            }
            assert_eq!(result, Err(ServiceError::Timeout));
        });
    }

    async fn read_command<T: AsyncRead + Unpin>(socket: &mut BufReader<T>) -> (String, String) {
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        let (tag, command) = line.trim_end().split_once(' ').expect("tagged command");
        (tag.into(), command.into())
    }

    #[test]
    fn appends_exact_mime_once_when_the_sent_message_id_is_missing() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            timeout(Duration::from_secs(5), async {
                const ID: &str = "<fixture@example.test>";
                const MIME: &[u8] = b"Message-ID: <fixture@example.test>\r\n\r\nFixture\r\n";
                let (client, server) = tokio::io::duplex(4096);
                let mock = tokio::spawn(async {
                    use tokio::io::AsyncReadExt;
                    let mut socket = BufReader::new(server);
                    socket.write_all(b"* OK ready\r\n").await.unwrap();
                    let (tag, command) = read_command(&mut socket).await;
                    assert!(command.starts_with("LOGIN "));
                    socket
                        .write_all(format!("{tag} OK login\r\n").as_bytes())
                        .await
                        .unwrap();
                    for exists in [false, true] {
                        let (tag, command) = read_command(&mut socket).await;
                        assert_eq!(command, "EXAMINE \"Sent\"");
                        socket
                            .write_all(
                                format!("* 1 EXISTS\r\n{tag} OK [READ-ONLY] selected\r\n")
                                    .as_bytes(),
                            )
                            .await
                            .unwrap();
                        let (tag, command) = read_command(&mut socket).await;
                        assert_eq!(command, format!("UID SEARCH HEADER Message-ID \"{ID}\""));
                        let search = if exists { "* SEARCH 7" } else { "* SEARCH" };
                        socket
                            .write_all(format!("{search}\r\n{tag} OK search\r\n").as_bytes())
                            .await
                            .unwrap();
                        if !exists {
                            let (tag, command) = read_command(&mut socket).await;
                            assert_eq!(
                                command,
                                format!("APPEND \"Sent\" (\\Seen) {{{}}}", MIME.len())
                            );
                            socket.write_all(b"+ send literal\r\n").await.unwrap();
                            let mut data = vec![0; MIME.len() + 2];
                            socket.read_exact(&mut data).await.unwrap();
                            assert_eq!(&data[..MIME.len()], MIME);
                            assert_eq!(&data[MIME.len()..], b"\r\n");
                            socket
                                .write_all(format!("{tag} OK appended\r\n").as_bytes())
                                .await
                                .unwrap();
                        }
                    }
                    assert_eq!(read_command(&mut socket).await.1, "NOOP");
                });
                let mut client = Client::new(client);
                read_greeting(&mut client).await.unwrap();
                let credential = format!("{:?}", std::time::SystemTime::now());
                let mut session = client.login("local", credential).await.unwrap();
                append_if_absent(&mut session, "Sent", ID, MIME)
                    .await
                    .unwrap();
                append_if_absent(&mut session, "Sent", ID, MIME)
                    .await
                    .unwrap();
                let _ = session.noop().await;
                mock.await.unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn a_rejected_client_id_fails_before_the_first_mailbox_command() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            timeout(Duration::from_secs(5), async {
                let (client, server) = tokio::io::duplex(1024);
                let mock = tokio::spawn(async move {
                    let mut socket = BufReader::new(server);
                    socket.write_all(b"* OK Ready\r\n").await.unwrap();
                    let (tag, command) = read_command(&mut socket).await;
                    assert!(command.starts_with("LOGIN "));
                    socket
                        .write_all(format!("{tag} OK done\r\n").as_bytes())
                        .await
                        .unwrap();
                    let (tag, command) = read_command(&mut socket).await;
                    assert!(command.starts_with("ID (\"name\" \"Maru\" \"version\" "));
                    socket
                        .write_all(format!("{tag} NO ID refused\r\n").as_bytes())
                        .await
                        .unwrap();
                });
                let mut client = Client::new(client);
                read_greeting(&mut client).await.unwrap();
                let credential = format!("{:?}", std::time::SystemTime::now());
                let mut session = client.login("local", credential).await.unwrap();
                assert_eq!(
                    identify_client(&mut session, true).await,
                    Err(ServiceError::Rejected)
                );
                mock.await.unwrap();
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn lists_special_use_and_fetches_headers_and_raw_by_uid() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            timeout(Duration::from_secs(5), async {
                let (client, server) = tokio::io::duplex(4096);
                let server = tokio::spawn(serve_imap(BufReader::new(server)));
                let mut client = Client::new(client);
                read_greeting(&mut client).await.unwrap();
                let credential = format!("{:?}", std::time::SystemTime::now());
                let mut session = client.login("local", credential).await.unwrap();
                identify_client(&mut session, false).await.unwrap();
                identify_client(&mut session, true).await.unwrap();
                let got = folders(&mut session).await.unwrap();
                assert_eq!(got.len(), 2);
                assert_eq!(got[0].kind, FolderKind::Sent);
                assert_eq!(got[1].kind, FolderKind::Inbox);
                let headers = recent(&mut session, "INBOX", 1).await.unwrap();
                assert_eq!(headers.len(), 1);
                let header = &headers[0];
                assert_eq!(header.uid, 9);
                assert_eq!(header.subject.as_deref(), Some("你好"));
                assert_eq!(header.from_name.as_deref(), Some("Example"));
                assert_eq!(header.from_address.as_deref(), Some("sender@example.com"));
                assert_eq!(
                    header.date.map(|date| date.to_rfc3339()),
                    Some("2026-11-27T09:00:00+00:00".into())
                );
                assert!(header.seen && header.starred);
                assert_eq!(raw(&mut session, "INBOX", 9).await.unwrap(), TEST_MAIL);
                assert_eq!(
                    raw(&mut session, "INBOX", 10).await,
                    Err(ServiceError::MessageNotFound)
                );
                assert_eq!(
                    raw(&mut session, "INBOX", 11).await,
                    Err(ServiceError::Rejected)
                );
                assert_eq!(
                    raw(&mut session, "INBOX", 12).await,
                    Err(ServiceError::MessageTooLarge)
                );
                server.await.unwrap();
            })
            .await
            .unwrap();
        });
    }

    const TEST_HEADER: &str = concat!(
        "Subject: =?UTF-8?B?5L2g5aW9?=\r\n",
        "From: Example <sender@example.com>\r\n",
        "Date: Fri, 27 Nov 2026 17:00:00 +0800\r\n\r\n",
    );
    const TEST_MAIL: &[u8] = b"Subject: Raw\r\n\r\nHello.\r\n";

    #[cfg(feature = "mail-services")]
    #[test]
    fn flag_sets_are_exact_and_bounded() {
        assert_eq!(
            flag_set(&[1, 2, 3, 7, 10, 11, u32::MAX]),
            ("1:3,7,10:11,4294967295".into(), 7)
        );
        let sparse: Vec<_> = (0..10_000).map(|i| 1_000_000_000 + i * 2).collect();
        for batch in sparse.chunks(250) {
            let (set, n) = flag_set(batch);
            assert_eq!((set.len(), n), (2749, 250));
        }
        assert_eq!(flag_set(&sparse).1, 250);
        assert_eq!(
            flag_set(&[u32::MAX - 1, u32::MAX]).0,
            "4294967294:4294967295"
        );
    }

    #[cfg(feature = "mail-services")]
    #[tokio::test]
    async fn flags_batch_ten_thousand_and_retry_rejected_ranges() {
        let (socket, server) = tokio::io::duplex(4096);
        let mock = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            server.write_all(b"* OK Ready\r\n").await.unwrap();
            let (tag, _) = read_command(&mut server).await;
            server
                .write_all(format!("{tag} OK login\r\n").as_bytes())
                .await
                .unwrap();
            let (tag, cmd) = read_command(&mut server).await;
            assert_eq!(cmd, "UID FETCH 1:10000 (UID FLAGS)");
            for uid in 1..=10000 {
                server
                    .write_all(format!("* {uid} FETCH (UID {uid} FLAGS (\\Seen))\r\n").as_bytes())
                    .await
                    .unwrap();
            }
            server
                .write_all(format!("{tag} OK done\r\n").as_bytes())
                .await
                .unwrap();
            let (tag, cmd) = read_command(&mut server).await;
            assert_eq!(cmd, "UID FETCH 1:3,5 (UID FLAGS)");
            server
                .write_all(
                    format!("* 1 FETCH (UID 1 FLAGS ())\r\n{tag} NO unsupported\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let (tag, cmd) = read_command(&mut server).await;
            assert_eq!(cmd, "UID FETCH 1,2,3,5 (UID FLAGS)");
            server.write_all(format!("* 2 FETCH (UID 4 FLAGS ())\r\n* 3 FETCH (UID 5 FLAGS (\\Flagged))\r\n{tag} OK done\r\n").as_bytes()).await.unwrap();
        });
        let mut client = Client::new(socket);
        read_greeting(&mut client).await.unwrap();
        let mut session = client
            .login("local", format!("{:?}", std::time::SystemTime::now()))
            .await
            .unwrap();
        let mut flags = vec![];
        let dense: Vec<_> = (1..=10000).collect();
        fetch_cached_flags(&mut session, &dense, &mut flags)
            .await
            .unwrap();
        assert_eq!(flags.len(), dense.len());
        assert!(
            flags
                .iter()
                .zip(dense)
                .all(|(flag, uid)| flag.uid == uid && flag.seen)
        );
        flags.clear();
        fetch_cached_flags(&mut session, &[1, 2, 3, 5], &mut flags)
            .await
            .unwrap();
        assert_eq!(flags.len(), 1);
        assert!(flags[0].uid == 5 && flags[0].starred);
        mock.await.unwrap();
    }

    #[cfg(feature = "mail-services")]
    #[test]
    fn sync_uses_bounded_initial_fetch_then_uid_ranges_and_flags() {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            timeout(Duration::from_secs(5), async {
                let (socket, server) = tokio::io::duplex(4096);
                let mock = tokio::spawn(async move {
                    let mut server = BufReader::new(server);
                    server.write_all(b"* OK Ready\r\n").await.unwrap();
                    let message = |seq, uid| format!(
                        "* {seq} FETCH (UID {uid} FLAGS () BODY[HEADER] {{{}}}\r\n{TEST_HEADER})\r\n", TEST_HEADER.len());
                    let steps = [
                        ("LOGIN", String::new()),
                        ("EXAMINE \"INBOX\"", "* 105 EXISTS\r\n* OK [UIDVALIDITY 7]\r\n* OK [UIDNEXT 201]\r\n".into()),
                        ("FETCH 6:105 (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])", message(105, 200)),
                        ("EXAMINE \"INBOX\"", "* 106 EXISTS\r\n* OK [UIDVALIDITY 7]\r\n* OK [UIDNEXT 203]\r\n".into()),
                        ("UID FETCH 201:202 (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])", message(106, 202)),
                        ("UID FETCH 200 (UID FLAGS)", "* 105 FETCH (UID 200 FLAGS (\\Seen))\r\n".into()),
                        ("EXAMINE \"INBOX\"", "* 1 EXISTS\r\n* OK [UIDVALIDITY 8]\r\n* OK [UIDNEXT 2]\r\n".into()),
                        ("FETCH 1:1 (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])", message(1, 1)),
                        ("EXAMINE \"INBOX\"", "* 1 EXISTS\r\n* OK [UIDVALIDITY 8]\r\n".into()),
                    ];
                    for (expected, response) in steps {
                        let (tag, command) = read_command(&mut server).await;
                        if expected == "LOGIN" { assert!(command.starts_with("LOGIN ")); }
                        else { assert_eq!(command, expected); }
                        server.write_all(format!("{response}{tag} OK done\r\n").as_bytes()).await.unwrap();
                    }
                });
                let mut client = Client::new(socket);
                read_greeting(&mut client).await.unwrap();
                let secret = format!("{:?}", std::time::SystemTime::now());
                let mut session = client.login("local", secret).await.unwrap();
                let first = folder_delta(&mut session, "INBOX", None, &[]).await.unwrap();
                assert_eq!((first.validity, first.high_uid, first.headers[0].uid), (7, 200, 200));
                let second = folder_delta(&mut session, "INBOX", Some((7, 200)), &[200]).await.unwrap();
                assert_eq!((second.high_uid, second.headers[0].uid), (202, 202));
                assert!(second.flags[0].seen);
                let reset = folder_delta(&mut session, "INBOX", Some((7, 202)), &[200, 202]).await.unwrap();
                assert_eq!((reset.validity, reset.high_uid, reset.headers[0].uid), (8, 1, 1));
                assert_eq!(raw_at(&mut session, "INBOX", 1, Some(7)).await, Err(ServiceError::MailboxChanged));
                mock.await.unwrap();
            }).await.unwrap();
        });
    }

    #[cfg(feature = "mail-services")]
    #[tokio::test]
    async fn batch_uid_sets_store_move_and_delete_only_target_uids() {
        let (client, server) = tokio::io::duplex(4096);
        let synthetic = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_string();
        let login = format!("LOGIN \"demo\" \"{synthetic}\"");
        let replies = async {
            let mut socket = BufReader::new(server);
            socket.write_all(b"* OK ready\r\n").await.unwrap();
            for (expected, data) in [
                (login.as_str(), ""),
                (
                    "SELECT \"INBOX\"",
                    "* 5 EXISTS\r\n* OK [UIDVALIDITY 7] valid\r\n",
                ),
                ("UID STORE 2,5 +FLAGS.SILENT (\\Seen)", ""),
                (
                    "SELECT \"INBOX\"",
                    "* 5 EXISTS\r\n* OK [UIDVALIDITY 7] valid\r\n",
                ),
                ("CAPABILITY", "* CAPABILITY IMAP4rev1 MOVE UIDPLUS\r\n"),
                ("UID MOVE 2,5 \"Archive\"", ""),
                (
                    "SELECT \"Trash\"",
                    "* 5 EXISTS\r\n* OK [UIDVALIDITY 7] valid\r\n",
                ),
                ("CAPABILITY", "* CAPABILITY IMAP4rev1 UIDPLUS\r\n"),
                ("UID STORE 2,5 +FLAGS.SILENT (\\Deleted)", ""),
                ("UID EXPUNGE 2,5", ""),
            ] {
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                let (tag, command) = line.trim_end().split_once(' ').unwrap();
                assert_eq!(command, expected);
                socket
                    .write_all(format!("{data}{tag} OK done\r\n").as_bytes())
                    .await
                    .unwrap();
            }
        };
        let actions = async {
            let mut client = Client::new(client);
            read_greeting(&mut client).await.unwrap();
            let mut session = client.login("demo", &synthetic).await.unwrap();
            change_message(&mut session, "INBOX", &[2, 5], 7, MessageChange::Seen(true))
                .await
                .unwrap();
            change_message(
                &mut session,
                "INBOX",
                &[2, 5],
                7,
                MessageChange::Archive {
                    target: "Archive".into(),
                },
            )
            .await
            .unwrap();
            change_message(
                &mut session,
                "Trash",
                &[2, 5],
                7,
                MessageChange::Delete {
                    trash: Some("Trash".into()),
                },
            )
            .await
            .unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(actions, replies);
        })
        .await
        .unwrap();
    }

    async fn serve_imap(mut socket: BufReader<DuplexStream>) {
        socket.write_all(b"* OK Ready\r\n").await.unwrap();
        let raw = String::from_utf8_lossy(TEST_MAIL);
        let examine = "* 2 EXISTS\r\n* OK [UIDVALIDITY 1]\r\n";
        let steps = [
            ("LOGIN \"local\" ", String::new()),
            (
                concat!(
                    "ID (\"name\" \"Maru\" \"version\" \"",
                    env!("CARGO_PKG_VERSION"),
                    "\" \"vendor\" \"Maru\")"
                ),
                "* ID NIL\r\n".into(),
            ),
            (
                "CAPABILITY",
                "* CAPABILITY IMAP4rev1 special-use\r\n".into(),
            ),
            (
                "LIST \"\" \"*\" RETURN (SPECIAL-USE)",
                "* LIST (\\Sent) \"/\" \"Custom\"\r\n* LIST () \"/\" \"INBOX\"\r\n".into(),
            ),
            ("EXAMINE \"INBOX\"", examine.into()),
            (
                "FETCH 2:2 (UID FLAGS INTERNALDATE BODY.PEEK[HEADER])",
                format!(
                    "* 2 FETCH (UID 9 FLAGS (\\Seen \\Flagged) BODY[HEADER] {{{}}}\r\n{TEST_HEADER})\r\n",
                    TEST_HEADER.len()
                ),
            ),
            ("EXAMINE \"INBOX\"", examine.into()),
            (
                "UID FETCH 9 (UID RFC822.SIZE BODY.PEEK[]<0.67108865>)",
                format!("* 2 FETCH (UID 9 BODY[]<0> {{{}}}\r\n{raw})\r\n", raw.len()),
            ),
            ("EXAMINE \"INBOX\"", examine.into()),
            (
                "UID FETCH 10 (UID RFC822.SIZE BODY.PEEK[]<0.67108865>)",
                String::new(),
            ),
        ];
        for (expected, reply) in steps {
            let (tag, command) = read_command(&mut socket).await;
            if expected.starts_with("LOGIN ") {
                assert!(command.starts_with(expected));
            } else {
                assert_eq!(command, expected);
            }
            socket
                .write_all(format!("{reply}{tag} OK done\r\n").as_bytes())
                .await
                .unwrap();
        }
        let (tag, command) = read_command(&mut socket).await;
        assert_eq!(command, "EXAMINE \"INBOX\"");
        socket
            .write_all(format!("{examine}{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
        let (tag, command) = read_command(&mut socket).await;
        assert_eq!(
            command,
            "UID FETCH 11 (UID RFC822.SIZE BODY.PEEK[]<0.67108865>)"
        );
        socket
            .write_all(format!("{tag} NO refused\r\n").as_bytes())
            .await
            .unwrap();
        let (tag, command) = read_command(&mut socket).await;
        assert_eq!(command, "EXAMINE \"INBOX\"");
        socket
            .write_all(format!("{examine}{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
        let (tag, command) = read_command(&mut socket).await;
        assert_eq!(
            command,
            "UID FETCH 12 (UID RFC822.SIZE BODY.PEEK[]<0.67108865>)"
        );
        socket
            .write_all(
                format!("* 2 FETCH (UID 12 RFC822.SIZE 67108866)\r\n{tag} OK done\r\n").as_bytes(),
            )
            .await
            .unwrap();
    }
}
