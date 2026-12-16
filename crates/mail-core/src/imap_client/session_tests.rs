use super::*;
use crate::credentials::MemoryCredentialStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

const WAIT: Duration = Duration::from_secs(4);
type MockSession = Session<DuplexStream>;

async fn command(socket: &mut BufReader<DuplexStream>) -> (String, String) {
    let mut line = String::new();
    socket.read_line(&mut line).await.unwrap();
    let (tag, text) = line.trim_end().split_once(' ').unwrap();
    (tag.into(), text.into())
}

async fn scripted(
    steps: Vec<(&'static str, &'static str)>,
) -> (MockSession, tokio::task::JoinHandle<()>) {
    let (client, socket) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let mut socket = BufReader::new(socket);
        socket.write_all(b"* OK ready\r\n").await.unwrap();
        let (tag, login) = command(&mut socket).await;
        assert!(login.starts_with("LOGIN "));
        socket
            .write_all(format!("{tag} OK done\r\n").as_bytes())
            .await
            .unwrap();
        for (expected, response) in steps {
            let (tag, text) = command(&mut socket).await;
            assert_eq!(text, expected);
            if response == "disconnect" {
                return;
            }
            let reply = response.replace("$tag", &tag);
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let mut client = Client::new(client);
    read_greeting(&mut client).await.unwrap();
    let session = client
        .login("local", format!("{:?}", std::time::SystemTime::now()))
        .await
        .unwrap();
    (session, server)
}

async fn probe(session: &mut MockSession) -> Result<()> {
    run_tagged(session, "CAPABILITY", |_| {}).await
}

#[tokio::test]
async fn reads_share_a_login_and_reconnect_once_on_disconnect() {
    let (first, server) = scripted(vec![
        ("CAPABILITY", "$tag OK done\r\n"),
        ("CAPABILITY", "$tag OK done\r\n"),
        ("CAPABILITY", "disconnect"),
    ])
    .await;
    let mut idle = None;
    read_reusing(&mut idle, async { Ok(first) }, WAIT, probe)
        .await
        .unwrap();
    read_reusing(&mut idle, async { panic!("unexpected login") }, WAIT, probe)
        .await
        .unwrap();
    let (second, replacement) = scripted(vec![
        ("CAPABILITY", "$tag OK done\r\n"),
        ("CAPABILITY", "$tag NO denied\r\n"),
    ])
    .await;
    read_reusing(&mut idle, async { Ok(second) }, WAIT, probe)
        .await
        .unwrap();
    server.await.unwrap();
    let rejected = read_reusing(
        &mut idle,
        async { panic!("replayed rejection") },
        WAIT,
        probe,
    )
    .await;
    assert_eq!(rejected, Err(ServiceError::Rejected));
    assert!(idle.is_none());
    replacement.await.unwrap();
}

#[tokio::test]
async fn wake_probes_and_expired_sessions_are_not_reused() {
    let (stale, server) = scripted(vec![("NOOP", "disconnect")]).await;
    let mut idle = Some(Idle {
        session: stale,
        since: Instant::now() - Duration::from_secs(6),
    });
    let (fresh, replacement) = scripted(vec![("CAPABILITY", "$tag OK done\r\n")]).await;
    read_reusing(&mut idle, async { Ok(fresh) }, WAIT, probe)
        .await
        .unwrap();
    server.await.unwrap();
    replacement.await.unwrap();
    idle.as_mut().unwrap().since = Instant::now() - IDLE_LIMIT;
    let result = read_reusing(
        &mut idle,
        async { Err(ServiceError::Authentication) },
        WAIT,
        async |_| -> Result<()> { panic!("used expired session") },
    )
    .await;
    assert_eq!(result, Err(ServiceError::Authentication));
    assert!(idle.is_none());
}

#[tokio::test]
async fn interactive_download_bypasses_stalled_discovery() {
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let vault = Arc::new(MemoryCredentialStore::default());
    vault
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
        vault,
        AuthMethod::Password,
        Duration::from_secs(30),
    )
    .unwrap();
    timeout(WAIT, async {
        let sync = client.clone();
        let discovery = tokio::spawn(async move { sync.list_folders().await });
        let (_stalled, _) = listener.accept().await.unwrap();
        let download = tokio::spawn(async move { client.fetch_raw("INBOX", 5).await });
        let (socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(socket);
        reader.write_all(b"* OK ready\r\n").await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let (tag, text) = line.trim_end().split_once(' ').unwrap();
        assert_eq!(text, "STARTTLS");
        reader
            .write_all(format!("{tag} NO refused\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(download.await.unwrap(), Err(ServiceError::Tls));
        assert!(!discovery.is_finished());
        discovery.abort();
    })
    .await
    .unwrap();
}

#[cfg(feature = "mail-services")]
#[tokio::test]
async fn missing_flags_require_explicit_search_and_stable_validity() {
    const SELECT: &str =
        "* 2 EXISTS\r\n* OK [UIDVALIDITY 7]\r\n* OK [UIDNEXT 4]\r\n$tag OK done\r\n";
    const FLAGS: &str = "* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n$tag OK done\r\n";
    for (search, verify, expected) in [
        ("* SEARCH 3\r\n$tag OK done\r\n", Some(SELECT), Ok(vec![2])),
        ("* SEARCH\r\n$tag OK done\r\n", Some(SELECT), Ok(vec![2, 3])),
        ("* SEARCH 2 3\r\n$tag OK done\r\n", None, Ok(vec![])),
        ("* SEARCH 10\r\n$tag OK done\r\n", None, Ok(vec![])),
        (
            "* SEARCH 2\r\n* SEARCH 3\r\n$tag OK done\r\n",
            None,
            Ok(vec![]),
        ),
        ("$tag OK done\r\n", None, Ok(vec![])),
        (
            "disconnect",
            None,
            Err(ServiceError::Network(std::io::ErrorKind::UnexpectedEof)),
        ),
        ("* SEARCH\r\n$tag NO failed\r\n", None, Ok(vec![])),
        (
            "* SEARCH\r\n$tag OK done\r\n",
            Some("* 0 EXISTS\r\n* OK [UIDVALIDITY 9]\r\n$tag OK changed\r\n"),
            Err(ServiceError::MailboxChanged),
        ),
    ] {
        let mut steps = vec![
            ("EXAMINE \"INBOX\"", SELECT),
            ("UID FETCH 1:3 (UID FLAGS)", FLAGS),
            ("UID SEARCH UID 2:3", search),
        ];
        if let Some(response) = verify {
            steps.push(("EXAMINE \"INBOX\"", response));
        }
        let (mut session, server) = scripted(steps).await;
        let delta = timeout(
            WAIT,
            folder_delta(&mut session, "INBOX", Some((7, 3)), &[1, 2, 3]),
        )
        .await
        .unwrap();
        assert_eq!(delta.map(|d| d.removed), expected);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn failed_reconnect_and_cancelled_read_leave_no_cached_transport() {
    let (first, server) = scripted(vec![("CAPABILITY", "disconnect")]).await;
    let (second, replacement) = scripted(vec![("CAPABILITY", "disconnect")]).await;
    let mut idle = Some(Idle {
        session: first,
        since: Instant::now(),
    });
    let result = read_reusing(&mut idle, async { Ok(second) }, WAIT, probe).await;
    assert!(matches!(result, Err(ServiceError::Network(_))));
    assert!(idle.is_none());
    server.await.unwrap();
    replacement.await.unwrap();

    let (third, server) = scripted(vec![]).await;
    idle = Some(Idle {
        session: third,
        since: Instant::now(),
    });
    let (reply, receiver) = oneshot::channel();
    let (started, waiting) = oneshot::channel();
    let started = std::cell::Cell::new(Some(started));
    let read = read_reusing(
        &mut idle,
        async { panic!("unexpected login") },
        WAIT,
        async |_| -> Result<()> {
            started.take().unwrap().send(()).unwrap();
            std::future::pending().await
        },
    );
    tokio::join!(deliver_read(reply, read), async {
        waiting.await.unwrap();
        drop(receiver);
    });
    assert!(idle.is_none());
    server.await.unwrap();
}
