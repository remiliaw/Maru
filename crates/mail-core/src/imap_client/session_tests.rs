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
    scripted_owned(
        steps
            .into_iter()
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .collect(),
    )
    .await
}

async fn scripted_owned(
    steps: Vec<(String, String)>,
) -> (MockSession, tokio::task::JoinHandle<()>) {
    scripted_iter(steps.into_iter()).await
}

async fn scripted_iter(
    steps: impl Iterator<Item = (String, String)> + Send + 'static,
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

#[cfg(feature = "mail-services")]
mod selective {
    use super::*;
    use parts::{Payload, Section};
    const EXAMINE: &str = "EXAMINE \"INBOX\"";
    const SELECT: &str = "* 1 EXISTS\r\n* OK [UIDVALIDITY 7]\r\n$tag OK done\r\n";
    const STRUCTURE: &str = "UID FETCH 9 (UID RFC822.SIZE BODYSTRUCTURE)";

    fn literal(path: &str, offset: u32, body: &str) -> String {
        format!("BODY[{path}]<{offset}> {{{}}}\r\n{body}", body.len())
    }

    #[tokio::test]
    async fn nested_preview_omits_large_attachment_and_preserves_parser_ids() {
        let header = "Subject: report\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n";
        let alternative = "Content-Type: multipart/alternative; boundary=inner\r\n\r\n";
        let text = "Content-Type: text/plain\r\n\r\n";
        let html = "Content-Type: text/html\r\n\r\n";
        let file = "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=test.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n";
        let fields = [
            ("HEADER", header),
            ("1.MIME", alternative),
            ("1.1.MIME", text),
            ("1.1", "hello"),
            ("1.2.MIME", html),
            ("1.2", "<b>ok</b>"),
            ("2.MIME", file),
        ];
        let response = fields
            .iter()
            .map(|(path, v)| literal(path, 0, v))
            .collect::<Vec<_>>()
            .join(" ");
        let structure = r#"((("TEXT" "PLAIN" NIL NIL NIL "7BIT" 5 1)("TEXT" "HTML" NIL NIL NIL "7BIT" 9 1) "ALTERNATIVE")("APPLICATION" "OCTET-STREAM" NIL NIL NIL "BASE64" 104857600 NIL ("ATTACHMENT" ("FILENAME" "test.bin"))) "MIXED")"#;
        let (mut session,server)=scripted_owned(vec![
            (EXAMINE.into(),SELECT.into()),
            (STRUCTURE.into(),format!("* 1 FETCH (UID 9 RFC822.SIZE 104859999 BODYSTRUCTURE {structure})\r\n$tag OK done\r\n")),
            ("UID FETCH 9 (UID BODY.PEEK[1.1]<0.6> BODY.PEEK[1.1.MIME]<0.65537> BODY.PEEK[1.2]<0.10> BODY.PEEK[1.2.MIME]<0.65537> BODY.PEEK[1.MIME]<0.65537> BODY.PEEK[2.MIME]<0.65537> BODY.PEEK[HEADER]<0.65537>)".into(),format!("* 1 FETCH (UID 9 {response})\r\n$tag OK done\r\n"))
        ]).await;
        let preview = parts::preview(&mut session, "INBOX", 9, 7).await.unwrap();
        server.await.unwrap();
        let mail = crate::parser::parse_mail(&preview.raw).unwrap();
        assert_eq!(mail.plain_text.as_deref(), Some("hello"));
        assert_eq!(mail.html.as_deref(), Some("<b>ok</b>"));
        assert_eq!(mail.attachments.len(), 1);
        let item = &mail.attachments[0];
        assert_eq!(item.filename.as_deref(), Some("test.bin"));
        let section = &preview.sections[&item.content_index];
        assert_eq!(section.path, "2");
        assert!(section.estimated_size() > 64 * 1024 * 1024);
        let full = format!(
            "{header}--outer\r\n{alternative}--inner\r\n{text}hello\r\n--inner\r\n{html}<b>ok</b>\r\n--inner--\r\n\r\n--outer\r\n{file}YWJj\r\n--outer--\r\n"
        );
        let actual = crate::parser::parse_mail(full.as_bytes()).unwrap();
        assert_eq!(actual.attachments[0].content_index, item.content_index);
    }

    #[tokio::test]
    async fn chunked_download_checks_offsets_and_removes_partial_files() {
        let dir = tempfile::tempdir().unwrap();
        let first = format!("{}\r\nYW", "YWJj".repeat(131071));
        let part = Section {
            path: "2.3".into(),
            octets: 524290,
            base64: true,
        };
        for offset in [0, 524288] {
            let (mut session, server) = scripted_owned(vec![
                (EXAMINE.into(), SELECT.into()),
                (
                    "UID FETCH 9 (UID BODY.PEEK[2.3]<0.524288>)".into(),
                    format!(
                        "* 1 FETCH (UID 9 {})\r\n$tag OK done\r\n",
                        literal("2.3", 0, &first)
                    ),
                ),
                (
                    "UID FETCH 9 (UID BODY.PEEK[2.3]<524288.2>)".into(),
                    format!(
                        "* 1 FETCH (UID 9 {})\r\n$tag OK done\r\n",
                        literal("2.3", offset, "Jj")
                    ),
                ),
            ])
            .await;
            let result =
                parts::download(&mut session, "INBOX", 9, 7, &part, Some(dir.path())).await;
            server.await.unwrap();
            if offset == 0 {
                assert!(matches!(result, Err(ServiceError::AttachmentChanged)));
            } else {
                let Payload::File(file) = result.unwrap() else {
                    panic!()
                };
                assert_eq!(std::fs::read(file.path()).unwrap(), b"abc".repeat(131072));
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn rejection_falls_back_but_changed_mailbox_stops() {
        let (mut session, server) = scripted(vec![
            (EXAMINE, SELECT),
            (STRUCTURE, "$tag BAD unsupported\r\n"),
            (
                "UID FETCH 9 (UID RFC822.SIZE BODY.PEEK[]<0.67108865>)",
                "* 1 FETCH (UID 9 RFC822.SIZE 3 BODY[]<0> {3}\r\nabc)\r\n$tag OK done\r\n",
            ),
            (EXAMINE, SELECT),
        ])
        .await;
        assert_eq!(
            parts::preview(&mut session, "INBOX", 9, 7)
                .await
                .unwrap()
                .raw,
            b"abc"
        );
        assert!(matches!(
            parts::preview(&mut session, "INBOX", 9, 8).await,
            Err(ServiceError::MailboxChanged)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "manual transfer of 96 MiB Base64 over simulated IMAP"]
    async fn large_attachment_stream() {
        use std::io::Read;
        const CHUNK: u32 = 512 * 1024;
        const BLOCKS: u32 = 192;
        let dir = tempfile::tempdir().unwrap();
        let steps =
            std::iter::once((EXAMINE.to_owned(), SELECT.to_owned())).chain((0..BLOCKS).map(|i| {
                let body =
                    base64::engine::general_purpose::STANDARD
                        .encode(vec![i as u8; (CHUNK * 3 / 4) as usize]);
                let offset = i * CHUNK;
                (
                    format!("UID FETCH 9 (UID BODY.PEEK[2]<{offset}.{CHUNK}>)"),
                    format!(
                        "* 1 FETCH (UID 9 {})\r\n$tag OK done\r\n",
                        literal("2", offset, &body)
                    ),
                )
            }));
        let (mut session, server) = scripted_iter(steps).await;
        let part = Section {
            path: "2".into(),
            octets: CHUNK * BLOCKS,
            base64: true,
        };
        let Payload::File(file) =
            parts::download(&mut session, "INBOX", 9, 7, &part, Some(dir.path()))
                .await
                .unwrap()
        else {
            panic!()
        };
        server.await.unwrap();
        let path = crate::attachments::persist(file, dir.path(), "sample.bin").unwrap();
        let mut f = std::fs::File::open(path).unwrap();
        assert_eq!(f.metadata().unwrap().len(), 72 * 1024 * 1024);
        let mut buf = vec![0; (CHUNK * 3 / 4) as usize];
        for i in 0..BLOCKS {
            f.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == i as u8));
        }
    }

    #[tokio::test]
    async fn forwarding_fetches_only_selected_part_and_rejects_bad_data() {
        for (uid, body) in [(9, "YWJj"), (8, "YWJj"), (9, "ab??")] {
            let (mut session, server) = scripted_owned(vec![
                (EXAMINE.into(), SELECT.into()),
                (
                    "UID FETCH 9 (UID BODY.PEEK[4]<0.4>)".into(),
                    format!(
                        "* 1 FETCH (UID {uid} {})\r\n$tag OK done\r\n",
                        literal("4", 0, body)
                    ),
                ),
            ])
            .await;
            let part = Section {
                path: "4".into(),
                octets: 4,
                base64: true,
            };
            let result = parts::download(&mut session, "INBOX", 9, 7, &part, None).await;
            server.await.unwrap();
            if uid != 9 {
                assert!(matches!(result, Err(ServiceError::AttachmentChanged)));
            } else if body == "ab??" {
                assert!(matches!(result, Err(ServiceError::InvalidMessage)));
            } else {
                assert!(matches!(result,Ok(Payload::Bytes(bytes)) if bytes==b"abc"));
            }
        }
    }

    #[tokio::test]
    async fn streamed_download_persists_with_windows_motw() {
        let dir = tempfile::tempdir().unwrap();
        let raw_bytes = b"streamed-attachment-payload";
        let body = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
        let len = body.len();
        let (mut session, server) = scripted_owned(vec![
            (EXAMINE.into(), SELECT.into()),
            (
                format!("UID FETCH 9 (UID BODY.PEEK[2]<0.{len}>)"),
                format!(
                    "* 1 FETCH (UID 9 {})\r\n$tag OK done\r\n",
                    literal("2", 0, &body)
                ),
            ),
        ])
        .await;
        let part = Section {
            path: "2".into(),
            octets: len as u32,
            base64: true,
        };
        let Payload::File(file) =
            parts::download(&mut session, "INBOX", 9, 7, &part, Some(dir.path()))
                .await
                .unwrap()
        else {
            panic!("expected streamed temp file")
        };
        server.await.unwrap();
        let saved = crate::attachments::persist_checked(file, dir.path(), "streamed.txt").unwrap();
        assert_eq!(std::fs::read(&saved.path).unwrap(), raw_bytes);
        #[cfg(windows)]
        {
            assert_eq!(
                saved.origin_mark,
                crate::attachments::OriginMark::WindowsMotw
            );
            let mut ads_path = saved.path.as_os_str().to_os_string();
            ads_path.push(":Zone.Identifier");
            let ads = std::fs::read_to_string(ads_path).unwrap();
            assert!(ads.contains("[ZoneTransfer]"));
            assert!(ads.contains("ZoneId=3"));
        }
    }
}
