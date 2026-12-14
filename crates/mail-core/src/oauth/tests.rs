use super::*;
use crate::{TlsMode, credentials::MemoryCredentialStore};
use std::{collections::HashMap, net::SocketAddr};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

fn config(provider: OAuthProvider) -> OAuthConfig {
    OAuthConfig {
        provider,
        client_id: "test-desktop-client".into(),
        client_secret: None,
    }
}

#[test]
fn desktop_oauth_env_file_configures_google_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".env");
    assert!(matches!(
        OAuthConfig::from_env_file(OAuthProvider::Google, &path),
        Err(OAuthError::MissingClientId("MARU_GOOGLE_CLIENT_ID"))
    ));
    std::fs::write(&path, "MARU_GOOGLE_CLIENT_ID=test-desktop-client\n").unwrap();
    let config = OAuthConfig::from_env_file(OAuthProvider::Google, &path).unwrap();
    let url = authorization_url(
        &config,
        "http://127.0.0.1:1234/",
        &nonce().unwrap(),
        &nonce().unwrap(),
        "a@example.test",
    )
    .unwrap();
    assert_eq!(url.host_str(), Some("accounts.google.com"));
    assert!(
        url.query_pairs()
            .any(|(key, value)| key == "client_id" && value == "test-desktop-client")
    );
    assert!(matches!(
        OAuthConfig::from_env_file(OAuthProvider::Microsoft, &path),
        Err(OAuthError::MissingClientId("MARU_MICROSOFT_CLIENT_ID"))
    ));
    std::fs::write(&path, "MARU_GOOGLE_CLIENT_ID=\"unterminated\n").unwrap();
    assert!(matches!(
        OAuthConfig::from_env_file(OAuthProvider::Google, &path),
        Err(OAuthError::ConfigurationFile)
    ));
}

#[test]
fn pkce_s256_and_provider_scopes() {
    // Public RFC 7636 Appendix B test vector.
    assert_eq!(
        challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    let verifier = nonce().unwrap();
    let state = nonce().unwrap();
    assert_ne!(verifier, state);
    assert_eq!(verifier.len(), 43);
    for provider in [OAuthProvider::Google, OAuthProvider::Microsoft] {
        let url = authorization_url(
            &config(provider),
            "http://127.0.0.1:1234/",
            &verifier,
            &state,
            "a@example.test",
        )
        .unwrap();
        let q = url.query_pairs().collect::<HashMap<_, _>>();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], challenge(&verifier));
        assert_eq!(q["state"], state);
        assert!(!url.as_str().contains(&verifier));
        match provider {
            OAuthProvider::Google => {
                assert_eq!(q["scope"], "https://mail.google.com/");
                assert_eq!(q["access_type"], "offline");
            }
            OAuthProvider::Microsoft => assert_eq!(
                q["scope"],
                "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"
            ),
        }
    }
}

async fn visit(addr: SocketAddr, path: &str) -> String {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).await.unwrap();
    reply
}

#[tokio::test]
async fn callback_decodes_code_checks_state_before_denial_and_closes_port() {
    let state = nonce().unwrap();
    let code = nonce().unwrap();
    for (path, expected) in [
        (
            format!("/?state={state}&code={code}%2B"),
            Ok(format!("{code}+")),
        ),
        (
            format!("/?error=access_denied&state={state}"),
            Err(OAuthError::Cancelled),
        ),
        (
            "/?error=access_denied&state=wrong".into(),
            Err(OAuthError::State),
        ),
        (
            format!("/?state={state}&state={state}&code=x"),
            Err(OAuthError::Callback),
        ),
        ("/?code=x".into(), Err(OAuthError::State)),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (result, reply) = tokio::join!(
            callback::receive(listener, &state, Duration::from_secs(5)),
            visit(addr, &path)
        );
        assert_eq!(result, expected);
        assert!(reply.starts_with(if expected.is_ok() {
            "HTTP/1.1 200"
        } else {
            "HTTP/1.1 400"
        }));
        assert!(!reply.contains(&code));
        assert!(TcpStream::connect(addr).await.is_err());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert_eq!(
        callback::receive(listener, &state, Duration::from_millis(15)).await,
        Err(OAuthError::Timeout)
    );
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn cancelling_browser_wait_releases_the_port_without_exchanging_a_code() {
    let (events, _) = broadcast::channel(8);
    let account = Arc::new(
        OAuthAccount::new(
            "fixture-cancel".into(),
            "member@example.test".into(),
            config(OAuthProvider::Google),
            events,
        )
        .unwrap(),
    );
    let (url_tx, url_rx) = tokio::sync::oneshot::channel();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let flow = account.browser_flow(
        async {
            let _ = cancel_rx.await;
        },
        move |url| {
            url_tx.send(url).unwrap();
            Ok(())
        },
    );
    let cancel = async {
        let launch = url_rx.await.unwrap();
        let redirect = launch
            .query_pairs()
            .find(|(key, _)| key == "redirect_uri")
            .unwrap()
            .1;
        let address = Url::parse(&redirect)
            .unwrap()
            .socket_addrs(|| None)
            .unwrap()[0];
        assert!(TcpStream::connect(address).await.is_ok());
        cancel_tx.send(()).unwrap();
        address
    };
    let (result, address) = tokio::join!(flow, cancel);
    assert_eq!(result, Err(OAuthError::Cancelled));
    assert!(TcpStream::connect(address).await.is_err());
}

async fn token_endpoint(
    listener: &TcpListener,
    status: u16,
    payload: String,
) -> HashMap<String, String> {
    let (sock, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(sock);
    let mut length = None;
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("POST /token "));
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = Some(v.trim().parse::<usize>().unwrap());
        }
    }
    let mut bytes = vec![0; length.unwrap()];
    reader.read_exact(&mut bytes).await.unwrap();
    reader.get_mut().write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len()).as_bytes()).await.unwrap();
    url::form_urlencoded::parse(&bytes).into_owned().collect()
}

#[tokio::test]
async fn exchange_refresh_rotation_single_flight_and_reauthorization() {
    let tokens = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (events, mut rx) = broadcast::channel(16);
    let mut account = OAuthAccount::new(
        "a".into(),
        "a@example.test".into(),
        config(OAuthProvider::Google),
        events,
    )
    .unwrap();
    account.store = Arc::new(MemoryCredentialStore::default());
    account.test_endpoint = Some(format!("http://{}/token", tokens.local_addr().unwrap()));
    let account = Arc::new(account);
    let access = nonce().unwrap().repeat(75);
    let refresh = nonce().unwrap();
    let code = nonce().unwrap();
    let (url_tx, url_rx) = tokio::sync::oneshot::channel();
    let login = account.browser_flow(std::future::pending(), move |url| {
        url_tx.send(url).unwrap();
        Ok(())
    });
    let simulated_provider = async {
        let url: Url = url_rx.await.unwrap();
        let q = url.query_pairs().collect::<HashMap<_, _>>();
        let redirect = Url::parse(&q["redirect_uri"]).unwrap();
        let addr = redirect.socket_addrs(|| None).unwrap()[0];
        let path = format!("/?state={}&code={code}", q["state"]);
        assert!(visit(addr, &path).await.starts_with("HTTP/1.1 200"));
        assert!(TcpStream::connect(addr).await.is_err());
        let body = serde_json::json!({"access_token":access,"refresh_token":refresh,"token_type":"Bearer","expires_in":3600});
        let form = token_endpoint(&tokens, 200, body.to_string()).await;
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["redirect_uri"], redirect.as_str());
        assert_eq!(form["code"], code);
        assert_eq!(challenge(&form["code_verifier"]), q["code_challenge"]);
    };
    let (result, ()) = tokio::join!(login, simulated_provider);
    result.unwrap();
    let server = ServerConfig {
        host: "imap.gmail.com".into(),
        port: 993,
        username: account.email.clone(),
        tls: TlsMode::Tls,
    };
    let smtp = ServerConfig {
        host: "smtp.gmail.com".into(),
        port: 465,
        ..server.clone()
    };
    let auth = crate::credentials::AuthMethod::ManagedOAuth(account.clone());
    let secret = || auth.secret("a", CredentialService::Imap, &server, account.store.clone());
    assert_eq!(secret().await.unwrap().expose(), access);
    assert!(
        account
            .protocol_token("b", CredentialService::Imap, &server)
            .await
            .is_err()
    );
    assert!(
        account
            .protocol_token("a", CredentialService::Smtp, &server)
            .await
            .is_err()
    );
    assert!(vault::load(account.store.as_ref(), "b").unwrap().is_none());
    let expire = || {
        let mut t = vault::load(account.store.as_ref(), "a").unwrap().unwrap();
        t.expires = now() + 5;
        vault::save(account.store.as_ref(), "a", &t).unwrap();
    };
    let rotated = nonce().unwrap();
    expire();
    let next = nonce().unwrap();
    let reply = serde_json::json!({"access_token":next,"refresh_token":rotated,"expires_in":3600,"token_type":"bearer"});
    let (imap, smtp, form) = tokio::join!(
        secret(),
        auth.secret("a", CredentialService::Smtp, &smtp, account.store.clone()),
        token_endpoint(&tokens, 200, reply.to_string())
    );
    assert_eq!(imap.unwrap().expose(), next);
    assert_eq!(smtp.unwrap().expose(), next);
    assert_eq!(form["refresh_token"], refresh);
    expire();
    let reply = serde_json::json!({"access_token":next,"expires_in":3600,"token_type":"bearer"});
    let (res, form) = tokio::join!(secret(), token_endpoint(&tokens, 200, reply.to_string()));
    res.unwrap();
    assert_eq!(form["refresh_token"], rotated);
    assert_eq!(
        vault::load(account.store.as_ref(), "a")
            .unwrap()
            .unwrap()
            .refresh,
        rotated
    );
    expire();
    let (res, _) = tokio::join!(secret(), token_endpoint(&tokens, 400, "{}".into()));
    assert_eq!(res.unwrap_err(), ServiceError::ReauthorizationRequired);
    assert!(std::iter::from_fn(|| rx.try_recv().ok()).any(|e| e
        == BackendEvent::ReauthorizationRequired {
            account_id: "a".into()
        }));
    account.forget().await.unwrap();
    assert!(vault::load(account.store.as_ref(), "a").unwrap().is_none());
}

#[test]
#[ignore = "requires an unlocked native credential store"]
fn native_vault_round_trip_with_long_tokens() {
    let account = format!("maru-oauth-fixture-{}", nonce().unwrap());
    let value = Tokens {
        access: nonce().unwrap().repeat(100),
        refresh: nonce().unwrap().repeat(80),
        expires: now() + 3600,
        client_id: "local-fixture".into(),
        provider: OAuthProvider::Microsoft,
    };
    let store = KeyringCredentialStore;
    let result = vault::save(&store, &account, &value).and_then(|()| vault::load(&store, &account));
    let cleanup = vault::clear(&store, &account);
    cleanup.unwrap();
    let stored = result.unwrap().unwrap();
    assert!(stored.access == value.access && stored.refresh == value.refresh);
    assert!(vault::load(&store, &account).unwrap().is_none());
}
