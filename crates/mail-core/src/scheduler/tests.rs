use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn offline_and_authentication_pauses_do_not_delay_another_account() {
    let (events, mut rx) = broadcast::channel(64);
    let (wake_bad, rx_bad) = mpsc::channel(1);
    let (wake_good, rx_good) = mpsc::channel(1);
    let attempts = Arc::new(AtomicUsize::new(0));
    let calls = attempts.clone();
    let bus = events.clone();
    let (release, gate) = oneshot::channel::<()>();
    let mut gate = Some(gate);
    let bad = tokio::spawn(async move {
        poll_account("offline", Duration::from_secs(60), bus, rx_bad, move || {
            let gate = gate.take();
            let call = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
                Err(if call == 0 {
                    ServiceError::Timeout
                } else {
                    ServiceError::Authentication
                }
                .into())
            }
        })
        .await
    });
    let good = tokio::spawn(async move {
        poll_account(
            "online",
            Duration::from_secs(60),
            events,
            rx_good,
            || async { Ok(()) },
        )
        .await
    });
    let mut next = async |name: &str| {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let BackendEvent::AccountSync {
                    account_id,
                    status,
                    retry_in_seconds,
                } = rx.recv().await.unwrap()
                    && account_id == name
                    && status != SyncStatus::Syncing
                {
                    return (status, retry_in_seconds);
                }
            }
        })
        .await
        .unwrap()
    };
    assert_eq!(next("online").await, (SyncStatus::Idle, None)); // first account is still waiting on its network
    release.send(()).unwrap();
    assert_eq!(next("offline").await.1, Some(5));
    wake_good.send(()).await.unwrap();
    assert_eq!(next("online").await, (SyncStatus::Idle, None));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    wake_bad.send(()).await.unwrap();
    assert_eq!(next("offline").await.1, None);
    wake_good.send(()).await.unwrap();
    assert_eq!(next("online").await, (SyncStatus::Idle, None));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    drop(wake_good);
    drop(wake_bad);
    bad.await.unwrap();
    good.await.unwrap();
}

#[tokio::test]
async fn account_commands_restore_selection_and_remove_only_one_profile() {
    let db = Storage::open(":memory:").await.unwrap();
    let store = Arc::new(crate::credentials::MemoryCredentialStore::default());
    let scheduler = || {
        let mut s = AccountScheduler::new(db.clone(), Duration::from_secs(120));
        s.credentials = store.clone();
        s
    };
    let mut first = scheduler();
    let mut events = first.subscribe();
    for id in ["a", "b"] {
        let server = crate::ServerConfig {
            host: "localhost".into(),
            port: 993,
            username: id.into(),
            tls: crate::TlsMode::Tls,
        };
        let config = AccountConfig {
            id: id.into(),
            display_name: id.into(),
            email: format!("{id}@example.test"),
            smtp: server.clone(),
            imap: server,
            provider_id: None,
            imap_security: crate::TlsMode::Tls,
            smtp_security: crate::TlsMode::Tls,
            requires_imap_id: false,
            smtp_auto_saves_sent: false,
            disable_sent_copy: false,
        };
        first
            .handle(BackendCommand::AddAccount {
                config: Box::new(config),
                oauth: None,
            })
            .await
            .unwrap();
    }
    first
        .handle(BackendCommand::SwitchAccount {
            account_id: "b".into(),
        })
        .await
        .unwrap();
    assert_eq!(first.selected(), Some("b"));
    assert!(std::iter::from_fn(|| events.try_recv().ok()).any(|e| e
        == BackendEvent::AccountSwitched {
            account_id: "b".into()
        }));
    drop(first);
    let mut second = scheduler();
    second.restore().await.unwrap();
    assert_eq!(second.selected(), Some("b"));
    second
        .handle(BackendCommand::RemoveAccount {
            account_id: "b".into(),
        })
        .await
        .unwrap();
    assert_eq!(second.selected(), Some("a"));
    assert!(second.authentication("b").is_err());
    assert_eq!(db.profiles().await.unwrap().len(), 1);
    assert!(matches!(
        second.authentication("a"),
        Ok(AuthMethod::BoundPassword(_))
    ));
}
