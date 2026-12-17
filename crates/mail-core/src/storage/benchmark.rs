use super::*;
use std::time::Instant;

const PAGE: u32 = 80;
const RUNS: usize = 21;

#[tokio::test]
#[ignore = "manual 10,000-message SQLite benchmark"]
async fn mailbox_10000() {
    mailbox::<10000>().await;
}

#[tokio::test]
#[ignore = "manual 100,000-message SQLite benchmark"]
async fn mailbox_100000() {
    mailbox::<100000>().await;
}

async fn mailbox<const MAILS: u32>() {
    let directory = tempfile::tempdir().unwrap();
    let db = Storage::open(directory.path().join("benchmark.sqlite"))
        .await
        .unwrap();
    db.save_account("bench", "bench@example.test", "Benchmark")
        .await
        .unwrap();
    db.save_folder(Folder {
        id: "inbox".into(),
        account_id: "bench".into(),
        display_name: "Inbox".into(),
        remote_name: "INBOX".into(),
    })
    .await
    .unwrap();
    let start = Instant::now();
    db.call_ctx(|ctx| {
        let tx = ctx.db.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,recipients,thread_id)
                 VALUES ('inbox',?1,?1,?2,?3,?4,?5,0,?6,?7,?8)",
            )?;
            for uid in 1..=MAILS {
                let thread = (uid - 1) / 4;
                let subject = if uid % 50 == 0 {
                    format!("收据 {thread}")
                } else {
                    format!("项目进度 {thread}")
                };
                let body = (uid % 10 == 0).then(|| "缓存正文，项目状态和下一步安排。".repeat(18));
                let subject_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("subject", "inbox", uid), &subject)?;
                let name_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("sender_name", "inbox", uid), "Fixture")?;
                let addr_enc = ctx.cipher.encrypt_str(
                    &crypto::message_aad("sender_address", "inbox", uid),
                    "sender@example.test",
                )?;
                let body_enc = ctx.cipher.encrypt_opt_str(
                    &crypto::message_aad("readable_text", "inbox", uid),
                    body.as_deref(),
                )?;
                let rec_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("recipients", "inbox", uid), "")?;
                let tid = format!(
                    "m:{}",
                    ctx.cipher
                        .blind_index("msg_id", &format!("thread-{thread}@example.test"))
                );
                insert.execute(params![
                    uid,
                    subject_enc,
                    name_enc,
                    addr_enc,
                    uid % 5 != 0,
                    body_enc,
                    rec_enc,
                    tid
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    })
    .await
    .unwrap();
    println!(
        "mailbox={MAILS}, page={PAGE}, threads={}, seed={:.3} ms",
        MAILS / 4,
        ms(start.elapsed())
    );
    let mut pages = Vec::with_capacity(RUNS);
    let mut last_pages = Vec::new();
    let mut searches = Vec::with_capacity(RUNS);
    let mut conversations = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        let rows = db.list("bench", "inbox", "", 0, PAGE).await.unwrap();
        pages.push(start.elapsed());
        assert_eq!(rows.len(), PAGE as usize);
        assert_eq!(rows[0].uid, MAILS);

        let start = Instant::now();
        let last = db
            .list("bench", "inbox", "", MAILS - PAGE, PAGE)
            .await
            .unwrap();
        last_pages.push(start.elapsed());
        assert_eq!(last.len(), PAGE as usize);
        assert_eq!(last.last().unwrap().uid, 1);
        let start = Instant::now();
        let rows = db.list("bench", "inbox", "收据", 0, PAGE).await.unwrap();
        searches.push(start.elapsed());
        assert_eq!(rows.len(), PAGE as usize);
        assert!(rows.iter().all(|row| row.subject.contains("收据")));

        let start = Instant::now();
        let rows = db
            .conversation_page(Some(("bench", "inbox")), "", false, 0, PAGE)
            .await
            .unwrap();
        conversations.push(start.elapsed());
        assert_eq!(rows.len(), PAGE as usize);
        assert!(rows.iter().all(|row| row.thread_count == 4));
    }
    for (name, mut samples) in [
        ("inbox first page", pages),
        ("inbox last page", last_pages),
        ("keyword search (streaming AEAD)", searches),
        ("conversation aggregation", conversations),
    ] {
        let first = samples[0];
        samples.sort_unstable();
        let median = samples[RUNS / 2];
        let p95 = samples[(RUNS * 95).div_ceil(100) - 1];
        println!(
            "{name}: first={:.3} ms, median={:.3} ms, p95={:.3} ms, n={RUNS}",
            ms(first),
            ms(median),
            ms(p95)
        );
        assert!(
            p95 < Duration::from_millis(250),
            "{name}: unexpected regression {p95:?}"
        );
    }
}

fn ms(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1000.0
}

#[tokio::test]
#[ignore = "manual sparse unread and folder discovery benchmark"]
async fn sparse_unread_and_folders() {
    let dir = tempfile::tempdir().unwrap();
    let db = Storage::open(dir.path().join("sparse.sqlite"))
        .await
        .unwrap();
    db.save_account("bench", "bench@example.test", "Bench")
        .await
        .unwrap();
    let folders: Vec<_> = (0..200)
        .map(|i| Folder {
            id: format!("f{i}"),
            account_id: "bench".into(),
            display_name: format!("Folder {i}"),
            remote_name: format!("Folder {i}"),
        })
        .collect();
    let mut discovery = Vec::new();
    for _ in 0..5 {
        let items = folders.clone();
        let start = Instant::now();
        db.save_folders(items).await.unwrap();
        discovery.push(start.elapsed());
    }
    discovery.sort_unstable();
    assert_eq!(db.folders("bench").await.unwrap().len(), 200);
    db.call_ctx(|ctx| {
        let tx = ctx.db.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,recipients)
                 VALUES ('f0',?1,?1,?2,?3,?4,?5,0,?6)",
            )?;
            for uid in 1..=100_000u32 {
                let subject_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("subject", "f0", uid), "Fixture")?;
                let name_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("sender_name", "f0", uid), "Bench")?;
                let addr_enc = ctx.cipher.encrypt_str(
                    &crypto::message_aad("sender_address", "f0", uid),
                    "bench@example.test",
                )?;
                let rec_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::message_aad("recipients", "f0", uid), "")?;
                insert.execute(params![
                    uid,
                    subject_enc,
                    name_enc,
                    addr_enc,
                    uid % 500 != 0,
                    rec_enc
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    })
    .await
    .unwrap();
    let mut samples = Vec::new();
    for _ in 0..RUNS {
        let start = Instant::now();
        let rows = db
            .folder_page("bench", "f0", "", true, 0, 81)
            .await
            .unwrap();
        samples.push(start.elapsed());
        assert_eq!(rows.len(), 81);
        for (idx, item) in rows.iter().enumerate() {
            assert_eq!(item.header.uid, 100000 - idx as u32 * 500);
            assert!(!item.header.seen);
        }
    }
    samples.sort_unstable();
    println!(
        "200 folders median={:.3} ms, sparse unread median={:.3} ms p95={:.3} ms",
        ms(discovery[2]),
        ms(samples[RUNS / 2]),
        ms(samples[RUNS - 2])
    );
}
