use super::*;
use std::time::Instant;

const MAILS: u32 = 10_000;
const PAGE: u32 = 80;
const RUNS: usize = 21;

#[tokio::test]
#[ignore = "manual 10,000-message SQLite benchmark"]
async fn mailbox_10000() {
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
    db.call(|db| {
        let tx=db.transaction()?;
        {
            let mut insert=tx.prepare("INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,thread_id)
                VALUES ('inbox',?1,?1,?2,'Fixture','sender@example.test',?3,0,?4,?5)")?;
            for uid in 1..=MAILS {
                let thread=(uid-1)/4;
                let subject=if uid%50==0 {format!("收据 {thread}")} else {format!("项目进度 {thread}")};
                let body=(uid%10==0).then(||"缓存正文，项目状态和下一步安排。".repeat(18));
                insert.execute(params![uid,subject,uid%5!=0,body,format!("m:thread-{thread}@example.test")])?;
            }
        }
        tx.commit()?;
        Ok(())
    }).await.unwrap();
    println!(
        "mailbox={MAILS}, page={PAGE}, threads={}, seed={:.3} ms",
        MAILS / 4,
        ms(start.elapsed())
    );
    let mut pages = Vec::with_capacity(RUNS);
    let mut searches = Vec::with_capacity(RUNS);
    let mut conversations = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        let rows = db.list("bench", "inbox", "", 0, PAGE).await.unwrap();
        pages.push(start.elapsed());
        assert_eq!(rows.len(), PAGE as usize);
        assert_eq!(rows[0].uid, MAILS);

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
        ("keyword search (SQLite LIKE)", searches),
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
