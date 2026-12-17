//! Logical byte budget and time-based retention for re-downloadable content only.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub const RETENTION_PRESETS: [u32; 5] = [0, 7, 30, 90, 180];
const MAX_RETENTION_DAYS: u32 = 3650;

fn budget() -> i64 {
    std::env::var("MARU_CACHE_MB")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .map(i64::from)
        .unwrap_or(256)
        * 1024
        * 1024
}

pub(super) fn env_retention_days() -> Option<u32> {
    std::env::var("MARU_CACHE_DAYS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|d| d.min(MAX_RETENTION_DAYS))
}

pub(super) fn effective_retention_days(
    db: &Connection,
    cipher: &crypto::StorageCipher,
) -> Result<(u32, bool)> {
    if let Some(days) = env_retention_days() {
        return Ok((days, true));
    }
    let key = DesktopKey::CacheRetentionDays.key();
    let stored = super::read_desktop_value_sync(db, cipher, &key)?;
    let days = stored
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|d| d.min(MAX_RETENTION_DAYS))
        .unwrap_or(0);
    Ok((days, false))
}

pub(super) fn trim_to_budget(db: &mut Connection) -> Result<bool> {
    let limit = budget();
    let used: i64 = db
        .query_row("SELECT bytes FROM cache_usage WHERE id=1", [], |r| r.get(0))
        .optional()?
        .unwrap_or(0);
    if used <= limit {
        return Ok(false);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    trim(&tx, limit)?;
    tx.commit()?;
    Ok(true)
}

pub(super) fn prune_expired(db: &mut Connection, days: u32, now_unix: i64) -> Result<u64> {
    if days == 0 {
        return Ok(0);
    }
    let cutoff = now_unix.saturating_sub(i64::from(days) * 86_400);
    let ids = {
        let mut stmt = db.prepare(
            "SELECT id FROM messages WHERE readable_text IS NOT NULL AND date > 0 AND date < ?1",
        )?;
        stmt.query_map([cutoff], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    if ids.is_empty() {
        return Ok(0);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let count = ids.len() as u64;
    for id in ids {
        evict(&tx, id)?;
    }
    tx.commit()?;
    Ok(count)
}

pub(super) fn prune_expired_now(
    db: &mut Connection,
    cipher: &crypto::StorageCipher,
) -> Result<u64> {
    let (days, _) = effective_retention_days(db, cipher)?;
    if days == 0 {
        return Ok(0);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    prune_expired(db, days, now)
}

pub(super) fn initialize(db: &Connection) -> Result<()> {
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS body_cache (
            message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
            bytes INTEGER NOT NULL, accessed INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS body_lru ON body_cache(accessed);
        CREATE TABLE IF NOT EXISTS cache_usage (id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER NOT NULL);
        CREATE TRIGGER IF NOT EXISTS cache_added AFTER INSERT ON body_cache BEGIN
            UPDATE cache_usage SET bytes=bytes+NEW.bytes; END;
        CREATE TRIGGER IF NOT EXISTS cache_removed AFTER DELETE ON body_cache BEGIN
            UPDATE cache_usage SET bytes=bytes-OLD.bytes; END;
    ")?;
    if db.execute("INSERT OR IGNORE INTO cache_usage VALUES(1,0)", [])? != 0 {
        db.execute_batch("INSERT INTO body_cache
            SELECT id,length(CAST(readable_text AS BLOB)) + coalesce(length(CAST(plain_text AS BLOB)),0)
                + coalesce(length(CAST(html AS BLOB)),0)
                + coalesce((SELECT sum(length(rgba)) FROM inline_images WHERE message_id=m.id),0),
                row_number() OVER (ORDER BY date,id) FROM messages m WHERE readable_text IS NOT NULL;")?;
    }
    trim(db, budget())
}

pub(super) fn touch(db: &Connection, id: i64) -> Result<()> {
    db.execute(
        "UPDATE body_cache SET accessed=(SELECT max(accessed)+1 FROM body_cache)
        WHERE message_id=?1 AND accessed < (SELECT max(accessed) FROM body_cache)",
        [id],
    )?;
    Ok(())
}

pub(super) fn record(db: &Connection, id: i64, mail: &ParsedMail) -> Result<()> {
    let bytes = mail.readable_text.len()
        + mail.plain_text.as_deref().map_or(0, str::len)
        + mail.html.as_deref().map_or(0, str::len)
        + mail
            .inline_images
            .iter()
            .map(|img| img.rgba.len())
            .sum::<usize>();
    db.execute("DELETE FROM body_cache WHERE message_id=?1", [id])?;
    db.execute(
        "INSERT INTO body_cache VALUES(?1,?2,(SELECT coalesce(max(accessed),0)+1 FROM body_cache))",
        params![id, bytes as i64],
    )?;
    let limit = budget();
    // An oversized download must not displace the entire offline collection.
    if bytes as i64 > limit {
        evict(db, id)?;
    }
    trim(db, limit)
}

fn evict(db: &Connection, id: i64) -> Result<()> {
    db.execute("DELETE FROM inline_images WHERE message_id=?1", [id])?;
    db.execute(
        "UPDATE messages SET readable_text=NULL,plain_text=NULL,html=NULL WHERE id=?1",
        [id],
    )?;
    db.execute("DELETE FROM body_cache WHERE message_id=?1", [id])?;
    Ok(())
}

fn trim(db: &Connection, limit: i64) -> Result<()> {
    let mut used: i64 =
        db.query_row("SELECT bytes FROM cache_usage WHERE id=1", [], |r| r.get(0))?;
    while used > limit {
        let (id, bytes): (i64, i64) = db.query_row(
            "SELECT message_id,bytes FROM body_cache ORDER BY accessed LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        evict(db, id)?;
        used -= bytes;
    }
    Ok(())
}

#[test]
fn backfill_touch_trim_and_cascade() {
    let db = super::initialize(Connection::open_in_memory().unwrap()).unwrap();
    db.execute_batch("DELETE FROM cache_usage;
        INSERT INTO accounts VALUES ('a','','');
        INSERT INTO folders(id,account_id,display_name,remote_name) VALUES ('f','a','','INBOX');
        INSERT INTO messages(folder_id,uid,date,subject,sender_name,sender_address,seen,starred,readable_text,html)
        VALUES ('f',1,1,'first','','',1,0,'一','a'),('f',2,2,'second','','',0,1,'二','b');
        INSERT INTO inline_images(message_id,part,label,width,height,rgba) VALUES(2,1,'img',1,1,zeroblob(4));
        INSERT INTO attachments VALUES(2,1,'x','application/octet-stream',123);").unwrap();
    initialize(&db).unwrap();
    initialize(&db).unwrap();
    let count = |sql| db.query_row::<i64, _, _>(sql, [], |r| r.get(0)).unwrap();
    assert_eq!(count("SELECT bytes FROM cache_usage"), 12);
    touch(&db, 1).unwrap();
    trim(&db, 8).unwrap();
    assert_eq!(
        count("SELECT id FROM messages WHERE readable_text IS NOT NULL"),
        1
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM messages WHERE starred=1 AND subject='second' AND html IS NULL"
        ),
        1
    );
    assert_eq!(count("SELECT count(*) FROM inline_images"), 0);
    assert_eq!(count("SELECT count(*) FROM attachments"), 1);
    assert_eq!(count("SELECT bytes FROM cache_usage"), 4);
    db.execute("DELETE FROM accounts", []).unwrap();
    assert_eq!(count("SELECT bytes FROM cache_usage"), 0);
}
