use super::*;
use crate::{AccountConfig, OAuthProvider};

pub(super) const SCHEMA: &str = "
CREATE TABLE account_profiles (
    account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    config TEXT NOT NULL, oauth TEXT
);
INSERT INTO account_profiles(account_id,config)
SELECT a.id,d.value FROM accounts a JOIN desktop_values d
ON d.key='active-account' AND a.id=json_extract(CASE WHEN json_valid(d.value) THEN d.value END,'$.id');
PRAGMA user_version=4;";

impl Storage {
    pub async fn save_profile(
        &self,
        config: &AccountConfig,
        oauth: Option<OAuthProvider>,
        select: bool,
    ) -> Result<()> {
        let config = config.clone();
        self.call(move |db| {
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let payload=serde_json::to_string(&config).map_err(|_| StorageError::Profile)?;
            let provider=oauth.map(|p| serde_json::to_string(&p)).transpose().map_err(|_| StorageError::Profile)?;
            tx.execute("INSERT INTO accounts VALUES (?1,?2,?3) ON CONFLICT(id) DO UPDATE SET email=excluded.email,display_name=excluded.display_name",params![config.id,config.email,config.display_name])?;
            tx.execute("INSERT INTO account_profiles VALUES (?1,?2,?3) ON CONFLICT(account_id) DO UPDATE SET config=excluded.config,oauth=excluded.oauth",params![config.id,payload,provider])?;
            if select {tx.execute("INSERT INTO desktop_values VALUES ('active-account',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[payload])?;}
            tx.commit()?;
            Ok(())
        }).await
    }

    /// Selection must not overwrite a profile changed since the last read.
    pub async fn select_profile(
        &self,
        config: &AccountConfig,
        provider: Option<OAuthProvider>,
    ) -> Result<()> {
        let expected = config.clone();
        self.call(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (payload, oauth): (String, Option<String>) = tx.query_row(
                "SELECT config,oauth FROM account_profiles WHERE account_id=?1", [&expected.id],
                |row| Ok((row.get(0)?, row.get(1)?)))?;
            let current: AccountConfig = serde_json::from_str(&payload).map_err(|_| StorageError::Profile)?;
            let method: Option<OAuthProvider> = oauth.as_deref().map(serde_json::from_str).transpose().map_err(|_| StorageError::Profile)?;
            if expected != current || provider != method {return Err(StorageError::Profile);}
            tx.execute("INSERT INTO desktop_values VALUES ('active-account',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[payload])?;
            tx.commit()?;
            Ok(())
        }).await
    }

    pub async fn profiles(&self) -> Result<Vec<(AccountConfig, Option<OAuthProvider>)>> {
        self.call(|db| {
            let mut stmt = db.prepare(
                "SELECT account_id,config,oauth FROM account_profiles ORDER BY account_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            rows.map(|row| {
                let (id, config, oauth) = row?;
                let config: AccountConfig =
                    serde_json::from_str(&config).map_err(|_| StorageError::Profile)?;
                if config.id != id {
                    return Err(StorageError::Profile);
                }
                let oauth = oauth
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|_| StorageError::Profile)?;
                Ok((config, oauth))
            })
            .collect()
        })
        .await
    }

    pub async fn remove_account(&self, account: &str) -> Result<()> {
        let account = account.to_owned();
        self.call(move |db|{
            let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM desktop_values WHERE key='active-account' AND json_extract(value,'$.id')=?1",[&account])?;
            tx.execute("DELETE FROM desktop_values WHERE key=('trash:' || ?1)",[&account])?;
            tx.execute("DELETE FROM accounts WHERE id=?1",[account])?;
            tx.commit()?;
            Ok(())
        }).await
    }
}
