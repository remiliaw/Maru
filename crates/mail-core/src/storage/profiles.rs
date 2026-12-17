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
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let payload = serde_json::to_string(&config).map_err(|_| StorageError::Profile)?;
            let provider = oauth
                .map(|p| serde_json::to_string(&p))
                .transpose()
                .map_err(|_| StorageError::Profile)?;
            let email_enc = ctx
                .cipher
                .encrypt_str(&crypto::account_aad("email", &config.id), &config.email)?;
            let name_enc = ctx.cipher.encrypt_str(
                &crypto::account_aad("display_name", &config.id),
                &config.display_name,
            )?;
            let config_enc = ctx
                .cipher
                .encrypt_str(&crypto::profile_aad("config", &config.id), &payload)?;
            let oauth_enc = ctx.cipher.encrypt_opt_str(
                &crypto::profile_aad("oauth", &config.id),
                provider.as_deref(),
            )?;
            tx.execute(
                "INSERT INTO accounts VALUES (?1,?2,?3) ON CONFLICT(id)
                 DO UPDATE SET email=excluded.email,display_name=excluded.display_name",
                params![config.id, email_enc, name_enc],
            )?;
            tx.execute(
                "INSERT INTO account_profiles VALUES (?1,?2,?3) ON CONFLICT(account_id)
                 DO UPDATE SET config=excluded.config,oauth=excluded.oauth",
                params![config.id, config_enc, oauth_enc],
            )?;
            if select {
                let active_enc = ctx
                    .cipher
                    .encrypt_str(&crypto::desktop_value_aad("active-account"), &payload)?;
                tx.execute(
                    "INSERT INTO desktop_values VALUES ('active-account',?1)
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [active_enc],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Selection must not overwrite a profile changed since the last read.
    pub async fn select_profile(
        &self,
        config: &AccountConfig,
        provider: Option<OAuthProvider>,
    ) -> Result<()> {
        let expected = config.clone();
        self.call_ctx(move |ctx| {
            let tx = ctx
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (payload, oauth): (String, Option<String>) = {
                let mut stmt =
                    tx.prepare("SELECT config,oauth FROM account_profiles WHERE account_id=?1")?;
                let mut rows = stmt.query([&expected.id])?;
                let Some(row) = rows.next()? else {
                    return Err(rusqlite::Error::QueryReturnedNoRows.into());
                };
                let cfg =
                    ctx.cipher
                        .read_str(row, 0, &crypto::profile_aad("config", &expected.id))?;
                let oauth =
                    ctx.cipher
                        .read_opt_str(row, 1, &crypto::profile_aad("oauth", &expected.id))?;
                (cfg, oauth)
            };
            let current: AccountConfig =
                serde_json::from_str(&payload).map_err(|_| StorageError::Profile)?;
            let method: Option<OAuthProvider> = oauth
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| StorageError::Profile)?;
            if expected != current || provider != method {
                return Err(StorageError::Profile);
            }
            let active_enc = ctx
                .cipher
                .encrypt_str(&crypto::desktop_value_aad("active-account"), &payload)?;
            tx.execute(
                "INSERT INTO desktop_values VALUES ('active-account',?1)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [active_enc],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn profiles(&self) -> Result<Vec<(AccountConfig, Option<OAuthProvider>)>> {
        self.call_ctx(|ctx| {
            let mut stmt = ctx.db.prepare(
                "SELECT account_id,config,oauth FROM account_profiles ORDER BY account_id",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let config_raw =
                    ctx.cipher
                        .read_str(row, 1, &crypto::profile_aad("config", &id))?;
                let oauth_raw =
                    ctx.cipher
                        .read_opt_str(row, 2, &crypto::profile_aad("oauth", &id))?;
                let config: AccountConfig =
                    serde_json::from_str(&config_raw).map_err(|_| StorageError::Profile)?;
                if config.id != id {
                    return Err(StorageError::Profile);
                }
                let oauth = oauth_raw
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|_| StorageError::Profile)?;
                out.push((config, oauth));
            }
            Ok(out)
        })
        .await
    }

    pub async fn remove_account(&self, account: &str) -> Result<()> {
        let account = account.to_owned();
        self.call_ctx(move |ctx| {
            let tx = ctx.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(raw) = read_desktop_value_sync(&tx, &ctx.cipher, "active-account")?
                && let Ok(active) = serde_json::from_str::<AccountConfig>(&raw)
                && active.id == account
            {
                tx.execute("DELETE FROM desktop_values WHERE key='active-account'", [])?;
            }
            tx.execute("DELETE FROM desktop_values WHERE key=('trash:' || ?1)", [&account])?;
            tx.execute("DELETE FROM accounts WHERE id=?1", [&account])?;
            tx.execute(
                "UPDATE cache_usage SET bytes=coalesce((SELECT sum(bytes) FROM body_cache),0) WHERE id=1",
                [],
            )?;
            tx.commit()?;
            compact_and_harden(&ctx.db, ctx.path.as_deref())?;
            Ok(())
        })
        .await
    }
}
