//! Windows Credential Manager limits each credential blob to 2560 bytes.
//! Write the inactive bank first, then atomically replace the manifest.
use super::*;
use CredentialService::OAuth;

fn lock_path(account: &str) -> Result<(std::path::PathBuf, std::path::PathBuf), OAuthError> {
    use std::{env, path::PathBuf};
    let directory = env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    })
    .map(PathBuf::from)
    .ok_or(CredentialError::Unavailable)?
    .join(if cfg!(windows) {
        "Maru/oauth-locks"
    } else {
        ".cache/Maru/oauth-locks"
    });
    let name = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(account.as_bytes()));
    let path = directory.join(name);
    Ok((directory, path))
}

/// Serialize OS keyring updates across independent clients and Maru processes.
pub(super) fn lock(account: &str) -> Result<std::fs::File, OAuthError> {
    let (directory, path) = lock_path(account)?;
    crate::storage::ensure_private_directory(&directory)
        .map_err(|_| CredentialError::Unavailable)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|_| CredentialError::Unavailable)?;
    crate::storage::harden_private_file(&path).map_err(|_| CredentialError::Unavailable)?;
    file.lock().map_err(|_| CredentialError::Unavailable)?;
    Ok(file)
}

pub(super) fn remove_lock(account: &str) {
    if let Ok((_, path)) = lock_path(account) {
        let _ = std::fs::remove_file(path);
    }
}

const CHUNK: usize = 1000;
const MAX_CHUNKS: usize = 96;

#[derive(Serialize, Deserialize)]
struct Manifest {
    bank: bool,
    count: usize,
}

fn key(account: &str, part: &str) -> String {
    format!("{}:{account}:{part}", account.len())
}
fn part(bank: bool, n: usize) -> String {
    format!("{}-{n}", u8::from(bank))
}

fn manifest(store: &dyn CredentialStore, account: &str) -> Result<Option<Manifest>, OAuthError> {
    let Some(raw) = store.get(&key(account, "index"), OAuth)? else {
        return Ok(None);
    };
    let entry: Manifest =
        serde_json::from_str(raw.expose()).map_err(|_| CredentialError::Invalid)?;
    if !(1..=MAX_CHUNKS).contains(&entry.count) {
        return Err(CredentialError::Invalid.into());
    }
    Ok(Some(entry))
}

pub(super) fn load(
    store: &dyn CredentialStore,
    account: &str,
) -> Result<Option<Grant>, OAuthError> {
    let Some(entry) = manifest(store, account)? else {
        return Ok(None);
    };
    let mut encoded = String::new();
    for n in 0..entry.count {
        encoded.push_str(
            store
                .get(&key(account, &part(entry.bank, n)), OAuth)?
                .ok_or(CredentialError::Invalid)?
                .expose(),
        );
    }
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| CredentialError::Invalid)?;
    Ok(Some(
        serde_json::from_slice(&bytes).map_err(|_| OAuthError::Reauthorize)?,
    ))
}

pub(super) fn save(
    store: &dyn CredentialStore,
    account: &str,
    value: &Grant,
) -> Result<(), OAuthError> {
    let change = replace(store, account, value)?;
    change.finish(store, account, true)
}

// Keep the previous bank intact until SQLite commits.
pub(super) struct Change {
    old: Option<Manifest>,
    new: Manifest,
}

impl Change {
    pub(super) fn finish(
        self,
        store: &dyn CredentialStore,
        account: &str,
        commit: bool,
    ) -> Result<(), OAuthError> {
        let obsolete = if commit {
            self.old
        } else {
            match self.old {
                Some(old) => publish(store, account, &old)?,
                None => store.delete(&key(account, "index"), OAuth)?,
            }
            Some(self.new)
        };
        if let Some(entry) = obsolete {
            for n in 0..entry.count {
                store.delete(&key(account, &part(entry.bank, n)), OAuth)?;
            }
        }
        Ok(())
    }
}

fn publish(store: &dyn CredentialStore, account: &str, entry: &Manifest) -> Result<(), OAuthError> {
    let index = serde_json::to_string(entry).map_err(|_| CredentialError::Invalid)?;
    store.save(&key(account, "index"), OAuth, &Secret::new(index))?;
    Ok(())
}

pub(super) fn replace(
    store: &dyn CredentialStore,
    account: &str,
    value: &Grant,
) -> Result<Change, OAuthError> {
    let old = manifest(store, account)?;
    let bank = old.as_ref().is_none_or(|m| !m.bank);
    let encoded = BASE64_URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(value).map_err(|_| CredentialError::Invalid)?);
    let count = encoded.len().div_ceil(CHUNK);
    if count > MAX_CHUNKS {
        return Err(CredentialError::Invalid.into());
    }
    for (n, bytes) in encoded.as_bytes().chunks(CHUNK).enumerate() {
        let chunk = std::str::from_utf8(bytes).map_err(|_| CredentialError::Invalid)?;
        store.save(
            &key(account, &part(bank, n)),
            OAuth,
            &Secret::new(chunk.into()),
        )?;
    }
    let new = Manifest { bank, count };
    publish(store, account, &new)?;
    Ok(Change { old, new })
}

pub(super) fn clear(store: &dyn CredentialStore, account: &str) -> Result<(), OAuthError> {
    // Sweep both banks, including a partial write left by an interrupted process.
    for bank in [false, true] {
        for n in 0..MAX_CHUNKS {
            store.delete(&key(account, &part(bank, n)), OAuth)?;
        }
    }
    store.delete(&key(account, "index"), OAuth)?;
    Ok(())
}
