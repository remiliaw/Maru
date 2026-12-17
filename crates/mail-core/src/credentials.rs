use std::{collections::HashMap, fmt, sync::Mutex};

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialService {
    Imap,
    Smtp,
    OAuth,
}

#[derive(Clone, Debug)]
pub enum AuthMethod {
    /// A password or provider-issued application password.
    Password,
    #[cfg(feature = "mail-services")]
    BoundPassword(std::sync::Arc<crate::oauth::Binding>),
    /// An access token supplied and refreshed by the caller.
    Xoauth2,
    #[cfg(feature = "mail-services")]
    ManagedOAuth(std::sync::Arc<crate::oauth::OAuthAccount>),
    #[cfg(feature = "mail-services")]
    UnconfiguredOAuth,
}

#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CredentialError {
    #[error("系统凭据库不可访问，请检查权限或解锁后重试")]
    Unavailable,
    #[error("无效的凭据或账户标识")]
    Invalid,
    #[error("凭据库中存在多个相同条目")]
    Ambiguous,
    #[error("凭据库操作失败")]
    StorageFailure,
}

/// Synchronous store. Call platform-backed methods from a worker.
pub trait CredentialStore: Send + Sync {
    fn save(
        &self,
        account_id: &str,
        service: CredentialService,
        secret: &Secret,
    ) -> Result<(), CredentialError>;
    fn get(
        &self,
        account_id: &str,
        service: CredentialService,
    ) -> Result<Option<Secret>, CredentialError>;
    /// Deleting an absent credential succeeds.
    fn delete(&self, account_id: &str, service: CredentialService) -> Result<(), CredentialError>;
}

fn validate_id(account_id: &str) -> Result<(), CredentialError> {
    if account_id.trim().is_empty() || account_id.chars().any(char::is_control) {
        return Err(CredentialError::Invalid);
    }
    Ok(())
}

#[derive(Default)]
pub struct MemoryCredentialStore {
    entries: Mutex<HashMap<(String, CredentialService), Secret>>,
}

impl CredentialStore for MemoryCredentialStore {
    fn save(
        &self,
        account_id: &str,
        service: CredentialService,
        secret: &Secret,
    ) -> Result<(), CredentialError> {
        validate_id(account_id)?;
        self.entries
            .lock()
            .map_err(|_| CredentialError::StorageFailure)?
            .insert((account_id.into(), service), secret.clone());
        Ok(())
    }

    fn get(
        &self,
        account_id: &str,
        service: CredentialService,
    ) -> Result<Option<Secret>, CredentialError> {
        validate_id(account_id)?;
        Ok(self
            .entries
            .lock()
            .map_err(|_| CredentialError::StorageFailure)?
            .get(&(account_id.into(), service))
            .cloned())
    }

    fn delete(&self, account_id: &str, service: CredentialService) -> Result<(), CredentialError> {
        validate_id(account_id)?;
        self.entries
            .lock()
            .map_err(|_| CredentialError::StorageFailure)?
            .remove(&(account_id.into(), service));
        Ok(())
    }
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
#[derive(Default)]
pub struct KeyringCredentialStore;

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
mod platform {
    use super::*;

    fn entry(
        account_id: &str,
        service: CredentialService,
    ) -> Result<keyring::Entry, CredentialError> {
        validate_id(account_id)?;
        let service = match service {
            CredentialService::Imap => "Maru.Mail.IMAP",
            CredentialService::Smtp => "Maru.Mail.SMTP",
            CredentialService::OAuth => "Maru.Mail.OAuth",
        };
        keyring::Entry::new(service, account_id).map_err(map_error)
    }

    fn map_error(error: keyring::Error) -> CredentialError {
        match error {
            keyring::Error::NoStorageAccess(_) => CredentialError::Unavailable,
            keyring::Error::Invalid(_, _)
            | keyring::Error::TooLong(_, _)
            | keyring::Error::BadEncoding(_) => CredentialError::Invalid,
            keyring::Error::Ambiguous(_) => CredentialError::Ambiguous,
            _ => CredentialError::StorageFailure,
        }
    }

    impl CredentialStore for KeyringCredentialStore {
        fn save(
            &self,
            account_id: &str,
            service: CredentialService,
            secret: &Secret,
        ) -> Result<(), CredentialError> {
            if service != CredentialService::OAuth {
                return Err(CredentialError::Invalid);
            }
            entry(account_id, service)?
                .set_password(secret.expose())
                .map_err(map_error)
        }

        fn get(
            &self,
            account_id: &str,
            service: CredentialService,
        ) -> Result<Option<Secret>, CredentialError> {
            // Raw IMAP/SMTP entries predate server binding. Only delete them.
            if service != CredentialService::OAuth {
                return Ok(None);
            }
            match entry(account_id, service)?.get_password() {
                Ok(value) => Ok(Some(Secret::new(value))),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(error) => Err(map_error(error)),
            }
        }

        fn delete(
            &self,
            account_id: &str,
            service: CredentialService,
        ) -> Result<(), CredentialError> {
            match entry(account_id, service)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(map_error(error)),
            }
        }
    }

    #[test]
    fn platform_errors_omit_sensitive_details() {
        use std::io;

        assert_eq!(
            map_error(keyring::Error::NoStorageAccess(Box::new(io::Error::other(
                "locked"
            )))),
            CredentialError::Unavailable,
        );
        assert_eq!(
            map_error(keyring::Error::BadEncoding(vec![0xff])),
            CredentialError::Invalid,
        );
    }
}

impl AuthMethod {
    pub(crate) fn auth_error(&self, error: crate::ServiceError) -> crate::ServiceError {
        #[cfg(feature = "mail-services")]
        if let Self::ManagedOAuth(oauth) = self
            && error == crate::ServiceError::Authentication
        {
            return oauth.reauthorize();
        }
        error
    }

    pub(crate) fn is_password(&self) -> bool {
        #[cfg(feature = "mail-services")]
        if matches!(self, Self::BoundPassword(_)) {
            return true;
        }
        matches!(self, Self::Password)
    }

    pub(crate) async fn secret(
        &self,
        account: &str,
        service: CredentialService,
        _server: &crate::ServerConfig,
        store: std::sync::Arc<dyn CredentialStore>,
    ) -> Result<Secret, crate::ServiceError> {
        #[cfg(feature = "mail-services")]
        if let Self::BoundPassword(binding) = self {
            if !binding.accepts(account, service, _server) {
                return Err(crate::ServiceError::InvalidServer);
            }
            return binding.password(store).await;
        }
        #[cfg(feature = "mail-services")]
        if let Self::ManagedOAuth(oauth) = self {
            return oauth.protocol_token(account, service, _server).await;
        }
        #[cfg(feature = "mail-services")]
        if matches!(self, Self::UnconfiguredOAuth) {
            return Err(crate::ServiceError::OAuthConfiguration);
        }
        let account = account.to_owned();
        tokio::task::spawn_blocking(move || store.get(&account, service))
            .await
            .map_err(|_| crate::ServiceError::WorkerUnavailable)??
            .ok_or(crate::ServiceError::MissingCredential)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn memory_operations_are_isolated_by_account_and_service() {
        let store = MemoryCredentialStore::default();
        let first = Secret::new(format!("{:?}", SystemTime::now()));
        let updated = Secret::new(format!("{:?}", UNIX_EPOCH.elapsed()));
        let imap = CredentialService::Imap;
        let smtp = CredentialService::Smtp;

        assert!(store.get("account-a", imap).unwrap().is_none());
        store.save("account-a", imap, &first).unwrap();
        store.save("account-a", smtp, &first).unwrap();
        assert!(store.get("account-b", imap).unwrap().is_none());
        store.save("account-a", imap, &updated).unwrap();
        assert!(store.get("account-a", imap).unwrap().unwrap().expose() == updated.expose());
        store.delete("account-a", imap).unwrap();
        store.delete("account-a", imap).unwrap();
        assert!(store.get("account-a", imap).unwrap().is_none());
        assert!(store.get("account-a", smtp).unwrap().unwrap().expose() == first.expose());
        assert_eq!(store.delete("", imap), Err(CredentialError::Invalid));
        assert_eq!(format!("{updated:?}"), "Secret([redacted])");
    }
}
