//! The complete authorization target travels with the secret in the system vault.
//! Neither SQLite nor a caller-provided account ID can authorize a new destination.
use super::*;
use crate::{AccountConfig, scheduler::SchedulerError, storage::Storage};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Binding {
    id: String,
    pub(super) email: String,
    imap: ServerConfig,
    smtp: ServerConfig,
    provider: Option<OAuthProvider>,
}

#[derive(Serialize, Deserialize)]
pub(super) enum Material {
    Password(String),
    OAuth(Tokens),
}

// Intentionally opaque and without Debug. A browser exchange only stages a grant.
#[derive(Serialize, Deserialize)]
pub struct Grant {
    pub(super) binding: Binding,
    pub(super) material: Material,
}

impl Binding {
    pub fn new(profile: &AccountConfig, provider: Option<OAuthProvider>) -> Self {
        Self {
            id: profile.id.clone(),
            email: profile.email.clone(),
            imap: profile.imap.clone(),
            smtp: profile.smtp.clone(),
            provider,
        }
    }

    pub(crate) fn accepts(
        &self,
        id: &str,
        service: CredentialService,
        server: &ServerConfig,
    ) -> bool {
        self.id == id
            && match service {
                CredentialService::Imap => server == &self.imap,
                CredentialService::Smtp => server == &self.smtp,
                CredentialService::OAuth => false,
            }
    }

    pub(super) fn load(&self, store: &dyn CredentialStore) -> Result<Grant, OAuthError> {
        vault::load(store, &self.id)?
            .filter(|g| {
                g.binding == *self
                    && match &g.material {
                        Material::Password(value) => self.provider.is_none() && !value.is_empty(),
                        Material::OAuth(t) => Some(t.provider) == self.provider,
                    }
            })
            .ok_or(OAuthError::Reauthorize)
    }

    pub(crate) async fn trusted(self, store: Arc<dyn CredentialStore>) -> Result<bool, OAuthError> {
        spawn_blocking(move || {
            let _lock = vault::lock(&self.id)?;
            match self.load(store.as_ref()) {
                Ok(_) => Ok(true),
                Err(OAuthError::Reauthorize) => Ok(false),
                Err(e) => Err(e),
            }
        })
        .await
        .map_err(|_| OAuthError::Transport)?
    }

    pub(crate) async fn password(
        &self,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Secret, ServiceError> {
        let target = self.clone();
        spawn_blocking(move || {
            let _lock = vault::lock(&target.id)?;
            match target.load(store.as_ref())?.material {
                Material::Password(value) => Ok(Secret::new(value)),
                _ => Err(OAuthError::Reauthorize),
            }
        })
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)?
        .map_err(|e| match e {
            OAuthError::Vault(e) => e.into(),
            _ => ServiceError::ReauthorizationRequired,
        })
    }
}

impl Grant {
    pub fn password(profile: &AccountConfig, secret: &Secret) -> Self {
        Self {
            binding: Binding::new(profile, None),
            material: Material::Password(secret.expose().into()),
        }
    }

    pub(super) fn into_tokens(self) -> Option<Tokens> {
        match self.material {
            Material::OAuth(tokens) => Some(tokens),
            _ => None,
        }
    }

    pub(crate) async fn persist(
        db: &Storage,
        store: Arc<dyn CredentialStore>,
        profile: &AccountConfig,
        provider: Option<OAuthProvider>,
        grant: Option<Self>,
        select: bool,
    ) -> Result<(), SchedulerError> {
        let target = Binding::new(profile, provider);
        if profile.imap_security != profile.imap.tls || profile.smtp_security != profile.smtp.tls {
            return Err(ServiceError::InvalidServer.into());
        }
        let (lock, change, store) = spawn_blocking(move || {
            let lock = vault::lock(&target.id)?;
            let change = if let Some(grant) = grant {
                if grant.binding != target
                    || matches!(&grant.material, Material::Password(s) if s.is_empty())
                {
                    return Err(OAuthError::Reauthorize);
                }
                Some(vault::replace(store.as_ref(), &target.id, &grant)?)
            } else {
                target.load(store.as_ref())?;
                None
            };
            Ok((lock, change, store))
        })
        .await
        .map_err(|_| ServiceError::WorkerUnavailable)??;
        // Keep the cross-process file lock (no mutex guard) through SQLite commit.
        let result = db.save_profile(profile, provider, select).await;
        if let Some(change) = change {
            let id = profile.id.clone();
            let commit = result.is_ok();
            spawn_blocking(move || {
                let _lock = lock;
                // Once both stores commit, a cleanup error must not leave the UI
                // using the old authenticated session. Removal sweeps both banks.
                let cleanup = change.finish(store.as_ref(), &id, commit);
                if !commit {
                    return cleanup;
                }
                if cleanup.is_err() {
                    log::warn!("旧凭据分块未能完全清理");
                }
                for service in [CredentialService::Imap, CredentialService::Smtp] {
                    if store.delete(&id, service).is_err() {
                        log::warn!("旧版授权码未能完全清理");
                    }
                }
                Ok::<_, OAuthError>(())
            })
            .await
            .map_err(|_| ServiceError::WorkerUnavailable)??;
        }
        result?;
        Ok(())
    }
}
