use crate::azure;
use azure_core::{
    Error,
    credentials::{AccessToken, TokenCredential, TokenRequestOptions},
    error::ErrorKind,
};
use azure_identity::{AzureCliCredential, AzureCliCredentialOptions};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::timeout};

#[derive(Debug)]
pub struct Session {
    pub tenant: String,
    pub user: String,
    cli: Arc<AzureCliCredential>,
    changed: AtomicBool,
    vault_token: Mutex<Option<AccessToken>>,
}

impl Session {
    pub async fn connect() -> Result<Arc<Self>, String> {
        let (tenant, user) = azure::account().await?;
        Self::new(tenant, user)
    }

    #[cfg(test)]
    pub fn fixture(tenant: &str, user: &str) -> Arc<Self> {
        Self::new(tenant.into(), user.into()).unwrap()
    }

    fn new(tenant: String, user: String) -> Result<Arc<Self>, String> {
        let cli = AzureCliCredential::new(Some(AzureCliCredentialOptions {
            tenant_id: Some(tenant.clone()),
            ..Default::default()
        }))
        .map_err(|_| "Invalid Azure tenant. Check `az account show`.")?;
        Ok(Arc::new(Self {
            tenant,
            user,
            cli,
            changed: AtomicBool::new(false),
            vault_token: Mutex::new(None),
        }))
    }

    pub fn identity_changed(&self) -> bool {
        self.changed.load(Ordering::Acquire)
    }

    pub async fn verify(&self) -> Result<(), String> {
        let (tenant, user) = azure::account().await?;
        if self.tenant != tenant || self.user != user {
            self.changed.store(true, Ordering::Release);
        }
        if self.identity_changed() {
            return Err("Azure account changed. Rediscover vaults before continuing.".into());
        }
        Ok(())
    }

    async fn acquire(
        &self,
        scopes: &[&str],
        options: Option<TokenRequestOptions<'_>>,
    ) -> azure_core::Result<AccessToken> {
        let credential_error = || {
            Error::new(
                ErrorKind::Credential,
                "Check your Azure CLI account and rediscover vaults",
            )
        };
        self.verify().await.map_err(|_| credential_error())?;
        let token = timeout(Duration::from_secs(30), self.cli.get_token(scopes, options))
            .await
            .map_err(|_| credential_error())??;
        self.verify().await.map_err(|_| credential_error())?;
        Ok(token)
    }
}

#[async_trait::async_trait]
impl TokenCredential for Session {
    async fn get_token(
        &self,
        scopes: &[&str],
        options: Option<TokenRequestOptions<'_>>,
    ) -> azure_core::Result<AccessToken> {
        if self.identity_changed() {
            return Err(Error::new(
                ErrorKind::Credential,
                "Rediscover vaults before continuing",
            ));
        }
        match scopes {
            ["https://management.azure.com/.default"] => self.acquire(scopes, options).await,
            ["https://vault.azure.net/.default"] => {
                // Share one identity-bound token across a concurrent vault-name scan.
                let mut cached = self.vault_token.lock().await;
                if let Some(token) = cached.as_ref().filter(|t| {
                    t.expires_on > time::OffsetDateTime::now_utc() + time::Duration::minutes(2)
                }) {
                    return Ok(token.clone());
                }
                let token = self.acquire(scopes, options).await?;
                *cached = Some(token.clone());
                Ok(token)
            }
            _ => Err(Error::new(
                ErrorKind::Credential,
                "Unexpected scope for public Azure",
            )),
        }
    }
}
