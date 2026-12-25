use crate::azure;
use azure_core::{
    Error,
    credentials::{AccessToken, TokenCredential, TokenRequestOptions},
    error::ErrorKind,
};
use azure_identity::{AzureCliCredential, AzureCliCredentialOptions};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::timeout};

#[derive(Debug)]
pub struct Session {
    pub tenant: String,
    pub user: String,
    cli: Arc<AzureCliCredential>,
    vault_token: Mutex<Option<AccessToken>>,
}

impl Session {
    pub async fn connect() -> Result<Arc<Self>, String> {
        let (tenant, user) = azure::account().await?;
        let cli = AzureCliCredential::new(Some(AzureCliCredentialOptions {
            tenant_id: Some(tenant.clone()),
            ..Default::default()
        }))
        .map_err(|_| "Invalid Azure tenant. Check `az account show`.")?;
        Ok(Arc::new(Self {
            tenant,
            user,
            cli,
            vault_token: Mutex::new(None),
        }))
    }

    pub async fn verify(&self) -> Result<(), String> {
        let (tenant, user) = azure::account().await?;
        if self.tenant == tenant && self.user == user {
            Ok(())
        } else {
            Err("Azure account changed. Rediscover vaults before continuing.".into())
        }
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
