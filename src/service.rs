use crate::session::Session;
use crate::{
    app::{App, Write},
    azure, history,
    model::{AppEvent, Scope, Vault},
};
use azure_core::http::{ClientOptions, RetryOptions};
use azure_security_keyvault_secrets::{SecretClient, SecretClientOptions};
use futures::{StreamExt, stream};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;

#[derive(Clone)]
pub struct Service {
    pub tx: UnboundedSender<AppEvent>,
}

impl Service {
    fn client(
        session: Option<Arc<Session>>,
        vault: &Vault,
        mutation: bool,
    ) -> Result<SecretClient, String> {
        #[cfg(test)]
        if vault.1.starts_with("http://127.0.0.1:") {
            return SecretClient::new(
                history::fixture::VAULT,
                Arc::new(history::fixture::FixtureCredential),
                Some(history::fixture::options(&vault.1)),
            )
            .map_err(|e| history::describe(&e));
        }
        let options = mutation.then(|| SecretClientOptions {
            client_options: ClientOptions {
                retry: RetryOptions::none(),
                ..Default::default()
            },
            ..Default::default()
        });
        SecretClient::new(
            &vault.1,
            session.ok_or("Rediscover vaults to initialize Azure credentials")?,
            options,
        )
        .map_err(|e| history::describe(&e))
    }

    pub fn discover(&self, app: &mut App) {
        let id = app.begin_discovery();
        let service = self.clone();
        let limit = app.config.discovery.max_concurrency;
        app.discovery_task = Some(
            tokio::spawn(async move {
                let account = Session::connect().await;
                let _ = service.tx.send(AppEvent::Account(id, account.clone()));
                let session = match account {
                    Ok(session) => session,
                    Err(error) => {
                        let _ = service.tx.send(AppEvent::Discovery(id, Err(error)));
                        return;
                    }
                };
                let result = azure::discover(session.as_ref(), limit, |vaults, subscription| {
                    let _ = service
                        .tx
                        .send(AppEvent::Progress(id, vaults, subscription));
                })
                .await;
                let _ = service.tx.send(AppEvent::Discovery(id, result));
            })
            .abort_handle(),
        );
    }

    pub fn search(&self, app: &mut App, query: String) {
        if !app.ready_for_index() {
            app.pending_search = Some(query);
            app.message =
                Some("Global search queued until discovery finishes · Esc cancels".into());
            return;
        }
        app.open_scope(Scope::Global, query);
        let id = app.begin_index();
        let service = self.clone();
        let limit = app.config.discovery.max_concurrency;
        let vaults = app.vaults.clone();
        let session = app.session.clone();
        app.index_task = Some(
            tokio::spawn(async move {
                stream::iter(vaults)
                    .for_each_concurrent(limit, |vault| {
                        let service = &service;
                        let session = session.clone();
                        async move {
                            let result = match Self::client(session, &vault, false) {
                                Ok(client) => azure::collect(client).await,
                                Err(e) => Err(e),
                            };
                            let _ = service.tx.send(AppEvent::Indexed(id, vault, result));
                        }
                    })
                    .await;
                let _ = service.tx.send(AppEvent::IndexDone(id));
            })
            .abort_handle(),
        );
    }

    pub fn list(&self, app: &mut App, vault: Vault) {
        let request = app.begin_list(vault);
        let service = self.clone();
        let client = Self::client(app.session.clone(), &request.vault, false);
        app.list_task = Some(
            tokio::spawn(async move {
                let result = match client {
                    Ok(client) => azure::list_secrets(client, &service.tx, &request)
                        .await
                        .map_err(|e| format!("Failed to list secrets: {e}")),
                    Err(e) => Err(e),
                };
                let _ = service.tx.send(AppEvent::ListFinished(request, result));
            })
            .abort_handle(),
        );
    }

    pub fn read(
        &self,
        app: &mut App,
        vault: Vault,
        name: String,
        edit: bool,
        version: Option<String>,
    ) {
        let request = if edit {
            app.begin_action(vault)
        } else {
            app.begin_copy(vault)
        };
        app.message = Some("Fetching secret…".into());
        let service = self.clone();
        let session = app.session.clone();
        tokio::spawn(async move {
            let result = async {
                if let Some(identity) = &session {
                    identity.verify().await?;
                }
                let client = Self::client(session, &request.vault, false)?;
                history::read(&client, &name, version.as_deref()).await
            }
            .await;
            let event = if edit {
                AppEvent::Edited(request, name, result)
            } else {
                AppEvent::Copied(request, name, result.map(|(value, _)| value))
            };
            let _ = service.tx.send(event);
        });
    }

    pub fn history(&self, app: &mut App, vault: Vault, name: Option<String>) {
        let request = app.begin_action(vault);
        app.message = Some("Loading metadata…".into());
        let service = self.clone();
        let client = Self::client(app.session.clone(), &request.vault, false);
        tokio::spawn(async move {
            let event = if let Some(name) = name {
                let versions = async { history::versions(&client?, &name).await }.await;
                AppEvent::Versions(request, name, versions)
            } else {
                let names = async { history::deleted(&client?).await }.await;
                AppEvent::Deleted(request, names)
            };
            let _ = service.tx.send(event);
        });
    }

    pub fn write(&self, app: &mut App, write: Write) {
        if !app.may_write() {
            return;
        }
        let (vault, name) = write.target();
        let name = name.to_owned();
        let request = app.begin_write(vault.clone());
        app.message = Some(format!("{} '{name}' in {}…", write.label(), vault.0));
        let service = self.clone();
        let session = app.session.clone();
        tokio::spawn(async move {
            let result = tokio::time::timeout(std::time::Duration::from_secs(90), async {
                if let Some(identity) = &session {
                    identity.verify().await?;
                }
                let client = Self::client(session, &request.vault, true)?;
                match write {
                    Write::Set {
                        mut value,
                        expected,
                        ..
                    } => {
                        history::save(
                            &client,
                            &name,
                            std::mem::take(&mut *value),
                            expected.as_deref(),
                        )
                        .await
                    }
                    Write::Delete { .. } => history::delete(&client, &name).await,
                    Write::Restore {
                        version, expected, ..
                    } => history::restore(&client, &name, &version, &expected).await,
                    Write::Recover { .. } => history::recover(&client, &name).await,
                }
            })
            .await
            .unwrap_or_else(|_| {
                Err("Write timed out; outcome unknown. Refresh before retrying.".into())
            });
            let _ = service.tx.send(AppEvent::Written(request, name, result));
        });
    }
}
