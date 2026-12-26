use crate::session::Session;
use crate::{
    app::{App, Write},
    azure, history,
    model::{AppEvent, Request, Vault},
};
use azure_core::http::{ClientOptions, RetryOptions};
use azure_security_keyvault_secrets::{SecretClient, SecretClientOptions};
use futures::{
    StreamExt,
    future::{AbortRegistration, Abortable},
    stream,
};
use std::{sync::Arc, time::Instant};
use tokio::sync::mpsc::UnboundedSender;

#[derive(Clone)]
pub struct Service {
    pub tx: UnboundedSender<AppEvent>,
}

struct Operation {
    tx: UnboundedSender<AppEvent>,
    session: Option<Arc<Session>>,
    session_id: u64,
}

impl Operation {
    fn identity_changed(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.identity_changed())
    }

    fn send(&self, event: AppEvent) {
        if self.identity_changed() {
            let _ = self.tx.send(AppEvent::IdentityChanged(self.session_id));
        }
        // Even after an identity change the reducer must settle a dispatched write.
        let _ = self.tx.send(event);
    }

    async fn verify(&self) -> Result<(), String> {
        match &self.session {
            Some(session) => session.verify().await,
            #[cfg(test)]
            None => Ok(()), // Only the loopback transport accepts a missing session.
            #[cfg(not(test))]
            None => Err("Rediscover vaults to initialize Azure credentials".into()),
        }
    }

    fn client(&self, vault: &Vault, mutation: bool) -> Result<SecretClient, String> {
        if self.identity_changed() {
            return Err("Azure account changed. Rediscover vaults before continuing.".into());
        }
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
            self.session
                .clone()
                .ok_or("Rediscover vaults to initialize Azure credentials")?,
            options,
        )
        .map_err(|e| history::describe(&e))
    }
}

async fn run_index<F: Future<Output = ()>>(
    targets: Vec<(Vault, AbortRegistration)>,
    limit: usize,
    list: impl Fn(Vault) -> F,
) {
    stream::iter(targets)
        .for_each_concurrent(limit, |(vault, registration)| {
            let request = Abortable::new(list(vault), registration);
            async move {
                let _ = request.await;
            }
        })
        .await;
}

impl Service {
    fn operation(&self, app: &App) -> Operation {
        Operation {
            tx: self.tx.clone(),
            session: app.session.clone(),
            session_id: app.session_id,
        }
    }

    pub fn discover(&self, app: &mut App) {
        let id = app.begin_discovery();
        let mut operation = self.operation(app);
        let limit = app.config.discovery.max_concurrency;
        app.discovery_task = Some(
            tokio::spawn(async move {
                let account = Session::connect().await;
                operation.send(AppEvent::Account(id, account.clone()));
                let session = match account {
                    Ok(session) => session,
                    Err(error) => {
                        operation.send(AppEvent::Discovery(id, Err(error)));
                        return;
                    }
                };
                operation.session = Some(session.clone());
                let result = azure::discover(
                    session.as_ref(),
                    limit,
                    |facts| operation.send(AppEvent::Progress(id, facts)),
                    |sub, label| operation.send(AppEvent::EmptySubscription(id, sub, label)),
                )
                .await;
                operation.send(AppEvent::Discovery(id, result));
            })
            .abort_handle(),
        );
    }

    pub fn start_index(&self, app: &mut App) {
        let Some(scan) = app.begin_index(Instant::now()) else {
            return;
        };
        let operation = self.operation(app);
        let limit = app.config.discovery.max_concurrency;
        app.index_task = Some(
            tokio::spawn(async move {
                let verified = operation.verify().await;
                if verified.is_ok() {
                    let id = scan.id;
                    let op = &operation;
                    run_index(scan.targets, limit, |vault| async move {
                        if op.identity_changed() {
                            return;
                        }
                        let result = match op.client(&vault, false) {
                            Ok(client) => azure::collect(client).await,
                            Err(e) => Err(e),
                        };
                        op.send(AppEvent::Indexed(id, vault, result));
                    })
                    .await;
                }
                operation.send(AppEvent::IndexDone(scan.id, verified));
            })
            .abort_handle(),
        );
    }

    pub fn list(&self, app: &mut App, vault: Vault) {
        let request = app.begin_list(vault);
        let operation = self.operation(app);
        let client = operation.client(&request.vault, false);
        app.list_task = Some(
            tokio::spawn(async move {
                let result = match client {
                    Ok(client) => azure::list_secrets(client, &operation.tx, &request)
                        .await
                        .map_err(|e| format!("Failed to list secrets: {e}")),
                    Err(e) => Err(e),
                };
                operation.send(AppEvent::ListFinished(request, result));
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
        let operation = self.operation(app);
        app.action_task = Some(
            tokio::spawn(async move {
                let result = async {
                    operation.verify().await?;
                    let client = operation.client(&request.vault, false)?;
                    history::read(&client, &name, version.as_deref()).await
                }
                .await;
                let event = if edit {
                    AppEvent::Edited(request, name, result)
                } else {
                    AppEvent::Copied(request, name, result.map(|(value, _)| value))
                };
                operation.send(event);
            })
            .abort_handle(),
        );
    }

    pub fn history(&self, app: &mut App, vault: Vault, name: Option<String>) {
        let request = app.begin_action(vault);
        app.message = Some("Loading metadata…".into());
        app.action_task = Some(self.load_history(app, request, name));
    }

    // Refresh belongs to the table, not to the row used to initiate the write.
    pub fn refresh_history(&self, app: &mut App, vault: Vault) {
        let id = app.request_id();
        let task = self.load_history(app, Request { id, vault }, app.view().secret.clone());
        app.history_refresh = Some((id, task));
    }

    fn load_history(
        &self,
        app: &App,
        request: Request,
        name: Option<String>,
    ) -> tokio::task::AbortHandle {
        let operation = self.operation(app);
        let client = operation.client(&request.vault, false);
        tokio::spawn(async move {
            let event = if let Some(name) = name {
                let versions = async { history::versions(&client?, &name).await }.await;
                AppEvent::Versions(request, name, versions)
            } else {
                let names = async { history::deleted(&client?).await }.await;
                AppEvent::Deleted(request, names)
            };
            operation.send(event);
        })
        .abort_handle()
    }

    pub fn write(&self, app: &mut App, write: Write) {
        if !app.may_write_target(&write) {
            return;
        }
        let (vault, name) = write.target();
        let name = name.to_owned();
        let request = app.begin_write(vault.clone());
        app.message = Some(format!("{} '{name}' in {}…", write.label(), vault.0));
        let operation = self.operation(app);
        tokio::spawn(async move {
            let result = tokio::time::timeout(std::time::Duration::from_secs(90), async {
                operation.verify().await?;
                let client = operation.client(&request.vault, true)?;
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
            operation.send(AppEvent::Written(request, name, result));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, future::pending};

    #[test]
    fn index_queued_once_during_discovery_and_dropped_on_failure() {
        let mut app = App::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let service = Service { tx };
        let id = app.begin_discovery();
        app.vaults
            .push(("current".into(), "https://current.vault.azure.net/".into()));
        service.start_index(&mut app);
        service.start_index(&mut app);
        assert!(app.index_queued && app.index_task.is_none());
        app.cancel_index();
        assert!(!app.index_queued);
        service.start_index(&mut app);
        app.apply_event(AppEvent::Discovery(id, Err("denied".into())), |_| {
            panic!("unexpected copy")
        });
        assert!(!app.index_queued && app.index_task.is_none());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn index_bounds_requests_and_skips_superseded_work() {
        let mut app = App::new();
        for name in ["first", "second", "third", "fourth", "fifth"] {
            app.vaults
                .push((name.into(), format!("https://{name}.vault.azure.net/")));
        }
        let scan = app.begin_index(Instant::now()).unwrap();
        let started = RefCell::new(Vec::new());
        let started = &started;
        let work = run_index(scan.targets, 2, |vault| async move {
            started.borrow_mut().push(vault.0);
            pending::<()>().await;
        });
        tokio::pin!(work);
        assert!(futures::poll!(&mut work).is_pending());
        assert_eq!(*started.borrow(), ["first", "second"]);
        app.invalidate_list(&app.vaults[2].clone());
        app.invalidate_list(&app.vaults[1].clone());
        assert!(futures::poll!(&mut work).is_pending());
        assert_eq!(*started.borrow(), ["first", "second", "fourth"]);
    }
}
