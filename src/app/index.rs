use super::App;
use crate::{
    azure::Metadata,
    model::{Vault, VaultCacheEntry},
};
use futures::future::{AbortHandle, AbortRegistration};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

const FRESH_FOR: Duration = Duration::from_secs(30 * 60);

fn fresh(entry: &VaultCacheEntry, now: Instant) -> bool {
    !entry.stale && now.saturating_duration_since(entry.refreshed_at) < FRESH_FOR
}

#[derive(Default)]
pub struct Coverage {
    pub fresh: usize,
    pub total: usize,
    pub failed: usize,
    pub stale: usize,
}

#[derive(Default)]
pub(super) struct IndexState {
    // Removing ownership also invalidates a URI that has never had a complete snapshot.
    pending: HashMap<String, AbortHandle>,
    failed: HashSet<String>,
}

pub struct Scan {
    pub id: u64,
    pub targets: Vec<(Vault, AbortRegistration)>,
}

impl App {
    pub fn stale_list(&self, vault: &Vault) -> bool {
        self.vault_secret_cache
            .get(&vault.1)
            .is_some_and(|entry| !fresh(entry, Instant::now()))
    }

    pub fn writable_list(&self, vault: &Vault) -> bool {
        self.vault_secret_cache
            .get(&vault.1)
            .is_some_and(|entry| fresh(entry, Instant::now()))
    }

    pub fn coverage(&self, now: Instant) -> Coverage {
        let mut coverage = Coverage {
            total: self.vaults.len(),
            ..Default::default()
        };
        for (_, uri) in &self.vaults {
            if let Some(entry) = self.vault_secret_cache.get(uri) {
                if fresh(entry, now) {
                    coverage.fresh += 1;
                } else {
                    coverage.stale += 1;
                }
            }
            if self.index_state.failed.contains(uri) {
                coverage.failed += 1;
            }
        }
        coverage
    }

    pub fn index_candidates(&self, now: Instant) -> Vec<Vault> {
        let loading = self.list.as_ref().and(self.current_vault.as_ref());
        let writing = self.pending_write.as_ref().map(|request| &request.vault);
        self.vaults
            .iter()
            .filter(|(_, uri)| {
                loading.is_none_or(|v| v.1 != *uri)
                    && writing.is_none_or(|v| v.1 != *uri)
                    && !self.index_state.pending.contains_key(uri)
                    && self
                        .vault_secret_cache
                        .get(uri)
                        .is_none_or(|entry| !fresh(entry, now))
            })
            .cloned()
            .collect()
    }

    pub fn begin_index(&mut self, now: Instant) -> Option<Scan> {
        if self.index.is_some() {
            return None;
        }
        if self.discovery.is_some() {
            if !self.index_queued {
                self.index_queued = true;
                self.index_status = "Index queued after discovery · Esc cancels".into();
            }
            return None;
        }
        self.index_queued = false;
        let candidates = self.index_candidates(now);
        if candidates.is_empty() {
            self.index_status = "No vaults available to index".into();
            return None;
        }
        let id = self.request_id();
        self.index = Some(id);
        self.index_status = format!("Indexing {} vaults · Esc cancels", candidates.len());
        let targets = candidates
            .into_iter()
            .map(|vault| {
                let (handle, registration) = AbortHandle::new_pair();
                self.index_state.pending.insert(vault.1.clone(), handle);
                (vault, registration)
            })
            .collect();
        Some(Scan { id, targets })
    }

    pub fn cancel_index(&mut self) {
        if let Some(task) = self.index_task.take() {
            task.abort();
        }
        if self.index.take().is_some() || self.index_queued {
            self.index_status = "Indexing cancelled".into();
        }
        self.index_queued = false;
        self.index_state.pending.clear();
    }

    fn show_index_progress(&mut self) {
        self.index_status = format!(
            "Indexing · {} remaining · Esc cancels",
            self.index_state.pending.len()
        );
    }

    pub(super) fn supersede_index(&mut self, uri: &str) {
        if let Some(handle) = self.index_state.pending.remove(uri) {
            handle.abort();
            self.show_index_progress();
        }
    }

    pub(super) fn note_list_result(&mut self, uri: &str, success: bool) {
        if success {
            self.index_state.failed.remove(uri);
        } else {
            self.index_state.failed.insert(uri.to_owned());
        }
    }

    pub(super) fn add_indexed(
        &mut self,
        id: u64,
        vault: Vault,
        result: Result<Vec<(String, Metadata)>, String>,
    ) {
        if self.index != Some(id)
            || self.index_state.pending.remove(&vault.1).is_none()
            || self
                .vault_secret_cache
                .get(&vault.1)
                .is_some_and(|entry| entry.generation > id)
            || self
                .pending_write
                .as_ref()
                .is_some_and(|write| write.vault.1 == vault.1)
        {
            return;
        }
        self.note_list_result(&vault.1, result.is_ok());
        let current = self.current_vault.as_ref().is_some_and(|v| v.1 == vault.1);
        match result {
            Ok(items) => {
                let metadata: HashMap<_, _> = items.into_iter().collect();
                let mut secrets: Vec<_> = metadata.keys().cloned().collect();
                secrets.sort_unstable();
                if current {
                    self.secrets.clone_from(&secrets);
                    self.list_incomplete = false;
                }
                self.vault_secret_cache.insert(
                    vault.1,
                    VaultCacheEntry {
                        metadata,
                        secrets,
                        generation: id,
                        refreshed_at: Instant::now(),
                        stale: false,
                    },
                );
            }
            Err(_) => {
                if let Some(entry) = self.vault_secret_cache.get_mut(&vault.1) {
                    entry.stale = true;
                    entry.generation = id;
                }
                if current {
                    self.list_incomplete = true;
                }
            }
        }
        self.show_index_progress();
        self.reconcile_rows();
    }

    pub(super) fn finish_index(&mut self, id: u64, result: Result<(), String>) {
        if self.index != Some(id) {
            return;
        }
        self.index = None;
        self.index_task = None;
        self.index_state.pending.clear();
        self.index_status = match result {
            Ok(()) => "Index scan finished".into(),
            Err(error) => error,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::AppEvent, service::Service};
    use serde_json::json;
    use tokio::sync::mpsc;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn vault(name: &str) -> Vault {
        (name.into(), format!("https://{name}.vault.azure.net/"))
    }

    fn apply(app: &mut App, event: AppEvent) {
        app.apply_event(event, |_| panic!("listing must not touch the clipboard"));
    }

    fn snapshot(app: &mut App, vault: &Vault, at: Instant) {
        app.vault_secret_cache.insert(
            vault.1.clone(),
            VaultCacheEntry {
                generation: 0,
                metadata: [("previous".into(), Metadata::default())].into(),
                secrets: vec!["previous".into()],
                refreshed_at: at,
                stale: false,
            },
        );
    }

    #[test]
    fn coverage_counts_complete_vaults_not_attempts() {
        let mut app = App::new();
        let [empty, missing, old] = ["empty", "missing", "old"].map(vault);
        app.vaults = vec![empty.clone(), missing.clone(), old.clone()];
        let now = Instant::now();
        snapshot(&mut app, &old, now - Duration::from_secs(1800));
        let id = app.begin_index(now).unwrap().id;
        apply(&mut app, AppEvent::Indexed(id, empty.clone(), Ok(vec![])));
        apply(
            &mut app,
            AppEvent::Indexed(id, missing.clone(), Err("denied".into())),
        );
        let c = app.coverage(now);
        assert_eq!((c.fresh, c.total, c.failed, c.stale), (1, 3, 1, 1));
        assert!(app.writable_list(&empty));
        assert!(!app.stale_list(&missing) && !app.writable_list(&missing));
        assert!(app.stale_list(&old) && !app.writable_list(&old));
        apply(
            &mut app,
            AppEvent::Indexed(id, old.clone(), Err("partial page".into())),
        );
        apply(&mut app, AppEvent::IndexDone(id, Ok(())));
        assert_eq!(app.vault_secret_cache[&old.1].secrets, ["previous"]);
        assert_eq!(app.coverage(now).failed, 2);
        assert_eq!(app.index_candidates(now), [missing.clone(), old.clone()]);
        let retry = app.begin_index(now).unwrap().id;
        apply(&mut app, AppEvent::Indexed(retry, missing, Ok(vec![])));
        app.cancel_index();
        apply(&mut app, AppEvent::Indexed(retry, old.clone(), Ok(vec![])));
        let c = app.coverage(now);
        assert_eq!((c.fresh, c.failed, c.stale), (2, 1, 1));
        assert_eq!(app.index_candidates(now), [old]);
    }

    #[test]
    fn newer_refresh_survives_index_and_write_races() {
        let mut app = App::new();
        let [refresh, write] = ["refresh", "write"].map(vault);
        app.vaults = vec![refresh.clone(), write.clone()];
        let now = Instant::now();
        let id = app.begin_index(now).unwrap().id;
        app.current_vault = Some(refresh.clone());
        let list = app.begin_list(refresh.clone());
        apply(
            &mut app,
            AppEvent::ListBatch(list.clone(), vec!["newer".into()]),
        );
        apply(&mut app, AppEvent::ListFinished(list, Ok(())));
        let change = app.begin_write(write.clone());
        assert!(app.index_candidates(now).is_empty());
        apply(
            &mut app,
            AppEvent::Written(change, "deleted".into(), Ok(())),
        );
        for target in [&refresh, &write] {
            apply(
                &mut app,
                AppEvent::Indexed(
                    id,
                    target.clone(),
                    Ok(vec![("older".into(), Metadata::default())]),
                ),
            );
        }
        apply(&mut app, AppEvent::IndexDone(id, Ok(())));
        assert_eq!(app.vault_secret_cache[&refresh.1].secrets, ["newer"]);
        assert!(!app.vault_secret_cache.contains_key(&write.1));
        assert_eq!(app.index_candidates(now), [write]);
    }

    #[test]
    fn preflight_failure_releases_work_and_late_results_do_not_consume_retry() {
        let mut app = App::new();
        let target = vault("retry");
        app.vaults.push(target.clone());
        let now = Instant::now();
        let first = app.begin_index(now).unwrap().id;
        assert!(app.begin_index(now).is_none());
        apply(
            &mut app,
            AppEvent::IndexDone(first, Err("login unavailable".into())),
        );
        assert!(app.index_status.contains("login unavailable"));
        assert_eq!(app.coverage(now).failed, 0);
        let retry = app.begin_index(now).unwrap().id;
        apply(
            &mut app,
            AppEvent::Indexed(first, target.clone(), Ok(vec![])),
        );
        apply(&mut app, AppEvent::IndexDone(first, Ok(())));
        assert_eq!(app.coverage(now).fresh, 0);
        apply(&mut app, AppEvent::Indexed(retry, target, Ok(vec![])));
        assert_eq!(app.coverage(now).fresh, 1);
    }

    #[test]
    fn cancelled_scan_does_not_strand_foreground_or_accept_late_failures() {
        let mut app = App::new();
        let target = vault("shared");
        app.vaults.push(target.clone());
        let now = Instant::now();
        let id = app.begin_index(now).unwrap().id;
        app.current_vault = Some(target.clone());
        let request = app.begin_list(target.clone());
        app.cancel_index();
        assert!(app.index_candidates(now).is_empty());
        apply(&mut app, AppEvent::ListFinished(request, Ok(())));
        apply(
            &mut app,
            AppEvent::Indexed(id, target.clone(), Err("late".into())),
        );
        assert!(app.writable_list(&target));
        assert_eq!(app.coverage(now).failed, 0);
        let request = app.begin_list(target.clone());
        apply(
            &mut app,
            AppEvent::ListFinished(request, Err("denied".into())),
        );
        assert!(app.stale_list(&target) && !app.writable_list(&target));
        assert_eq!(app.index_candidates(now), [target]);
        assert_eq!(app.coverage(now).failed, 1);
    }

    #[tokio::test]
    async fn index_lists_only_eligible_vaults_and_retries_only_failures() {
        let mut app = App::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service { tx };
        let mut servers = Vec::new();
        for name in [
            "fresh", "expired", "missing", "empty", "denied", "loading", "writing",
        ] {
            let server = MockServer::start().await;
            if name == "denied" {
                Mock::given(method("GET"))
                    .and(path("/secrets"))
                    .respond_with(ResponseTemplate::new(403))
                    .up_to_n_times(1)
                    .with_priority(1)
                    .mount(&server)
                    .await;
            }
            let body = if name == "empty" {
                json!({"value":[]})
            } else {
                json!({"value":[{"id":"https://fixture.vault.azure.net/secrets/db"}]})
            };
            Mock::given(method("GET"))
                .and(path("/secrets"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            app.vaults.push((name.into(), server.uri()));
            servers.push(server);
        }
        let now = Instant::now();
        let vaults = app.vaults.clone();
        snapshot(&mut app, &vaults[0], now);
        snapshot(&mut app, &vaults[1], now - Duration::from_secs(1800));
        app.current_vault = Some(vaults[5].clone());
        app.begin_list(vaults[5].clone());
        app.begin_write(vaults[6].clone());
        for (fresh, failed) in [(4, 1), (5, 0)] {
            service.start_index(&mut app);
            service.start_index(&mut app);
            while app.index.is_some() {
                let event = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                apply(&mut app, event);
            }
            let c = app.coverage(Instant::now());
            assert_eq!((c.fresh, c.failed, c.stale), (fresh, failed, 0));
        }
        for (server, expected) in servers.iter().zip([0, 1, 1, 1, 2, 0, 0]) {
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), expected);
            assert!(
                requests
                    .iter()
                    .all(|r| r.url.path() == "/secrets" && r.method == "GET")
            );
        }
        assert_eq!(app.vault_secret_cache[&vaults[1].1].secrets, ["db"]);
        assert!(app.vault_secret_cache[&vaults[3].1].secrets.is_empty());
    }
}
