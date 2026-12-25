use crate::{azure::Metadata, catalog, config::Config, model::Scope, preferences::Preferences};
use crossterm::event::KeyModifiers;
use std::cmp::Reverse;
use std::collections::HashMap;
use tokio::task::AbortHandle;

mod mutations;
mod picker;
pub use mutations::{Write, handle_modal_key};
use std::time::{Duration, Instant};

use crate::model::{
    AddInputMode, AppEvent, AppScreen, Modal, Picker, PickerEntry, Request, Vault, VaultCacheEntry,
};
use crossterm::event::KeyCode;
use fuzzy_matcher::FuzzyMatcher;
use fuzzy_matcher::skim::SkimMatcherV2;
use ratatui::widgets::ListState;
use throbber_widgets_tui::ThrobberState;

pub struct App {
    pub config: Config,
    pub prefs: Preferences,
    pub account: String,
    pub session: Option<std::sync::Arc<crate::session::Session>>,
    pub subscriptions: HashMap<String, String>,
    pub countdown: Option<u64>,
    pub index_status: String,
    pub vault_focus: bool,
    pub discovery_task: Option<AbortHandle>,
    pub index_task: Option<AbortHandle>,
    pub list_task: Option<AbortHandle>,
    pub pending_search: Option<String>,
    pub requested_vault: Option<String>,
    pub clear_clipboard: bool,
    pub write_notice: Option<String>,
    copy_request: Option<u64>,
    index: Option<u64>,
    indexed: usize,
    failed: usize,
    pending_write: Option<Request>,
    pub screen: AppScreen,
    pub current_vault: Option<(String, String)>, // (name, uri)
    pub secrets: Vec<String>,
    pub displayed_secrets: Vec<String>,
    pub list_state: ListState,
    pub message: Option<String>,
    pub modal: Option<Modal>,
    pub search_mode: bool,
    pub search_query: String,
    pub throbber_state: ThrobberState,
    pub vaults: Vec<(String, String)>,

    pub displayed_vaults: Vec<(String, String)>,
    pub vault_list_state: ListState,
    pub vault_search_mode: bool,
    pub vault_search_query: String,
    next_request: u64,
    discovery: Option<u64>,
    finished_initial_discovery: bool,
    discovery_message: String,
    list: Option<ListLoad>,
    list_incomplete: bool,
    action: Option<Request>,
    vault_secret_cache: HashMap<String, VaultCacheEntry>,
}

struct ListLoad {
    metadata: HashMap<String, Metadata>,
    id: u64,
    replacement: Option<Vec<String>>,
}

impl App {
    pub fn new() -> Self {
        Self {
            config: Config::default(),
            prefs: Preferences::default(),
            account: String::new(),
            session: None,
            subscriptions: HashMap::new(),
            countdown: None,
            index_status: String::new(),
            vault_focus: false,
            discovery_task: None,
            index_task: None,
            list_task: None,
            pending_search: None,
            requested_vault: None,
            clear_clipboard: false,
            write_notice: None,
            copy_request: None,
            index: None,
            indexed: 0,
            failed: 0,
            pending_write: None,
            screen: AppScreen::VaultSelection,
            current_vault: None,
            secrets: Vec::new(),
            displayed_secrets: Vec::new(),
            list_state: ListState::default(),
            message: None,
            modal: None,
            search_mode: false,
            search_query: String::new(),
            throbber_state: ThrobberState::default(),
            vaults: Vec::new(),

            displayed_vaults: Vec::new(),
            vault_list_state: ListState::default(),
            vault_search_mode: false,
            vault_search_query: String::new(),
            next_request: 0,
            discovery: None,
            finished_initial_discovery: false,
            discovery_message: String::new(),
            list: None,
            list_incomplete: false,
            action: None,
            vault_secret_cache: HashMap::new(),
        }
    }

    pub fn selected_name(&self) -> Option<String> {
        self.list_state
            .selected()
            .and_then(|index| self.displayed_secrets.get(index))
            .cloned()
    }

    fn request_id(&mut self) -> u64 {
        self.next_request += 1;
        self.next_request
    }

    pub fn begin_discovery(&mut self) -> u64 {
        self.cancel_background();
        self.action = None;
        self.session = None;
        self.subscriptions.clear();
        self.vaults.clear();
        apply_vault_search(self);
        let id = self.request_id();
        self.discovery = Some(id);
        self.discovery_message = "Discovering vaults...".into();
        self.message = Some(self.discovery_message.clone());
        id
    }

    pub(crate) fn show_startup_art(&self) -> bool {
        !self.finished_initial_discovery && self.discovery.is_some() && self.vaults.is_empty()
    }

    fn clear_vault(&mut self) {
        self.vault_focus = false;
        if let Some(task) = self.list_task.take() {
            task.abort();
        }
        self.current_vault = None;
        self.list = None;
        self.list_incomplete = false;
        self.action = None;
        self.modal = None;
        self.secrets.clear();
        self.search_query.clear();
        self.search_mode = false;
        apply_search(self);
    }

    pub fn leave_vault(&mut self) {
        self.clear_vault();
        self.screen = AppScreen::VaultSelection;
        self.message = Some(self.discovery_message.clone());
    }

    // Returns whether the vault needs a load or background refresh.
    pub fn enter_vault(&mut self, vault: Vault) -> bool {
        self.clear_vault();
        self.screen = AppScreen::Secrets;
        let refresh = if let Some(entry) = self.vault_secret_cache.get(&vault.1) {
            self.secrets.clone_from(&entry.secrets);
            let expired = entry.refreshed_at.elapsed() >= Duration::from_secs(30 * 60);
            self.list_incomplete = expired || entry.stale;
            self.message = Some(format!("Using cached names from '{}'", vault.0));
            self.list_incomplete
        } else {
            self.message = Some("Loading secrets...".into());
            true
        };
        self.current_vault = Some(vault);
        apply_search(self);
        refresh
    }

    pub fn has_complete_list(&self) -> bool {
        self.current_vault
            .as_ref()
            .is_some_and(|vault| self.vault_secret_cache.contains_key(&vault.1))
    }

    pub fn list_label(&self) -> &'static str {
        match (
            self.list.is_some(),
            self.has_complete_list(),
            self.list_incomplete,
        ) {
            (true, false, _) => "Secrets — loading (not actionable)",
            (true, true, true) => "Secrets — refreshing stale names",
            (true, true, false) => "Secrets — refreshing",
            (false, true, true) => "Secrets — stale (r to retry)",
            (false, false, true) => "Secrets — incomplete (r to retry)",
            _ => "Secrets",
        }
    }

    pub fn loading(&self) -> bool {
        self.action.is_some()
            || self.writing()
            || self.index.is_some()
            || match self.screen {
                AppScreen::VaultSelection => self.discovery.is_some(),
                AppScreen::Secrets => self.list.is_some(),
            }
    }

    pub fn begin_list(&mut self, vault: Vault) -> Request {
        if let Some(task) = self.list_task.take() {
            task.abort();
        }
        let id = self.request_id();
        let replacement = if self.has_complete_list() {
            Some(Vec::new())
        } else {
            self.secrets.clear();
            apply_search(self);
            None
        };
        self.list = Some(ListLoad {
            id,
            replacement,
            metadata: HashMap::new(),
        });
        Request { id, vault }
    }

    pub fn invalidate_list(&mut self, vault: &Vault) {
        if self.current_vault.as_ref() == Some(vault) {
            if let Some(task) = self.list_task.take() {
                task.abort();
            }
            self.list = None;
            self.list_incomplete = true;
        }
        let generation = self.request_id();
        if let Some(entry) = self.vault_secret_cache.get_mut(&vault.1) {
            entry.stale = true;
            entry.generation = generation;
        }
    }

    pub fn metadata(&self, name: &str) -> Option<&Metadata> {
        let uri = &self.current_vault.as_ref()?.1;
        self.vault_secret_cache
            .get(uri)
            .and_then(|entry| entry.metadata.get(name))
            .or_else(|| self.list.as_ref()?.metadata.get(name))
    }

    pub fn health(&self) -> String {
        catalog::health(self.secrets.iter().filter_map(|name| self.metadata(name)))
    }

    pub fn ready_for_index(&self) -> bool {
        self.discovery.is_none()
    }
    pub fn cancel_background(&mut self) {
        for task in [self.index_task.take(), self.discovery_task.take()]
            .into_iter()
            .flatten()
        {
            task.abort();
        }
        if self.discovery.take().is_some() {
            self.discovery_message = "Discovery cancelled (v to retry)".into();
            self.message = Some(self.discovery_message.clone());
        }
        if self.index.take().is_some() {
            self.message = Some("Indexing cancelled".into());
        }
        self.index_status.clear();
        self.pending_search = None;
        self.requested_vault = None;
    }

    pub fn begin_copy(&mut self, vault: Vault) -> Request {
        let request = self.begin_action(vault);
        self.copy_request = Some(request.id);
        request
    }
    pub fn request_clear(&mut self) {
        if self
            .action
            .as_ref()
            .is_some_and(|a| Some(a.id) == self.copy_request)
        {
            self.action = None;
        }
        self.clear_clipboard = true;
    }

    pub fn begin_action(&mut self, vault: Vault) -> Request {
        let request = Request {
            id: self.request_id(),
            vault,
        };
        self.action = Some(request.clone());
        request
    }

    pub fn open_modal(&mut self, modal: Modal) {
        self.action = None;
        self.modal = Some(modal);
    }

    pub fn filter_editing(&self) -> bool {
        if self.vault_focus || self.screen == AppScreen::VaultSelection {
            self.vault_search_mode
        } else {
            self.search_mode
        }
    }

    fn is_current(&self, request: &Request) -> bool {
        self.current_vault.as_ref() == Some(&request.vault)
    }

    fn owns_action(&self, request: &Request) -> bool {
        self.action.as_ref() == Some(request)
    }

    fn owns_list(&self, request: &Request) -> bool {
        self.is_current(request) && self.list.as_ref().is_some_and(|list| list.id == request.id)
    }

    pub fn apply_event(
        &mut self,
        event: AppEvent,
        clipboard: impl FnOnce(String) -> Result<(), String>,
    ) -> EventEffect {
        match event {
            AppEvent::Account(id, result) if self.discovery == Some(id) => match result {
                Ok(session) => {
                    let tenant = &session.tenant;
                    let user = &session.user;
                    let label = format!("{user} · {tenant}");
                    if label != self.account {
                        self.vault_secret_cache.clear();
                        self.prefs =
                            Preferences::load(tenant, user, self.config.security.persist_history)
                                .unwrap_or_else(|error| {
                                    self.message = Some(error);
                                    Preferences::default()
                                });
                    }
                    self.account = label;
                    self.session = Some(session);
                }
                Err(error) => {
                    self.account.clear();
                    self.prefs = Preferences::default();
                    self.vault_secret_cache.clear();
                    self.message = Some(error);
                }
            },
            AppEvent::Progress(id, vaults, subscription) if self.discovery == Some(id) => {
                for vault in vaults {
                    if self
                        .subscriptions
                        .insert(vault.1.clone(), subscription.clone())
                        .is_none()
                    {
                        self.vaults.push(vault);
                    }
                }
                self.vaults.sort_unstable();
                apply_vault_search(self);
                self.reindex_picker();
                if self.screen == AppScreen::VaultSelection {
                    self.message =
                        Some(format!("{} vaults so far · Esc to stop", self.vaults.len()));
                }
            }
            AppEvent::Indexed(id, vault, result) if self.index == Some(id) => {
                self.add_indexed(id, vault, result);
            }
            AppEvent::IndexDone(id) if self.index == Some(id) => {
                self.index = None;
                self.index_task = None;
                self.message = Some(format!(
                    "Search complete: {} vaults indexed, {} failed",
                    self.indexed, self.failed
                ));
                self.index_status.clear();
                self.reindex_picker();
            }
            AppEvent::Metadata(request, items) if self.owns_list(&request) => {
                self.list.as_mut().unwrap().metadata.extend(items);
            }
            AppEvent::Versions(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                match result {
                    Ok(versions) if !versions.is_empty() => self.open_modal(Modal::History {
                        vault: request.vault,
                        name,
                        versions,
                        state: ListState::default().with_selected(Some(0)),
                    }),
                    Ok(_) => self.message = Some("No versions found".into()),
                    Err(error) => self.message = Some(error),
                }
            }
            AppEvent::Deleted(request, result) if self.owns_action(&request) => {
                self.action = None;
                match result {
                    Ok(names) if !names.is_empty() => self.open_modal(Modal::Deleted {
                        vault: request.vault,
                        names,
                        state: ListState::default().with_selected(Some(0)),
                    }),
                    Ok(_) => self.message = Some("No deleted secrets".into()),
                    Err(error) => self.message = Some(error),
                }
            }
            AppEvent::Discovery(id, result) if self.discovery == Some(id) => {
                self.discovery = None;
                self.finished_initial_discovery = true;
                self.discovery_task = None;
                if result.is_err() {
                    self.pending_search = None;
                    self.requested_vault = None;
                }
                self.discovery_message = match result {
                    Ok(discovery) => {
                        self.vaults = discovery.vaults;
                        apply_vault_search(self);
                        self.reindex_picker();
                        if discovery.failed_subscriptions > 0 {
                            format!(
                                "{} vault(s); {} subscription(s) failed (v to retry)",
                                self.vaults.len(),
                                discovery.failed_subscriptions
                            )
                        } else if self.vaults.is_empty() {
                            "No vaults found (v to retry)".into()
                        } else {
                            format!("Discovered {} vault(s)", self.vaults.len())
                        }
                    }
                    Err(error) => error,
                };
                if self.screen == AppScreen::VaultSelection {
                    self.message = Some(self.discovery_message.clone());
                }
            }
            AppEvent::ListBatch(request, names) if self.owns_list(&request) => {
                if let Some(replacement) = self.list.as_mut().unwrap().replacement.as_mut() {
                    replacement.extend(names);
                } else {
                    self.secrets.extend(names);
                    self.secrets.sort_unstable();
                    apply_search(self);
                }
            }
            AppEvent::ListFinished(request, result) if self.owns_list(&request) => {
                let list = self.list.take().unwrap();
                match result {
                    Ok(()) => {
                        if let Some(mut names) = list.replacement {
                            names.sort_unstable();
                            self.secrets = names;
                        }
                        self.vault_secret_cache.insert(
                            request.vault.1,
                            VaultCacheEntry {
                                metadata: list.metadata,
                                generation: request.id,
                                secrets: self.secrets.clone(),
                                refreshed_at: Instant::now(),
                                stale: false,
                            },
                        );
                        self.list_incomplete = false;
                        apply_search(self);
                        self.reindex_picker();
                        self.message = Some(format!(
                            "Loaded {} secrets from {}",
                            self.secrets.len(),
                            request.vault.0
                        ));
                    }
                    Err(error) => {
                        self.invalidate_list(&request.vault);
                        self.message = Some(error);
                    }
                }
            }
            AppEvent::Copied(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                self.message = Some(match result {
                    Ok(value) => match clipboard(value) {
                        Ok(()) => match self.prefs.record(&request.vault.1, &name) {
                            Ok(()) => format!("Copied '{name}' from {}", request.vault.0),
                            Err(_) => format!("Copied '{name}' · Could not update recents"),
                        },
                        Err(error) => error,
                    },
                    Err(error) => error,
                });
            }
            AppEvent::Edited(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                match result {
                    Ok((value, version)) => self.open_modal(Modal::Edit {
                        vault: request.vault,
                        name,
                        value: value.into(),
                        version,
                        reveal: false,
                    }),
                    Err(error) => self.message = Some(error),
                }
            }
            AppEvent::Written(request, name, result)
                if self.pending_write.as_ref() == Some(&request) =>
            {
                self.pending_write = None;
                self.invalidate_list(&request.vault);
                let success = result.is_ok();
                let outcome = result.err().unwrap_or_else(|| "Change accepted".into());
                self.write_notice = Some(format!("{} / {name}: {outcome}", request.vault.0));
                if success && self.is_current(&request) {
                    return EventEffect::Reload(request.vault);
                }
            }
            AppEvent::Copied(_, _, Ok(mut value)) | AppEvent::Edited(_, _, Ok((mut value, _))) => {
                zeroize::Zeroize::zeroize(&mut value);
                return EventEffect::Ignored;
            }
            _ => return EventEffect::Ignored,
        }
        EventEffect::Changed
    }
}

pub enum EventEffect {
    Ignored,
    Changed,
    Reload(Vault),
}

pub fn move_selection(state: &mut ListState, len: usize, down: bool) {
    if len == 0 {
        return;
    }
    let next = match state.selected() {
        Some(index) if down => (index + 1).min(len - 1),
        Some(index) => index.saturating_sub(1),
        None => 0,
    };
    state.select(Some(next));
}

/// Apply fuzzy search to produce displayed_secrets
pub fn apply_search(app: &mut App) {
    let previous = app
        .list_state
        .selected()
        .and_then(|index| app.displayed_secrets.get(index));
    let shown = if app.search_query.is_empty() {
        app.secrets.clone()
    } else {
        let query = catalog::Query::new(&app.search_query);
        let (vault, env, subscription) = app
            .current_vault
            .as_ref()
            .map(|v| app.context(v))
            .unwrap_or_default();
        let mut results: Vec<(i64, &String)> = app
            .secrets
            .iter()
            .filter_map(|s| {
                query
                    .score(s, vault, env, subscription, app.metadata(s))
                    .map(|score| (score, s))
            })
            .collect();
        results.sort_by_key(|result| Reverse(result.0));
        results.into_iter().map(|(_, s)| s.clone()).collect()
    };
    let selected = previous
        .and_then(|name| shown.iter().position(|row| row == name))
        .or_else(|| (!shown.is_empty()).then_some(0));
    app.displayed_secrets = shown;
    app.list_state.select(selected);
}

pub fn apply_vault_search(app: &mut App) {
    let previous = app
        .vault_list_state
        .selected()
        .and_then(|index| app.displayed_vaults.get(index));
    let shown = if app.vault_search_query.is_empty() {
        app.vaults.clone()
    } else {
        let matcher = SkimMatcherV2::default();
        // We match against the vault name (0th element of tuple)
        let mut results: Vec<(i64, &(String, String))> = app
            .vaults
            .iter()
            .filter_map(|v| {
                matcher
                    .fuzzy_match(&v.0, &app.vault_search_query)
                    .map(|score| (score, v))
            })
            .collect();
        results.sort_by_key(|result| Reverse(result.0));
        results.into_iter().map(|(_, v)| v.clone()).collect()
    };
    let selected = previous
        .and_then(|vault| shown.iter().position(|row| row == vault))
        .or_else(|| (!shown.is_empty()).then_some(0));
    app.displayed_vaults = shown;
    app.vault_list_state.select(selected);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_apply_search_filtering() {
        let mut app = App::new();
        app.secrets = vec![
            "production-db-password".to_string(),
            "staging-db-password".to_string(),
            "api-key-google".to_string(),
            "api-key-aws".to_string(),
        ];

        // 1. Search for "db"
        app.search_query = "db".to_string();
        apply_search(&mut app);
        // Should contain both db passwords, but not keys
        assert_eq!(app.displayed_secrets.len(), 2);
        assert!(
            app.displayed_secrets
                .contains(&"production-db-password".to_string())
        );
        assert!(
            app.displayed_secrets
                .contains(&"staging-db-password".to_string())
        );

        // 2. Search for "google"
        app.search_query = "google".to_string();
        apply_search(&mut app);
        assert_eq!(app.displayed_secrets.len(), 1);
        assert_eq!(app.displayed_secrets[0], "api-key-google");

        // 3. Search for non-existent
        app.search_query = "xyz123".to_string();
        apply_search(&mut app);
        assert!(app.displayed_secrets.is_empty());

        // 4. Empty search -> all results
        app.search_query = "".to_string();
        apply_search(&mut app);
        assert_eq!(app.displayed_secrets.len(), 4);
    }

    fn vault(name: &str) -> Vault {
        (name.into(), format!("https://{name}.example"))
    }

    fn no_copy(_: String) -> Result<(), String> {
        panic!("unexpected clipboard write");
    }

    #[test]
    fn late_edit_is_ignored_after_returning_to_the_same_vault() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let request = app.begin_action(vault("a"));
        app.leave_vault();
        app.enter_vault(vault("b"));
        app.leave_vault();
        app.enter_vault(vault("a"));
        app.apply_event(
            AppEvent::Edited(request, "key".into(), Ok(("dummy".into(), "v1".into()))),
            no_copy,
        );
        assert!(app.modal.is_none());
    }

    #[test]
    fn rediscovery_and_clear_invalidate_pending_copies_but_not_edits() {
        let mut app = App::new();
        for rediscover in [false, true] {
            let request = app.begin_copy(vault("a"));
            if rediscover {
                app.begin_discovery();
            } else {
                app.request_clear();
            }
            app.apply_event(
                AppEvent::Copied(request, "old".into(), Ok("discard".into())),
                no_copy,
            );
            assert!(app.prefs.recent().is_empty());
        }
        let edit = app.begin_action(vault("a"));
        app.request_clear();
        app.apply_event(
            AppEvent::Edited(edit, "key".into(), Ok(("dummy".into(), "v1".into()))),
            no_copy,
        );
        assert!(matches!(app.modal, Some(Modal::Edit { .. })));
    }

    #[test]
    fn successful_index_supersedes_an_older_incomplete_list() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let list = app.begin_list(vault("a"));
        let id = app.begin_index();
        app.apply_event(
            AppEvent::Indexed(id, vault("a"), Ok(vec![("key".into(), Default::default())])),
            no_copy,
        );
        app.apply_event(AppEvent::ListFinished(list, Err("denied".into())), no_copy);
        assert_eq!(app.selected_name().as_deref(), Some("key"));
        assert!(app.has_complete_list());
    }

    #[test]
    fn only_latest_copy_can_write_clipboard() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let first = app.begin_action(vault("a"));
        let latest = app.begin_action(vault("a"));
        let mut clipboard = String::new();
        app.apply_event(
            AppEvent::Copied(latest, "second".into(), Ok("new".into())),
            |value| {
                clipboard = value;
                Ok(())
            },
        );
        app.apply_event(
            AppEvent::Copied(first, "first".into(), Ok("old".into())),
            no_copy,
        );
        assert_eq!(clipboard, "new");
        assert_eq!(app.message.as_deref(), Some("Copied 'second' from a"));
    }

    #[test]
    fn failed_load_never_leaves_previous_vaults_rows_actionable() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let old = app.begin_list(vault("a"));
        app.apply_event(
            AppEvent::ListBatch(old.clone(), vec!["a-key".into()]),
            no_copy,
        );
        assert_eq!(app.selected_name().as_deref(), Some("a-key"));
        app.leave_vault();
        app.enter_vault(vault("b"));
        let current = app.begin_list(vault("b"));
        app.apply_event(
            AppEvent::ListFinished(current, Err("denied".into())),
            no_copy,
        );
        app.apply_event(AppEvent::ListBatch(old, vec!["late-a-key".into()]), no_copy);
        assert_eq!(app.selected_name(), None);
        assert_eq!(app.message.as_deref(), Some("denied"));
    }

    #[test]
    fn incremental_names_preserve_selection_but_only_completion_promotes_the_cache() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let request = app.begin_list(vault("a"));
        app.apply_event(
            AppEvent::ListBatch(
                request.clone(),
                (0..20).map(|i| format!("name-{i:02}")).collect(),
            ),
            no_copy,
        );
        app.list_state.select(Some(5));
        app.apply_event(
            AppEvent::ListBatch(request.clone(), vec!["earlier".into()]),
            no_copy,
        );
        assert_eq!(app.selected_name().as_deref(), Some("name-05"));
        assert!(app.loading());
        app.apply_event(
            AppEvent::ListFinished(request, Err("page failed".into())),
            no_copy,
        );
        assert!(!app.has_complete_list());
        assert_eq!(app.list_label(), "Secrets — incomplete (r to retry)");

        let request = app.begin_list(vault("a"));
        app.apply_event(
            AppEvent::ListBatch(request.clone(), vec!["complete".into()]),
            no_copy,
        );
        app.apply_event(AppEvent::ListFinished(request, Ok(())), no_copy);
        assert!(app.has_complete_list());
        let refresh = app.begin_list(vault("a"));
        app.apply_event(
            AppEvent::ListBatch(refresh.clone(), vec!["unconfirmed".into()]),
            no_copy,
        );
        app.apply_event(
            AppEvent::ListFinished(refresh, Err("page failed again".into())),
            no_copy,
        );
        assert_eq!(app.secrets, ["complete"]);
        assert_eq!(app.list_label(), "Secrets — stale (r to retry)");
        app.leave_vault();
        assert!(app.enter_vault(vault("a")));
        assert_eq!(app.secrets, ["complete"]);
    }

    #[test]
    fn navigation_keeps_pending_mutation_and_invalidates_only_its_destination() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        let save = app.begin_write(vault("a"));
        app.leave_vault();
        app.enter_vault(vault("b"));
        let load = app.begin_list(vault("b"));
        app.open_modal(Modal::Help);
        app.apply_event(AppEvent::Written(save, "key".into(), Ok(())), no_copy);
        assert!(!app.writing());
        app.apply_event(AppEvent::ListFinished(load, Ok(())), no_copy);
        assert!(app.write_notice.as_deref().unwrap().contains("a / key"));
        assert!(app.has_complete_list());
        assert!(matches!(app.modal, Some(Modal::Help)));
    }

    #[test]
    fn pasted_newline_cannot_submit_or_change_the_destination() {
        let mut app = App::new();
        app.open_modal(Modal::Add {
            vault: vault("prod"),
            name: "key".into(),
            value: Default::default(),
            input_mode: AddInputMode::Value,
            reveal: false,
        });
        app.paste("line1\nline2");
        assert!(handle_modal_key(&mut app, KeyCode::Enter).is_none());
        let Some(Write::Set {
            value, expected, ..
        }) = app.submit()
        else {
            panic!()
        };
        assert_eq!(value.as_str(), "line1\nline2\n");
        assert_eq!(expected, None);
    }

    #[test]
    fn stale_index_result_cannot_replace_a_newer_list() {
        let mut app = App::new();
        app.vaults.push(vault("a"));
        app.enter_vault(vault("a"));
        let id = app.begin_index();
        let list = app.begin_list(vault("a"));
        app.apply_event(
            AppEvent::ListBatch(list.clone(), vec!["fresh".into()]),
            no_copy,
        );
        app.apply_event(AppEvent::ListFinished(list, Ok(())), no_copy);
        app.apply_event(
            AppEvent::Indexed(id, vault("a"), Ok(vec![("old".into(), Default::default())])),
            no_copy,
        );
        app.open_picker();
        let Some(Modal::Picker(picker)) = &app.modal else {
            panic!()
        };
        assert_eq!(picker.selected().unwrap().1, "fresh");
    }
    #[test]
    fn saving_pins_the_vault_that_opened_the_modal() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        app.open_modal(Modal::Edit {
            vault: vault("a"),
            name: "key".into(),
            value: "dummy".into(),
            version: "v1".into(),
            reveal: false,
        });
        app.current_vault = Some(vault("b"));
        let Some(Write::Set {
            vault: destination,
            name,
            ..
        }) = app.submit()
        else {
            panic!("expected a write");
        };
        assert_eq!(destination, vault("a"));
        assert_eq!(name, "key");
    }
}
