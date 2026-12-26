use crate::{
    azure::Metadata,
    catalog,
    config::{Classification, Config},
    history::Version,
    model::{AppEvent, Modal, Request, Vault, VaultCacheEntry, VaultFacts},
    preferences::Preferences,
    session::Session,
};
use std::{collections::HashMap, sync::Arc, time::Instant};
use throbber_widgets_tui::ThrobberState;
use tokio::task::AbortHandle;

mod commands;
mod index;
mod mutations;
mod navigation;
#[cfg(test)]
mod tests;
pub use commands::*;
pub use mutations::{Write, handle_modal_key};
pub use navigation::*;

#[derive(Default)]
pub struct App {
    pub config: Config,
    pub prefs: Preferences,
    pub account: String,
    pub session: Option<Arc<Session>>,
    pub session_id: u64,
    pub nav: Navigation,
    pub input: Input,
    pub vaults: Vec<Vault>,
    empty_subscriptions: Vec<(String, Option<String>)>,
    facts: HashMap<String, (VaultFacts, Classification)>,
    pub countdown: Option<u64>,
    pub clear_clipboard: bool,
    pub message: Option<String>,
    pub write_notice: Option<String>,
    pub modal: Option<Modal>,
    pub throbber_state: ThrobberState,
    pub discovery_message: String,
    pub discovery_incomplete: bool,
    pub discovery: Option<u64>,
    pub discovery_task: Option<AbortHandle>,
    pub requested_vault: Option<String>,
    pub index_status: String,
    pub index_queued: bool,
    pub index_task: Option<AbortHandle>,
    index: Option<u64>,
    index_state: index::IndexState,
    pub list_task: Option<AbortHandle>,
    list: Option<ListLoad>,
    list_incomplete: bool,
    pub current_vault: Option<Vault>,
    pub secrets: Vec<String>,
    vault_secret_cache: HashMap<String, VaultCacheEntry>,
    pub versions: Vec<Version>,
    pub deleted: Vec<String>,
    history_key: Option<(String, String)>,
    deleted_key: Option<String>,
    histories: HashMap<(String, String), Vec<Version>>,
    deleted_lists: HashMap<String, Vec<String>>,
    next_request: u64,
    pending_write: Option<Request>,
    action: Option<Request>,
    pub action_task: Option<AbortHandle>,
    pub history_refresh: Option<(u64, AbortHandle)>,
    copy_request: Option<u64>,
}
struct ListLoad {
    id: u64,
    replacement: Option<Vec<String>>,
    metadata: HashMap<String, Metadata>,
}

impl App {
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn request_id(&mut self) -> u64 {
        self.next_request += 1;
        self.next_request
    }
    pub fn facts(&self, vault: &Vault) -> Option<&VaultFacts> {
        self.facts.get(&vault.1).map(|p| &p.0)
    }
    pub fn classification(&self, vault: &Vault) -> &Classification {
        static UNKNOWN: std::sync::LazyLock<Classification> =
            std::sync::LazyLock::new(Classification::default);
        self.facts.get(&vault.1).map_or(&UNKNOWN, |p| &p.1)
    }
    pub fn context<'a>(&'a self, vault: &'a Vault) -> (&'a str, &'a str, &'a str) {
        let sub = self.facts(vault).and_then(|f| {
            f.subscription_label
                .as_deref()
                .or(f.subscription_id.as_deref())
        });
        (
            &vault.0,
            self.classification(vault)
                .environment
                .as_deref()
                .unwrap_or_default(),
            sub.unwrap_or_default(),
        )
    }
    pub fn reset_session(&mut self) {
        self.cancel_background();
        self.cancel_history_refresh();
        self.cancel_action();
        self.stop_list();
        let session_id = self.request_id();
        // A dispatched write still owns its completion, but not the next session's UI.
        *self = Self {
            config: std::mem::take(&mut self.config),
            pending_write: self.pending_write.take(),
            clear_clipboard: self.clear_clipboard || self.session_id != 0,
            countdown: self.countdown,
            session_id,
            next_request: session_id,
            ..Self::default()
        };
    }
    pub fn begin_discovery(&mut self) -> u64 {
        self.reset_session();
        self.discovery = Some(self.session_id);
        self.discovery_message = "Discovering vaults...".into();
        self.message = Some(self.discovery_message.clone());
        self.session_id
    }
    pub fn cancel_background(&mut self) {
        self.cancel_index();
        if let Some(task) = self.discovery_task.take() {
            task.abort()
        }
        if self.discovery.take().is_some() {
            self.discovery_incomplete = true;
            self.discovery_message = "Discovery cancelled (v to retry)".into();
            self.message = Some(self.discovery_message.clone());
        }
        self.requested_vault = None;
    }
    pub fn scanning(&self) -> bool {
        self.index.is_some() || self.index_queued
    }
    pub fn show_startup_art(&self) -> bool {
        self.discovery.is_some() && self.vaults.is_empty()
    }
    pub fn loading(&self) -> bool {
        self.discovery.is_some()
            || self.list.is_some()
            || self.scanning()
            || self.action.is_some()
            || self.history_refresh.is_some()
            || self.writing()
    }
    fn stop_list(&mut self) {
        if let Some(task) = self.list_task.take() {
            task.abort()
        }
        self.list = None;
    }
    pub fn enter_vault(&mut self, vault: Vault) -> bool {
        self.navigate(View {
            resource: Resource::Secrets,
            vault: Some(vault.clone()),
            ..Default::default()
        });
        !self.writable_list(&vault)
    }
    pub fn leave_vault(&mut self) {
        self.return_to_vaults();
        self.message = Some(self.discovery_message.clone());
    }
    // Called after committing a navigation step, never while previewing its results.
    fn activate_view(&mut self) {
        self.cancel_history_refresh();
        let vault = self.open_vault().cloned();
        if self.current_vault != vault {
            self.stop_list();
            self.secrets.clear();
            self.list_incomplete = false;
            if let Some(v) = &vault
                && let Some(cache) = self.vault_secret_cache.get(&v.1)
            {
                self.secrets.clone_from(&cache.secrets);
                self.list_incomplete = self.stale_list(v);
            }
            self.current_vault = vault;
        }
        let history = if self.view().resource == Resource::Versions {
            self.open_vault()
                .zip(self.view().secret.as_ref())
                .map(|(v, s)| (v.1.clone(), s.clone()))
        } else {
            None
        };
        if history != self.history_key {
            if let Some(key) = self.history_key.take() {
                self.histories
                    .insert(key, std::mem::take(&mut self.versions));
            }
            self.versions = history
                .as_ref()
                .and_then(|k| self.histories.remove(k))
                .unwrap_or_default();
            self.history_key = history;
        }
        let deleted = self
            .open_vault()
            .filter(|_| self.view().resource == Resource::Deleted)
            .map(|v| v.1.clone());
        if deleted != self.deleted_key {
            if let Some(key) = self.deleted_key.take() {
                self.deleted_lists
                    .insert(key, std::mem::take(&mut self.deleted));
            }
            self.deleted = deleted
                .as_ref()
                .and_then(|k| self.deleted_lists.remove(k))
                .unwrap_or_default();
            self.deleted_key = deleted;
        }
        self.message = if self.view().resource == Resource::Vaults {
            Some(self.discovery_message.clone())
        } else {
            None
        };
    }
    pub fn has_complete_list(&self) -> bool {
        self.current_vault
            .as_ref()
            .is_some_and(|v| self.vault_secret_cache.contains_key(&v.1))
    }
    pub fn list_label(&self) -> &'static str {
        let stale = self.list_incomplete
            || self
                .current_vault
                .as_ref()
                .is_some_and(|v| self.stale_list(v));
        match (self.list.is_some(), self.has_complete_list(), stale) {
            (true, false, _) => "Secrets — loading (not actionable)",
            (true, true, true) => "Secrets — refreshing stale names",
            (true, true, false) => "Secrets — refreshing",
            (false, true, true) => "Secrets — stale (r to retry)",
            (false, false, _) => "Secrets — incomplete (r to retry)",
            _ => "Secrets",
        }
    }
    pub fn begin_list(&mut self, vault: Vault) -> Request {
        self.stop_list();
        self.supersede_index(&vault.1);
        let id = self.request_id();
        let replacement = if self.has_complete_list() {
            Some(Vec::new())
        } else {
            self.secrets.clear();
            self.reconcile_rows();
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
        self.supersede_index(&vault.1);
        if self.is_current(vault) {
            self.stop_list();
            self.list_incomplete = true;
        }
        let generation = self.request_id();
        if let Some(entry) = self.vault_secret_cache.get_mut(&vault.1) {
            entry.stale = true;
            entry.generation = generation;
        }
    }
    pub fn metadata_for(&self, vault: &Vault, name: &str) -> Option<&Metadata> {
        self.vault_secret_cache
            .get(&vault.1)
            .and_then(|entry| entry.metadata.get(name))
            .or_else(|| {
                self.list
                    .as_ref()
                    .filter(|_| self.is_current(vault))?
                    .metadata
                    .get(name)
            })
    }
    pub fn metadata(&self, name: &str) -> Option<&Metadata> {
        self.metadata_for(self.current_vault.as_ref()?, name)
    }
    pub fn health(&self) -> String {
        catalog::health(self.secrets.iter().filter_map(|s| self.metadata(s)))
    }
    #[cfg(test)]
    pub fn selected_name(&self) -> Option<String> {
        self.selected_target().map(|t| t.name)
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
            self.cancel_action();
        }
        self.clear_clipboard = true;
    }
    pub fn begin_action(&mut self, vault: Vault) -> Request {
        self.cancel_action();
        let request = Request {
            id: self.request_id(),
            vault,
        };
        self.action = Some(request.clone());
        request
    }
    pub fn open_modal(&mut self, modal: Modal) {
        self.cancel_action();
        self.modal = Some(modal);
    }
    fn cancel_history_refresh(&mut self) {
        if let Some((_, task)) = self.history_refresh.take() {
            task.abort()
        }
    }
    fn finish_history(&mut self, r: &Request) -> bool {
        if self
            .history_refresh
            .as_ref()
            .is_some_and(|(id, _)| *id == r.id)
        {
            self.history_refresh = None;
            true
        } else if self.owns_action(r) {
            self.cancel_action();
            true
        } else {
            false
        }
    }
    pub fn cancel_action(&mut self) -> bool {
        if let Some(task) = self.action_task.take() {
            task.abort()
        }
        self.copy_request = None;
        self.action.take().is_some()
    }
    fn is_current(&self, vault: &Vault) -> bool {
        self.current_vault.as_ref() == Some(vault)
    }
    fn owns_list(&self, r: &Request) -> bool {
        self.is_current(&r.vault) && self.list.as_ref().is_some_and(|l| l.id == r.id)
    }
    fn owns_action(&self, r: &Request) -> bool {
        self.action.as_ref() == Some(r)
    }
}

pub enum EventEffect {
    Ignored,
    Changed,
    Reload(Vault),
}
mod events;
