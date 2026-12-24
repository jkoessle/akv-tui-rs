use std::collections::HashMap;
use std::time::Instant;

use crate::model::{AddInputMode, AppEvent, AppScreen, Modal, Request, Vault, VaultCacheEntry};
use crossterm::event::KeyCode;
use fuzzy_matcher::FuzzyMatcher;
use fuzzy_matcher::skim::SkimMatcherV2;
use ratatui::widgets::ListState;
use throbber_widgets_tui::ThrobberState;

pub struct App {
    pub screen: AppScreen,
    pub current_vault: Option<(String, String)>, // (name, uri)
    pub secrets: Vec<String>,
    pub displayed_secrets: Vec<String>,
    pub selected: usize,
    pub list_state: ListState,
    pub message: Option<String>,
    pub modal: Option<Modal>,
    pub search_mode: bool,
    pub search_query: String,
    pub throbber_state: ThrobberState,
    pub loading: bool,
    pub vaults: Vec<(String, String)>,

    pub displayed_vaults: Vec<(String, String)>,
    pub vault_list_state: ListState,
    pub vault_search_mode: bool,
    pub vault_search_query: String,
    next_request: u64,
    discovery: Option<u64>,
    lists: HashMap<String, u64>,
    action: Option<u64>,
    pub vault_secret_cache: HashMap<String, VaultCacheEntry>, // in-memory per-vault cache
    pub secret_value_cache: HashMap<(String, String), String>, // (vault, secret) -> value
    pub welcome_shown_at: Instant,
}

impl App {
    pub fn new() -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Self {
            screen: AppScreen::Welcome,
            current_vault: None,
            secrets: Vec::new(),
            displayed_secrets: Vec::new(),
            selected: 0,
            list_state,
            message: None,
            modal: None,
            search_mode: false,
            search_query: String::new(),
            throbber_state: ThrobberState::default(),
            loading: false,
            vaults: Vec::new(),

            displayed_vaults: Vec::new(),
            vault_list_state: ListState::default(),
            vault_search_mode: false,
            vault_search_query: String::new(),
            next_request: 0,
            discovery: None,
            lists: HashMap::new(),
            action: None,
            vault_secret_cache: HashMap::new(),
            secret_value_cache: HashMap::new(),
            welcome_shown_at: Instant::now(),
        }
    }

    pub fn selected_name(&self) -> Option<String> {
        self.displayed_secrets.get(self.selected).cloned()
    }

    fn request_id(&mut self) -> u64 {
        self.next_request += 1;
        self.next_request
    }

    pub fn begin_discovery(&mut self) -> u64 {
        let id = self.request_id();
        self.discovery = Some(id);
        id
    }

    fn clear_vault(&mut self) {
        if let Some((_, uri)) = self.current_vault.take() {
            self.lists.remove(&uri);
        }
        self.action = None;
        self.modal = None;
        self.secrets.clear();
        self.search_query.clear();
        self.search_mode = false;
        apply_search(self);
        self.loading = false;
    }

    pub fn leave_vault(&mut self) {
        self.clear_vault();
        self.screen = AppScreen::VaultSelection;
    }

    pub fn enter_vault(&mut self, vault: Vault) {
        self.clear_vault();
        self.lists.remove(&vault.1);
        self.current_vault = Some(vault);
        self.screen = AppScreen::Secrets;
    }

    pub fn begin_list(&mut self, vault: Vault) -> Request {
        let id = self.request_id();
        self.lists.insert(vault.1.clone(), id);
        Request { id, vault }
    }

    pub fn begin_action(&mut self, vault: Vault) -> Request {
        let id = self.request_id();
        self.action = Some(id);
        Request { id, vault }
    }

    pub fn open_modal(&mut self, modal: Modal) {
        self.action = None;
        self.loading = false;
        self.modal = Some(modal);
    }

    fn is_current(&self, request: &Request) -> bool {
        self.current_vault.as_ref() == Some(&request.vault)
    }

    fn owns_action(&self, request: &Request) -> bool {
        self.is_current(request) && self.action == Some(request.id)
    }

    fn owns_list(&self, request: &Request) -> bool {
        self.lists.get(&request.vault.1) == Some(&request.id)
    }

    fn install_names(&mut self, request: &Request, mut names: Vec<String>) {
        names.sort_unstable();
        if self.is_current(request) {
            self.secrets.clone_from(&names);
            apply_search(self);
            self.loading = false;
            self.message = Some(format!(
                "Loaded {} secrets (from {})",
                names.len(),
                request.vault.0
            ));
        }
        self.vault_secret_cache.insert(
            request.vault.1.clone(),
            VaultCacheEntry {
                secrets: names,
                refreshed_at: Instant::now(),
            },
        );
    }

    pub fn apply_event(
        &mut self,
        event: AppEvent,
        clipboard: impl FnOnce(String) -> Result<(), String>,
    ) -> EventEffect {
        match event {
            AppEvent::Discovery(id, result) if self.discovery == Some(id) => {
                self.discovery = None;
                if self.screen != AppScreen::Secrets {
                    self.loading = false;
                }
                match result {
                    Ok(vaults) => {
                        self.vaults = vaults;
                        apply_vault_search(self);
                        if self.screen != AppScreen::Secrets {
                            self.message = Some(if self.vaults.is_empty() {
                                "No vaults found (press 'v' to retry)".into()
                            } else if self.displayed_vaults.is_empty() {
                                "No vaults match search".into()
                            } else {
                                format!("Discovered {} vault(s)", self.vaults.len())
                            });
                        }
                        if !self.displayed_vaults.is_empty() {
                            return EventEffect::Preload;
                        }
                    }
                    Err(error) if self.screen != AppScreen::Secrets => self.message = Some(error),
                    Err(_) => {}
                }
            }
            AppEvent::ListBatch(request, names) if self.owns_list(&request) => {
                self.install_names(&request, names);
            }
            AppEvent::ListFinished(request, result) if self.owns_list(&request) => {
                self.lists.remove(&request.vault.1);
                match result {
                    Ok(names) => self.install_names(&request, names),
                    Err(error) if self.is_current(&request) => {
                        self.loading = false;
                        self.message = Some(error);
                    }
                    Err(_) => {}
                }
            }
            AppEvent::Copied(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                self.loading = false;
                self.message = Some(match result {
                    Ok(value) => {
                        self.secret_value_cache
                            .insert((request.vault.1, name.clone()), value.clone());
                        match clipboard(value) {
                            Ok(()) => format!("Secret '{name}' copied to clipboard"),
                            Err(error) => error,
                        }
                    }
                    Err(error) => error,
                });
            }
            AppEvent::Edited(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                self.loading = false;
                match result {
                    Ok(value) => self.open_modal(Modal::Edit {
                        vault: request.vault,
                        name,
                        value,
                    }),
                    Err(error) => self.message = Some(error),
                }
            }
            AppEvent::Written(request, name, result) if self.owns_action(&request) => {
                self.action = None;
                self.loading = false;
                match result {
                    Ok(()) => {
                        self.message =
                            Some(format!("Secret '{name}' updated in {}", request.vault.0));
                        return EventEffect::Reload(request.vault);
                    }
                    Err(error) => self.message = Some(error),
                }
            }
            _ => {}
        }
        EventEffect::None
    }

    pub fn list_pending(&self, vault: &Vault) -> bool {
        self.lists.contains_key(&vault.1)
    }
}

pub enum EventEffect {
    None,
    Preload,
    Reload(Vault),
}

/// Apply fuzzy search to produce displayed_secrets
pub fn apply_search(app: &mut App) {
    if app.search_query.is_empty() {
        app.displayed_secrets = app.secrets.clone();
    } else {
        let matcher = SkimMatcherV2::default();
        let mut results: Vec<(i64, &String)> = app
            .secrets
            .iter()
            .filter_map(|s| {
                matcher
                    .fuzzy_match(s, &app.search_query)
                    .map(|score| (score, s))
            })
            .collect();
        results.sort_by(|a, b| b.0.cmp(&a.0));
        app.displayed_secrets = results.into_iter().map(|(_, s)| s.clone()).collect();
    }
    app.selected = 0;
    app.list_state.select(Some(0));
}

pub fn apply_vault_search(app: &mut App) {
    if app.vault_search_query.is_empty() {
        app.displayed_vaults = app.vaults.clone();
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
        results.sort_by(|a, b| b.0.cmp(&a.0));
        app.displayed_vaults = results.into_iter().map(|(_, v)| v.clone()).collect();
    }
    // Reset selection to top of filtered list
    if !app.displayed_vaults.is_empty() {
        app.vault_list_state.select(Some(0));
    } else {
        app.vault_list_state.select(None);
    }
}

pub enum Write {
    Set {
        vault: Vault,
        name: String,
        value: String,
    },
    Delete {
        vault: Vault,
        name: String,
    },
}

pub fn handle_modal_key(app: &mut App, code: KeyCode) -> Option<Write> {
    if code == KeyCode::Esc {
        app.modal = None;
        app.action = None;
        return None;
    }
    match app.modal.as_mut()? {
        Modal::Add {
            name,
            value,
            input_mode,
            ..
        } => match code {
            KeyCode::Tab => {
                *input_mode = match input_mode {
                    AddInputMode::Name => AddInputMode::Value,
                    AddInputMode::Value => AddInputMode::Name,
                };
            }
            KeyCode::Backspace => {
                match input_mode {
                    AddInputMode::Name => name,
                    AddInputMode::Value => value,
                }
                .pop();
            }
            KeyCode::Char(c) => match input_mode {
                AddInputMode::Name => name,
                AddInputMode::Value => value,
            }
            .push(c),
            KeyCode::Enter if name.is_empty() => app.message = Some("Name cannot be empty".into()),
            KeyCode::Enter => {
                if let Some(Modal::Add {
                    vault, name, value, ..
                }) = app.modal.take()
                {
                    return Some(Write::Set { vault, name, value });
                }
            }
            _ => {}
        },
        Modal::Edit { value, .. } => match code {
            KeyCode::Backspace => {
                value.pop();
            }
            KeyCode::Char(c) => value.push(c),
            KeyCode::Enter => {
                if let Some(Modal::Edit { vault, name, value }) = app.modal.take() {
                    return Some(Write::Set { vault, name, value });
                }
            }
            _ => {}
        },
        Modal::ConfirmDelete { .. } => match code {
            KeyCode::Char('n') | KeyCode::Char('N') => app.modal = None,
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                if let Some(Modal::ConfirmDelete { vault, name }) = app.modal.take() {
                    return Some(Write::Delete { vault, name });
                }
            }
            _ => {}
        },
    }
    None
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
            AppEvent::Edited(request, "key".into(), Ok("dummy".into())),
            no_copy,
        );
        assert!(app.modal.is_none());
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
        assert_eq!(
            app.message.as_deref(),
            Some("Secret 'second' copied to clipboard")
        );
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
        app.apply_event(
            AppEvent::ListFinished(old, Ok(vec!["late-a-key".into()])),
            no_copy,
        );
        assert_eq!(app.selected_name(), None);
        assert_eq!(app.message.as_deref(), Some("denied"));
    }

    #[test]
    fn saving_pins_the_vault_that_opened_the_modal() {
        let mut app = App::new();
        app.enter_vault(vault("a"));
        app.open_modal(Modal::Edit {
            vault: vault("a"),
            name: "key".into(),
            value: "dummy".into(),
        });
        app.current_vault = Some(vault("b"));
        let Some(Write::Set {
            vault: destination,
            name,
            ..
        }) = handle_modal_key(&mut app, KeyCode::Enter)
        else {
            panic!("expected a write");
        };
        assert_eq!(destination, vault("a"));
        assert_eq!(name, "key");
    }
}
