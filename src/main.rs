use std::env;
use std::error::Error;
use std::fs::OpenOptions;
use std::sync::Arc;
use std::time::{Duration, Instant};

use azure_core::credentials::TokenCredential;
use azure_identity::DeveloperToolsCredential;
use azure_security_keyvault_secrets::{SecretClient, models::SetSecretParameters};
use clipboard::{ClipboardContext, ClipboardProvider};
use crossterm::event::{self, Event as CEvent, KeyCode, KeyEvent};
use crossterm::{
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use tokio::sync::{Semaphore, mpsc};
use tracing::info;
use tracing_subscriber::{EnvFilter, Registry, fmt, prelude::*};

mod app;
mod azure;
mod model;
mod ui;

use app::{App, EventEffect, Write, apply_search, apply_vault_search, handle_modal_key};
use model::{AddInputMode, AppEvent, AppScreen, Modal, Vault};

#[derive(Clone)]
struct Service {
    credential: Arc<dyn TokenCredential>,
    tx: mpsc::UnboundedSender<AppEvent>,
}

impl Service {
    fn discover(&self, app: &mut App) {
        let id = app.begin_discovery();
        app.loading = true;
        app.message = Some("Discovering vaults...".into());
        let service = self.clone();
        tokio::spawn(async move {
            let result = azure::get_token_then_discover(service.credential)
                .await
                .map(|(_, vaults)| vaults)
                .map_err(|error| format!("Vault discovery failed: {error}"));
            let _ = service.tx.send(AppEvent::Discovery(id, result));
        });
    }

    fn list(&self, app: &mut App, vault: Vault, incremental: bool, limit: Option<Arc<Semaphore>>) {
        let request = app.begin_list(vault);
        let service = self.clone();
        tokio::spawn(async move {
            let _permit = match limit {
                Some(limit) => Some(
                    limit
                        .acquire_owned()
                        .await
                        .expect("preload semaphore is open"),
                ),
                None => None,
            };
            let result = match SecretClient::new(&request.vault.1, service.credential, None) {
                Ok(client) => azure::list_secrets(client, &service.tx, &request, incremental)
                    .await
                    .map_err(|error| format!("Failed to list secrets: {error}")),
                Err(error) => Err(format!("Failed to open vault: {error}")),
            };
            let _ = service.tx.send(AppEvent::ListFinished(request, result));
        });
    }

    fn read(&self, app: &mut App, vault: Vault, name: String, edit: bool) {
        let request = app.begin_action(vault);
        app.loading = true;
        app.message = Some(
            if edit {
                "Fetching secret for edit..."
            } else {
                "Fetching secret value..."
            }
            .into(),
        );
        let service = self.clone();
        tokio::spawn(async move {
            let result = async {
                let client = SecretClient::new(&request.vault.1, service.credential, None)?;
                let secret = client.get_secret(&name, None).await?.into_body()?;
                Ok::<_, azure_core::Error>(secret.value)
            }
            .await
            .map_err(|_| "Failed to get secret".to_owned())
            .and_then(|value| value.ok_or_else(|| "Vault returned no secret value".into()));
            let _ = service.tx.send(if edit {
                AppEvent::Edited(request, name, result)
            } else {
                AppEvent::Copied(request, name, result)
            });
        });
    }

    fn write(&self, app: &mut App, write: Write) {
        let (vault, name, value) = match write {
            Write::Set { vault, name, value } => (vault, name, Some(value)),
            Write::Delete { vault, name } => (vault, name, None),
        };
        app.vault_secret_cache.remove(&vault.1);
        let request = app.begin_action(vault);
        app.loading = true;
        app.message = Some(
            if value.is_some() {
                "Saving secret..."
            } else {
                "Deleting secret..."
            }
            .into(),
        );
        let service = self.clone();
        tokio::spawn(async move {
            let result = async {
                let client = SecretClient::new(&request.vault.1, service.credential, None)?;
                if let Some(value) = value {
                    let params = SetSecretParameters {
                        value: Some(value),
                        ..Default::default()
                    };
                    client.set_secret(&name, params.try_into()?, None).await?;
                } else {
                    client.delete_secret(&name, None).await?;
                }
                Ok::<_, azure_core::Error>(())
            }
            .await
            .map_err(|_| "Secret write failed".into());
            let _ = service.tx.send(AppEvent::Written(request, name, result));
        });
    }
}

fn copy_to_clipboard(value: String) -> Result<(), String> {
    let mut context: ClipboardContext =
        ClipboardProvider::new().map_err(|error| format!("Clipboard init error: {error}"))?;
    context
        .set_contents(value)
        .map_err(|_| "Clipboard error".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    if env::args().any(|arg| arg == "--debug") {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open("azure_tui.log")?;
        let layer = fmt::layer()
            .with_writer(move || file.try_clone().expect("log file clone"))
            .with_target(false);
        Registry::default()
            .with(EnvFilter::new("akv=debug"))
            .with(layer)
            .init();
        info!("Tracing initialized to azure_tui.log (debug)");
    }

    let mut app = App::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let service = Service {
        credential: DeveloperToolsCredential::new(None)?,
        tx,
    };
    let preload_limit = Arc::new(Semaphore::new(4));
    service.discover(&mut app);

    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    crossterm::terminal::enable_raw_mode()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut last_tick = Instant::now();
    loop {
        if last_tick.elapsed() >= Duration::from_millis(50) {
            if app.loading {
                app.throbber_state.calc_next();
            }
            terminal.draw(|frame| ui::draw_ui(frame, &mut app)).ok();
            last_tick = Instant::now();
        }
        if app.screen == AppScreen::Welcome
            && app.welcome_shown_at.elapsed() >= Duration::from_millis(1500)
        {
            app.screen = AppScreen::VaultSelection;
        }
        while let Ok(event) = rx.try_recv() {
            match app.apply_event(event, copy_to_clipboard) {
                EventEffect::None => {}
                EventEffect::Reload(vault) => service.list(&mut app, vault, false, None),
                EventEffect::Preload => {
                    for vault in app.vaults.clone() {
                        if app.current_vault.as_ref() != Some(&vault) && !app.list_pending(&vault) {
                            service.list(&mut app, vault, false, Some(preload_limit.clone()));
                        }
                    }
                }
            }
        }
        if event::poll(Duration::from_millis(20))? {
            if let CEvent::Key(KeyEvent { code, .. }) = event::read()? {
                if !handle_key(&mut app, &service, code) {
                    break;
                }
            }
        }
    }
    crossterm::terminal::disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn handle_key(app: &mut App, service: &Service, code: KeyCode) -> bool {
    if app.screen == AppScreen::Welcome {
        app.screen = AppScreen::VaultSelection;
        return true;
    }
    if app.modal.is_some() {
        if let Some(write) = handle_modal_key(app, code) {
            service.write(app, write);
        }
        return true;
    }
    if app.search_mode {
        if update_search(&mut app.search_mode, &mut app.search_query, code) {
            apply_search(app);
        }
        return true;
    }
    if matches!(code, KeyCode::Esc | KeyCode::Char('q')) {
        return false;
    }
    if app.vault_search_mode && app.screen == AppScreen::VaultSelection {
        if update_search(
            &mut app.vault_search_mode,
            &mut app.vault_search_query,
            code,
        ) {
            apply_vault_search(app);
        }
        return true;
    }
    match app.screen {
        AppScreen::Welcome => unreachable!(),
        AppScreen::VaultSelection => match code {
            KeyCode::Char('/') => {
                app.vault_search_mode = true;
                app.vault_search_query.clear();
                apply_vault_search(app);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Some(index) = app.vault_list_state.selected() {
                    app.vault_list_state
                        .select(Some((index + 1).min(app.displayed_vaults.len() - 1)));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Some(index) = app.vault_list_state.selected() {
                    app.vault_list_state.select(Some(index.saturating_sub(1)));
                }
            }
            KeyCode::Enter => {
                if let Some(vault) = app
                    .vault_list_state
                    .selected()
                    .and_then(|index| app.displayed_vaults.get(index))
                    .cloned()
                {
                    app.enter_vault(vault.clone());
                    if let Some(cached) = app.vault_secret_cache.get(&vault.1) {
                        let age = cached.refreshed_at.elapsed();
                        app.secrets.clone_from(&cached.secrets);
                        apply_search(app);
                        app.message = Some(format!("Using cached secrets for '{}'", vault.0));
                        if age > Duration::from_secs(30 * 60) {
                            service.list(app, vault, false, None);
                        }
                    } else {
                        app.loading = true;
                        app.message = Some("Loading secrets...".into());
                        service.list(app, vault, true, None);
                    }
                }
            }
            KeyCode::Char('v') => service.discover(app),
            _ => {}
        },
        AppScreen::Secrets => match code {
            KeyCode::Down | KeyCode::Char('j') => {
                if !app.displayed_secrets.is_empty() {
                    app.selected = (app.selected + 1).min(app.displayed_secrets.len() - 1);
                    app.list_state.select(Some(app.selected));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if !app.displayed_secrets.is_empty() {
                    app.selected = app.selected.saturating_sub(1);
                    app.list_state.select(Some(app.selected));
                }
            }
            KeyCode::Char('v') => {
                app.leave_vault();
                service.discover(app);
            }
            KeyCode::Char('r') => {
                if let Some(vault) = app.current_vault.clone() {
                    app.loading = true;
                    app.message = Some("Refreshing secrets...".into());
                    service.list(app, vault, true, None);
                }
            }
            KeyCode::Char('a') => {
                if let Some(vault) = app.current_vault.clone() {
                    app.open_modal(Modal::Add {
                        vault,
                        name: String::new(),
                        value: String::new(),
                        reveal: false,
                        input_mode: AddInputMode::Name,
                    });
                }
            }
            KeyCode::Char('d') => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                {
                    app.open_modal(Modal::ConfirmDelete { vault, name });
                }
            }
            KeyCode::Char('/') => {
                app.search_mode = true;
                app.search_query.clear();
            }
            KeyCode::Char('e') | KeyCode::Enter => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                {
                    service.read(app, vault, name, code == KeyCode::Char('e'));
                }
            }
            _ => {}
        },
    }
    true
}

fn update_search(active: &mut bool, query: &mut String, code: KeyCode) -> bool {
    match code {
        KeyCode::Enter => {
            *active = false;
            false
        }
        KeyCode::Esc => {
            *active = false;
            query.clear();
            true
        }
        KeyCode::Backspace => {
            query.pop();
            true
        }
        KeyCode::Char(c) => {
            query.push(c);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azure_core::credentials::{AccessToken, TokenRequestOptions};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[derive(Debug)]
    struct FixtureCredential;

    #[async_trait::async_trait]
    impl TokenCredential for FixtureCredential {
        async fn get_token(
            &self,
            _: &[&str],
            _: Option<TokenRequestOptions<'_>>,
        ) -> azure_core::Result<AccessToken> {
            Ok(AccessToken::new(
                "fixture-token",
                time::OffsetDateTime::now_utc() + time::Duration::hours(1),
            ))
        }
    }

    #[tokio::test]
    async fn copies_are_fresh_with_or_without_refresh_and_failures_leave_clipboard_alone() {
        let server = MockServer::start().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut app = App::new();
        app.enter_vault(("test-vault".into(), server.uri()));
        app.secrets = vec!["key".into()];
        apply_search(&mut app);
        let mut clipboard = String::new();
        for (code, body, expected) in [
            (200, serde_json::json!({"value": "v1"}), "v1"),
            (200, serde_json::json!({"value": "v2"}), "v2"),
            (200, serde_json::json!({"value": "v2"}), "v2"),
            (
                403,
                serde_json::json!({"error": {"message": "fixture-payload"}}),
                "v2",
            ),
            (200, serde_json::json!({}), "v2"),
        ] {
            if clipboard == "v2" && code == 200 && body.get("value").is_some() {
                let _list = Mock::given(method("GET"))
                    .and(path("/secrets"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "value": [{"id": format!("{}/secrets/key", server.uri())}]
                    })))
                    .expect(1)
                    .mount_as_scoped(&server)
                    .await;
                handle_key(&mut app, &service, KeyCode::Char('r'));
                app.apply_event(rx.recv().await.unwrap(), |_| panic!("list wrote clipboard"));
            }
            let should_copy = code == 200 && body.get("value").is_some();
            let _get = Mock::given(method("GET"))
                .and(path("/secrets/key/"))
                .respond_with(ResponseTemplate::new(code).set_body_json(body))
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            handle_key(&mut app, &service, KeyCode::Enter);
            app.apply_event(rx.recv().await.unwrap(), |value| {
                assert!(should_copy, "failed read wrote clipboard");
                clipboard = value;
                Ok(())
            });
            assert_eq!(clipboard, expected);
            assert!(!app.message.as_deref().unwrap().contains("fixture-payload"));
        }
    }
}
