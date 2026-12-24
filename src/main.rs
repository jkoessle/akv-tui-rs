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
use tokio::sync::mpsc;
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
        let service = self.clone();
        tokio::spawn(async move {
            let result = azure::discover(service.credential.as_ref())
                .await
                .map_err(|error| format!("Vault discovery failed: {error}"));
            let _ = service.tx.send(AppEvent::Discovery(id, result));
        });
    }

    fn list(&self, app: &mut App, vault: Vault) {
        let request = app.begin_list(vault);
        let service = self.clone();
        tokio::spawn(async move {
            let result = match SecretClient::new(&request.vault.1, service.credential, None) {
                Ok(client) => azure::list_secrets(client, &service.tx, &request)
                    .await
                    .map_err(|error| format!("Failed to list secrets: {error}")),
                Err(error) => Err(format!("Failed to open vault: {error}")),
            };
            let _ = service.tx.send(AppEvent::ListFinished(request, result));
        });
    }

    fn read(&self, app: &mut App, vault: Vault, name: String, edit: bool) {
        let request = app.begin_action(vault);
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
        app.invalidate_list(&vault);
        let request = app.begin_action(vault);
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
    service.discover(&mut app);

    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    crossterm::terminal::enable_raw_mode()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut last_tick = Instant::now();
    loop {
        if last_tick.elapsed() >= Duration::from_millis(50) {
            if app.loading() {
                app.throbber_state.calc_next();
            }
            terminal.draw(|frame| ui::draw_ui(frame, &mut app)).ok();
            last_tick = Instant::now();
        }
        while let Ok(event) = rx.try_recv() {
            match app.apply_event(event, copy_to_clipboard) {
                EventEffect::None => {}
                EventEffect::Reload(vault) => service.list(&mut app, vault),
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
                    if app.enter_vault(vault.clone()) {
                        service.list(app, vault);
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
            KeyCode::Char('v') => app.leave_vault(),
            KeyCode::Char('r') => {
                if let Some(vault) = app.current_vault.clone() {
                    app.message = Some("Refreshing secrets...".into());
                    service.list(app, vault);
                }
            }
            KeyCode::Char('a') if app.has_complete_list() => {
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
            KeyCode::Char('d') if app.has_complete_list() => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                {
                    app.open_modal(Modal::ConfirmDelete { vault, name });
                }
            }
            KeyCode::Char('/') => {
                app.search_mode = true;
                app.search_query.clear();
            }
            KeyCode::Char('e') | KeyCode::Enter if app.has_complete_list() => {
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
        let vault = ("test-vault".into(), server.uri());
        app.enter_vault(vault.clone());
        let initial = app.begin_list(vault);
        app.apply_event(
            AppEvent::ListBatch(initial.clone(), vec!["key".into()]),
            |_| panic!("list wrote clipboard"),
        );
        app.apply_event(AppEvent::ListFinished(initial, Ok(())), |_| {
            panic!("list wrote clipboard")
        });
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
                finish_list(&mut app, &mut rx).await;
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

    async fn finish_list(app: &mut App, rx: &mut mpsc::UnboundedReceiver<AppEvent>) {
        loop {
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            let finished = matches!(event, AppEvent::ListFinished(..));
            app.apply_event(event, |_| panic!("list wrote clipboard"));
            if finished {
                break;
            }
        }
    }

    #[tokio::test]
    async fn partial_page_failure_keeps_rows_inactive_and_back_is_local() {
        let server = MockServer::start().await;
        let names = (0..20)
            .map(|i| serde_json::json!({"id": format!("{}/secrets/key-{i:02}", server.uri())}))
            .collect::<Vec<_>>();
        let _first = Mock::given(method("GET"))
            .and(path("/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": names, "nextLink": format!("{}/next-page", server.uri())
            })))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let _failure = Mock::given(method("GET"))
            .and(path("/next-page"))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut app = App::new();
        let id = app.begin_discovery();
        app.apply_event(
            AppEvent::Discovery(
                id,
                Ok(model::Discovery {
                    vaults: vec![
                        ("test-vault".into(), server.uri()),
                        ("another-vault".into(), server.uri()),
                    ],
                    failed_subscriptions: 1,
                }),
            ),
            |_| panic!("discovery wrote clipboard"),
        );
        assert!(
            app.message
                .as_deref()
                .unwrap()
                .contains("1 subscription(s) failed")
        );
        app.vault_list_state.select(Some(1));
        handle_key(&mut app, &service, KeyCode::Enter);
        finish_list(&mut app, &mut rx).await;
        assert_eq!(app.selected_name().as_deref(), Some("key-00"));
        assert!(!app.has_complete_list());
        handle_key(&mut app, &service, KeyCode::Char('d'));
        assert!(app.modal.is_none());
        handle_key(&mut app, &service, KeyCode::Char('v'));
        assert_eq!(app.vault_list_state.selected(), Some(1));
        assert!(
            app.message
                .as_deref()
                .unwrap()
                .contains("1 subscription(s) failed")
        );
        assert!(!app.loading(), "going back started a discovery request");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }
}
