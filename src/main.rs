use std::env;
use std::error::Error;
use std::fs::OpenOptions;
use std::sync::Arc;
use std::time::Duration;

use azure_core::credentials::TokenCredential;
use azure_identity::DeveloperToolsCredential;
use azure_security_keyvault_secrets::{SecretClient, models::SetSecretParameters};
use clipboard::{ClipboardContext, ClipboardProvider};
use crossterm::event::{
    Event as CEvent, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use crossterm::{
    cursor::Show,
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend, layout::Rect};
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::{EnvFilter, Registry, fmt, prelude::*};

mod app;
mod azure;
mod model;
mod ui;

use app::{
    App, EventEffect, Write, apply_search, apply_vault_search, handle_modal_key, move_selection,
};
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
                let secret = client.get_secret(&name, None).await?.into_model()?;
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
    let (tx, rx) = mpsc::unbounded_channel();
    let service = Service {
        credential: DeveloperToolsCredential::new(None)?,
        tx,
    };
    service.discover(&mut app);

    run_terminal(&mut app, &service, rx, copy_to_clipboard).await?;
    Ok(())
}

async fn run_terminal(
    app: &mut App,
    service: &Service,
    rx: mpsc::UnboundedReceiver<AppEvent>,
    clipboard: impl FnMut(String) -> Result<(), String>,
) -> std::io::Result<()> {
    enable_raw_mode()?;
    let result = terminal_events(app, service, rx, clipboard).await;
    let leave_screen = execute!(std::io::stdout(), LeaveAlternateScreen, Show);
    let restore_input = disable_raw_mode();
    result.and(leave_screen).and(restore_input)
}

async fn terminal_events(
    app: &mut App,
    service: &Service,
    mut rx: mpsc::UnboundedReceiver<AppEvent>,
    mut clipboard: impl FnMut(String) -> Result<(), String>,
) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut input = EventStream::new();
    let mut spinner = tokio::time::interval(Duration::from_millis(80));
    spinner.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let area = terminal.draw(|frame| ui::draw_ui(frame, app))?.area;
        loop {
            tokio::select! {
                input = input.next() => match input.transpose()? {
                    Some(CEvent::Key(key)) if key.kind != KeyEventKind::Release => {
                        if !handle_key(app, service, key, area) {
                            return Ok(());
                        }
                        break;
                    }
                    Some(CEvent::Resize(..)) => break,
                    Some(_) => {}
                    None => return Ok(()),
                },
                event = rx.recv() => {
                    let Some(event) = event else { return Ok(()) };
                    let mut redraw = apply_service_event(app, service, event, &mut clipboard);
                    while let Ok(event) = rx.try_recv() {
                        redraw |= apply_service_event(app, service, event, &mut clipboard);
                    }
                    if redraw {
                        break;
                    }
                }
                _ = spinner.tick(), if app.loading() => {
                    app.throbber_state.calc_next();
                    break;
                }
            }
        }
    }
}

fn apply_service_event(
    app: &mut App,
    service: &Service,
    event: AppEvent,
    clipboard: impl FnOnce(String) -> Result<(), String>,
) -> bool {
    match app.apply_event(event, clipboard) {
        EventEffect::Ignored => false,
        EventEffect::Changed => true,
        EventEffect::Reload(vault) => {
            service.list(app, vault);
            true
        }
    }
}

fn handle_key(app: &mut App, service: &Service, key: KeyEvent, area: Rect) -> bool {
    if key.kind == KeyEventKind::Release {
        return true;
    }
    let code = key.code;
    if code == KeyCode::Char('c') && key.modifiers == KeyModifiers::CONTROL {
        return false;
    }
    if code == KeyCode::Char('p') && key.modifiers == KeyModifiers::CONTROL {
        if app.modal.is_none() && !app.filter_editing() && ui::fits(area) {
            app.open_picker();
        }
        return true;
    }
    if key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
    {
        return true;
    }
    if let Some(modal) = &mut app.modal {
        if code == KeyCode::Esc {
            handle_modal_key(app, code);
        } else if ui::modal_area(area, modal).is_some() {
            if let Modal::Picker(picker) = modal {
                if code == KeyCode::Enter {
                    if let Some((vault, name)) = picker.selected() {
                        let (vault, name) = (vault.clone(), name.to_owned());
                        app.modal = None;
                        service.read(app, vault, name, false);
                    }
                } else {
                    picker.handle_key(code);
                }
            } else if let Some(write) = handle_modal_key(app, code) {
                service.write(app, write);
            }
        }
        return true;
    }
    if handle_filter(app, code) {
        return true;
    }
    match code {
        KeyCode::Char('q') => return false,
        KeyCode::Char('?') => {
            app.open_modal(Modal::Help);
            return true;
        }
        KeyCode::Down | KeyCode::Char('j') => {
            move_current_selection(app, true);
            return true;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            move_current_selection(app, false);
            return true;
        }
        _ => {}
    }
    if !ui::fits(area) {
        return true;
    }
    match app.screen {
        AppScreen::VaultSelection => match code {
            KeyCode::Enter => {
                if let Some(vault) = app
                    .vault_list_state
                    .selected()
                    .and_then(|index| app.displayed_vaults.get(index))
                    .cloned()
                    && app.enter_vault(vault.clone())
                {
                    service.list(app, vault);
                }
            }
            KeyCode::Char('v') => service.discover(app),
            _ => {}
        },
        AppScreen::Secrets => match code {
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

fn move_current_selection(app: &mut App, down: bool) {
    match app.screen {
        AppScreen::VaultSelection => {
            move_selection(&mut app.vault_list_state, app.displayed_vaults.len(), down)
        }
        AppScreen::Secrets => {
            move_selection(&mut app.list_state, app.displayed_secrets.len(), down)
        }
    }
}

fn handle_filter(app: &mut App, code: KeyCode) -> bool {
    let (editing, query, filter) = match app.screen {
        AppScreen::VaultSelection => (
            &mut app.vault_search_mode,
            &mut app.vault_search_query,
            apply_vault_search as fn(&mut App),
        ),
        AppScreen::Secrets => (
            &mut app.search_mode,
            &mut app.search_query,
            apply_search as fn(&mut App),
        ),
    };
    match code {
        KeyCode::Char('/') if !*editing => *editing = true,
        KeyCode::Esc if *editing || !query.is_empty() => {
            *editing = false;
            query.clear();
            filter(app);
        }
        _ if !*editing => return false,
        KeyCode::Enter => *editing = false,
        KeyCode::Down | KeyCode::Up => move_current_selection(app, code == KeyCode::Down),
        KeyCode::Backspace => {
            query.pop();
            filter(app);
        }
        KeyCode::Char(c) => {
            query.push(c);
            filter(app);
        }
        _ => {}
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use azure_core::credentials::{AccessToken, TokenRequestOptions};
    use ratatui::backend::TestBackend;

    const VIEW: Rect = Rect::new(0, 0, 80, 24);

    fn press(app: &mut App, service: &Service, code: KeyCode) -> bool {
        handle_key(app, service, KeyEvent::new(code, KeyModifiers::NONE), VIEW)
    }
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
                press(&mut app, &service, KeyCode::Char('r'));
                finish_list(&mut app, &mut rx).await;
            }
            let should_copy = code == 200 && body.get("value").is_some();
            let _get = Mock::given(method("GET"))
                .and(path("/secrets/key/"))
                .respond_with(ResponseTemplate::new(code).set_body_json(body))
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            press(&mut app, &service, KeyCode::Enter);
            app.apply_event(rx.recv().await.unwrap(), |value| {
                assert!(should_copy, "failed read wrote clipboard");
                clipboard = value;
                Ok(())
            });
            assert_eq!(clipboard, expected);
            assert!(!app.message.as_deref().unwrap().contains("fixture-payload"));
        }
    }

    #[test]
    fn startup_art_keeps_the_filter_live_and_yields_to_discovery_results() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut render = |app: &mut App| {
            terminal.draw(|frame| ui::draw_ui(frame, app)).unwrap();
            terminal.backend().to_string()
        };

        for (result, expected) in [
            (
                Ok(model::Discovery {
                    vaults: vec![
                        ("qa-vault".into(), "https://qa.example".into()),
                        ("production".into(), "https://prod.example".into()),
                    ],
                    failed_subscriptions: 0,
                }),
                "qa-vault",
            ),
            (Err("Discovery failed".into()), "Discovery failed"),
        ] {
            let mut app = App::new();
            let id = app.begin_discovery();
            assert!(render(&mut app).contains("/____Y88b"));
            for code in [KeyCode::Char('/'), KeyCode::Char('q'), KeyCode::Char('a')] {
                assert!(press(&mut app, &service, code));
            }
            let loading = render(&mut app);
            assert!(loading.contains("Filter: qa_"));
            assert!(loading.contains("Discovering vaults"));
            apply_service_event(&mut app, &service, AppEvent::Discovery(id, result), |_| {
                panic!("discovery wrote clipboard");
            });
            let discovered = render(&mut app);
            assert!(!discovered.contains("/____Y88b"));
            assert!(discovered.contains(expected));
            assert!(!discovered.contains("production"));

            app.begin_discovery();
            assert!(!render(&mut app).contains("/____Y88b"));
        }
    }

    #[test]
    fn both_lists_keep_the_filter_visible_and_escape_clears_without_quitting() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut app = App::new();
        app.vaults = vec![
            ("plain".into(), "https://plain.example".into()),
            ("qa-a".into(), "https://qa-a.example".into()),
            ("qa-b".into(), "https://qa-b.example".into()),
        ];
        apply_vault_search(&mut app);
        for code in [
            KeyCode::Char('/'),
            KeyCode::Char('q'),
            KeyCode::Char('a'),
            KeyCode::Down,
            KeyCode::Enter,
        ] {
            assert!(press(&mut app, &service, code));
        }
        assert_eq!(app.screen, AppScreen::VaultSelection);
        assert_eq!(app.vault_search_query, "qa");
        assert_eq!(
            app.displayed_vaults[app.vault_list_state.selected().unwrap()].0,
            "qa-b"
        );
        assert!(!app.vault_search_mode);
        assert!(press(&mut app, &service, KeyCode::Esc));
        assert_eq!(app.displayed_vaults.len(), 3);

        app.enter_vault(("qa-a".into(), "https://qa-a.example".into()));
        app.secrets = vec!["plain".into(), "qa-key".into()];
        apply_search(&mut app);
        let release = KeyEvent::new_with_kind(
            KeyCode::Char('q'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert!(handle_key(&mut app, &service, release, VIEW));
        for code in [
            KeyCode::Char('/'),
            KeyCode::Char('q'),
            KeyCode::Enter,
            KeyCode::Char('/'),
        ] {
            assert!(press(&mut app, &service, code));
        }
        assert!(app.search_mode);
        assert_eq!(app.search_query, "q");
        assert_eq!(app.displayed_secrets, ["qa-key"]);
        assert!(press(&mut app, &service, KeyCode::Esc));
        assert_eq!(app.displayed_secrets, ["plain", "qa-key"]);
        assert!(press(&mut app, &service, KeyCode::Esc));
        assert!(!press(&mut app, &service, KeyCode::Char('q')));
        let interrupt = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(!handle_key(&mut app, &service, interrupt, VIEW));
    }

    #[test]
    fn resize_blocks_blind_delete_but_escape_still_cancels() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut app = App::new();
        let vault = ("qa".into(), "https://qa.example".into());
        app.enter_vault(vault.clone());
        app.open_modal(Modal::ConfirmDelete {
            vault,
            name: "key".into(),
        });
        let tiny = Rect::new(0, 0, 40, 8);
        let yes = KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE);
        assert!(handle_key(&mut app, &service, yes, tiny));
        assert!(matches!(app.modal, Some(Modal::ConfirmDelete { .. })));
        let escape = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(handle_key(&mut app, &service, escape, tiny));
        assert!(app.modal.is_none());
    }

    fn picker_key(app: &mut App, service: &Service) -> bool {
        handle_key(
            app,
            service,
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
            VIEW,
        )
    }

    #[tokio::test]
    async fn picker_copies_only_the_chosen_pair_and_preserves_the_previous_list() {
        let prod_server = MockServer::start().await;
        let qa_server = MockServer::start().await;
        let prod = ("prod-vault".into(), prod_server.uri());
        let qa = ("qa-vault".into(), qa_server.uri());
        for server in [&prod_server, &qa_server] {
            Mock::given(method("GET"))
                .and(path("/secrets"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "value": [{"id": format!("{}/secrets/db-password", server.uri())}]
                })))
                .expect(1)
                .mount(server)
                .await;
        }
        let _get = Mock::given(method("GET"))
            .and(path("/secrets/db-password/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"value": "dummy-prod"})),
            )
            .expect(1)
            .mount_as_scoped(&prod_server)
            .await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service {
            credential: Arc::new(FixtureCredential),
            tx,
        };
        let mut app = App::new();
        app.vaults = vec![prod, qa];
        apply_vault_search(&mut app);

        picker_key(&mut app, &service);
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        assert!(
            terminal
                .backend()
                .to_string()
                .contains("Open a vault to search its secrets")
        );
        press(&mut app, &service, KeyCode::Enter);
        assert!(matches!(app.modal, Some(Modal::Picker(_))));
        press(&mut app, &service, KeyCode::Esc);

        press(&mut app, &service, KeyCode::Enter);
        finish_list(&mut app, &mut rx).await;
        press(&mut app, &service, KeyCode::Char('v'));
        press(&mut app, &service, KeyCode::Down);
        press(&mut app, &service, KeyCode::Enter);
        finish_list(&mut app, &mut rx).await;

        press(&mut app, &service, KeyCode::Char('/'));
        picker_key(&mut app, &service);
        assert!(app.modal.is_none());
        for code in [KeyCode::Char('d'), KeyCode::Char('b'), KeyCode::Enter] {
            press(&mut app, &service, code);
        }
        picker_key(&mut app, &service);
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        let display = terminal.backend().to_string();
        assert!(display.contains("prod-vault / db-password"));
        assert!(display.contains("qa-vault / db-password"));
        press(&mut app, &service, KeyCode::Down);
        press(&mut app, &service, KeyCode::Char('z'));
        press(&mut app, &service, KeyCode::Enter);
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        assert!(
            terminal
                .backend()
                .to_string()
                .contains("No matching secrets")
        );
        press(&mut app, &service, KeyCode::Esc);
        assert_eq!(app.screen, AppScreen::Secrets);
        assert_eq!(app.search_query, "db");
        assert_eq!(app.selected_name().as_deref(), Some("db-password"));

        // The target stays explicit even from the vault list, where no vault is current.
        press(&mut app, &service, KeyCode::Char('v'));
        picker_key(&mut app, &service);
        for c in "prod db".chars() {
            press(&mut app, &service, KeyCode::Char(c));
        }
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        let display = terminal.backend().to_string();
        assert!(display.contains("prod-vault / db-password"));
        assert!(!display.contains("qa-vault / db-password"));
        assert_eq!(prod_server.received_requests().await.unwrap().len(), 1);
        assert_eq!(qa_server.received_requests().await.unwrap().len(), 1);
        assert!(rx.try_recv().is_err());

        press(&mut app, &service, KeyCode::Enter);
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut writes = Vec::new();
        apply_service_event(&mut app, &service, event, |value| {
            writes.push(value);
            Ok(())
        });
        assert_eq!(writes, ["dummy-prod"]);
        assert!(app.modal.is_none());
        assert_eq!(app.screen, AppScreen::VaultSelection);
        assert_eq!(app.vault_list_state.selected(), Some(1));
        assert_eq!(
            app.message.as_deref(),
            Some("Copied 'db-password' from prod-vault")
        );
        assert_eq!(qa_server.received_requests().await.unwrap().len(), 1);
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
        press(&mut app, &service, KeyCode::Enter);
        finish_list(&mut app, &mut rx).await;
        assert_eq!(app.selected_name().as_deref(), Some("key-00"));
        assert!(!app.has_complete_list());
        press(&mut app, &service, KeyCode::Char('d'));
        assert!(app.modal.is_none());
        press(&mut app, &service, KeyCode::Char('v'));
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
