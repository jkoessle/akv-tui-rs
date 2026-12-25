use std::error::Error;
use std::fs::OpenOptions;
use std::time::Duration;

use clipboard::Clipboard;
use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event as CEvent, EventStream, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use crossterm::{
    cursor::Show,
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend, layout::Rect};
use service::Service;
use tokio::sync::mpsc;
use tracing::info;
use tracing_subscriber::{EnvFilter, Registry, fmt, prelude::*};

mod app;
mod azure;
mod catalog;
mod cli;
mod clipboard;
mod config;
mod editor;
mod history;
mod model;
mod preferences;
#[cfg(test)]
mod recording;
mod service;
mod session;
mod ui;

use app::{
    App, EventEffect, Write, apply_search, apply_vault_search, handle_modal_key, move_selection,
};
use model::{AddInputMode, AppEvent, AppScreen, Modal, Scope};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let Some(launch) = cli::run().await? else {
        return Ok(());
    };
    if launch.debug {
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
    let service = Service { tx };
    app.config = launch.config;
    let mut clipboard = Clipboard::new(Duration::from_secs(app.config.security.clipboard_timeout));
    service.discover(&mut app);
    app.pending_search = launch.query;
    app.requested_vault = launch.vault;
    run_terminal(&mut app, &service, rx, &mut clipboard).await?;
    Ok(())
}

async fn run_terminal(
    app: &mut App,
    service: &Service,
    rx: mpsc::UnboundedReceiver<AppEvent>,
    clipboard: &mut Clipboard,
) -> std::io::Result<()> {
    enable_raw_mode()?;
    let result = terminal_events(app, service, rx, clipboard).await;
    let leave_screen = execute!(
        std::io::stdout(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
    let restore_input = disable_raw_mode();
    result.and(leave_screen).and(restore_input)
}

async fn terminal_events(
    app: &mut App,
    service: &Service,
    mut rx: mpsc::UnboundedReceiver<AppEvent>,
    clipboard: &mut Clipboard,
) -> std::io::Result<()> {
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut input = EventStream::new();
    let mut spinner = tokio::time::interval(Duration::from_millis(80));
    spinner.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let result = if std::mem::take(&mut app.clear_clipboard) {
            app.message = Some("Clipboard cleanup requested".into());
            clipboard.clear()
        } else {
            clipboard.tick()
        };
        if let Err(error) = result {
            app.message = Some(error);
        }
        app.countdown = clipboard
            .remaining()
            .map(|time| time.as_secs_f64().ceil() as u64);
        if app.ready_for_index() && app.modal.is_none() && !app.filter_editing() {
            if let Some(query) = app.pending_search.take() {
                service.search(app, query);
            } else if let Some(name) = app.requested_vault.take() {
                if let Some(i) = app
                    .displayed_vaults
                    .iter()
                    .position(|v| v.0.eq_ignore_ascii_case(&name))
                {
                    app.vault_list_state.select(Some(i));
                    let vault = app.displayed_vaults[i].clone();
                    if app.enter_vault(vault.clone()) {
                        service.list(app, vault);
                    }
                } else {
                    app.message = Some(format!("Vault '{name}' not found in this account"));
                }
            }
        }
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
                    Some(CEvent::Paste(text)) => {
                        let text=zeroize::Zeroizing::new(text);
                        if app.modal.as_ref().is_some_and(|modal|ui::modal_area(area,modal).is_some()){
                            app.paste(&text);
                        }
                        break;
                    }
                    Some(CEvent::Resize(..)) => break,
                    Some(_) => {}
                    None => return Ok(()),
                },
                event = rx.recv() => {
                    let Some(event) = event else { return Ok(()) };
                    let mut redraw = apply_service_event(app, service, event, |text|clipboard.copy(text));
                    while let Ok(event) = rx.try_recv() {
                        redraw |= apply_service_event(app, service, event, |text|clipboard.copy(text));
                    }
                    if redraw {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)), if app.countdown.is_some()=>break,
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
    if key.kind == KeyEventKind::Repeat
        && matches!(code, KeyCode::Char('d' | 'y' | 'Y' | 'r'))
        && !app.filter_editing()
        && !matches!(
            app.modal,
            Some(Modal::Edit { .. } | Modal::Add { .. } | Modal::Picker(_))
        )
    {
        return true;
    }
    if app.modal.is_none() {
        app.write_notice = None;
    }
    if !ui::wide(area) {
        app.vault_focus = false;
    }
    if key.modifiers == KeyModifiers::CONTROL {
        match code {
            KeyCode::Char('c') => return request_quit(app),
            KeyCode::Char('x') => app.request_clear(),
            KeyCode::Char('s')
                if app
                    .modal
                    .as_ref()
                    .is_some_and(|m| ui::modal_area(area, m).is_some()) =>
            {
                if let Some(write) = app.submit().and_then(|write| app.confirm(write)) {
                    service.write(app, write);
                }
            }
            _ if app.modal.is_none() && !app.filter_editing() && ui::fits(area) => match code {
                KeyCode::Char('p') => app.open_picker(),
                KeyCode::Char('g') => service.search(app, String::new()),
                KeyCode::Char('f') => app.open_scope(Scope::Favorites, String::new()),
                KeyCode::Char('r') => app.open_scope(Scope::Recent, String::new()),
                _ => {}
            },
            _ => {}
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
            let copy = match (&*modal, code) {
                (Modal::Picker(picker), KeyCode::Enter) => picker
                    .selected()
                    .map(|(vault, name)| (vault.clone(), name.to_owned(), None)),
                (
                    Modal::History {
                        vault,
                        name,
                        versions,
                        state,
                    },
                    KeyCode::Enter,
                ) => state
                    .selected()
                    .and_then(|i| versions.get(i))
                    .map(|version| (vault.clone(), name.clone(), Some(version.id.clone()))),
                _ => None,
            };
            if let Some((vault, name, version)) = copy {
                app.modal = None;
                service.read(app, vault, name, false, version);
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
        KeyCode::Char('q') => return request_quit(app),
        KeyCode::Esc => {
            app.cancel_background();
            return true;
        }
        KeyCode::Tab if ui::wide(area) && app.screen == AppScreen::Secrets => {
            app.vault_focus = !app.vault_focus;
            return true;
        }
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
    match if app.vault_focus {
        AppScreen::VaultSelection
    } else {
        app.screen
    } {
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
            KeyCode::Char('v') if app.vault_focus => app.leave_vault(),
            KeyCode::Char('v') if !app.writing() => service.discover(app),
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
            KeyCode::Char('D') => {
                if let Some(vault) = app.current_vault.clone() {
                    service.history(app, vault, None);
                }
            }
            KeyCode::Char('h') if app.has_complete_list() => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                {
                    service.history(app, vault, Some(name));
                }
            }
            KeyCode::Char('i') => {
                let mut rows = vec![app.health()];
                if let Some(name) = app.selected_name() {
                    rows.push(name.clone());
                    if let Some(meta) = app.metadata(&name) {
                        rows.extend(catalog::details(meta));
                    }
                }
                app.open_modal(Modal::Details {
                    title: "Secret health".into(),
                    rows,
                    offset: 0,
                });
            }
            KeyCode::Char(' ') if app.has_complete_list() => {
                if let (Some(vault), Some(name)) = (&app.current_vault, app.selected_name()) {
                    app.message = Some(match app.prefs.toggle(&vault.1, &name) {
                        Ok(()) if app.prefs.is_favorite(&vault.1, &name) => {
                            format!("Added '{name}' to favorites")
                        }
                        Ok(()) => format!("Removed '{name}' from favorites"),
                        Err(e) => e,
                    });
                }
            }
            KeyCode::Char('a') if app.has_complete_list() && app.may_write() => {
                if let Some(vault) = app.current_vault.clone() {
                    app.open_modal(Modal::Add {
                        vault,
                        name: String::new(),
                        value: Default::default(),
                        reveal: false,
                        input_mode: AddInputMode::Name,
                    });
                }
            }
            KeyCode::Char('d') if app.has_complete_list() => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                    && let Some(write) = app.confirm(Write::Delete { vault, name })
                {
                    service.write(app, write);
                }
            }
            KeyCode::Char('e') | KeyCode::Enter if app.has_complete_list() => {
                if let (Some(vault), Some(name)) = (app.current_vault.clone(), app.selected_name())
                {
                    let edit = code == KeyCode::Char('e');
                    if !edit || app.may_write() {
                        service.read(app, vault, name, edit, None);
                    }
                }
            }
            _ => {}
        },
    }
    true
}

fn request_quit(app: &mut App) -> bool {
    if app.writing() {
        app.message = Some("Change pending · wait for confirmation before quitting".into());
        true
    } else {
        false
    }
}

fn move_current_selection(app: &mut App, down: bool) {
    if app.vault_focus || app.screen == AppScreen::VaultSelection {
        move_selection(&mut app.vault_list_state, app.displayed_vaults.len(), down)
    } else {
        move_selection(&mut app.list_state, app.displayed_secrets.len(), down)
    }
}

fn handle_filter(app: &mut App, code: KeyCode) -> bool {
    let (editing, query, filter) = match if app.vault_focus {
        AppScreen::VaultSelection
    } else {
        app.screen
    } {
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
    use ratatui::backend::TestBackend;

    const VIEW: Rect = Rect::new(0, 0, 80, 24);

    fn press(app: &mut App, service: &Service, code: KeyCode) -> bool {
        handle_key(app, service, KeyEvent::new(code, KeyModifiers::NONE), VIEW)
    }
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[tokio::test]
    async fn copies_are_fresh_with_or_without_refresh_and_failures_leave_clipboard_alone() {
        let server = MockServer::start().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service { tx };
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
            (
                200,
                serde_json::json!({"id":"https://fixture.vault.azure.net/secrets/key/v1","value": "v1"}),
                "v1",
            ),
            (
                200,
                serde_json::json!({"id":"https://fixture.vault.azure.net/secrets/key/v2","value": "v2"}),
                "v2",
            ),
            (
                200,
                serde_json::json!({"id":"https://fixture.vault.azure.net/secrets/key/v2","value": "v2"}),
                "v2",
            ),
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
                        "value": [{"id":"https://fixture.vault.azure.net/secrets/key"}]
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
        let service = Service { tx };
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
        let service = Service { tx };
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
    fn repeat_and_read_only_cannot_start_a_delete() {
        let (tx, _) = mpsc::unbounded_channel();
        let service = Service { tx };
        let mut app = App::new();
        let vault = ("prod".into(), "https://prod.vault.azure.net/".into());
        app.enter_vault(vault.clone());
        let request = app.begin_list(vault);
        app.apply_event(
            AppEvent::ListBatch(request.clone(), vec!["key".into()]),
            |_| unreachable!(),
        );
        app.apply_event(AppEvent::ListFinished(request, Ok(())), |_| unreachable!());
        app.config.security.confirm_deletes = false;
        let repeat =
            KeyEvent::new_with_kind(KeyCode::Char('d'), KeyModifiers::NONE, KeyEventKind::Repeat);
        assert!(handle_key(&mut app, &service, repeat, VIEW));
        app.config.security.read_only = true;
        press(&mut app, &service, KeyCode::Char('d'));
        assert!(app.modal.is_none() && !app.writing());
    }

    #[test]
    fn resize_blocks_blind_delete_but_escape_still_cancels() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let service = Service { tx };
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
                    "value": [{"id":"https://fixture.vault.azure.net/secrets/db-password"}]
                })))
                .expect(1)
                .mount(server)
                .await;
        }
        let _get = Mock::given(method("GET"))
            .and(path("/secrets/db-password/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": "dummy-prod","id":"https://fixture.vault.azure.net/secrets/db-password/v1"})),
            )
            .expect(1)
            .mount_as_scoped(&prod_server)
            .await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let service = Service { tx };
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
            .map(|i| serde_json::json!({"id": format!("https://fixture.vault.azure.net/secrets/key-{i:02}")}))
            .collect::<Vec<_>>();
        let _first = Mock::given(method("GET"))
            .and(path("/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": names, "nextLink": "https://fixture.vault.azure.net/next-page"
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
        let service = Service { tx };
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
