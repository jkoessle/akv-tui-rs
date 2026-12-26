//! Synthetic sessions only. No CLI, live vault, or system clipboard is needed.
use std::{
    io,
    time::{Duration, Instant},
};

use crossterm::{
    cursor::Show,
    event::{
        DisableBracketedPaste, EnableBracketedPaste, Event, EventStream, KeyCode, KeyEventKind,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures::StreamExt;
use ratatui::{
    Terminal,
    backend::{CrosstermBackend, TestBackend},
    layout::Rect,
};
use serde_json::json;
use tokio::sync::mpsc;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

use crate::{
    app::{App, InputMode, Resource},
    azure::Metadata,
    handle_key, handle_paste,
    history::fixture,
    model::{AppEvent, Discovery, Vault, VaultFacts},
    service::Service,
    ui,
};

pub(super) const AREA: Rect = Rect::new(0, 0, 130, 33);

pub(super) fn apply(app: &mut App, event: AppEvent) {
    app.apply_event(event, |_| panic!("unexpected clipboard access"));
}

pub(super) fn discover(app: &mut App, id: u64, entries: Vec<(Vault, VaultFacts)>) {
    let vaults = entries.iter().map(|(vault, _)| vault.clone()).collect();
    apply(app, AppEvent::Progress(id, entries));
    apply(
        app,
        AppEvent::Discovery(
            id,
            Ok(Discovery {
                vaults,
                failed_subscriptions: 0,
            }),
        ),
    );
}

pub(super) fn press(app: &mut App, service: &Service, key: KeyCode) {
    assert!(handle_key(app, service, key.into(), AREA));
}

// The Unix data directory can be redirected per process without changing the
// user's real profile. Windows resolves LocalAppData via the Known Folder API.
#[cfg(unix)]
#[test]
fn offline_privacy() {
    use crate::{config::Config, session::Session};
    use std::{
        env, fs,
        path::{Path, PathBuf},
        process::Command,
    };

    const CHILD: &str = "AKV_PRIVACY_CHILD";
    const LEGACY: &[u8] = br#"[{"tenant":"fixture-tenant","account":"fixture-account","entries":{"favorites":[["https://fixture-vault.vault.azure.net/","legacy-secret"]]}}]"#;
    if env::var_os(CHILD).is_some() {
        let root = env::current_dir().unwrap();
        assert!(dirs::data_local_dir().unwrap().starts_with(&root));
        assert!(dirs::config_dir().unwrap().starts_with(&root));
        crate::init_debug().unwrap();
        let mut app = App::new();
        app.config = Config::load().unwrap();
        let vault: Vault = (
            "fixture-vault".into(),
            "https://fixture-vault.vault.azure.net/".into(),
        );
        let login = |app: &mut App| {
            let id = app.begin_discovery();
            apply(
                app,
                AppEvent::Account(
                    id,
                    Ok(Session::fixture("fixture-tenant", "fixture-account")),
                ),
            );
            discover(
                app,
                id,
                vec![(
                    vault.clone(),
                    VaultFacts {
                        subscription_label: Some("fixture-subscription".into()),
                        ..Default::default()
                    },
                )],
            );
            assert!(app.account.contains("fixture-account"));
            assert!(app.prefs.favorites().is_empty() && app.prefs.recent().is_empty());
            assert_eq!(app.coverage(Instant::now()).fresh, 0);
        };
        login(&mut app);
        assert!(app.enter_vault(vault.clone()));
        let list = app.begin_list(vault.clone());
        let name = "fixture-secret";
        let metadata = Metadata {
            tags: [("owner".into(), "fixture-tag".into())].into(),
            ..Default::default()
        };
        apply(
            &mut app,
            AppEvent::Metadata(list.clone(), vec![(name.into(), metadata)]),
        );
        apply(
            &mut app,
            AppEvent::ListBatch(list.clone(), vec![name.into()]),
        );
        apply(&mut app, AppEvent::ListFinished(list, Ok(())));
        let (tx, _rx) = mpsc::unbounded_channel();
        let service = Service { tx };
        press(&mut app, &service, KeyCode::Char(' '));
        assert!(app.prefs.is_favorite(&vault.1, name));
        let request = app.begin_copy(vault.clone());
        let mut sink = None;
        app.apply_event(
            AppEvent::Copied(request, name.into(), Ok("fixture-value".into())),
            |text| {
                sink = Some(text);
                Ok(())
            },
        );
        assert_eq!(sink.as_deref(), Some("fixture-value"));
        assert_eq!(app.prefs.recent(), &[(vault.1.clone(), name.to_owned())]);

        let refresh = app.begin_list(vault.clone());
        let mut terminal = Terminal::new(TestBackend::new(AREA.width, AREA.height)).unwrap();
        app.start_command("gs fixture-quer");
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        apply(
            &mut app,
            AppEvent::ListFinished(refresh, Err("fixture-response".into())),
        );
        press(&mut app, &service, KeyCode::Char('y'));
        terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
        assert_eq!(app.visible_view().query, "fixture-query");
        assert_eq!(app.coverage(Instant::now()).failed, 1);
        press(&mut app, &service, KeyCode::Enter);
        assert_eq!(app.view().query, "fixture-query");
        login(&mut app);
        assert!(app.view().query.is_empty());
        app.start_command("");
        app.input_key(KeyCode::Up);
        assert!(app.input_text().is_empty());
        app.input_key(KeyCode::Esc);
        assert!(!handle_key(
            &mut app,
            &service,
            KeyCode::Char('q').into(),
            AREA
        ));
        tracing::debug!("offline privacy probe");
        return;
    }

    fn files(dir: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                paths.extend(files(&path));
            }
            paths.push(path);
        }
        paths.sort_unstable();
        paths
    }
    let root = env::temp_dir().join(format!("akv-privacy-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let data = if cfg!(target_os = "macos") {
        root.join("Library/Application Support")
    } else {
        root.join("data")
    };
    let config = root.join("config");
    fs::create_dir_all(data.join("akv")).unwrap();
    fs::create_dir(&config).unwrap();
    let legacy = data.join("akv/preferences.json");
    fs::write(&legacy, LEGACY).unwrap();
    let before = files(&root);
    let child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "navigation_checks::offline_privacy"])
        .current_dir(&root)
        .env(CHILD, "1")
        .env("HOME", &root)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_CONFIG_HOME", &config)
        .env_remove("AKV_CONFIG")
        .output()
        .unwrap();
    let log_path = root.join("azure_tui.log");
    let log = fs::read_to_string(&log_path);
    let after: Vec<_> = files(&root)
        .into_iter()
        .filter(|path| path != &log_path)
        .collect();
    let bytes = fs::read(legacy);
    fs::remove_dir_all(&root).unwrap();
    assert!(
        child.status.success(),
        "{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert_eq!(after, before);
    assert_eq!(bytes.unwrap(), LEGACY);
    let log = log.unwrap();
    assert!(
        log.contains("offline privacy probe"),
        "debug-level diagnostics were not captured"
    );
    assert!(!log.contains("fixture-"), "session marker in debug log");
}

#[test]
#[ignore = "measure optimized local dispatch and rendering with --release --nocapture"]
fn local_latency() {
    use KeyCode::*;
    const N: usize = 100;
    let start = Instant::now();
    let mut app = App::new();
    let (tx, _rx) = mpsc::unbounded_channel();
    let service = Service { tx };
    let id = app.begin_discovery();
    let mut terminal = Terminal::new(TestBackend::new(AREA.width, AREA.height)).unwrap();
    terminal.draw(|frame| ui::draw_ui(frame, &mut app)).unwrap();
    let first = start.elapsed();
    let machine = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|cpu| {
            cpu.lines()
                .find(|line| line.starts_with("model name"))?
                .split_once(':')
                .map(|(_, model)| model.trim().to_owned())
        });
    println!(
        "{} {} {} · 130×33 TestBackend · {N} samples · first frame {first:?}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        machine.as_deref().unwrap_or("")
    );

    app.account = "Northwind".into();
    let entries = (0..1000)
        .map(|i| {
            let team = if i < 500 { "billing" } else { "sales" };
            let name = format!("kv-{team}-prod-{i:04}");
            let uri = format!("https://{name}.example.invalid/");
            ((name, uri), VaultFacts::default())
        })
        .collect();
    // A slow subscription has not returned yet. Completed subscriptions and
    // previously visited vaults are already available for local navigation.
    apply(&mut app, AppEvent::Progress(id, entries));
    for i in 0..1000 {
        let vault = app.vaults[i].clone();
        assert!(app.enter_vault(vault.clone()));
        let request = app.begin_list(vault);
        let names: Vec<_> = (0..50)
            .map(|j| {
                let group = match j {
                    0..5 => "redis",
                    5..10 => "region",
                    _ => "api",
                };
                format!("{group}-key-{j:02}")
            })
            .collect();
        let metadata = names
            .iter()
            .map(|name| (name.clone(), Metadata::default()))
            .collect();
        apply(&mut app, AppEvent::Metadata(request.clone(), metadata));
        apply(&mut app, AppEvent::ListBatch(request.clone(), names));
        apply(&mut app, AppEvent::ListFinished(request, Ok(())));
        assert!(app.back());
    }
    assert_eq!(app.coverage(Instant::now()).fresh, 1000);
    // No sleeps or fixtures in the measured interval. Diff both directions.
    let mut measure = |app: &mut App, label: &str, key, undo, check: fn(&App)| {
        let mut times = Vec::with_capacity(N);
        for i in 0..N + 5 {
            let start = Instant::now();
            press(app, &service, key);
            terminal.draw(|frame| ui::draw_ui(frame, app)).unwrap();
            let elapsed = start.elapsed();
            if i >= 5 {
                times.push(elapsed);
            }
            check(app);
            press(app, &service, undo);
            terminal.draw(|frame| ui::draw_ui(frame, app)).unwrap();
        }
        times.sort_unstable();
        println!("{label} p95 {:?}", times[(N * 95).div_ceil(100) - 1]);
    };
    measure(&mut app, "command entry", Char(':'), Esc, |app| {
        assert_eq!(app.input_mode(), InputMode::Command)
    });
    measure(&mut app, "warm vault", Enter, Char('v'), |app| {
        assert_eq!(app.open_vault().unwrap().0, "kv-billing-prod-0000");
        assert_eq!(app.selected_target().unwrap().name, "api-key-10");
    });
    press(&mut app, &service, Char('/'));
    measure(
        &mut app,
        "filter 1,000 vaults",
        Char('b'),
        Backspace,
        |app| assert_eq!(app.row_count(), 500),
    );
    press(&mut app, &service, Esc);
    app.start_command("gs re");
    assert_eq!(app.total_rows(), 50_000);
    measure(
        &mut app,
        "filter 50,000 secrets",
        Char('d'),
        Backspace,
        |app| assert_eq!(app.row_count(), 5000),
    );
    assert_eq!(app.discovery, Some(id));
    let vaults = app.vaults.clone();
    apply(
        &mut app,
        AppEvent::Discovery(
            id,
            Ok(Discovery {
                vaults,
                failed_subscriptions: 0,
            }),
        ),
    );
    assert_eq!(app.input_text(), "gs re");
    assert_eq!(app.row_count(), 10_000);
    press(&mut app, &service, Enter);
    let selected = app.selected_target().unwrap();
    assert_eq!(selected.vault.0, "kv-billing-prod-0000");
    assert!(selected.name.starts_with("re"));
}

#[tokio::test]
#[ignore = "run in a real PTY with --nocapture; q exits"]
async fn interactive_demo() -> io::Result<()> {
    let mut app = App::new();
    app.config.security.read_only = true;
    let id = app.begin_discovery();
    app.account = "Northwind · demo".into();
    let mut servers = Vec::new();
    let mut entries = Vec::new();
    for name in [
        "kv-billing-prod-we",
        "kv-billing-stage-we",
        "kv-orders-prod-we",
    ] {
        let server = MockServer::start().await;
        let mut secrets = Vec::new();
        for key in ["api-key", "redis-password", "redis-url"] {
            let uri = format!("{}/secrets/{key}", fixture::VAULT);
            secrets.push(
                json!({"id":uri, "attributes":{"enabled":true}, "tags":{"owner":"platform"}}),
            );
            Mock::given(method("GET"))
                .and(path(format!("/secrets/{key}/versions")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value":[
                    {"id":format!("{uri}/v2"),"attributes":{"created":1760000000,"enabled":true}},
                    {"id":format!("{uri}/v1"),"attributes":{"created":1750000000,"enabled":false}}
                ]})))
                .mount(&server)
                .await;
        }
        let delay = if servers.is_empty() {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        };
        Mock::given(method("GET"))
            .and(path("/secrets"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"value":secrets}))
                    .set_delay(delay),
            )
            .mount(&server)
            .await;
        entries.push((
            (name.into(), server.uri()),
            VaultFacts {
                subscription_id: Some("demo".into()),
                subscription_label: Some("Engineering".into()),
                location: Some("westeurope".into()),
                ..Default::default()
            },
        ));
        servers.push(server);
    }
    discover(&mut app, id, entries);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let service = Service { tx };
    let mut input = EventStream::new();
    enable_raw_mode()?;
    let result: io::Result<()> = async {
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
        let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
        loop {
            let area = terminal.draw(|frame| ui::draw_ui(frame, &mut app))?.area;
            tokio::select! {
                input = input.next() => match input.transpose()? {
                    Some(Event::Key(key)) if key.kind != KeyEventKind::Release => {
                        // Only discovery invokes the CLI. Keep this session on loopback.
                        if app.input_mode() == InputMode::Browse && app.modal.is_none()
                            && app.view().resource == Resource::Vaults && key.code == KeyCode::Char('v') {
                            app.message = Some("Offline demo · discovery disabled".into());
                        } else if !handle_key(&mut app, &service, key, area) {
                            break;
                        }
                    }
                    Some(Event::Paste(text)) => handle_paste(&mut app, &text, area),
                    Some(_) => (),
                    None => break,
                },
                Some(event) = rx.recv() => apply(&mut app, event),
            }
        }
        Ok(())
    }.await;
    let leave = execute!(
        io::stdout(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
    let restore = disable_raw_mode();
    result.and(leave).and(restore)?;
    for server in servers {
        for request in server.received_requests().await.unwrap() {
            let route = request.url.path();
            assert!(
                request.method == "GET" && (route == "/secrets" || route.ends_with("/versions")),
                "unexpected request: {route}"
            );
        }
    }
    Ok(())
}
