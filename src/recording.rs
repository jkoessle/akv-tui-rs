//! Offline capture for assets/demo.py. No credential, service or clipboard clients.
use std::{
    fs,
    io::{BufWriter, Write},
};

use crossterm::event::KeyCode;
use ratatui::{Terminal, backend::TestBackend, style::Modifier};
use time::{Duration, OffsetDateTime};

use crate::{
    app::{App, apply_search},
    azure::Metadata,
    catalog,
    model::{AppEvent, Discovery, Modal, Vault},
    ui,
};

#[test]
#[ignore = "writes synthetic UI frames for assets/demo.py"]
pub fn record_demo() {
    let mut app = App::new();
    let discovery = app.begin_discovery();
    let vaults: Vec<Vault> = [
        "atlas-dev",
        "atlas-stage",
        "atlas-prod",
        "billing-dev",
        "billing-stage",
        "delivery-ci",
        "edge-west",
        "insights-dev",
        "insights-stage",
        "platform-shared",
        "telemetry-dev",
    ]
    .into_iter()
    .map(|name| (name.into(), format!("https://{name}.example.invalid/")))
    .collect();
    app.account = "alex@example.com · Northwind".into();
    event(
        &mut app,
        AppEvent::Progress(discovery, vaults.clone(), "Engineering".into()),
    );
    event(
        &mut app,
        AppEvent::Discovery(
            discovery,
            Ok(Discovery {
                vaults,
                failed_subscriptions: 0,
            }),
        ),
    );

    let now = OffsetDateTime::now_utc();
    // Visit two vaults so the session picker has real cached results from both.
    visit(
        &mut app,
        1,
        now,
        &[
            ("api-signing-key", 63),
            ("service-bus", 80),
            ("webhook-signing-key", 120),
        ],
    );
    visit(
        &mut app,
        0,
        now,
        &[
            ("api-client-id", 0),
            ("api-signing-key", 14),
            ("archive-storage", 90),
            ("billing-webhook", 32),
            ("cache-primary", 76),
            ("cache-secondary", 76),
            ("cdn-origin", 48),
            ("db-migration", -8),
            ("db-reader", 7),
            ("db-writer", 7),
            ("events-publisher", 53),
            ("gateway-client", 0),
            ("legacy-export", -1),
            ("metrics-ingest", 85),
            ("queue-listener", 46),
            ("search-indexer", 21),
            ("service-bus", 120),
            ("storage-backup", 60),
            ("webhook-signing-key", 12),
        ],
    );
    app.list_state.select(Some(1));
    assert_eq!(app.selected_name().as_deref(), Some("api-signing-key"));

    fs::create_dir_all("target/demo-frames").unwrap();
    let mut output = BufWriter::new(fs::File::create("target/demo-frames/frames.jsonl").unwrap());
    let mut terminal = Terminal::new(TestBackend::new(130, 33)).unwrap();
    let mut capture = |app: &mut App, delay: u16| {
        terminal.draw(|frame| ui::draw_ui(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        // Store styled runs, not trimmed text: selection backgrounds and columns matter.
        let mut runs = Vec::new();
        let width = usize::from(buffer.area.width);
        for (y, row) in buffer.content.chunks_exact(width).enumerate() {
            let mut x = 0;
            for run in row.chunk_by(|a, b| a.style() == b.style()) {
                let cell = &run[0];
                let text: String = run.iter().map(|c| c.symbol()).collect();
                runs.push((
                    x,
                    y,
                    run.len(),
                    cell.fg.to_string(),
                    cell.bg.to_string(),
                    cell.modifier.contains(Modifier::BOLD),
                    cell.modifier.contains(Modifier::REVERSED),
                    text,
                ));
                x += run.len();
            }
        }
        serde_json::to_writer(&mut output, &(delay, runs)).unwrap();
        writeln!(output).unwrap();
    };
    capture(&mut app, 250);
    app.search_mode = true;
    capture(&mut app, 45);
    for c in "sign".chars() {
        app.search_query.push(c);
        apply_search(&mut app);
        capture(&mut app, 20);
    }
    app.search_mode = false;
    capture(&mut app, 135);
    let name = app.selected_name().unwrap();
    let mut rows = catalog::details(app.metadata(&name).unwrap());
    rows.push(app.health());
    app.open_modal(Modal::Details {
        title: name,
        rows,
        offset: 0,
    });
    capture(&mut app, 300);
    app.modal = None;
    app.search_query.clear();
    apply_search(&mut app);
    capture(&mut app, 90);
    app.open_picker();
    capture(&mut app, 120);
    for c in "sign".chars() {
        app.picker_key(KeyCode::Char(c));
        capture(&mut app, 20);
    }
    app.picker_key(KeyCode::Down);
    capture(&mut app, 230);
    output.flush().unwrap();
}

fn event(app: &mut App, event: AppEvent) {
    app.apply_event(event, |_| panic!("demo must never use the clipboard"));
}

fn visit(app: &mut App, index: usize, now: OffsetDateTime, items: &[(&str, i64)]) {
    app.vault_list_state.select(Some(index));
    let vault = app.vaults[index].clone();
    app.enter_vault(vault.clone());
    let request = app.begin_list(vault);
    let metadata = items
        .iter()
        .map(|&(name, days)| {
            let meta = Metadata {
                enabled: days >= 0,
                expires: (days != 0).then(|| now + Duration::days(days)),
                created: Some(now - Duration::days(120)),
                updated: Some(now - Duration::days(15)),
                content_type: Some("text/plain".into()),
                tags: [("owner".into(), "platform".into())].into(),
                ..Default::default()
            };
            (name.into(), meta)
        })
        .collect();
    event(app, AppEvent::Metadata(request.clone(), metadata));
    let names = items.iter().map(|&(name, _)| name.into()).collect();
    event(app, AppEvent::ListBatch(request.clone(), names));
    event(app, AppEvent::ListFinished(request, Ok(())));
}
