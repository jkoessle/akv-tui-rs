//! Offline capture for assets/demo.py. No credential, service or clipboard clients.
use std::{
    fs,
    io::{BufWriter, Write},
};

use crossterm::event::KeyCode::{self, Char, Down, Enter, Esc};
use ratatui::{Terminal, backend::TestBackend, style::Modifier};
use time::{Duration, OffsetDateTime};

use crate::{
    app::{App, Resource},
    azure::Metadata,
    model::{AppEvent, Modal, VaultFacts},
    navigation_checks::{AREA, apply, discover, press},
    service::Service,
    ui,
};

#[test]
#[ignore = "writes synthetic UI frames for assets/demo.py"]
pub fn record_demo() {
    let mut app = App::new();
    app.config = toml::from_str(
        r#"
        [security]
        read_only = true
        [[rules]]
        match.name = "*-prod-*"
        environment = "production"
        protected = true
        [[rules]]
        match.name = "*-stage-*"
        environment = "staging"
        [[rules]]
        match.name = "*-dev-*"
        environment = "development"
    "#,
    )
    .unwrap();
    let id = app.begin_discovery();
    app.account = "Alex · Northwind".into();
    let mut entries = Vec::new();
    for team in [
        "atlas", "billing", "delivery", "insights", "orders", "platform",
    ] {
        for (stage, subscription) in [
            ("dev", "Engineering"),
            ("prod", "Operations"),
            ("stage", "Engineering"),
        ] {
            let name = format!("kv-{team}-{stage}-we");
            let uri = format!("https://{name}.example.invalid/");
            let facts = VaultFacts {
                subscription_id: Some(subscription.to_lowercase()),
                subscription_label: Some(subscription.into()),
                location: Some("westeurope".into()),
                ..Default::default()
            };
            entries.push(((name, uri), facts));
        }
    }
    discover(&mut app, id, entries);

    // Prime only previously visited vaults. The rest remain outside coverage.
    let now = OffsetDateTime::now_utc();
    visit(
        &mut app,
        "kv-atlas-dev-we",
        now,
        &[("redis-password", 63), ("redis-url", 0)],
    );
    visit(
        &mut app,
        "kv-orders-stage-we",
        now,
        &[("redis-primary", 45), ("redis-secondary", 45)],
    );
    visit(
        &mut app,
        "kv-billing-prod-we",
        now,
        &[
            ("api-client-id", 0),
            ("api-signing-key", 14),
            ("archive-storage", 90),
            ("billing-webhook", 32),
            ("cdn-origin", 48),
            ("db-migration", -8),
            ("db-reader", 7),
            ("db-writer", 7),
            ("events-publisher", 53),
            ("gateway-client", 0),
            ("legacy-export", -1),
            ("metrics-ingest", 85),
            ("queue-listener", 46),
            ("redis-password", 14),
            ("redis-url", 0),
            ("search-indexer", 21),
            ("service-bus", 120),
            ("storage-backup", 60),
            ("webhook-signing-key", 12),
        ],
    );

    fs::create_dir_all("target/demo-frames").unwrap();
    let mut output = BufWriter::new(fs::File::create("target/demo-frames/frames.jsonl").unwrap());
    let mut terminal = Terminal::new(TestBackend::new(AREA.width, AREA.height)).unwrap();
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
    capture(&mut app, 230);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let service = Service { tx };
    let mut step = |app: &mut App, key: KeyCode, delay| {
        press(app, &service, key);
        capture(app, delay);
    };
    for key in ":v billing prod".chars() {
        step(&mut app, Char(key), 14);
    }
    step(&mut app, Enter, 115);
    assert_eq!(app.view().resource, Resource::Vaults);
    step(&mut app, Enter, 185);
    assert_eq!(app.open_vault().unwrap().0, "kv-billing-prod-we");
    for key in ":s redis".chars() {
        step(&mut app, Char(key), 18);
    }
    step(&mut app, Enter, 115);
    assert_eq!(app.row_count(), 2);
    step(&mut app, Char('d'), 250);
    assert!(matches!(app.modal, Some(Modal::Details { .. })));
    step(&mut app, Esc, 65);
    for key in ":gs redis".chars() {
        step(&mut app, Char(key), 18);
    }
    step(&mut app, Enter, 120);
    assert_eq!(app.view().resource, Resource::Global);
    assert_eq!(app.row_count(), 6);
    step(&mut app, Down, 200);
    assert!(rx.try_recv().is_err());
    output.flush().unwrap();
}

fn visit(app: &mut App, name: &str, now: OffsetDateTime, items: &[(&str, i64)]) {
    let vault = app
        .vaults
        .iter()
        .find(|vault| vault.0 == name)
        .unwrap()
        .clone();
    assert!(app.enter_vault(vault.clone()));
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
    apply(app, AppEvent::Metadata(request.clone(), metadata));
    let names = items.iter().map(|&(name, _)| name.into()).collect();
    apply(app, AppEvent::ListBatch(request.clone(), names));
    apply(app, AppEvent::ListFinished(request, Ok(())));
    assert!(app.back());
}
