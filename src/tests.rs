use super::*;
use crate::{
    app::{InputMode, Resource, Row},
    model::Modal,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{backend::TestBackend, layout::Rect};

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
        press(&mut app, &service, KeyCode::Char('c'));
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
        assert!(render(&mut app).contains("Discover"));
        for code in [KeyCode::Char('/'), KeyCode::Char('q'), KeyCode::Char('a')] {
            assert!(press(&mut app, &service, code));
        }
        let loading = render(&mut app);
        assert!(loading.contains("qa"));
        apply_service_event(&mut app, &service, AppEvent::Discovery(id, result), |_| {
            panic!("discovery wrote clipboard");
        });
        let discovered = render(&mut app);
        assert!(discovered.contains(expected));
        assert!(!discovered.contains("production"));

        app.begin_discovery();
        assert!(!render(&mut app).contains("qa-vault"));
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
    app.reconcile_rows();
    for code in [
        KeyCode::Char('/'),
        KeyCode::Char('q'),
        KeyCode::Char('a'),
        KeyCode::Down,
        KeyCode::Enter,
    ] {
        assert!(press(&mut app, &service, code));
    }
    assert_eq!(app.view().resource, Resource::Vaults);
    assert_eq!(app.view().query, "qa");
    assert_eq!(app.cursor(), Some(0));
    assert!(matches!(app.row(0),Some(Row::Vault(v)) if v.0=="qa-a"));
    let repeat = KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Repeat);
    handle_key(&mut app, &service, repeat, VIEW);
    assert_eq!(app.view().resource, Resource::Vaults);
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(app.row_count(), 3);
    app.enter_vault(("qa-a".into(), "https://qa-a.example".into()));
    app.secrets = vec!["plain".into(), "qa-key".into()];
    app.reconcile_rows();
    for code in [
        KeyCode::Char('/'),
        KeyCode::Char('q'),
        KeyCode::Enter,
        KeyCode::Char('/'),
    ] {
        assert!(press(&mut app, &service, code));
    }
    assert_eq!(app.input_mode(), InputMode::Filter);
    assert_eq!(app.row_count(), 1);
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(app.view().query, "q");
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(app.row_count(), 2);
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
    let delete = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL);
    assert!(handle_key(
        &mut app,
        &service,
        KeyEvent {
            kind: KeyEventKind::Repeat,
            ..delete
        },
        VIEW
    ));
    assert!(app.modal.is_none() && !app.writing());
    press(&mut app, &service, KeyCode::Char('d'));
    assert!(matches!(app.modal, Some(Modal::Details { .. })) && !app.writing());
    press(&mut app, &service, KeyCode::Esc);
    app.config.security.read_only = true;
    handle_key(&mut app, &service, delete, VIEW);
    assert!(app.modal.is_none() && !app.writing());
    app.config.security.read_only = false;
    handle_key(&mut app, &service, delete, VIEW);
    assert!(matches!(app.modal, Some(Modal::ConfirmDelete { .. })));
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

#[tokio::test]
async fn cross_vault_versions_bind_the_row_and_restore_the_previous_scope() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let service = Service { tx };
    let mut app = App::new();
    let server = MockServer::start().await;
    let a = ("alpha".into(), "https://alpha.example".into());
    let b = ("bravo".into(), server.uri());
    Mock::given(method("GET")).and(path("/secrets/key/versions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "value":[{"id":"https://fixture.vault.azure.net/secrets/key/v2","attributes":{"enabled":true}}]
        }))).expect(1).mount(&server).await;
    app.vaults = vec![a.clone(), b.clone()];
    for v in [&b, &a] {
        app.enter_vault(v.clone());
        let list = app.begin_list(v.clone());
        app.apply_event(
            AppEvent::ListBatch(list.clone(), vec!["key".into()]),
            |_| unreachable!(),
        );
        app.apply_event(AppEvent::ListFinished(list, Ok(())), |_| unreachable!());
    }
    for ch in ":gs vault:bravo".chars() {
        press(&mut app, &service, KeyCode::Char(ch));
    }
    assert_eq!(app.open_vault(), Some(&a));
    press(&mut app, &service, KeyCode::Enter);
    assert!(app.open_vault().is_none());
    assert!(server.received_requests().await.unwrap().is_empty());
    press(&mut app, &service, KeyCode::Enter);
    let result = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.apply_event(result, |_| panic!("Enter copied a value"));
    assert_eq!(app.open_vault(), Some(&b));
    assert_eq!(
        app.selected_target().unwrap().version.as_deref(),
        Some("v2")
    );
    for ch in ":s key".chars() {
        press(&mut app, &service, KeyCode::Char(ch));
    }
    press(&mut app, &service, KeyCode::Enter);
    assert_eq!(app.selected_target().unwrap().vault, b);
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(
        app.selected_target().unwrap().version.as_deref(),
        Some("v2")
    );
    press(&mut app, &service, KeyCode::Esc);
    assert!(app.open_vault().is_none());
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(app.open_vault(), Some(&a));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn post_restore_refresh_survives_movement_and_filtering() {
    use crate::history::Version;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let service = Service { tx };
    let mut app = App::new();
    let server = MockServer::start().await;
    let vault = ("alpha".into(), server.uri());
    Mock::given(method("GET"))
        .and(path("/secrets/key/versions"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"value":[
                {"id":"https://fixture.vault.azure.net/secrets/key/v3","attributes":{"created":3}},
                {"id":"https://fixture.vault.azure.net/secrets/key/v1","attributes":{"created":1}}
            ]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/secrets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"value":[{"id":"https://fixture.vault.azure.net/secrets/key"}]}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let history = app.begin_action(vault.clone());
    let versions = ["v2", "v1"].map(|v| Version {
        id: v.into(),
        enabled: true,
        created: String::new(),
        expires: String::new(),
    });
    app.apply_event(
        AppEvent::Versions(history, "key".into(), Ok(versions.into())),
        |_| unreachable!(),
    );
    let write = app.begin_write(vault);
    apply_service_event(
        &mut app,
        &service,
        AppEvent::Written(write, "key".into(), Ok(())),
        |_| unreachable!(),
    );
    press(&mut app, &service, KeyCode::Down);
    press(&mut app, &service, KeyCode::Char('/'));
    while app.loading() {
        let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        apply_service_event(&mut app, &service, event, |_| unreachable!());
    }
    assert_eq!(app.input_mode(), InputMode::Filter);
    assert_eq!(app.versions[0].id, "v3");
    press(&mut app, &service, KeyCode::Esc);
    assert_eq!(
        app.selected_target().unwrap().version.as_deref(),
        Some("v1")
    );
    press(&mut app, &service, KeyCode::Char('r'));
    assert!(
        matches!(app.modal,Some(Modal::Confirm{write:app::Write::Restore{ref expected,..},..}) if expected=="v3")
    );
}

#[test]
fn explicit_back_preserves_queued_index_and_shortcuts_cancel_deferred_open() {
    let (tx, _) = mpsc::unbounded_channel();
    let service = Service { tx };
    let mut app = App::new();
    app.begin_discovery();
    app.requested_vault = Some("old".into());
    for c in ['g', 'f'] {
        handle_key(
            &mut app,
            &service,
            KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL),
            VIEW,
        );
    }
    assert!(app.requested_vault.is_none());
    for c in ":back".chars() {
        press(&mut app, &service, KeyCode::Char(c));
    }
    press(&mut app, &service, KeyCode::Enter);
    assert_eq!(app.view().resource, Resource::Vaults);
    assert!(app.index_queued);
    press(&mut app, &service, KeyCode::Esc);
    assert!(!app.index_queued);
}

#[test]
fn pending_write_blocks_rediscovery_and_all_quit_paths() {
    let (tx, _) = mpsc::unbounded_channel();
    let service = Service { tx };
    let mut app = App::new();
    let pending = app.begin_write(("alpha".into(), "https://alpha.example".into()));
    for key in ['v', 'q', ':', 'q'] {
        assert!(press(&mut app, &service, KeyCode::Char(key)));
    }
    assert!(press(&mut app, &service, KeyCode::Enter));
    let interrupt = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert!(handle_key(&mut app, &service, interrupt, VIEW));
    assert!(app.discovery.is_none() && app.writing());
    app.apply_event(
        AppEvent::Written(pending, "key".into(), Ok(())),
        |_| unreachable!(),
    );
    assert!(!handle_key(&mut app, &service, interrupt, VIEW));
}

#[tokio::test]
async fn explicit_copy_uses_the_selected_pair() {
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
    app.reconcile_rows();
    for c in ":gs db".chars() {
        press(&mut app, &service, KeyCode::Char(c));
    }
    assert_eq!(app.row_count(), 0);
    press(&mut app, &service, KeyCode::Esc);
    for i in [0, 1] {
        app.move_by(i);
        press(&mut app, &service, KeyCode::Enter);
        finish_list(&mut app, &mut rx).await;
        press(&mut app, &service, KeyCode::Esc);
    }
    handle_key(
        &mut app,
        &service,
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
        VIEW,
    );
    for c in "prod db".chars() {
        press(&mut app, &service, KeyCode::Char(c));
    }
    assert_eq!(app.row_count(), 1);
    assert_eq!(app.cursor(), None);
    press(&mut app, &service, KeyCode::Enter);
    assert_eq!(app.view().resource, Resource::Global);
    assert_eq!(app.selected_target().unwrap().vault.0, "prod-vault");
    assert_eq!(prod_server.received_requests().await.unwrap().len(), 1);
    assert!(rx.try_recv().is_err());
    press(&mut app, &service, KeyCode::Char('c'));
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
    assert_eq!(app.view().resource, Resource::Global);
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
                    (
                        "another-vault".into(),
                        "https://another-vault.example".into(),
                    ),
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
    app.move_by(1);
    press(&mut app, &service, KeyCode::Enter);
    finish_list(&mut app, &mut rx).await;
    assert_eq!(app.selected_name().as_deref(), Some("key-00"));
    assert!(!app.has_complete_list());
    handle_key(
        &mut app,
        &service,
        KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL),
        VIEW,
    );
    assert!(app.modal.is_none());
    press(&mut app, &service, KeyCode::Char('v'));
    assert_eq!(app.cursor(), Some(1));
    assert!(
        app.message
            .as_deref()
            .unwrap()
            .contains("1 subscription(s) failed")
    );
    assert!(!app.loading(), "going back started a discovery request");
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}
