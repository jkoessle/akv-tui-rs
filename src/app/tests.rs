use super::*;
use crate::model::AddInputMode;
use crossterm::event::KeyCode;

fn loaded(v: Vault) -> App {
    let mut app = App::new();
    app.enter_vault(v.clone());
    let request = app.begin_list(v);
    app.apply_event(
        AppEvent::ListBatch(request.clone(), vec!["key".into()]),
        no_copy,
    );
    app.apply_event(AppEvent::ListFinished(request, Ok(())), no_copy);
    app
}

#[tokio::test]
async fn obsolete_value_fetches_are_aborted_not_only_ignored() {
    for cancel in ["clear", "rediscover", "same view"] {
        let mut app = loaded(vault("a"));
        let request = app.begin_copy(vault("a"));
        let task = tokio::spawn(std::future::pending::<()>());
        app.action_task = Some(task.abort_handle());
        match cancel {
            "clear" => app.request_clear(),
            "rediscover" => {
                app.begin_discovery();
            }
            _ => app.navigate(app.view().clone()),
        }
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap();
        assert!(stopped.unwrap_err().is_cancelled());
        app.apply_event(
            AppEvent::Copied(request, "key".into(), Ok("discard".into())),
            no_copy,
        );
    }
}

#[test]
fn interrupted_cold_list_is_retryable_on_back() {
    let mut app = App::new();
    app.enter_vault(vault("a"));
    let old = app.begin_list(vault("a"));
    app.navigate(View {
        resource: Resource::Global,
        ..Default::default()
    });
    app.back();
    app.apply_event(AppEvent::ListFinished(old, Ok(())), no_copy);
    assert!(!app.has_complete_list() && app.list_label().contains("r to retry"));
}

#[test]
fn write_invalidates_inflight_history_without_erasing_other_deleted_rows() {
    let mut app = loaded(vault("a"));
    let list = app.begin_action(vault("a"));
    app.apply_event(
        AppEvent::Deleted(list, Ok(vec!["old".into(), "other".into()])),
        no_copy,
    );
    let change = app.begin_write(vault("a"));
    let late = app.begin_action(vault("a"));
    app.apply_event(AppEvent::Written(change, "old".into(), Ok(())), no_copy);
    app.apply_event(AppEvent::Deleted(late, Ok(vec!["old".into()])), no_copy);
    assert_eq!(app.deleted, ["other"]);
    let refresh = app.begin_action(vault("a"));
    app.start_filter();
    app.apply_event(
        AppEvent::Deleted(refresh, Ok(vec!["new".into(), "other".into()])),
        no_copy,
    );
    assert_eq!(app.input_mode(), InputMode::Filter);
    assert_eq!(app.deleted, ["new", "other"]);
    app.cancel_input();
    app.back();
    assert_eq!(app.view().resource, Resource::Secrets);
}

#[test]
fn rediscovery_discards_every_old_target() {
    let mut app = App::new();
    app.account = "old-tenant".into();
    let a = vault("a");
    app.vaults.push(a.clone());
    app.prefs.record(&a.1, "key");
    app.prefs.toggle(&a.1, "key");
    app.start_command("gs key");
    let id = app.begin_index(Instant::now()).unwrap().id;
    let copy = app.begin_copy(a.clone());
    app.begin_discovery();
    app.apply_event(
        AppEvent::Indexed(id, a, Ok(vec![("old".into(), Default::default())])),
        no_copy,
    );
    app.apply_event(
        AppEvent::Copied(copy, "key".into(), Ok("discard".into())),
        no_copy,
    );
    assert!(app.prefs.favorites().is_empty() && app.prefs.recent().is_empty());
    assert!(app.vault_secret_cache.is_empty() && app.account.is_empty());
    assert_eq!(app.input_mode(), InputMode::Browse);
    assert!(app.input_text().is_empty());
    assert_eq!(app.row_count(), 0);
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
        AppEvent::Edited(request, "key".into(), Ok(("dummy".into(), "v1".into()))),
        no_copy,
    );
    assert!(app.modal.is_none());
}

#[test]
fn rediscovery_and_clear_invalidate_pending_copies_but_not_edits() {
    let mut app = App::new();
    for rediscover in [false, true] {
        let request = app.begin_copy(vault("a"));
        if rediscover {
            app.begin_discovery();
        } else {
            app.request_clear();
        }
        app.apply_event(
            AppEvent::Copied(request, "old".into(), Ok("discard".into())),
            no_copy,
        );
        assert!(app.prefs.recent().is_empty());
    }
    let edit = app.begin_action(vault("a"));
    app.request_clear();
    app.apply_event(
        AppEvent::Edited(edit, "key".into(), Ok(("dummy".into(), "v1".into()))),
        no_copy,
    );
    assert!(matches!(app.modal, Some(Modal::Edit { .. })));
}

#[test]
fn mismatch_during_write_settles_without_old_identifiers() {
    let mut app = App::new();
    let id = app.begin_discovery();
    app.account = "previous".into();
    let old = app.begin_write(vault("old-vault"));
    app.apply_event(AppEvent::IdentityChanged(id), no_copy);
    assert!(app.writing() && app.account.is_empty());
    app.apply_event(AppEvent::Written(old, "sensitive".into(), Ok(())), no_copy);
    assert!(!app.writing());
    assert!(
        !app.write_notice
            .as_deref()
            .unwrap_or_default()
            .contains("old-vault")
    );
    app.begin_discovery();
    app.account = "new".into();
    app.apply_event(AppEvent::IdentityChanged(id), no_copy);
    assert_eq!(app.account, "new");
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
    assert_eq!(app.message.as_deref(), Some("Copied 'second' from a"));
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
    app.apply_event(AppEvent::ListBatch(old, vec!["late-a-key".into()]), no_copy);
    assert_eq!(app.selected_name(), None);
    assert_eq!(app.message.as_deref(), Some("denied"));
}

#[test]
fn incremental_names_preserve_selection_but_only_completion_promotes_the_cache() {
    let mut app = App::new();
    app.enter_vault(vault("a"));
    let request = app.begin_list(vault("a"));
    app.apply_event(
        AppEvent::ListBatch(
            request.clone(),
            (0..20).map(|i| format!("name-{i:02}")).collect(),
        ),
        no_copy,
    );
    app.move_by(5);
    app.apply_event(
        AppEvent::ListBatch(request.clone(), vec!["earlier".into()]),
        no_copy,
    );
    assert_eq!(app.selected_name().as_deref(), Some("name-05"));
    assert!(app.loading());
    app.apply_event(
        AppEvent::ListFinished(request, Err("page failed".into())),
        no_copy,
    );
    assert!(!app.has_complete_list());
    assert_eq!(app.list_label(), "Secrets — incomplete (r to retry)");

    let request = app.begin_list(vault("a"));
    app.apply_event(
        AppEvent::ListBatch(request.clone(), vec!["complete".into()]),
        no_copy,
    );
    app.apply_event(AppEvent::ListFinished(request, Ok(())), no_copy);
    assert!(app.has_complete_list());
    let refresh = app.begin_list(vault("a"));
    app.apply_event(
        AppEvent::ListBatch(refresh.clone(), vec!["unconfirmed".into()]),
        no_copy,
    );
    app.apply_event(
        AppEvent::ListFinished(refresh, Err("page failed again".into())),
        no_copy,
    );
    assert_eq!(app.secrets, ["complete"]);
    assert_eq!(app.list_label(), "Secrets — stale (r to retry)");
    app.leave_vault();
    assert!(app.enter_vault(vault("a")));
    assert_eq!(app.secrets, ["complete"]);
}

#[test]
fn navigation_keeps_pending_mutation_and_invalidates_only_its_destination() {
    let mut app = App::new();
    app.enter_vault(vault("a"));
    let save = app.begin_write(vault("a"));
    app.leave_vault();
    app.enter_vault(vault("b"));
    let load = app.begin_list(vault("b"));
    app.open_modal(Modal::Help);
    app.apply_event(AppEvent::Written(save, "key".into(), Ok(())), no_copy);
    assert!(!app.writing());
    app.apply_event(AppEvent::ListFinished(load, Ok(())), no_copy);
    assert!(app.write_notice.as_deref().unwrap().contains("a / key"));
    assert!(app.has_complete_list());
    assert!(matches!(app.modal, Some(Modal::Help)));
}

#[test]
fn pasted_newline_cannot_submit_or_change_the_destination() {
    let mut app = loaded(vault("prod"));
    app.open_modal(Modal::Add {
        vault: vault("prod"),
        name: "key".into(),
        value: Default::default(),
        input_mode: AddInputMode::Value,
        reveal: false,
    });
    app.paste("line1\nline2");
    assert!(handle_modal_key(&mut app, KeyCode::Enter).is_none());
    let Some(Write::Set {
        value, expected, ..
    }) = app.submit()
    else {
        panic!()
    };
    assert_eq!(value.as_str(), "line1\nline2\n");
    assert_eq!(expected, None);
}

#[test]
fn stale_index_result_cannot_replace_a_newer_list() {
    let mut app = App::new();
    app.vaults.push(vault("a"));
    app.enter_vault(vault("a"));
    let id = app.begin_index(Instant::now()).unwrap().id;
    let list = app.begin_list(vault("a"));
    app.apply_event(
        AppEvent::ListBatch(list.clone(), vec!["fresh".into()]),
        no_copy,
    );
    app.apply_event(AppEvent::ListFinished(list, Ok(())), no_copy);
    app.apply_event(
        AppEvent::Indexed(id, vault("a"), Ok(vec![("old".into(), Default::default())])),
        no_copy,
    );
    app.navigate(View {
        resource: Resource::Global,
        ..Default::default()
    });
    assert_eq!(app.selected_name().as_deref(), Some("fresh"));
}
#[test]
fn saving_pins_the_vault_that_opened_the_modal() {
    let mut app = loaded(vault("a"));
    app.open_modal(Modal::Edit {
        vault: vault("a"),
        name: "key".into(),
        value: "dummy".into(),
        version: "v1".into(),
        reveal: false,
    });
    app.current_vault = Some(vault("b"));
    let Some(Write::Set {
        vault: destination,
        name,
        ..
    }) = app.submit()
    else {
        panic!("expected a write");
    };
    assert_eq!(destination, vault("a"));
    assert_eq!(name, "key");
}
