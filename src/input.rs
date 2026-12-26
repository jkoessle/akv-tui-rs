use crate::{
    app::{Action, App, InputMode, Resource, Row, View, Write, handle_modal_key},
    catalog,
    model::{AddInputMode, Modal},
    service::Service,
    ui,
};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::Rect;

pub fn handle_paste(app: &mut App, text: &str, area: Rect) {
    if app
        .modal
        .as_ref()
        .is_some_and(|m| ui::modal_area(area, m).is_some())
    {
        app.paste(text)
    }
}

fn request_quit(app: &mut App) -> bool {
    if app.writing() {
        app.message = Some("Change pending · wait for confirmation before quitting".into());
        true
    } else {
        false
    }
}

fn back(app: &mut App) {
    if app.scanning() {
        app.cancel_index();
        return;
    }
    if app.cancel_action() {
        app.message = Some("Request cancelled".into());
        return;
    }
    if !app.back() && app.discovery.is_some() {
        app.cancel_background()
    }
}

fn confirm(app: &mut App, service: &Service, write: Write) {
    if let Some(write) = app.confirm(write) {
        service.write(app, write)
    }
}

fn history(app: &mut App, service: &Service) {
    if app.view().resource != Resource::Versions
        && let Some(target) = app.selected_target()
        && (app.view().resource != Resource::Secrets || app.has_complete_list())
    {
        service.history(app, target.vault, Some(target.name));
    }
}

fn deleted(app: &mut App, service: &Service) {
    if app.view().resource != Resource::Deleted
        && let Some(v) = app.open_vault().cloned()
    {
        service.history(app, v, None)
    }
}

fn describe(app: &mut App) {
    if app.view().resource == Resource::Secrets && !app.has_complete_list() {
        return;
    }
    let Some(row) = app.cursor().and_then(|i| app.row(i)) else {
        return;
    };
    let (title, rows) = match row {
        Row::Vault(v) => {
            let (_, env, sub) = app.context(v);
            let mut rows = vec![
                format!("Subscription: {sub}"),
                format!("Environment: {env}"),
                format!("Protected: {}", app.classification(v).protected),
            ];
            if let Some(f) = app.facts(v) {
                for (field, val) in [
                    ("Region", &f.location),
                    ("Resource group", &f.resource_group),
                    ("Subscription ID", &f.subscription_id),
                ] {
                    if let Some(val) = val {
                        rows.push(format!("{field}: {val}"))
                    }
                }
            }
            (v.0.clone(), rows)
        }
        Row::Subscription { id, label, count } => (
            label.to_string(),
            vec![format!("Subscription ID: {id}"), format!("Vaults: {count}")],
        ),
        Row::Secret { vault, name } => {
            let mut rows = vec![format!("Vault: {}", vault.0), format!("Name: {name}")];
            if let Some(meta) = app.metadata_for(vault, name) {
                rows.extend(catalog::details(meta))
            } else {
                rows.push("Metadata unavailable".into())
            }
            if app.view().resource == Resource::Secrets {
                rows.push(app.health())
            }
            ("Secret details".into(), rows)
        }
        Row::Version(v) => (
            "Version details".into(),
            vec![
                format!("Version: {}", v.id),
                format!("Enabled: {}", v.enabled),
                format!("Created: {}", v.created),
                format!("Expires: {}", v.expires),
            ],
        ),
        Row::Deleted(name) => (
            "Deleted secret".into(),
            vec![format!("Name: {name}"), "r to request recovery".into()],
        ),
    };
    app.open_modal(Modal::Details {
        title,
        rows,
        offset: 0,
    });
}

fn drill_down(app: &mut App, service: &Service) {
    let Some(row) = app.cursor().and_then(|i| app.row(i)) else {
        return;
    };
    match row {
        Row::Subscription { id, .. } => app.navigate(View {
            resource: Resource::Vaults,
            subscription: Some(id.to_owned()),
            ..Default::default()
        }),
        Row::Vault(v) => {
            let v = v.clone();
            if app.enter_vault(v.clone()) {
                service.list(app, v)
            }
        }
        Row::Secret { .. } => history(app, service),
        Row::Version(_) | Row::Deleted(_) => describe(app),
    }
}

fn refresh_or_restore(app: &mut App, service: &Service) {
    if app.history_refresh.is_some() {
        app.message = Some("Wait for the metadata refresh before writing".into());
        return;
    }
    let Some(vault) = app.open_vault().cloned() else {
        return;
    };
    match app.view().resource {
        Resource::Secrets => service.list(app, vault),
        Resource::Versions => {
            if let (Some(t), Some(latest)) = (app.selected_target(), app.versions.first())
                && let Some(version) = t.version
            {
                confirm(
                    app,
                    service,
                    Write::Restore {
                        vault,
                        name: t.name,
                        version,
                        expected: latest.id.clone(),
                    },
                );
            }
        }
        Resource::Deleted => {
            if let Some(Row::Deleted(name)) = app.cursor().and_then(|i| app.row(i)) {
                confirm(
                    app,
                    service,
                    Write::Recover {
                        vault,
                        name: name.to_owned(),
                    },
                );
            }
        }
        _ => {}
    }
}

fn prompt(app: &mut App, service: &Service, code: KeyCode, area: Rect) -> bool {
    let action = app.input_key(code);
    match action {
        Action::Quit => return request_quit(app),
        Action::Help => app.open_modal(Modal::Help),
        Action::Back => {
            app.back();
        }
        Action::Versions if ui::row_action_fits(area, app) => history(app, service),
        Action::Deleted => deleted(app, service),
        _ => {}
    }
    true
}

pub fn handle_key(app: &mut App, service: &Service, key: KeyEvent, area: Rect) -> bool {
    use KeyCode::*;
    let code = key.code;
    let ctrl = key.modifiers == KeyModifiers::CONTROL;
    if key.kind == KeyEventKind::Release
        || key
            .modifiers
            .intersects(KeyModifiers::ALT | KeyModifiers::SUPER)
        || (!ctrl && key.modifiers.contains(KeyModifiers::CONTROL))
    {
        return true;
    }
    if key.kind == KeyEventKind::Repeat
        && (ctrl
            || code == Enter
            || code == Esc
            || app.input_mode() == InputMode::Browse
                && !matches!(app.modal, Some(Modal::Add { .. } | Modal::Edit { .. }))
                && !matches!(code, Up | Down | PageUp | PageDown | Char('j' | 'k')))
    {
        return true;
    }
    if key.kind == KeyEventKind::Press
        && app.discovery.is_some()
        && (!ctrl || matches!(code, Char('p' | 'r' | 'f')))
    {
        app.requested_vault = None;
    }
    if ctrl && code == Char('c') {
        return request_quit(app);
    }
    if ctrl && code == Char('x') {
        app.request_clear();
        app.message = Some("Clipboard cleanup requested".into());
        return true;
    }
    if let Some(modal) = &app.modal {
        if code == Esc {
            handle_modal_key(app, Esc);
        } else if ui::modal_area(area, modal).is_some() {
            let write = if ctrl && code == Char('s') {
                app.submit().and_then(|w| app.confirm(w))
            } else if !ctrl {
                handle_modal_key(app, code)
            } else {
                None
            };
            if let Some(write) = write {
                service.write(app, write)
            }
        }
        return true;
    }
    if !ui::fits(area)
        && code != Esc
        && !(code == Char('q') && app.input_mode() == InputMode::Browse)
    {
        return true;
    }
    if app.input_mode() != InputMode::Browse {
        if ctrl {
            if code == Char('g') && app.visible_view().resource == Resource::Global {
                service.start_index(app)
            }
            return true;
        }
        return prompt(app, service, code, area);
    }
    app.write_notice = None;
    if ctrl {
        match code {
            Char('p') => {
                app.cancel_action();
                app.start_command("gs ")
            }
            Char('g') => service.start_index(app),
            Char('f' | 'r') => app.navigate(View {
                resource: if code == Char('f') {
                    Resource::Favorites
                } else {
                    Resource::Recent
                },
                ..Default::default()
            }),
            Char('d')
                if app.view().resource == Resource::Secrets && ui::row_action_fits(area, app) =>
            {
                if let Some(t) = app.selected_target() {
                    confirm(
                        app,
                        service,
                        Write::Delete {
                            vault: t.vault,
                            name: t.name,
                        },
                    )
                }
            }
            _ => {}
        }
        return true;
    }
    match code {
        Char('q') => return request_quit(app),
        Esc => back(app),
        Char('?') => app.open_modal(Modal::Help),
        Char(':') => {
            app.cancel_action();
            app.start_command("")
        }
        Char('/') => {
            app.cancel_action();
            app.start_filter()
        }
        Up | Down | Char('j' | 'k') | PageUp | PageDown | Home | End => {
            let page = ui::page_size(area) as isize;
            let delta = match code {
                Home => isize::MIN,
                End => isize::MAX,
                PageUp => -page,
                PageDown => page,
                Up | Char('k') => -1,
                _ => 1,
            };
            app.cancel_action();
            app.move_by(delta);
        }
        Char('v') if app.view().resource != Resource::Vaults => app.leave_vault(),
        Char('v') if !app.writing() => service.discover(app),
        Char('D') => deleted(app, service),
        Char('a') if app.view().resource == Resource::Secrets => {
            if let Some(vault) = app.open_vault().cloned()
                && app.writable_list(&vault)
                && app.may_write()
            {
                app.open_modal(Modal::Add {
                    vault,
                    name: String::new(),
                    value: Default::default(),
                    reveal: false,
                    input_mode: AddInputMode::Name,
                })
            }
        }
        Char('r') if app.view().resource == Resource::Secrets => refresh_or_restore(app, service),
        _ if !ui::row_action_fits(area, app) => {}
        Enter => drill_down(app, service),
        Char('h') => history(app, service),
        Char('i' | 'd') => describe(app),
        Char('r') => refresh_or_restore(app, service),
        Char('c' | 'e' | ' ') => {
            let Some(t) = app.selected_target() else {
                return true;
            };
            let local = app.view().resource == Resource::Secrets;
            if local && !app.has_complete_list() {
                return true;
            }
            match code {
                Char('c') => service.read(app, t.vault, t.name, false, t.version),
                Char('e') if local && app.writable_list(&t.vault) && app.may_write() => {
                    service.read(app, t.vault, t.name, true, None)
                }
                Char(' ') if t.version.is_none() => {
                    let added = app.prefs.toggle(&t.vault.1, &t.name);
                    app.message = Some(
                        if added {
                            "Added to favorites"
                        } else {
                            "Removed from favorites"
                        }
                        .into(),
                    );
                    app.reconcile_rows();
                }
                _ => {}
            }
        }
        _ => {}
    }
    true
}
