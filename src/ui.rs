use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::Line,
    widgets::{Block, Clear, List, ListState, Padding, Paragraph, Wrap},
};
use throbber_widgets_tui::{BRAILLE_SIX, Throbber, WhichUse};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::app::App;
use crate::catalog;
use crate::editor::Editor;
use crate::model::{AddInputMode, AppScreen, Modal, Picker, Scope};

const MIN_WIDTH: u16 = 58;
const MIN_HEIGHT: u16 = 14;
const STARTUP_ART: &str = r"     e      888  /   Y88b      /
    d8b     888 /     Y88b    /
   /Y88b    888/\      Y88b  /
  /  Y88b   888  \      Y888/
 /____Y88b  888   \      Y8/
/      Y88b 888    \      Y";
const HELP: [&str; 12] = [
    "↑/↓ or j/k Move   Enter Open vault / copy secret",
    "/ Filter   Esc Clear / close / cancel loading",
    "Filter: vault: env: sub: is: tag: expires:30d",
    "Ctrl+P Session picker   Ctrl+G Search all vaults",
    "Ctrl+F Favorites   Ctrl+R Recent   Space Star",
    "v Vaults / rediscover   Tab Switch pane (wide)",
    "r Refresh   i Details & health   Ctrl+X Clear clip",
    "h Versions   D Deleted   r Restore / recover",
    "a Add   e Edit   d Delete   y/n Confirm / cancel",
    "Tab Field   F2 Reveal/hide   Enter New line",
    "Ctrl+S Submit   Esc Cancel   Y Protected confirm",
    "q / Ctrl+C Quit",
];

pub fn wide(area: Rect) -> bool {
    area.width >= 112 && area.height >= 20
}

pub fn fits(area: Rect) -> bool {
    area.width >= MIN_WIDTH && area.height >= MIN_HEIGHT
}

pub fn draw_ui(f: &mut Frame<'_>, app: &mut App) {
    let area = f.area();
    if !fits(area) {
        draw_resize(f, area);
        return;
    }
    let split = app.screen == AppScreen::Secrets && wide(area);
    if !split && app.vault_focus {
        app.vault_focus = false;
        app.vault_search_mode = false;
    }
    let [header, rows, progress, status, keys] = Layout::vertical([
        Constraint::Length(if split { 5 } else { 4 }),
        Constraint::Min(1),
        Constraint::Length(u16::from(!app.index_status.is_empty())),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_header(f, header, app, split);
    let hint = if app.screen == AppScreen::VaultSelection {
        draw_vaults(f, rows, app, true);
        "Enter Open   / Filter   Ctrl+P Pick   ? Help"
    } else {
        if split {
            let [vaults, secrets, details] = Layout::horizontal([
                Constraint::Length(28),
                Constraint::Min(40),
                Constraint::Length((area.width / 3).clamp(40, 60)),
            ])
            .areas(rows);
            let vault_focus = app.vault_focus;
            draw_vaults(f, vaults, app, vault_focus);
            draw_secrets(f, secrets, app, !vault_focus);
            draw_metadata(f, details, app);
        } else {
            draw_secrets(f, rows, app, true);
        }
        if split && app.vault_focus {
            "Enter Open vault   Tab Secrets   v Vaults   ? Help"
        } else if !app.has_complete_list() {
            "r Retry   / Filter   v Vaults   Ctrl+P Pick   ? Help"
        } else if split {
            "Enter Copy   / Filter   Tab Vaults   Ctrl+P Pick   Space Star   i Details   h Versions   ? Help"
        } else {
            "Enter Copy   / Filter   v Vaults   Ctrl+P Pick   ? Help"
        }
    };
    let hint = if app.filter_editing() {
        "↑/↓ Select   Enter Apply filter   Esc Clear"
    } else {
        hint
    };
    if !progress.is_empty() {
        f.render_widget(Line::from(app.index_status.as_str()).yellow(), progress);
    }
    let mut status_area = status;
    if app.loading() {
        let spinner = Throbber::default()
            .style(Style::default().fg(Color::Yellow))
            .throbber_set(BRAILLE_SIX)
            .use_type(WhichUse::Spin);
        f.render_stateful_widget(
            spinner,
            Rect::new(status.x, status.y, 1, 1),
            &mut app.throbber_state,
        );
        status_area.x += 2;
        status_area.width -= 2;
    }
    f.render_widget(
        Paragraph::new(
            app.write_notice
                .as_deref()
                .or(app.message.as_deref())
                .unwrap_or_default(),
        )
        .wrap(Wrap { trim: true }),
        status_area,
    );
    f.render_widget(
        Paragraph::new(hint).style(Style::default().fg(Color::Cyan)),
        keys,
    );
    if let Some(modal) = &mut app.modal {
        if let Some(dialog) = modal_area(area, modal) {
            draw_modal(f, dialog, modal, &app.index_status);
        } else {
            f.render_widget(Clear, area);
            draw_resize(f, area);
        }
    }
}

fn draw_header(f: &mut Frame<'_>, area: Rect, app: &App, split: bool) {
    let (vault, query, shown, total) = match if app.vault_focus {
        AppScreen::VaultSelection
    } else {
        app.screen
    } {
        AppScreen::VaultSelection => (
            app.vault_list_state
                .selected()
                .and_then(|i| app.displayed_vaults.get(i)),
            &app.vault_search_query,
            app.displayed_vaults.len(),
            app.vaults.len(),
        ),
        AppScreen::Secrets => (
            app.current_vault.as_ref(),
            &app.search_query,
            app.displayed_secrets.len(),
            app.secrets.len(),
        ),
    };
    let mut title = if app.screen == AppScreen::VaultSelection || app.vault_focus {
        Line::from("Azure Key Vaults")
    } else {
        Line::from(vec![
            "Vault: ".into(),
            vault.map_or("", |v| v.0.as_str()).into(),
        ])
    };
    if app.config.security.read_only {
        title.push_span("  READ ONLY".yellow());
    }
    if app.writing() {
        title.push_span("  WRITING".yellow());
    }
    if let Some(seconds) = app.countdown {
        title.push_span(format!("  Clipboard {seconds}s").cyan());
    }
    let mut context = Line::default();
    if let Some((name, uri)) = vault {
        if app.config.protected(name) {
            context.push_span("PROTECTED  ".red().bold());
        }
        if let Some(env) = app.config.environment(name) {
            context.push_span(env.yellow());
            context.push_span("  ");
        }
        if let Some(subscription) = app.subscriptions.get(uri) {
            context.push_span("Subscription: ");
            context.push_span(subscription.as_str());
        }
    }
    let mut filter = Line::from(vec![
        format!("{shown}/{total}  Filter: ").into(),
        query.as_str().into(),
    ]);
    if app.filter_editing() {
        filter.push_span("_".cyan());
    } else if query.is_empty() {
        filter.push_span("(none)");
    }
    let mut lines = vec![
        title.bold(),
        Line::from(app.account.as_str()),
        context,
        filter,
    ];
    if split {
        lines.push(Line::from(app.health()));
    }
    f.render_widget(Paragraph::new(lines), area);
}

fn highlight(active: bool) -> Style {
    Style::default()
        .fg(if active { Color::Cyan } else { Color::DarkGray })
        .add_modifier(Modifier::BOLD)
}

fn draw_vaults(f: &mut Frame<'_>, area: Rect, app: &mut App, active: bool) {
    let block = Block::bordered()
        .title("Vaults")
        .border_style(highlight(active));
    if app.show_startup_art() && app.displayed_vaults.is_empty() {
        let inner = block.inner(area);
        f.render_widget(block, area);
        let (width, height) = (31, 6);
        let art = Rect::new(
            inner.x + inner.width.saturating_sub(width) / 2,
            inner.y + inner.height.saturating_sub(height) / 2,
            width.min(inner.width),
            height.min(inner.height),
        );
        f.render_widget(Paragraph::new(STARTUP_ART).style(highlight(true)), art);
        return;
    }
    let inner = block.inner(area);
    f.render_widget(block, area);
    let indices = visible(
        &mut app.vault_list_state,
        app.displayed_vaults.len(),
        inner.height,
    );
    for (i, row) in indices.zip(inner.rows()) {
        let (name, uri) = &app.displayed_vaults[i];
        let mut line = row_marker(&app.vault_list_state, i, active);
        line.push_span(name.as_str());
        if app.config.protected(name) {
            line.push_span("  PROTECTED".red());
        }
        if let Some(env) = app.config.environment(name) {
            line.push_span("  ");
            line.push_span(env.yellow());
        }
        if let Some(subscription) = app.subscriptions.get(uri) {
            line.push_span("  ");
            line.push_span(subscription.as_str());
        }
        f.render_widget(line, row);
    }
}

fn row_marker<'a>(state: &ListState, index: usize, active: bool) -> Line<'a> {
    if state.selected() == Some(index) {
        Line::from("› ").style(highlight(active))
    } else {
        Line::from("  ")
    }
}

// Build only visible rows: the cross-vault picker can hold many thousands of names.
fn visible(state: &mut ListState, len: usize, height: u16) -> std::ops::Range<usize> {
    let height = usize::from(height);
    let mut start = state.offset().min(len.saturating_sub(height));
    if let Some(selected) = state.selected() {
        start = start
            .min(selected)
            .max((selected + 1).saturating_sub(height));
    }
    *state.offset_mut() = start;
    start..(start + height).min(len)
}

fn draw_secrets(f: &mut Frame<'_>, area: Rect, app: &mut App, active: bool) {
    let block = Block::bordered()
        .title(app.list_label())
        .border_style(highlight(active));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let indices = visible(
        &mut app.list_state,
        app.displayed_secrets.len(),
        inner.height,
    );
    for (i, row) in indices.zip(inner.rows()) {
        let name = &app.displayed_secrets[i];
        let mut line = row_marker(&app.list_state, i, active);
        if app
            .current_vault
            .as_ref()
            .is_some_and(|vault| app.prefs.is_favorite(&vault.1, name))
        {
            line.push_span("★ ".yellow());
        }
        line.push_span(name.as_str());
        let mut name_area = row;
        if let Some(meta) = app.metadata(name) {
            let status = catalog::status(meta);
            if !status.is_empty() {
                let badge = Line::from(format!("[{status}]")).yellow();
                name_area.width = row.width.saturating_sub(badge.width() as u16 + 1);
                f.render_widget(badge.right_aligned(), row);
            }
        }
        f.render_widget(line, name_area);
    }
}

fn draw_metadata(f: &mut Frame<'_>, area: Rect, app: &App) {
    let block = Block::bordered().title("Metadata · i Details");
    let mut lines = Vec::new();
    if let Some(name) = app
        .list_state
        .selected()
        .and_then(|i| app.displayed_secrets.get(i))
    {
        lines.push(Line::from(name.as_str()).bold());
        if let Some(meta) = app.metadata(name) {
            lines.extend(catalog::details(meta).into_iter().map(Line::from));
        } else {
            lines.push(Line::from("Metadata unavailable"));
        }
    } else {
        lines.push(Line::from("No secret selected"));
    }
    f.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_resize(f: &mut Frame<'_>, area: Rect) {
    f.render_widget(
        Paragraph::new("Resize terminal to continue (Esc to cancel)").wrap(Wrap { trim: true }),
        area,
    );
}

fn name_rows(name: &str, width: u16) -> u16 {
    Line::from(name)
        .width()
        .div_ceil(usize::from(width))
        .clamp(1, usize::from(u16::MAX - 9)) as u16
}

pub fn modal_area(area: Rect, modal: &Modal) -> Option<Rect> {
    if !fits(area) {
        return None;
    }
    let width = (area.width - 2).min(76);
    let height = match modal {
        Modal::Help => HELP.len() as u16 + 2,
        Modal::Picker(_) | Modal::History { .. } | Modal::Deleted { .. } => {
            (area.height - 2).min(18)
        }
        Modal::Details { .. } => (area.height - 2).min(24),
        Modal::ConfirmDelete { name, .. } => name_rows(name, width - 4) + 6,
        Modal::Confirm { write, .. } => {
            let version = write
                .source_version()
                .map_or(0, |id| name_rows(id, width - 4) + 1);
            (name_rows(write.target().1, width - 4) + 6).saturating_add(version)
        }
        Modal::Add { name, .. } | Modal::Edit { name, .. } => {
            let required = name_rows(name, width - 6) + 9;
            required.max((area.height - 4).min(16))
        }
    };
    (height <= area.height).then(|| {
        Rect::new(
            area.x + (area.width - width) / 2,
            area.y + (area.height - height) / 2,
            width,
            height,
        )
    })
}

fn draw_modal(f: &mut Frame<'_>, area: Rect, modal: &mut Modal, index_status: &str) {
    let title = match modal {
        Modal::Help => Line::from("Shortcuts (Esc to close)"),
        Modal::Picker(picker) => Line::from(picker.scope.label()),
        Modal::Add { vault, .. } => Line::from(format!("Add secret — {}", vault.0)),
        Modal::Edit { vault, .. } => Line::from(format!("Edit secret — {}", vault.0)),
        Modal::ConfirmDelete { .. } => Line::from("Confirm delete"),
        Modal::Confirm { write, .. } => Line::from(format!("Confirm {}", write.label())),
        Modal::History { vault, .. } => Line::from(format!("Versions — {}", vault.0)),
        Modal::Deleted { vault, .. } => Line::from(format!("Deleted secrets — {}", vault.0)),
        Modal::Details { title, .. } => Line::from(title.as_str()),
    };
    let block = Block::bordered()
        .title(title)
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    f.render_widget(Clear, area);
    f.render_widget(block, area);
    match modal {
        Modal::Help => f.render_widget(Paragraph::new(Vec::from(HELP.map(Line::from))), inner),
        Modal::Picker(picker) => draw_picker(f, inner, picker, index_status),
        Modal::ConfirmDelete { vault, name } => {
            draw_confirm(f, inner, &vault.0, name, "Delete", None, false);
        }
        Modal::Confirm { write, protected } => {
            let (vault, name) = write.target();
            draw_confirm(
                f,
                inner,
                &vault.0,
                name,
                write.label(),
                write.source_version(),
                *protected,
            );
        }
        Modal::Details { rows, offset, .. } => draw_details(f, inner, rows, offset),
        Modal::History {
            name,
            versions,
            state,
            ..
        } => {
            let [target, rows, selected, keys] = Layout::vertical([
                Constraint::Length(name_rows(name, inner.width)),
                Constraint::Min(1),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .areas(inner);
            f.render_widget(
                Paragraph::new(name.as_str()).wrap(Wrap { trim: false }),
                target,
            );
            if versions.is_empty() {
                f.render_widget("No versions found", rows);
            } else {
                let list = List::new(versions.iter().map(|version| {
                    let status = if version.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    };
                    format!("{}  {status}  {}", version.created, version.id)
                }))
                .highlight_style(highlight(true))
                .highlight_symbol("› ");
                f.render_stateful_widget(list, rows, state);
                if let Some(version) = state.selected().and_then(|i| versions.get(i)) {
                    f.render_widget(
                        Paragraph::new(vec![
                            Line::from(format!("Version: {}", version.id)),
                            Line::from(format!("Created: {}", version.created)),
                            Line::from(format!("Expires: {}", version.expires)),
                        ]),
                        selected,
                    );
                }
            }
            f.render_widget("↑/↓ Select   Enter Copy   r Restore new   Esc Close", keys);
        }
        Modal::Deleted { names, state, .. } => {
            let [rows, selected, keys] = Layout::vertical([
                Constraint::Min(1),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .areas(inner);
            if names.is_empty() {
                f.render_widget("No deleted secrets found", rows);
            } else {
                let list = List::new(names.iter().map(String::as_str))
                    .highlight_style(highlight(true))
                    .highlight_symbol("› ");
                f.render_stateful_widget(list, rows, state);
                if let Some(name) = state.selected().and_then(|i| names.get(i)) {
                    f.render_widget(
                        Paragraph::new(name.as_str()).wrap(Wrap { trim: false }),
                        selected,
                    );
                }
            }
            f.render_widget("↑/↓ Select   r Recover   Esc Close", keys);
        }
        Modal::Add {
            name,
            value,
            reveal,
            input_mode,
            ..
        } => {
            draw_form(f, inner, name, value, *reveal, Some(input_mode));
        }
        Modal::Edit {
            name,
            value,
            reveal,
            ..
        } => {
            draw_form(f, inner, name, value, *reveal, None);
        }
    }
}

fn draw_confirm(
    f: &mut Frame<'_>,
    area: Rect,
    vault: &str,
    name: &str,
    action: &str,
    version: Option<&str>,
    protected: bool,
) {
    let mut lines = vec![
        Line::from(format!("Vault: {vault}")).bold(),
        Line::from(format!("{action} this secret?")),
        Line::from(name),
    ];
    if let Some(version) = version {
        lines.push(Line::from("Source version:"));
        lines.push(Line::from(version));
    }
    if protected {
        lines.push(Line::from("PROTECTED · uppercase Y required").red().bold());
        lines.push(Line::from("Y Confirm   n / Esc Cancel"));
    } else {
        lines.push(Line::default());
        lines.push(Line::from(format!("y {action}   n / Esc Cancel")));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn draw_details(f: &mut Frame<'_>, area: Rect, rows: &[String], offset: &mut u16) {
    let [body, keys] = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
    // Scroll by displayed lines so a single long tag can be read even on a narrow terminal.
    let mut lines = Vec::with_capacity(rows.len());
    for row in rows {
        let mut start = 0;
        let mut width = 0;
        for (i, glyph) in row.grapheme_indices(true) {
            let cells = glyph.width();
            if width + cells > usize::from(body.width) {
                lines.push(Line::from(&row[start..i]));
                start = i;
                width = 0;
            }
            width += cells;
        }
        lines.push(Line::from(&row[start..]));
    }
    let last = lines.len().saturating_sub(usize::from(body.height));
    *offset = usize::from(*offset).min(last) as u16;
    f.render_widget(Paragraph::new(lines).scroll((*offset, 0)), body);
    f.render_widget("↑/↓ Scroll   Esc Close", keys);
}

fn draw_picker(f: &mut Frame<'_>, area: Rect, picker: &mut Picker, index_status: &str) {
    let indexing = picker.scope == Scope::Global && !index_status.is_empty();
    let [query, progress, rows, selected, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(u16::from(indexing)),
        Constraint::Min(1),
        Constraint::Length(4),
        Constraint::Length(1),
    ])
    .areas(area);
    if indexing {
        f.render_widget(Line::from(index_status).yellow(), progress);
    }
    f.render_widget(
        Paragraph::new(Line::from(vec![
            "Find: ".into(),
            picker.query.as_str().into(),
            "_".into(),
        ])),
        query,
    );
    if picker.entries.is_empty() {
        let empty = match picker.scope {
            Scope::Session => "Open a vault to search its secrets",
            Scope::Global => "No indexed secrets",
            Scope::Favorites => "Press Space on a secret to add a favorite",
            Scope::Recent => "No recently copied secrets",
        };
        f.render_widget(empty, rows);
    } else if picker.matches.is_empty() {
        f.render_widget(Paragraph::new("No matching secrets"), rows);
    } else {
        let indices = visible(&mut picker.list_state, picker.matches.len(), rows.height);
        for (i, row) in indices.zip(rows.rows()) {
            let mut line = row_marker(&picker.list_state, i, true);
            line.push_span(picker.entries[picker.matches[i].0].label.as_str());
            f.render_widget(line, row);
        }
        if let Some(&entry) = picker
            .list_state
            .selected()
            .and_then(|index| picker.matches.get(index))
        {
            f.render_widget(
                Paragraph::new(picker.entries[entry.0].label.as_str()).wrap(Wrap { trim: false }),
                selected,
            );
        }
    }
    f.render_widget(Paragraph::new("↑/↓ Select   Enter Copy   Esc Close"), help);
}

fn draw_form(
    f: &mut Frame<'_>,
    area: Rect,
    name: &str,
    value: &Editor,
    reveal: bool,
    input: Option<&AddInputMode>,
) {
    let [name_area, value_area, keys] = Layout::vertical([
        Constraint::Length(name_rows(name, area.width - 2) + 2),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .areas(area);
    let active = Style::default().fg(Color::Yellow);
    let name_style = match input {
        Some(AddInputMode::Name) => active,
        Some(AddInputMode::Value) => Style::default(),
        None => Style::default().fg(Color::DarkGray),
    };
    let value_style = if input == Some(&AddInputMode::Name) {
        Style::default()
    } else {
        active
    };
    let name_title = if input.is_some() {
        "Name"
    } else {
        "Name (read-only)"
    };
    f.render_widget(
        Paragraph::new(name)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(name_title))
            .style(name_style),
        name_area,
    );
    let value_block = Block::bordered()
        .title(if reveal {
            "Value (visible)"
        } else {
            "Value (hidden)"
        })
        .border_style(value_style);
    let editor = value_block.inner(value_area);
    f.render_widget(value_block, value_area);
    value.draw(f, editor, reveal, input != Some(&AddInputMode::Name));
    let hint = if input.is_some() {
        "Tab Field   F2 Reveal/hide   Enter New line"
    } else {
        "F2 Reveal/hide   Enter New line"
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(hint),
            Line::from("Ctrl+S Submit   Esc Cancel"),
        ]),
        keys,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::handle_modal_key;
    use crossterm::event::KeyCode;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn sentinels_are_hidden_until_reveal_and_on_reopen() {
        const VALUE: &str = "sentinel-dummy";
        let vault = ("test-vault".into(), "https://test.example".into());
        let mut app = App::new();
        app.enter_vault(vault.clone());
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut render = |app: &mut App| {
            terminal.draw(|frame| draw_ui(frame, app)).unwrap();
            terminal.backend().to_string()
        };
        for edit in [false, true] {
            let modal = || {
                if edit {
                    Modal::Edit {
                        vault: vault.clone(),
                        name: "key".into(),
                        version: "v1".into(),
                        value: VALUE.into(),
                        reveal: false,
                    }
                } else {
                    Modal::Add {
                        vault: vault.clone(),
                        name: "key".into(),
                        value: VALUE.into(),
                        reveal: false,
                        input_mode: AddInputMode::Value,
                    }
                }
            };
            app.open_modal(modal());
            let hidden = render(&mut app);
            assert!(hidden.contains("Value"));
            assert!(!hidden.contains(VALUE));
            handle_modal_key(&mut app, KeyCode::F(2));
            assert!(render(&mut app).contains(VALUE));
            handle_modal_key(&mut app, KeyCode::Esc);
            app.open_modal(modal());
            assert!(!render(&mut app).contains(VALUE));
        }
    }

    #[test]
    fn wide_metadata_tracks_selection_and_collapses_without_losing_status() {
        use crate::{app::apply_vault_search, azure::Metadata, model::AppEvent};

        let mut app = App::new();
        let vault = ("qa-vault".to_owned(), "https://qa.example".to_owned());
        app.vaults = vec![
            vault.clone(),
            ("other-vault".into(), "https://other.example".into()),
        ];
        apply_vault_search(&mut app);
        app.account = "tester · tenant-qa".into();
        app.subscriptions.insert(vault.1.clone(), "Finance".into());
        app.countdown = Some(17);
        app.enter_vault(vault.clone());
        let request = app.begin_list(vault);
        let meta = Metadata {
            enabled: false,
            tags: [("owner".into(), "payments".into())].into(),
            ..Default::default()
        };
        for event in [
            AppEvent::ListBatch(request.clone(), vec!["api".into(), "database".into()]),
            AppEvent::Metadata(request.clone(), vec![("api".into(), meta)]),
            AppEvent::ListFinished(request, Ok(())),
        ] {
            app.apply_event(event, |_| panic!("list wrote clipboard"));
        }
        let mut terminal = Terminal::new(TestBackend::new(112, 20)).unwrap();
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        let wide = terminal.backend().to_string();
        for text in [
            "other-vault",
            "owner=payments",
            "tenant-qa",
            "Finance",
            "17s",
        ] {
            assert!(wide.contains(text), "missing {text}");
        }
        app.list_state.select(Some(1));
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        assert!(!terminal.backend().to_string().contains("owner=payments"));
        terminal.backend_mut().resize(58, 14);
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        let compact = terminal.backend().to_string();
        assert!(!compact.contains("other-vault"));
        assert!(compact.contains("disabled"));
        assert!(compact.contains("17s"));
    }

    #[test]
    fn protected_delete_shows_full_target_and_uppercase_confirmation_at_minimum_size() {
        let mut app = App::new();
        app.open_modal(Modal::Confirm {
            write: crate::app::Write::Delete {
                vault: ("protected-vault".into(), "https://protected.example".into()),
                name: format!("{}-target-end", "a".repeat(116)),
            },
            protected: true,
        });
        let mut terminal = Terminal::new(TestBackend::new(58, 14)).unwrap();
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        let display = terminal.backend().to_string();
        assert!(display.contains("Vault: protected-vault"));
        assert!(display.contains("target-end"));
        assert!(display.contains("PROTECTED"));
        assert!(display.contains("Y Confirm"));
        assert!(!display.contains("y Delete"));
    }

    #[test]
    fn filter_and_full_delete_target_fit_at_80_by_24() {
        let vault = ("qa-production".into(), "https://qa.example".into());
        let mut app = App::new();
        app.enter_vault(vault.clone());
        app.search_query = "db".into();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        assert!(terminal.backend().to_string().contains("Filter: db"));
        let name = format!("{}-target-end", "database-".repeat(12));
        app.open_modal(Modal::ConfirmDelete { vault, name });
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        let display = terminal.backend().to_string();
        assert!(display.contains("Vault: qa-production"));
        assert!(display.contains("target-end"));
        assert!(display.contains("y Delete   n / Esc Cancel"));
        terminal.backend_mut().resize(40, 8);
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        assert!(
            terminal
                .backend()
                .to_string()
                .contains("Resize terminal to continue")
        );
    }
}
