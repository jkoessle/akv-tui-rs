use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Clear, List, ListItem, Padding, Paragraph, Wrap},
};
use throbber_widgets_tui::{BRAILLE_SIX, Throbber, WhichUse};

use crate::app::App;
use crate::model::{AddInputMode, AppScreen, Modal, Picker};

const MIN_WIDTH: u16 = 58;
const MIN_HEIGHT: u16 = 14;
const STARTUP_ART: &str = r"     e      888  /   Y88b      /
    d8b     888 /     Y88b    /
   /Y88b    888/\      Y88b  /
  /  Y88b   888  \      Y888/
 /____Y88b  888   \      Y8/
/      Y88b 888    \      Y";
const HELP: [&str; 10] = [
    "↑/↓ or j/k    Move selection",
    "/            Edit filter",
    "Esc          Clear filter / close dialog",
    "Enter        Open vault / copy secret",
    "Ctrl+P       Find secrets in vaults opened this session",
    "v            Back to vaults / rediscover",
    "r            Refresh secret names",
    "a / e / d    Add / edit / delete secret",
    "F2           Reveal or hide value while editing",
    "q / Ctrl+C   Quit",
];

pub fn fits(area: Rect) -> bool {
    area.width >= MIN_WIDTH && area.height >= MIN_HEIGHT
}

pub fn draw_ui(f: &mut Frame<'_>, app: &mut App) {
    let area = f.area();
    if !fits(area) {
        draw_resize(f, area);
        return;
    }
    let [header, rows, status, keys] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .areas(area);
    let highlight = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    let hint = match app.screen {
        AppScreen::VaultSelection => {
            draw_header(
                f,
                header,
                format!(
                    "Azure Key Vaults · {}/{}",
                    app.displayed_vaults.len(),
                    app.vaults.len()
                ),
                &app.vault_search_query,
                app.vault_search_mode,
            );
            let block = Block::bordered().title("Vaults");
            if app.show_startup_art() {
                let inner = block.inner(rows);
                f.render_widget(block, rows);
                let (width, height) = (31, 6);
                let area = Rect::new(
                    inner.x + inner.width.saturating_sub(width) / 2,
                    inner.y + inner.height.saturating_sub(height) / 2,
                    width.min(inner.width),
                    height.min(inner.height),
                );
                f.render_widget(Paragraph::new(STARTUP_ART).style(highlight), area);
            } else {
                let list = List::new(
                    app.displayed_vaults
                        .iter()
                        .map(|(name, _)| ListItem::new(name.as_str())),
                )
                .block(block)
                .highlight_style(highlight)
                .highlight_symbol("› ");
                f.render_stateful_widget(list, rows, &mut app.vault_list_state);
            }
            if app.vault_search_mode {
                "↑/↓ Select   Enter Apply filter   Esc Clear"
            } else {
                "Enter Open   / Filter   Ctrl+P Pick   ? Help"
            }
        }
        AppScreen::Secrets => {
            let vault = app
                .current_vault
                .as_ref()
                .map_or("", |vault| vault.0.as_str());
            draw_header(
                f,
                header,
                format!(
                    "Vault: {vault} · {}/{}",
                    app.displayed_secrets.len(),
                    app.secrets.len()
                ),
                &app.search_query,
                app.search_mode,
            );
            let list = List::new(
                app.displayed_secrets
                    .iter()
                    .map(|name| ListItem::new(name.as_str())),
            )
            .block(Block::bordered().title(app.list_label()))
            .highlight_style(highlight)
            .highlight_symbol("› ");
            f.render_stateful_widget(list, rows, &mut app.list_state);
            if app.search_mode {
                "↑/↓ Select   Enter Apply filter   Esc Clear"
            } else if app.has_complete_list() {
                "Enter Copy   / Filter   v Vaults   Ctrl+P Pick   ? Help"
            } else {
                "r Retry   / Filter   v Vaults   Ctrl+P Pick   ? Help"
            }
        }
    };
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
        Paragraph::new(app.message.as_deref().unwrap_or_default()).wrap(Wrap { trim: true }),
        status_area,
    );
    f.render_widget(
        Paragraph::new(hint).style(Style::default().fg(Color::Cyan)),
        keys,
    );
    if let Some(modal) = &mut app.modal {
        if let Some(dialog) = modal_area(area, modal) {
            draw_modal(f, dialog, modal);
        } else {
            f.render_widget(Clear, area);
            draw_resize(f, area);
        }
    }
}

fn draw_header(f: &mut Frame<'_>, area: Rect, title: String, query: &str, editing: bool) {
    let title = Line::styled(title, Style::default().add_modifier(Modifier::BOLD));
    let filter = if editing {
        Line::from(vec!["Filter: ".into(), query.into(), "_".into()])
    } else if query.is_empty() {
        Line::from("Filter: (none)")
    } else {
        Line::from(vec!["Filter: ".into(), query.into()])
    };
    f.render_widget(Paragraph::new(vec![title, filter]), area);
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
        Modal::Picker(_) => (area.height - 2).min(16),
        Modal::ConfirmDelete { name, .. } => name_rows(name, width - 4) + 6,
        Modal::Add { name, .. } | Modal::Edit { name, .. } => name_rows(name, width - 6) + 9,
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

fn draw_modal(f: &mut Frame<'_>, area: Rect, modal: &mut Modal) {
    let title = match modal {
        Modal::Help => "Shortcuts (Esc to close)".into(),
        Modal::Picker(_) => "Quick picker".into(),
        Modal::Add { vault, .. } => format!("Add secret — {}", vault.0),
        Modal::Edit { vault, .. } => format!("Edit secret — {}", vault.0),
        Modal::ConfirmDelete { .. } => "Confirm delete".into(),
    };
    let block = Block::bordered()
        .title(title)
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    f.render_widget(Clear, area);
    f.render_widget(block, area);
    match modal {
        Modal::Help => f.render_widget(Paragraph::new(HELP.map(Line::from).to_vec()), inner),
        Modal::Picker(picker) => draw_picker(f, inner, picker),
        Modal::ConfirmDelete { vault, name } => {
            let [target, name_area, _, choices] = Layout::vertical([
                Constraint::Length(2),
                Constraint::Min(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .areas(inner);
            f.render_widget(
                Paragraph::new(format!("Vault: {}\nDelete this secret?", vault.0)),
                target,
            );
            f.render_widget(
                Paragraph::new(name.as_str()).wrap(Wrap { trim: false }),
                name_area,
            );
            f.render_widget(Paragraph::new("y Delete   n / Esc Cancel"), choices);
        }
        Modal::Add {
            name,
            value,
            reveal,
            input_mode,
            ..
        } => {
            draw_form(f, inner, name, value_text(value, *reveal), Some(input_mode));
        }
        Modal::Edit {
            name,
            value,
            reveal,
            ..
        } => {
            draw_form(f, inner, name, value_text(value, *reveal), None);
        }
    }
}

fn draw_picker(f: &mut Frame<'_>, area: Rect, picker: &mut Picker) {
    let [query, rows, selected, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(4),
        Constraint::Length(1),
    ])
    .areas(area);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            "Find: ".into(),
            picker.query.as_str().into(),
            "_".into(),
        ])),
        query,
    );
    if picker.entries.is_empty() {
        f.render_widget(Paragraph::new("Open a vault to search its secrets"), rows);
    } else if picker.matches.is_empty() {
        f.render_widget(Paragraph::new("No matching secrets"), rows);
    } else {
        let results = List::new(
            picker
                .matches
                .iter()
                .map(|&(index, _)| picker.entries[index].label.as_str()),
        )
        .highlight_symbol("› ")
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
        f.render_stateful_widget(results, rows, &mut picker.list_state);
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

fn draw_form(f: &mut Frame<'_>, area: Rect, name: &str, value: &str, input: Option<&AddInputMode>) {
    let [name_area, value_area, keys] = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(3),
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
    f.render_widget(
        Paragraph::new(value)
            .block(Block::bordered().title("Value"))
            .style(value_style),
        value_area,
    );
    let hint = if input.is_some() {
        "Tab Field   F2 Reveal/hide\nEnter Save   Esc Cancel"
    } else {
        "F2 Reveal/hide   Enter Save   Esc Cancel"
    };
    f.render_widget(Paragraph::new(hint), keys);
}

fn value_text(value: &str, reveal: bool) -> &str {
    if reveal || value.is_empty() {
        value
    } else {
        "••••••••"
    }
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
            assert!(hidden.contains("••••••••"));
            assert!(!hidden.contains(VALUE));
            handle_modal_key(&mut app, KeyCode::F(2));
            assert!(render(&mut app).contains(VALUE));
            handle_modal_key(&mut app, KeyCode::Esc);
            app.open_modal(modal());
            assert!(!render(&mut app).contains(VALUE));
        }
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
