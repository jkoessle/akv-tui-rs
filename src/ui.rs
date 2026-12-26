use std::{borrow::Cow, time::Instant};

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Clear, Padding, Paragraph, Wrap},
};
use throbber_widgets_tui::{BRAILLE_SIX, Throbber, WhichUse};
use time::{OffsetDateTime, UtcOffset};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::app::{App, COMMANDS, InputMode, Resource, Row};
use crate::editor::Editor;
use crate::model::{AddInputMode, Modal, Vault};

const BG: Color = Color::Rgb(11, 18, 32);
const INK: Color = Color::Rgb(220, 231, 245);
const DIM: Color = Color::Rgb(149, 169, 197);
const EDGE: Color = Color::Rgb(73, 98, 124);
const CYAN: Color = Color::Rgb(102, 229, 224);
const BLUE: Color = Color::Rgb(133, 186, 255);
const GOLD: Color = Color::Rgb(255, 203, 120);
const PINK: Color = Color::Rgb(255, 144, 158);
const MINT: Color = Color::Rgb(143, 224, 172);

const MIN_WIDTH: u16 = 58;
const MIN_HEIGHT: u16 = 14;
const STARTUP_ART: &str = r"     e      888  /   Y88b      /
    d8b     888 /     Y88b    /
   /Y88b    888/\      Y88b  /
  /  Y88b   888  \      Y888/
 /____Y88b  888   \      Y8/
/      Y88b 888    \      Y";
const LOGO: &str = r"      _
 __ _| | ____   __
/ _` | |/ /\ \ / /
\__,_|_|\_\ \_V_/";
const HELP: [&str; 9] = [
    "↑↓ j/k Move · Home/End · PgUp/PgDn · Esc Back/Cancel",
    ": Command · Tab Complete · ↑↓ Recall · / Filter",
    "Enter Browse results, then Enter Open / describe",
    "c Copy · Ctrl+X Clear · d/i Details · h Versions",
    "Ctrl+P Global · Ctrl+G Index remaining · Space Star",
    "Ctrl+F Favorites · Ctrl+R Recent · v Rediscover",
    "a Add · e Edit · Ctrl+D Delete · D Deleted",
    "r Refresh / restore / recover · q or Ctrl+C Quit",
    "Tab Field · F2 Reveal · Enter New line · Ctrl+S Save",
];

pub fn fits(area: Rect) -> bool {
    area.width >= MIN_WIDTH && area.height >= MIN_HEIGHT
}

// Four context lines, prompt, target, table border + headings, two status lines.
pub fn page_size(area: Rect) -> usize {
    usize::from(area.height.saturating_sub(11))
}

fn safe(text: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if text.contains(unsafe_char) {
        Cow::Owned(text.chars().filter(|&c| !unsafe_char(c)).collect())
    } else {
        Cow::Borrowed(text)
    }
}

fn selected(app: &App) -> Option<Row<'_>> {
    if app.input_mode() != InputMode::Browse || app.modal.is_some() {
        return None;
    }
    app.cursor().and_then(|index| app.row(index))
}

// A long name can be truncated in the table, but never in the focused target.
// Vault names and subscription IDs have dedicated columns even at 58 cells.
fn target(app: &App, width: u16) -> Cow<'_, str> {
    match selected(app) {
        Some(Row::Secret { name, .. } | Row::Deleted(name)) => safe(name),
        Some(Row::Version(version)) => {
            let name = app.visible_view().secret.as_deref().unwrap_or_default();
            if version.id.width() >= usize::from(columns(Resource::Versions, width)[0]) {
                format!("{} / {}", safe(name), safe(&version.id)).into()
            } else {
                safe(name)
            }
        }
        Some(Row::Vault(vault)) => safe(&vault.0),
        Some(Row::Subscription { id, .. }) => safe(id),
        None => "".into(),
    }
}

pub fn row_action_fits(area: Rect, app: &App) -> bool {
    fits(area)
        && app.input_mode() == InputMode::Browse
        && app.modal.is_none()
        && usize::from(name_rows(&target(app, area.width), area.width)) <= page_size(area)
}

pub fn draw_ui(f: &mut Frame<'_>, app: &mut App) {
    let area = f.area();
    f.buffer_mut()
        .set_style(area, Style::default().fg(INK).bg(BG));
    if !fits(area) {
        draw_resize(f, area);
        return;
    }
    let focus = target(app, area.width);
    let lines = name_rows(&focus, area.width);
    if usize::from(lines) > page_size(area) {
        draw_resize(f, area);
        return;
    }
    let [header, prompt, context, table, status] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Length(1),
        Constraint::Length(lines),
        Constraint::Min(4),
        Constraint::Length(2),
    ])
    .areas(area);
    draw_header(f, header, app);
    draw_prompt(f, prompt, context, app, &focus);
    draw_table(f, table, app);
    draw_status(f, status, app);
    if let Some(modal) = &mut app.modal {
        if let Some(dialog) = modal_area(area, modal) {
            draw_modal(f, dialog, modal);
        } else {
            f.render_widget(Clear, area);
            draw_resize(f, area);
        }
    }
}

fn protection(app: &App, vault: &Vault) -> &'static str {
    let class = app.classification(vault);
    if class.uncertain {
        "PROTECTED?"
    } else if class.protected {
        "PROTECTED"
    } else {
        "Standard"
    }
}

fn draw_header(f: &mut Frame<'_>, area: Rect, app: &App) {
    let view = app.visible_view();
    let vault = view.vault.as_ref();
    let scope = if let Some(vault) = vault {
        app.facts(vault)
            .and_then(|facts| {
                facts
                    .subscription_label
                    .as_deref()
                    .or(facts.subscription_id.as_deref())
            })
            .unwrap_or("Unknown subscription")
    } else {
        match view.subscription.as_deref() {
            Some("") => "Unknown subscription",
            Some(id) => id,
            None => "All subscriptions",
        }
    };
    let mut mode = Line::from("Mode     ".fg(DIM));
    if app.config.security.read_only {
        mode.push_span("READ ONLY".fg(GOLD).bold());
    } else {
        mode.push_span("READ / WRITE".fg(MINT));
    }
    let policy = vault.or_else(|| match selected(app) {
        Some(Row::Vault(v) | Row::Secret { vault: v, .. }) => Some(v),
        _ => None,
    });
    if let Some(v) = policy {
        let label = protection(app, v);
        if label != "Standard" {
            mode.push_span("  ");
            mode.push_span(label.fg(PINK).bold());
        }
    }
    if app.writing() {
        mode.push_span(" WRITING".fg(GOLD).bold());
    }
    let rows =
        [
            Line::from(vec!["Context  ".fg(DIM), safe(&app.account).into()]),
            Line::from(vec!["Scope    ".fg(DIM), safe(scope).into()]),
            mode,
            Line::from(vec![
                "Vault    ".fg(DIM),
                Span::raw(safe(vault.map_or("None open", |v| v.0.as_str())))
                    .fg(if vault.is_some() { GOLD } else { DIM }),
            ]),
        ];
    let art = area.width >= 116;
    let end = area.right() - if art { 20 } else { 0 };
    if art {
        f.render_widget(
            Paragraph::new(LOGO).fg(CYAN).bold(),
            Rect::new(end + 1, area.y, 19, 4),
        );
    }
    let keys = shortcuts(app);
    let columns = if end - area.x >= 81 { 2 } else { 1 };
    let start = (end - 21 * columns).max(area.x + 37);
    for (i, (line, row)) in rows.into_iter().zip(area.rows()).enumerate() {
        let mut x = start;
        if i == 1 || i == 2 {
            x = x.max(row.x + line.width().min(usize::from(end - row.x)) as u16);
        }
        f.render_widget(line, Rect::new(row.x, row.y, x - row.x, 1));
        for col in 0..columns {
            let (key, label) = keys[i + usize::from(col) * 4];
            let w = (end - x).min(21);
            if !key.is_empty() && key.width() + label.width() + 3 <= usize::from(w) {
                f.render_widget(
                    Line::from(vec![
                        "<".fg(BLUE),
                        key.fg(BLUE).bold(),
                        "> ".fg(BLUE),
                        label.into(),
                    ]),
                    Rect::new(x, row.y, w, 1),
                );
            }
            x += w;
        }
    }
}

fn shortcuts(app: &App) -> [(&'static str, &'static str); 8] {
    let blank = ("", "");
    if app.modal.is_some() {
        return [blank; 8];
    }
    if app.input_mode() != InputMode::Browse {
        let mut keys = [blank; 8];
        keys[0] = if app.previewing() {
            ("Enter", "Browse")
        } else {
            ("Enter", "Submit")
        };
        keys[1] = ("Esc", "Cancel");
        if app.input_mode() == InputMode::Command {
            keys[2] = ("Tab", "Complete");
            keys[3] = ("↑↓", "History");
        }
        return keys;
    }
    let open = match selected(app) {
        Some(Row::Vault(_)) => ("Enter", "Open vault"),
        Some(Row::Subscription { .. }) => ("Enter", "Scope"),
        Some(Row::Secret { .. })
            if app.visible_view().resource == Resource::Secrets && !app.has_complete_list() =>
        {
            blank
        }
        Some(Row::Secret { .. }) => ("Enter", "Versions"),
        Some(Row::Version(_) | Row::Deleted(_)) => ("Enter", "Details"),
        None => blank,
    };
    let back = if app.scanning() {
        "Cancel scan"
    } else if app.discovery.is_some() {
        "Stop discovery"
    } else {
        "Back"
    };
    [
        open,
        (":", "Command"),
        ("/", "Filter"),
        ("Esc", back),
        ("j/k", "Move"),
        ("?", "Help"),
        (":v", "Vaults"),
        (":gs", "Global"),
    ]
}

fn actions(app: &App) -> &'static str {
    let view = app.visible_view();
    let can_write = !app.config.security.read_only
        && !app.writing()
        && view.vault.as_ref().is_some_and(|v| match view.resource {
            Resource::Secrets => app.writable_list(v),
            Resource::Versions | Resource::Deleted => !app.stale_list(v),
            _ => false,
        });
    let active = app.cursor().is_some();
    match view.resource {
        Resource::Vaults => ":v Vaults  :sub Subscriptions  :gs Global",
        Resource::Subscriptions => ":v All vaults  :gs Global",
        Resource::Secrets if !app.has_complete_list() => "r Retry  v Vaults",
        Resource::Secrets if can_write && active => {
            "c Copy  d Details  a Add  e Edit  Ctrl+D Delete  D Deleted  r Refresh  Space Star"
        }
        Resource::Secrets if can_write => "a Add  D Deleted  r Refresh",
        Resource::Secrets if !active => "D Deleted  r Refresh",
        Resource::Versions if can_write && active => "c Copy version  d Details  r Restore as new",
        Resource::Versions if active => "c Copy version  d Details",
        Resource::Deleted if can_write && active => "d Details  r Recover",
        Resource::Deleted if active => "d Details",
        Resource::Secrets => "c Copy  d Details  r Refresh  D Deleted  Space Star",
        Resource::Global | Resource::Favorites | Resource::Recent if active => {
            "c Copy  d Details  Space Star  h Versions"
        }
        _ => ":v Vaults  :gs Global",
    }
}

fn draw_prompt(f: &mut Frame<'_>, area: Rect, context: Rect, app: &App, focus: &str) {
    let editing = app.input_mode() != InputMode::Browse;
    if editing {
        let prefix = if app.input_mode() == InputMode::Command {
            "COMMAND :"
        } else {
            "FILTER /"
        };
        let text = safe(app.input_text());
        let available = usize::from(area.width) - prefix.len() - 1;
        let mut width = 0;
        let mut start = text.len();
        for (i, glyph) in text.grapheme_indices(true).rev() {
            if width + glyph.width() > available {
                break;
            }
            start = i;
            width += glyph.width();
        }
        f.render_widget(
            Line::from(vec![prefix.fg(CYAN).bold(), text[start..].into()])
                .bg(Color::Rgb(23, 45, 65)),
            area,
        );
        if app.modal.is_none() {
            f.set_cursor_position((area.x + (prefix.len() + width) as u16, area.y));
        }
        let hint = app.input_hint();
        f.render_widget(Span::raw(safe(&hint)).fg(CYAN).bold(), context);
        return;
    }
    let mut prompt = Line::from("BROWSE  ".fg(CYAN).bold()).bg(Color::Rgb(20, 34, 54));
    if app.modal.is_none() {
        prompt.push_span("? Help  ".fg(BLUE));
        let mut keys = actions(app);
        let budget = usize::from(area.width).saturating_sub(prompt.width());
        while keys.len() > budget {
            keys = keys.rsplit_once("  ").map_or("", |(rest, _)| rest);
        }
        prompt.push_span(keys);
    }
    f.render_widget(prompt, area);
    if !focus.is_empty() {
        if focus.width() + 9 > usize::from(context.width) {
            for (part, row) in wrapped(focus, context.width).zip(context.rows()) {
                f.render_widget(part.fg(CYAN).bold(), row);
            }
        } else {
            f.render_widget(
                Line::from(vec!["Target   ".fg(DIM), focus.fg(CYAN).bold()]),
                context,
            );
        }
    } else {
        f.render_widget("Type : for commands or / to filter".fg(DIM), context);
    }
}

// Column widths include a one-cell gutter; zero drops a secondary column.
fn columns(resource: Resource, width: u16) -> [u16; 5] {
    let available = width - 5; // border, cursor and favorite
    let mut widths = match resource {
        Resource::Vaults => {
            let region = if width >= 90 { 15 } else { 0 };
            let env = if width >= 73 { 14 } else { 9 };
            let sub = (available - 25 - region - env - 11).min(32);
            [0, sub, env, region, 11]
        }
        Resource::Subscriptions => [0, 37, 7, 0, 0],
        Resource::Versions => [
            0,
            9,
            if width >= 78 { 21 } else { 11 },
            if width >= 68 { 11 } else { 0 },
            0,
        ],
        Resource::Deleted => [0; 5],
        Resource::Secrets => [
            0,
            9,
            11,
            if width >= 64 { 11 } else { 0 },
            if width >= 74 { 16 } else { 0 },
        ],
        _ => [
            0,
            25,
            9,
            if width >= 72 { 11 } else { 0 },
            if width >= 80 { 12 } else { 0 },
        ],
    };
    widths[0] = available - widths[1..].iter().sum::<u16>();
    widths
}

fn headings(resource: Resource) -> [&'static str; 5] {
    match resource {
        Resource::Vaults => ["VAULT", "SUBSCRIPTION", "ENVIRONMENT", "REGION", "POLICY"],
        Resource::Subscriptions => ["SUBSCRIPTION", "SUBSCRIPTION ID", "VAULTS", "", ""],
        Resource::Secrets => ["SECRET", "STATE", "EXPIRES", "MODIFIED", "OWNER"],
        Resource::Versions => ["VERSION", "STATE", "CREATED", "EXPIRES", ""],
        Resource::Deleted => ["DELETED SECRET", "", "", "", ""],
        _ => ["SECRET", "VAULT", "STATE", "EXPIRES", "OWNER"],
    }
}

fn cells(f: &mut Frame<'_>, row: Rect, widths: [u16; 5], values: [&str; 5], colors: [Color; 5]) {
    let mut x = row.x + 3;
    for ((value, width), color) in values.into_iter().zip(widths).zip(colors) {
        if width != 0 {
            f.render_widget(
                Span::raw(safe(value)).fg(color),
                Rect::new(x, row.y, width - 1, 1),
            );
            x += width;
        }
    }
}

fn draw_row(
    f: &mut Frame<'_>,
    row: Rect,
    widths: [u16; 5],
    app: &App,
    item: Row<'_>,
    now: OffsetDateTime,
) {
    let mut colors = [INK, DIM, DIM, DIM, DIM];
    match item {
        Row::Vault(vault) => {
            let facts = app.facts(vault);
            let sub = facts
                .and_then(|v| {
                    v.subscription_label
                        .as_deref()
                        .or(v.subscription_id.as_deref())
                })
                .unwrap_or("unknown");
            let env = app
                .classification(vault)
                .environment
                .as_deref()
                .unwrap_or("unknown");
            let region = facts
                .and_then(|v| v.location.as_deref())
                .unwrap_or("unknown");
            let policy = protection(app, vault);
            if policy != "Standard" {
                colors[4] = GOLD;
            }
            cells(f, row, widths, [&vault.0, sub, env, region, policy], colors);
        }
        Row::Subscription { label, id, count } => {
            let id = if id.is_empty() { "unknown" } else { id };
            cells(
                f,
                row,
                widths,
                [label, id, &count.to_string(), "", ""],
                colors,
            );
        }
        Row::Secret { vault, name } => {
            if app.prefs.is_favorite(&vault.1, name) {
                f.render_widget("★".fg(GOLD), Rect::new(row.x + 1, row.y, 2, 1));
            }
            let meta = app.metadata_for(vault, name);
            let state = if app.stale_list(vault) {
                "stale"
            } else {
                meta.map_or("unknown", |m| crate::catalog::status_at(m, now))
            };
            let color = match state {
                "enabled" => MINT,
                "expired" | "disabled" => PINK,
                "pending" | "stale" => GOLD,
                _ => DIM,
            };
            let local = app.visible_view().resource == Resource::Secrets;
            let date = |t: OffsetDateTime| t.to_offset(UtcOffset::UTC).date().to_string();
            let expiry = if widths[if local { 2 } else { 3 }] != 0 {
                meta.and_then(|m| m.expires).map(date)
            } else {
                None
            };
            let expiry =
                expiry
                    .as_deref()
                    .unwrap_or(if meta.is_some() { "none" } else { "unknown" });
            let owner = if widths[4] > 0 {
                meta.and_then(|m| m.tags.get("owner"))
                    .map_or("—", String::as_str)
            } else {
                ""
            };
            if local {
                let updated = if widths[3] > 0 {
                    meta.and_then(|m| m.updated).map(date)
                } else {
                    None
                };
                colors[1] = color;
                cells(
                    f,
                    row,
                    widths,
                    [
                        name,
                        state,
                        expiry,
                        updated.as_deref().unwrap_or("unknown"),
                        owner,
                    ],
                    colors,
                );
            } else {
                colors[2] = color;
                cells(
                    f,
                    row,
                    widths,
                    [name, &vault.0, state, expiry, owner],
                    colors,
                );
            }
        }
        Row::Version(v) => {
            let (state, color) = if v.enabled {
                ("enabled", MINT)
            } else {
                ("disabled", PINK)
            };
            colors[1] = color;
            let created = if v.created.is_empty() {
                "unknown"
            } else {
                &v.created
            };
            let expiry = if v.expires.is_empty() {
                "none"
            } else {
                &v.expires
            };
            cells(f, row, widths, [&v.id, state, created, expiry, ""], colors);
        }
        Row::Deleted(name) => cells(f, row, widths, [name, "", "", "", ""], colors),
    }
}

fn draw_table(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let view = app.visible_view();
    let resource = view.resource;
    let label = match resource {
        Resource::Vaults => "Vaults",
        Resource::Subscriptions => "Subscriptions",
        Resource::Secrets => app.list_label(),
        Resource::Global => "Global secrets",
        Resource::Favorites => "Favorites",
        Resource::Recent => "Recent",
        Resource::Versions => "Versions",
        Resource::Deleted => "Deleted secrets",
    };
    let count = app.row_count();
    let mut title = Line::from(vec![
        " ".into(),
        label.fg(CYAN).bold(),
        format!("  {count}/{} ", app.total_rows()).fg(INK),
    ]);
    if matches!(resource, Resource::Versions | Resource::Deleted)
        && view.vault.as_ref().is_some_and(|v| app.stale_list(v))
    {
        title.push_span("stale · refresh vault ".fg(GOLD));
    }
    if !view.query.is_empty() {
        title.push_span("/".fg(GOLD));
        title.push_span(Span::raw(safe(&view.query)).fg(GOLD));
        title.push_span(" ");
    }
    let c = app.coverage(Instant::now());
    let mut coverage = Line::from(
        format!(
            " {}/{} indexed  {} failed  {} stale ",
            c.fresh, c.total, c.failed, c.stale
        )
        .fg(if c.failed + c.stale > 0 { GOLD } else { DIM }),
    );
    if app.index_queued {
        coverage.push_span(" Index queued ".fg(GOLD));
    } else if app.scanning() {
        coverage.push_span(" Indexing ".fg(GOLD));
    } else if app.input_mode() == InputMode::Browse || resource == Resource::Global {
        coverage.push_span(" Ctrl+G index ".fg(BLUE));
    }
    let block = Block::bordered()
        .border_style(Style::default().fg(EDGE))
        .title(title.centered())
        .title_bottom(coverage);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let body = Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1);
    let widths = columns(resource, area.width);
    cells(f, inner, widths, headings(resource), [BLUE; 5]);
    if count == 0 {
        if resource == Resource::Vaults && app.show_startup_art() && body.height >= 6 {
            f.render_widget(
                Paragraph::new(STARTUP_ART).fg(CYAN).bold(),
                body.centered(Constraint::Length(32), Constraint::Length(6)),
            );
            return;
        }
        let message = match resource {
            Resource::Global if c.fresh == 0 => "No fresh lists · Ctrl+G to index vaults",
            Resource::Favorites if view.query.is_empty() => "Space on a secret to add a favorite",
            Resource::Recent if view.query.is_empty() => "No recently copied secrets",
            Resource::Secrets if !app.has_complete_list() => app.list_label(),
            Resource::Vaults if app.discovery.is_some() => "Discovering vaults…",
            _ if app.input_mode() != InputMode::Browse => "No matches · edit your search",
            _ => "No matches · / Filter or Esc Back",
        };
        f.render_widget(Line::from(message).fg(DIM).centered(), body);
        return;
    }
    // Only request rows in this viewport, never materialize the full catalog.
    let height = usize::from(body.height);
    let mut start = app.offset().min(count.saturating_sub(height));
    let cursor = app
        .cursor()
        .filter(|_| app.input_mode() == InputMode::Browse && app.modal.is_none());
    if let Some(index) = cursor {
        start = start.min(index).max((index + 1).saturating_sub(height));
        app.set_offset(start);
    }
    let now = OffsetDateTime::now_utc();
    for (index, row) in (start..count).zip(body.rows()) {
        if let Some(item) = app.row(index) {
            draw_row(f, row, widths, app, item, now);
            if cursor == Some(index) {
                f.render_widget("›", Rect::new(row.x, row.y, 1, 1));
                f.buffer_mut()
                    .set_style(row, Style::default().fg(BG).bg(CYAN).bold());
            }
        }
    }
}

fn draw_status(f: &mut Frame<'_>, area: Rect, app: &mut App) {
    let mut body = area;
    if app.loading() {
        let spinner = Throbber::default()
            .style(Style::default().fg(GOLD))
            .throbber_set(BRAILLE_SIX)
            .use_type(WhichUse::Spin);
        f.render_stateful_widget(
            spinner,
            Rect::new(area.x, area.y, 1, 1),
            &mut app.throbber_state,
        );
        body.x += 2;
        body.width -= 2;
    }
    if let Some(seconds) = app.countdown {
        let clip = format!("Clipboard {seconds}s");
        let width = clip.len() as u16;
        body.width -= width + 1;
        f.render_widget(
            clip.fg(CYAN).bold(),
            Rect::new(area.right() - width, area.y, width, 1),
        );
    }
    let primary = app
        .write_notice
        .as_deref()
        .or(app.message.as_deref())
        .unwrap_or_default();
    let discovery = app.discovery_message.as_str();
    let secondary =
        if app.discovery.is_some() || app.index_status.is_empty() || app.discovery_incomplete {
            discovery
        } else {
            app.index_status.as_str()
        };
    let message = Line::from(safe(primary)).fg(if app.write_notice.is_some() {
        GOLD
    } else {
        INK
    });
    if !secondary.is_empty() && secondary != primary && app.write_notice.is_none() {
        f.render_widget(message, Rect::new(body.x, body.y, body.width, 1));
        f.render_widget(
            Span::raw(safe(secondary)).fg(GOLD),
            Rect::new(body.x, body.y + 1, body.width, 1),
        );
    } else {
        f.render_widget(Paragraph::new(message).wrap(Wrap { trim: true }), body);
    }
}

fn draw_resize(f: &mut Frame<'_>, area: Rect) {
    f.render_widget(
        Paragraph::new("Resize terminal to continue (Esc to cancel)").wrap(Wrap { trim: true }),
        area,
    );
}

// Hard wrap identities: the exact same lines drive eligibility and rendering.
fn wrapped(mut text: &str, width: u16) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let mut cells = 0;
        let mut end = text.len();
        for (i, glyph) in text.grapheme_indices(true) {
            cells += glyph.width();
            if cells > usize::from(width) {
                end = i;
                break;
            }
        }
        let (line, rest) = text.split_at(end);
        text = rest;
        Some(line)
    })
}

fn name_rows(name: &str, width: u16) -> u16 {
    wrapped(name, width)
        .count()
        .clamp(1, usize::from(u16::MAX - 9)) as u16
}

pub fn modal_area(area: Rect, modal: &Modal) -> Option<Rect> {
    if !fits(area) {
        return None;
    }
    let width = (area.width - 2).min(76);
    let height = match modal {
        Modal::Help => area.height.min((HELP.len() + COMMANDS.len() + 3) as u16),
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

fn draw_modal(f: &mut Frame<'_>, area: Rect, modal: &mut Modal) {
    let title = match modal {
        Modal::Help => Line::from("Shortcuts (Esc to close)"),
        Modal::Add { vault, .. } => Line::from(format!("Add secret — {}", safe(&vault.0))),
        Modal::Edit { vault, .. } => Line::from(format!("Edit secret — {}", safe(&vault.0))),
        Modal::ConfirmDelete { .. } => Line::from("Confirm delete"),
        Modal::Confirm { write, .. } => Line::from(format!("Confirm {}", write.label())),
        Modal::Details { title, .. } => Line::from(safe(title)),
    };
    let block = Block::bordered()
        .title(title.fg(CYAN).bold())
        .style(Style::default().fg(INK).bg(BG))
        .border_style(Style::default().fg(BLUE))
        .padding(Padding::horizontal(1));
    let inner = block.inner(area);
    f.render_widget(Clear, area);
    f.render_widget(block, area);
    match modal {
        Modal::Help => draw_help(f, inner),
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

fn draw_help(f: &mut Frame<'_>, area: Rect) {
    let mut lines: Vec<Line<'_>> = HELP.into_iter().map(Line::from).collect();
    let remaining = usize::from(area.height) - lines.len();
    let full = remaining > COMMANDS.len();
    if remaining > 3 {
        lines.push(Line::from("Filters: vault: sub: env: is: expires: tag:").fg(GOLD));
    }
    let mut commands = Line::default();
    for &(long, alias, description) in COMMANDS {
        let names = if alias.is_empty() {
            format!(":{long}")
        } else {
            format!(":{long} :{alias}")
        };
        if full {
            lines.push(Line::from(vec![
                format!("{names:<21}").fg(CYAN),
                description.into(),
            ]));
        } else {
            if commands.width() + names.len() > usize::from(area.width) {
                lines.push(std::mem::take(&mut commands));
            }
            commands.push_span(names.fg(CYAN));
            commands.push_span("  ");
        }
    }
    if !full {
        lines.push(commands);
    }
    f.render_widget(Paragraph::new(lines), area);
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
        Line::from(format!("Vault: {}", safe(vault))).bold(),
        Line::from(format!("{action} this secret?")),
    ];
    let name = safe(name);
    let version = version.map(safe);
    lines.extend(wrapped(&name, area.width).map(Line::from));
    if let Some(version) = &version {
        lines.push(Line::from("Source version:"));
        lines.extend(wrapped(version, area.width).map(Line::from));
    }
    if protected {
        lines.push(
            Line::from("PROTECTED · uppercase Y required")
                .fg(PINK)
                .bold(),
        );
        lines.push(Line::from("Y Confirm   n / Esc Cancel"));
    } else {
        lines.push(Line::default());
        lines.push(Line::from(format!("y {action}   n / Esc Cancel")));
    }
    f.render_widget(Paragraph::new(lines), area);
}

fn draw_details(f: &mut Frame<'_>, area: Rect, rows: &[String], offset: &mut u16) {
    let [body, keys] = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(area);
    // Scroll by displayed lines so a single long tag can be read even on a narrow terminal.
    let clean: Vec<_> = rows.iter().map(|row| safe(row)).collect();
    let lines: Vec<_> = clean
        .iter()
        .flat_map(|row| wrapped(row, body.width))
        .map(Line::from)
        .collect();
    let last = lines.len().saturating_sub(usize::from(body.height));
    *offset = usize::from(*offset).min(last) as u16;
    f.render_widget(Paragraph::new(lines).scroll((*offset, 0)), body);
    f.render_widget("↑/↓ Scroll   Esc Close", keys);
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
    let active = Style::default().fg(GOLD);
    let name_style = match input {
        Some(AddInputMode::Name) => active,
        Some(AddInputMode::Value) => Style::default(),
        None => Style::default().fg(DIM),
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
    use crate::azure::Metadata;
    use crate::model::AppEvent;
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

    fn frame(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw_ui(frame, app)).unwrap();
        terminal.backend().to_string()
    }

    fn populated(name: &str) -> App {
        let mut app = App::new();
        let vault = ("prod-vault".to_owned(), "https://prod.example".to_owned());
        app.vaults = vec![
            vault.clone(),
            ("other-vault".into(), "https://other.example".into()),
        ];
        app.account = "東京 · tenant-qa".into();
        app.enter_vault(vault.clone());
        let request = app.begin_list(vault);
        let meta = Metadata {
            enabled: false,
            tags: [("owner".into(), "ops\u{1b}\nteam".into())].into(),
            ..Default::default()
        };
        for event in [
            AppEvent::ListBatch(request.clone(), vec![name.into()]),
            AppEvent::Metadata(request.clone(), vec![(name.into(), meta)]),
            AppEvent::ListFinished(request, Ok(())),
        ] {
            app.apply_event(event, |_| panic!("list wrote clipboard"));
        }
        app
    }

    #[test]
    fn startup_art_keeps_the_k_aligned_when_centered() {
        let mut app = App::new();
        app.begin_discovery();
        for (width, height, column) in [(58, 17, 24), (80, 24, 35)] {
            let display = frame(&mut app, width, height);
            let stem: Vec<_> = display
                .lines()
                .filter_map(|row| row.split_once('│')?.1.find("888"))
                .collect();
            assert_eq!(stem, [column; 6], "{display}");
        }
    }

    #[test]
    fn guided_global_scope() {
        let mut app = populated("db-password");
        app.config.security.read_only = true;
        app.countdown = Some(17);
        app.start_command("gs db");
        for (width, height) in [(130, 33), (80, 24), (58, 14)] {
            let display = frame(&mut app, width, height);
            for text in [
                "COMMAND :gs db",
                "1/2",
                "Ctrl+G",
                "None open",
                "READ ONLY",
                "17s",
                "db-password",
                "prod-vault",
                "disabled",
                "東京",
            ] {
                assert!(display.contains(text), "missing {text}: {display}");
            }
            assert!(!display.contains('›'));
            assert!(!row_action_fits(Rect::new(0, 0, width, height), &app));
            if width >= 80 {
                assert!(display.contains("opsteam"));
            }
        }
        app.input_key(KeyCode::Enter);
        let display = frame(&mut app, 58, 14);
        assert!(display.contains('›') && display.contains("Versions"));
        assert!(!display.contains("Ctrl+D"));
    }

    #[test]
    fn failed_refresh_keeps_identity_but_drops_write_hints() {
        let mut app = populated(&format!("{}-last", "x".repeat(122)));
        let request = app.begin_list(app.open_vault().unwrap().clone());
        app.apply_event(
            AppEvent::ListFinished(request, Err("Refresh failed".into())),
            |_| panic!("refresh wrote clipboard"),
        );
        let display = frame(&mut app, 58, 14);
        assert!(display.contains("-last") && display.contains("prod-vault"));
        assert!(display.contains("stale") && display.contains("failed"));
        assert!(!display.contains("Ctrl+D"));
        assert!(row_action_fits(Rect::new(0, 0, 58, 14), &app));
        assert!(!row_action_fits(Rect::new(0, 0, 40, 8), &app));
    }

    #[test]
    fn narrow_status_prioritizes_diagnostics_over_identifiers_and_scan_cancellation() {
        use crate::model::AppEvent;
        let mut app = App::new();
        let id = app.begin_discovery();
        app.navigate(crate::app::View {
            resource: Resource::Global,
            ..Default::default()
        });
        app.begin_index(Instant::now());
        app.apply_event(
            AppEvent::Discovery(id, Err("Subscription access denied".into())),
            |_| unreachable!(),
        );
        assert!(frame(&mut app, 58, 14).contains("Subscription access denied"));
        let request = app.begin_write(("example".into(), "https://example.invalid".into()));
        app.apply_event(
            AppEvent::Written(
                request,
                "x".repeat(127),
                Err("Write outcome unknown. Refresh before retrying.".into()),
            ),
            |_| unreachable!(),
        );
        assert!(
            frame(&mut app, 58, 14).contains("Write outcome unknown. Refresh before retrying.")
        );
    }

    #[test]
    fn compact_vaults_keep_unknown_classification_and_discovery_failure_during_input() {
        let mut app = App::new();
        app.vaults
            .push(("qa-vault".into(), "https://qa.example".into()));
        app.reconcile_rows();
        app.discovery_message = "1 subscription failed".into();
        app.start_filter();
        app.input_key(KeyCode::Char('q'));
        let display = frame(&mut app, 58, 14);
        for text in ["FILTER /q", "1 subscription failed", "qa-vault", "unknown"] {
            assert!(display.contains(text), "missing {text}: {display}");
        }
        assert!(!display.contains('›'));
    }

    #[test]
    fn restore_confirmation_never_clips_the_source_version() {
        let mut app = App::new();
        app.open_modal(Modal::Confirm {
            write: crate::app::Write::Restore {
                vault: ("protected-vault".into(), "https://protected.example".into()),
                name: format!("{}-target-end", "a".repeat(116)),
                version: format!("{}-version-end", "b".repeat(115)),
                expected: "current".into(),
            },
            protected: true,
        });
        let display = frame(&mut app, 58, 14);
        for text in ["protected-vault", "target-end", "version-end", "Y Confirm"] {
            assert!(display.contains(text), "missing {text}: {display}");
        }
        let hidden = frame(&mut app, 58, 13);
        assert!(hidden.contains("Resize terminal"));
        assert!(!hidden.contains("Y Confirm"));
    }

    #[test]
    fn unavailable_local_search_does_not_offer_enter_to_browse() {
        let mut app = App::new();
        app.start_command("s redis");
        let text = frame(&mut app, 58, 14);
        assert!(text.contains("No vault open") && text.contains(":gs"));
        assert!(!text.contains("<Enter> Browse"));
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
        app.start_filter();
        app.input_key(KeyCode::Char('d'));
        app.input_key(KeyCode::Char('b'));
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        assert!(terminal.backend().to_string().contains("FILTER /db"));
        app.cancel_input();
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
        assert!(modal_area(Rect::new(0, 0, 40, 8), app.modal.as_ref().unwrap()).is_none());
        terminal.backend_mut().resize(80, 24);
        terminal.draw(|frame| draw_ui(frame, &mut app)).unwrap();
        assert!(terminal.backend().to_string().contains("target-end"));
    }
}
