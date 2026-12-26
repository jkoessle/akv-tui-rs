use std::error::Error;
use std::fs::OpenOptions;
use std::time::Duration;

use clipboard::Clipboard;
use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, Event as CEvent, EventStream, KeyEventKind,
};
use crossterm::{
    cursor::Show,
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend};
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
mod input;
mod model;
#[cfg(test)]
mod navigation_checks;
mod preferences;
#[cfg(test)]
mod recording;
mod service;
mod session;
#[cfg(test)]
mod tests;
mod ui;

use app::{App, EventEffect};
use input::{handle_key, handle_paste};
use model::AppEvent;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let Some(launch) = cli::run().await? else {
        return Ok(());
    };
    if launch.debug {
        init_debug()?;
    }
    let mut app = App::new();
    let (tx, rx) = mpsc::unbounded_channel();
    let service = Service { tx };
    app.config = launch.config;
    let mut clipboard = Clipboard::new(Duration::from_secs(app.config.security.clipboard_timeout));
    service.discover(&mut app);
    if let Some(query) = launch.query {
        app.navigate(app::View {
            resource: app::Resource::Global,
            query,
            ..Default::default()
        });
    }
    if launch.index {
        service.start_index(&mut app);
    }
    app.requested_vault = launch.vault;
    run_terminal(&mut app, &service, rx, &mut clipboard).await?;
    Ok(())
}

fn init_debug() -> std::io::Result<()> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open("azure_tui.log")?;
    let layer = fmt::layer()
        .with_writer(std::sync::Mutex::new(file))
        .with_target(false);
    Registry::default()
        .with(EnvFilter::new("akv=debug"))
        .with(layer)
        .init();
    info!("Tracing initialized to azure_tui.log (debug)");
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
        if app.discovery.is_none() {
            if app.index_queued {
                service.start_index(app);
            }
            if app.input_mode() == app::InputMode::Browse
                && app.modal.is_none()
                && let Some(name) = app.requested_vault.take()
            {
                if let Some(vault) = app
                    .vaults
                    .iter()
                    .find(|v| v.0.eq_ignore_ascii_case(&name))
                    .cloned()
                {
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
                        handle_paste(app,&text,area);
                        break;
                    }
                    Some(CEvent::Resize(..)) => break,
                    Some(_) => {}
                    None => return Ok(()),
                },
                event = rx.recv() => {
                    let Some(event) = event else { return Ok(()) };
                    let mut redraw = apply_service_event(app, service, event, |text|clipboard.copy(text));
                    for _ in 0..31 {
                        let Ok(event)=rx.try_recv() else { break };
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
            // A restore or recovery also changes the currently visible metadata table.
            if matches!(
                app.view().resource,
                app::Resource::Versions | app::Resource::Deleted
            ) {
                service.history(app, vault.clone(), app.view().secret.clone());
            }
            service.list(app, vault);
            true
        }
    }
}
