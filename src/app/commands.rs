use super::{App, Resource, View};
use crossterm::event::KeyCode;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InputMode {
    #[default]
    Browse,
    Command,
    Filter,
}

#[derive(Default)]
pub struct Input {
    mode: InputMode,
    text: String,
    history: Vec<String>,
    recalled: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Back,
    Help,
    Quit,
    Versions,
    Deleted,
}

enum Command<'a> {
    Query(Resource, &'a str),
    Action(Action),
}

enum CommandError {
    Unknown,
    UnexpectedArguments,
}

// Keep the accepted spellings, completions and help in the same list.
macro_rules! commands {
    (queries: $( $name:literal $(| $alias:literal)? => $resource:ident, $scope:literal; )+
     actions: $( $verb:literal => $action:ident, $description:literal; )+) => {
        pub const COMMANDS: &[(&str, &str, &str)] = &[
            $(($name, concat!($($alias)?), $scope),)+
            $(($verb, "", $description),)+
        ];

        fn parse_command(input: &str) -> Result<Command<'_>, CommandError> {
            let (token, args) = split_command(input);
            match token {
                $($name $(| $alias)? => Ok(Command::Query(Resource::$resource, args)),)+
                $($verb if args.is_empty() => Ok(Command::Action(Action::$action)),)+
                $($verb)|+ => Err(CommandError::UnexpectedArguments),
                _ => Err(CommandError::Unknown),
            }
        }
    };
}

commands! {
    queries:
    "vaults" | "v" => Vaults, "All vaults";
    "subscriptions" | "sub" => Subscriptions, "Discovered subscriptions";
    "secrets" | "s" => Secrets, "Secrets in the open vault";
    "global" | "gs" => Global, "Indexed secrets across vaults";
    "favorites" | "fav" => Favorites, "Session favorites";
    "recent" => Recent, "Recent secrets";
    actions:
    "versions" => Versions, "Versions of the selected secret";
    "deleted" => Deleted, "Deleted secrets in the open vault";
    "back" => Back, "Previous view";
    "help" => Help, "Commands and shortcuts";
    "q" => Quit, "Quit";
}

fn split_command(input: &str) -> (&str, &str) {
    let input = input.trim_start();
    let (token, rest) = input.split_at(input.find(char::is_whitespace).unwrap_or(input.len()));
    (token, rest.trim_start())
}

fn suggestions(prefix: &str) -> impl Iterator<Item = &'static str> + '_ {
    COMMANDS.iter().filter_map(move |&(name, alias, _)| {
        (name.starts_with(prefix) || alias.starts_with(prefix)).then_some(name)
    })
}

fn completion(token: &str) -> Option<&'static str> {
    if token.is_empty() {
        return None;
    }
    if let Some(&(name, _, _)) = COMMANDS.iter().find(|&&(_, alias, _)| token == alias) {
        return Some(name);
    }
    let mut matches = suggestions(token);
    let name = matches.next()?;
    (matches.next().is_none() && name != token).then_some(name)
}

impl Input {
    fn close(&mut self) {
        self.mode = InputMode::Browse;
        self.recalled = None;
        self.text.clear();
    }

    fn edit(&mut self, key: KeyCode) -> bool {
        let command = self.mode == InputMode::Command;
        match key {
            KeyCode::Char(ch) if !ch.is_control() => self.text.push(ch),
            KeyCode::Backspace => {
                if self.text.pop().is_none() {
                    return false;
                }
            }
            KeyCode::Tab if command => {
                let (token, _) = split_command(&self.text);
                let Some(name) = completion(token) else {
                    return false;
                };
                let start = self.text.len() - self.text.trim_start().len();
                self.text.replace_range(start..start + token.len(), name);
            }
            KeyCode::Up | KeyCode::Down if command => return self.recall(key == KeyCode::Up),
            _ => return false,
        }
        self.recalled = None;
        true
    }

    fn recall(&mut self, older: bool) -> bool {
        if self.history.is_empty() || (self.recalled.is_none() && !self.text.is_empty()) {
            return false;
        }
        self.recalled = match (self.recalled, older) {
            (None, false) => Some(0),
            (None, true) => Some(self.history.len() - 1),
            (Some(i), true) => Some(i.saturating_sub(1)),
            (Some(i), false) => (i + 1 < self.history.len()).then_some(i + 1),
        };
        if let Some(i) = self.recalled {
            self.text.clone_from(&self.history[i]);
        } else {
            self.text.clear();
        }
        true
    }
}

impl App {
    pub fn input_mode(&self) -> InputMode {
        self.input.mode
    }

    pub fn input_text(&self) -> &str {
        &self.input.text
    }

    pub fn start_command(&mut self, text: &str) {
        self.input.mode = InputMode::Command;
        self.input.recalled = None;
        text.clone_into(&mut self.input.text);
        self.preview_input();
    }

    pub fn start_filter(&mut self) {
        self.input.mode = InputMode::Filter;
        self.input.recalled = None;
        self.input.text = self.view().query.clone();
        self.preview_input();
    }

    fn preview_input(&mut self) {
        let next = match self.input.mode {
            InputMode::Filter => {
                let view = self.view();
                Some(View {
                    resource: view.resource,
                    vault: view.vault.clone(),
                    secret: view.secret.clone(),
                    subscription: view.subscription.clone(),
                    query: self.input.text.clone(),
                    ..View::default()
                })
            }
            InputMode::Command => match parse_command(&self.input.text) {
                Ok(Command::Query(Resource::Secrets, query)) => {
                    self.open_vault().map(|vault| View {
                        resource: Resource::Secrets,
                        vault: Some(vault.clone()),
                        query: query.into(),
                        ..View::default()
                    })
                }
                Ok(Command::Query(resource, query)) => Some(View {
                    resource,
                    query: query.into(),
                    ..View::default()
                }),
                _ => None,
            },
            InputMode::Browse => None,
        };
        self.set_preview(next);
    }

    fn unavailable(&self, command: &Command<'_>) -> Option<&'static str> {
        match command {
            Command::Query(Resource::Secrets, _) | Command::Action(Action::Deleted)
                if self.open_vault().is_none() =>
            {
                Some("No vault open · :gs searches across vaults")
            }
            Command::Action(Action::Versions)
                if self.selected_target().is_none()
                    || self.view().resource == Resource::Versions =>
            {
                Some("Select a secret first · :gs searches across vaults")
            }
            _ => None,
        }
    }

    pub fn input_hint(&self) -> String {
        if self.input.mode == InputMode::Filter {
            return match self.view().resource {
                Resource::Vaults => "Filter vaults".into(),
                Resource::Subscriptions => "Filter subscriptions".into(),
                Resource::Secrets => "Filter secrets in the open vault".into(),
                Resource::Global => "Filter indexed secrets across vaults".into(),
                Resource::Favorites => "Filter favorites".into(),
                Resource::Recent => "Filter recent secrets".into(),
                Resource::Versions => "Filter versions".into(),
                Resource::Deleted => "Filter deleted secrets".into(),
            };
        }
        let (token, _) = split_command(&self.input.text);
        if token.is_empty() {
            return ":v  :sub  :s  :gs  :fav  :recent  :help · Tab complete".into();
        }
        match parse_command(&self.input.text) {
            Ok(command) => {
                if let Some(reason) = self.unavailable(&command) {
                    return reason.into();
                }
                let &(name, alias, help) = COMMANDS
                    .iter()
                    .find(|&&(name, alias, _)| token == name || token == alias)
                    .unwrap();
                if token == alias {
                    format!("{help} · Tab :{name}")
                } else {
                    help.into()
                }
            }
            Err(CommandError::UnexpectedArguments) => "This command takes no arguments".into(),
            Err(CommandError::Unknown) => {
                let mut hint = String::new();
                for name in suggestions(token) {
                    let _ = write!(hint, ":{name}  ");
                }
                if hint.is_empty() {
                    return "Unknown command · :help lists commands".into();
                }
                hint.push_str("Tab complete");
                hint
            }
        }
    }

    fn commit_input(&mut self) -> Action {
        let mut action = Action::None;
        if self.input.mode == InputMode::Command {
            let Ok(command) = parse_command(&self.input.text) else {
                return Action::None;
            };
            if self.unavailable(&command).is_some() {
                return Action::None;
            }
            if let Command::Action(request) = command {
                action = request;
            }
            if self.input.history.last() != Some(&self.input.text) {
                self.input
                    .history
                    .push(std::mem::take(&mut self.input.text));
            }
        }
        self.input.close();
        if action == Action::None {
            self.accept_preview();
        }
        action
    }

    pub fn cancel_input(&mut self) {
        self.input.close();
        self.set_preview(None);
    }

    pub fn input_key(&mut self, key: KeyCode) -> Action {
        match key {
            KeyCode::Esc => self.cancel_input(),
            KeyCode::Enter => return self.commit_input(),
            _ if self.input.edit(key) => self.preview_input(),
            _ => {}
        }
        Action::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KeyCode::*;

    fn vaults() -> App {
        let mut app = App::new();
        app.vaults = ["qa-a", "qa-b", "test"]
            .into_iter()
            .map(|name| (name.into(), format!("https://{name}.example")))
            .collect();
        app.reconcile_rows();
        app
    }

    fn type_text(app: &mut App, text: &str) {
        for ch in text.chars() {
            assert_eq!(app.input_key(Char(ch)), Action::None);
        }
    }

    #[test]
    fn input_never_moves_the_table_or_runs_shortcuts() {
        let mut app = vaults();
        app.move_by(1);
        app.start_filter();
        type_text(&mut app, "qa");
        for key in [Down, PageDown, End, Tab, Up, Home, PageUp, Down] {
            app.input_key(key);
        }
        assert_eq!(app.row_count(), 2);
        assert_eq!(app.cursor(), None);
        app.input_key(Enter);
        assert_eq!(app.cursor(), Some(0));
        app.start_filter();
        type_text(&mut app, "jkqc");
        assert_eq!(app.visible_view().query, "qajkqc");
        app.input_key(Enter);
        assert_eq!(app.input_mode(), InputMode::Browse);
        assert_eq!(app.row_count(), 0);
        assert_eq!(app.cursor(), None);
    }

    #[test]
    fn draft_cancellation_and_back_restore_committed_filters() {
        let mut app = vaults();
        app.start_filter();
        type_text(&mut app, "qa");
        app.input_key(Enter);
        app.move_by(1);
        app.start_filter();
        type_text(&mut app, "-a");
        app.input_key(Esc);
        assert_eq!(app.visible_view().query, "qa");
        assert_eq!(app.cursor(), Some(1));
        app.start_filter();
        type_text(&mut app, "-a");
        app.input_key(Enter);
        assert_eq!(app.view().query, "qa-a");
        app.back();
        assert_eq!(app.view().query, "qa");
        assert_eq!(app.cursor(), Some(1));
        app.back();
        assert!(app.view().query.is_empty());
    }

    #[test]
    fn no_implicit_vault_or_execution_for_incomplete_commands() {
        let mut app = vaults();
        for text in [
            "s redis", "secrets", "deleted", "versions", "q now", "g", "unknown",
        ] {
            app.start_command(text);
            if text.starts_with('s') {
                assert!(app.input_hint().contains(":gs"));
            }
            assert_eq!(app.input_key(Enter), Action::None);
            assert_eq!(app.input_mode(), InputMode::Command);
            assert!(app.open_vault().is_none());
            assert_eq!(app.visible_view().resource, Resource::Vaults);
            app.input_key(Esc);
        }
    }

    #[test]
    fn completion_preserves_arguments_and_only_exact_commands_preview() {
        let mut app = vaults();
        app.start_command("ver");
        assert!(app.input_hint().contains(":versions"));
        app.input_key(Esc);
        app.start_command("g  db tag:owner=qa");
        assert_eq!(app.visible_view().resource, Resource::Vaults);
        app.input_key(Tab);
        assert_eq!(app.input_text(), "global  db tag:owner=qa");
        assert_eq!(app.visible_view().resource, Resource::Global);
        assert_eq!(app.view().resource, Resource::Vaults);
        app.input_key(Enter);
        assert_eq!(app.view().resource, Resource::Global);
        assert_eq!(app.view().query, "db tag:owner=qa");
        app.start_command("sub");
        assert_eq!(app.visible_view().resource, Resource::Subscriptions);
        app.input_key(Backspace);
        assert_eq!(app.visible_view().resource, Resource::Global);
    }

    #[test]
    fn action_completion_never_executes_an_action() {
        let mut app = vaults();
        for (prefix, action) in [
            ("he", Action::Help),
            ("ba", Action::Back),
            ("q", Action::Quit),
        ] {
            app.start_command("");
            type_text(&mut app, prefix);
            assert_eq!(app.input_key(Tab), Action::None);
            assert_eq!(app.input_mode(), InputMode::Command);
            assert_eq!(app.input_key(Enter), action);
            assert_eq!(app.input_mode(), InputMode::Browse);
        }
    }

    #[test]
    fn recall_only_visits_submitted_commands_and_stops_on_edit() {
        let mut app = vaults();
        app.start_command("v qa");
        app.input_key(Enter);
        app.start_command("gs db");
        app.input_key(Enter);
        app.start_command("q");
        app.input_key(Esc);
        app.start_command("");
        app.input_key(Up);
        assert_eq!(app.input_text(), "gs db");
        app.input_key(Up);
        assert_eq!(app.visible_view().query, "qa");
        app.input_key(Down);
        assert_eq!(app.visible_view().resource, Resource::Global);
        app.input_key(Char('x'));
        app.input_key(Up);
        assert_eq!(app.input_text(), "gs dbx");
        app.input_key(Esc);
        app.start_command("");
        app.input_key(Up);
        assert_eq!(app.input_text(), "gs db");
        app.input_key(Down);
        assert!(app.input_text().is_empty());
    }

    #[test]
    fn preview_never_rebinds_local_commands() {
        let mut app = vaults();
        let vault = app.vaults[1].clone();
        app.navigate(View {
            resource: Resource::Versions,
            vault: Some(vault.clone()),
            secret: Some("redis".into()),
            ..View::default()
        });
        app.start_command("gs");
        assert_eq!(app.open_vault(), Some(&vault));
        app.input_key(Esc);
        app.start_command("s redis");
        assert_eq!(app.visible_view().vault.as_ref(), Some(&vault));
        assert_eq!(app.visible_view().resource, Resource::Secrets);
        app.input_key(Esc);
        app.start_command("deleted");
        assert_eq!(app.view().resource, Resource::Versions);
        assert_eq!(app.input_key(Enter), Action::Deleted);
        assert_eq!(app.input_mode(), InputMode::Browse);
    }
}
