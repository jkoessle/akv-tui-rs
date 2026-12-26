const HISTORY_LIMIT: usize = 30;
type Entry = (String, String);

#[derive(Default)]
pub struct Preferences {
    favorites: Vec<Entry>,
    recent: Vec<Entry>,
}

fn matches(entry: &Entry, uri: &str, name: &str) -> bool {
    entry
        .0
        .trim_end_matches('/')
        .eq_ignore_ascii_case(uri.trim_end_matches('/'))
        && entry.1.eq_ignore_ascii_case(name)
}

impl Preferences {
    pub fn favorites(&self) -> &[Entry] {
        &self.favorites
    }

    pub fn recent(&self) -> &[Entry] {
        &self.recent
    }

    pub fn is_favorite(&self, uri: &str, name: &str) -> bool {
        self.favorites().iter().any(|e| matches(e, uri, name))
    }

    pub fn toggle(&mut self, uri: &str, name: &str) -> bool {
        if let Some(index) = self.favorites.iter().position(|e| matches(e, uri, name)) {
            self.favorites.remove(index);
            false
        } else {
            self.favorites.push((uri.to_owned(), name.to_owned()));
            true
        }
    }

    pub fn record(&mut self, uri: &str, name: &str) {
        if let Some(index) = self.recent.iter().position(|e| matches(e, uri, name)) {
            self.recent[..=index].rotate_right(1);
        } else {
            self.recent.truncate(HISTORY_LIMIT - 1);
            self.recent.insert(0, (uri.to_owned(), name.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::App, model::AppEvent};

    const VAULT: &str = "https://example.vault.azure.net/";
    const SAME_VAULT: &str = "https://EXAMPLE.vault.azure.net";
    const OTHER: &str = "https://other.vault.azure.net/";

    #[test]
    fn session_targets_are_bounded_and_ephemeral() {
        let mut prefs = Preferences::default();
        assert!(prefs.toggle(VAULT, "api"));
        for i in 0..31 {
            prefs.record(VAULT, &format!("key-{i}"));
        }
        prefs.record(SAME_VAULT, "KEY-30");
        assert_eq!(prefs.recent().len(), 30);
        assert!(prefs.recent()[0].1.eq_ignore_ascii_case("key-30"));
        assert_eq!(prefs.recent()[1].1, "key-29");
        assert_eq!(prefs.recent().last().unwrap().1, "key-1");
        assert!(!prefs.recent().iter().any(|e| e.1 == "key-0"));

        let next = Preferences::default();
        assert!(next.favorites().is_empty());
        assert!(next.recent().is_empty());
    }

    #[test]
    fn favorite_and_recent_identity_includes_vault_but_ignores_case_and_trailing_slash() {
        let mut prefs = Preferences::default();
        assert!(prefs.toggle(VAULT, "api"));
        assert!(prefs.toggle(OTHER, "api"));
        assert!(prefs.is_favorite(SAME_VAULT, "API"));
        assert!(!prefs.toggle(SAME_VAULT, "API"));
        assert_eq!(prefs.favorites(), [(OTHER.into(), "api".into())]);

        prefs.record(VAULT, "api");
        prefs.record(OTHER, "api");
        prefs.record(SAME_VAULT, "API");
        assert_eq!(
            prefs.recent(),
            [(VAULT.into(), "api".into()), (OTHER.into(), "api".into())]
        );
    }

    #[test]
    fn failed_clipboard_write_does_not_promote_a_recent_target() {
        let mut app = App::new();
        let vault: crate::model::Vault = ("example".into(), VAULT.into());
        let copied = app.begin_copy(vault.clone());
        app.apply_event(
            AppEvent::Copied(copied, "api".into(), Ok("dummy".into())),
            |_| Ok(()),
        );
        let failed = app.begin_copy(vault);
        app.apply_event(
            AppEvent::Copied(failed, "second".into(), Ok("dummy".into())),
            |_| Err("clipboard unavailable".into()),
        );
        assert_eq!(app.prefs.recent(), [(VAULT.into(), "api".into())]);
    }
}
