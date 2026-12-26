use super::App;
use crate::{
    editor,
    model::{AddInputMode, Modal, Request, Vault},
};
use crossterm::event::{KeyCode, KeyModifiers};

pub enum Write {
    Set {
        vault: Vault,
        name: String,
        value: zeroize::Zeroizing<String>,
        expected: Option<String>,
    },
    Delete {
        vault: Vault,
        name: String,
    },
    Restore {
        vault: Vault,
        name: String,
        version: String,
        expected: String,
    },
    Recover {
        vault: Vault,
        name: String,
    },
}
impl Write {
    pub fn target(&self) -> (&Vault, &str) {
        match self {
            Self::Set { vault, name, .. }
            | Self::Delete { vault, name }
            | Self::Restore { vault, name, .. }
            | Self::Recover { vault, name } => (vault, name),
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Set { expected: None, .. } => "Create",
            Self::Set { .. } => "Update",
            Self::Restore { .. } => "Restore as new version",
            Self::Recover { .. } => "Recover",
            Self::Delete { .. } => "Delete",
        }
    }
    pub fn source_version(&self) -> Option<&str> {
        if let Self::Restore { version, .. } = self {
            Some(version)
        } else {
            None
        }
    }
}
impl App {
    pub fn writing(&self) -> bool {
        self.pending_write.is_some()
    }
    pub fn may_write(&mut self) -> bool {
        if self.config.security.read_only {
            self.message = Some("Read-only mode: writes disabled".into());
            false
        } else if self.writing() {
            self.message = Some("Wait for the pending change to finish".into());
            false
        } else {
            true
        }
    }

    fn writable_secret(&self, vault: &Vault, existing: Option<&String>) -> bool {
        self.writable_list(vault)
            && existing.is_none_or(|name| {
                self.vault_secret_cache[&vault.1]
                    .secrets
                    .binary_search(name)
                    .is_ok()
            })
    }

    fn check_write(&mut self, current: bool) -> bool {
        if !self.may_write() {
            return false;
        }
        if !current {
            self.message =
                Some("Refresh the vault and select the target again before writing".into());
        }
        current
    }

    pub fn may_write_target(&mut self, write: &Write) -> bool {
        let current = match write {
            Write::Set {
                vault,
                expected: None,
                ..
            } => self.writable_secret(vault, None),
            Write::Set { vault, name, .. } | Write::Delete { vault, name } => {
                self.writable_secret(vault, Some(name))
            }
            // Versions and deleted secrets can be opened without a cached active list.
            Write::Restore { vault, .. } | Write::Recover { vault, .. } => !self.stale_list(vault),
        };
        self.check_write(current)
    }

    pub fn begin_write(&mut self, vault: Vault) -> Request {
        self.invalidate_list(&vault);
        self.cancel_action();
        let request = Request {
            id: self.request_id(),
            vault,
        };
        self.pending_write = Some(request.clone());
        request
    }
    pub fn paste(&mut self, text: &str) {
        match &mut self.modal {
            Some(Modal::Add {
                input_mode: AddInputMode::Name,
                name,
                ..
            }) => {
                if name.len() + text.len() <= 127
                    && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    name.push_str(text)
                } else {
                    self.message = Some("Invalid secret name".into());
                }
            }
            Some(Modal::Edit { value, .. } | Modal::Add { value, .. }) => value.paste(text),
            _ => {}
        }
    }
    pub fn submit(&mut self) -> Option<Write> {
        let current = match &self.modal {
            Some(Modal::Add { name, .. }) if !editor::valid_name(name) => {
                self.message = Some("Name: 1–127 letters, digits or hyphens".into());
                return None;
            }
            Some(Modal::Add { value, .. } | Modal::Edit { value, .. }) if value.is_empty() => {
                self.message = Some("Enter a value first".into());
                return None;
            }
            Some(Modal::Add { vault, .. }) => self.writable_secret(vault, None),
            Some(Modal::Edit { vault, name, .. }) => self.writable_secret(vault, Some(name)),
            _ => return None,
        };
        if !self.check_write(current) {
            return None;
        }
        match self.modal.take()? {
            Modal::Add {
                vault, name, value, ..
            } => Some(Write::Set {
                vault,
                name,
                value: zeroize::Zeroizing::new(value.into_value()),
                expected: None,
            }),
            Modal::Edit {
                vault,
                name,
                value,
                version,
                ..
            } => Some(Write::Set {
                vault,
                name,
                value: zeroize::Zeroizing::new(value.into_value()),
                expected: Some(version),
            }),
            _ => unreachable!(),
        }
    }
    pub fn confirm(&mut self, write: Write) -> Option<Write> {
        if !self.may_write_target(&write) {
            return None;
        }
        let protected = self.classification(write.target().0).protected;
        match write {
            Write::Delete { vault, name } if !protected => {
                self.open_modal(Modal::ConfirmDelete { vault, name })
            }
            Write::Set { ref expected, .. }
                if !protected && (expected.is_none() || !self.config.security.confirm_updates) =>
            {
                return Some(write);
            }
            _ => self.open_modal(Modal::Confirm { write, protected }),
        }
        None
    }
}

pub fn handle_modal_key(app: &mut App, code: KeyCode) -> Option<Write> {
    if code == KeyCode::Esc {
        app.modal = None;
        app.cancel_action();
        return None;
    }
    match app.modal.as_mut()? {
        Modal::Help if code == KeyCode::Char('?') => app.modal = None,
        Modal::Add { input_mode, .. } if code == KeyCode::Tab => {
            *input_mode = if *input_mode == AddInputMode::Name {
                AddInputMode::Value
            } else {
                AddInputMode::Name
            }
        }
        Modal::Add { reveal, .. } | Modal::Edit { reveal, .. } if code == KeyCode::F(2) => {
            *reveal = !*reveal
        }
        Modal::Add {
            input_mode: AddInputMode::Name,
            name,
            ..
        } => match code {
            KeyCode::Backspace => {
                name.pop();
            }
            KeyCode::Char(c) if name.len() < 127 && (c.is_ascii_alphanumeric() || c == '-') => {
                name.push(c)
            }
            _ => {}
        },
        Modal::Add { value, .. } | Modal::Edit { value, .. } => value.key(code, KeyModifiers::NONE),
        Modal::ConfirmDelete { .. } | Modal::Confirm { .. }
            if matches!(code, KeyCode::Char('n' | 'N')) =>
        {
            app.modal = None
        }
        Modal::Confirm {
            protected: true, ..
        } if code != KeyCode::Char('Y') => {}
        Modal::ConfirmDelete { .. } | Modal::Confirm { .. }
            if matches!(code, KeyCode::Char('y' | 'Y')) =>
        {
            let (write, protected) = match app.modal.take()? {
                Modal::ConfirmDelete { vault, name } => (Write::Delete { vault, name }, false),
                Modal::Confirm { write, protected } => (write, protected),
                _ => unreachable!(),
            };
            if !app.may_write_target(&write) {
                return None;
            }
            if !protected && app.classification(write.target().0).protected {
                app.open_modal(Modal::Confirm {
                    write,
                    protected: true,
                });
                return None;
            }
            return Some(write);
        }
        Modal::Details { offset, .. } => match code {
            KeyCode::Down => *offset = offset.saturating_add(1),
            KeyCode::Up => *offset = offset.saturating_sub(1),
            _ => {}
        },
        _ => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppEvent, Discovery};

    fn no_copy(_: String) -> Result<(), String> {
        panic!("unexpected clipboard write");
    }

    fn discovered(protected: bool) -> (App, Vault) {
        let mut app = App::new();
        if protected {
            app.config = toml::from_str("[[vaults]]\nname = 'qa'\nprotected = true").unwrap();
        }
        let vault: Vault = ("qa".into(), "https://qa.example".into());
        let id = app.begin_discovery();
        app.apply_event(
            AppEvent::Progress(id, vec![(vault.clone(), Default::default())]),
            no_copy,
        );
        app.apply_event(
            AppEvent::Discovery(
                id,
                Ok(Discovery {
                    vaults: vec![vault.clone()],
                    failed_subscriptions: 0,
                }),
            ),
            no_copy,
        );
        (app, vault)
    }

    fn load(app: &mut App, vault: &Vault, name: &str) {
        let request = app.begin_list(vault.clone());
        app.apply_event(
            AppEvent::ListBatch(request.clone(), vec![name.into()]),
            no_copy,
        );
        app.apply_event(AppEvent::ListFinished(request, Ok(())), no_copy);
    }

    fn writable(protected: bool) -> (App, Vault) {
        let (mut app, vault) = discovered(protected);
        app.enter_vault(vault.clone());
        load(&mut app, &vault, "api");
        (app, vault)
    }

    #[test]
    fn ordinary_delete_requires_confirmation() {
        let (mut app, vault) = writable(false);
        assert!(
            app.confirm(Write::Delete {
                vault: vault.clone(),
                name: "api".into()
            })
            .is_none()
        );
        assert!(matches!(app.modal, Some(Modal::ConfirmDelete { .. })));
        assert!(handle_modal_key(&mut app, KeyCode::Enter).is_none());
        assert!(matches!(handle_modal_key(&mut app, KeyCode::Char('y')),
            Some(Write::Delete {vault: target, name}) if target == vault && name == "api"));
    }

    #[test]
    fn protected_delete_requires_uppercase_confirmation() {
        let (mut app, vault) = writable(true);
        assert!(
            app.confirm(Write::Delete {
                vault,
                name: "api".into()
            })
            .is_none()
        );
        assert!(handle_modal_key(&mut app, KeyCode::Char('y')).is_none());
        assert!(matches!(
            handle_modal_key(&mut app, KeyCode::Char('Y')),
            Some(Write::Delete { .. })
        ));
    }

    #[test]
    fn stale_or_disappeared_target_cannot_be_confirmed() {
        for protected in [false, true] {
            for stale in [false, true] {
                let (mut app, vault) = writable(protected);
                assert!(
                    app.confirm(Write::Delete {
                        vault: vault.clone(),
                        name: "api".into()
                    })
                    .is_none()
                );
                assert!(app.modal.is_some());
                if stale {
                    app.invalidate_list(&vault);
                } else {
                    load(&mut app, &vault, "other");
                }
                assert!(handle_modal_key(&mut app, KeyCode::Char('Y')).is_none());
                assert!(app.modal.is_none());
                assert!(
                    app.confirm(Write::Delete {
                        vault,
                        name: "api".into()
                    })
                    .is_none()
                );
                assert!(app.modal.is_none());
            }
        }
    }

    #[test]
    fn stale_list_blocks_editor_submission_before_consuming_the_value() {
        let (mut app, vault) = writable(false);
        for editor in [
            Modal::Add {
                vault: vault.clone(),
                name: "new".into(),
                value: "dummy".into(),
                reveal: false,
                input_mode: AddInputMode::Value,
            },
            Modal::Edit {
                vault: vault.clone(),
                name: "api".into(),
                value: "dummy".into(),
                reveal: false,
                version: "v1".into(),
            },
        ] {
            app.open_modal(editor);
            app.invalidate_list(&vault);
            assert!(app.submit().is_none());
            assert!(app.modal.is_some());
            load(&mut app, &vault, "api");
            assert!(matches!(app.submit(), Some(Write::Set { value, .. }) if *value == "dummy"));
        }
    }

    #[test]
    fn history_writes_allow_missing_but_not_stale_lists() {
        let (mut app, vault) = discovered(false);
        let restore = || Write::Restore {
            vault: vault.clone(),
            name: "api".into(),
            version: "v1".into(),
            expected: "v2".into(),
        };
        let recover = || Write::Recover {
            vault: vault.clone(),
            name: "old".into(),
        };
        for write in [restore(), recover()] {
            assert!(app.confirm(write).is_none());
            assert!(handle_modal_key(&mut app, KeyCode::Char('y')).is_some());
        }
        app.enter_vault(vault.clone());
        for write in [restore(), recover()] {
            load(&mut app, &vault, "api");
            assert!(app.confirm(write).is_none());
            assert!(app.modal.is_some());
            app.invalidate_list(&vault);
            assert!(handle_modal_key(&mut app, KeyCode::Char('Y')).is_none());
            assert!(app.modal.is_none());
        }
    }
}
