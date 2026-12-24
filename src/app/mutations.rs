use super::*;
use crate::editor;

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
    pub fn begin_write(&mut self, vault: Vault) -> Request {
        self.invalidate_list(&vault);
        self.action = None;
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
        match &self.modal {
            Some(Modal::Add { name, .. }) if !editor::valid_name(name) => {
                self.message = Some("Name: 1–127 letters, digits or hyphens".into());
                return None;
            }
            Some(Modal::Add { value, .. } | Modal::Edit { value, .. }) if value.is_empty() => {
                self.message = Some("Enter a value first".into());
                return None;
            }
            Some(Modal::Add { .. } | Modal::Edit { .. }) => {}
            _ => return None,
        }
        if !self.may_write() {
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
        if !self.may_write() {
            return None;
        }
        let protected = self.config.protected(&write.target().0.0);
        match write {
            Write::Delete { vault, name } if !protected && self.config.security.confirm_deletes => {
                self.open_modal(Modal::ConfirmDelete { vault, name })
            }
            Write::Delete { .. } if !protected => return Some(write),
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
        if matches!(
            app.modal,
            Some(Modal::Picker(Picker {
                scope: Scope::Global,
                ..
            }))
        ) {
            app.cancel_background();
        }
        app.modal = None;
        app.action = None;
        return None;
    }
    match app.modal.as_mut()? {
        Modal::Help if code == KeyCode::Char('?') => app.modal = None,
        Modal::Picker(_) => app.picker_key(code),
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
            return match app.modal.take()? {
                Modal::ConfirmDelete { vault, name } => Some(Write::Delete { vault, name }),
                Modal::Confirm { write, .. } => Some(write),
                _ => unreachable!(),
            };
        }
        Modal::Details { offset, .. } => match code {
            KeyCode::Down => *offset = offset.saturating_add(1),
            KeyCode::Up => *offset = offset.saturating_sub(1),
            _ => {}
        },
        Modal::History {
            versions, state, ..
        } if matches!(code, KeyCode::Up | KeyCode::Down) => {
            move_selection(state, versions.len(), code == KeyCode::Down)
        }
        Modal::Deleted { names, state, .. } if matches!(code, KeyCode::Up | KeyCode::Down) => {
            move_selection(state, names.len(), code == KeyCode::Down)
        }
        Modal::History {
            vault,
            name,
            versions,
            state,
        } if code == KeyCode::Char('r') => {
            let version = versions.get(state.selected()?)?.id.clone();
            let write = Write::Restore {
                vault: vault.clone(),
                name: name.clone(),
                version,
                expected: versions.first()?.id.clone(),
            };
            return app.confirm(write);
        }
        Modal::Deleted {
            vault,
            names,
            state,
        } if code == KeyCode::Char('r') => {
            let write = Write::Recover {
                vault: vault.clone(),
                name: names.get(state.selected()?)?.clone(),
            };
            return app.confirm(write);
        }
        _ => {}
    }
    None
}
