use std::time::Instant;

use crate::{app::Write, azure::Metadata, editor::Editor, history::Version};
use ratatui::widgets::ListState;

pub type Vault = (String, String); // name, URI

pub struct Discovery {
    pub vaults: Vec<Vault>,
    pub failed_subscriptions: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub vault: Vault,
}

pub enum Modal {
    Help,
    Picker(Picker),
    Add {
        vault: Vault,
        name: String,
        value: Editor,
        reveal: bool,
        input_mode: AddInputMode,
    },
    Edit {
        vault: Vault,
        name: String,
        version: String,
        value: Editor,
        reveal: bool,
    },
    Confirm {
        write: Write,
        protected: bool,
    },
    History {
        vault: Vault,
        name: String,
        versions: Vec<Version>,
        state: ListState,
    },
    Deleted {
        vault: Vault,
        names: Vec<String>,
        state: ListState,
    },
    Details {
        title: String,
        rows: Vec<String>,
        offset: u16,
    },
    ConfirmDelete {
        vault: Vault,
        name: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    #[default]
    Session,
    Global,
    Favorites,
    Recent,
}
impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Session => "Quick picker",
            Self::Global => "All vaults",
            Self::Favorites => "Favorites",
            Self::Recent => "Recently copied",
        }
    }
}

#[derive(Default)]
pub struct Picker {
    pub scope: Scope,
    pub query: String,
    pub list_state: ListState,
    pub entries: Vec<PickerEntry>,
    pub matches: Vec<(usize, i64)>,
    pub vaults: Vec<Vault>,
}

pub struct PickerEntry {
    pub vault_index: usize,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AddInputMode {
    Name,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScreen {
    VaultSelection,
    Secrets,
}

pub enum AppEvent {
    Discovery(u64, Result<Discovery, String>),
    Account(u64, Result<std::sync::Arc<crate::session::Session>, String>),
    Progress(u64, Vec<Vault>, String),
    Metadata(Request, Vec<(String, Metadata)>),
    Indexed(u64, Vault, Result<Vec<(String, Metadata)>, String>),
    IndexDone(u64),
    Versions(Request, String, Result<Vec<Version>, String>),
    Deleted(Request, Result<Vec<String>, String>),
    ListBatch(Request, Vec<String>),
    ListFinished(Request, Result<(), String>),
    Copied(Request, String, Result<String, String>),
    Edited(Request, String, Result<(String, String), String>),
    Written(Request, String, Result<(), String>),
}

#[derive(Debug, Clone)]
pub struct VaultCacheEntry {
    pub metadata: std::collections::HashMap<String, Metadata>,
    pub generation: u64,
    pub secrets: Vec<String>,
    pub refreshed_at: Instant,
    pub stale: bool,
}
