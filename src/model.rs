use std::time::Instant;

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
        value: String,
        reveal: bool,
        input_mode: AddInputMode,
    },
    Edit {
        vault: Vault,
        name: String,
        value: String,
        reveal: bool,
    },
    ConfirmDelete {
        vault: Vault,
        name: String,
    },
}

#[derive(Default)]
pub struct Picker {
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
    ListBatch(Request, Vec<String>),
    ListFinished(Request, Result<(), String>),
    Copied(Request, String, Result<String, String>),
    Edited(Request, String, Result<String, String>),
    Written(Request, String, Result<(), String>),
}

#[derive(Debug, Clone)]
pub struct VaultCacheEntry {
    pub secrets: Vec<String>,
    pub refreshed_at: Instant,
    pub stale: bool,
}
