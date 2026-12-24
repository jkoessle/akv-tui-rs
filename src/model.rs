use std::time::Instant;

pub type Vault = (String, String); // name, URI

#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub vault: Vault,
}

pub enum Modal {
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

#[derive(Debug, Clone, PartialEq)]
pub enum AddInputMode {
    Name,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppScreen {
    Welcome,
    VaultSelection,
    Secrets,
}

pub enum AppEvent {
    Discovery(u64, Result<Vec<Vault>, String>),
    ListBatch(Request, Vec<String>),
    ListFinished(Request, Result<Vec<String>, String>),
    Copied(Request, String, Result<String, String>),
    Edited(Request, String, Result<String, String>),
    Written(Request, String, Result<(), String>),
}

#[derive(Debug, Clone)]
pub struct VaultCacheEntry {
    pub secrets: Vec<String>,
    pub refreshed_at: Instant,
}
