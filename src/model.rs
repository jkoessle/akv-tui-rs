use std::time::Instant;

use crate::{app::Write, azure::Metadata, editor::Editor, history::Version};

pub type Vault = (String, String); // name, URI

#[derive(Clone, Debug, Default)]
pub struct VaultFacts {
    pub subscription_id: Option<String>,
    pub subscription_label: Option<String>,
    pub resource_group: Option<String>,
    pub location: Option<String>,
    pub tags: Option<std::collections::BTreeMap<String, String>>,
}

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

#[derive(Debug, Clone, PartialEq)]
pub enum AddInputMode {
    Name,
    Value,
}

pub enum AppEvent {
    IdentityChanged(u64),
    Discovery(u64, Result<Discovery, String>),
    Account(u64, Result<std::sync::Arc<crate::session::Session>, String>),
    EmptySubscription(u64, String, Option<String>),
    Progress(u64, Vec<(Vault, VaultFacts)>),
    Metadata(Request, Vec<(String, Metadata)>),
    Indexed(u64, Vault, Result<Vec<(String, Metadata)>, String>),
    IndexDone(u64, Result<(), String>),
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
