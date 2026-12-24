use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use serde::{Deserialize, Serialize};

const HISTORY_LIMIT: usize = 30;
type Entry = (String, String);

#[derive(Default)]
pub struct Preferences {
    store: Option<Store>,
    entries: Entries,
}

struct Store {
    path: PathBuf,
    tenant: String,
    account: String,
    persist_history: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    tenant: String,
    account: String,
    entries: Entries,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entries {
    favorites: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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
    pub fn load(tenant: &str, account: &str, persist_history: bool) -> Result<Self, String> {
        let root = dirs::data_local_dir().ok_or("Cannot locate local preferences directory")?;
        Self::load_from(
            root.join("akv/preferences.json"),
            tenant,
            account,
            persist_history,
        )
    }

    fn load_from(
        path: PathBuf,
        tenant: &str,
        account: &str,
        persist_history: bool,
    ) -> Result<Self, String> {
        if tenant.trim().is_empty() || account.trim().is_empty() {
            return Err("Cannot load preferences without an Azure tenant and account".into());
        }
        let store = Store {
            path,
            tenant: tenant.to_owned(),
            account: account.to_owned(),
            persist_history,
        };
        let mut entries = store
            .read()?
            .into_iter()
            .find(|p| store.owns(p))
            .map(|p| p.entries)
            .unwrap_or_default();
        if !persist_history && !entries.recent.is_empty() {
            entries = store.update(|entries| entries.recent.clear())?;
        }
        entries.recent.truncate(HISTORY_LIMIT);
        Ok(Self {
            store: Some(store),
            entries,
        })
    }

    pub fn favorites(&self) -> &[Entry] {
        &self.entries.favorites
    }

    pub fn recent(&self) -> &[Entry] {
        &self.entries.recent
    }

    pub fn is_favorite(&self, uri: &str, name: &str) -> bool {
        self.favorites().iter().any(|e| matches(e, uri, name))
    }

    pub fn toggle(&mut self, uri: &str, name: &str) -> Result<(), String> {
        self.update(|entries| {
            if let Some(index) = entries.favorites.iter().position(|e| matches(e, uri, name)) {
                entries.favorites.remove(index);
            } else {
                entries.favorites.push((uri.to_owned(), name.to_owned()));
            }
        })
    }

    pub fn record(&mut self, uri: &str, name: &str) -> Result<(), String> {
        let record = |entries: &mut Entries| {
            let recent = &mut entries.recent;
            if let Some(index) = recent.iter().position(|e| matches(e, uri, name)) {
                recent[..=index].rotate_right(1);
            } else {
                recent.truncate(HISTORY_LIMIT - 1);
                recent.insert(0, (uri.to_owned(), name.to_owned()));
            }
        };
        if self
            .store
            .as_ref()
            .is_some_and(|store| store.persist_history)
        {
            self.update(record)
        } else {
            record(&mut self.entries);
            Ok(())
        }
    }

    fn update(&mut self, change: impl FnOnce(&mut Entries)) -> Result<(), String> {
        if let Some(store) = &self.store {
            let mut next = store.update(change)?;
            if !store.persist_history {
                next.recent = std::mem::take(&mut self.entries.recent);
            }
            self.entries = next;
        } else {
            change(&mut self.entries);
        }
        Ok(())
    }
}

impl Store {
    fn owns(&self, profile: &Profile) -> bool {
        profile.tenant == self.tenant && profile.account == self.account
    }

    fn directory(&self) -> &Path {
        self.path
            .parent()
            .expect("preferences path includes directory")
    }

    fn check_directory(&self) -> Result<(), String> {
        let metadata = fs::symlink_metadata(self.directory())
            .map_err(|_| "Cannot inspect local AKV directory")?;
        if !metadata.is_dir() {
            return Err("AKV preferences require a local directory, not a symlink".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o022 != 0 {
                return Err("AKV preferences directory must not be writable by other users".into());
            }
        }
        Ok(())
    }

    fn read(&self) -> Result<Vec<Profile>, String> {
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Ok(meta) if meta.is_file() => {}
            _ => return Err("Cannot open local AKV preferences".into()),
        }
        self.check_directory()?;
        let data = fs::read(&self.path).map_err(|_| "Cannot read local AKV preferences")?;
        serde_json::from_slice(&data).map_err(|_| "Invalid local AKV preferences".into())
    }

    fn update(&self, change: impl FnOnce(&mut Entries)) -> Result<Entries, String> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .recursive(true)
            .create(self.directory())
            .map_err(|_| "Cannot create local AKV directory")?;
        self.check_directory()?;

        // Lock a stable sibling: renaming the data file replaces its inode.
        let lock = private_file()
            .create(true)
            .truncate(false)
            .open(self.path.with_extension("lock"))
            .map_err(|_| "Cannot open local AKV preferences lock")?;
        lock.lock()
            .map_err(|_| "Cannot lock local AKV preferences")?;
        let mut profiles = self.read()?;
        let index = profiles
            .iter()
            .position(|p| self.owns(p))
            .unwrap_or_else(|| {
                profiles.push(Profile {
                    tenant: self.tenant.clone(),
                    account: self.account.clone(),
                    entries: Entries::default(),
                });
                profiles.len() - 1
            });
        let entries = &mut profiles[index].entries;
        entries.recent.truncate(HISTORY_LIMIT);
        change(entries);
        if !self.persist_history {
            entries.recent.clear();
        }
        let empty = entries.favorites.is_empty() && entries.recent.is_empty();
        if empty {
            profiles.swap_remove(index);
        }
        save(&self.path, &profiles).map_err(|_| "Cannot save local AKV preferences")?;
        Ok(if empty {
            Entries::default()
        } else {
            profiles.swap_remove(index).entries
        })
    }
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    options.write(true);
    options
}

fn save(path: &Path, profiles: &[Profile]) -> io::Result<()> {
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let file = private_file().create_new(true).open(&temp)?;
    let result = (|| {
        {
            let mut writer = io::BufWriter::new(&file);
            serde_json::to_writer(&mut writer, profiles)?;
            writer.flush()?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const VAULT: &str = "https://example.vault.azure.net/";

    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "akv-prefs-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn path(&self) -> PathBuf {
            self.0.join("akv/preferences.json")
        }

        fn open(&self, tenant: &str, account: &str, history: bool) -> Preferences {
            Preferences::load_from(self.path(), tenant, account, history).unwrap()
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn interleaved_account_and_tenant_switches_preserve_only_their_own_entries() {
        let db = Sandbox::new();
        let mut alice = db.open("one", "alice", true);
        let mut bob = db.open("one", "bob", true);
        alice.toggle(VAULT, "primary").unwrap();
        bob.toggle(VAULT, "secondary").unwrap();
        alice.record(VAULT, "last").unwrap();
        let other_tenant = db.open("two", "alice", true);
        assert!(other_tenant.favorites().is_empty() && other_tenant.recent().is_empty());
        let bob = db.open("one", "bob", true);
        assert!(bob.is_favorite(VAULT, "secondary"));
        assert!(!bob.is_favorite(VAULT, "primary"));
        assert!(bob.recent().is_empty());
        let mut alice = db.open("one", "alice", true);
        assert_eq!(alice.recent()[0].1, "last");
        assert!(alice.is_favorite("https://EXAMPLE.vault.azure.net", "Primary"));
        alice.toggle(VAULT, "primary").unwrap();
        assert!(db.open("one", "alice", true).favorites().is_empty());
    }

    #[test]
    fn opting_out_forgets_previous_history_and_never_saves_session_recents() {
        let db = Sandbox::new();
        db.open("org", "alice", true).record(VAULT, "old").unwrap();
        let mut prefs = db.open("org", "alice", false);
        assert!(prefs.recent().is_empty());
        assert!(db.open("org", "alice", true).recent().is_empty());
        prefs.record(VAULT, "private").unwrap();
        prefs.toggle(VAULT, "public").unwrap();
        assert_eq!(prefs.recent()[0].1, "private");
        let saved = fs::read_to_string(db.path()).unwrap();
        assert!(!saved.contains("private"));
        assert!(db.open("org", "alice", false).is_favorite(VAULT, "public"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(db.path()).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }

    #[test]
    fn session_history_promotes_repeats_and_evicts_only_the_oldest() {
        let mut prefs = Preferences::default();
        for i in 0..30 {
            prefs.record(VAULT, &format!("key-{i}")).unwrap();
        }
        prefs.record(VAULT, "key-0").unwrap();
        prefs
            .record("https://other.vault.azure.net/", "key-0")
            .unwrap();
        assert_eq!(prefs.recent().len(), 30);
        assert_eq!(prefs.recent()[1], (VAULT.into(), "key-0".into()));
        assert_eq!(prefs.recent().last().unwrap().1, "key-2");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_redirected_storage() {
        let db = Sandbox::new();
        let mut prefs = db.open("org", "alice", false);
        std::os::unix::fs::symlink(&db.0, db.0.join("akv")).unwrap();
        assert!(prefs.toggle(VAULT, "first").is_err());
        assert!(!db.0.join("preferences.json").exists());
    }

    #[test]
    fn a_failed_update_neither_overwrites_corruption_nor_claims_success_in_memory() {
        let db = Sandbox::new();
        let mut prefs = db.open("org", "alice", false);
        prefs.toggle(VAULT, "first").unwrap();
        fs::write(db.path(), "sensitive invalid JSON").unwrap();
        let error = prefs.toggle(VAULT, "second").unwrap_err();
        assert!(!error.contains("sensitive"));
        assert!(!prefs.is_favorite(VAULT, "second"));
        assert_eq!(
            fs::read_to_string(db.path()).unwrap(),
            "sensitive invalid JSON"
        );
    }
}
