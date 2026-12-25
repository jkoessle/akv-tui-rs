use super::*;

impl App {
    pub fn open_picker(&mut self) {
        self.open_scope(Scope::Session, String::new());
    }

    pub fn open_scope(&mut self, scope: Scope, query: String) {
        self.open_modal(Modal::Picker(Picker {
            scope,
            query,
            ..Default::default()
        }));
        self.reindex_picker();
    }

    pub fn begin_index(&mut self) -> u64 {
        if let Some(task) = self.index_task.take() {
            task.abort();
        }
        let id = self.request_id();
        self.index = Some(id);
        self.indexed = 0;
        self.failed = 0;
        self.index_status = format!("Indexing {} vaults · Esc cancels", self.vaults.len());
        id
    }

    pub(super) fn add_indexed(
        &mut self,
        id: u64,
        vault: Vault,
        result: Result<Vec<(String, Metadata)>, String>,
    ) {
        self.indexed += 1;
        match result {
            Ok(items)
                if self
                    .vault_secret_cache
                    .get(&vault.1)
                    .is_none_or(|entry| entry.generation <= id)
                    && self
                        .pending_write
                        .as_ref()
                        .is_none_or(|write| write.vault != vault) =>
            {
                let metadata: HashMap<_, _> = items.into_iter().collect();
                let mut secrets: Vec<_> = metadata.keys().cloned().collect();
                secrets.sort_unstable();
                if self.current_vault.as_ref() == Some(&vault) {
                    // A newer manual refresh keeps its own partial rows until complete.
                    if let Some(list) = &mut self.list {
                        if list.id < id {
                            self.list = None;
                            if let Some(task) = self.list_task.take() {
                                task.abort();
                            }
                        } else if list.replacement.is_none() {
                            list.replacement = Some(std::mem::take(&mut self.secrets));
                        }
                    }
                    self.secrets.clone_from(&secrets);
                    self.list_incomplete = false;
                }
                self.vault_secret_cache.insert(
                    vault.1.clone(),
                    VaultCacheEntry {
                        metadata,
                        secrets,
                        generation: id,
                        refreshed_at: Instant::now(),
                        stale: false,
                    },
                );
                if self.current_vault.as_ref() == Some(&vault) {
                    apply_search(self);
                }
            }
            Err(_) => self.failed += 1,
            _ => {}
        }
        self.index_status = format!(
            "Indexed {}/{} · {} failed · Esc cancels",
            self.indexed,
            self.vaults.len(),
            self.failed
        );
    }

    pub(super) fn context<'a>(&'a self, vault: &'a Vault) -> (&'a str, &'a str, &'a str) {
        (
            &vault.0,
            self.config.environment(&vault.0).unwrap_or_default(),
            self.subscriptions.get(&vault.1).map_or("", String::as_str),
        )
    }

    pub(super) fn reindex_picker(&mut self) {
        if !matches!(self.modal, Some(Modal::Picker(_))) {
            return;
        }
        let Some(Modal::Picker(mut picker)) = self.modal.take() else {
            unreachable!()
        };
        let previous = picker
            .selected()
            .map(|(vault, name)| (vault.1.clone(), name.to_owned()));
        picker.vaults.clear();
        picker.entries.clear();
        match picker.scope {
            Scope::Recent | Scope::Favorites => {
                let saved = if picker.scope == Scope::Recent {
                    self.prefs.recent()
                } else {
                    self.prefs.favorites()
                };
                for (uri, name) in saved {
                    if let Some(vault) = self.vaults.iter().find(|v| &v.1 == uri) {
                        picker.entries.push(PickerEntry {
                            vault_index: picker.vaults.len(),
                            label: format!("{} / {name}", vault.0),
                        });
                        picker.vaults.push(vault.clone());
                    }
                }
            }
            Scope::Session | Scope::Global => {
                for vault in &self.vaults {
                    let Some(entry) = self.vault_secret_cache.get(&vault.1) else {
                        continue;
                    };
                    let vault_index = picker.vaults.len();
                    picker.vaults.push(vault.clone());
                    picker
                        .entries
                        .extend(entry.secrets.iter().map(|name| PickerEntry {
                            vault_index,
                            label: format!("{} / {name}", vault.0),
                        }));
                }
            }
        }
        picker.filter(self);
        if let Some((uri, name)) = previous {
            let index = picker.matches.iter().position(|&(entry, _)| {
                let (vault, secret) = picker.target(entry);
                vault.1 == uri && secret == name
            });
            picker.list_state.select(index);
        }
        self.modal = Some(Modal::Picker(picker));
    }

    pub fn picker_key(&mut self, code: KeyCode) {
        let Some(Modal::Picker(mut picker)) = self.modal.take() else {
            unreachable!()
        };
        match code {
            KeyCode::Up | KeyCode::Down => move_selection(
                &mut picker.list_state,
                picker.matches.len(),
                code == KeyCode::Down,
            ),
            KeyCode::Backspace => {
                picker.query.pop();
                picker.filter(self);
            }
            KeyCode::Char(c) => {
                picker.query.push(c);
                picker.filter(self);
            }
            _ => {}
        }
        self.modal = Some(Modal::Picker(picker));
    }
}

impl Picker {
    fn target(&self, index: usize) -> (&Vault, &str) {
        let entry = &self.entries[index];
        let vault = &self.vaults[entry.vault_index];
        (vault, &entry.label[vault.0.len() + 3..])
    }
    pub fn selected(&self) -> Option<(&Vault, &str)> {
        Some(self.target(self.matches.get(self.list_state.selected()?)?.0))
    }
    fn filter(&mut self, app: &App) {
        let query = catalog::Query::new(&self.query);
        self.matches.clear();
        for (i, entry) in self.entries.iter().enumerate() {
            let (vault, name) = self.target(i);
            let (v, env, subscription) = app.context(vault);
            let metadata = app
                .vault_secret_cache
                .get(&vault.1)
                .and_then(|c| c.metadata.get(name));
            if let Some(score) = query.score(&entry.label, v, env, subscription, metadata) {
                self.matches.push((i, score));
            }
        }
        if self.scope != Scope::Recent || !self.query.is_empty() {
            self.matches
                .sort_unstable_by_key(|&(i, score)| (Reverse(score), &self.entries[i].label, i));
        }
        self.list_state =
            ListState::default().with_selected((!self.matches.is_empty()).then_some(0));
    }
}
