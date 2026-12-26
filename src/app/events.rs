use super::*;
use zeroize::Zeroize;

impl App {
    fn register_vault(&mut self, vault: Vault, facts: VaultFacts) {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.facts.entry(vault.1.clone()) {
            let class = self.config.classify(&vault.0, &facts);
            slot.insert((facts, class));
            self.vaults.push(vault);
        }
    }
    fn invalidate_identity(&mut self) {
        self.reset_session();
        self.clear_clipboard = true;
        self.discovery_message = "Azure account changed. Press v to rediscover vaults.".into();
        self.message = Some(self.discovery_message.clone());
    }
    pub fn apply_event(
        &mut self,
        event: AppEvent,
        clipboard: impl FnOnce(String) -> Result<(), String>,
    ) -> EventEffect {
        let changed = self.session.as_ref().is_some_and(|s| s.identity_changed());
        if changed {
            self.invalidate_identity()
        }
        match event {
            AppEvent::IdentityChanged(id) if self.session_id == id => self.invalidate_identity(),
            AppEvent::Account(id, result) if self.discovery == Some(id) => match result {
                Ok(session) => {
                    self.account = format!("{} · {}", session.user, session.tenant);
                    self.session = Some(session);
                }
                Err(error) => self.message = Some(error),
            },
            AppEvent::EmptySubscription(id, sub, label) if self.discovery == Some(id) => {
                self.empty_subscriptions.push((sub, label));
                if self.visible_view().resource == Resource::Subscriptions {
                    self.reconcile_rows();
                }
            }
            AppEvent::Progress(id, items) if self.discovery == Some(id) => {
                for (vault, facts) in items {
                    self.register_vault(vault, facts)
                }
                self.vaults.sort_unstable();
                self.reconcile_rows();
                if self.view().resource == Resource::Vaults {
                    self.message =
                        Some(format!("{} vaults so far · Esc to stop", self.vaults.len()))
                }
            }
            AppEvent::Discovery(id, result) if self.discovery == Some(id) => {
                self.discovery = None;
                self.discovery_task = None;
                self.discovery_incomplete =
                    !result.as_ref().is_ok_and(|d| d.failed_subscriptions == 0);
                self.discovery_message = match result {
                    Err(e) => {
                        self.cancel_index();
                        self.requested_vault = None;
                        e
                    }
                    Ok(d) => {
                        for v in d.vaults {
                            if !self.facts.contains_key(&v.1) {
                                self.register_vault(v, Default::default())
                            }
                        }
                        self.vaults.sort_unstable();
                        self.reconcile_rows();
                        match (self.vaults.len(), d.failed_subscriptions) {
                            (0, 0) => "No vaults found (v to retry)".into(),
                            (n, 0) => format!("Discovered {n} vault(s)"),
                            (n, f) => {
                                format!("{n} vault(s); {f} subscription(s) failed (v to retry)")
                            }
                        }
                    }
                };
                if self.view().resource == Resource::Vaults {
                    self.message = Some(self.discovery_message.clone())
                }
            }
            AppEvent::Indexed(id, vault, result) if self.index == Some(id) => {
                self.add_indexed(id, vault, result)
            }
            AppEvent::IndexDone(id, result) if self.index == Some(id) => {
                self.finish_index(id, result)
            }
            AppEvent::Metadata(r, items) if self.owns_list(&r) => {
                self.list.as_mut().unwrap().metadata.extend(items);
            }
            AppEvent::ListBatch(r, names) if self.owns_list(&r) => {
                if let Some(replacement) = &mut self.list.as_mut().unwrap().replacement {
                    replacement.extend(names)
                } else {
                    self.secrets.extend(names);
                    self.secrets.sort_unstable();
                    self.reconcile_rows();
                }
            }
            AppEvent::ListFinished(r, result) if self.owns_list(&r) => {
                let list = self.list.take().unwrap();
                self.list_task = None;
                self.note_list_result(&r.vault.1, result.is_ok());
                match result {
                    Ok(()) => {
                        if let Some(mut names) = list.replacement {
                            names.sort_unstable();
                            self.secrets = names;
                        }
                        self.vault_secret_cache.insert(
                            r.vault.1,
                            VaultCacheEntry {
                                metadata: list.metadata,
                                generation: r.id,
                                secrets: self.secrets.clone(),
                                refreshed_at: Instant::now(),
                                stale: false,
                            },
                        );
                        self.list_incomplete = false;
                        self.message = Some(format!(
                            "Loaded {} secrets from {}",
                            self.secrets.len(),
                            r.vault.0
                        ));
                    }
                    Err(e) => {
                        self.invalidate_list(&r.vault);
                        self.message = Some(e);
                    }
                }
                self.reconcile_rows();
            }
            AppEvent::Versions(r, name, result) if self.owns_action(&r) => {
                self.cancel_action();
                match result {
                    Ok(versions)
                        if self
                            .history_key
                            .as_ref()
                            .is_some_and(|(uri, key)| uri == &r.vault.1 && key == &name) =>
                    {
                        self.versions = versions;
                        self.message = None;
                        self.reconcile_rows();
                    }
                    Ok(versions) => {
                        self.histories
                            .insert((r.vault.1.clone(), name.clone()), versions);
                        self.navigate(View {
                            resource: Resource::Versions,
                            vault: Some(r.vault),
                            secret: Some(name),
                            ..Default::default()
                        });
                    }
                    Err(e) => self.message = Some(e),
                }
            }
            AppEvent::Deleted(r, result) if self.owns_action(&r) => {
                self.cancel_action();
                match result {
                    Ok(names) if self.deleted_key.as_ref() == Some(&r.vault.1) => {
                        self.deleted = names;
                        self.message = None;
                        self.reconcile_rows();
                    }
                    Ok(names) => {
                        self.deleted_lists.insert(r.vault.1.clone(), names);
                        self.navigate(View {
                            resource: Resource::Deleted,
                            vault: Some(r.vault),
                            ..Default::default()
                        });
                    }
                    Err(e) => self.message = Some(e),
                }
            }
            AppEvent::Copied(r, name, result) if self.owns_action(&r) => {
                self.cancel_action();
                self.message = Some(match result.and_then(clipboard) {
                    Ok(()) => {
                        self.prefs.record(&r.vault.1, &name);
                        self.reconcile_rows();
                        format!("Copied '{name}' from {}", r.vault.0)
                    }
                    Err(e) => e,
                });
            }
            AppEvent::Edited(r, name, result) if self.owns_action(&r) => {
                self.cancel_action();
                match result {
                    Ok((value, version)) => self.open_modal(Modal::Edit {
                        vault: r.vault,
                        name,
                        value: value.into(),
                        version,
                        reveal: false,
                    }),
                    Err(e) => self.message = Some(e),
                }
            }
            AppEvent::Written(r, name, result) if self.pending_write.as_ref() == Some(&r) => {
                self.pending_write = None;
                if r.id < self.session_id {
                    self.write_notice = Some(
                        if result.is_ok() {
                            "Previous session: change accepted"
                        } else {
                            "Previous session: verify write outcome before retrying"
                        }
                        .into(),
                    );
                    return EventEffect::Changed;
                }
                if self
                    .action
                    .as_ref()
                    .is_some_and(|request| request.vault == r.vault)
                {
                    self.cancel_action();
                }
                self.invalidate_list(&r.vault);
                let success = result.is_ok();
                let outcome = result.err().unwrap_or_else(|| "Change accepted".into());
                self.write_notice = Some(format!("{outcome} · {} / {name}", r.vault.0));
                if success {
                    self.histories.remove(&(r.vault.1.clone(), name.clone()));
                    if let Some(deleted) = self.deleted_lists.get_mut(&r.vault.1) {
                        deleted.retain(|n| !n.eq_ignore_ascii_case(&name));
                    }
                    if self.is_current(&r.vault) {
                        self.deleted.retain(|n| !n.eq_ignore_ascii_case(&name));
                        self.reconcile_rows();
                        return EventEffect::Reload(r.vault);
                    }
                }
                self.reconcile_rows();
            }
            AppEvent::Copied(_, _, Ok(mut value)) | AppEvent::Edited(_, _, Ok((mut value, _))) => {
                value.zeroize();
                if !changed {
                    return EventEffect::Ignored;
                }
            }
            _ if !changed => return EventEffect::Ignored,
            _ => {}
        }
        EventEffect::Changed
    }
}
