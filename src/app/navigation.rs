use super::{App, InputMode};
use crate::{catalog::Query, history::Version, model::Vault};
use std::{borrow::Cow, cmp::Reverse, collections::BTreeMap, mem};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Resource {
    #[default]
    Vaults,
    Subscriptions,
    Secrets,
    Global,
    Favorites,
    Recent,
    Versions,
    Deleted,
}

#[derive(Clone, Debug, Default)]
pub struct View {
    pub resource: Resource,
    pub vault: Option<Vault>,
    pub secret: Option<String>,
    pub subscription: Option<String>,
    pub query: String,
    pub selection: Selection,
    pub offset: usize,
}

impl View {
    fn same_scope(&self, other: &Self) -> bool {
        self.resource == other.resource
            && self.vault == other.vault
            && self.secret == other.secret
            && self.subscription == other.subscription
    }
}

#[derive(Clone, Debug, Default)]
pub enum Selection {
    #[default]
    Initial,
    Selected(RowId),
    Missing,
}

// The enclosing view distinguishes subscription IDs from vault URIs.
#[derive(Clone, Debug)]
pub struct RowId {
    scope: String,
    name: Option<String>,
    version: Option<String>,
}

fn same_uri(left: &str, right: &str) -> bool {
    left.trim_end_matches('/')
        .eq_ignore_ascii_case(right.trim_end_matches('/'))
}

impl RowId {
    fn matches(&self, row: Row<'_>) -> bool {
        match row {
            Row::Subscription { id, .. } => self.scope.eq_ignore_ascii_case(id),
            Row::Vault(vault) => same_uri(&self.scope, &vault.1),
            Row::Secret { vault, name } => {
                same_uri(&self.scope, &vault.1)
                    && self
                        .name
                        .as_ref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(name))
            }
            // A versions/deleted table is already bound to this view's full scope.
            Row::Version(v) => self
                .version
                .as_ref()
                .is_some_and(|id| id.eq_ignore_ascii_case(&v.id)),
            Row::Deleted(name) => self
                .name
                .as_ref()
                .is_some_and(|s| s.eq_ignore_ascii_case(name)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Row<'a> {
    Vault(&'a Vault),
    Subscription {
        id: &'a str,
        label: &'a str,
        count: usize,
    },
    Secret {
        vault: &'a Vault,
        name: &'a str,
    },
    Version(&'a Version),
    Deleted(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretTarget {
    pub vault: Vault,
    pub name: String,
    pub version: Option<String>,
}

#[derive(Default)]
pub struct Navigation {
    committed: View,
    preview: Option<View>,
    stack: Vec<View>,
    matches: Matches,
    cursor: Option<usize>,
}

// Only the visible view has results. Both indices refer to the current
// catalog; neither goes onto the stack or authorizes a later action.
struct Hit {
    vault: usize,
    item: usize,
    score: i64,
}

#[derive(Default)]
struct Matches {
    rows: Vec<Hit>,
    total: usize,
}

const MISSING: &str = "Selection disappeared. Move to select another row.";

impl App {
    pub fn view(&self) -> &View {
        &self.nav.committed
    }

    pub fn previewing(&self) -> bool {
        self.nav.preview.is_some()
    }

    pub fn visible_view(&self) -> &View {
        self.nav.preview.as_ref().unwrap_or_else(|| self.view())
    }

    pub fn open_vault(&self) -> Option<&Vault> {
        match self.view().resource {
            Resource::Secrets | Resource::Versions | Resource::Deleted => {
                self.view().vault.as_ref()
            }
            _ => None,
        }
    }

    pub fn navigate(&mut self, next: View) {
        self.nav.preview = None;
        self.commit_view(next);
        self.reconcile_rows();
    }

    fn commit_view(&mut self, mut next: View) {
        self.cancel_action();
        let changed_scope = !self.view().same_scope(&next);
        let push = changed_scope || self.view().query != next.query;
        next.selection = Selection::Initial;
        next.offset = 0;
        let old = mem::replace(&mut self.nav.committed, next);
        if push {
            self.nav.stack.push(old);
        }
        if changed_scope {
            self.activate_view();
        }
    }

    pub(super) fn return_to_vaults(&mut self) {
        if let Some(i) = self
            .nav
            .stack
            .iter()
            .rposition(|v| v.resource == Resource::Vaults)
        {
            self.nav.stack.truncate(i + 1);
            self.back();
        }
    }

    pub fn back(&mut self) -> bool {
        let Some(previous) = self.nav.stack.pop() else {
            return false;
        };
        self.cancel_action();
        let changed_scope = !self.view().same_scope(&previous);
        self.nav.preview = None;
        self.nav.committed = previous;
        if changed_scope {
            self.activate_view();
        }
        self.reconcile_rows();
        true
    }

    pub fn set_preview(&mut self, next: Option<View>) {
        if next.is_none() && self.nav.preview.is_none() {
            return;
        }
        self.nav.preview = next.map(|mut view| {
            view.selection = Selection::Initial;
            view.offset = 0;
            view
        });
        self.reconcile_rows();
    }

    pub fn accept_preview(&mut self) {
        if let Some(next) = self.nav.preview.take() {
            self.commit_view(next);
            // The preview already scored these rows. Committing only focuses them.
            self.select_first();
        }
    }

    pub fn row_count(&self) -> usize {
        self.nav.matches.rows.len()
    }

    pub fn total_rows(&self) -> usize {
        self.nav.matches.total
    }

    pub fn cursor(&self) -> Option<usize> {
        if self.input_mode() == InputMode::Browse {
            self.nav.cursor
        } else {
            None
        }
    }

    pub fn offset(&self) -> usize {
        self.visible_view().offset
    }

    pub fn set_offset(&mut self, offset: usize) {
        if self.nav.preview.is_none() && self.input_mode() == InputMode::Browse {
            self.nav.committed.offset = offset.min(self.row_count().saturating_sub(1));
        }
    }

    fn local_names(&self, vault: &Vault) -> &[String] {
        if self.current_vault.as_ref() == Some(vault) {
            &self.secrets
        } else {
            self.vault_secret_cache
                .get(&vault.1)
                .map_or(&[], |cache| &cache.secrets)
        }
    }

    fn saved(&self, resource: Resource) -> &[(String, String)] {
        if resource == Resource::Recent {
            self.prefs.recent()
        } else {
            self.prefs.favorites()
        }
    }

    fn subscription_fields(&self, vault: &Vault) -> (&str, &str) {
        let facts = self.facts(vault);
        let id = facts
            .and_then(|f| f.subscription_id.as_deref())
            .unwrap_or_default();
        let label = if id.is_empty() {
            "Unknown"
        } else {
            facts
                .and_then(|f| f.subscription_label.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id)
        };
        (id, label)
    }

    // Subscription hits index the vaults followed by subscriptions discovered
    // without vaults. Either source can provide the group's display label.
    fn subscription_at(&self, index: usize) -> Option<(&str, &str)> {
        if let Some(vault) = self.vaults.get(index) {
            return Some(self.subscription_fields(vault));
        }
        let (id, label) = self.empty_subscriptions.get(index - self.vaults.len())?;
        Some((
            id,
            label
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id),
        ))
    }

    pub fn row(&self, i: usize) -> Option<Row<'_>> {
        let view = self.visible_view();
        let hit = self.nav.matches.rows.get(i)?;
        Some(match view.resource {
            Resource::Vaults => Row::Vault(self.vaults.get(hit.vault)?),
            Resource::Subscriptions => {
                let (id, label) = self.subscription_at(hit.vault)?;
                Row::Subscription {
                    id,
                    label,
                    count: hit.item,
                }
            }
            Resource::Secrets => {
                let vault = view.vault.as_ref()?;
                Row::Secret {
                    vault,
                    name: self.local_names(vault).get(hit.item)?,
                }
            }
            Resource::Global => {
                let vault = self.vaults.get(hit.vault)?;
                Row::Secret {
                    vault,
                    name: self
                        .vault_secret_cache
                        .get(&vault.1)?
                        .secrets
                        .get(hit.item)?,
                }
            }
            Resource::Favorites | Resource::Recent => Row::Secret {
                vault: self.vaults.get(hit.vault)?,
                name: &self.saved(view.resource).get(hit.item)?.1,
            },
            Resource::Versions => Row::Version(self.versions.get(hit.item)?),
            Resource::Deleted => Row::Deleted(self.deleted.get(hit.item)?),
        })
    }

    pub fn selected_target(&self) -> Option<SecretTarget> {
        let row = self.row(self.nav.cursor?)?;
        // Never allow an index to redirect an action if the collection changed.
        if !matches!(&self.view().selection, Selection::Selected(id) if id.matches(row)) {
            return None;
        }
        let (vault, name, version) = match row {
            Row::Secret { vault, name } => (vault, name, None),
            Row::Version(v) => (
                self.open_vault()?,
                self.view().secret.as_deref()?,
                Some(v.id.clone()),
            ),
            _ => return None,
        };
        Some(SecretTarget {
            vault: vault.clone(),
            name: name.to_owned(),
            version,
        })
    }

    pub fn move_by(&mut self, delta: isize) {
        if self.nav.preview.is_some() || self.input_mode() != InputMode::Browse || delta == 0 {
            return;
        }
        let Some(last) = self.row_count().checked_sub(1) else {
            return;
        };
        let dest = match self.nav.cursor {
            Some(i) => i.saturating_add_signed(delta).min(last),
            None if delta == isize::MAX => last,
            None if delta == isize::MIN => 0,
            None if delta < 0 => last,
            None => 0,
        };
        if self.nav.cursor != Some(dest) {
            self.select(dest);
        }
    }

    fn select(&mut self, index: usize) {
        let Some(row) = self.row(index) else { return };
        let (scope, name, version) = match row {
            Row::Vault(vault) => (vault.1.as_str(), None, None),
            Row::Subscription { id, .. } => (id, None, None),
            Row::Secret { vault, name } => (vault.1.as_str(), Some(name), None),
            Row::Deleted(name) => (self.open_vault().unwrap().1.as_str(), Some(name), None),
            Row::Version(v) => (
                self.open_vault().unwrap().1.as_str(),
                self.view().secret.as_deref(),
                Some(v.id.as_str()),
            ),
        };
        self.nav.committed.selection = Selection::Selected(RowId {
            scope: scope.to_owned(),
            name: name.map(str::to_owned),
            version: version.map(str::to_owned),
        });
        self.nav.cursor = Some(index);
        if self.message.as_deref() == Some(MISSING) {
            self.message = None;
        }
    }

    fn select_first(&mut self) {
        self.nav.cursor = None;
        if self.row_count() > 0 {
            self.select(0);
        }
    }

    pub fn reconcile_rows(&mut self) {
        let mut matches = mem::take(&mut self.nav.matches);
        matches.collect(self);
        self.nav.matches = matches;
        if self.nav.preview.is_some() {
            self.nav.cursor = None;
            return;
        }

        self.nav.committed.offset = self.view().offset.min(self.row_count().saturating_sub(1));
        match &self.view().selection {
            Selection::Initial => self.select_first(),
            Selection::Missing => {
                self.nav.cursor = None;
                if self.message.is_none() {
                    self.message = Some(MISSING.into());
                }
            }
            Selection::Selected(id) => {
                let matches = |&i: &usize| self.row(i).is_some_and(|row| id.matches(row));
                self.nav.cursor = self
                    .nav
                    .cursor
                    .filter(matches)
                    .or_else(|| (0..self.row_count()).find(matches));
                if self.nav.cursor.is_none() {
                    self.nav.committed.selection = Selection::Missing;
                    self.message = Some(MISSING.into());
                }
            }
        }
    }
}

impl Matches {
    fn collect(&mut self, app: &App) {
        self.rows.clear();
        self.total = 0;
        let view = app.visible_view();
        let mut query = Query::new(&view.query);
        match view.resource {
            Resource::Vaults => {
                for (i, vault) in app.vaults.iter().enumerate() {
                    let (id, _) = app.subscription_fields(vault);
                    if view
                        .subscription
                        .as_deref()
                        .is_some_and(|sub| !sub.eq_ignore_ascii_case(id))
                    {
                        continue;
                    }
                    self.total += 1;
                    let (name, env, sub) = app.context(vault);
                    if query.scope(name, env, sub, id, "") {
                        let tags = app.facts(vault).and_then(|f| f.tags.as_ref());
                        if let Some(score) = query.score(name, None, tags) {
                            self.rows.push(Hit {
                                vault: i,
                                item: 0,
                                score,
                            });
                        }
                    }
                }
                self.rows
                    .sort_unstable_by_key(|hit| (Reverse(hit.score), &app.vaults[hit.vault]));
            }
            Resource::Subscriptions => {
                let mut groups = BTreeMap::new();
                for i in 0..app.vaults.len() + app.empty_subscriptions.len() {
                    let (id, label) = app.subscription_at(i).unwrap();
                    let key = if id.bytes().any(|b| b.is_ascii_uppercase()) {
                        Cow::Owned(id.to_ascii_lowercase())
                    } else {
                        Cow::Borrowed(id)
                    };
                    let (source, count, named) = groups.entry(key).or_insert((i, 0, false));
                    if !*named && !label.eq_ignore_ascii_case(id) {
                        *source = i;
                        *named = true;
                    }
                    *count += usize::from(i < app.vaults.len());
                }
                self.total = groups.len();
                for (vault, count, _) in groups.into_values() {
                    let (id, label) = app.subscription_at(vault).unwrap();
                    if query.scope("", "", label, id, id)
                        && let Some(score) = query.score(label, None, None)
                    {
                        self.rows.push(Hit {
                            vault,
                            item: count,
                            score,
                        });
                    }
                }
                self.rows.sort_unstable_by_key(|hit| {
                    let (id, label) = app.subscription_at(hit.vault).unwrap();
                    (Reverse(hit.score), label, id)
                });
            }
            Resource::Global => {
                for (i, vault) in app.vaults.iter().enumerate() {
                    let Some(cache) = app.vault_secret_cache.get(&vault.1) else {
                        continue;
                    };
                    self.total += cache.secrets.len();
                    if !scope(&mut query, app, vault, &vault.0) {
                        continue;
                    }
                    for (item, name) in cache.secrets.iter().enumerate() {
                        let meta = if query.needs_metadata {
                            cache.metadata.get(name)
                        } else {
                            None
                        };
                        if let Some(score) = query.score(name, meta, None) {
                            self.rows.push(Hit {
                                vault: i,
                                item,
                                score,
                            });
                        }
                    }
                }
                // Both discovery and complete lists are kept in identity order.
                if !view.query.is_empty() {
                    self.rows
                        .sort_unstable_by_key(|hit| (Reverse(hit.score), hit.vault, hit.item));
                }
            }
            Resource::Favorites | Resource::Recent => {
                let saved = app.saved(view.resource);
                for (item, (uri, name)) in saved.iter().enumerate() {
                    let Some((i, vault)) = app
                        .vaults
                        .iter()
                        .enumerate()
                        .find(|(_, v)| same_uri(uri, &v.1))
                    else {
                        continue;
                    };
                    self.total += 1;
                    if !scope(&mut query, app, vault, &vault.0) {
                        continue;
                    }
                    let meta = if query.needs_metadata {
                        app.metadata_for(vault, name)
                    } else {
                        None
                    };
                    if let Some(score) = query.score(name, meta, None) {
                        self.rows.push(Hit {
                            vault: i,
                            item,
                            score,
                        });
                    }
                }
                if view.resource == Resource::Favorites {
                    self.rows.sort_unstable_by_key(|hit| {
                        (
                            Reverse(hit.score),
                            &app.vaults[hit.vault],
                            &saved[hit.item].1,
                        )
                    });
                }
            }
            Resource::Secrets | Resource::Versions | Resource::Deleted => {
                let Some(vault) = view.vault.as_ref() else {
                    return;
                };
                let in_scope = scope(&mut query, app, vault, "");
                if view.resource == Resource::Versions {
                    self.total = app.versions.len();
                    if !in_scope {
                        return;
                    }
                    for (item, version) in app.versions.iter().enumerate() {
                        if let Some(score) = query.score(&version.id, None, None) {
                            self.rows.push(Hit {
                                vault: 0,
                                item,
                                score,
                            });
                        }
                    }
                    // Preserve newest-first version order on a tie.
                    if !view.query.is_empty() {
                        self.rows
                            .sort_unstable_by_key(|hit| (Reverse(hit.score), hit.item));
                    }
                } else {
                    let names = if view.resource == Resource::Secrets {
                        app.local_names(vault)
                    } else {
                        &app.deleted
                    };
                    self.total = names.len();
                    if !in_scope {
                        return;
                    }
                    for (item, label) in names.iter().enumerate() {
                        let meta = if view.resource == Resource::Secrets && query.needs_metadata {
                            app.metadata_for(vault, label)
                        } else {
                            None
                        };
                        if let Some(score) = query.score(label, meta, None) {
                            self.rows.push(Hit {
                                vault: 0,
                                item,
                                score,
                            });
                        }
                    }
                    self.rows
                        .sort_unstable_by_key(|hit| (Reverse(hit.score), &names[hit.item]));
                }
            }
        }
    }
}

fn scope(query: &mut Query<'_>, app: &App, vault: &Vault, extra: &str) -> bool {
    let (name, env, sub) = app.context(vault);
    let (id, _) = app.subscription_fields(vault);
    query.scope(name, env, sub, id, extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppEvent, VaultCacheEntry, VaultFacts};
    use std::time::Instant;

    fn vault(name: &str) -> Vault {
        (name.into(), format!("https://{name}.vault.azure.net/"))
    }

    fn cache(app: &mut App, vault: &Vault, names: &[&str]) {
        app.vault_secret_cache.insert(
            vault.1.clone(),
            VaultCacheEntry {
                generation: 1,
                metadata: Default::default(),
                refreshed_at: Instant::now(),
                stale: false,
                secrets: names.iter().map(|name| (*name).into()).collect(),
            },
        );
    }

    #[test]
    fn back_restores_scope_and_identity_after_an_index_update() {
        let mut app = App::new();
        let (a, b) = (vault("alpha"), vault("bravo"));
        app.vaults = vec![a.clone(), b.clone()];
        cache(&mut app, &a, &["key"]);
        cache(&mut app, &b, &["key"]);
        app.enter_vault(a.clone());
        app.navigate(View {
            resource: Resource::Global,
            ..View::default()
        });
        app.move_by(isize::MAX);
        app.set_offset(1);
        assert_eq!(app.selected_target().unwrap().vault, b);
        app.navigate(View {
            resource: Resource::Versions,
            vault: Some(b.clone()),
            secret: Some("key".into()),
            ..View::default()
        });
        assert_eq!(app.open_vault(), Some(&b));
        cache(&mut app, &a, &["another", "key"]);
        assert!(app.back());
        assert!(app.open_vault().is_none());
        assert_eq!(app.selected_target().unwrap().vault, b);
        assert_eq!(app.cursor(), Some(2));
        assert_eq!(app.offset(), 1);
        assert!(app.back());
        assert_eq!(app.open_vault(), Some(&a));
    }

    #[test]
    fn disappearing_selection_requires_movement_even_after_more_pages() {
        let mut app = App::new();
        let a = vault("alpha");
        app.vaults.push(a.clone());
        app.navigate(View {
            resource: Resource::Global,
            ..View::default()
        });
        assert!(app.selected_target().is_none());
        cache(&mut app, &a, &["key", "other"]);
        app.reconcile_rows();
        assert_eq!(app.selected_target().unwrap().name, "key");
        cache(&mut app, &a, &["a", "KEY", "other"]);
        app.reconcile_rows();
        assert_eq!(app.selected_target().unwrap().name, "KEY");
        cache(&mut app, &a, &["a", "other"]);
        app.reconcile_rows();
        assert!(app.selected_target().is_none());
        cache(&mut app, &a, &["a", "other", "z"]);
        app.reconcile_rows();
        assert!(app.selected_target().is_none());
        app.move_by(isize::MAX);
        assert_eq!(app.selected_target().unwrap().name, "z");
        app.move_by(isize::MIN);
        assert_eq!(app.selected_target().unwrap().name, "a");
    }

    #[test]
    fn version_selection_is_bound_to_the_id_not_an_index() {
        let mut app = App::new();
        app.navigate(View {
            resource: Resource::Versions,
            vault: Some(vault("alpha")),
            secret: Some("key".into()),
            ..View::default()
        });
        let version = |id: &str| Version {
            id: id.into(),
            created: String::new(),
            enabled: true,
            expires: String::new(),
        };
        app.versions.push(version("first"));
        app.reconcile_rows();
        app.versions.insert(0, version("new"));
        app.reconcile_rows();
        assert_eq!(app.cursor(), Some(1));
        assert_eq!(
            app.selected_target().unwrap().version.as_deref(),
            Some("first")
        );
        app.versions.pop();
        app.reconcile_rows();
        assert!(app.selected_target().is_none());
    }

    #[test]
    fn empty_subscription_keeps_selection_and_label_when_fallback_vaults_arrive() {
        let mut app = App::new();
        let request = app.begin_discovery();
        app.navigate(View {
            resource: Resource::Subscriptions,
            query: "sub:team".into(),
            ..View::default()
        });
        app.apply_event(
            AppEvent::EmptySubscription(request, "one".into(), Some("Team Z".into())),
            |_| panic!("unexpected copy"),
        );
        assert!(matches!(
            app.row(app.cursor().unwrap()),
            Some(Row::Subscription {
                id: "one",
                label: "Team Z",
                count: 0
            })
        ));
        app.navigate(View {
            subscription: Some("one".into()),
            ..View::default()
        });
        assert_eq!(app.row_count(), 0);
        let facts = |id: &str, label: Option<&str>| VaultFacts {
            subscription_id: Some(id.into()),
            subscription_label: label.map(str::to_owned),
            ..Default::default()
        };
        app.apply_event(
            AppEvent::Progress(
                request,
                vec![
                    (vault("alpha"), facts("ONE", None)),
                    (vault("bravo"), facts("two", Some("Team A"))),
                    (vault("charlie"), facts("three", None)),
                ],
            ),
            |_| panic!("unexpected copy"),
        );
        assert!(matches!(app.row(0), Some(Row::Vault(v)) if v.0 == "alpha"));
        assert!(app.back());
        assert_eq!(app.total_rows(), 3);
        assert_eq!(app.row_count(), 2);
        assert_eq!(app.cursor(), Some(1));
        assert!(matches!(
            app.row(1),
            Some(Row::Subscription {
                label: "Team Z",
                count: 1,
                ..
            })
        ));
    }

    #[test]
    fn fallback_label_replaces_id_only_subscription() {
        let mut app = App::new();
        let request = app.begin_discovery();
        app.apply_event(
            AppEvent::EmptySubscription(request, "one".into(), None),
            |_| panic!("unexpected copy"),
        );
        app.navigate(View {
            resource: Resource::Subscriptions,
            query: "one".into(),
            ..View::default()
        });
        assert!(matches!(
            app.row(0),
            Some(Row::Subscription {
                label: "one",
                count: 0,
                ..
            })
        ));
        app.apply_event(
            AppEvent::Progress(
                request,
                vec![(
                    vault("alpha"),
                    VaultFacts {
                        subscription_id: Some("one".into()),
                        subscription_label: Some("Engineering".into()),
                        ..Default::default()
                    },
                )],
            ),
            |_| panic!("unexpected copy"),
        );
        assert_eq!(app.row_count(), 1);
        assert!(matches!(
            app.row(0),
            Some(Row::Subscription {
                label: "Engineering",
                count: 1,
                ..
            })
        ));
    }

    #[test]
    fn same_scope_query_and_back_discard_pending_edits() {
        let mut app = App::new();
        let v = vault("alpha");
        cache(&mut app, &v, &["first", "second"]);
        app.enter_vault(v.clone());
        let first = app.begin_action(v.clone());
        app.navigate(View {
            query: "second".into(),
            ..app.view().clone()
        });
        let late = |app: &mut App, request, name: &str| {
            app.apply_event(
                AppEvent::Edited(request, name.into(), Ok(("dummy".into(), "v1".into()))),
                |_| panic!("unexpected copy"),
            );
            assert!(app.modal.is_none());
        };
        late(&mut app, first, "first");
        let second = app.begin_action(v);
        assert!(app.back());
        late(&mut app, second, "second");
    }

    #[test]
    fn filtered_recent_keeps_newest_before_a_better_match() {
        let mut app = App::new();
        let v = vault("alpha");
        app.prefs.record(&v.1, "key");
        app.prefs.record(&v.1, "monkey");
        app.prefs.record(&v.1, "token");
        app.vaults.push(v);
        app.navigate(View {
            resource: Resource::Recent,
            query: "key".into(),
            ..View::default()
        });
        assert_eq!(app.row_count(), 2);
        assert_eq!(app.selected_target().unwrap().name, "monkey");
    }

    #[test]
    fn subscription_scope_uses_id_not_shared_label_or_unknown_group() {
        let mut app = App::new();
        let id = app.begin_discovery();
        let known = |id: &str| VaultFacts {
            subscription_id: Some(id.into()),
            subscription_label: Some("Engineering".into()),
            ..Default::default()
        };
        app.apply_event(
            AppEvent::Progress(
                id,
                vec![
                    (vault("alpha"), known("one")),
                    (vault("bravo"), known("two")),
                    (vault("charlie"), known("ONE")),
                    (vault("delta"), VaultFacts::default()),
                ],
            ),
            |_| panic!("unexpected copy"),
        );
        app.navigate(View {
            resource: Resource::Subscriptions,
            query: "engineering".into(),
            ..View::default()
        });
        assert_eq!(app.row_count(), 2);
        assert!(matches!(
            app.row(0),
            Some(Row::Subscription {
                id: "one",
                count: 2,
                ..
            })
        ));
        for (id, name) in [("two", "bravo"), ("", "delta")] {
            app.navigate(View {
                subscription: Some(id.into()),
                ..View::default()
            });
            assert_eq!(app.total_rows(), 1);
            assert!(matches!(app.row(0), Some(Row::Vault(v)) if v.0 == name));
        }
    }

    #[test]
    fn cancelling_a_draft_restores_the_original_row_not_its_old_position() {
        let mut app = App::new();
        app.vaults = vec![vault("alpha"), vault("bravo")];
        app.reconcile_rows();
        app.move_by(1);
        app.set_offset(1);
        app.set_preview(Some(View {
            query: "alpha".into(),
            ..View::default()
        }));
        assert_eq!(app.cursor(), None);
        assert_eq!(app.row_count(), 1);
        app.vaults.insert(0, vault("aaardvark"));
        app.reconcile_rows();
        app.set_preview(None);
        assert_eq!(app.cursor(), Some(2));
        assert_eq!(app.offset(), 1);
        app.set_preview(Some(View::default()));
        app.accept_preview();
        assert_eq!(app.cursor(), Some(0));
        assert!(!app.back());
    }

    #[test]
    fn recent_targets_keep_recency_across_vaults_and_case_changes() {
        let mut app = App::new();
        let (a, b) = (vault("alpha"), vault("bravo"));
        app.vaults = vec![a.clone(), b.clone()];
        app.prefs.record(&a.1, "abc");
        app.prefs.record(&b.1.to_ascii_uppercase(), "xyz");
        app.navigate(View {
            resource: Resource::Recent,
            ..View::default()
        });
        assert_eq!(app.selected_target().unwrap().vault, b);
        app.prefs.record(&a.1, "abc");
        app.reconcile_rows();
        assert_eq!(app.cursor(), Some(1));
        assert_eq!(app.selected_target().unwrap().vault, b);
    }
}
