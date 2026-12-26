---
description: How akv uses Azure CLI authentication, discovers vaults, indexes metadata in memory and handles secret values and writes.
---

# Architecture

`akv` is a Rust binary with an interactive terminal and read-only commands. Both use the Azure CLI identity, Azure Resource Manager (ARM) for discovery and the Azure Key Vault SDK for data-plane operations. It targets public Azure.

## Terminal and navigation

`cli.rs` loads configuration and either runs a command or returns launch options. `main.rs` owns the terminal, clipboard and `App`. It draws before authentication completes and routes Crossterm input and Tokio service events through one loop. `ui.rs` draws the visible rows of one resource table and any active dialog. Rendering, highlighting and query edits never issue Azure requests.

`app/commands.rs` handles commands, filters and session-only recall. A dialog or prompt owns input until dismissed or submitted. A query previews results separately from the committed view. Enter accepts the query; opening a row takes another press. Copying is a separate action. A terminal too small to show the target cannot authorize a row action or confirmation.

`app/navigation.rs` tracks the resource, scope, query, selected identity and scroll position for each step back. It stores neither result sets nor editor contents on the stack. Subscription IDs distinguish equal display names. Vault URIs distinguish secrets with the same name. When a selection disappears, the user must select again before acting. A vault is bound only in its secrets, versions and deleted views.

## Authentication and discovery

`session.rs` binds the Azure CLI credential to the tenant and checks the tenant and user around token acquisition, before indexing and before value reads and writes. A shared, in-memory Key Vault token can delay detection of external login changes. There is no idle identity polling. A detected mismatch blocks access, drops session state and attempts to clear matching clipboard contents. Rediscovery starts a new session.

`azure.rs` pages through subscriptions and limits concurrent vault discovery. Successful subscriptions remain usable if others fail. Only a complete, empty ARM discovery triggers the `az keyvault list` fallback. Vault endpoints use validated public Azure names. ARM and Key Vault pagination reject unexpected origins and repeated links. `config.rs` classifies vaults from discovery fields, without extra requests. Missing fields can leave protection uncertain; those vaults require the stronger confirmation.

## Request ownership and search

`service.rs` schedules work and returns events defined in `model.rs`. `app.rs` accepts results only for the owning session and operation. Leaving a view invalidates obsolete foreground reads. Clearing the clipboard invalidates pending copies.

- `app/index.rs` tracks scans and coverage. Only `Ctrl+G` or `akv search --index 'query'` requests a cross-vault scan. One request can queue during discovery. Workers skip fresh lists and respect the configured concurrency limit.
- Foreground loads and scans share one complete metadata list per vault URI. A per-vault generation rejects superseded responses after refresh or mutation. Failed refreshes leave previous rows stale; partial pages never replace a complete list. Cancelling a scan retains completed lists.
- Coverage counts fresh, complete lists, including empty ones, against unique discovered vaults. Lists age after 30 minutes. `catalog.rs` evaluates fuzzy terms, filters and health counts locally. A subscription filter does not restrict global search.

## Data lifetime

| Data | Lifetime |
| --- | --- |
| Discovery facts, classifications, secret metadata, queries and command recall | In memory until session reset or exit. Debug diagnostics exclude resource and account identifiers, queries, response bodies and values. |
| Favorites and recent copy targets | `preferences.rs` holds session-only references and keeps the 30 most recent distinct successful copy targets. |
| Secret values | Transient during explicit copy, edit or mutation operations. `editor.rs` masks by default. Editor and confirmation buffers are zeroized on drop; this does not guarantee erasure of SDK, terminal or OS copies. |
| Clipboard | `clipboard.rs` retains a keyed fingerprint and deadline to avoid clearing unrelated text. OS clipboard history and concurrent writers are outside the process's control. |

## Mutations and recovery

`app/mutations.rs` binds a write to its destination before confirmation. Read-only mode blocks all writes. Deletes always require confirmation. Only one write may be pending; navigation cannot redirect it, and quitting or rediscovering must wait for it to settle. Completion invalidates only the originating vault's list.

`history.rs` checks the current version before an edit or restore and requires Azure's explicit `SecretNotFound` response before creating a secret. Rotation preserves current writable metadata. Restore reads the selected version's value and writes it as a new version, not a rollback of the vault's history. Recovery acts on soft-deleted secrets; there is no purge operation.

The version check and Set Secret are separate requests, not a transaction. Mutation clients disable automatic SDK retries. A lost response can mean a change succeeded; refresh before retrying. Error messages avoid raw service bodies, which may contain values.

See [CONTRIBUTING.md](https://github.com/jkoessle/akv-tui-rs/blob/main/CONTRIBUTING.md) for offline fixtures, verification and demo capture.
