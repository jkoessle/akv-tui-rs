# Architecture

`akv` is a Rust binary with an interactive terminal and read-only commands. Both use the Azure CLI identity, Azure Resource Manager (ARM) for discovery and the Azure Key Vault SDK for data-plane operations. It targets public Azure.

## Request ownership

`cli.rs` loads configuration and either runs a command or returns launch options. `main.rs` owns the terminal, clipboard and `App`. Crossterm input and Tokio service events meet in one loop. Ratatui draws from this state; `ui.rs` never talks to Azure. `service.rs` starts requests and returns events defined in `model.rs`.

- Discovery, list loads, indexing and foreground reads have independent request IDs. Leaving a vault or superseding a request invalidates irrelevant results. Clearing the clipboard also invalidates a pending copy.
- `app.rs` accepts events only for the matching operation. `app/picker.rs` reconciles completed index results and direct loads. An initial load can display pages progressively; a failed refresh does not replace a complete list with a partial one.
- `app/mutations.rs` binds a write to its destination before confirmation. One write may be pending. Navigation cannot redirect it, and quitting waits for its result or timeout. Completion invalidates the originating vault and refreshes it only if still open. The write notice survives unrelated background results.

## Authentication and discovery

`session.rs` records the Azure CLI tenant and user, scopes the credential to the tenant and checks identity around token acquisition. A shared, in-memory Key Vault token avoids a CLI process per vault during global search. Value reads and writes also check the CLI identity before dispatch. Rediscovery starts a new session; an identity change separates caches and preferences.

`azure.rs` pages through subscriptions and limits concurrent vault discovery. Successful subscriptions remain usable if others fail. Vault endpoints are derived from validated public Azure names. ARM and Key Vault pagination reject unexpected origins and repeated links before fetching another page. Listing secret properties supplies names, dates, status and tags, not values.

## Data lifetime

| Data | Lifetime |
| --- | --- |
| Vault names, subscription labels and secret metadata | In memory for the session. `catalog.rs` evaluates fuzzy terms, filters and health counts locally. Global indexing starts only on request. |
| Favorites and recent copy targets | `preferences.rs` partitions references by tenant and user. Favorites persist; recents are session-only by default. Local updates lock a sibling file and replace the data file atomically. |
| Secret values | Fetched for an explicit operation, never part of a list, preference or search index. `editor.rs` masks by default. Editor and confirmation buffers are zeroized on drop; this does not guarantee erasure of SDK, terminal or OS copies. |
| Clipboard | `clipboard.rs` retains a keyed fingerprint and deadline to avoid clearing unrelated text. OS clipboard history and concurrent writers are outside the process's control. |

## Mutations and recovery

`history.rs` checks the current version before an edit or restore and requires Azure's explicit `SecretNotFound` response before creating a secret. Rotation preserves current writable metadata. Restore reads the selected version's value and writes it as a new version, not a rollback of the vault's history. Recovery acts on soft-deleted secrets; there is no purge operation.

The version check and Set Secret are separate requests, not a transaction. Mutation clients disable automatic SDK retries. A lost response can mean a change succeeded; refresh before retrying. Error messages avoid raw service bodies, which may contain values.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for offline fixtures, verification and demo capture.
