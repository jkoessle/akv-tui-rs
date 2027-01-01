# akv — Azure Key Vault TUI and CLI

[![Release](https://github.com/jkoessle/akv-tui-rs/actions/workflows/release.yml/badge.svg)](https://github.com/jkoessle/akv-tui-rs/actions/workflows/release.yml)
[![Crate](https://img.shields.io/crates/v/akv-tui-rs.svg)](https://crates.io/crates/akv-tui-rs)
[![Downloads](https://img.shields.io/crates/d/akv-tui-rs.svg)](https://crates.io/crates/akv-tui-rs)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Search Azure Key Vault secrets across vaults and subscriptions without leaving your terminal. `akv` is a keyboard-driven terminal UI and CLI written in Rust. It uses your Azure CLI login and needs no vault inventory.

- Find secrets by name, tag or expiry without fetching their values.
- Copy a value to the clipboard without printing it to stdout.
- Browse versions, restore an older value as a new version or recover a soft-deleted secret.
- Start in read-only mode or require stronger confirmation for writes to production vaults.

[Documentation](https://jkoessle.github.io/akv-tui-rs/) · [Search across vaults](docs/search.md) · [Copy a secret](docs/copy.md) · [Compare with Azure CLI and the portal](docs/compare.md)

![Browsing Azure Key Vaults and searching for secrets with synthetic data](assets/demo.gif)

## Install

**Linux (glibc) and macOS · x64 and ARM64**

```sh
curl -q --proto '=https' -fsSL https://raw.githubusercontent.com/jkoessle/akv-tui-rs/main/install.sh | sh
```

The [installer](install.sh) verifies the release checksum and installs `akv` to `~/.local/bin`. To install elsewhere, set `AKV_INSTALL_DIR`.

- **Windows x64 or manual install:** Download the binary from [GitHub Releases](https://github.com/jkoessle/akv-tui-rs/releases), verify it against `SHA256SUMS`, then put it on your `PATH` as `akv` or `akv.exe`.
- **With Cargo:** Run `cargo install akv-tui-rs --locked` for the published crate, or `cargo install --path . --locked` from a checkout. Building this checkout requires Rust 1.90 or later.

## Quick start

Use [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) 2.54 or later with **public Azure**.
```sh
az login
az account show
akv --read-only
```

1. Check the user and tenant. `akv` discovers vaults across accessible subscriptions. No configuration or vault inventory is required.
2. Select a vault with `↑`/`↓` and press `Enter` to list its secrets. For a long vault list, type `:v billing prod` using parts of your vault name. Press `Enter` to focus the matches, then `Enter` again to open the selected vault.
3. Press `/`, type part of a secret name and press `Enter` to focus the results. Use `d` to inspect metadata and tags, then `Esc` to close the details.
4. Check the selected name and vault. Press `c` to copy the latest value. **Read-only mode allows copying** but blocks Key Vault writes. To copy an older version, press `Enter` on a secret, select the version and press `c`.
5. Press `v` to return to the vault list. Type `:gs redis` and press `Enter` to search completed lists. To include other discovered vaults, press `Ctrl+G`. This can make many Azure requests. Press `Esc` while browsing to stop the scan; completed lists remain available.

## Find a secret

Press `:` to enter a command or `/` to edit the current table's filter. Matches update locally as you type. In either prompt, letters such as `c` and `q` are text, not shortcuts. `Enter` accepts a query and focuses its first match; `Esc` cancels the preview and restores the previous selection. In the command prompt, `Tab` completes the command name and `↑`/`↓` recall commands from an empty prompt.

| Command | Scope or action |
| --- | --- |
| `:v` / `:vaults` | All discovered vaults. Bare search terms match vault names only. |
| `:sub` / `:subscriptions` | Select a subscription by name and ID. `Enter` shows its vaults without changing the Azure CLI account. |
| `:s` / `:secrets` | Secrets in the open vault only. Highlighting a vault does not open it. |
| `:gs` / `:global` | All complete lists in this session, regardless of subscription filter. `Ctrl+P` opens this prompt. |
| `:fav` / `:favorites`, `:recent` | Favorite secrets and the last 30 distinct successful copy targets, newest first for recents. |
| `:versions`, `:deleted` | Selected secret's versions or open vault's deleted secrets. |
| `:back`, `:help`, `:q` | Go back, show help or quit. |

**Check coverage before concluding a secret is missing.** A session starts with zero indexed vaults. Opening a vault adds its complete list, even if empty. Coverage counts fresh, complete lists out of discovered vaults. Lists become stale after 30 minutes. Failed refreshes can leave stale rows visible; refresh before writing. Failed subscriptions can also leave discovery incomplete.

Only `Ctrl+G` or `akv search --index 'query'` starts cross-vault listing. It queues during discovery, skips fresh lists and retries missing, failed or stale lists. Search and indexing never fetch secret values.

Combine fuzzy terms with filters, for example `:gs db env:production`. Every term must match. `env:` matches a whole configured label; `prod` is not an alias for `production`.

| Query | Match |
| --- | --- |
| `prod db` | Vault / secret pairs matching both terms |
| `vault:billing sub:engineering` | Vault and subscription names containing the given text |
| `env:production expires:30d` | Configured production vaults with secrets expiring in the next 30 days |
| `is:expired` / `is:pending` | Expired / not yet valid |
| `is:disabled` / `is:enabled` | Disabled / enabled |
| `tag:owner` / `tag:owner=platform` | Secret tag present / matching key and value |

![Resource table with search scope and keyboard shortcuts, using synthetic data](assets/screenshot.png)

## Keyboard controls

| Key | Action |
| --- | --- |
| `j` / `k` or `↓` / `↑`, `Home` / `End`, `PgUp` / `PgDn` | Move by row, jump to either end or move by page |
| `Enter` | Open the selected subscription, vault or secret's versions. On a version or deleted secret, show metadata. |
| `d` / `i` | Describe the selection without reading its value |
| `c` / `Ctrl+X` | Copy the latest or selected version / cancel a pending copy and clear matching clipboard text |
| `Esc` | Close the dialog or prompt first, then cancel a queued or active scan, then go back one view or filter change |
| `v` | Return to vaults; on the vault list, rediscover and start a fresh session |
| `Space` / `Ctrl+F` / `Ctrl+R` | Toggle a secret's favorite status / show favorites / show recents |
| `h` / `D` | Browse versions / soft-deleted secrets |
| `r` | Refresh the open vault's secrets. In versions, confirm restore as a new version; in deleted secrets, confirm recovery. |
| `a` / `e` / `Ctrl+D` | In the open vault's secrets list, add / edit / request confirmed soft-delete |
| `?` / `q` / `Ctrl+C` | Help / quit / interrupt |

Global results, favorites and recents show the vault with each secret. Opening a secret's versions binds that vault for `:s` and `:deleted`. Going back to the cross-vault list leaves no vault open. To edit or delete, open the vault's secrets list first.

**Editing:** `Tab` switches fields. Values start masked; `F2` toggles visibility. `Enter` in the value field inserts a newline. Multiline paste does not submit. Use `Ctrl+S` to submit or `Esc` to cancel. Revealed text can appear in screen recordings.

**Writes:** Check the full destination before confirming. Creation checks that the name is absent. Edits and restores recheck the current version and preserve its writable metadata. These checks require read access and are not atomic with the write: another writer can still race the final request. Writes are not automatically retried. If the outcome is uncertain, refresh and check version history before retrying. Quitting and rediscovery must wait for a pending write. Recovery depends on Azure retention and permissions; there is no purge action.

## Shell commands

```sh
akv --vault atlas-dev
akv search 'env:production db'
akv search --index 'env:production db'
akv list atlas-dev
akv info atlas-dev/db-reader
akv history atlas-dev/db-reader
akv copy atlas-dev/db-reader
akv doctor
akv --help
```

`--vault` opens a named vault. `search` opens global results with the query ready but **no lists loaded** unless you supply `--index`. `list`, `info` and `history` print names or metadata, not values. `copy` writes to the system clipboard, not stdout, and stays open until timeout or `Ctrl+C`. Use vault names, not URLs. Never pass a secret value as an argument.

## Privacy and clipboard

See the [Privacy Policy](docs/PRIVACY.md) for what `akv` stores locally and sends to Azure.

`akv` keeps discovered metadata, queries, command recall, favorites and recents in memory only. Rediscovery and exit discard them. It never caches secret values. Azure CLI credentials, shell history, redirected output, terminal recordings and copies held by the SDK or OS are outside `akv`'s control. Treat names, tags and queries as sensitive.

**Clipboard limits:** After 30 seconds by default, on manual clear or on normal exit, `akv` attempts to clear the text only if it still matches the last copy. This is best effort: an identical replacement is indistinguishable, another app can write between check and clear, and clipboard managers may retain history. Disable clipboard history or sync if your environment requires it.

## Configuration

No configuration file is required. Set `AKV_CONFIG` to an explicit TOML file or use the platform default:

- Linux: `$XDG_CONFIG_HOME/akv/config.toml` (usually `~/.config/akv/config.toml`)
- macOS: `~/Library/Application Support/akv/config.toml`
- Windows: `%APPDATA%\akv\config.toml`

The example shows the security and concurrency defaults plus optional vault policies:

```toml
[security]
read_only = false
clipboard_timeout = 30  # seconds, 1–3600
confirm_updates = true

[discovery]
max_concurrency = 6     # 1–32

[[vaults]]
name = "atlas-prod"
environment = "production"
protected = true

[[rules]]
match.name = "*-prod-*"
match.subscription = "Engineering*"
environment = "production"
protected = true

[[rules]]
match.tag.environment = "prod"
protected = true
```

- `--read-only` or `read_only = true` blocks all writes. `confirm_updates` controls confirmation for ordinary edits. Deletes always require confirmation. Protected vaults require uppercase `Y` for every write.
- `max_concurrency` limits parallel discovery and indexing requests.
- Each `[[vaults]]` entry names one exact vault. Each `[[rules]]` entry needs at least one match and either an environment label or `protected = true`. Match fields are `name`, `subscription` (display name), `subscription_id`, `resource_group` and `tag.<key>` (vault tag). All conditions must match. Matching ignores case, covers the entire field and supports only `*` as a wildcard.
- An exact vault label takes precedence over the first matching rule that sets a label. There is no built-in production naming convention. Any matching protection applies, regardless of label. If missing discovery data leaves a protection rule undecided, `akv` marks the uncertainty and requires uppercase `Y`.

## Troubleshooting

- **Sign-in or missing vaults:** Run `akv doctor` to check CLI login, Azure Resource Manager (ARM) discovery and clipboard initialization without reading clipboard contents. Check `az account show` and ARM permissions across subscriptions. After switching accounts or tenants, press `v` on the vault list to rediscover. A cached token can delay detection of a login change.
- **403 or failed lists:** ARM visibility does not grant Key Vault access. Check secret list permissions, get permissions for values and the permissions for any writes. Check firewall, private endpoint and DNS access. Retry one list with `r` or resume indexing with `Ctrl+G`.
- **Invalid configuration:** Unknown keys, invalid limits and unreadable explicit files stop startup. Check `AKV_CONFIG` and fix the reported setting or line. Remove `persist_history` and `confirm_deletes` from `[security]`, even if set to their former defaults. Keep any `read_only = true` setting.
- **Clipboard unavailable:** On Linux, use an accessible X11 or supported Wayland clipboard. Check the desktop session and clipboard permissions.
- **Diagnostics:** `akv --debug` writes operational messages to `azure_tui.log` in the current directory. Redact identifying details before sharing output.

For optional cleanup, manually remove old `azure_tui.log` files from previous working directories and any old preferences file below. `akv` does not read, import, overwrite or delete those preferences.

- Linux: `$XDG_DATA_HOME/akv/preferences.json` (usually `~/.local/share/akv/preferences.json`)
- macOS: `~/Library/Application Support/akv/preferences.json`
- Windows: `%LOCALAPPDATA%\akv\preferences.json`

## Acknowledgements

`akv-tui-rs` is made possible by [ratatui](https://github.com/ratatui-org/ratatui), [crossterm](https://github.com/crossterm-rs/crossterm), and the [Azure SDK for Rust](https://github.com/Azure/azure-sdk-for-rust).

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Related Projects

- [Azure CLI](https://github.com/Azure/azure-cli) - Official Azure command-line interface
- [ratatui](https://github.com/ratatui-org/ratatui) - The TUI framework powering this tool
- [azure-sdk-for-rust](https://github.com/Azure/azure-sdk-for-rust) - Azure SDK for Rust

## License

This project is licensed under the [Apache License 2.0](LICENSE).

---

*This project was built with the assistance of [oh-my-pi](https://github.com/can1357/oh-my-pi), [Antigravity](https://antigravity.google) and various LLMs.*
