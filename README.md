<p align="center">
  <img src="assets/banner.png" alt="akv-tui banner" width="600"><br>
  <br>
  <a href="https://github.com/jkoessle/akv-tui-rs/actions/workflows/release.yml">
    <img src="https://github.com/jkoessle/akv-tui-rs/actions/workflows/release.yml/badge.svg"></a>
  <a href="https://crates.io/crates/akv-tui-rs">
    <img src="https://img.shields.io/crates/v/akv-tui-rs.svg"></a>
  <a href="https://crates.io/crates/akv-tui-rs">
    <img src="https://img.shields.io/crates/d/akv-tui-rs.svg"></a>
  <a href="https://github.com/jkoessle/akv-tui-rs/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg"></a>
  <br>
  <br>
  Find, copy and rotate Azure Key Vault secrets without leaving your terminal.
</p>

![Switching vaults and finding secrets in the quick picker with synthetic data](assets/demo.gif)

## Quick start

This branch describes the upcoming release. To try it from this checkout, use Rust 1.90 or later and [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) 2.54 or later:

```sh
cargo install --path . --locked
az login
az account show
akv --read-only
```

Check the user and tenant before opening a vault. `akv` discovers vaults across accessible subscriptions in **public Azure**. ARM access lets you discover vaults; listing secrets and reading their values require separate Key Vault permissions and network access. After switching accounts, return to vault selection and press `v` to rediscover.

Choose a vault with `↑`/`↓` and `Enter`, press `/` to filter, then press `Enter` to apply the filter. Press `Enter` on a secret to fetch and copy its latest value. Read-only mode still allows copying.

<details>
<summary>Installing published versions</summary>

`cargo install akv-tui-rs --locked` installs the latest published crate, which may not include the features on this branch.

From [Releases](https://github.com/jkoessle/akv-tui-rs/releases), download the binary for Linux (GNU x64 or ARM64), macOS (Intel or Apple silicon) or Windows (x64 `.exe`). Compare its SHA-256 digest with the matching entry in `SHA256SUMS` before putting it on your PATH as `akv` or `akv.exe`.

On Linux and macOS, `sh install.sh` from this checkout downloads and verifies the latest binary before replacing `$HOME/.local/bin/akv`. Set `AKV_INSTALL_DIR` to change the destination. The installer refuses older releases without a checksum manifest. Use the source install above until a checksummed release is published.

</details>

## Find a secret

`Ctrl+P` searches completed vault lists in this session without making new list requests. `Ctrl+G` explicitly indexes names and metadata from all discovered vaults. This can make many Azure requests; `Esc` cancels the scan. Neither search fetches values while you type.

Combine fuzzy terms with filters. Every term must match:

| Query | Match |
| --- | --- |
| `prod db` | Vault / secret pairs matching both terms |
| `vault:billing sub:engineering` | Vault and subscription names containing the given text |
| `env:production expires:30d` | Configured production vaults with secrets expiring in the next 30 days |
| `is:expired` / `is:pending` | Expired / not yet valid |
| `is:disabled` / `is:enabled` | Disabled / enabled |
| `tag:owner` / `tag:owner=platform` | Tag present / matching key and value |

![Wide terminal showing a vault list, secret expiry and metadata, using synthetic data](assets/screenshot.png)

## Keyboard controls

| Key | Action |
| --- | --- |
| `j` / `k` or `↓` / `↑` | Move the selection |
| `Enter` | Open a vault, apply a filter, or copy a selected secret or version |
| `/` / `Esc` | Edit a filter / clear a filter, close a dialog or cancel background work |
| `Tab` | Switch panes in a wide terminal, or fields when adding a secret |
| `v` / `r` | Return to vault selection (`v` again rediscovers) / refresh the current list |
| `Ctrl+P` / `Ctrl+G` | Search this session / index all vaults |
| `Space` / `Ctrl+F` / `Ctrl+R` | Toggle favorite / favorites / recently copied targets |
| `i` | Inspect metadata, tags and vault health |
| `a` / `e` / `d` | Add / edit / soft-delete |
| `F2` / `Ctrl+S` | Toggle value visibility / submit the editor |
| `h` / `D` | Browse versions / soft-deleted secrets |
| `r` in versions or deleted secrets | Restore as a new version / recover a deleted secret |
| `Ctrl+X` | Cancel a pending copy and clear matching clipboard text |
| `?` / `q` / `Ctrl+C` | Help / quit / interrupt |

**Editing:** Values start masked. In the value field, `Enter` inserts a newline; pasting multiline text does not submit. Use `Ctrl+S` to save and `Esc` to cancel. Revealed text can be visible in screen recordings.

**Writes:** Creation checks that the name is absent. Edits and restores recheck the current version and preserve its writable metadata. These checks require read access and are not atomic with the write: another writer can still race the final request. If the result is uncertain, refresh and check version history before retrying. Quitting waits for a pending write. Recovery depends on Azure retention and permissions; there is no purge action.

## Commands

```sh
akv --vault atlas-dev
akv search 'env:production db'
akv list atlas-dev
akv info atlas-dev/db-reader
akv history atlas-dev/db-reader
akv copy atlas-dev/db-reader
akv doctor
akv --help
```

`search` opens the interactive picker. `list`, `info` and `history` print names or metadata, not values. `copy` writes to the system clipboard, not stdout, and stays open until timeout or `Ctrl+C`. Use vault names, not URLs. Never pass a secret value as an argument.

**Clipboard limits:** After 30 seconds by default, on manual clear or on normal exit, `akv` attempts to clear the text only if it still matches the last copy. This is best effort: an identical replacement is indistinguishable, another app can write between check and clear, and clipboard managers may retain history. Disable clipboard history or sync if your environment requires it.

## Configuration

No configuration file is required. Set `AKV_CONFIG` to an explicit TOML file or use the platform default:

- Linux: `$XDG_CONFIG_HOME/akv/config.toml` (usually `~/.config/akv/config.toml`)
- macOS: `~/Library/Application Support/akv/config.toml`
- Windows: `%APPDATA%\\akv\\config.toml`

The example shows the defaults plus a protected vault:

```toml
[security]
read_only = false
clipboard_timeout = 30  # seconds, 1–3600
confirm_updates = true
confirm_deletes = true
persist_history = false

[discovery]
max_concurrency = 6     # 1–32

[[vaults]]
name = "atlas-prod"
environment = "production"
protected = true
```

Protected vaults require uppercase `Y` to confirm writes, even when other confirmations are off. `--read-only` or `read_only = true` prevents all Key Vault writes. Unknown settings, invalid limits and missing explicit files stop startup.

Favorites are stored by tenant and user in `akv/preferences.json` under the platform's local data directory. Recents stay in memory unless `persist_history` is enabled. These references include vault and secret names, not values. Treat names and tags as sensitive metadata.

## Troubleshooting

Run `akv doctor` to check CLI login, ARM discovery and clipboard initialization without reading clipboard contents. For a `403`, check both Key Vault permissions and firewall or private endpoint access. On Linux, copying requires an accessible X11 or supported Wayland clipboard. `akv --debug` enables TUI diagnostics in `azure_tui.log` in the current directory. Redact identifying details before sharing output.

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

*This project was built with the assistance of [Antigravity](https://antigravity.google) and LLMs.*
