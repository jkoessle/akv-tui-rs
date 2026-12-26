---
title: Azure Key Vault TUI and CLI
description: Install akv, sign in with Azure CLI and browse Azure Key Vault secrets across subscriptions from your terminal on Linux, macOS or Windows.
---

# Azure Key Vault in your terminal

**akv** is a terminal UI and command-line tool for Azure Key Vault secrets. Open a vault by name, or search across subscriptions when you know the secret name but not where it lives. Searching reads metadata, not secret values.

[Install akv](#install-akv){ .md-button .md-button--primary }
[Compare tools](compare.md){ .md-button }

## Install akv

Choose one method. The executable is `akv` on Linux and macOS, or `akv.exe` on Windows.

**Linux (glibc) and macOS, x64 or ARM64**

```sh
curl -q --proto '=https' -fsSL https://raw.githubusercontent.com/jkoessle/akv-tui-rs/main/install.sh | sh
```

The [installer](https://github.com/jkoessle/akv-tui-rs/blob/main/install.sh) verifies the release checksum and installs to `~/.local/bin`. Make sure that directory is on your `PATH`.

**Windows x64 or manual installation**

Download the binary for your platform from [GitHub Releases](https://github.com/jkoessle/akv-tui-rs/releases/latest). Verify its SHA-256 digest against the release's `SHA256SUMS`, then place the executable on your `PATH`.

**From crates.io with Cargo**

```sh
cargo install akv-tui-rs --locked
```

## Open your first vault

Use [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) 2.54 or later with public Azure. Check the account and tenant before opening the terminal UI:

```sh
az login
az account show
akv --read-only
```

1. Type `:v billing` to filter discovered vaults. Replace `billing` with part of a vault name.
2. Press `Enter` to focus the matches. Check the subscription, then press `Enter` again to open the vault.
3. Press `/` and type part of a secret name. Press `Enter`, then `d` to inspect its metadata without reading the value.
4. Press `Esc` to go back, `?` for shortcuts or `q` to quit while browsing.

**Read-only mode blocks writes, not copying.** You still need Azure permissions for each operation. If discovery fails, run `akv doctor` to check CLI authentication, resource discovery and clipboard initialization.

## What do you need to do?

- [Find a secret across subscriptions or check upcoming expirations](search.md)
- [Copy the latest or a previous version without printing it](copy.md)
- [Set stronger write confirmations for production vaults](https://github.com/jkoessle/akv-tui-rs#configuration)
- [Review how akv handles credentials and secret values](ARCHITECTURE.md)
