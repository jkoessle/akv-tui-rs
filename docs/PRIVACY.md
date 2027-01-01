---
description: What akv-tui-rs keeps on your device and sends to Microsoft Azure.
---

# Privacy Policy for akv-tui-rs

This policy covers the `akv` terminal UI and command-line tool. `akv` does not send telemetry, analytics, crash reports, or diagnostic logs to the project maintainers or to an analytics service.

## Azure account and network requests

`akv` uses your existing Azure CLI sign-in. It reads the active account name and tenant ID to check which identity it is using, and asks Azure CLI for access tokens. `akv` does not ask for your Azure password or save access tokens to disk. Azure CLI manages its own sign-in cache, logging, and telemetry under its [own settings](https://learn.microsoft.com/en-us/cli/azure/azure-cli-configuration).

`akv` sends authenticated HTTPS requests to Azure Resource Manager (`management.azure.com`) to discover subscriptions and vaults, and to your Azure Key Vault endpoints (`*.vault.azure.net`) to list or manage secrets. Depending on the operation, requests can include access tokens, subscription IDs, secret names and version IDs. Browsing and searching use metadata, not secret values. Search terms are evaluated locally and are not sent to Azure. Copying, editing, and restoring can retrieve secret values from Azure; creating, editing, and restoring send the value to the destination vault. Microsoft and your organization may retain sign-in and service logs under their own policies.

## Data on your device

- **Session data:** `akv` keeps account information, access tokens, resource metadata, search terms, command history, favorites, and recent copy targets in memory only. Secret values are handled as needed for an operation and are not written to an `akv` cache or log.
- **Configuration and logs:** `akv` reads an optional `config.toml` you provide, but does not create or modify it. With `--debug`, `akv` appends diagnostics to `azure_tui.log` in the current directory. The log stays on your device unless you share it. You can delete it manually. Current releases do not use or remove `preferences.json` left by older versions.
- **Clipboard and terminal:** When you copy a secret, `akv` puts it on the system clipboard instead of printing it. By default, `akv` tries to clear it after 30 seconds, on manual clear, or on normal exit, and only if the clipboard text still matches. Clipboard history, sync services, and other apps may retain separate copies. Your shell and terminal may also retain commands, printed metadata, or secret values you reveal while editing.

For privacy questions, [contact the maintainers through GitHub Issues](https://github.com/jkoessle/akv-tui-rs/issues). Issues are public; do not include secret values, tokens, or unredacted logs.
