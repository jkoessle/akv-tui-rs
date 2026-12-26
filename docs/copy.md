---
title: Copy an Azure Key Vault secret without printing it
description: Copy a secret value directly to the system clipboard with akv, inspect older versions and understand the limits of clipboard cleanup.
---

# Copy an Azure Key Vault secret without printing it

Use `akv copy VAULT/SECRET` to send the latest value directly to the system clipboard. You need permission to get the secret. Use the vault name, not a URL, and never put a secret value in a command argument.

```sh
akv copy atlas-dev/db-reader
```

The command stays open while you paste into the intended destination. By default, after 30 seconds or when you press `Ctrl+C`, `akv` tries to clear the clipboard if the text still matches the value it copied. The value is not printed to stdout.

## Check the destination first

These commands show names or metadata, not secret values:

```sh
akv list atlas-dev
akv info atlas-dev/db-reader
akv history atlas-dev/db-reader
```

If you don't know the vault, [search across vaults](search.md) first. Check the selected vault and secret together before pressing `c`. **`--read-only` prevents changes in Key Vault but still allows copying.**

## Copy a previous version

1. Run `akv --read-only --vault atlas-dev` and filter with `/db-reader`.
2. Press `Enter` to focus the matches. Select the secret and press `Enter` again to open its versions.
3. Check the version ID and creation time, then press `c`. Copying a version does not make it the current version.
4. Press `Ctrl+X` in the TUI to cancel a pending copy or clear matching clipboard text early.

## What can remain on the machine?

Clipboard cleanup is best effort. A clipboard manager, remote desktop client or sync service may keep a separate copy. Identical replacement text cannot be distinguished from the original, and another application can write between the check and the clear. Disable history and sync if your environment requires it.

Vault names, secret names and queries can also be sensitive. Shell history may retain command arguments even though `akv` keeps its own history in memory. See [data lifetime](ARCHITECTURE.md#data-lifetime) for details.
