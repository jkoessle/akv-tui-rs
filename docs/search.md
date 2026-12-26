---
title: Search secrets across Azure Key Vaults
description: Use akv to find Azure Key Vault secrets across subscriptions, filter by tag or expiry date, and check which vaults were successfully searched.
---

# Search secrets across Azure Key Vaults

To find a Redis secret when you don't know its vault, run:

```sh
akv --read-only search --index 'redis'
```

This opens interactive results, not a report on stdout. `--index` requests secret names and metadata from discovered vaults across accessible subscriptions in the current tenant. It does **not** retrieve secret values. A large tenant can require many Azure requests.

## Choose how much to search

| If you know… | Start here | What gets listed |
| --- | --- | --- |
| The vault name | `akv --read-only --vault atlas-dev` then `/redis` | Secrets in that vault |
| You've already opened the relevant vaults | Type `:gs redis` in the TUI | Complete lists already in this session |
| Only part of a name | From `:gs redis`, press `Enter` then `Ctrl+G` | Missing, failed or stale lists across discovered vaults |

A new session has **zero indexed vaults**. Without `--index`, `akv search 'redis'` opens the query but does not start listing secrets. Press `Esc` while browsing to stop a scan and keep completed lists. Closing the app or rediscovering vaults discards the index.

## Find secrets expiring in the next 30 days

```sh
akv --read-only search --index 'expires:30d'
```

This matches future expiration times less than 30 days away. Secrets with no expiry and secrets that have already expired are excluded. To see the latter, type `:gs is:expired` in the same session.

Combine filters with spaces. Every term must match:

| TUI query | Result |
| --- | --- |
| `:gs expires:30d tag:owner=platform` | Upcoming expirations owned by the platform team |
| `:gs sub:engineering vault:billing redis` | Fuzzy matches for `redis` in billing vaults in matching subscriptions |
| `:gs env:production is:disabled` | Disabled secrets in vaults labeled `production` by your [configuration](https://github.com/jkoessle/akv-tui-rs#configuration) |

A subscription selection in `:sub` does not limit global search. `sub:` filters **results**, not the vaults contacted by a scan. If you only want to list one vault, open it directly.

## Why is a known secret missing?

Check the coverage line before treating no matches as an answer. For example, `3/18 indexed` means only three of the 18 discovered vaults have fresh, complete lists. A successfully listed empty vault counts too.

- **Missing vault:** Check `az account show` and `akv doctor`. A subscription discovery failure can leave vaults out of the denominator entirely.
- **Failed list:** Seeing a vault in Azure Resource Manager does not grant permission to list secrets. Check data-plane permissions, firewall rules and private endpoint DNS, then retry with `Ctrl+G`.
- **Stale results:** Lists become stale after 30 minutes. Press `r` inside a vault to refresh it. A failed refresh can leave old results visible.

Before [copying a value](copy.md), check the vault name as well as the secret name. Two vaults can contain secrets with identical names.
