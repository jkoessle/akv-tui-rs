---
title: akv vs Azure CLI and Azure Portal
description: Compare the akv terminal UI, Azure CLI and Azure Portal for finding secrets across vaults, scripting, reviewing versions and managing Azure resources.
---

# akv vs Azure CLI and Azure Portal

Use **akv** for interactive work across vaults, **Azure CLI** for scripts and **Azure Portal** for graphical resource administration. `akv` uses Azure CLI authentication. It does not replace `az login`, grant permissions or bypass network restrictions.

| Task | akv | Azure CLI | Azure Portal |
| --- | --- | --- | --- |
| Find a secret across subscriptions | Search complete lists in memory, with opt-in indexing | Enumerate subscriptions and vaults, then list secrets per vault | Navigate to a vault and inspect its Secrets view |
| Inspect versions | Select a secret and press `Enter`, or run `akv history` | Run `az keyvault secret list-versions` | Open the secret's version list |
| Use a value locally | Copy directly to the clipboard with `c` or `akv copy` | `az keyvault secret show` returns a value; control the output destination | Use the selected version's value controls |
| Automate an inventory | `akv list` prints names for one vault; global search is interactive | Use JSON output, `--query` and scripts | Use the browser for manual checks |
| Manage vault networking, roles, keys or certificates | Outside the scope of this secrets tool | Use the relevant Azure management commands | Use resource settings and access control |

## Example: list secret names in one vault

If you already know the vault, both commands below list names without requesting values. Replace `atlas-dev` with your vault name.

**akv**

```sh
akv list atlas-dev
```

**Azure CLI**

```sh
az keyvault secret list --vault-name atlas-dev --query '[].name' --output tsv
```

For a scheduled inventory, use the [Azure CLI secret commands](https://learn.microsoft.com/cli/azure/keyvault/secret) and an appropriate automation identity. For a one-off investigation where you only know a tag, try [searching across vaults](search.md) and inspecting matches before [copying a value](copy.md).

## When is akv not a fit?

`akv` currently targets public Azure and an interactive Azure CLI login. It does not provision vaults, manage access policies or purge deleted secrets. For browser-based setup, see Microsoft's [Key Vault portal quickstart](https://learn.microsoft.com/azure/key-vault/secrets/quick-create-portal).
