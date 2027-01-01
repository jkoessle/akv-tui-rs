# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.2](https://github.com/jkoessle/akv-tui-rs/compare/v1.1.1...v1.1.2) - 2027-01-01

### Other

- add privacy information for winget ([#43](https://github.com/jkoessle/akv-tui-rs/pull/43))
- *(deps)* bump async-trait from 0.1.94 to 0.1.95 ([#40](https://github.com/jkoessle/akv-tui-rs/pull/40))
- *(deps)* bump tokio from 1.55.0 to 1.55.1 ([#41](https://github.com/jkoessle/akv-tui-rs/pull/41))

## [1.1.1](https://github.com/jkoessle/akv-tui-rs/compare/v1.1.0...v1.1.1) - 2026-12-26

### Fixed

- center startup artwork as a single block ([#36](https://github.com/jkoessle/akv-tui-rs/pull/36))

### Other

- add searchable GitHub Pages guides for Azure Key Vault ([#37](https://github.com/jkoessle/akv-tui-rs/pull/37))

## [1.1.0](https://github.com/jkoessle/akv-tui-rs/compare/v1.0.0...v1.1.0) - 2026-12-26

### Added

- guided navigation ([#35](https://github.com/jkoessle/akv-tui-rs/pull/35))

### Other

- *(deps)* bump actions/checkout from 6 to 7 ([#27](https://github.com/jkoessle/akv-tui-rs/pull/27))

## [1.0.0](https://github.com/jkoessle/akv-tui-rs/compare/v0.1.1...v1.0.0) - 2026-12-25

### Added

- streamline secret workflow ([#29](https://github.com/jkoessle/akv-tui-rs/pull/29))

### Other

- *(deps)* bump dirs from 6.0.0 to 7.0.0 ([#32](https://github.com/jkoessle/akv-tui-rs/pull/32))
- prepare v1.0.0 ([#31](https://github.com/jkoessle/akv-tui-rs/pull/31))

### Added

- Search across vaults on demand, filter by environment, subscription, tags and expiry, and revisit favorites and recent copies.
- Inspect secret health, copy earlier versions, restore a value as a new version and recover soft-deleted secrets.
- Use `--read-only`, protected vaults, configurable confirmations and clipboard expiry.
- Open a vault directly or run `search`, `list`, `info`, `history`, `copy` and `doctor`.
- Add checksummed release binaries for Linux and macOS on x64 and ARM64, and Windows x64.

### Changed

- Show Azure account and subscription context, stream discovery results and adapt the view to the terminal size.
- **Editor:** `Enter` inserts a newline in a value. Use `Ctrl+S` to submit. Pasting does not submit.
- Require Rust 1.90 or later for source builds and use Azure CLI for authentication.

### Security

- Update Azure SDK, HTTP, terminal and clipboard dependencies. Check the locked dependency graph against RustSec in CI.
- Reject ambiguous creates, detect stale edits and avoid automatic write retries. Check continuation origins before following Azure pagination.
- Attempt to clear unchanged clipboard contents on timeout or exit. Keep values out of persisted history and command output.

## [0.1.1](https://github.com/jkoessle/akv-tui-rs/compare/v0.1.0...v0.1.1) - 2026-02-07

### Added

- streamline user flow ([#26](https://github.com/jkoessle/akv-tui-rs/pull/26))

### Other

- *(deps)* bump actions/checkout from 4 to 6 ([#25](https://github.com/jkoessle/akv-tui-rs/pull/25))
- release v0.1.0 ([#21](https://github.com/jkoessle/akv-tui-rs/pull/21))

## [0.1.0](https://github.com/jkoessle/akv-tui-rs/releases/tag/v0.1.0) - 2026-01-19

### Added

- cleanup changelog ([#22](https://github.com/jkoessle/akv-tui-rs/pull/22))
- streamline workflows ([#20](https://github.com/jkoessle/akv-tui-rs/pull/20))

### Other

- manual bump to 0.1.0 ([#23](https://github.com/jkoessle/akv-tui-rs/pull/23))

## [0.0.4](https://github.com/jkoessle/akv-tui-rs/compare/v0.0.3...v0.0.4) - 2026-01-19

### Added

- add filter for key vault selection

### Fixed

- leverage pagination for more than ~20 key vaults

### Other

- add demo gif
- cargo fmt and clippy

## [0.0.3](https://github.com/jkoessle/akv-tui-rs/compare/v0.0.2...v0.0.3) - 2025-11-20

### Added

- misc improvements ([#13](https://github.com/jkoessle/akv-tui-rs/pull/13))

### Other

- *(deps)* bump actions/checkout from 4 to 6 ([#11](https://github.com/jkoessle/akv-tui-rs/pull/11))

## [0.0.2](https://github.com/jkoessle/akv-tui-rs/compare/v0.0.1...v0.0.2) - 2025-11-20

### Fixed

- GitHub workflow again again ([#9](https://github.com/jkoessle/akv-tui-rs/pull/9))
