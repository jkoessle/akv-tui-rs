# Contributing to akv-tui-rs

Please be respectful and constructive. For bugs, include reproduction steps, the expected and actual behavior, your OS, terminal, Rust and Azure CLI versions. For enhancements, describe the workflow and why it matters. Redact account identifiers, vaults, secret names and values from reports, logs and screenshots.

## Development

Use stable Rust (1.90 or later). Start a feature branch from `develop` and target `develop` with your pull request. Keep changes in focused commits. Release automation runs on `main`, not on feature branches.

```sh
git clone https://github.com/jkoessle/akv-tui-rs.git
cd akv-tui-rs
git switch develop
cargo build --locked
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh .github/test-install.sh
```

Tests use synthetic data, loopback HTTP fixtures and a terminal test backend. They do not require Azure credentials or access to a real vault. The installer tests use local release fixtures. Use `cargo audit` to check the locked dependency graph against RustSec.

For interactive testing, use a development tenant, `az login` and `cargo run --locked -- --read-only`. `cargo run --locked -- doctor` checks authentication, discovery and clipboard initialization. `--debug` enables TUI diagnostics in `azure_tui.log` in the working directory. Do not log raw Azure responses or secret values.

## Demo assets

Generate the [demo](assets/demo.gif) and [screenshot](assets/screenshot.png) without recording a live account. Install Python 3, Source Code Pro and ImageMagick 7 with RSVG support, then run from the project root:

```sh
cargo test --locked recording::record_demo -- --ignored --exact
python3 assets/demo.py
```

## Pull requests

Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/). Keep input, rendering and Azure operations separate; see the [architecture](docs/ARCHITECTURE.md). Cover observable edge cases and failure paths. Explain what changed, link related issues and list the checks you ran, including any platform or live Azure checks still needed.

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
