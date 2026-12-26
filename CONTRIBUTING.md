# Contributing to akv-tui-rs

Please be respectful and constructive. For bugs, include reproduction steps, the expected and actual behavior, your OS, terminal, Rust and Azure CLI versions. For enhancements, describe the workflow and why it matters. Redact account identifiers, vaults, secret names and values from reports, logs and screenshots.

## Development

Use stable Rust (1.90 or later). Start a feature branch from `main` and target `main` with your pull request. Keep changes in focused commits. Release-plz runs on pushes to `main` and prepares a separate release PR for version and changelog changes.

```sh
git clone https://github.com/jkoessle/akv-tui-rs.git
cd akv-tui-rs
git switch -c feature/my-change
cargo build --locked
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh .github/test-install.sh
```

Tests use synthetic data, loopback HTTP fixtures, an in-memory clipboard and a terminal test backend. Keep automated checks independent of Azure credentials, live vaults and the system clipboard. The installer tests use local release fixtures. Use `cargo audit` to check the locked dependency graph against RustSec.

## Offline navigation checks

Run these from the project root. The interactive demo needs a real terminal and is not a production command.

```sh
cargo test --locked --bin akv -- navigation_checks::offline_privacy
cargo test --locked --bin akv navigation_checks::interactive_demo -- --ignored --exact --nocapture
cargo test --release --locked --bin akv navigation_checks::local_latency -- --ignored --exact --nocapture
```

- The privacy check isolates configuration, data and logs in a child process. It checks that existing preferences stay untouched and synthetic identifiers and values stay out of diagnostics.
- In the demo, type `:v billing prod`, press `Enter` to focus results and `Enter` again to open a vault. Try `:s redis`, `:gs redis`, `Ctrl+G`, `Esc`, filtering with `/`, command completion with `Tab` and resizing. Quit with `q` while browsing.
- The latency check measures local input through completed drawing at 130×33 with 1,000 vaults and 50,000 synthetic secrets. Report the machine, sample count, first-frame time and p95 timings separately from Azure latency.

For optional live checks, use a development tenant, `az login` and `cargo run --locked -- --read-only`. Read-only mode still allows copying. `cargo run --locked -- doctor` checks authentication, discovery and clipboard initialization. Keep `--debug` diagnostics in `azure_tui.log` free of account and resource identifiers, tags, queries, raw responses and secret values.

## Documentation

Edit the Markdown in `docs/` and add new pages to `nav` in `zensical.toml`. Use synthetic names in examples. With [uv](https://docs.astral.sh/uv/) installed, preview the site locally or run the same strict build as CI:

```sh
uvx zensical@0.1.8 serve
uvx zensical@0.1.8 build --clean --strict
```

For the first deployment, a maintainer must select **Settings → Pages → Build and deployment → Source → GitHub Actions**. The Documentation workflow checks documentation PRs and publishes changes from `main` to `https://jkoessle.github.io/akv-tui-rs/`. To redeploy, run the workflow manually on `main`. Publishing docs does not require a crate release.

## Demo assets

Generate the [demo](assets/demo.gif) and [screenshot](assets/screenshot.png) without recording a live account. Install Python 3, Source Code Pro and ImageMagick 7 with RSVG support, then run from the project root:

```sh
cargo test --locked recording::record_demo -- --ignored --exact
python3 assets/demo.py
```

## Pull requests

Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/). Keep input, rendering and Azure operations separate; see the [architecture](docs/ARCHITECTURE.md). Cover observable edge cases and failure paths. Explain what changed, link related issues and list the checks you ran, including any platform or live Azure checks still needed.

By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
