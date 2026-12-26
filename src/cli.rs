use std::io::{self, Write};
use std::time::Duration;

use crate::session::Session;
use azure_security_keyvault_secrets::SecretClient;
use clap::{Parser, Subcommand, error::ErrorKind};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{azure, clipboard, config::Config, editor, history};

pub struct Launch {
    pub vault: Option<String>,
    pub query: Option<String>,
    pub index: bool,
    pub debug: bool,
    pub config: Config,
}

#[derive(Parser)]
#[command(
    name = "akv",
    version,
    about = "Browse Azure Key Vault secrets. Run without a command to open the TUI."
)]
struct Args {
    /// Enable diagnostic logging without secret values
    #[arg(long, global = true)]
    debug: bool,
    /// Disable changes to Key Vault
    #[arg(long, global = true)]
    read_only: bool,
    /// Open this exact vault in the TUI
    #[arg(long, value_name = "NAME")]
    vault: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Search this session's completed vault lists in the TUI
    Search {
        /// List secret names and metadata across discovered vaults, without reading values
        #[arg(long)]
        index: bool,
        query: String,
    },
    /// Copy the latest value to the clipboard without displaying it
    Copy {
        #[arg(value_name = "VAULT/SECRET")]
        target: String,
    },
    /// Print secret names, one per line
    List { vault: String },
    /// Show current secret metadata without reading the value
    Info {
        #[arg(value_name = "VAULT/SECRET")]
        target: String,
    },
    /// Show version history without reading values
    History {
        #[arg(value_name = "VAULT/SECRET")]
        target: String,
    },
    /// Check Azure CLI login, ARM discovery and clipboard initialization
    Doctor,
}

pub async fn run() -> Result<Option<Launch>, String> {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) => return parse_error(error),
    };
    args.execute(Config::load()?).await
}

fn parse_error(error: clap::Error) -> Result<Option<Launch>, String> {
    match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            error.print().map_err(|e| e.to_string())?;
            Ok(None)
        }
        // Clap's default errors echo invalid arguments, which may contain a pasted value.
        _ => Err("Invalid arguments. Run `akv --help` for usage.".into()),
    }
}

impl Args {
    async fn execute(self, mut config: Config) -> Result<Option<Launch>, String> {
        config.security.read_only |= self.read_only;
        if let Some(name) = &self.vault {
            validate_vault(name)?;
            if self.command.is_some() {
                return Err("--vault opens the TUI and cannot be combined with a command".into());
            }
        }

        if self.debug && !matches!(&self.command, None | Some(Command::Search { .. })) {
            eprintln!("Using Azure CLI authentication (read-only command)");
        }
        match self.command {
            None => {
                return Ok(Some(Launch {
                    vault: self.vault,
                    query: None,
                    index: false,
                    debug: self.debug,
                    config,
                }));
            }
            Some(Command::Search { query, index }) => {
                if query.trim().is_empty() || query.chars().any(char::is_control) {
                    return Err("Supply a nonempty, single-line search query".into());
                }
                return Ok(Some(Launch {
                    vault: None,
                    query: Some(query),
                    index,
                    debug: self.debug,
                    config,
                }));
            }
            Some(Command::Doctor) => doctor(config.discovery.max_concurrency).await?,
            Some(Command::List { vault }) => {
                validate_vault(&vault)?;
                properties(client(&vault).await?, None).await?;
            }
            Some(Command::Info { target: path }) => {
                let (vault, name) = target(&path)?;
                properties(client(vault).await?, Some(name)).await?;
            }
            Some(Command::History { target: path }) => {
                let (vault, name) = target(&path)?;
                let versions = history::versions(&client(vault).await?, name).await?;
                if versions.is_empty() {
                    return Err("No versions found for this secret".into());
                }
                println!("VERSION\tCREATED\tENABLED\tEXPIRES");
                for version in versions {
                    println!(
                        "{}\t{}\t{}\t{}",
                        version.id, version.created, version.enabled, version.expires
                    );
                }
            }
            Some(Command::Copy { target: path }) => {
                let (vault, name) = target(&path)?;
                let (value, _) = history::read(&client(vault).await?, name, None).await?;
                clipboard::copy_once(
                    value,
                    Duration::from_secs(config.security.clipboard_timeout),
                )
                .await?;
            }
        }
        Ok(None)
    }
}

fn validate_vault(name: &str) -> Result<(), String> {
    if !azure::valid_vault_name(name) {
        return Err(
            "Expected an Azure vault name, not a URL (3–24 letters, digits or hyphens)".into(),
        );
    }
    Ok(())
}

fn target(path: &str) -> Result<(&str, &str), String> {
    let (vault, name) = path.split_once('/').ok_or("Expected VAULT/SECRET")?;
    validate_vault(vault)?;
    if !editor::valid_name(name) {
        return Err(
            "Expected one secret name (1–127 letters, digits or hyphens) after VAULT/".into(),
        );
    }
    Ok((vault, name))
}

async fn client(vault: &str) -> Result<SecretClient, String> {
    let credential = Session::connect().await?;
    SecretClient::new(
        &format!("https://{vault}.vault.azure.net"),
        credential,
        None,
    )
    .map_err(|e| history::describe(&e))
}

async fn properties(client: SecretClient, name: Option<&str>) -> Result<(), String> {
    write_properties(azure::collect(client).await?, name, io::stdout())
}

fn write_properties(
    items: impl IntoIterator<Item = (String, azure::Metadata)>,
    requested: Option<&str>,
    mut out: impl Write,
) -> Result<(), String> {
    for (name, attrs) in items {
        let Some(requested) = requested else {
            writeln!(out, "{name}").map_err(|e| e.to_string())?;
            continue;
        };
        if !name.eq_ignore_ascii_case(requested) {
            continue;
        }
        // Keep arbitrary tag contents out of shell pipelines and terminal output.
        writeln!(
            out,
            "Name: {name}\nEnabled: {}\nCreated: {}\nUpdated: {}\nNot before: {}\nExpires: {}\nTags: {}",
            attrs.enabled,
            timestamp(attrs.created),
            timestamp(attrs.updated),
            timestamp(attrs.not_before),
            timestamp(attrs.expires),
            attrs.tags.len(),
        ).map_err(|e| e.to_string())?;
        return Ok(());
    }
    if requested.is_some() {
        return Err("Secret not found in this vault".into());
    }
    Ok(())
}

fn timestamp(value: Option<OffsetDateTime>) -> String {
    value
        .and_then(|v| v.format(&Rfc3339).ok())
        .unwrap_or_else(|| "-".into())
}

async fn doctor(limit: usize) -> Result<(), String> {
    let clipboard_ok = arboard::Clipboard::new().is_ok();
    if clipboard_ok {
        println!("Clipboard: backend initialized (contents not accessed)");
    } else {
        println!("Clipboard: unavailable; check desktop session and clipboard permissions");
    }
    let credential = match Session::connect().await {
        Ok(session) => session,
        Err(error) => {
            println!("az: {error}\nARM: skipped; install Azure CLI and run `az login`");
            return Err("Azure CLI account unavailable".into());
        }
    };
    println!(
        "az: signed in as {} (tenant {})",
        credential.user.escape_debug(),
        credential.tenant.escape_debug()
    );
    let discovery = azure::discover(credential.as_ref(), limit, |_| {}, |_, _| {})
        .await
        .map_err(|error| format!("ARM discovery failed: {error}"))?;
    println!(
        "ARM: {} vault(s) discovered, {} subscription(s) failed",
        discovery.vaults.len(),
        discovery.failed_subscriptions
    );
    if discovery.failed_subscriptions > 0 {
        return Err(
            "Incomplete ARM discovery; check subscription access and network connectivity".into(),
        );
    }
    if !clipboard_ok {
        return Err("Clipboard unavailable".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn search_requires_explicit_consent_to_index() {
        let plain = Args::try_parse_from(["akv", "search", "redis"])
            .unwrap()
            .execute(Config::default())
            .await
            .unwrap()
            .unwrap();
        let explicit = Args::try_parse_from(["akv", "search", "--index", "redis"])
            .unwrap()
            .execute(Config::default())
            .await
            .unwrap()
            .unwrap();
        assert!(!plain.index && explicit.index);
        assert_eq!(plain.query.as_deref(), Some("redis"));
        assert_eq!(explicit.query, plain.query);
    }

    #[tokio::test]
    async fn search_opens_read_only_results_without_losing_the_query() {
        let args =
            Args::try_parse_from(["akv", "--debug", "search", "prod db", "--read-only"]).unwrap();
        let launch = args.execute(Config::default()).await.unwrap().unwrap();
        assert_eq!(launch.query.as_deref(), Some("prod db"));
        assert!(launch.vault.is_none());
        assert!(launch.debug && launch.config.security.read_only);
    }

    #[tokio::test]
    async fn opening_a_vault_preserves_configured_read_only_mode() {
        let mut config = Config::default();
        config.security.read_only = true;
        let args = Args::try_parse_from(["akv", "--vault", "kv-team"]).unwrap();
        let launch = args.execute(config).await.unwrap().unwrap();
        assert_eq!(launch.vault.as_deref(), Some("kv-team"));
        assert!(!launch.index && launch.query.is_none() && launch.config.security.read_only);
    }

    #[tokio::test]
    async fn rejects_ambiguous_or_empty_global_search() {
        for args in [
            vec!["akv", "--vault", "kv-dev", "search", "db"],
            vec!["akv", "search", "  "],
            vec!["akv", "search", "db\nprod"],
        ] {
            let args = Args::try_parse_from(args).unwrap();
            assert!(args.execute(Config::default()).await.is_err());
        }
    }

    #[test]
    fn direct_targets_require_an_exact_vault_and_one_secret_name() {
        assert_eq!(target("KV-1/db-pass").unwrap(), ("KV-1", "db-pass"));
        for malformed in [
            "kv-dev",
            "kv-dev/",
            "/secret",
            "kv-dev/a/b",
            "kv-dev/%2f",
            "foo.evil/x",
            "https://bad/x",
            "user@host/x",
            "kv--dev/x",
            "12a/x",
            "ab/x",
            "abc-/x",
            "abc:443/x",
            "abc/../../x",
            "abc/db?x",
            "abc/ä",
        ] {
            assert!(target(malformed).is_err(), "accepted {malformed}");
        }
        assert!(target(&format!("abc/{}", "x".repeat(128))).is_err());
        assert!(target(&format!("{}/db", "x".repeat(25))).is_err());
    }

    #[test]
    fn extra_copy_argument_is_rejected_without_echoing_it() {
        let error = Args::try_parse_from(["akv", "copy", "kv-dev/db", "unexpected-input"])
            .err()
            .unwrap();
        let Err(message) = parse_error(error) else {
            panic!("expected a usage error")
        };
        assert!(!message.contains("unexpected-input"));
        assert!(message.contains("--help"));
    }

    fn property(name: &str) -> (String, azure::Metadata) {
        (
            name.into(),
            azure::Metadata {
                enabled: false,
                expires: Some(OffsetDateTime::from_unix_timestamp(1735689600).unwrap()),
                tags: [("note".into(), "not-for-output".into())].into(),
                ..Default::default()
            },
        )
    }

    #[test]
    fn info_matches_exactly_ignoring_case_and_omits_free_form_tags() {
        let items = [property("database"), property("DB")];
        let mut out = Vec::new();
        write_properties(items, Some("db"), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("DB") && text.contains("false") && text.contains("2025-01-01"));
        assert!(!text.contains("database") && !text.contains("not-for-output"));
        assert!(write_properties([property("database")], Some("db"), io::sink()).is_err());
    }

    #[test]
    fn list_prints_names_only() {
        let mut out = Vec::new();
        write_properties([property("one"), property("two")], None, &mut out).unwrap();
        assert_eq!(out, b"one\ntwo\n");
    }
}
