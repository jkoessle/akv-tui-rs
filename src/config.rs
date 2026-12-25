use std::{env, fs, io, path::Path};

use serde::Deserialize;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub security: Security,
    pub discovery: Discovery,
    vaults: Vec<VaultPolicy>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Security {
    pub clipboard_timeout: u64,
    pub confirm_updates: bool,
    pub confirm_deletes: bool,
    pub read_only: bool,
    pub persist_history: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            clipboard_timeout: 30,
            confirm_updates: true,
            confirm_deletes: true,
            read_only: false,
            persist_history: false,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub max_concurrency: usize,
}

impl Default for Discovery {
    fn default() -> Self {
        Self { max_concurrency: 6 }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultPolicy {
    name: String,
    environment: Option<String>,
    #[serde(default)]
    protected: bool,
}

impl Config {
    pub fn load() -> Result<Self, String> {
        if let Some(path) = env::var_os("AKV_CONFIG") {
            return Self::read(Path::new(&path), true);
        }
        let root =
            dirs::config_dir().ok_or("Cannot locate configuration directory; set AKV_CONFIG")?;
        Self::read(&root.join("akv/config.toml"), false)
    }

    fn read(path: &Path, required: bool) -> Result<Self, String> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(error)
                if !required
                    && error.kind() == io::ErrorKind::NotFound
                    && fs::symlink_metadata(path)
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(Self::default())
            }
            Err(_) if required => Err("Cannot read configuration specified by AKV_CONFIG".into()),
            Err(_) => Err("Cannot read akv/config.toml".into()),
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        // TOML diagnostics can include arbitrary lines from the user's file.
        let config: Self = toml::from_str(text).map_err(|error| {
            let mut message = String::from("Invalid AKV configuration");
            if let Some(span) = error.span() {
                let line = text.as_bytes()[..span.start]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1;
                message.push_str(&format!(" near line {line}"));
            }
            message
        })?;
        if !(1..=3600).contains(&config.security.clipboard_timeout) {
            return Err("security.clipboard_timeout must be between 1 and 3600 seconds".into());
        }
        if !(1..=32).contains(&config.discovery.max_concurrency) {
            return Err("discovery.max_concurrency must be between 1 and 32".into());
        }
        for (index, vault) in config.vaults.iter().enumerate() {
            let name = &vault.name;
            if !crate::azure::valid_vault_name(name) {
                return Err("Invalid Azure Key Vault name in [[vaults]]".into());
            }
            if config.vaults[..index]
                .iter()
                .any(|other| other.name.eq_ignore_ascii_case(name))
            {
                return Err("Duplicate name in [[vaults]]".into());
            }
            if vault
                .environment
                .as_deref()
                .is_some_and(|s| s.trim().is_empty() || s.contains(char::is_control))
            {
                return Err("Vault environment must be a nonempty single-line label".into());
            }
        }
        Ok(config)
    }

    fn policy(&self, name: &str) -> Option<&VaultPolicy> {
        self.vaults
            .iter()
            .find(|vault| vault.name.eq_ignore_ascii_case(name))
    }

    pub fn environment(&self, name: &str) -> Option<&str> {
        self.policy(name)?.environment.as_deref()
    }

    pub fn protected(&self, name: &str) -> bool {
        self.policy(name).is_some_and(|vault| vault.protected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_config_preserves_safeguards_and_matches_vault_names_case_insensitively() {
        let config = Config::parse(
            r#"
            [security]
            read_only = true
            [discovery]
            max_concurrency = 32
            [[vaults]]
            name = "kv-Prod"
            environment = "production"
            protected = true
            [[vaults]]
            name = "kv-dev"
            environment = "development"
        "#,
        )
        .unwrap();
        assert!(config.security.read_only);
        assert!(config.security.confirm_updates && config.security.confirm_deletes);
        assert!(!config.security.persist_history);
        assert_eq!(config.security.clipboard_timeout, 30);
        assert_eq!(config.discovery.max_concurrency, 32);
        assert!(config.protected("KV-PROD"));
        assert_eq!(config.environment("kv-prod"), Some("production"));
        assert!(!config.protected("kv-dev"));
        assert_eq!(config.environment("kv-unknown"), None);
    }

    #[test]
    fn refuses_ambiguous_or_misspelled_policy_without_echoing_input() {
        for input in [
            "[securty]\nread_only = true",
            "[security]\nread_ony = true",
            "[security]\nconfirm_updates = 'sensitive'",
            "[security]\nclipboard_timeout = 0",
            "[security]\nclipboard_timeout = 3601",
            "[discovery]\nmax_concurrency = 0",
            "[discovery]\nmax_concurrency = 33",
            "[discovery]\nconcurrency = 6",
            "[[vaults]]\nname = 'kv-foo'\nprotect = true",
            "[[vaults]]\nname = 'kv-foo '\nprotected = true",
            "[[vaults]]\nname = 'kv-foo'\n[[vaults]]\nname = 'KV-FOO'\nprotected = true",
        ] {
            let error = Config::parse(input).unwrap_err();
            assert!(!error.contains("sensitive"));
        }
    }

    #[test]
    fn missing_explicit_config_does_not_fall_back_to_writable_defaults() {
        let path = std::env::temp_dir().join(format!("akv-absent-{}", std::process::id()));
        assert!(Config::read(&path, true).is_err());
        assert!(Config::read(&path, false).unwrap().security.confirm_deletes);
    }
}
