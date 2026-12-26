use std::{env, fs, io, path::Path};

use serde::Deserialize;

use crate::model::VaultFacts;

mod rules;

#[derive(Clone, Debug, Default)]
pub struct Classification {
    pub environment: Option<String>,
    pub protected: bool,
    pub uncertain: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub security: Security,
    pub discovery: Discovery,
    vaults: Vec<VaultPolicy>,
    rules: Vec<rules::Rule>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Security {
    pub clipboard_timeout: u64,
    pub confirm_updates: bool,
    pub read_only: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            clipboard_timeout: 30,
            confirm_updates: true,
            read_only: false,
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

fn valid_text(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains(char::is_control)
}

fn removed_settings(text: &str) -> Option<&'static str> {
    let table = toml::from_str::<toml::Table>(text).ok()?;
    let security = table.get("security")?.as_table()?;
    match (
        security.contains_key("persist_history"),
        security.contains_key("confirm_deletes"),
    ) {
        (true, true) => Some(
            "Remove obsolete security.persist_history and security.confirm_deletes from the configuration",
        ),
        (true, false) => Some("Remove obsolete security.persist_history from the configuration"),
        (false, true) => Some("Remove obsolete security.confirm_deletes from the configuration"),
        (false, false) => None,
    }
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
            if let Some(message) = removed_settings(text) {
                return message.to_owned();
            }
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
            if vault.environment.as_deref().is_some_and(|s| !valid_text(s)) {
                return Err("Vault environment must be a nonempty single-line label".into());
            }
        }
        for rule in &config.rules {
            rule.validate()?;
        }
        Ok(config)
    }

    pub fn classify(&self, name: &str, facts: &VaultFacts) -> Classification {
        let exact = self
            .vaults
            .iter()
            .find(|vault| vault.name.eq_ignore_ascii_case(name));
        let mut result = Classification {
            environment: exact.and_then(|vault| vault.environment.clone()),
            protected: exact.is_some_and(|vault| vault.protected),
            uncertain: false,
        };
        for rule in &self.rules {
            rule.apply(name, facts, &mut result);
        }
        result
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
        assert!(config.security.confirm_updates);
        assert_eq!(config.security.clipboard_timeout, 30);
        assert_eq!(config.discovery.max_concurrency, 32);
        let facts = VaultFacts::default();
        let prod = config.classify("KV-PROD", &facts);
        assert!(prod.protected && !prod.uncertain);
        assert_eq!(prod.environment.as_deref(), Some("production"));
        assert!(!config.classify("kv-dev", &facts).protected);
        assert_eq!(config.classify("kv-unknown", &facts).environment, None);
    }

    #[test]
    fn removed_security_keys_fail_closed_without_echoing_file_contents() {
        for old in ["true", "false"] {
            for keys in [
                format!("persist_history = {old}"),
                format!("confirm_deletes = {old}"),
                format!("persist_history = {old}\nconfirm_deletes = {old}"),
            ] {
                let input = format!("[security]\nread_only = true\n{keys} # private-marker");
                let error = Config::parse(&input).unwrap_err();
                for key in ["persist_history", "confirm_deletes"] {
                    if keys.contains(key) {
                        assert!(error.contains(key));
                    }
                }
                assert!(error.to_lowercase().contains("remove"));
                assert!(!error.contains(old) && !error.contains("private-marker"));
            }
        }
    }

    #[test]
    fn fleet_rules_cannot_downgrade_protection() {
        let config = Config::parse(
            r#"
            [[rules]]
            match.name = "*-prod-*"
            match.subscription = "Engineering*"
            environment = "production"
            protected = true

            [[rules]]
            match.tag.environment = "prod"
            protected = true

            [[rules]]
            match.name = "kv-*"
            environment = "general"
            protected = false

            [[vaults]]
            name = "kv-prod-eu"
            environment = "canary"
        "#,
        )
        .unwrap();
        let mut facts = VaultFacts {
            subscription_label: Some("ENGINEERING".into()),
            tags: Some(Default::default()),
            ..Default::default()
        };
        let classified = config.classify("KV-PROD-EU", &facts);
        assert_eq!(classified.environment.as_deref(), Some("canary"));
        assert!(classified.protected && !classified.uncertain);
        assert_eq!(
            config.classify("kv-prod-us", &facts).environment.as_deref(),
            Some("production")
        );
        facts.subscription_label = Some("Other Engineering".into());
        let known_nonmatch = config.classify("kv-prod-us", &facts);
        assert!(!known_nonmatch.protected);
        assert_eq!(known_nonmatch.environment.as_deref(), Some("general"));
        facts.tags = None;
        let missing = config.classify("kv-prod-us", &facts);
        assert!(missing.protected && missing.uncertain);
        facts.tags = Some([("Environment".into(), "PROD".into())].into());
        let tagged = config.classify("kv-dev", &facts);
        assert!(tagged.protected && !tagged.uncertain);
    }

    #[test]
    fn fleet_rules_known_false_defeats_unknown_and_unknown_never_labels() {
        let config = Config::parse(
            r#"
            [[rules]]
            match.subscription_id = "abc-*"
            match.resource_group = "rg-**-west"
            match.tag.team = "dév*"
            match.tag.stage = "prod"
            environment = "production"
            protected = true
        "#,
        )
        .unwrap();
        let mut facts = VaultFacts {
            resource_group: Some("RG-A-WEST".into()),
            tags: Some(
                [
                    ("Team".into(), "DÉVOPS".into()),
                    ("stage".into(), "prod".into()),
                ]
                .into(),
            ),
            ..Default::default()
        };
        let unknown = config.classify("demo", &facts);
        assert!(unknown.protected && unknown.uncertain);
        assert_eq!(unknown.environment, None);
        facts.subscription_id = Some("ABC-1".into());
        let matched = config.classify("demo", &facts);
        assert_eq!(matched.environment.as_deref(), Some("production"));
        assert!(matched.protected && !matched.uncertain);
        facts.subscription_id = None;
        facts.tags.as_mut().unwrap().remove("stage");
        let excluded = config.classify("demo", &facts);
        assert!(!excluded.protected && !excluded.uncertain);
        facts.tags = None;
        facts.resource_group = Some("rg-a-west-2".into());
        assert!(!config.classify("demo", &facts).protected);
    }

    #[test]
    fn fleet_rules_match_full_fields_with_only_star_as_wildcard() {
        let config = Config::parse(
            r#"
            [[rules]]
            match.subscription = "team?*a*b"
            environment = "lab"
        "#,
        )
        .unwrap();
        for (label, matches) in [
            ("TEAM?ab", true),
            ("team?alpha-b", true),
            ("team-ab", false),
            ("team?b", false),
            ("team?abc", false),
        ] {
            let facts = VaultFacts {
                subscription_label: Some(label.into()),
                ..Default::default()
            };
            assert_eq!(
                config.classify("demo", &facts).environment.is_some(),
                matches
            );
        }
        let missing = config.classify("demo", &VaultFacts::default());
        assert!(missing.environment.is_none() && !missing.protected && !missing.uncertain);
    }

    #[test]
    fn fleet_rules_require_valid_predicates_and_meaningful_effects() {
        for invalid in [
            "protected = true",
            "match = {}\nprotected = true",
            "match.tag = {}\nprotected = true",
            "match.tag.'' = '*'\nprotected = true",
            "match.name = ' '\nprotected = true",
            "match.name = '*'\nmatch.tag.team = ''\nprotected = true",
            "match.name = '*'\nmatch.location = 'west'\nprotected = true",
            "match.name = '*'\nprotect = true",
            "match.name = '*'",
            "match.name = '*'\nprotected = false",
            "match.name = '*'\nenvironment = ' '",
            "match.name = '*'\nenvironment = \"x\\ny\"",
        ] {
            let error =
                Config::parse(&format!("[[rules]]\n{invalid} # private-marker")).unwrap_err();
            assert!(!error.contains("private-marker"));
        }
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
        assert!(Config::read(&path, false).unwrap().security.confirm_updates);
    }
}
