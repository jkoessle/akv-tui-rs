use crate::azure::Metadata;
use fuzzy_matcher::{FuzzyMatcher, skim::SkimMatcherV2};
use std::{collections::BTreeMap, fmt::Write};
use time::{Duration, OffsetDateTime, UtcOffset};

pub struct Query<'a> {
    terms: Vec<Term<'a>>,
    matcher: SkimMatcherV2,
    now: OffsetDateTime,
    pub needs_metadata: bool,
}

#[derive(Clone, Copy)]
enum Term<'a> {
    Text(&'a str, Option<i64>),
    Vault(&'a str),
    Environment(&'a str),
    Subscription(&'a str),
    Enabled(bool),
    Expired,
    Pending,
    Expires(Duration),
    Tag(&'a str, Option<&'a str>),
    Invalid,
}

impl<'a> Term<'a> {
    fn parse(word: &'a str) -> Self {
        let Some((field, value)) = word.split_once(':') else {
            return Self::Text(word, None);
        };
        if value.is_empty() {
            return Self::Invalid;
        }

        match field.to_ascii_lowercase().as_str() {
            "vault" => Self::Vault(value),
            "env" => Self::Environment(value),
            "sub" => Self::Subscription(value),
            "is" => match value.to_ascii_lowercase().as_str() {
                "enabled" => Self::Enabled(true),
                "disabled" => Self::Enabled(false),
                "expired" => Self::Expired,
                "pending" => Self::Pending,
                _ => Self::Invalid,
            },
            "expires" => match value
                .strip_suffix(['d', 'D'])
                .and_then(|s| s.parse::<u32>().ok())
            {
                Some(days) => Self::Expires(Duration::days(i64::from(days))),
                None => Self::Invalid,
            },
            "tag" => match value.split_once('=') {
                Some(("", _)) => Self::Invalid,
                Some((key, expected)) => Self::Tag(key, Some(expected)),
                None => Self::Tag(value, None),
            },
            _ => Self::Text(word, None),
        }
    }
}

impl<'a> Query<'a> {
    pub fn new(input: &'a str) -> Self {
        let terms: Vec<_> = input.split_whitespace().map(Term::parse).collect();
        Self {
            needs_metadata: terms.iter().any(|term| {
                matches!(
                    term,
                    Term::Enabled(_)
                        | Term::Expired
                        | Term::Pending
                        | Term::Expires(_)
                        | Term::Tag(..)
                )
            }),
            terms,
            matcher: SkimMatcherV2::default().ignore_case(),
            now: OffsetDateTime::now_utc(),
        }
    }

    /// Check common filters once per group. An optional second fuzzy field
    /// (e.g. vault in global search) is scored independently of the row name.
    pub fn scope(
        &mut self,
        vault: &str,
        env: &str,
        subscription: &str,
        subscription_id: &str,
        extra: &str,
    ) -> bool {
        self.terms.iter_mut().all(|term| match term {
            Term::Text(pattern, score) => {
                *score = if extra.is_empty() {
                    None
                } else {
                    self.matcher.fuzzy_match(extra, pattern)
                };
                true
            }
            Term::Vault(name) => contains(vault, name),
            Term::Environment(name) => env.eq_ignore_ascii_case(name),
            Term::Subscription(name) => {
                contains(subscription, name) || contains(subscription_id, name)
            }
            Term::Invalid => false,
            _ => true,
        })
    }

    /// Score a row in a matching scope. Only fuzzy terms affect ordering.
    pub fn score(
        &self,
        label: &str,
        metadata: Option<&Metadata>,
        vault_tags: Option<&BTreeMap<String, String>>,
    ) -> Option<i64> {
        let mut score = 0;
        for &term in &self.terms {
            let matched = match term {
                Term::Text(pattern, extra) => {
                    score += self.matcher.fuzzy_match(label, pattern).max(extra)?;
                    continue;
                }
                Term::Vault(_) | Term::Environment(_) | Term::Subscription(_) => continue,
                Term::Enabled(enabled) => metadata?.enabled == enabled,
                Term::Expired => metadata?.expires? <= self.now,
                Term::Pending => metadata?.not_before? > self.now,
                Term::Expires(window) => expires_within(metadata?.expires?, self.now, window),
                Term::Tag(key, expected) => vault_tags
                    .or_else(|| metadata.map(|m| &m.tags))?
                    .iter()
                    .any(|(k, v)| {
                        k.eq_ignore_ascii_case(key)
                            && expected.is_none_or(|s| v.eq_ignore_ascii_case(s))
                    }),
                Term::Invalid => false,
            };
            if !matched {
                return None;
            }
        }
        Some(score)
    }
}

fn contains(field: &str, value: &str) -> bool {
    field
        .as_bytes()
        .windows(value.len())
        .any(|part| part.eq_ignore_ascii_case(value.as_bytes()))
}

fn expires_within(expiry: OffsetDateTime, now: OffsetDateTime, window: Duration) -> bool {
    expiry > now && expiry - now < window
}

pub fn health<'a>(items: impl Iterator<Item = &'a Metadata>) -> String {
    health_at(items, OffsetDateTime::now_utc())
}

fn health_at<'a>(items: impl Iterator<Item = &'a Metadata>, now: OffsetDateTime) -> String {
    let (mut enabled, mut disabled, mut expired, mut soon, mut none) = (0, 0, 0, 0, 0);
    for item in items {
        if item.enabled {
            enabled += 1;
        } else {
            disabled += 1;
        }
        match item.expires {
            None => none += 1,
            Some(date) if date <= now => expired += 1,
            Some(date) if expires_within(date, now, Duration::days(30)) => soon += 1,
            Some(_) => {}
        }
    }
    format!(
        "{enabled} enabled · {disabled} disabled · {expired} expired · {soon} soon (<30d) · {none} no expiry"
    )
}

pub fn status_at(meta: &Metadata, now: OffsetDateTime) -> &'static str {
    if !meta.enabled {
        "disabled"
    } else if meta.expires.is_some_and(|date| date <= now) {
        "expired"
    } else if meta.not_before.is_some_and(|date| date > now) {
        "pending"
    } else {
        "enabled"
    }
}

fn short_duration(duration: Duration) -> String {
    let seconds = duration.whole_seconds().unsigned_abs();
    match seconds {
        0..60 => "<1m".into(),
        60..3600 => format!("{}m", seconds.div_ceil(60)),
        3600..86400 => format!("{}h", seconds.div_ceil(3600)),
        _ => format!("{}d", seconds.div_ceil(86400)),
    }
}

pub fn details(meta: &Metadata) -> Vec<String> {
    details_at(meta, OffsetDateTime::now_utc())
}

fn details_at(meta: &Metadata, now: OffsetDateTime) -> Vec<String> {
    let mut rows = vec![if meta.enabled { "Enabled" } else { "Disabled" }.to_owned()];
    let stamp = |date: OffsetDateTime| {
        let utc = date.to_offset(UtcOffset::UTC);
        format!("{} {:02}:{:02} UTC", utc.date(), utc.hour(), utc.minute())
    };
    rows.push(match meta.expires {
        Some(date) if date > now => format!(
            "Expires: {} (in {})",
            stamp(date),
            short_duration(date - now)
        ),
        Some(date) => format!(
            "Expired: {} ({} ago)",
            stamp(date),
            short_duration(now - date)
        ),
        None => "No expiry".into(),
    });
    for (label, date) in [
        ("Created", meta.created),
        ("Modified", meta.updated),
        ("Not before", meta.not_before),
    ] {
        if let Some(date) = date {
            rows.push(format!("{label}: {}", stamp(date)));
        }
    }
    if let Some(kind) = &meta.content_type {
        rows.push(format!("Content type: {kind}"));
    }
    if !meta.tags.is_empty() {
        let mut tags = String::from("Tags: ");
        for (i, (key, value)) in meta.tags.iter().enumerate() {
            if i != 0 {
                tags.push_str(", ");
            }
            write!(tags, "{key}={value}").unwrap();
        }
        rows.push(tags);
    }
    // A user-supplied content type or tag must not inject terminal commands or rows.
    for row in &mut rows {
        row.retain(|c| !c.is_control());
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn matches(input: &str, meta: Option<&Metadata>) -> bool {
        let mut query = Query::new(input);
        query.now = NOW;
        query.scope("kv-east", "Prod", "Finance EU", "", "")
            && query.score("api-key", meta, None).is_some()
    }

    #[test]
    fn fuzzy_terms_do_not_bridge_fields_or_match_a_vault_label() {
        let matches = |input: &str, extra: &str, name: &str| {
            let mut query = Query::new(input);
            query.scope("billing-dev", "production", "Production", "ab-123", extra)
                && query.score(name, None, None).is_some()
        };
        assert!(!matches("billing prod", "", "billing-dev"));
        assert!(matches("billing env:production sub:123", "", "billing-dev"));
        assert!(!matches("env:prod", "", "billing-dev"));
        assert!(matches("billing redis", "billing-dev", "redis-key"));
        assert!(!matches("billredis", "billing-dev", "redis-key"));
    }

    #[test]
    fn tag_filters_use_the_tags_of_the_listed_resource() {
        let tags = [("team".into(), "billing".into())].into();
        let query = Query::new("tag:team=Billing");
        assert!(query.score("vault", None, Some(&tags)).is_some());
        assert_eq!(
            query.score("secret", Some(&Metadata::default()), None),
            None
        );
    }

    #[test]
    fn fuzzy_terms_are_independent_and_all_required() {
        let score = |input: &str, label: &str| Query::new(input).score(label, None, None);
        assert_eq!(score("  ", "api-key"), Some(0));
        let direct = score("KEY aPi", "api-key").unwrap();
        assert!(direct > score("KEY aPi", "a-p-i-k-e-y").unwrap());
        assert_eq!(score("key missing", "api-key"), None);
    }

    #[test]
    fn filters_check_their_own_fields_and_exact_tags() {
        let meta = Metadata {
            enabled: true,
            tags: [("Owner".into(), "Team=A".into())].into(),
            ..Default::default()
        };
        assert!(matches("KEY vault:EAST env:PROD SUB:fin", None));
        assert!(matches(
            "tag:owner tag:OWNER=team=a is:enabled",
            Some(&meta)
        ));
        for input in [
            "vault:api",
            "env:qa",
            "sub:prod",
            "is:disabled",
            "tag:own",
            "tag:owner=team",
        ] {
            assert!(!matches(input, Some(&meta)), "{input}");
        }
        assert!(!matches("is:disabled", None));
        assert!(!matches("tag:owner", None));
    }

    #[test]
    fn expiry_windows_exclude_past_unknown_and_upper_boundary() {
        let mut meta = Metadata::default();
        assert!(!matches("expires:30d", Some(&meta)));
        assert!(!matches("is:expired", Some(&meta)));
        meta.expires = Some(NOW);
        assert!(matches("is:expired", Some(&meta)));
        assert!(!matches("expires:30d", Some(&meta)));
        meta.expires = Some(NOW + Duration::days(7));
        assert!(matches("expires:30D", Some(&meta)));
        for input in ["expires:7d", "expires:foo", "expires:99999999999999999999d"] {
            assert!(!matches(input, Some(&meta)), "{input}");
        }
    }

    #[test]
    fn inactive_states_take_priority_over_time_remaining() {
        let mut meta = Metadata {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(status_at(&meta, NOW), "enabled");
        meta.expires = Some(NOW + Duration::days(7));
        meta.not_before = Some(NOW);
        assert_eq!(status_at(&meta, NOW), "enabled");
        assert!(!matches("is:pending", Some(&meta)));
        meta.not_before = Some(NOW + Duration::hours(2));
        assert!(matches("is:pending", Some(&meta)));
        assert_eq!(status_at(&meta, NOW), "pending");
        meta.enabled = false;
        assert!(matches("is:disabled", Some(&meta)));
        assert_eq!(status_at(&meta, NOW), "disabled");
        meta.enabled = true;
        assert_eq!(status_at(&meta, NOW + Duration::days(7)), "expired");
    }

    #[test]
    fn health_counts_expiry_independently_of_enabled_state() {
        let items = [
            Metadata {
                enabled: true,
                ..Default::default()
            },
            Metadata {
                enabled: false,
                expires: Some(NOW),
                ..Default::default()
            },
            Metadata {
                enabled: true,
                expires: Some(NOW + Duration::seconds(1)),
                ..Default::default()
            },
            Metadata {
                enabled: true,
                expires: Some(NOW + Duration::days(30)),
                ..Default::default()
            },
        ];
        let summary = health_at(items.iter(), NOW);
        for count in [
            "3 enabled",
            "1 disabled",
            "1 expired",
            "1 soon",
            "1 no expiry",
        ] {
            assert!(summary.contains(count), "{summary}");
        }
    }

    #[test]
    fn details_include_dates_relative_expiry_and_single_line_metadata() {
        let meta = Metadata {
            created: Some(NOW),
            updated: Some(NOW + Duration::days(1)),
            not_before: Some(NOW + Duration::days(2)),
            expires: Some(NOW + Duration::days(6)),
            content_type: Some("text/plain\n".into()),
            tags: [("owner".into(), "ops\x1b".into())].into(),
            ..Default::default()
        };
        let rows = details_at(&meta, NOW);
        for value in [
            "1970-01-01",
            "1970-01-02",
            "1970-01-03",
            "in 6d",
            "text/plain",
            "owner=ops",
        ] {
            assert!(rows.iter().any(|row| row.contains(value)), "{value}");
        }
        assert!(rows.iter().all(|row| !row.contains(char::is_control)));
    }
}
