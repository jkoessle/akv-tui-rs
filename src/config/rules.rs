use std::{borrow::Cow, collections::BTreeMap};

use serde::Deserialize;

use super::{Classification, VaultFacts, valid_text};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    #[serde(rename = "match")]
    predicates: Predicates,
    environment: Option<String>,
    #[serde(default)]
    protected: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicates {
    name: Option<String>,
    subscription: Option<String>,
    subscription_id: Option<String>,
    resource_group: Option<String>,
    #[serde(default)]
    tag: BTreeMap<String, String>,
}

impl Rule {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        let p = &self.predicates;
        let fields = [
            &p.name,
            &p.subscription,
            &p.subscription_id,
            &p.resource_group,
        ];
        if p.tag.is_empty() && fields.iter().all(|field| field.is_none()) {
            return Err("Each [[rules]] entry needs at least one match predicate");
        }
        if fields
            .into_iter()
            .flatten()
            .any(|pattern| !valid_text(pattern))
            || p.tag
                .iter()
                .any(|(key, value)| !valid_text(key) || !valid_text(value))
        {
            return Err("Rule predicates must be nonempty and single-line");
        }
        if self.environment.as_deref().is_some_and(|s| !valid_text(s)) {
            return Err("Rule environment must be a nonempty single-line label");
        }
        if self.environment.is_none() && !self.protected {
            return Err("Each [[rules]] entry needs an environment or positive protection");
        }
        Ok(())
    }

    pub(super) fn apply(&self, name: &str, facts: &VaultFacts, result: &mut Classification) {
        if !self.protected && result.environment.is_some() {
            return;
        }
        let p = &self.predicates;
        // Missing facts defer the decision: a later known mismatch rules out protection.
        let mut unknown = false;
        for (pattern, value) in [
            (&p.name, Some(name)),
            (&p.subscription, facts.subscription_label.as_deref()),
            (&p.subscription_id, facts.subscription_id.as_deref()),
            (&p.resource_group, facts.resource_group.as_deref()),
        ] {
            let Some(pattern) = pattern else { continue };
            match value {
                Some(value) if !matches_field(pattern, value) => return,
                Some(_) => (),
                None => unknown = true,
            }
        }
        if let Some(tags) = &facts.tags {
            for (key, pattern) in &p.tag {
                let key = lowercase(key);
                if !tags
                    .iter()
                    .any(|(name, value)| lowercase(name) == key && matches_field(pattern, value))
                {
                    return;
                }
            }
        } else if !p.tag.is_empty() {
            unknown = true;
        }
        result.protected |= self.protected;
        result.uncertain |= unknown && self.protected;
        if !unknown && result.environment.is_none() {
            result.environment.clone_from(&self.environment);
        }
    }
}

fn lowercase(text: &str) -> Cow<'_, str> {
    if text.chars().any(char::is_uppercase) {
        Cow::Owned(text.to_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

fn matches_field(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') && pattern.is_ascii() && value.is_ascii() {
        return pattern.eq_ignore_ascii_case(value);
    }
    let pattern = lowercase(pattern);
    let value = lowercase(value);
    let mut parts = pattern.split('*');
    let prefix = parts.next().unwrap();
    let Some(suffix) = parts.next_back() else {
        return prefix == value.as_ref();
    };
    let Some(mut middle) = value
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
    else {
        return false;
    };
    for part in parts {
        let Some((_, rest)) = middle.split_once(part) else {
            return false;
        };
        middle = rest;
    }
    true
}
