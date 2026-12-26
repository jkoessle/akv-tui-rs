use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::process::Stdio;
use std::time::Duration;

use azure_core::credentials::TokenCredential;
use azure_security_keyvault_secrets::{ResourceExt, SecretClient, models::SecretProperties};
use futures::{StreamExt, TryStreamExt, stream};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, de::DeserializeOwned};
use time::OffsetDateTime;
use tokio::{process::Command, sync::mpsc::UnboundedSender, time::timeout};

use crate::history::describe;
use crate::model::{AppEvent, Discovery, Request, Vault, VaultFacts};
use crate::session::Session;

const ARM: &str = "https://management.azure.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const LOGIN: &str = "Check your Azure CLI account and run `az login` for the intended tenant.";

async fn az(args: &[&str]) -> Result<Vec<u8>, String> {
    let mut command = Command::new(if cfg!(windows) { "az.cmd" } else { "az" });
    command
        .args(args)
        .args(["--only-show-errors", "-o", "json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(REQUEST_TIMEOUT, command.output())
        .await
        .map_err(|_| "Azure CLI timed out. Check connectivity and retry.")?
        .map_err(|_| "Cannot start Azure CLI. Install `az` and check PATH.")?;
    if !output.status.success() {
        return Err(format!("Azure CLI failed. {LOGIN}"));
    }
    Ok(output.stdout)
}

fn parse_account(body: &[u8]) -> Result<(String, String), String> {
    #[derive(Deserialize)]
    struct Account {
        #[serde(rename = "tenantId")]
        tenant: String,
        user: User,
    }

    #[derive(Deserialize)]
    struct User {
        name: String,
    }

    let account: Account = serde_json::from_slice(body).map_err(|_| LOGIN)?;
    for field in [&account.tenant, &account.user.name] {
        if field.trim().is_empty() || field.contains(char::is_control) {
            return Err(LOGIN.into());
        }
    }
    Ok((account.tenant, account.user.name))
}

pub async fn account() -> Result<(String, String), String> {
    parse_account(&az(&["account", "show"]).await?)
}

pub fn valid_vault_name(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphabetic()
        && !name.ends_with('-')
        && !name.contains("--")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_subscription_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_label(label: &str) -> bool {
    !label.trim().is_empty() && !label.contains(char::is_control)
}

fn vault_scope<'a>(id: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let mut segments = id.strip_prefix('/')?.split('/');
    if !segments.next()?.eq_ignore_ascii_case("subscriptions") {
        return None;
    }
    let subscription = segments.next()?;
    if !valid_subscription_id(subscription)
        || !segments.next()?.eq_ignore_ascii_case("resourceGroups")
    {
        return None;
    }
    let group = segments.next()?;
    if !(1..=90).contains(&group.chars().count())
        || group.ends_with('.')
        || !group
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '(' | ')'))
        || !segments.next()?.eq_ignore_ascii_case("providers")
        || !segments.next()?.eq_ignore_ascii_case("Microsoft.KeyVault")
        || !segments.next()?.eq_ignore_ascii_case("vaults")
        || !segments.next()?.eq_ignore_ascii_case(name)
        || segments.next().is_some()
    {
        return None;
    }
    Some((subscription, group))
}

#[derive(Deserialize)]
struct VaultResource {
    name: String,
    id: Option<String>,
    location: Option<String>,
    tags: Option<BTreeMap<String, String>>,
    properties: Option<VaultProperties>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
struct VaultProperties {
    #[serde(rename = "vaultUri")]
    uri: String,
}

impl VaultResource {
    fn into_vault(
        self,
        subscription: Option<&Subscription>,
    ) -> Result<(Vault, VaultFacts), String> {
        if !valid_vault_name(&self.name) {
            return Err("Azure returned an invalid vault name.".into());
        }
        let expected = format!("https://{}.vault.azure.net/", self.name);
        if let Some(properties) = self.properties {
            let uri = properties.uri.strip_suffix('/').unwrap_or(&properties.uri);
            if !uri.eq_ignore_ascii_case(expected.trim_end_matches('/')) {
                return Err("Azure returned an untrusted Key Vault URI.".into());
            }
        } else if subscription.is_some()
            || !self
                .kind
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Microsoft.KeyVault/vaults"))
        {
            // Only `az keyvault list` returns generic ARM resources with no properties.
            return Err("Azure returned a vault without a URI.".into());
        }
        let scope = self
            .id
            .as_deref()
            .and_then(|id| vault_scope(id, &self.name))
            .filter(|(id, _)| subscription.is_none_or(|sub| sub.id.eq_ignore_ascii_case(id)));
        let facts = VaultFacts {
            subscription_id: subscription
                .map(|sub| sub.id.clone())
                .or_else(|| scope.map(|(id, _)| id.to_owned())),
            subscription_label: subscription.and_then(|sub| sub.display_name.clone()),
            resource_group: scope.map(|(_, group)| group.to_owned()),
            location: self.location.filter(|label| valid_label(label)),
            tags: self.tags,
        };
        Ok(((self.name, expected), facts))
    }
}

fn cli_vaults(body: &[u8]) -> Result<Vec<(Vault, VaultFacts)>, String> {
    let resources: Vec<VaultResource> =
        serde_json::from_slice(body).map_err(|_| "Azure CLI returned an invalid vault list.")?;
    resources
        .into_iter()
        .map(|resource| resource.into_vault(None))
        .collect()
}

pub async fn discover(
    session: &Session,
    limit: usize,
    mut progress: impl FnMut(Vec<(Vault, VaultFacts)>),
    empty_subscription: impl FnMut(String, Option<String>),
) -> Result<Discovery, String> {
    let token = timeout(
        REQUEST_TIMEOUT,
        session.get_token(&["https://management.azure.com/.default"], None),
    )
    .await
    .map_err(|_| format!("Azure authentication timed out. {LOGIN}"))?
    .map_err(|error| format!("Azure authentication failed. {LOGIN} {}", describe(&error)))?;
    let arm = Arm::new(token.token.secret(), ARM)?;
    let mut discovery = arm
        .discover(limit, &mut progress, empty_subscription)
        .await?;
    if discovery.failed_subscriptions == 0 && discovery.vaults.is_empty() {
        session.verify().await?;
        let body = az(&["keyvault", "list", "--resource-type", "vault"]).await;
        session.verify().await?;
        let mut batch = cli_vaults(&body?)?;
        batch.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        batch.dedup_by(|a, b| a.0 == b.0);
        if !batch.is_empty() {
            discovery
                .vaults
                .extend(batch.iter().map(|(vault, _)| vault.clone()));
            progress(batch);
        }
    }
    Ok(discovery)
}

fn trusted_link(base: &Url, link: &str) -> Result<Url, String> {
    let url = Url::parse(link).map_err(|_| "Azure returned a malformed pagination URL.")?;
    if !(url.scheme() == "https" || is_test_server(&url))
        || url.origin() != base.origin()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err("Azure returned an untrusted pagination URL.".into());
    }
    Ok(url)
}

fn is_test_server(url: &Url) -> bool {
    cfg!(test) && url.scheme() == "http" && url.host_str() == Some("127.0.0.1")
}

#[derive(Deserialize)]
struct Page<T> {
    value: Vec<T>,
    #[serde(rename = "nextLink")]
    next: Option<String>,
}

#[derive(Deserialize)]
struct Subscription {
    #[serde(rename = "subscriptionId")]
    id: String,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
}

struct Arm<'a> {
    client: Client,
    token: &'a str,
    base: Url,
}

impl<'a> Arm<'a> {
    fn new(token: &'a str, endpoint: &str) -> Result<Self, String> {
        let base = Url::parse(endpoint).map_err(|_| "Invalid ARM endpoint.")?;
        if endpoint != ARM && !is_test_server(&base) {
            return Err("Untrusted ARM endpoint.".into());
        }
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| "Could not initialize Azure HTTPS client.")?;
        Ok(Self {
            client,
            token,
            base,
        })
    }

    async fn page<T: DeserializeOwned>(&self, url: Url) -> Result<Page<T>, String> {
        let response = self
            .client
            .get(url)
            .bearer_auth(self.token)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    "Azure request timed out. Retry discovery."
                } else {
                    "Cannot reach Azure. Check network and proxy settings."
                }
            })?;
        let status = response.status();
        if !status.is_success() {
            let action = match status.as_u16() {
                401 => LOGIN,
                403 => "Check the tenant and request Azure Reader access to the subscription.",
                429 => "Azure throttled discovery. Wait and retry with lower concurrency.",
                500..=599 => "Azure is unavailable. Retry later.",
                _ => "Check your subscription and retry discovery.",
            };
            return Err(format!("Azure returned HTTP {}. {action}", status.as_u16()));
        }
        response.json().await.map_err(|error| {
            if error.is_timeout() {
                "Azure response timed out. Retry discovery.".into()
            } else {
                "Azure returned an invalid resource page.".into()
            }
        })
    }

    fn next_page(
        &self,
        next: Option<String>,
        seen: &mut HashSet<String>,
    ) -> Result<Option<Url>, String> {
        let Some(link) = next else { return Ok(None) };
        let url = trusted_link(&self.base, &link)?;
        if !seen.insert(link) {
            return Err("Azure repeated a pagination URL.".into());
        }
        Ok(Some(url))
    }

    async fn list_subscription(
        &self,
        mut subscription: Subscription,
    ) -> Result<(Subscription, Vec<(Vault, VaultFacts)>), String> {
        subscription.display_name = subscription.display_name.filter(|label| valid_label(label));
        let id = &subscription.id;
        if !valid_subscription_id(id) {
            return Err("Azure returned an invalid subscription ID.".into());
        }
        let mut next = Some(
            self.base
                .join(&format!(
                    "subscriptions/{id}/providers/Microsoft.KeyVault/vaults?api-version=2026-02-01"
                ))
                .map_err(|_| "Invalid Azure subscription URL.")?,
        );
        let mut seen = HashSet::new();
        let mut vaults = Vec::new();
        while let Some(url) = next {
            let page = self.page::<VaultResource>(url).await?;
            for resource in page.value {
                vaults.push(resource.into_vault(Some(&subscription))?);
            }
            next = self.next_page(page.next, &mut seen)?;
        }
        Ok((subscription, vaults))
    }

    async fn discover(
        &self,
        limit: usize,
        mut progress: impl FnMut(Vec<(Vault, VaultFacts)>),
        mut empty_subscription: impl FnMut(String, Option<String>),
    ) -> Result<Discovery, String> {
        let mut next = Some(
            self.base
                .join("subscriptions?api-version=2022-12-01")
                .map_err(|_| "Invalid Azure subscriptions URL.")?,
        );
        let mut seen = HashSet::new();
        let mut discovery = Discovery {
            vaults: Vec::new(),
            failed_subscriptions: 0,
        };
        let mut first_error = None;
        let mut total = 0;
        while let Some(url) = next {
            let page = self
                .page::<Subscription>(url)
                .await
                .map_err(|e| format!("Could not list subscriptions: {e}"))?;
            next = self.next_page(page.next, &mut seen)?;
            total += page.value.len();
            // The stream owns all in-flight work: aborting discovery drops every request.
            let mut pending = stream::iter(page.value)
                .map(|sub| self.list_subscription(sub))
                .buffer_unordered(limit.max(1));
            while let Some(result) = pending.next().await {
                match result {
                    Ok((subscription, batch)) => {
                        if batch.is_empty() {
                            empty_subscription(subscription.id, subscription.display_name);
                        }
                        discovery
                            .vaults
                            .extend(batch.iter().map(|(vault, _)| vault.clone()));
                        progress(batch);
                    }
                    Err(error) => {
                        discovery.failed_subscriptions += 1;
                        first_error.get_or_insert(error);
                    }
                }
            }
        }
        if let Some(error) = first_error.filter(|_| discovery.failed_subscriptions == total) {
            return Err(format!(
                "Could not discover vaults in {total} subscription(s): {error}"
            ));
        }
        discovery.vaults.sort_unstable();
        discovery.vaults.dedup();
        Ok(discovery)
    }
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub enabled: bool,
    pub expires: Option<OffsetDateTime>,
    pub updated: Option<OffsetDateTime>,
    pub created: Option<OffsetDateTime>,
    pub not_before: Option<OffsetDateTime>,
    pub content_type: Option<String>,
    pub tags: BTreeMap<String, String>,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            enabled: true,
            expires: None,
            updated: None,
            created: None,
            not_before: None,
            content_type: None,
            tags: BTreeMap::new(),
        }
    }
}

fn properties(items: Vec<SecretProperties>) -> Result<Vec<(String, Metadata)>, String> {
    items
        .into_iter()
        .map(|item| {
            let name = item.resource_id().map_err(|e| describe(&e))?.name;
            let attributes = item.attributes.unwrap_or_default();
            let metadata = Metadata {
                enabled: attributes.enabled.unwrap_or(true),
                expires: attributes.expires,
                updated: attributes.updated,
                created: attributes.created,
                not_before: attributes.not_before,
                content_type: item.content_type,
                tags: item.tags.unwrap_or_default().into_iter().collect(),
            };
            Ok((name, metadata))
        })
        .collect()
}

async fn list_pages(
    client: SecretClient,
    mut consume: impl FnMut(Vec<(String, Metadata)>) -> Result<(), String>,
) -> Result<(), String> {
    let pages = client
        .list_secret_properties(None)
        .map_err(|e| describe(&e))?
        .into_pages();
    checked_pages(
        &client,
        pages,
        |page| (page.next_link, page.value),
        |items| consume(properties(items)?),
    )
    .await
}

pub async fn checked_pages<P, T>(
    client: &SecretClient,
    mut pages: azure_core::http::PageIterator<azure_core::http::Response<P>>,
    split: fn(P) -> (Option<String>, Vec<T>),
    mut consume: impl FnMut(Vec<T>) -> Result<(), String>,
) -> Result<(), String>
where
    P: DeserializeOwned + Send,
{
    let mut seen = HashSet::new();
    while let Some(response) = timeout(REQUEST_TIMEOUT, pages.try_next())
        .await
        .map_err(|_| "Key Vault timed out. Check network access and retry.")?
        .map_err(|e| describe(&e))?
    {
        let (next, items) = split(response.into_model().map_err(|e| describe(&e))?);
        // Validate the SDK's continuation before polling the next page.
        if let Some(link) = next.filter(|link| !link.is_empty()) {
            trusted_link(client.endpoint(), &link)?;
            if !seen.insert(link) {
                return Err("Key Vault repeated a pagination URL.".into());
            }
        }
        if !items.is_empty() {
            consume(items)?;
        }
    }
    Ok(())
}

pub async fn collect(client: SecretClient) -> Result<Vec<(String, Metadata)>, String> {
    let mut entries = Vec::new();
    list_pages(client, |batch| {
        if entries.is_empty() {
            entries = batch;
        } else {
            entries.extend(batch);
        }
        Ok(())
    })
    .await?;
    Ok(entries)
}

fn send_properties(
    tx: &UnboundedSender<AppEvent>,
    request: &Request,
    batch: Vec<(String, Metadata)>,
) -> Result<(), String> {
    let names = batch.iter().map(|(name, _)| name.clone()).collect();
    let cancelled = |_| "Secret listing cancelled.".to_owned();
    tx.send(AppEvent::Metadata(request.clone(), batch))
        .map_err(cancelled)?;
    tx.send(AppEvent::ListBatch(request.clone(), names))
        .map_err(cancelled)
}

pub async fn list_secrets(
    client: SecretClient,
    tx: &UnboundedSender<AppEvent>,
    request: &Request,
) -> Result<(), Box<dyn Error>> {
    list_pages(client, |batch| send_properties(tx, request, batch)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const GOOD: &str = "/subscriptions/good/providers/Microsoft.KeyVault/vaults";
    const DENIED: &str = "/subscriptions/denied/providers/Microsoft.KeyVault/vaults";

    fn arm(server: &MockServer) -> Arm<'static> {
        Arm::new("test-token", &server.uri()).unwrap()
    }

    fn page(route: &str, body: Value) -> Mock {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    }

    #[tokio::test]
    async fn subscription_identity_survives_equal_labels_and_both_pagers() {
        let server = MockServer::start().await;
        page(
            "/subscriptions",
            json!({
                "value":[{"subscriptionId":"good", "displayName":"Engineering"}],
                "nextLink": format!("{}/more-subscriptions", server.uri())
            }),
        )
        .mount(&server)
        .await;
        page(
            "/more-subscriptions",
            json!({"value":[{"subscriptionId":"another", "displayName":"Engineering"}]}),
        )
        .mount(&server)
        .await;
        page(GOOD, json!({
            "value":[{
                "name":"bravo","properties":{"vaultUri":"https://bravo.vault.azure.net/"},
                "id":"/subscriptions/GOOD/resourceGroups/rg-A/providers/Microsoft.KeyVault/vaults/bravo",
                "tags":{"Team":"Billing"}, "location":"westus"
            }],
            "nextLink":format!("{}/more-vaults",server.uri())
        })).mount(&server).await;
        page("/more-vaults",json!({
            "value":[{"name":"charlie","properties":{"vaultUri":"https://charlie.vault.azure.net/"}}]
        })).mount(&server).await;
        page("/subscriptions/another/providers/Microsoft.KeyVault/vaults",json!({
            "value":[{
                "name":"alpha","properties":{"vaultUri":"https://alpha.vault.azure.net/"},
                "id":"/subscriptions/good/resourceGroups/wrong/providers/Microsoft.KeyVault/vaults/alpha",
                "tags":{}
            }]
        })).mount(&server).await;

        let mut batches = Vec::new();
        let result = arm(&server)
            .discover(
                2,
                |vaults| batches.push(vaults),
                |_, _| panic!("nonempty subscription"),
            )
            .await
            .unwrap();
        let alpha: Vault = ("alpha".into(), "https://alpha.vault.azure.net/".into());
        let bravo: Vault = ("bravo".into(), "https://bravo.vault.azure.net/".into());
        let charlie: Vault = ("charlie".into(), "https://charlie.vault.azure.net/".into());
        assert_eq!(batches.len(), 2);
        let [(first, left), (second, more)] = &batches[0][..] else {
            panic!("missing vault page")
        };
        let [(third, right)] = &batches[1][..] else {
            panic!("missing subscription page")
        };
        assert_eq!((first, second, third), (&bravo, &charlie, &alpha));
        assert_eq!(result.vaults, [alpha, bravo, charlie]);
        assert_eq!(left.subscription_label.as_deref(), Some("Engineering"));
        assert_eq!(left.subscription_label, right.subscription_label);
        assert_eq!(left.subscription_id.as_deref(), Some("good"));
        assert_eq!(right.subscription_id.as_deref(), Some("another"));
        assert_eq!(left.resource_group.as_deref(), Some("rg-A"));
        assert!(right.resource_group.is_none());
        assert_eq!(left.location.as_deref(), Some("westus"));
        assert_eq!(left.tags.as_ref().unwrap()["Team"], "Billing");
        assert!(right.tags.as_ref().unwrap().is_empty());
        assert!(more.tags.is_none());
        assert_eq!(more.subscription_id, left.subscription_id);
        assert_eq!(server.received_requests().await.unwrap().len(), 5);
        assert_eq!(result.failed_subscriptions, 0);
    }

    #[tokio::test]
    async fn only_successfully_listed_empty_subscriptions_report_zero_vaults() {
        let server = MockServer::start().await;
        page(
            "/subscriptions",
            json!({"value":[
                {"subscriptionId":"good","displayName":"Engineering"},
                {"subscriptionId":"other","displayName":"bad\nlabel"},
                {"subscriptionId":"denied"},
                {"subscriptionId":"bad/id"}
            ]}),
        )
        .mount(&server)
        .await;
        for route in [
            GOOD,
            "/subscriptions/other/providers/Microsoft.KeyVault/vaults",
        ] {
            page(route, json!({"value":[]})).mount(&server).await;
        }
        page(
            DENIED,
            json!({"value":[], "nextLink":format!("{}/restricted",server.uri())}),
        )
        .mount(&server)
        .await;
        Mock::given(path("/restricted"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let mut empty = Vec::new();
        let mut counts = Vec::new();
        let result = arm(&server)
            .discover(
                2,
                |batch| counts.push(batch.len()),
                |id, label| empty.push((id, label)),
            )
            .await
            .unwrap();
        empty.sort_unstable();
        assert_eq!(
            empty,
            [
                ("good".into(), Some("Engineering".into())),
                ("other".into(), None)
            ]
        );
        assert_eq!(counts, [0, 0]);
        assert!(result.vaults.is_empty());
        assert_eq!(result.failed_subscriptions, 2);
    }

    #[tokio::test]
    async fn discovery_distinguishes_partial_total_and_empty_results() {
        let server = MockServer::start().await;
        let arm = arm(&server);
        page(GOOD,json!({"value":[{"name":"good","properties":{"vaultUri":"https://good.vault.azure.net/"}}]}))
            .mount(&server).await;
        Mock::given(method("GET"))
            .and(path(DENIED))
            .respond_with(ResponseTemplate::new(403).set_body_string("private-diagnostic"))
            .mount(&server)
            .await;
        let mixed = page(
            "/subscriptions",
            json!({"value":[{"subscriptionId":"good"},{"subscriptionId":"denied"}]}),
        )
        .mount_as_scoped(&server)
        .await;
        let result = arm
            .discover(2, |_| {}, |_, _| panic!("unexpected empty subscription"))
            .await
            .unwrap();
        assert_eq!(
            result.vaults,
            [("good".into(), "https://good.vault.azure.net/".into())]
        );
        assert_eq!(result.failed_subscriptions, 1);
        drop(mixed);

        let all_denied = page(
            "/subscriptions",
            json!({"value":[{"subscriptionId":"denied"}]}),
        )
        .mount_as_scoped(&server)
        .await;
        let result = arm
            .discover(2, |_| {}, |_, _| panic!("unexpected empty subscription"))
            .await;
        assert!(
            matches!(result,Err(error) if error.contains("HTTP 403") && error.contains("Reader") && !error.contains("private-diagnostic"))
        );
        drop(all_denied);

        page("/subscriptions", json!({"value":[]}))
            .mount(&server)
            .await;
        let result = arm
            .discover(2, |_| {}, |_, _| panic!("unexpected empty subscription"))
            .await
            .unwrap();
        assert!(result.vaults.is_empty());
        assert_eq!(result.failed_subscriptions, 0);
    }

    #[tokio::test]
    async fn abort_drops_inflight_and_queued_work_without_losing_earlier_progress() {
        let server = MockServer::start().await;
        page(
            "/subscriptions",
            json!({"value":[
                {"subscriptionId":"good"},{"subscriptionId":"slow"},{"subscriptionId":"queued"}
            ]}),
        )
        .mount(&server)
        .await;
        page(GOOD,json!({"value":[{"name":"good","properties":{"vaultUri":"https://good.vault.azure.net/"}}]}))
            .mount(&server).await;
        let (started, mut pending) = tokio::sync::mpsc::unbounded_channel();
        Mock::given(path(
            "/subscriptions/slow/providers/Microsoft.KeyVault/vaults",
        ))
        .respond_with(move |_: &wiremock::Request| {
            started.send(()).unwrap();
            ResponseTemplate::new(200).set_delay(Duration::from_secs(60))
        })
        .mount(&server)
        .await;

        let arm = arm(&server);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            arm.discover(
                1,
                |batch| {
                    tx.send(batch).unwrap();
                },
                |_, _| {},
            )
            .await
        });
        timeout(Duration::from_secs(3), pending.recv())
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(matches!(task.await,Err(error) if error.is_cancelled()));
        let batch = rx.try_recv().unwrap();
        let [(vault, facts)] = &batch[..] else {
            panic!("missing first batch")
        };
        assert_eq!(
            vault,
            &("good".into(), "https://good.vault.azure.net/".into())
        );
        assert_eq!(facts.subscription_id.as_deref(), Some("good"));
        assert!(facts.subscription_label.is_none());
        assert!(rx.try_recv().is_err());
        let requests = server.received_requests().await.unwrap();
        assert!(!requests.iter().any(|r| r.url.path().contains("/queued/")));
    }

    #[tokio::test]
    async fn neither_links_nor_redirects_can_send_credentials_to_another_origin() {
        let server = MockServer::start().await;
        let other = MockServer::start().await;
        let target = format!("{}/capture?private-token", other.uri());
        let link = page("/subscriptions", json!({"value":[],"nextLink":target}))
            .mount_as_scoped(&server)
            .await;
        assert!(
            matches!(arm(&server).discover(1,|_|{}, |_, _| {}).await,Err(e) if !e.contains("private-token"))
        );
        drop(link);
        Mock::given(path("/subscriptions"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", target.as_str()))
            .mount(&server)
            .await;
        assert!(arm(&server).discover(1, |_| {}, |_, _| {}).await.is_err());
        assert!(other.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn production_links_require_the_exact_https_origin() {
        let base = Url::parse("https://management.azure.com/").unwrap();
        assert!(trusted_link(&base, "https://management.azure.com/subscriptions?next=1").is_ok());
        for link in [
            "http://management.azure.com/subscriptions",
            "https://management.azure.com.example.org/",
            "https://management.azure.com:444/",
            "https://untrusted@management.azure.com/",
            "http://127.0.0.1:8080/",
        ] {
            assert!(trusted_link(&base, link).is_err());
        }
    }

    #[test]
    fn vault_name_must_match_the_public_key_vault_endpoint() {
        for uri in [
            "https://good.vault.azure.net.attacker.example/",
            "https://good.vault.azure.net@attacker.example/",
            "http://good.vault.azure.net/",
            "https://good.vault.azure.net:8443/",
            "https://good.vault.azure.net/secrets/",
            "https://other.vault.azure.net/",
            "https://good.vault.azure.net/?token=private",
        ] {
            let resource: VaultResource =
                serde_json::from_value(json!({"name":"good","properties":{"vaultUri":uri}}))
                    .unwrap();
            assert!(resource.into_vault(None).is_err());
        }
    }

    #[test]
    fn vault_names_are_single_azure_dns_labels() {
        for name in ["ab1", "A-v", "a12345678901234567890123"] {
            assert!(valid_vault_name(name));
        }
        for name in [
            "ab",
            "a123456789012345678901234",
            "2ab",
            "ab-",
            "a--z",
            "a.b",
            "a/b",
            "aøz",
        ] {
            assert!(!valid_vault_name(name));
        }
    }

    #[test]
    fn cli_resource_list_can_omit_properties_but_not_override_the_endpoint() {
        let resources = br#"[{"name":"demo","type":"Microsoft.KeyVault/vaults"}]"#;
        let batch = cli_vaults(resources).unwrap();
        let [(vault, fallback)] = &batch[..] else {
            panic!("missing CLI vault")
        };
        assert_eq!(
            vault,
            &("demo".into(), "https://demo.vault.azure.net/".into())
        );
        assert!(fallback.subscription_id.is_none());
        assert!(fallback.subscription_label.is_none());
        assert!(
            cli_vaults(br#"[{"name":"demo","properties":{"vaultUri":"https://example.org/"}}]"#)
                .is_err()
        );
    }

    #[test]
    fn cli_facts_only_trust_resource_ids_for_the_returned_vault() {
        let facts = |id: &str| {
            let resource = json!([{
                "id":id, "name":"demo", "type":"Microsoft.KeyVault/vaults",
                "location":"eastus", "tags":{"env":"dev"}
            }]);
            cli_vaults(resource.to_string().as_bytes())
                .unwrap()
                .pop()
                .unwrap()
                .1
        };
        let good = facts(
            "/Subscriptions/id-1/resourcegroups/RG-prod/providers/microsoft.keyvault/vaults/DEMO",
        );
        assert_eq!(good.subscription_id.as_deref(), Some("id-1"));
        assert!(good.subscription_label.is_none());
        assert_eq!(good.resource_group.as_deref(), Some("RG-prod"));
        assert_eq!(good.location.as_deref(), Some("eastus"));
        assert_eq!(good.tags.unwrap()["env"], "dev");
        for invalid in [
            "/subscriptions/id-1/resourceGroups/group/providers/Microsoft.KeyVault/vaults/other",
            "/subscriptions/id-1/resourceGroups/group/providers/Microsoft.KeyVault/vaults/demo/extra",
            "/subscriptions/id-1/resourceGroups/group/providers/Other/vaults/demo",
            "/subscriptions/id-1/resourceGroups/../providers/Microsoft.KeyVault/vaults/demo",
            "/subscriptions/id?1/resourceGroups/group/providers/Microsoft.KeyVault/vaults/demo",
            "/subscriptions/id-1",
        ] {
            let unknown = facts(invalid);
            assert!(unknown.subscription_id.is_none() && unknown.resource_group.is_none());
        }
    }

    #[test]
    fn account_uses_user_name_not_subscription_name_and_rejects_missing_identity() {
        let body = br#"{"tenantId":"tenant","name":"Dev","user":{"name":"tester@example.com"}}"#;
        assert_eq!(
            parse_account(body).unwrap(),
            ("tenant".into(), "tester@example.com".into())
        );
        assert!(parse_account(br#"{"tenantId":"tenant","user":{"name":""}}"#).is_err());
    }

    #[test]
    fn metadata_precedes_names_and_preserves_flags_dates_and_tags() {
        let request = Request {
            id: 42,
            vault: ("good".into(), "https://good.vault.azure.net/".into()),
        };
        let items:Vec<SecretProperties>=serde_json::from_value(json!([
            {"id":"https://good.vault.azure.net/secrets/key",
             "attributes":{"enabled":false,"exp":1800000000,"nbf":1700000000,"created":1690000000,"updated":1710000000},
             "contentType":"text/plain","tags":{"owner":"dev"}},
            {"id":"https://good.vault.azure.net/secrets/other"}
        ])).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        send_properties(&tx, &request, properties(items).unwrap()).unwrap();
        let AppEvent::Metadata(r, batch) = rx.try_recv().unwrap() else {
            panic!("missing metadata")
        };
        assert!(r == request);
        let (name, meta) = &batch[0];
        assert_eq!(name, "key");
        assert!(!meta.enabled);
        assert_eq!(meta.expires.unwrap().unix_timestamp(), 1800000000);
        assert_eq!(meta.not_before.unwrap().unix_timestamp(), 1700000000);
        assert_eq!(meta.created.unwrap().unix_timestamp(), 1690000000);
        assert_eq!(meta.updated.unwrap().unix_timestamp(), 1710000000);
        assert_eq!(meta.content_type.as_deref(), Some("text/plain"));
        assert_eq!(meta.tags["owner"], "dev");
        assert!(batch[1].1.enabled);
        assert!(
            matches!(rx.try_recv(),Ok(AppEvent::ListBatch(r,names)) if r==request && names==["key","other"])
        );
    }
}
