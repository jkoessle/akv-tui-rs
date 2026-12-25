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
use crate::model::{AppEvent, Discovery, Request, Vault};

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

#[derive(Deserialize)]
struct VaultResource {
    name: String,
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
    fn into_vault(self, from_cli: bool) -> Result<Vault, String> {
        if !valid_vault_name(&self.name) {
            return Err("Azure returned an invalid vault name.".into());
        }
        let expected = format!("https://{}.vault.azure.net/", self.name);
        if let Some(properties) = self.properties {
            let uri = properties.uri.strip_suffix('/').unwrap_or(&properties.uri);
            if !uri.eq_ignore_ascii_case(expected.trim_end_matches('/')) {
                return Err("Azure returned an untrusted Key Vault URI.".into());
            }
        } else if !from_cli
            || !self
                .kind
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Microsoft.KeyVault/vaults"))
        {
            // Only `az keyvault list` returns generic ARM resources with no properties.
            return Err("Azure returned a vault without a URI.".into());
        }
        Ok((self.name, expected))
    }
}

fn cli_vaults(body: &[u8]) -> Result<Vec<Vault>, String> {
    let resources: Vec<VaultResource> =
        serde_json::from_slice(body).map_err(|_| "Azure CLI returned an invalid vault list.")?;
    resources
        .into_iter()
        .map(|resource| resource.into_vault(true))
        .collect()
}

pub async fn discover(
    credential: &dyn TokenCredential,
    limit: usize,
    mut progress: impl FnMut(Vec<Vault>, String),
) -> Result<Discovery, String> {
    let token = timeout(
        REQUEST_TIMEOUT,
        credential.get_token(&["https://management.azure.com/.default"], None),
    )
    .await
    .map_err(|_| format!("Azure authentication timed out. {LOGIN}"))?
    .map_err(|error| format!("Azure authentication failed. {LOGIN} {}", describe(&error)))?;
    let arm = Arm::new(token.token.secret(), ARM)?;
    let mut discovery = arm.discover(limit, &mut progress).await?;
    if discovery.failed_subscriptions == 0 && discovery.vaults.is_empty() {
        let body = az(&["keyvault", "list", "--resource-type", "vault"]).await?;
        discovery.vaults = cli_vaults(&body)?;
        discovery.vaults.sort_unstable();
        discovery.vaults.dedup();
        if !discovery.vaults.is_empty() {
            progress(
                discovery.vaults.clone(),
                "Azure CLI default subscription".into(),
            );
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
        subscription: Subscription,
    ) -> Result<(Vec<Vault>, String), String> {
        let id = subscription.id;
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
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
                vaults.push(resource.into_vault(false)?);
            }
            next = self.next_page(page.next, &mut seen)?;
        }
        let label = subscription
            .display_name
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .unwrap_or(id);
        Ok((vaults, label))
    }

    async fn discover(
        &self,
        limit: usize,
        mut progress: impl FnMut(Vec<Vault>, String),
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
                    Ok((vaults, label)) => {
                        discovery.vaults.extend_from_slice(&vaults);
                        progress(vaults, label);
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
    async fn discovery_streams_each_subscription_with_its_label_and_follows_both_pagers() {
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
            json!({"value":[{"subscriptionId":"another"}]}),
        )
        .mount(&server)
        .await;
        page(GOOD, json!({
            "value":[{"name":"bravo","properties":{"vaultUri":"https://bravo.vault.azure.net/"}}],
            "nextLink":format!("{}/more-vaults",server.uri())
        })).mount(&server).await;
        page("/more-vaults",json!({
            "value":[{"name":"charlie","properties":{"vaultUri":"https://charlie.vault.azure.net/"}}]
        })).mount(&server).await;
        page("/subscriptions/another/providers/Microsoft.KeyVault/vaults",json!({
            "value":[{"name":"alpha","properties":{"vaultUri":"https://alpha.vault.azure.net/"}}]
        })).mount(&server).await;

        let mut batches = BTreeMap::new();
        let result = arm(&server)
            .discover(2, |vaults, label| {
                assert!(batches.insert(label, vaults).is_none());
            })
            .await
            .unwrap();
        let alpha: Vault = ("alpha".into(), "https://alpha.vault.azure.net/".into());
        let bravo: Vault = ("bravo".into(), "https://bravo.vault.azure.net/".into());
        let charlie: Vault = ("charlie".into(), "https://charlie.vault.azure.net/".into());
        assert_eq!(
            result.vaults,
            [alpha.clone(), bravo.clone(), charlie.clone()]
        );
        assert_eq!(batches["Engineering"], [bravo, charlie]);
        assert_eq!(batches["another"], [alpha]);
        assert_eq!(result.failed_subscriptions, 0);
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
        let result = arm.discover(2, |_, _| {}).await.unwrap();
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
        let result = arm.discover(2, |_, _| {}).await;
        assert!(
            matches!(result,Err(error) if error.contains("HTTP 403") && error.contains("Reader") && !error.contains("private-diagnostic"))
        );
        drop(all_denied);

        page("/subscriptions", json!({"value":[]}))
            .mount(&server)
            .await;
        let result = arm.discover(2, |_, _| {}).await.unwrap();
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
            arm.discover(1, |batch, label| {
                tx.send((batch, label)).unwrap();
            })
            .await
        });
        timeout(Duration::from_secs(3), pending.recv())
            .await
            .unwrap()
            .unwrap();
        task.abort();
        assert!(matches!(task.await,Err(error) if error.is_cancelled()));
        assert_eq!(
            rx.try_recv().unwrap(),
            (
                vec![("good".into(), "https://good.vault.azure.net/".into())],
                "good".into()
            )
        );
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
            matches!(arm(&server).discover(1,|_,_|{}).await,Err(e) if !e.contains("private-token"))
        );
        drop(link);
        Mock::given(path("/subscriptions"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", target.as_str()))
            .mount(&server)
            .await;
        assert!(arm(&server).discover(1, |_, _| {}).await.is_err());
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
            assert!(resource.into_vault(false).is_err());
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
        assert_eq!(
            cli_vaults(resources).unwrap(),
            [("demo".into(), "https://demo.vault.azure.net/".into())]
        );
        assert!(
            cli_vaults(br#"[{"name":"demo","properties":{"vaultUri":"https://example.org/"}}]"#)
                .is_err()
        );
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
