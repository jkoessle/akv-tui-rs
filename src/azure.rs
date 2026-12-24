use std::error::Error;
use std::process::Command;

use azure_core::credentials::TokenCredential;
use azure_security_keyvault_secrets::{ResourceExt, SecretClient};
use futures::{TryStreamExt, future::join_all};
use reqwest::Client;
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task;
use tracing::debug;

use crate::model::{AppEvent, Discovery, Request, Vault};

const API_VERSION_SUBSCRIPTIONS: &str = "2020-01-01";
// The RBAC transition requires 2026-02-01 before February 27, 2027.
const API_VERSION_VAULTS: &str = "2025-05-01";

pub async fn discover(credential: &dyn TokenCredential) -> Result<Discovery, String> {
    let token = credential
        .get_token(&["https://management.azure.com/.default"], None)
        .await
        .map_err(|error| format!("Could not authenticate to Azure: {error}"))?;
    let client = Client::new();
    let mut discovery = discover_resources(
        &client,
        token.token.secret(),
        "https://management.azure.com",
    )
    .await?;
    if discovery.failed_subscriptions == 0 && discovery.vaults.is_empty() {
        debug!("No vaults from ARM; attempting az CLI fallback");
        let output = task::spawn_blocking(|| {
            Command::new("az")
                .args(["keyvault", "list", "-o", "json"])
                .output()
        })
        .await;
        if let Ok(Ok(output)) = output
            && output.status.success()
        {
            let body: Value = serde_json::from_slice(&output.stdout)
                .map_err(|_| "Azure CLI returned invalid JSON")?;
            discovery.vaults = parse_vaults(
                body.as_array()
                    .ok_or("Expected a vault list from Azure CLI")?,
            )?;
        }
    }
    Ok(discovery)
}

async fn read_page(
    client: &Client,
    token: &str,
    url: &str,
) -> Result<(Vec<Value>, Option<String>), String> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|error| format!("Azure request failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "Azure returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let mut body: Value = response
        .json()
        .await
        .map_err(|_| "Azure returned invalid JSON".to_owned())?;
    let Some(Value::Array(values)) = body.get_mut("value").map(Value::take) else {
        return Err("Azure returned a page without a value array".into());
    };
    let next = match body.get_mut("nextLink").map(Value::take) {
        None | Some(Value::Null) => None,
        Some(Value::String(link)) if !link.is_empty() => Some(link),
        _ => return Err("Azure returned an invalid nextLink".into()),
    };
    Ok((values, next))
}

fn parse_vaults(values: &[Value]) -> Result<Vec<Vault>, String> {
    values
        .iter()
        .map(|value| {
            let name = value["name"]
                .as_str()
                .filter(|name| !name.is_empty())
                .ok_or("Azure returned a vault without a name")?;
            let uri = value["properties"]["vaultUri"]
                .as_str()
                .filter(|uri| !uri.is_empty())
                .ok_or("Azure returned a vault without a URI")?;
            Ok((name.into(), uri.into()))
        })
        .collect()
}

async fn list_subscription(
    client: &Client,
    token: &str,
    mut next: Option<String>,
) -> Result<Vec<Vault>, String> {
    let mut vaults = Vec::new();
    while let Some(url) = next {
        let (values, link) = read_page(client, token, &url).await?;
        vaults.extend(parse_vaults(&values)?);
        next = link;
    }
    Ok(vaults)
}

async fn discover_resources(
    client: &Client,
    token: &str,
    base_url: &str,
) -> Result<Discovery, String> {
    let mut next = Some(format!(
        "{base_url}/subscriptions?api-version={API_VERSION_SUBSCRIPTIONS}"
    ));
    let mut subscriptions = Vec::new();
    while let Some(url) = next {
        let (values, link) = read_page(client, token, &url)
            .await
            .map_err(|error| format!("Could not list subscriptions: {error}"))?;
        for entry in values {
            let id = entry["subscriptionId"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or("Azure returned a subscription without an ID")?;
            subscriptions.push(list_subscription(client, token, Some(format!(
                "{base_url}/subscriptions/{id}/providers/Microsoft.KeyVault/vaults?api-version={API_VERSION_VAULTS}"
            ))));
        }
        next = link;
    }

    let total = subscriptions.len();
    let mut discovery = Discovery {
        vaults: Vec::new(),
        failed_subscriptions: 0,
    };
    let mut first_error = None;
    for result in join_all(subscriptions).await {
        match result {
            Ok(vaults) => discovery.vaults.extend(vaults),
            Err(error) => {
                discovery.failed_subscriptions += 1;
                first_error.get_or_insert(error);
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

pub async fn list_secrets(
    client: SecretClient,
    tx: &UnboundedSender<AppEvent>,
    request: &Request,
) -> Result<(), Box<dyn Error>> {
    let mut pager = client.list_secret_properties(None)?.into_stream();
    let mut names = Vec::new();
    const BATCH: usize = 20;
    while let Some(item) = pager.try_next().await? {
        names.push(item.resource_id()?.name);
        if names.len() == BATCH {
            let _ = tx.send(AppEvent::ListBatch(
                request.clone(),
                std::mem::take(&mut names),
            ));
        }
    }
    if !names.is_empty() {
        let _ = tx.send(AppEvent::ListBatch(request.clone(), names));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_pagination_logic() {
        let mock_server = MockServer::start().await;
        let client = Client::new();

        // 1. Mock Subscriptions (Page 1) -> Returns sub1, has nextLink
        let sub_page1 = serde_json::json!({
            "value": [{"subscriptionId": "sub1"}],
            "nextLink": format!("{}/subscriptions_page2", mock_server.uri())
        });
        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(sub_page1))
            .mount(&mock_server)
            .await;

        // 2. Mock Subscriptions (Page 2) -> Returns sub2, no nextLink
        let sub_page2 = serde_json::json!({
            "value": [{"subscriptionId": "sub2"}]
        });
        Mock::given(method("GET"))
            .and(path("/subscriptions_page2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(sub_page2))
            .mount(&mock_server)
            .await;

        // 3. Mock Vaults for sub1 (Page 1) -> Returns vault1, has nextLink
        // The URL format in code is {base}/subscriptions/{sub}/providers/...
        // We match by regex or precise path. precise path is easiest since we know the structure.
        let v_sub1_p1 = serde_json::json!({
            "value": [{"name": "vault1", "properties": {"vaultUri": "https://vault1.vault.azure.net/"}}],
            "nextLink": format!("{}/sub1_vaults_p2", mock_server.uri())
        });
        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub1/providers/Microsoft.KeyVault/vaults",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(v_sub1_p1))
            .mount(&mock_server)
            .await;

        // 4. Mock Vaults for sub1 (Page 2) -> Returns vault2
        let v_sub1_p2 = serde_json::json!({
            "value": [{"name": "vault2", "properties": {"vaultUri": "https://vault2.vault.azure.net/"}}]
        });
        Mock::given(method("GET"))
            .and(path("/sub1_vaults_p2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(v_sub1_p2))
            .mount(&mock_server)
            .await;

        // 5. Mock Vaults for sub2 -> Returns vault3, no pagination
        let v_sub2 = serde_json::json!({
            "value": [{"name": "vault3", "properties": {"vaultUri": "https://vault3.vault.azure.net/"}}]
        });
        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub2/providers/Microsoft.KeyVault/vaults",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(v_sub2))
            .mount(&mock_server)
            .await;

        // Run discovery
        let res = discover_resources(&client, "fake_token", &mock_server.uri()).await;
        assert!(res.is_ok());
        let discovery = res.unwrap();
        assert_eq!(discovery.failed_subscriptions, 0);
        let mut vaults = discovery.vaults;
        // Sort for deterministic comparison
        vaults.sort();

        let expected = vec![
            (
                "vault1".to_string(),
                "https://vault1.vault.azure.net/".to_string(),
            ),
            (
                "vault2".to_string(),
                "https://vault2.vault.azure.net/".to_string(),
            ),
            (
                "vault3".to_string(),
                "https://vault3.vault.azure.net/".to_string(),
            ),
        ];

        // Check finding all 3 (2 from sub1 pagination, 1 from sub2)
        // Note: vector comparison might need sorting.
        assert_eq!(vaults.len(), 3);
        // We can check contains since order depends on async execution
        for e in expected {
            assert!(vaults.contains(&e), "Missing {:?}", e);
        }
    }

    #[tokio::test]
    async fn discovery_distinguishes_partial_total_and_empty_results() {
        let server = MockServer::start().await;
        let client = Client::new();
        const GOOD: &str = "/subscriptions/good/providers/Microsoft.KeyVault/vaults";
        const DENIED: &str = "/subscriptions/denied/providers/Microsoft.KeyVault/vaults";
        let subscriptions = |values| {
            Mock::given(method("GET"))
                .and(path("/subscriptions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"value": values})),
                )
        };
        let good = Mock::given(method("GET"))
            .and(path(GOOD))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{"name": "good", "properties": {"vaultUri": "https://good.example"}}]
            })))
            .mount_as_scoped(&server)
            .await;
        let _denied = Mock::given(method("GET"))
            .and(path(DENIED))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(serde_json::json!({"value": []})),
            )
            .mount_as_scoped(&server)
            .await;

        let mixed = subscriptions(
            serde_json::json!([{"subscriptionId": "good"}, {"subscriptionId": "denied"}]),
        )
        .mount_as_scoped(&server)
        .await;
        let result = discover_resources(&client, "fake", &server.uri())
            .await
            .unwrap();
        assert_eq!(
            result.vaults,
            [("good".into(), "https://good.example".into())]
        );
        assert_eq!(result.failed_subscriptions, 1);
        drop(mixed);
        drop(good);

        let all_denied = subscriptions(serde_json::json!([{"subscriptionId": "denied"}]))
            .mount_as_scoped(&server)
            .await;
        let result = discover_resources(&client, "fake", &server.uri()).await;
        assert!(matches!(result, Err(error) if error.contains("HTTP 403")));
        drop(all_denied);

        let _empty = subscriptions(serde_json::json!([]))
            .mount_as_scoped(&server)
            .await;
        let result = discover_resources(&client, "fake", &server.uri())
            .await
            .unwrap();
        assert!(result.vaults.is_empty());
        assert_eq!(result.failed_subscriptions, 0);
    }
}
