use crate::azure::checked_pages;
use azure_core::{Error, error::ErrorKind, http::StatusCode};
use azure_security_keyvault_secrets::{
    ResourceExt, ResourceId, SecretClient,
    models::{SecretClientGetSecretOptions, SetSecretParameters},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::{Zeroize, Zeroizing};

use crate::editor::valid_name;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub id: String,
    pub created: String,
    pub enabled: bool,
    pub expires: String,
}

// The SDK may include the entire response body in Display, even on decode errors.
pub fn describe(error: &Error) -> String {
    match error.kind() {
        ErrorKind::HttpResponse { status, .. } => {
            let code = **status;
            let reason = match code {
                400 => "invalid request; check the name and value",
                401 => "authentication failed; sign in again",
                403 => "access denied; check permissions and vault network rules",
                404 => "vault, secret or version not found",
                409 => "conflict; refresh and check deleted secrets",
                412 => "secret changed; refresh before retrying",
                429 => "too many requests; wait before retrying",
                500..=599 => "service unavailable; try again later",
                _ => "request failed",
            };
            format!("Azure HTTP {code}: {reason}")
        }
        ErrorKind::Credential => "Azure authentication failed; check your sign-in".into(),
        ErrorKind::Connection | ErrorKind::Io => {
            "Could not reach Azure; check your connection".into()
        }
        ErrorKind::DataConversion => "Azure returned an invalid response".into(),
        _ => "Azure request failed".into(),
    }
}

fn failure(error: Error) -> String {
    describe(&error)
}

fn mutation_failure(error: Error) -> String {
    match error.kind() {
        ErrorKind::HttpResponse { status, .. }
            if (400..500).contains(&**status) && **status != 408 =>
        {
            describe(&error)
        }
        ErrorKind::Credential => describe(&error),
        _ => "Write outcome unknown. Refresh before retrying.".into(),
    }
}

// The SDK interpolates these segments directly into a URL, including on DELETE.
fn segment(value: &str) -> Result<&str, String> {
    if valid_name(value) {
        Ok(value)
    } else {
        Err("Invalid secret name or version".into())
    }
}

fn resource(client: &SecretClient, item: &impl ResourceExt) -> Result<ResourceId, String> {
    let id = item.resource_id().map_err(failure)?;
    if id.vault_url != client.endpoint().as_str().trim_end_matches('/') || !valid_name(&id.name) {
        return Err("Azure returned an unexpected secret ID".into());
    }
    Ok(id)
}

fn version_id(
    client: &SecretClient,
    name: &str,
    item: &impl ResourceExt,
) -> Result<String, String> {
    let id = resource(client, item)?;
    if id.name.eq_ignore_ascii_case(name)
        && let Some(version) = id.version.filter(|v| valid_name(v))
    {
        return Ok(version);
    }
    Err("Azure returned an invalid secret version ID".into())
}

pub async fn read(
    client: &SecretClient,
    name: &str,
    version: Option<&str>,
) -> Result<(String, String), String> {
    let options = SecretClientGetSecretOptions {
        secret_version: version.map(segment).transpose()?.map(str::to_owned),
        ..Default::default()
    };
    let mut secret = client
        .get_secret(segment(name)?, Some(options))
        .await
        .and_then(|response| response.into_model())
        .map_err(failure)?;
    let id = version_id(client, name, &secret);
    let value = secret
        .value
        .take()
        .ok_or("Azure returned no secret value")?;
    let mut value = Zeroizing::new(value);
    let id = id?;
    if version.is_some_and(|requested| !requested.eq_ignore_ascii_case(&id)) {
        return Err("Azure returned a different secret version".into());
    }
    Ok((std::mem::take(&mut *value), id))
}

fn not_found(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::HttpResponse { status: StatusCode::NotFound, error_code, .. }
            if error_code.as_deref()==Some("SecretNotFound")
    )
}

pub async fn save(
    client: &SecretClient,
    name: &str,
    value: String,
    expected: Option<&str>,
) -> Result<(), String> {
    let mut value = Zeroizing::new(value);
    // Set Secret has no atomic version condition. Recheck immediately before PUT.
    let mut params = match (expected, client.get_secret(segment(name)?, None).await) {
        (None, Ok(_)) => return Err("Secret already exists; edit it instead".into()),
        (None, Err(error)) if not_found(&error) => SetSecretParameters::default(),
        (_, Err(error)) => return Err(describe(&error)),
        (Some(expected), Ok(response)) => {
            let mut current = response.into_model().map_err(failure)?;
            current.value.zeroize();
            if !version_id(client, name, &current)?.eq_ignore_ascii_case(expected) {
                return Err("Secret changed; refresh before saving".into());
            }
            // The SDK excludes read-only attributes (creation date, recovery policy, etc.).
            SetSecretParameters {
                content_type: current.content_type,
                secret_attributes: current.attributes,
                tags: current.tags,
                value: None,
            }
        }
    };
    params.value = Some(std::mem::take(&mut *value));
    let response = client
        .set_secret(name, params.try_into().map_err(failure)?, None)
        .await
        .map_err(mutation_failure)?;
    const UNVERIFIED: &str = "Could not verify the new version; refresh before retrying";
    let mut saved = response.into_model().map_err(|_| UNVERIFIED)?;
    saved.value.zeroize();
    let id = version_id(client, name, &saved).map_err(|_| UNVERIFIED)?;
    if expected.is_some_and(|previous| previous.eq_ignore_ascii_case(&id)) {
        return Err(UNVERIFIED.into());
    }
    Ok(())
}

pub async fn restore(
    client: &SecretClient,
    name: &str,
    version: &str,
    expected: &str,
) -> Result<(), String> {
    let (value, _) = read(client, name, Some(version)).await?;
    save(client, name, value, Some(expected)).await
}

pub async fn delete(client: &SecretClient, name: &str) -> Result<(), String> {
    client
        .delete_secret(segment(name)?, None)
        .await
        .map_err(mutation_failure)?;
    Ok(())
}

pub async fn recover(client: &SecretClient, name: &str) -> Result<(), String> {
    client
        .recover_deleted_secret(segment(name)?, None)
        .await
        .map_err(mutation_failure)?;
    Ok(())
}

fn timestamp(value: Option<OffsetDateTime>) -> String {
    value
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

pub async fn versions(client: &SecretClient, name: &str) -> Result<Vec<Version>, String> {
    let pager = client
        .list_secret_properties_versions(segment(name)?, None)
        .map_err(failure)?;
    let mut items = Vec::new();
    checked_pages(
        client,
        pager.into_pages(),
        |page| (page.next_link, page.value),
        |batch| {
            for item in batch {
                let id = version_id(client, name, &item)?;
                let attributes = item.attributes.unwrap_or_default();
                items.push(Version {
                    id,
                    created: timestamp(attributes.created),
                    enabled: attributes.enabled.unwrap_or(true),
                    expires: timestamp(attributes.expires),
                });
            }
            Ok(())
        },
    )
    .await?;
    // Azure timestamps have UTC second precision; preserve service order for ties.
    items.sort_by(|a, b| b.created.cmp(&a.created));
    Ok(items)
}

pub async fn deleted(client: &SecretClient) -> Result<Vec<String>, String> {
    let pager = client
        .list_deleted_secret_properties(None)
        .map_err(failure)?;
    let mut names = Vec::new();
    checked_pages(
        client,
        pager.into_pages(),
        |page| (page.next_link, page.value),
        |batch| {
            for item in batch {
                names.push(resource(client, &item)?.name);
            }
            Ok(())
        },
    )
    .await?;
    Ok(names)
}

#[cfg(test)]
pub(crate) mod fixture {
    use std::sync::Arc;

    use azure_core::{
        credentials::{AccessToken, TokenCredential, TokenRequestOptions},
        http::{
            AsyncRawResponse, ClientOptions, HttpClient, Request, RetryOptions, Transport, Url,
            new_http_client,
        },
    };
    use azure_security_keyvault_secrets::{SecretClient, SecretClientOptions};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub const VAULT: &str = "https://fixture.vault.azure.net";

    #[derive(Debug)]
    pub struct FixtureCredential;

    #[async_trait::async_trait]
    impl TokenCredential for FixtureCredential {
        async fn get_token(
            &self,
            _: &[&str],
            _: Option<TokenRequestOptions<'_>>,
        ) -> azure_core::Result<AccessToken> {
            Ok(AccessToken::new(
                "fixture-token",
                time::OffsetDateTime::now_utc() + time::Duration::hours(1),
            ))
        }
    }

    // Rewrite only at the transport boundary: the SDK requires HTTPS for bearer auth.
    #[derive(Debug)]
    struct Loopback {
        server: Url,
        http: Arc<dyn HttpClient>,
    }

    #[async_trait::async_trait]
    impl HttpClient for Loopback {
        async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
            let mut local = request.clone();
            *local.url_mut() = self.server.join(&request.path_and_query())?;
            self.http.execute_request(&local).await
        }
    }

    pub fn options(uri: &str) -> SecretClientOptions {
        let server = Url::parse(uri).unwrap();
        assert_eq!(server.host_str(), Some("127.0.0.1"));
        SecretClientOptions {
            client_options: ClientOptions {
                transport: Some(Transport::new(Arc::new(Loopback {
                    server,
                    http: new_http_client(None),
                }))),
                retry: RetryOptions::none(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn client(server: &MockServer) -> SecretClient {
        SecretClient::new(
            VAULT,
            Arc::new(FixtureCredential),
            Some(options(&server.uri())),
        )
        .unwrap()
    }

    // The SDK withholds write bodies until it receives a Key Vault challenge.
    pub async fn challenge(server: &MockServer) {
        Mock::given(|r: &wiremock::Request| !r.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(401).insert_header(
                "www-authenticate",
                r#"Bearer resource="https://vault.azure.net""#,
            ))
            .with_priority(1)
            .mount(server)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        fixture::{VAULT, challenge, client},
        *,
    };
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path},
    };

    const LATEST: &str = "/secrets/key/";

    fn get(route: &str, status: u16, body: Value) -> Mock {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
    }

    fn put(body: Value, id: &str) -> Mock {
        Mock::given(method("PUT"))
            .and(path("/secrets/key"))
            .and(body_json(body))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": id})))
            .expect(1)
    }

    #[tokio::test]
    async fn create_requires_not_found_and_sends_only_the_new_value() {
        let server = MockServer::start().await;
        challenge(&server).await;
        let client = client(&server);
        get(LATEST, 404, json!({"error":{"code":"SecretNotFound"}}))
            .expect(1)
            .mount(&server)
            .await;
        put(json!({"value":"new"}), &format!("{VAULT}/secrets/key/v1"))
            .mount(&server)
            .await;
        save(&client, "key", "new".into(), None).await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_stale_missing_and_denied_preflights_never_write() {
        let server = MockServer::start().await;
        let client = client(&server);
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let current = json!({"id":format!("{VAULT}/secrets/key/v2"),"value":"private"});
        for (status, body, expected, reason) in [
            (200, current.clone(), None, "already exists"),
            (200, current, Some("v1"), "changed"),
            (404, json!({}), Some("v1"), "404"),
            (404, json!({}), None, "404"),
            (404, json!({"error":{"code":"VaultNotFound"}}), None, "404"),
            (403, json!({"error":{"message":"private"}}), None, "403"),
            (429, json!({"error":{"code":"private"}}), None, "429"),
            (401, json!({"error":{"message":"private"}}), None, "401"),
        ] {
            let _guard = get(LATEST, status, body)
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            let error = save(&client, "key", "private".into(), expected)
                .await
                .unwrap_err();
            assert!(
                error.contains(reason) && !error.contains("private"),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn ambiguous_write_failure_warns_to_refresh_without_replaying() {
        let server = MockServer::start().await;
        challenge(&server).await;
        get(LATEST, 404, json!({"error":{"code":"SecretNotFound"}}))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(503).set_body_string("private"))
            .expect(1)
            .mount(&server)
            .await;
        let error = save(&client(&server), "key", "private".into(), None)
            .await
            .unwrap_err();
        assert!(
            error.contains("outcome unknown")
                && error.contains("Refresh")
                && !error.contains("private")
        );
    }

    #[tokio::test]
    async fn rotating_preserves_writable_metadata_but_not_server_attributes() {
        let server = MockServer::start().await;
        challenge(&server).await;
        get(LATEST, 200, json!({
            "id":format!("{VAULT}/secrets/key/v2"), "value":"old", "contentType":"text/plain", "tags":{"owner":"qa"},
            "attributes":{"enabled":true,"nbf":100,"exp":200,"created":10,"updated":11,"recoverableDays":90}
        })).mount(&server).await;
        put(
            json!({"value":"new\n", "contentType":"text/plain", "tags":{"owner":"qa"},
            "attributes":{"enabled":true,"nbf":100,"exp":200}}),
            &format!("{VAULT}/secrets/key/v3"),
        )
        .mount(&server)
        .await;
        save(&client(&server), "key", "new\n".into(), Some("v2"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn write_success_requires_a_new_version_for_the_requested_secret() {
        let server = MockServer::start().await;
        challenge(&server).await;
        let client = client(&server);
        get(
            LATEST,
            200,
            json!({"id":format!("{VAULT}/secrets/key/v2"),"value":"old"}),
        )
        .mount(&server)
        .await;
        for id in ["key/v2", "other/v3", "key"] {
            let _guard = put(json!({"value":"new"}), &format!("{VAULT}/secrets/{id}"))
                .mount_as_scoped(&server)
                .await;
            let error = save(&client, "key", "new".into(), Some("v2"))
                .await
                .unwrap_err();
            assert!(error.contains("verify"));
        }
    }

    #[tokio::test]
    async fn reads_reject_missing_or_mismatched_ids_and_missing_values() {
        let server = MockServer::start().await;
        let client = client(&server);
        for body in [
            json!({"value":"private"}),
            json!({"value":"private", "id":format!("{VAULT}/secrets/key/v2")}),
            json!({"value":"private", "id":"https://other.vault.azure.net/secrets/key/v1"}),
            json!({"id":format!("{VAULT}/secrets/key/v1")}),
        ] {
            let _guard = get("/secrets/key/v1", 200, body)
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            assert!(
                !read(&client, "key", Some("v1"))
                    .await
                    .unwrap_err()
                    .contains("private")
            );
        }
    }

    #[tokio::test]
    async fn restore_uses_historical_value_and_current_metadata_unless_latest_changed() {
        let server = MockServer::start().await;
        challenge(&server).await;
        let client = client(&server);
        get(
            "/secrets/key/v1",
            200,
            json!({"id":format!("{VAULT}/secrets/key/v1"),"value":"old","tags":{"team":"old"}}),
        )
        .mount(&server)
        .await;
        get(LATEST,200,json!({"id":format!("{VAULT}/secrets/key/v3"),"value":"current","tags":{"team":"current"}})).mount(&server).await;
        put(
            json!({"value":"old","tags":{"team":"current"}}),
            &format!("{VAULT}/secrets/key/v4"),
        )
        .mount(&server)
        .await;
        assert!(
            restore(&client, "key", "v1", "v2")
                .await
                .unwrap_err()
                .contains("changed")
        );
        restore(&client, "key", "v1", "v3").await.unwrap();
    }

    #[tokio::test]
    async fn invalid_history_and_deleted_continuations_stop_before_the_next_request() {
        let server = MockServer::start().await;
        for route in ["/secrets/key/versions", "/deletedsecrets"] {
            get(
                route,
                200,
                json!({"value":[],"nextLink":"https://other.vault.azure.net/more"}),
            )
            .mount(&server)
            .await;
        }
        let client = client(&server);
        assert!(
            versions(&client, "key")
                .await
                .unwrap_err()
                .contains("untrusted")
        );
        assert!(deleted(&client).await.unwrap_err().contains("untrusted"));
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn versions_returns_newest_first_across_pages_without_fetching_values() {
        let server = MockServer::start().await;
        get("/secrets/key/versions",200,json!({"value":[{"id":format!("{VAULT}/secrets/key/v1"),"attributes":{"created":1,"enabled":false}}],"nextLink":format!("{VAULT}/more")})).mount(&server).await;
        get("/more",200,json!({"value":[{"id":format!("{VAULT}/secrets/key/v2"),"attributes":{"created":86400,"exp":172800}}]})).mount(&server).await;
        let rows = versions(&client(&server), "key").await.unwrap();
        assert_eq!(
            rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["v2", "v1"]
        );
        assert!(rows[0].enabled && !rows[1].enabled);
        assert!(
            rows[0].created.starts_with("1970-01-02") && rows[0].expires.starts_with("1970-01-03")
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn reject_path_traversal_before_the_sdk_builds_a_request() {
        let server = MockServer::start().await;
        let client = client(&server);
        assert!(delete(&client, "../deletedsecrets/key").await.is_err());
        assert!(read(&client, "key", Some("../../other/v1")).await.is_err());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn soft_deleted_secrets_can_be_listed_and_recovered_without_purge() {
        let server = MockServer::start().await;
        let client = client(&server);
        Mock::given(method("DELETE"))
            .and(path("/secrets/key"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        get("/deletedsecrets",200,json!({"value":[{"id":format!("{VAULT}/secrets/key"),"recoveryId":format!("{VAULT}/deletedsecrets/key")}], "nextLink":format!("{VAULT}/more")})).mount(&server).await;
        get(
            "/more",
            200,
            json!({"value":[{"id":format!("{VAULT}/secrets/other")}]}),
        )
        .mount(&server)
        .await;
        Mock::given(method("POST"))
            .and(path("/deletedsecrets/key/recover"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        delete(&client, "key").await.unwrap();
        assert_eq!(deleted(&client).await.unwrap(), ["key", "other"]);
        recover(&client, "key").await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 4);
    }
}
