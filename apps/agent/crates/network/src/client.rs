//! `ApiClient` — canonical v1 HTTP client for the Veyonix control plane.

use std::sync::Arc;
use std::time::Duration;

use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, IF_NONE_MATCH},
    StatusCode,
};
use tokio::sync::RwLock;
use tracing::{debug, instrument};

use crate::{
    error::NetworkError,
    models::{
        ApiEnvelope, AuthResponse, ChallengeRequest, ChallengeResponse, EnrollRequest,
        EnrollResponse, HeartbeatRequest, PolicySyncResult, TelemetryBatchRequest,
        TelemetryBatchResponse, VerifyRequest,
    },
    retry::{with_retry, RetryConfig},
};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const PROTOCOL_VERSION_HEADER: &str = "X-Veyonix-Protocol";

#[derive(Clone)]
pub struct ApiClient {
    client: reqwest::Client,
    base_url: String,
    token: Arc<RwLock<Option<String>>>,
    retry_config: Arc<RetryConfig>,
}

impl ApiClient {
    /// Construct a new `ApiClient` with strict TLS verification enabled.
    pub fn new(base_url: &str) -> Result<ApiClient, NetworkError> {
        Self::new_with_tls(base_url, true)
    }

    /// Construct a new `ApiClient` honoring configured `tls_verify`.
    pub fn new_with_tls(base_url: &str, tls_verify: bool) -> Result<ApiClient, NetworkError> {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .danger_accept_invalid_certs(!tls_verify)
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(NetworkError::ClientBuild)?;

        Ok(ApiClient {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            token: Arc::new(RwLock::new(None)),
            retry_config: Arc::new(RetryConfig::default()),
        })
    }

    /// Store a JWT bearer token so subsequent requests include it.
    pub fn set_token(&self, token: String) {
        let token_arc = self.token.clone();
        tokio::task::block_in_place(|| {
            let rt = tokio::runtime::Handle::current();
            rt.block_on(async move {
                *token_arc.write().await = Some(token);
            });
        });
    }

    async fn auth_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(PROTOCOL_VERSION_HEADER, HeaderValue::from_static("1"));
        if let Some(tok) = self.token.read().await.as_deref() {
            if let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}")) {
                headers.insert(AUTHORIZATION, val);
            }
        }
        headers
    }

    async fn post_json_enveloped<B, R>(&self, path: &str, body: &B) -> Result<R, NetworkError>
    where
        B: serde::Serialize,
        R: serde::de::DeserializeOwned,
    {
        let url = format!("{}{}", self.base_url, path);
        let headers = self.auth_headers().await;

        debug!(url = %url, "POST");

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(NetworkError::Transport)?;

        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(NetworkError::Http {
                status: status.as_u16(),
                body: body_text,
            });
        }

        let envelope = response
            .json::<ApiEnvelope<R>>()
            .await
            .map_err(NetworkError::Deserialisation)?;
        Ok(envelope.data)
    }

    /// Enroll this device using its Ed25519 public key (`POST /api/v1/agent/enroll`).
    #[instrument(skip(self, token, ed25519_public_key), fields(hostname))]
    pub async fn enroll(
        &self,
        token: &str,
        hostname: &str,
        os: &str,
        architecture: &str,
        agent_version: &str,
        ed25519_public_key: &str,
    ) -> Result<EnrollResponse, NetworkError> {
        let body = EnrollRequest {
            enrollment_token: token,
            hostname,
            os,
            architecture,
            agent_version,
            ed25519_public_key,
        };
        let config = self.retry_config.clone();
        let client = self.clone();
        with_retry(&config, "enroll", || async {
            client.post_json_enveloped("/api/v1/agent/enroll", &body).await
        })
        .await
    }

    /// Request a single-use Ed25519 challenge (`POST /api/v1/agent/auth/challenge`).
    #[instrument(skip(self), fields(device_id))]
    pub async fn auth_challenge(
        &self,
        device_id: &str,
    ) -> Result<ChallengeResponse, NetworkError> {
        let body = ChallengeRequest { device_id };
        let config = self.retry_config.clone();
        let client = self.clone();
        with_retry(&config, "auth_challenge", || async {
            client
                .post_json_enveloped("/api/v1/agent/auth/challenge", &body)
                .await
        })
        .await
    }

    /// Submit an Ed25519-signed challenge response (`POST /api/v1/agent/auth/verify`).
    #[instrument(skip(self, signature), fields(device_id, challenge_id))]
    pub async fn auth_verify(
        &self,
        device_id: &str,
        challenge_id: &str,
        signature: &str,
    ) -> Result<AuthResponse, NetworkError> {
        let body = VerifyRequest {
            device_id,
            challenge_id,
            signature,
        };
        let config = self.retry_config.clone();
        let client = self.clone();
        with_retry(&config, "auth_verify", || async {
            client
                .post_json_enveloped("/api/v1/agent/auth/verify", &body)
                .await
        })
        .await
    }

    /// Send a heartbeat (`POST /api/v1/agent/heartbeat`).
    #[instrument(skip(self, body))]
    pub async fn heartbeat(&self, body: &HeartbeatRequest) -> Result<(), NetworkError> {
        let url = format!("{}/api/v1/agent/heartbeat", self.base_url);
        let headers = self.auth_headers().await;
        debug!(url = %url, "POST heartbeat");

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(NetworkError::Transport)?;

        let status_code = response.status();
        if !status_code.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(NetworkError::Http {
                status: status_code.as_u16(),
                body: body_text,
            });
        }
        Ok(())
    }

    /// Submit an idempotent telemetry batch (`POST /api/v1/agent/telemetry/batch`).
    #[instrument(skip(self, body))]
    pub async fn send_telemetry_batch(
        &self,
        body: &TelemetryBatchRequest,
    ) -> Result<TelemetryBatchResponse, NetworkError> {
        let config = self.retry_config.clone();
        let client = self.clone();
        with_retry(&config, "telemetry_batch", || async {
            client
                .post_json_enveloped("/api/v1/agent/telemetry/batch", body)
                .await
        })
        .await
    }

    /// Fetch the current compiled policy with ETag caching (`GET /api/v1/agent/policy`).
    #[instrument(skip(self))]
    pub async fn get_policy(&self, etag: Option<&str>) -> Result<PolicySyncResult, NetworkError> {
        let config = self.retry_config.clone();
        let client_clone = self.clone();
        let etag_owned = etag.map(str::to_string);

        with_retry(&config, "get_policy", || {
            let client_clone = client_clone.clone();
            let etag_owned = etag_owned.clone();
            async move {
                let url = format!("{}/api/v1/agent/policy", client_clone.base_url);
                let mut hdrs = client_clone.auth_headers().await;
                if let Some(ref tag) = etag_owned {
                    if let Ok(val) = HeaderValue::from_str(tag) {
                        hdrs.insert(IF_NONE_MATCH, val);
                    }
                }

                let response = client_clone
                    .client
                    .get(&url)
                    .headers(hdrs)
                    .send()
                    .await
                    .map_err(NetworkError::Transport)?;

                match response.status() {
                    StatusCode::NOT_MODIFIED => Ok(PolicySyncResult::NotModified),
                    s if s.is_success() => {
                        let new_etag = response
                            .headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let payload: serde_json::Value = response
                            .json()
                            .await
                            .map_err(NetworkError::Deserialisation)?;
                        Ok(PolicySyncResult::Updated {
                            payload,
                            etag: new_etag,
                        })
                    }
                    s => {
                        let body = response.text().await.unwrap_or_default();
                        Err(NetworkError::Http {
                            status: s.as_u16(),
                            body,
                        })
                    }
                }
            }
        })
        .await
    }
}
