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
        ApiEnvelope, AuthResponse, ChallengeRequest, ChallengeResponse, CommandAckRequest,
        CommandResultRequest, CommandStatusResponse, EnrollRequest, EnrollResponse,
        HeartbeatRequest, HeartbeatResponse, PendingCommandsResponse, PolicySyncResult,
        TelemetryBatchRequest, TelemetryBatchResponse, UpdateCheckResponse, VerifyRequest,
    },
    retry::{with_retry, RetryConfig},
};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const PROTOCOL_VERSION_HEADER: &str = "X-Veyonix-Protocol";
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const ALLOWED_UPDATE_CHANNELS: &[&str] = &["stable", "beta", "canary"];

/// Strictly validate path identifiers (e.g. `command_id`) before URL interpolation
/// to prevent path traversal or query smuggling (T0K-RUST-007).
pub fn validate_path_segment_id(id: &str) -> Result<(), NetworkError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(NetworkError::Http {
            status: 400,
            body: format!("invalid identifier segment '{id}'"),
        });
    }
    Ok(())
}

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

    /// Store a JWT bearer token asynchronously (safe on any Tokio runtime flavor).
    pub async fn set_token_async(&self, token: String) {
        *self.token.write().await = Some(token);
    }

    /// Expose the shared bearer token handle so PolicySyncer and WebSocket share refreshed JWTs.
    pub fn token_handle(&self) -> Arc<RwLock<Option<String>>> {
        self.token.clone()
    }

    /// Store a JWT bearer token synchronously (retained for legacy callers).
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

        if let Some(len) = response.content_length() {
            if len as usize > MAX_HTTP_RESPONSE_BYTES {
                return Err(NetworkError::Http {
                    status: 502,
                    body: format!("response body exceeds cap ({len} bytes)"),
                });
            }
        }
        let bytes = response.bytes().await.map_err(NetworkError::Transport)?;
        if bytes.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(NetworkError::Http {
                status: 502,
                body: format!("response body exceeds cap ({} bytes)", bytes.len()),
            });
        }
        let envelope: ApiEnvelope<R> =
            serde_json::from_slice(&bytes).map_err(|e| NetworkError::Http {
                status: 502,
                body: format!("malformed JSON response envelope: {e}"),
            })?;
        if !envelope.success {
            return Err(NetworkError::Http {
                status: 502,
                body: "control plane returned success=false on HTTP 2xx".to_string(),
            });
        }
        Ok(envelope.data)
    }

    async fn get_json_enveloped<R>(&self, path: &str) -> Result<R, NetworkError>
    where
        R: serde::de::DeserializeOwned,
    {
        self.get_json_enveloped_with_query(path, &[]).await
    }

    async fn get_json_enveloped_with_query<R>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<R, NetworkError>
    where
        R: serde::de::DeserializeOwned,
    {
        let url = format!("{}{}", self.base_url, path);
        let headers = self.auth_headers().await;

        debug!(url = %url, "GET");

        let mut req = self.client.get(&url).headers(headers);
        if !query.is_empty() {
            req = req.query(query);
        }

        let response = req.send().await.map_err(NetworkError::Transport)?;

        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            return Err(NetworkError::Http {
                status: status.as_u16(),
                body: body_text,
            });
        }

        if let Some(len) = response.content_length() {
            if len as usize > MAX_HTTP_RESPONSE_BYTES {
                return Err(NetworkError::Http {
                    status: 502,
                    body: format!("response body exceeds cap ({len} bytes)"),
                });
            }
        }
        let bytes = response.bytes().await.map_err(NetworkError::Transport)?;
        if bytes.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(NetworkError::Http {
                status: 502,
                body: format!("response body exceeds cap ({} bytes)", bytes.len()),
            });
        }
        let envelope: ApiEnvelope<R> =
            serde_json::from_slice(&bytes).map_err(|e| NetworkError::Http {
                status: 502,
                body: format!("malformed JSON response envelope: {e}"),
            })?;
        if !envelope.success {
            return Err(NetworkError::Http {
                status: 502,
                body: "control plane returned success=false on HTTP 2xx".to_string(),
            });
        }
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
            client
                .post_json_enveloped("/api/v1/agent/enroll", &body)
                .await
        })
        .await
    }

    /// Request a single-use Ed25519 challenge (`POST /api/v1/agent/auth/challenge`).
    #[instrument(skip(self), fields(device_id))]
    pub async fn auth_challenge(&self, device_id: &str) -> Result<ChallengeResponse, NetworkError> {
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

    /// Send a heartbeat (`POST /api/v1/agent/heartbeat`) and return server posture signals.
    #[instrument(skip(self, body))]
    pub async fn heartbeat(
        &self,
        body: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, NetworkError> {
        self.post_json_enveloped("/api/v1/agent/heartbeat", body)
            .await
    }

    /// Poll pending durable C2 commands (`GET /api/v1/agent/commands/pending`).
    #[instrument(skip(self))]
    pub async fn get_pending_commands(
        &self,
        limit: usize,
    ) -> Result<PendingCommandsResponse, NetworkError> {
        let clamped = limit.clamp(1, 100);
        self.get_json_enveloped(&format!("/api/v1/agent/commands/pending?limit={clamped}"))
            .await
    }

    /// Acknowledge receipt of a command (`POST /api/v1/agent/commands/:commandId/ack`).
    #[instrument(skip(self), fields(command_id))]
    pub async fn ack_command(
        &self,
        command_id: &str,
    ) -> Result<CommandStatusResponse, NetworkError> {
        validate_path_segment_id(command_id)?;
        let body = CommandAckRequest { received_at: None };
        self.post_json_enveloped(&format!("/api/v1/agent/commands/{command_id}/ack"), &body)
            .await
    }

    /// Report durable command completion (`POST /api/v1/agent/commands/:commandId/result`).
    #[instrument(skip(self, result_payload), fields(command_id, status))]
    pub async fn report_command_result(
        &self,
        command_id: &str,
        status: &str,
        result_payload: Option<serde_json::Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<CommandStatusResponse, NetworkError> {
        validate_path_segment_id(command_id)?;
        let body = CommandResultRequest {
            status: status.to_string(),
            result_payload,
            error_code: error_code.map(str::to_string),
            error_message: error_message.map(str::to_string),
        };
        self.post_json_enveloped(
            &format!("/api/v1/agent/commands/{command_id}/result"),
            &body,
        )
        .await
    }

    /// Check for signed agent updates (`GET /api/v1/agent/updates/check`).
    #[instrument(skip(self))]
    pub async fn check_updates(
        &self,
        channel: &str,
        os: &str,
        arch: &str,
        current_version: &str,
    ) -> Result<UpdateCheckResponse, NetworkError> {
        if !ALLOWED_UPDATE_CHANNELS.contains(&channel) {
            return Err(NetworkError::Http {
                status: 400,
                body: format!("unsupported update channel '{channel}'"),
            });
        }
        self.get_json_enveloped_with_query(
            "/api/v1/agent/updates/check",
            &[
                ("channel", channel),
                ("os", os),
                ("arch", arch),
                ("currentVersion", current_version),
            ],
        )
        .await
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_command_id_segments_against_path_traversal_and_query_injection() {
        assert!(validate_path_segment_id("0195f2c0-0000-7000-8000-000000000001").is_ok());
        assert!(validate_path_segment_id("cmd_123-abc").is_ok());
        for bad in [
            "",
            "../admin/revoke",
            "cmd/../../etc",
            "cmd?foo=bar",
            "cmd#frag",
            "cmd with space",
            "cmd\\win",
        ] {
            assert!(
                validate_path_segment_id(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn rejects_malicious_command_id_and_channel_before_network_io() {
        let client = ApiClient::new("https://127.0.0.1:1").unwrap();
        assert!(client.ack_command("../evil").await.is_err());
        assert!(client
            .report_command_result("cmd?inject=1", "SUCCEEDED", None, None, None)
            .await
            .is_err());
        assert!(client
            .check_updates("stable&evil=1", "windows", "x86_64", "0.1.0")
            .await
            .is_err());
    }
}
