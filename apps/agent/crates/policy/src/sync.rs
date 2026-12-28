use crate::{error::PolicyError, store::PolicyStore};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

const POLICY_HTTP_TIMEOUT_SECS: u64 = 30;
const POLICY_HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
const MAX_POLICY_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Raw HTTP outcome before acquiring any `PolicyStore` write lock (T0K-RUST-005).
#[derive(Debug)]
pub enum PolicyFetchResult {
    UpToDate,
    Fetched(serde_json::Value),
    Error(PolicyError),
}

/// Outcome of a single policy synchronisation attempt.
#[derive(Debug)]
pub enum PolicySyncOutcome {
    /// The server confirmed the agent is already running the latest policy.
    UpToDate,
    /// A new policy was fetched and applied successfully.
    Updated { new_hash: String },
    /// The sync attempt failed.
    Error(PolicyError),
}

/// Synchronises the agent's policy against the Veyonix cloud API.
///
/// Uses conditional GET (`If-None-Match`) with a persistent TLS-configured
/// `reqwest::Client` and bounded timeouts/body sizes (T0K-RUST-005).
pub struct PolicySyncer {
    device_id: String,
    current_hash: Option<String>,
    api_base_url: String,
    token: Arc<RwLock<Option<String>>>,
    client: reqwest::Client,
}

impl PolicySyncer {
    /// Creates a new [`PolicySyncer`] with strict TLS verification enabled.
    pub fn new(
        device_id: impl Into<String>,
        api_base_url: impl Into<String>,
        token: Arc<RwLock<Option<String>>>,
    ) -> Self {
        Self::new_with_tls(device_id, api_base_url, token, true)
    }

    /// Creates a new [`PolicySyncer`] honoring `tls_verify` with explicit timeouts.
    pub fn new_with_tls(
        device_id: impl Into<String>,
        api_base_url: impl Into<String>,
        token: Arc<RwLock<Option<String>>>,
        tls_verify: bool,
    ) -> Self {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .danger_accept_invalid_certs(!tls_verify)
            .timeout(Duration::from_secs(POLICY_HTTP_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(POLICY_HTTP_CONNECT_TIMEOUT_SECS))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            device_id: device_id.into(),
            current_hash: None,
            api_base_url: api_base_url.into().trim_end_matches('/').to_string(),
            token,
            client,
        }
    }

    /// Performs ONLY the HTTP fetch (without holding any `PolicyStore` lock — T0K-RUST-005).
    pub async fn fetch_latest(&self) -> Result<PolicyFetchResult, PolicyError> {
        let url = format!("{}/api/v1/agent/policy", self.api_base_url);

        let bearer = {
            let guard = self.token.read().await;
            guard.clone()
        };

        let bearer_value = match bearer {
            Some(t) if !t.is_empty() => t,
            _ => {
                return Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(
                    "no bearer token available".to_string(),
                )));
            }
        };

        let mut request = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", bearer_value))
            .header("X-Device-ID", &self.device_id);

        if let Some(ref hash) = self.current_hash {
            debug!(hash = %hash, "attaching If-None-Match header");
            request = request.header("If-None-Match", hash.as_str());
        }

        let response = request
            .send()
            .await
            .map_err(|e| PolicyError::SyncFailed(format!("HTTP request failed: {e}")))?;

        match response.status().as_u16() {
            304 => {
                debug!("policy is up-to-date (304 Not Modified)");
                Ok(PolicyFetchResult::UpToDate)
            }
            200 => {
                if let Some(len) = response.content_length() {
                    if len as usize > MAX_POLICY_BODY_BYTES {
                        return Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(format!(
                            "policy response exceeds maximum allowed size ({len} > {MAX_POLICY_BODY_BYTES})"
                        ))));
                    }
                }
                let bytes = response.bytes().await.map_err(|e| {
                    PolicyError::SyncFailed(format!("failed to read policy response body: {e}"))
                })?;
                if bytes.len() > MAX_POLICY_BODY_BYTES {
                    return Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(format!(
                        "policy response exceeds maximum allowed size ({} > {MAX_POLICY_BODY_BYTES})",
                        bytes.len()
                    ))));
                }
                let raw_body: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                    PolicyError::SyncFailed(format!("failed to parse policy response body: {e}"))
                })?;

                // Unwrap canonical `{ success: true, data: { version, modules } }` envelope if present
                let normalized = if let Some(data) = raw_body.get("data") {
                    if data.get("modules").is_some() {
                        serde_json::json!({
                            "version": data.get("version").cloned().unwrap_or(serde_json::json!(0)),
                            "configuration": data.get("modules").cloned().unwrap_or(serde_json::json!({}))
                        })
                    } else {
                        data.clone()
                    }
                } else {
                    raw_body
                };
                Ok(PolicyFetchResult::Fetched(normalized))
            }
            status => {
                let body = response
                    .text()
                    .await
                    .unwrap_or_else(|_| "<unreadable>".to_string());
                warn!(
                    status = status,
                    body_len = body.len(),
                    "unexpected response from policy API"
                );
                Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(format!(
                    "unexpected HTTP status {status}"
                ))))
            }
        }
    }

    /// Applies an already-fetched normalized policy JSON into `store` under a brief lock.
    pub fn apply_fetched(
        &mut self,
        normalized: serde_json::Value,
        store: &mut PolicyStore,
    ) -> Result<PolicySyncOutcome, PolicyError> {
        let (_policy, new_hash) = store.load_from_json(normalized).map_err(|e| {
            PolicyError::SyncFailed(format!("failed to load policy into store: {e}"))
        })?;

        info!(new_hash = %new_hash, "policy updated successfully");
        self.current_hash = Some(new_hash.clone());
        Ok(PolicySyncOutcome::Updated { new_hash })
    }

    /// Performs a conditional GET against `/api/v1/agent/policy` and updates `store`.
    pub async fn check_and_sync(
        &mut self,
        store: &mut PolicyStore,
    ) -> Result<PolicySyncOutcome, PolicyError> {
        match self.fetch_latest().await? {
            PolicyFetchResult::UpToDate => Ok(PolicySyncOutcome::UpToDate),
            PolicyFetchResult::Error(e) => Ok(PolicySyncOutcome::Error(e)),
            PolicyFetchResult::Fetched(normalized) => self.apply_fetched(normalized, store),
        }
    }

    /// Returns the hash of the most recently synced policy, if any.
    pub fn current_hash(&self) -> Option<&str> {
        self.current_hash.as_deref()
    }

    /// Overrides the internal hash – useful for initialising the syncer with
    /// an already-known policy hash loaded from persistent storage.
    pub fn set_current_hash(&mut self, hash: impl Into<String>) {
        self.current_hash = Some(hash.into());
    }
}
