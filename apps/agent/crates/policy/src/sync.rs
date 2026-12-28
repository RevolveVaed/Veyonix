use crate::{
    envelope::{
        reject_duplicate_json_keys, verify_signed_policy_envelope_json, PolicyAudience,
        PolicyReplayState, PolicySecurityEvent, PolicyTrustStore, SignedPolicyEnvelope,
        VerificationMode,
    },
    error::PolicyError,
    store::PolicyStore,
};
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
    /// Exact raw JSON string of the `SignedPolicyEnvelope` extracted from the response.
    Fetched {
        raw_envelope_json: String,
    },
    Error(PolicyError),
}

/// Outcome of a single authenticated policy synchronisation attempt.
#[derive(Debug)]
pub enum PolicySyncOutcome {
    /// The server or replay floor confirmed the agent is already running the latest policy.
    UpToDate,
    /// A newly verified signed policy (or authorized rollback) was applied successfully.
    Updated {
        new_hash: String,
        policy_version: u64,
        sequence: u64,
        key_id: String,
        raw_envelope_json: String,
        replay_state: PolicyReplayState,
        is_authorized_rollback: bool,
    },
    /// The sync or verification attempt failed (last-known-good policy preserved).
    Error(PolicyError),
}

/// Synchronises and cryptographically verifies the agent's policy against the Veyonix API.
///
/// Enforces `VEYONIX-POLICY-ENVELOPE-V1` end-to-end:
/// - Rejects unsigned responses fail-closed.
/// - Verifies signature, pinned trust store, revocation, domain, audience, payload hash,
///   replay floor, and authorized rollback semantics BEFORE touching `PolicyStore`.
/// - Never mutates `current_hash`, `replay_state`, or `PolicyStore` on verification failure.
pub struct PolicySyncer {
    device_id: String,
    organization_id: String,
    trust_store: PolicyTrustStore,
    replay_state: Option<PolicyReplayState>,
    current_hash: Option<String>,
    api_base_url: String,
    token: Arc<RwLock<Option<String>>>,
    client: reqwest::Client,
}

impl PolicySyncer {
    /// Creates a new [`PolicySyncer`] with strict TLS verification enabled.
    pub fn new(
        device_id: impl Into<String>,
        organization_id: impl Into<String>,
        api_base_url: impl Into<String>,
        token: Arc<RwLock<Option<String>>>,
        trust_store: PolicyTrustStore,
    ) -> Self {
        Self::new_with_tls(
            device_id,
            organization_id,
            api_base_url,
            token,
            true,
            trust_store,
        )
    }

    /// Creates a new [`PolicySyncer`] honoring `tls_verify` with explicit timeouts.
    pub fn new_with_tls(
        device_id: impl Into<String>,
        organization_id: impl Into<String>,
        api_base_url: impl Into<String>,
        token: Arc<RwLock<Option<String>>>,
        tls_verify: bool,
        trust_store: PolicyTrustStore,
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
            organization_id: organization_id.into(),
            trust_store,
            replay_state: None,
            current_hash: None,
            api_base_url: api_base_url.into().trim_end_matches('/').to_string(),
            token,
            client,
        }
    }

    /// Performs ONLY the HTTP fetch (without holding any `PolicyStore` lock — T0K-RUST-005).
    /// Requires a signed `data.envelope` object; unsigned responses are rejected fail-closed.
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
                let raw_text = std::str::from_utf8(&bytes).map_err(|e| {
                    PolicyError::InvalidEnvelope(format!("policy response is not valid UTF-8: {e}"))
                })?;

                // Scan raw wire JSON for duplicate keys BEFORE serde parsing
                reject_duplicate_json_keys(raw_text)?;

                let raw_body: serde_json::Value = serde_json::from_str(raw_text).map_err(|e| {
                    PolicyError::InvalidEnvelope(format!(
                        "failed to parse policy response body: {e}"
                    ))
                })?;

                // Require explicit signed envelope (`data.envelope`) — NEVER fall back to unsigned `modules`
                let envelope_val = raw_body
                    .get("data")
                    .and_then(|d| d.get("envelope"))
                    .ok_or_else(|| {
                        PolicyError::InvalidEnvelope(
                            "missing required signed policy envelope ('data.envelope'); unsigned policy delivery rejected"
                                .to_string(),
                        )
                    })?;

                // Validate exact envelope shape (deny_unknown_fields) while preserving exact payload string
                let envelope: SignedPolicyEnvelope = serde_json::from_value(envelope_val.clone())
                    .map_err(|e| {
                    PolicyError::InvalidEnvelope(format!(
                        "invalid signed policy envelope shape: {e}"
                    ))
                })?;
                let raw_envelope_json = serde_json::to_string(&envelope)?;

                Ok(PolicyFetchResult::Fetched { raw_envelope_json })
            }
            503 => {
                warn!("policy signing service reported HTTP 503 Unavailable — preserving last-known-good policy");
                Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(
                    "policy signing service unavailable (HTTP 503)".to_string(),
                )))
            }
            status => {
                let body_len = response.text().await.map(|b| b.len()).unwrap_or(0);
                warn!(
                    status = status,
                    body_len = body_len,
                    "unexpected response from policy API"
                );
                Ok(PolicyFetchResult::Error(PolicyError::SyncFailed(format!(
                    "unexpected HTTP status {status}"
                ))))
            }
        }
    }

    /// Cryptographically verifies a fetched signed envelope and applies it to `store` ONLY
    /// if all 9 verification gates pass. Failed verification NEVER mutates `store`,
    /// `self.current_hash`, or `self.replay_state`.
    pub fn apply_fetched(
        &mut self,
        raw_envelope_json: String,
        store: &mut PolicyStore,
    ) -> Result<PolicySyncOutcome, PolicyError> {
        let audience = PolicyAudience {
            expected_organization_id: &self.organization_id,
            expected_device_id: &self.device_id,
        };

        let verified = match verify_signed_policy_envelope_json(
            &raw_envelope_json,
            &self.trust_store,
            &audience,
            self.replay_state.as_ref(),
            VerificationMode::LiveSync,
        ) {
            Ok(v) => v,
            Err(err) => {
                let sec_event = PolicySecurityEvent::from_error(
                    "live_sync",
                    &err,
                    self.current_hash.as_deref(),
                );
                warn!(
                    event_code = %sec_event.event_code,
                    phase = %sec_event.phase,
                    preserved_policy_hash = ?sec_event.preserved_policy_hash,
                    detail = %sec_event.detail,
                    "Rejected policy envelope — preserving last-known-good policy"
                );
                return Err(err);
            }
        };

        if verified.is_idempotent_redelivery {
            debug!(
                sequence = verified.payload.sequence,
                policy_hash = %verified.payload.policy_hash,
                "signed policy envelope already active (idempotent redelivery)"
            );
            return Ok(PolicySyncOutcome::UpToDate);
        }

        let (_policy, new_hash) =
            store.load_verified_envelope(&verified, raw_envelope_json.clone())?;
        let next_state = verified.next_replay_state();

        info!(
            new_hash = %new_hash,
            policy_version = verified.payload.policy_version,
            sequence = verified.payload.sequence,
            key_id = %verified.key_id,
            authorized_rollback = verified.is_authorized_rollback,
            "verified signed policy applied successfully"
        );

        self.current_hash = Some(new_hash.clone());
        self.replay_state = Some(next_state.clone());

        Ok(PolicySyncOutcome::Updated {
            new_hash,
            policy_version: verified.payload.policy_version,
            sequence: verified.payload.sequence,
            key_id: verified.key_id,
            raw_envelope_json,
            replay_state: next_state,
            is_authorized_rollback: verified.is_authorized_rollback,
        })
    }

    /// Performs a conditional GET against `/api/v1/agent/policy`, verifies the signed
    /// envelope, and updates `store` ONLY on full cryptographic verification.
    pub async fn check_and_sync(
        &mut self,
        store: &mut PolicyStore,
    ) -> Result<PolicySyncOutcome, PolicyError> {
        match self.fetch_latest().await? {
            PolicyFetchResult::UpToDate => Ok(PolicySyncOutcome::UpToDate),
            PolicyFetchResult::Error(e) => Ok(PolicySyncOutcome::Error(e)),
            PolicyFetchResult::Fetched { raw_envelope_json } => {
                match self.apply_fetched(raw_envelope_json, store) {
                    Ok(outcome) => Ok(outcome),
                    Err(e) => Ok(PolicySyncOutcome::Error(e)),
                }
            }
        }
    }

    /// Returns the hash of the most recently verified policy, if any.
    pub fn current_hash(&self) -> Option<&str> {
        self.current_hash.as_deref()
    }

    /// Overrides the internal hash — used when restoring a verified cached policy at boot.
    pub fn set_current_hash(&mut self, hash: impl Into<String>) {
        self.current_hash = Some(hash.into());
    }

    /// Returns the current monotonic replay state, if initialized.
    pub fn replay_state(&self) -> Option<&PolicyReplayState> {
        self.replay_state.as_ref()
    }

    /// Restores the verified monotonic replay state loaded from encrypted boot storage.
    pub fn set_replay_state(&mut self, state: PolicyReplayState) {
        self.replay_state = Some(state);
    }

    /// Mutable handle to the pinned policy trust store (e.g. for explicit key rotation).
    pub fn trust_store_mut(&mut self) -> &mut PolicyTrustStore {
        &mut self.trust_store
    }

    /// Atomically replaces the operational policy trust store after a verified
    /// `VEYONIX-TRUST-BUNDLE-V1` update (DEF-022).
    pub fn set_trust_store(&mut self, store: PolicyTrustStore) {
        self.trust_store = store;
    }
}
