//! Canonical v1 camelCase request / response DTOs for the Veyonix control plane.

use serde::{Deserialize, Serialize};

/// Standard Veyonix API v1 success envelope: `{ "success": true, "data": ... }`.
#[derive(Debug, Deserialize)]
pub struct ApiEnvelope<T> {
    pub success: bool,
    pub data: T,
}

// ---------------------------------------------------------------------------
// Enrollment (Ed25519-only)
// ---------------------------------------------------------------------------

/// Body sent to `POST /api/v1/agent/enroll`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollRequest<'a> {
    pub enrollment_token: &'a str,
    pub hostname: &'a str,
    pub os: &'a str,
    pub architecture: &'a str,
    pub agent_version: &'a str,
    pub ed25519_public_key: &'a str,
}

/// Successful data payload from `POST /api/v1/agent/enroll`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrollResponse {
    pub device_id: String,
    pub tenant_id: Option<String>,
    pub organization_id: String,
    pub site_id: Option<String>,
    pub key_fingerprint: String,
    pub heartbeat_interval_secs: Option<u64>,
    pub policy_sync_interval_secs: Option<u64>,
    pub telemetry_flush_interval_secs: Option<u64>,
}

// ---------------------------------------------------------------------------
// Auth — challenge & Ed25519 verify
// ---------------------------------------------------------------------------

/// Body sent to `POST /api/v1/agent/auth/challenge`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeRequest<'a> {
    pub device_id: &'a str,
}

/// Successful data payload from `POST /api/v1/agent/auth/challenge`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_at: String,
}

/// Body sent to `POST /api/v1/agent/auth/verify`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest<'a> {
    pub device_id: &'a str,
    pub challenge_id: &'a str,
    pub signature: &'a str,
}

/// Successful data payload from `POST /api/v1/agent/auth/verify`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthResponse {
    pub access_token: String,
    pub expires_at: String,
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatMetrics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_gb: Option<f64>,
}

/// Privacy-preserving trust and offline-revocation posture metadata reported on heartbeat (DEF-030).
/// Contains ZERO private keys, ZERO raw public keys, and ZERO policy payload contents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatTrustPosture {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_trust_sync_at: Option<String>,
    pub trust_bundle_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_duration_secs: Option<u64>,
    pub clock_rollback_detected: bool,
    pub reconnected_after_offline: bool,
    pub revoked_key_count: u32,
}

/// Body sent to `POST /api/v1/agent/heartbeat`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<HeartbeatMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_posture: Option<HeartbeatTrustPosture>,
}

/// Successful data payload from `POST /api/v1/agent/heartbeat`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatResponse {
    pub status: String,
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub latest_policy_hash: Option<String>,
    #[serde(default)]
    pub has_pending_commands: bool,
    #[serde(default)]
    pub update_available: bool,
}

// ---------------------------------------------------------------------------
// Idempotent Telemetry Batch
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostMetricItem {
    pub event_id: String,
    pub occurred_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free_gb: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEventItem {
    pub event_id: String,
    pub occurred_at: String,
    pub event_type: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryBatchRequest {
    pub batch_id: String,
    pub host_metrics: Vec<HostMetricItem>,
    pub activity_events: Vec<ActivityEventItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryBatchResponse {
    pub batch_id: String,
    pub accepted_count: usize,
    pub duplicate_count: usize,
}

// ---------------------------------------------------------------------------
// Policy sync
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum PolicySyncResult {
    NotModified,
    Updated {
        payload: serde_json::Value,
        etag: String,
    },
}

// ---------------------------------------------------------------------------
// Durable C2 Commands (REST polling fallback + ACK + Result)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingCommandItem {
    pub command_id: String,
    #[serde(rename = "type")]
    pub command_type: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub issued_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingCommandsResponse {
    pub commands: Vec<PendingCommandItem>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandAckRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandStatusResponse {
    pub command_id: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResultRequest {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

// ---------------------------------------------------------------------------
// Signed Agent Updates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateReleaseInfo {
    pub version: String,
    pub artifact_url: String,
    pub sha256: String,
    pub ed25519_signature: String,
    pub mandatory: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResponse {
    pub update_available: bool,
    #[serde(default)]
    pub release: Option<UpdateReleaseInfo>,
}
