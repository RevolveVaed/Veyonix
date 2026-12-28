use serde::{Deserialize, Serialize};

/// Canonical envelope received from the backend over `/ws/v1/agent` (`command.dispatch`)
/// or via `GET /api/v1/agent/commands/pending`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchedCommand {
    pub command_id: String,
    #[serde(rename = "type")]
    pub command_type: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// All commands that the Veyonix backend can dispatch to the agent.
///
/// Supports canonical backend `CommandType` enum values (`SCREAMING_SNAKE_CASE`)
/// as well as legacy `snake_case` variants.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Command {
    /// Re-fetch and apply the latest compiled policy document.
    #[serde(alias = "sync_policy", alias = "SYNC_POLICY")]
    RefreshPolicy,
    /// Immediately flush queued telemetry to the control plane.
    #[serde(alias = "sync_telemetry")]
    SyncTelemetry,
    /// Report live agent health, uptime, and policy hash.
    #[serde(alias = "get_agent_status")]
    GetAgentStatus,
    /// Rotate / refresh the agent's TLS certificate.
    #[serde(alias = "refresh_certificate")]
    RefreshCertificate,
    /// Gracefully restart the agent process.
    #[serde(alias = "restart_agent")]
    RestartAgent,
    /// Gracefully shut down the agent process.
    #[serde(alias = "shutdown_agent")]
    ShutdownAgent,
    /// Lock the workstation session.
    #[serde(alias = "lock_device")]
    LockDevice,
    /// Place endpoint into quarantine enforcement posture.
    #[serde(alias = "quarantine_device")]
    QuarantineDevice,
    /// Check for and trigger verified agent update workflow.
    #[serde(alias = "update_agent")]
    UpdateAgent,
    /// Enter focus mode, optionally for a fixed duration.
    #[serde(alias = "enable_focus_mode")]
    EnableFocusMode {
        #[serde(default)]
        duration_secs: Option<u64>,
    },
    /// Exit focus mode immediately.
    #[serde(alias = "disable_focus_mode")]
    DisableFocusMode,
    /// Gather and upload diagnostic information.
    #[serde(alias = "collect_diagnostics")]
    CollectDiagnostics,
    /// Health-check ping — agent responds with Pong.
    #[serde(alias = "ping")]
    Ping,
    /// Replace a subset of agent configuration with the provided JSON.
    #[serde(alias = "update_configuration")]
    UpdateConfiguration(serde_json::Value),
}

impl Command {
    /// Parse a canonical backend `(command_type, payload)` pair from either
    /// `/ws/v1/agent` `command.dispatch` or `GET /api/v1/agent/commands/pending`.
    pub fn from_backend_dispatch(
        command_type: &str,
        payload: &serde_json::Value,
    ) -> Result<Self, String> {
        match command_type.trim().to_ascii_uppercase().as_str() {
            "REFRESH_POLICY" | "SYNC_POLICY" => Ok(Self::RefreshPolicy),
            "SYNC_TELEMETRY" => Ok(Self::SyncTelemetry),
            "GET_AGENT_STATUS" => Ok(Self::GetAgentStatus),
            "REFRESH_CERTIFICATE" => Ok(Self::RefreshCertificate),
            "RESTART_AGENT" => Ok(Self::RestartAgent),
            "SHUTDOWN_AGENT" => Ok(Self::ShutdownAgent),
            "LOCK_DEVICE" => Ok(Self::LockDevice),
            "QUARANTINE_DEVICE" => Ok(Self::QuarantineDevice),
            "UPDATE_AGENT" => Ok(Self::UpdateAgent),
            "ENABLE_FOCUS_MODE" => Ok(Self::EnableFocusMode {
                duration_secs: payload
                    .get("durationSecs")
                    .or_else(|| payload.get("duration_secs"))
                    .and_then(|v| v.as_u64()),
            }),
            "DISABLE_FOCUS_MODE" => Ok(Self::DisableFocusMode),
            "COLLECT_DIAGNOSTICS" => Ok(Self::CollectDiagnostics),
            "PING" => Ok(Self::Ping),
            "UPDATE_CONFIGURATION" => Ok(Self::UpdateConfiguration(payload.clone())),
            other => Err(format!("unsupported command type '{other}'")),
        }
    }
}

/// The outcome of executing a [`Command`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandResult {
    /// The command completed successfully.
    Success {
        /// Human-readable description of what was done.
        message: String,
    },
    /// The command failed.
    Failure {
        /// Machine-readable error code (e.g. `"timeout"`, `"permission_denied"`).
        code: String,
        /// Human-readable error description.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_canonical_backend_command_types() {
        let empty = serde_json::json!({});
        assert_eq!(
            Command::from_backend_dispatch("REFRESH_POLICY", &empty).unwrap(),
            Command::RefreshPolicy
        );
        assert_eq!(
            Command::from_backend_dispatch("SYNC_TELEMETRY", &empty).unwrap(),
            Command::SyncTelemetry
        );
        assert_eq!(
            Command::from_backend_dispatch("GET_AGENT_STATUS", &empty).unwrap(),
            Command::GetAgentStatus
        );
        assert_eq!(
            Command::from_backend_dispatch("RESTART_AGENT", &empty).unwrap(),
            Command::RestartAgent
        );
        assert_eq!(
            Command::from_backend_dispatch("LOCK_DEVICE", &empty).unwrap(),
            Command::LockDevice
        );
        assert_eq!(
            Command::from_backend_dispatch("QUARANTINE_DEVICE", &empty).unwrap(),
            Command::QuarantineDevice
        );
        assert_eq!(
            Command::from_backend_dispatch("UPDATE_AGENT", &empty).unwrap(),
            Command::UpdateAgent
        );
        assert_eq!(
            Command::from_backend_dispatch("COLLECT_DIAGNOSTICS", &empty).unwrap(),
            Command::CollectDiagnostics
        );
        assert!(Command::from_backend_dispatch("UNKNOWN_CMD", &empty).is_err());
    }
}
