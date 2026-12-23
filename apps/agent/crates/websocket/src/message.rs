use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A canonical v1 wire-level message exchanged over `/ws/v1/agent`.
///
/// Exact JSON schema shared with `apps/backend/src/websocket/gateway.ts`:
/// ```json
/// { "id": "<uuid>", "type": "command.dispatch", "timestampMs": 1734000000000, "payload": {} }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireMessage {
    /// Unique identifier for this frame.
    pub id: String,
    /// Canonical dot-separated frame type matching the backend WebSocket gateway.
    #[serde(rename = "type")]
    pub msg_type: MsgType,
    /// Unix epoch milliseconds at which the frame was created.
    pub timestamp_ms: i64,
    /// Arbitrary JSON payload; schema depends on `msg_type`.
    pub payload: serde_json::Value,
}

impl WireMessage {
    /// Construct a new outbound frame stamped with a fresh UUID and current epoch milliseconds.
    pub fn new(msg_type: MsgType, payload: serde_json::Value) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Self {
            id: Uuid::new_v4().to_string(),
            msg_type,
            timestamp_ms,
            payload,
        }
    }

    /// Build a `command.ack` frame matching `/ws/v1/agent`.
    pub fn command_ack(command_id: &str) -> Self {
        Self::new(
            MsgType::CommandAck,
            serde_json::json!({ "commandId": command_id }),
        )
    }

    /// Build a `command.result` frame matching `/ws/v1/agent`.
    pub fn command_result(
        command_id: &str,
        status: &str,
        result_payload: Option<serde_json::Value>,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Self {
        let mut obj = serde_json::Map::new();
        obj.insert("commandId".to_string(), serde_json::json!(command_id));
        obj.insert("status".to_string(), serde_json::json!(status));
        if let Some(p) = result_payload {
            obj.insert("resultPayload".to_string(), p);
        }
        if let Some(code) = error_code {
            obj.insert("errorCode".to_string(), serde_json::json!(code));
        }
        if let Some(msg) = error_message {
            obj.insert("errorMessage".to_string(), serde_json::json!(msg));
        }
        Self::new(MsgType::CommandResult, serde_json::Value::Object(obj))
    }

    /// Build a `pong` frame matching `/ws/v1/agent`.
    pub fn pong() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Self::new(MsgType::Pong, serde_json::json!({ "clientTime": now }))
    }
}

/// Canonical frame types for `/ws/v1/agent` (bidirectional).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MsgType {
    #[serde(rename = "command.dispatch")]
    CommandDispatch,
    #[serde(rename = "policy.invalidated")]
    PolicyInvalidated,
    #[serde(rename = "session.revoke")]
    SessionRevoke,
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "pong")]
    Pong,
    #[serde(rename = "command.ack")]
    CommandAck,
    #[serde(rename = "command.result")]
    CommandResult,
    #[serde(rename = "alert.realtime")]
    AlertRealtime,
    #[serde(rename = "error")]
    Error,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_canonical_backend_frames() {
        let dispatch_json = r#"{
            "id": "01941234-5678-7000-8000-000000000001",
            "type": "command.dispatch",
            "timestampMs": 1734000000123,
            "payload": {
                "commandId": "cmd-1",
                "type": "REFRESH_POLICY",
                "payload": {},
                "expiresAt": "2026-12-13T00:00:00Z"
            }
        }"#;
        let parsed: WireMessage = serde_json::from_str(dispatch_json).unwrap();
        assert_eq!(parsed.msg_type, MsgType::CommandDispatch);
        assert_eq!(parsed.timestamp_ms, 1734000000123);
        assert_eq!(parsed.payload["commandId"], "cmd-1");

        let revoke_json = r#"{
            "id": "01941234-5678-7000-8000-000000000002",
            "type": "session.revoke",
            "timestampMs": 1734000000456,
            "payload": { "reason": "DEVICE_REVOKED" }
        }"#;
        let revoked: WireMessage = serde_json::from_str(revoke_json).unwrap();
        assert_eq!(revoked.msg_type, MsgType::SessionRevoke);
    }

    #[test]
    fn serializes_outbound_ack_and_result_in_backend_camel_case_format() {
        let ack = WireMessage::command_ack("cmd-42");
        let v = serde_json::to_value(&ack).unwrap();
        assert_eq!(v["type"], "command.ack");
        assert!(v.get("timestampMs").is_some());
        assert!(v.get("msg_type").is_none());
        assert_eq!(v["payload"]["commandId"], "cmd-42");

        let res = WireMessage::command_result(
            "cmd-42",
            "SUCCEEDED",
            Some(serde_json::json!({ "ok": true })),
            None,
            None,
        );
        let rv = serde_json::to_value(&res).unwrap();
        assert_eq!(rv["type"], "command.result");
        assert_eq!(rv["payload"]["status"], "SUCCEEDED");
    }
}
