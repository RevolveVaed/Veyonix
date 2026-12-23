//! `veyonix-websocket` — WebSocket client crate for the Veyonix agent.
//!
//! Provides:
//! - [`message::WireMessage`] / [`message::MsgType`] — canonical `/ws/v1/agent` frame types.
//! - [`connection::connect_and_run_duplex`] — bidirectional session with replay-skew protection.
//! - [`reconnect::run_with_reconnect_duplex`] — resilient reconnect with dynamic JWT refresh & revocation halt.
//! - [`error::WsError`] — typed error enum.

pub mod connection;
pub mod error;
pub mod message;
pub mod reconnect;

pub use connection::{
    connect_and_run, connect_and_run_duplex, WsConnection, CLOSE_CODE_REVOKED,
    CLOSE_CODE_UNAUTHORIZED,
};
pub use error::WsError;
pub use message::{MsgType, WireMessage};
pub use reconnect::{run_with_reconnect, run_with_reconnect_duplex, ReconnectPolicy, WsExitReason};
