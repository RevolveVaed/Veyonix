//! `veyonix-commands` — command routing and execution crate for the Veyonix agent.
//!
//! Provides:
//! - [`types::Command`] — all commands the backend can issue.
//! - [`types::CommandResult`] — the typed outcome of executing a command.
//! - [`dispatcher::dispatch`] — routes a command to the appropriate handler.
//! - [`handlers`] — individual async handler stubs, one per command category.

pub mod dispatcher;
pub mod handlers;
pub mod types;

// Convenience re-exports for downstream crates.
pub use dispatcher::{
    dispatch, dispatch_future_with_timeout, dispatch_with_timeout, reported_capabilities,
    resolve_lock_session_action, CommandCapability, CommandSupportStatus, LockSessionAction,
};
pub use types::{Command, CommandResult, DispatchedCommand};
