use tracing::warn;

use crate::types::CommandResult;

/// Direct restart handler is not wired to SCM/process supervisor yet;
/// fails explicitly rather than claiming fake success (DEF-014).
pub async fn handle_restart_agent() -> CommandResult {
    warn!("RESTART_AGENT requested but supervisor restart hook is not yet implemented");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "RESTART_AGENT is not yet implemented on this agent version".to_string(),
    }
}

/// Direct shutdown handler is not wired to SCM/orchestrator shutdown token yet;
/// fails explicitly rather than claiming fake success (DEF-014).
pub async fn handle_shutdown_agent() -> CommandResult {
    warn!("SHUTDOWN_AGENT requested but orchestrator shutdown hook is not yet implemented");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "SHUTDOWN_AGENT is not yet implemented on this standalone dispatcher".to_string(),
    }
}
