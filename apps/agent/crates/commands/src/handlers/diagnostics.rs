use tracing::warn;

use crate::types::CommandResult;

/// Diagnostic upload is not yet implemented; fails explicitly rather than
/// claiming fake success (DEF-014).
pub async fn handle_collect_diagnostics() -> CommandResult {
    warn!("COLLECT_DIAGNOSTICS requested but handler is not yet implemented");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "COLLECT_DIAGNOSTICS is not yet implemented on this agent version".to_string(),
    }
}
