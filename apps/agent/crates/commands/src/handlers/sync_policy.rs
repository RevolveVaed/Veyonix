use tracing::warn;

use crate::types::CommandResult;

/// Standalone policy-sync handler cannot access PolicySyncer/EnforcementEngine;
/// the orchestrator handles `REFRESH_POLICY` directly. Fails explicitly here (DEF-014).
pub async fn handle_sync_policy() -> CommandResult {
    warn!("REFRESH_POLICY invoked on standalone dispatcher without PolicySyncer context");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "REFRESH_POLICY requires the orchestrator PolicySyncer runtime context"
            .to_string(),
    }
}
