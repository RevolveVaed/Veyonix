use tracing::warn;

use crate::types::CommandResult;

/// Standalone focus-mode command handler is not wired to the enforcement engine yet;
/// fails explicitly rather than claiming fake success (DEF-014).
pub async fn handle_enable_focus_mode(_duration_secs: Option<u64>) -> CommandResult {
    warn!("ENABLE_FOCUS_MODE requested via standalone dispatcher (not implemented)");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "ENABLE_FOCUS_MODE command execution is not yet wired to enforcement runtime"
            .to_string(),
    }
}

/// Standalone focus-mode disable handler fails explicitly rather than claiming fake success (DEF-014).
pub async fn handle_disable_focus_mode() -> CommandResult {
    warn!("DISABLE_FOCUS_MODE requested via standalone dispatcher (not implemented)");
    CommandResult::Failure {
        code: "UNSUPPORTED_CAPABILITY".to_string(),
        message: "DISABLE_FOCUS_MODE command execution is not yet wired to enforcement runtime"
            .to_string(),
    }
}
