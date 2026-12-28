//! [`AppBlockEnforcer`] — kills blocked processes on a recurring poll.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use tracing::{info, warn};

use veyonix_enforcement::{EnforcementContext, EnforcementError, EnforcementResult, Enforcer};

use crate::monitor::start_monitor;
use crate::rule::AppBlockRule;

/// Critical Windows/OS and self executables that `AppBlockEnforcer` MUST NEVER terminate,
/// even if mistakenly included in a policy rule (T0K-RUST-003 P0).
pub const PROTECTED_SYSTEM_EXECUTABLES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "msiexec.exe",
    "conhost.exe",
    "ntoskrnl.exe",
    "spoolsv.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "veyonix-agent.exe",
    "veyonix-agent",
];

/// Returns `true` if `exe_name` is empty, whitespace-only, contains path separators,
/// or matches a protected critical OS / self executable.
pub fn is_protected_or_invalid_executable(exe_name: &str) -> bool {
    let trimmed = exe_name.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return true;
    }
    PROTECTED_SYSTEM_EXECUTABLES.contains(&trimmed.as_str())
}

/// Enforcer that prevents blocked executables from running by killing them.
///
/// A background `tokio` task polls the process list every
/// `POLL_INTERVAL_SECS` seconds and kills any matching process.
pub struct AppBlockEnforcer {
    /// Shared set of blocked executable names (lowercase).
    blocked: Arc<RwLock<HashSet<String>>>,
    /// Handle to the monitor task (aborted cleanly on Drop — T0K-RUST-018).
    monitor: tokio::task::JoinHandle<()>,
}

const POLL_INTERVAL_SECS: u64 = 5;

impl AppBlockEnforcer {
    pub fn new() -> Self {
        let blocked: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));
        let monitor = start_monitor(Arc::clone(&blocked), POLL_INTERVAL_SECS);
        Self { blocked, monitor }
    }
}

impl Drop for AppBlockEnforcer {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl Default for AppBlockEnforcer {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Enforcer for AppBlockEnforcer {
    fn name(&self) -> &'static str {
        "app_block"
    }

    async fn apply(&self, ctx: &EnforcementContext) -> Result<EnforcementResult, EnforcementError> {
        let mut new_blocked: HashSet<String> = HashSet::new();

        for rule in ctx.rules.iter().filter(|r| r.enabled) {
            match serde_json::from_value::<AppBlockRule>(rule.payload.clone()) {
                Ok(ab_rule) => {
                    for exe in &ab_rule.blocked_executables {
                        let normalized = exe.trim().to_ascii_lowercase();
                        if is_protected_or_invalid_executable(&normalized) {
                            warn!(
                                rule_id = %rule.id,
                                exe = %exe,
                                "app_block: refusing empty, malformed, or protected system executable"
                            );
                            continue;
                        }
                        new_blocked.insert(normalized);
                    }
                }
                Err(e) => {
                    warn!(rule_id = %rule.id, error = %e, "failed to parse app_block rule — skipping");
                }
            }
        }

        let count = new_blocked.len();

        // Update the shared blocked set (the monitor picks this up on next poll)
        {
            let mut guard = self.blocked.write().unwrap_or_else(|e| e.into_inner());
            *guard = new_blocked;
        }

        info!(
            blocked_count = count,
            device_id = %ctx.device_id,
            policy_version = ctx.policy_version,
            "app_block policy applied"
        );

        Ok(EnforcementResult {
            rules_applied: count,
            rules_removed: 0,
            summary: Some(format!("blocking {} executables", count)),
        })
    }

    async fn rollback(&self) -> Result<(), EnforcementError> {
        let mut guard = self.blocked.write().unwrap_or_else(|e| e.into_inner());
        let prev_count = guard.len();
        guard.clear();
        info!(unblocked = prev_count, "app_block: all blocks removed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veyonix_enforcement::PolicyRule;

    #[tokio::test]
    async fn rejects_empty_whitespace_and_critical_windows_executables() {
        let enforcer = AppBlockEnforcer::new();
        let ctx = EnforcementContext {
            device_id: "dev-1".into(),
            policy_version: 1,
            rules: vec![PolicyRule {
                id: "r1".into(),
                module: "app_block".into(),
                enabled: true,
                payload: serde_json::json!({
                    "blocked_executables": [
                        "",
                        "   ",
                        "lsass.exe",
                        "CSRSS.EXE",
                        "svchost.exe",
                        "explorer.exe",
                        "veyonix-agent.exe",
                        "C:\\Windows\\System32\\cmd.exe",
                        "steam.exe",
                        "Discord.exe"
                    ]
                }),
            }],
        };

        let res = enforcer.apply(&ctx).await.unwrap();
        assert_eq!(res.rules_applied, 2);
        let guard = enforcer.blocked.read().unwrap();
        assert!(guard.contains("steam.exe"));
        assert!(guard.contains("discord.exe"));
        assert!(!guard.contains(""));
        assert!(!guard.contains("lsass.exe"));
        assert!(!guard.contains("csrss.exe"));
        assert!(!guard.contains("veyonix-agent.exe"));
    }
}
