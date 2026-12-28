use std::future::Future;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::{
    handlers,
    types::{Command, CommandResult},
};

/// Describes whether a command is genuinely implemented in the current agent runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandSupportStatus {
    Supported,
    PartiallySupported,
    PlatformRestricted,
    UnsafeToEnable,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandCapability {
    pub command: &'static str,
    pub status: CommandSupportStatus,
    pub note: &'static str,
}

/// Action selected for workstation locking accounting for Windows Session 0 Isolation (DEF-014).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockSessionAction {
    /// Agent is running directly inside an interactive user session (> 0).
    DirectLockWorkStation,
    /// Agent is running in Session 0 (`NT AUTHORITY\SYSTEM`); disconnect the active
    /// console session via `WTSDisconnectSession` so Windows immediately returns to
    /// the secure lock screen without invoking `rundll32.exe` from Session 0.
    DisconnectConsoleSession(u32),
    /// No active interactive console session exists (`0xFFFF_FFFF`).
    NoActiveConsoleSession,
}

/// Pure testable Session 0 isolation decision helper (DEF-014).
pub fn resolve_lock_session_action(
    current_session_id: u32,
    active_console_session_id: u32,
) -> LockSessionAction {
    if current_session_id != 0 {
        return LockSessionAction::DirectLockWorkStation;
    }
    if active_console_session_id == 0xFFFF_FFFF || active_console_session_id == 0 {
        return LockSessionAction::NoActiveConsoleSession;
    }
    LockSessionAction::DisconnectConsoleSession(active_console_session_id)
}

/// Returns the honest capability matrix exposed by this agent build (DEF-014).
pub fn reported_capabilities() -> Vec<CommandCapability> {
    vec![
        CommandCapability {
            command: "PING",
            status: CommandSupportStatus::Supported,
            note: "Responds with Pong",
        },
        CommandCapability {
            command: "GET_AGENT_STATUS",
            status: CommandSupportStatus::Supported,
            note: "Reports live agent status, version, policy hash, and uptime",
        },
        CommandCapability {
            command: "REFRESH_POLICY",
            status: CommandSupportStatus::Supported,
            note: "Executed via orchestrator PolicySyncer context",
        },
        CommandCapability {
            command: "SYNC_TELEMETRY",
            status: CommandSupportStatus::Supported,
            note: "Executed via orchestrator TelemetryFlusher context",
        },
        CommandCapability {
            command: "LOCK_DEVICE",
            status: if cfg!(windows) {
                CommandSupportStatus::Supported
            } else {
                CommandSupportStatus::PlatformRestricted
            },
            note: "Uses LockWorkStation (session > 0) or WTSDisconnectSession (Session 0 SYSTEM)",
        },
        CommandCapability {
            command: "QUARANTINE_DEVICE",
            status: CommandSupportStatus::UnsafeToEnable,
            note: "Network/process quarantine disabled fail-closed until WFP allowlist is Windows VM-qualified",
        },
        CommandCapability {
            command: "UPDATE_AGENT",
            status: CommandSupportStatus::PartiallySupported,
            note: "Ed25519 signed manifest, SHA-256, anti-downgrade, and rollback engine verified; Windows MSI/Authenticode execution pending",
        },
        CommandCapability {
            command: "REFRESH_CERTIFICATE",
            status: CommandSupportStatus::Unsupported,
            note: "mTLS/certificate rotation not implemented (Ed25519 challenge-response JWT active)",
        },
        CommandCapability {
            command: "UPDATE_CONFIGURATION",
            status: CommandSupportStatus::Unsupported,
            note: "Remote signed config replacement not yet implemented",
        },
        CommandCapability {
            command: "ENABLE_FOCUS_MODE",
            status: CommandSupportStatus::Supported,
            note: "Executed via orchestrator EnforcementEngine (bounded duration 60..28800s)",
        },
        CommandCapability {
            command: "DISABLE_FOCUS_MODE",
            status: CommandSupportStatus::Supported,
            note: "Executed via orchestrator EnforcementEngine focus rollback",
        },
        CommandCapability {
            command: "COLLECT_DIAGNOSTICS",
            status: CommandSupportStatus::Supported,
            note: "Collects redacted runtime diagnostics (version, OS, uptime, policy hash, CPU/RAM) with zero secrets",
        },
        CommandCapability {
            command: "RESTART_AGENT",
            status: CommandSupportStatus::Supported,
            note: "Reports result then triggers graceful orchestrator drain for SCM/supervisor restart",
        },
        CommandCapability {
            command: "SHUTDOWN_AGENT",
            status: CommandSupportStatus::UnsafeToEnable,
            note: "Remote permanent shutdown disabled by fleet safety policy",
        },
    ]
}

#[cfg(windows)]
fn lock_windows_workstation() -> CommandResult {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn GetLastError() -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn LockWorkStation() -> i32;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSDisconnectSession(h_server: *mut c_void, session_id: u32, b_wait: i32) -> i32;
    }

    let pid = unsafe { GetCurrentProcessId() };
    let mut current_session: u32 = 0;
    let ok_session = unsafe { ProcessIdToSessionId(pid, &mut current_session) };
    if ok_session == 0 {
        let err = unsafe { GetLastError() };
        return CommandResult::Failure {
            code: "LOCK_SESSION_QUERY_FAILED".to_string(),
            message: format!("ProcessIdToSessionId failed (Win32 error {err})"),
        };
    }

    let active_console = unsafe { WTSGetActiveConsoleSessionId() };
    match resolve_lock_session_action(current_session, active_console) {
        LockSessionAction::DirectLockWorkStation => {
            let ok = unsafe { LockWorkStation() };
            if ok != 0 {
                CommandResult::Success {
                    message: "Workstation locked via LockWorkStation".to_string(),
                }
            } else {
                let err = unsafe { GetLastError() };
                CommandResult::Failure {
                    code: "LOCK_FAILED".to_string(),
                    message: format!("LockWorkStation failed (Win32 error {err})"),
                }
            }
        }
        LockSessionAction::DisconnectConsoleSession(session_id) => {
            // WTS_CURRENT_SERVER_HANDLE == NULL
            let ok = unsafe { WTSDisconnectSession(std::ptr::null_mut(), session_id, 0) };
            if ok != 0 {
                CommandResult::Success {
                    message: format!(
                        "Active console session {session_id} disconnected/locked from Session 0"
                    ),
                }
            } else {
                let err = unsafe { GetLastError() };
                CommandResult::Failure {
                    code: "LOCK_FAILED".to_string(),
                    message: format!(
                        "WTSDisconnectSession({session_id}) failed (Win32 error {err})"
                    ),
                }
            }
        }
        LockSessionAction::NoActiveConsoleSession => CommandResult::Failure {
            code: "NO_ACTIVE_CONSOLE_SESSION".to_string(),
            message: "No active interactive Windows console session to lock".to_string(),
        },
    }
}

/// Executes a command future under an explicit timeout, returning `COMMAND_TIMEOUT`
/// if execution exceeds `timeout`.
pub async fn dispatch_future_with_timeout<F>(fut: F, timeout: Duration) -> CommandResult
where
    F: Future<Output = CommandResult>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => CommandResult::Failure {
            code: "COMMAND_TIMEOUT".to_string(),
            message: format!(
                "Command execution exceeded timeout of {}ms",
                timeout.as_millis()
            ),
        },
    }
}

/// Dispatches a [`Command`] with an explicit execution timeout.
pub async fn dispatch_with_timeout(cmd: Command, timeout: Duration) -> CommandResult {
    dispatch_future_with_timeout(dispatch(cmd), timeout).await
}

/// Routes a [`Command`] to the appropriate handler and returns an honest [`CommandResult`].
///
/// Security invariant (DEF-014): No unimplemented or stubbed command may EVER return
/// `CommandResult::Success`.
pub async fn dispatch(cmd: Command) -> CommandResult {
    info!(command = ?cmd, "dispatching command");

    match cmd {
        Command::RefreshPolicy => handlers::handle_sync_policy().await,

        Command::SyncTelemetry => {
            warn!("SYNC_TELEMETRY invoked on standalone dispatcher without TelemetryFlusher");
            CommandResult::Failure {
                code: "UNSUPPORTED_CAPABILITY".to_string(),
                message: "SYNC_TELEMETRY requires the orchestrator TelemetryFlusher context"
                    .to_string(),
            }
        }

        Command::GetAgentStatus => CommandResult::Success {
            message: "Agent online".to_string(),
        },

        Command::RefreshCertificate => {
            warn!("REFRESH_CERTIFICATE requested but not yet implemented");
            CommandResult::Failure {
                code: "UNSUPPORTED_CAPABILITY".to_string(),
                message: "REFRESH_CERTIFICATE is not yet implemented on this agent version"
                    .to_string(),
            }
        }

        Command::RestartAgent => handlers::handle_restart_agent().await,

        Command::ShutdownAgent => handlers::handle_shutdown_agent().await,

        Command::LockDevice => {
            #[cfg(windows)]
            {
                lock_windows_workstation()
            }
            #[cfg(not(windows))]
            {
                CommandResult::Failure {
                    code: "UNSUPPORTED_PLATFORM".to_string(),
                    message: "LOCK_DEVICE is only supported on Windows endpoints".to_string(),
                }
            }
        }

        Command::QuarantineDevice => {
            warn!("QUARANTINE_DEVICE requested but enforcement is not yet implemented");
            CommandResult::Failure {
                code: "UNSUPPORTED_CAPABILITY".to_string(),
                message: "QUARANTINE_DEVICE enforcement is not yet implemented on this agent"
                    .to_string(),
            }
        }

        Command::UpdateAgent => {
            warn!("UPDATE_AGENT requested on standalone dispatcher (install not implemented)");
            CommandResult::Failure {
                code: "UNSUPPORTED_CAPABILITY".to_string(),
                message: "UPDATE_AGENT automated installation is not yet implemented".to_string(),
            }
        }

        Command::EnableFocusMode { duration_secs } => {
            handlers::handle_enable_focus_mode(duration_secs).await
        }

        Command::DisableFocusMode => handlers::handle_disable_focus_mode().await,

        Command::CollectDiagnostics => handlers::handle_collect_diagnostics().await,

        Command::Ping => CommandResult::Success {
            message: "Pong".to_string(),
        },

        Command::UpdateConfiguration(_) => {
            warn!(
                "UPDATE_CONFIGURATION requested but remote config replacement is not implemented"
            );
            CommandResult::Failure {
                code: "UNSUPPORTED_CAPABILITY".to_string(),
                message: "UPDATE_CONFIGURATION is not yet implemented on this agent version"
                    .to_string(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supported_commands_succeed() {
        assert!(matches!(
            dispatch(Command::Ping).await,
            CommandResult::Success { .. }
        ));
        assert!(matches!(
            dispatch(Command::GetAgentStatus).await,
            CommandResult::Success { .. }
        ));
    }

    #[tokio::test]
    async fn stubbed_and_unimplemented_commands_never_report_fake_success() {
        let unsupported = vec![
            Command::QuarantineDevice,
            Command::RefreshCertificate,
            Command::UpdateConfiguration(serde_json::json!({ "foo": "bar" })),
            Command::UpdateAgent,
            Command::CollectDiagnostics,
            Command::EnableFocusMode {
                duration_secs: Some(60),
            },
            Command::DisableFocusMode,
            Command::RestartAgent,
            Command::ShutdownAgent,
            Command::RefreshPolicy,
            Command::SyncTelemetry,
        ];

        for cmd in unsupported {
            match dispatch(cmd.clone()).await {
                CommandResult::Failure { code, .. } => {
                    assert_eq!(
                        code, "UNSUPPORTED_CAPABILITY",
                        "expected UNSUPPORTED_CAPABILITY for {cmd:?}, got {code}"
                    );
                }
                CommandResult::Success { message } => {
                    panic!(
                        "DEF-014 regression: stubbed {cmd:?} falsely returned Success: {message}"
                    );
                }
            }
        }
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn lock_device_reports_unsupported_platform_on_non_windows() {
        match dispatch(Command::LockDevice).await {
            CommandResult::Failure { code, .. } => assert_eq!(code, "UNSUPPORTED_PLATFORM"),
            CommandResult::Success { .. } => panic!("LOCK_DEVICE must fail on non-Windows"),
        }
    }

    #[test]
    fn resolves_windows_session_zero_isolation_correctly() {
        assert_eq!(
            resolve_lock_session_action(0, 1),
            LockSessionAction::DisconnectConsoleSession(1)
        );
        assert_eq!(
            resolve_lock_session_action(0, 2),
            LockSessionAction::DisconnectConsoleSession(2)
        );
        assert_eq!(
            resolve_lock_session_action(0, 0xFFFF_FFFF),
            LockSessionAction::NoActiveConsoleSession
        );
        assert_eq!(
            resolve_lock_session_action(0, 0),
            LockSessionAction::NoActiveConsoleSession
        );
        assert_eq!(
            resolve_lock_session_action(1, 1),
            LockSessionAction::DirectLockWorkStation
        );
    }

    #[tokio::test]
    async fn dispatch_timeout_returns_command_timeout_failure() {
        let res = dispatch_future_with_timeout(
            async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                CommandResult::Success {
                    message: "too late".to_string(),
                }
            },
            Duration::from_millis(25),
        )
        .await;

        match res {
            CommandResult::Failure { code, .. } => assert_eq!(code, "COMMAND_TIMEOUT"),
            CommandResult::Success { .. } => panic!("expected COMMAND_TIMEOUT"),
        }
    }

    #[test]
    fn capability_manifest_marks_unimplemented_commands_honestly() {
        let caps = reported_capabilities();
        assert_eq!(caps.len(), 14);
        let quarantine = caps
            .iter()
            .find(|c| c.command == "QUARANTINE_DEVICE")
            .unwrap();
        assert_eq!(quarantine.status, CommandSupportStatus::UnsafeToEnable);
        let shutdown = caps.iter().find(|c| c.command == "SHUTDOWN_AGENT").unwrap();
        assert_eq!(shutdown.status, CommandSupportStatus::UnsafeToEnable);
        let update = caps.iter().find(|c| c.command == "UPDATE_AGENT").unwrap();
        assert_eq!(update.status, CommandSupportStatus::PartiallySupported);
        let diag = caps
            .iter()
            .find(|c| c.command == "COLLECT_DIAGNOSTICS")
            .unwrap();
        assert_eq!(diag.status, CommandSupportStatus::Supported);
        let ping = caps.iter().find(|c| c.command == "PING").unwrap();
        assert_eq!(ping.status, CommandSupportStatus::Supported);
    }
}
