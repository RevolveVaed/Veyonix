//! Background process monitor that kills blocked executables.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tracing::debug;

/// Start the background monitor task.
///
/// Returns a clone of the shared blocked-set that the enforcer can update
/// at runtime without interrupting the monitor.
pub fn start_monitor(
    blocked: Arc<RwLock<HashSet<String>>>,
    poll_interval_secs: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = Duration::from_secs(poll_interval_secs);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;

            let blocked_set = {
                let guard = blocked.read().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };

            if blocked_set.is_empty() {
                debug!("app_block: no blocked executables, skipping poll");
                continue;
            }

            // T0K-RUST-019: Offload blocking process enumeration onto Tokio's blocking pool
            let _ = tokio::task::spawn_blocking(move || {
                kill_blocked_processes(&blocked_set);
            })
            .await;
        }
    })
}

/// Scan running processes and kill any whose name is in `blocked`.
#[cfg(windows)]
fn kill_blocked_processes(blocked: &HashSet<String>) {
    use sysinfo::{ProcessesToUpdate, System};
    use tracing::{info, warn};

    let self_pid = std::process::id();
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    for (pid, process) in sys.processes() {
        // T0K-RUST-003: Never terminate ourselves or PID 0/4
        let raw_pid = pid.as_u32();
        if raw_pid == 0 || raw_pid == 4 || raw_pid == self_pid {
            continue;
        }

        let Some(exe_name) = process
            .exe()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        if crate::enforcer::is_protected_or_invalid_executable(&exe_name) {
            continue;
        }

        if blocked.contains(&exe_name) {
            info!(
                pid = %pid,
                exe = %exe_name,
                "app_block: killing blocked process"
            );
            if !process.kill() {
                warn!(pid = %pid, exe = %exe_name, "app_block: failed to kill process");
            }
        }
    }
}

#[cfg(not(windows))]
fn kill_blocked_processes(blocked: &HashSet<String>) {
    // Cross-platform stub using sysinfo without Windows-specific imports
    debug!("app_block: kill_blocked_processes called on non-Windows (stub)");
    for name in blocked {
        debug!("app_block: would kill processes matching '{}'", name);
    }
}
