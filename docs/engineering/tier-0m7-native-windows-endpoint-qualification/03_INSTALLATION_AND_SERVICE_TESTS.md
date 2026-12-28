# 03 — Installation, Windows Service & Filesystem Access Control Preflight

## 1. Source Audit Findings

### 1.1 Confirmed & Remediated Preflight Defect — `T0M7-PREFLIGHT-001` (P1 — High)
- **Root Cause:** `veyonix-agent.wxs:77-83` starts `VeyonixAgent` during MSI installation (`<ServiceControl Start="install" Wait="yes" />`) using the freshly installed `C:\ProgramData\Veyonix\agent.toml` where `enrollment.token = ""`. Previously, `orchestrator.rs:510-576` treated an empty enrollment token as a permanent fatal error, causing `supervise_agent_runtime` to abort milliseconds after `ServiceState::Running`, transitioning Windows SCM to `Stopped (ServiceSpecific(1))` and triggering an endless 15-second SCM failure-restart loop (`Event ID 7024 / 7031`) and risking an `msiexec` Error 1920 startup race.
- **Remediation Implemented (`orchestrator.rs`):** When no persisted `credentials_ed25519` exist AND `enrollment.token` is empty/whitespace, `ensure_enrollment_and_auth` now logs a single structured warning and enters an explicit fail-closed standby (`await shutdown_rx.recv()`), making zero network calls and writing zero credentials. `Stop-Service`, `Start-Service`, VM reboots, and MSI uninstall exit cleanly with code `0`. Invalid non-empty enrollment tokens (HTTP `4xx`) and revoked identities continue to fail closed immediately.
- **Automated Regression Test Added:** `orchestrator::tests::unconfigured_service_stands_by_cleanly_until_shutdown_without_crash_loop`.

### 1.2 Service SCM Lifecycle Verification (`service.rs` & `main.rs`)
- `main.rs:64-76`: CLI accepts `run --service --config <FILE>`, matching WiX `ServiceInstall Arguments="run --service --config &quot;[VEYONIXDATA]agent.toml&quot;"`.
- `service.rs:64-179`:
  - Reports `StartPending` (`wait_hint: 15s`) before config/logging/storage/enforcement initialization.
  - Enters Tokio runtime context (`rt.enter()`) BEFORE `InitializedAgentRuntime::initialize(cfg)` (preventing panic when `AppBlockEnforcer` and `FocusModeEnforcer` spawn background tasks).
  - Wraps initialization and execution in `catch_unwind` so any panic transitions SCM cleanly to `Stopped` with `ServiceSpecific(1)`.
  - Reports `Running` with `STOP | SHUTDOWN` accepted only after initialization succeeds.
  - Reports `StopPending` immediately upon receiving SCM `Stop`/`Shutdown`, BEFORE draining orchestrator tasks (10s timeout).
  - Returns `ServiceSpecific(2)` on `RESTART_AGENT_REQUESTED` so Windows SCM failure recovery automatically relaunches the service after a `RESTART_AGENT` C2 command.
- `main.rs:168-169`: Normal service shutdown deliberately preserves active enforcement state across restarts/reboots.
- `logging/src/lib.rs:88-93`: Daily rolling log files (`veyonix-agent.*.log`, max `14` files) in `C:\ProgramData\Veyonix\logs\`; `EnrollmentConfig::Debug` redacts tokens (`[REDACTED]`), `DeviceIdentity::Debug` redacts PKCS#8 private key bytes, `WsConnection::Debug` redacts JWTs.

## 2. Live Windows 10 & Windows 11 Test Status (`BLOCKED`)

| Test ID | Check | Windows 10 | Windows 11 | Blocker / Notes |
|---|---|---|---|---|
| `WIN-INST-001` | Fresh `msiexec /i /l*v` install + files/config verification | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
| `WIN-SVC-001` | `VeyonixAgent` SCM config, `LocalSystem`, `Auto`, recovery, stop/start | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
| `WIN-SVC-002` | Clean VM reboot recovery + Event Viewer audit (`7024`/`7031` absent) | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
| `WIN-ACL-001` | Live `icacls` / SDDL verification on `ProgramFiles` & `ProgramData\Veyonix` | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
| `WIN-ACL-002` | Standard non-admin user (`qualuser`) write/read denial tests | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
| `WIN-LOG-001` | Secret-leakage scan of live `C:\ProgramData\Veyonix\logs\*.log` | `BLOCKED` | `BLOCKED` | No Windows 10/11 VMs provisioned |
