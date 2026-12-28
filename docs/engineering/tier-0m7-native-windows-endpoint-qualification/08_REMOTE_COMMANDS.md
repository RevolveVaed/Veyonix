# 08 — Remote Command (C2) Qualification Preflight

## 1. Source-Verified 14-Command Capability Matrix (`crates/commands/src/dispatcher.rs` & `orchestrator.rs`)

| Command Type | Agent Reported Status | Execution Mechanism | Windows 10 / 11 Live Status |
|---|---|---|---|
| `PING` | `Supported` | Returns `Pong` | `BLOCKED` |
| `GET_AGENT_STATUS` | `Supported` | Returns `agentVersion`, `policyHash`, `uptimeSecs`, 14-entry `capabilities` | `BLOCKED` |
| `REFRESH_POLICY` | `Supported` | Invokes `sync_and_apply_policy` (REST `If-None-Match` + enforcement apply) | `BLOCKED` |
| `SYNC_TELEMETRY` | `Supported` | Invokes `TelemetryFlusher::flush()` (ACK-gated WAL flush) | `BLOCKED` |
| `COLLECT_DIAGNOSTICS` | `Supported` | Offloads redacted OS/CPU/RAM/WS diagnostics (`secretsIncluded: false`) to `spawn_blocking` | `BLOCKED` |
| `ENABLE_FOCUS_MODE` | `Supported` | Bounded `60..=28800s`; constructs `FocusModeRule` (`expires_at` UTC) and applies via `EnforcementEngine` (in-memory; cleared on restart) | `BLOCKED` |
| `DISABLE_FOCUS_MODE` | `Supported` | Re-applies baseline synced policy to lift C2 focus override immediately | `BLOCKED` |
| `RESTART_AGENT` | `Supported` | Reports `SUCCEEDED` to backend FIRST, flushes telemetry & storage, exits with `ServiceSpecific(2)` so Windows SCM restarts service | `BLOCKED` |
| `LOCK_DEVICE` | `Supported` (Windows) | Session-0-aware (`resolve_lock_session_action`): calls `WTSDisconnectSession` when running in Session 0 (`LocalSystem`) and `LockWorkStation` when in session `> 0`; returns `NO_ACTIVE_CONSOLE_SESSION` when headless | `BLOCKED` |
| `UPDATE_AGENT` | `PartiallySupported` | Validates channel allowlist & calls `/api/v1/agent/updates/check`, then **explicitly returns `FAILED / UNSUPPORTED_CAPABILITY`** (`authenticodeMsiExecutionReady: false`) | `NOT IMPLEMENTED` (unattended MSI install) |
| `QUARANTINE_DEVICE` | `UnsafeToEnable` | Returns `FAILED / UNSUPPORTED_CAPABILITY` fail-closed pending WFP allowlist qualification | `NOT IMPLEMENTED` |
| `SHUTDOWN_AGENT` | `UnsafeToEnable` | Disabled by fleet safety policy (`FAILED / UNSUPPORTED_CAPABILITY`) | `NOT APPLICABLE` |
| `REFRESH_CERTIFICATE` | `Unsupported` | mTLS rotation not implemented (Ed25519 JWT active); returns `FAILED / UNSUPPORTED_CAPABILITY` | `NOT IMPLEMENTED` |
| `UPDATE_CONFIGURATION` | `Unsupported` | Signed remote config replacement not implemented; returns `FAILED / UNSUPPORTED_CAPABILITY` | `NOT IMPLEMENTED` |

## 2. Security & Integrity Controls Verified in Source
- **Tenant & RBAC Authorization:** Enforced on backend dispatch routes (`AdminDevicesController` + hierarchical RBAC + org RLS).
- **Transport Authenticity:** Commands arrive over Ed25519-JWT-authenticated `/ws/v1/agent` (with `±60s` replay-skew check and `256 KiB` frame cap) or `GET /api/v1/agent/commands/pending`.
- **Path-Traversal Guard:** `validate_path_segment_id` rejects invalid/smuggled `command_id` before any URL interpolation (`orchestrator.rs:808`).
- **Persistent Replay Protection:** `ProcessedCommands` persists the last `512` executed `command_id`s into encrypted `StorageEngine` (`namespaces::META / processed_commands`) BEFORE execution, preventing duplicate execution across WebSocket/REST fallback and service restarts.
- **Expiration Enforcement:** Past or malformed `expires_at` fails closed with `COMMAND_EXPIRED` prior to execution.
- **Execution Timeout:** Standalone dispatcher enforces a `30s` timeout (`COMMAND_TIMEOUT`).
- **Command State Monotonicity:** Backend prevents terminal command states (`SUCCEEDED`/`FAILED`) from being overwritten by late ACKs (`command-state.ts`).

## 3. Mandatory `LOCK_DEVICE` Disposable-VM Safety Protocol
1. Execute ONLY on an isolated disposable Windows 10/11 VM (`veyonix-qual-win10` / `veyonix-qual-win11`) with a verified `pre-lock-test` hypervisor snapshot.
2. Confirm an interactive user session (Session ID `>= 1`) is logged in via console/RDP so `WTSGetActiveConsoleSessionId()` returns a valid session (not `0xFFFFFFFF`), and verify `VeyonixAgent` (`LocalSystem`, Session 0) transitions the VM cleanly to the Windows lock screen via `WTSDisconnectSession`.
3. Unlock using the disposable VM test password (or revert snapshot if needed). Never invoke against a host workstation or production device.
