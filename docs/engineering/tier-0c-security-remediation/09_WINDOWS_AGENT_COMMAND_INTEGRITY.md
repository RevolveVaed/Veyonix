# 09 — Windows Agent Command Integrity & SCM Lifecycle (`DEF-014` & `DEF-015`)

**Status:**

- Linux workspace compilation, Clippy (`-D warnings`), formatting, and unit tests: **Fixed and verified**
- Live Windows 10/11 VM SCM, Session 0 isolation, Win32 API & DPAPI ACL runtime verification: **Blocked by external infrastructure**

---

## 1. Root Cause

### `DEF-014` — Fake Command Success & Session 0 Isolation

- Stubbed command handlers (`diagnostics`, `focus_mode`, `restart`, `sync_policy`) and `UpdateAgent` in `orchestrator.rs` previously risked reporting fake `Success` status for capabilities not yet implemented on the endpoint.
- Calling `LockWorkStation()` unconditionally inside a Session 0 Windows service fails silently or locks the wrong desktop session rather than disconnecting an interactive user session via `WTSDisconnectSession`.
- Command dispatch lacked an explicit capability manifest and reusable timeout wrapper.

### `DEF-015` — Windows SCM `StopPending` Ordering

- In `service.rs` / `main.rs`, the Windows service shutdown path needed to report `ServiceState::StopPending` to the Windows Service Control Manager (SCM) strictly **before** draining orchestrator tasks, otherwise SCM could consider the service unresponsive during graceful shutdown.

---

## 2. Implemented Remediation

- **Honest Failure on Unimplemented Handlers (`apps/agent/crates/commands/src/handlers/`):**
  - Updated `diagnostics.rs`, `focus_mode.rs`, `restart.rs`, and `sync_policy.rs` to return `CommandResult::Failure { code: "UNSUPPORTED_CAPABILITY", ... }` rather than fake `Success`.
- **Capability Manifest, Timeouts & Session 0 Fix (`apps/agent/crates/commands/src/dispatcher.rs`, `lib.rs`):**
  - Added `CommandSupportStatus` enum and `reported_capabilities()` returning an honest per-command support manifest.
  - Added `resolve_lock_session_action()` + Win32 `LockWorkStation` / `WTSDisconnectSession` dispatch logic accounting for Windows Session 0 isolation.
  - Added `dispatch_future_with_timeout()` and `dispatch_with_timeout()` helpers.
  - Exported all new types/helpers from `commands/src/lib.rs`.
  - Added 6 unit tests covering unsupported capabilities, capability reporting, timeout enforcement, and Session 0 lock-action selection.
- **Orchestrator Update Honesty (`apps/agent/crates/veyonix-agent/src/orchestrator.rs`):**
  - `UpdateAgent` now reports `FAILED` with `UNSUPPORTED_CAPABILITY` and `{ updateCheckOnly: true, installSupported: false }` instead of claiming an update installed.
- **Windows SCM Shutdown Ordering (`apps/agent/crates/veyonix-agent/src/service.rs`, `main.rs`):**
  - Added `on_stop_pending` callback firing `ServiceState::StopPending` strictly **before** draining orchestrator tasks.
  - Added unit test asserting exact event ordering `vec!["stop_pending", "orchestrator_drained"]`.

---

## 3. Verification Evidence

- **`cargo fmt --all -- --check`:** **PASS** (exit `0`)
- **`cargo clippy --workspace --all-targets --locked -- -D warnings`:** **PASS** (exit `0`)
- **`cargo test --workspace --locked`:** **PASS** (`RUST_EXIT=0`) — **`94 passed, 0 failed, 1 ignored`** across all 18 crates:
  - `veyonix-agent`: `7 passed`
  - `veyonix-commands`: `7 passed`
  - `veyonix-config`: `1 passed`
  - `veyonix-crypto`: `11 passed`
  - `veyonix-enforcement-focus`: `23 passed`
  - `veyonix-enforcement-usb`: `11 passed`
  - `veyonix-enforcement-website`: `5 passed`
  - `veyonix-policy`: `23 passed`
  - `veyonix-storage`: `3 passed`
  - `veyonix-telemetry`: `1 passed`
  - `veyonix-websocket`: `2 passed`
  - Remaining 7 crates: `0 passed, 0 failed` (`1 ignored` doc/integration test).
- **Blocked by External Infrastructure:** Native `x86_64-pc-windows-msvc` compilation, Windows SCM stop-pending timing, interactive `WTSDisconnectSession` behavior under Session 0, and DPAPI ACL runtime verification require a Windows 10/11 VM/runner.
