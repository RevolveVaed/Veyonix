# 04 — Windows Native Agent Qualification (Workstream B)

**Qualification Breakdown (Strict Separation of Evidence):**

- **Linux Host Logic & Unit Tests:** **`PASS`** (`94 passed, 0 failed, 1 ignored`, `cargo fmt --check`, `cargo clippy --locked -- -D warnings`)
- **Windows Cross-Compilation (`x86_64-pc-windows-gnu`):** **`PASS`** (strict Clippy `-D warnings` exit `0` across all 18 crates + real 64-bit PE32+ `veyonix-agent.exe` built and linked after fixing `T0D-WIN-001`)
- **Windows Native MSVC Compilation (`x86_64-pc-windows-msvc`):** **`BLOCKED`** (`ring v0.17.14` `build.rs` requires MSVC `lib.exe` on Windows / `cargo-xwin`)
- **Windows 10/11 VM Live Runtime (SCM, Session 0, DPAPI ACLs):** **`BLOCKED`** (no Windows VM available on this Linux host)

---

## 1. Real Windows-Only Defect Caught & Fixed (`T0D-WIN-001`)

Running `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` exposed a real Windows-only build failure that Linux-only CI could never detect:

- **File:** `apps/agent/crates/enforcement-usb/src/enforcer.rs:108, 121`
- **Root Cause:** Test helper functions `make_ctx` and `make_ctx_disabled_rule` were NOT annotated with `#[cfg(not(windows))]`, while all four unit tests calling them WERE gated with `#[cfg(not(windows))]`. On Windows targets, `cargo clippy --all-targets -- -D warnings` failed with `error: function make_ctx is never used (-D dead-code)` (`exit 101`), which would have broken the `windows-latest` job in `.github/workflows/ci.yml`.
- **Fix:** Annotated both helpers with `#[cfg(not(windows))]`.
- **Verification:** Re-ran `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` → **exit `0`**; built `veyonix-agent.exe`:
  ```text
  target/x86_64-pc-windows-gnu/debug/veyonix-agent.exe: PE32+ executable for MS Windows 5.02 (console), x86-64, 21 sections (249M debug)
  ```
  This proves all Win32 FFI declarations (`crypt32`: `CryptProtectData`/`CryptUnprotectData`; `advapi32`: SDDL & `GetNamedSecurityInfoW`/`SetNamedSecurityInfoW`; `kernel32`: `CreateDirectoryW`/`CreateFileW`/`MoveFileExW`/`ProcessIdToSessionId`/`WTSGetActiveConsoleSessionId`; `user32`: `LockWorkStation`; `wtsapi32`: `WTSDisconnectSession`; `windows-service` 0.7.0; `winreg` 0.52.0) typecheck, pass strict Clippy, and resolve against Windows import libraries.

---

## 2. Static & Cross-Compiled Audit of Windows Modules

1. **Windows SCM (`apps/agent/crates/veyonix-agent/src/service.rs`):**
   - Registers `ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Interrogate`.
   - Reports `StartPending` (`wait_hint: 15s`) before config/logging/DPAPI/storage initialization.
   - Honors early stop received before `Running`.
   - Reports `ServiceState::StopPending` (`checkpoint: 1, wait_hint: 15s`) via `on_stop_pending` callback **before** draining orchestrator tasks (`DEF-015`).
   - Unconditionally transitions to `ServiceState::Stopped` (`Win32(0)` on success, `ServiceSpecific(1)` on error).
2. **Session 0 Isolation (`apps/agent/crates/commands/src/dispatcher.rs`):**
   - Queries `ProcessIdToSessionId` + `WTSGetActiveConsoleSessionId`.
   - Session `> 0` → `LockWorkStation()`.
   - Session `0` with active console session → `WTSDisconnectSession(NULL, session_id, 0)`.
   - Session `0` with no active console (`0` or `0xFFFF_FFFF`) → returns honest `Failure { code: "NO_ACTIVE_CONSOLE_SESSION" }` (never fake `Success`).
   - _Residual multi-session note:_ `WTSGetActiveConsoleSessionId` targets the active physical console session; multi-RDP session enumeration (`WTSEnumerateSessionsW`) is not implemented and should be evaluated if multi-user RDS hosts are targeted.
3. **DPAPI & NTFS ACLs (`apps/agent/crates/crypto/src/dpapi.rs`):**
   - Uses `CRYPTPROTECT_UI_FORBIDDEN` **without** `CRYPTPROTECT_LOCAL_MACHINE`, bound with `VEYONIX_DPAPI_ENTROPY_V2` and `VDP2` envelope magic.
   - Zeroizes decrypted Win32 `LocalAlloc` buffers with `ptr::write_bytes(..., 0, len)` before `LocalFree`.
   - Protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` disables ACE inheritance and permits only `SY` (`S-1-5-18`) and `BA` (`S-1-5-32-544`), validated fail-closed on read via `GetNamedSecurityInfoW` + `validate_windows_dacl_sddl`.
4. **Command Integrity (`apps/agent/crates/commands/src/` & `orchestrator.rs`):**
   - All 11 unimplemented/stubbed commands return `UNSUPPORTED_CAPABILITY` (never fake `Success`); `reported_capabilities()` accurately reports `Supported` / `PlatformRestricted` / `Unsupported`; `dispatch_future_with_timeout` returns `COMMAND_TIMEOUT`.

---

## 3. Windows Qualification Evidence Matrix

| Category                                | Test / Check                                                                                    | Evidence Level                           | Result        |
| --------------------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------- | ------------- |
| Cross-platform logic                    | 94 Rust workspace tests (`crypto`, `commands`, `policy`, `agent`, `websocket`, `enforcement-*`) | Linux runtime                            | **`PASS`**    |
| Windows FFI & `#[cfg(windows)]` lint    | `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` | Linux → Windows GNU cross-compile        | **`PASS`**    |
| Windows PE32+ executable link           | `cargo build --bin veyonix-agent --target x86_64-pc-windows-gnu --locked`                       | Linux → Windows GNU cross-link           | **`PASS`**    |
| Native MSVC build                       | `cargo check --workspace --all-targets --target x86_64-pc-windows-msvc --locked`                | Linux host (`lib.exe` absent for `ring`) | **`BLOCKED`** |
| SCM install/start/stop/restart/recovery | Live `sc.exe` / Windows SCM `StopPending` trace on Windows 10/11                                | Windows VM required                      | **`BLOCKED`** |
| Session 0 `WTSDisconnectSession`        | Active console, no console, disconnected console, permission failure                            | Windows VM required                      | **`BLOCKED`** |
| DPAPI & NTFS ACL enforcement            | `NT AUTHORITY\SYSTEM` vs non-admin standard user read/decrypt rejection, tampered ACL rejection | Windows VM required                      | **`BLOCKED`** |

---

## 4. Windows VM Qualification Runbook (To Close Blocked Gates)

On a disposable Windows 10/11 x64 VM with Visual Studio Build Tools (MSVC) and Rust stable:

1. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` (native `x86_64-pc-windows-msvc`).
2. Install service under `NT AUTHORITY\SYSTEM` (`sc.exe create VeyonixAgent binPath= "..." start= auto`), start service, verify `C:\ProgramData\Veyonix` SDDL via `icacls` (`SYSTEM:(OI)(CI)F`, `Administrators:(OI)(CI)F`, inheritance disabled).
3. Attempt to read/unprotect stored key file as a non-admin `BUILTIN\Users` account (must fail with Access Denied AND `CryptUnprotectData` failure on copied blob).
4. Issue `LOCK_DEVICE` command from Session 0 with an active console user (verify lock screen activates) and with no logged-in console user (verify `NO_ACTIVE_CONSOLE_SESSION`).
5. Run `sc.exe stop VeyonixAgent` and inspect service state transition log confirming `STOP_PENDING` precedes orchestrator drain and exits `0`.
