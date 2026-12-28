# 05 — Windows Endpoint Agent Qualification (`DEF-003`)

**Mission ID:** `VEYONIX-T0B-RG-01`
**Defects:** `DEF-003` (P0 — **BLOCKED**), `DEF-013` (P0 — **FIXED locally**), `DEF-014` (P1 — **OPEN**), `DEF-015` (P2 — **OPEN**)
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

Because this host is Linux `x86_64` with only `x86_64-unknown-linux-gnu` installed (`rustup target list --installed`), **Windows compilation (`x86_64-pc-windows-msvc`), Windows CI integration tests, and live Windows VM testing under `NT AUTHORITY\SYSTEM` were NOT executed (`DEF-003` remains BLOCKED).**

However, exhaustive line-by-line auditing of **every `#[cfg(windows)]` block across all 18 crates** uncovered **3 real Windows-specific defects** previously missed on Linux:

1. **`DEF-013` (P0 — RESOLVED IN THIS SESSION):** `apps/agent/crates/enforcement-app/src/monitor.rs` called `info!` (line 57) and `warn!` (line 63) inside `#[cfg(windows)] fn kill_blocked_processes` without importing them (removed from line 7 during prior Linux clippy cleanup). **Guaranteed Windows compilation failure.** Fixed by adding `use tracing::{info, warn};` inside the `#[cfg(windows)]` function; verified clean on Linux (`cargo fmt`, `cargo clippy --locked -- -D warnings`, `cargo test --locked`).
2. **`DEF-014` (P1 — OPEN):** `apps/agent/crates/commands/src/dispatcher.rs:34-53` executes `rundll32.exe user32.dll,LockWorkStation` from the Windows service running as `NT AUTHORITY\SYSTEM` in **Session 0**. Due to **Windows Session 0 Isolation**, `LockWorkStation` cannot lock interactive user desktops in Session 1+.
3. **`DEF-015` (P2 — OPEN):** `apps/agent/crates/veyonix-agent/src/service.rs:110-124` sends `ServiceState::StopPending` to Windows SCM _after_ `runtime.run(Some(shutdown_rx)).await` returns rather than immediately upon receiving `ServiceControl::Stop`/`Shutdown` before graceful drain begins.

---

## Investigation Scope

- Complete inventory of every `#[cfg(windows)]` and `#[cfg(not(windows))]` block across all 18 crates.
- Windows SCM lifecycle audit (`crates/veyonix-agent/src/service.rs:1-153`).
- Windows DPAPI & NTFS DACL / Win32 FFI audit (`crates/crypto/src/dpapi.rs:1-1006` — **100% of all `unsafe` blocks in the entire workspace**).
- Windows endpoint enforcement audit (`crates/commands/src/dispatcher.rs`, `crates/enforcement-app/src/monitor.rs`, `crates/enforcement-website/src/hosts.rs`, `crates/enforcement-usb/src/{registry,enforcer}.rs`, `crates/config/src/lib.rs`).
- 3-layer Windows testing strategy design.

---

## Actual Findings

### 1. Complete `#[cfg(windows)]` Inventory

| Crate / File                              | Lines                                       | Purpose                                                                         | Audit Status                                                                    |
| ----------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `crates/veyonix-agent/src/service.rs`     | `1–153`                                     | SCM registration, status transitions, config/log/runtime startup                | **`DEF-015` (P2)** (`StopPending` ordering)                                     |
| `crates/crypto/src/dpapi.rs`              | `53–85, 122–125, 269–272, 298–301, 376–892` | `CryptProtectData`/`CryptUnprotectData` (`VDP2`), `advapi32`/`kernel32` ACL FFI | Sound design; minor hardening notes below                                       |
| `crates/enforcement-app/src/monitor.rs`   | `41–67`                                     | `sysinfo` process scan & `process.kill()`                                       | **`DEF-013` (P0) FIXED** (missing `info`/`warn` imports)                        |
| `crates/commands/src/dispatcher.rs`       | `34–53`                                     | `Command::LockDevice` via `rundll32.exe`                                        | **`DEF-014` (P1)** (Session 0 Isolation bug)                                    |
| `crates/enforcement-website/src/hosts.rs` | `23–27`                                     | `%SystemRoot%\System32\drivers\etc\hosts` atomic update                         | Hardening notes: fixed temp filename, AV/Dnscache locking, ACL preservation     |
| `crates/enforcement-usb/src/registry.rs`  | `34–82`                                     | `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start` (`3`↔`4`)                | Hardening notes: add `KEY_WOW64_64KEY`; doesn't unmount already-attached drives |
| `crates/config/src/lib.rs`                | `159–179`                                   | Windows default data/log directories                                            | Verified clean                                                                  |

### 2. Windows Service Control Manager (`service.rs`)

- Service name: `"VeyonixAgent"`. Startup sequence correctly sets `StartPending` (`checkpoint=1`, `wait_hint=15s`), runs `InitializedAgentRuntime::initialize(cfg)` (config, logging, DPAPI/ACL storage key, encrypted sled DB, orchestrator), checks early `shutdown_rx.try_recv()`, then sets `Running` accepting `STOP | SHUTDOWN`.
- Early failure unconditionally sets `ServiceState::Stopped` with `ServiceExitCode::ServiceSpecific(1)`.
- **`DEF-015` (P2):** On `ServiceControl::Stop`/`Shutdown`, the event handler only calls `shutdown_tx.try_send(())`. `ServiceState::StopPending` (`service.rs:116-122`) is emitted **after** `runtime.run(Some(shutdown_rx)).await` returns — meaning if draining takes >15–30s, SCM may think the service is hung or still `Running`. Move `StopPending` into the shutdown path immediately upon waking before draining tasks.
- **Note:** `sc.exe failure` recovery actions (restart on crash) are installer concerns not defined in Rust code and must be verified in MSI/WiX/NSIS deployment specs.

### 3. Windows DPAPI & Win32 FFI (`crates/crypto/src/dpapi.rs`)

- **Protection scope:** Uses `CRYPTPROTECT_UI_FORBIDDEN (0x1)` and **explicitly omits `CRYPTPROTECT_LOCAL_MACHINE (0x4)`**, binding ciphertext strictly to `NT AUTHORITY\SYSTEM` (`LocalSystem`) with entropy `VEYONIX_DPAPI_ENTROPY_V2` and magic `VDP2`. Standard local users (`BUILTIN\Users`) cannot decrypt offline copies.
- **SDDL policy:** `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` — protected DACL disabling inheritance, granting Full Control solely to `SY` (`S-1-5-18`) and `BA` (`S-1-5-32-544`). Virtual Service Accounts (`NT SERVICE\VeyonixAgent`) are explicitly documented as unsupported.
- **FFI safety notes (all 25 `unsafe` calls in workspace live here):**
  - `OwnedSecurityDescriptor` and `OwnedHandle` RAII wrappers cleanly call `LocalFree`/`CloseHandle`.
  - `windows_dpapi::unprotect` (`dpapi.rs:506`) zeroes plaintext with `ptr::write_bytes` before `LocalFree`; note LLVM can theoretically optimize away non-volatile `write_bytes` before `LocalFree` — prefer `RtlSecureZeroMemory` or `zeroize` volatile write.
  - `verify_restricted_dacl` (`dpapi.rs:714-723`) checks `sddl_len` and searches for NUL terminator cleanly before decoding UTF-16 and calling `LocalFree`.
  - **Reparse point / symlink gap:** `CreateFileW` / `GetNamedSecurityInfoW` do not pass `FILE_FLAG_OPEN_REPARSE_POINT` to reject junction/symlink attacks on the secret file path (partially mitigated by restricted parent directory DACL).
  - **Unelevated dev-shell caveat:** Running `cargo test` as an unelevated standard Windows user will fail DACL tests unless the process holds `BA`/`SY` privilege.

### 4. Endpoint Enforcement & NTFS Behavior

- **`Command::LockDevice` (`DEF-014`, P1):** `rundll32.exe user32.dll,LockWorkStation` fails silently or locks the wrong station from Session 0 `SYSTEM`. Remediation: enumerate active interactive session(s) via `WTSEnumerateSessionsW`, obtain user token (`WTSQueryUserToken`), or use an authenticated tray helper / `CreateProcessAsUserW` on `WinSta0\Default`.
- **Stubbed commands in `dispatcher.rs:63-88`:** `QuarantineDevice`, `UpdateAgent`, `RefreshCertificate`, and `UpdateConfiguration` currently return `CommandResult::Success` without executing endpoint actions (security misrepresentation risk — should return `UNIMPLEMENTED` or real implementations before production).
- **`hosts.rs:105-111`:** Uses fixed temp path `.hosts.veyonix.tmp` (collision risk if invoked concurrently), relies on `std::fs::rename` (which maps to `MoveFileExW(REPLACE_EXISTING)` and can fail with `ERROR_SHARING_VIOLATION` if Windows Defender or `Dnscache` holds an open handle — needs bounded retry), and should verify preserved `System32\drivers\etc` ACLs after replace.
- **`registry.rs:66-75`:** Toggles `USBSTOR\Start` `3`↔`4`, which prevents _new_ mass-storage mounts but does not eject/disable already-mounted USB drives. Also pass `KEY_WOW64_64KEY` explicitly.

### 5. Three-Layer Windows Testing Strategy

| Layer                                                    | Description                                                                                                                                                                                                                                                                                                                                  | Execution Status                                |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| **Layer 1: Windows Compile-Time & Unit CI**              | `windows-latest`: `cargo fmt --check`, `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings` on `x86_64-pc-windows-msvc`                                                                                                                                                                       | **NOT EXECUTED** (requires GitHub Actions push) |
| **Layer 2: Windows CI Elevated Integration Tests**       | Elevated runner verifying DPAPI `VDP2` roundtrip, `apply_restricted_dacl`, `verify_restricted_dacl` tamper rejection (adding `BU` ACE must fail closed), `hosts.rs` atomic replace with `VEYONIX_TEST_HOSTS_PATH`                                                                                                                            | **NOT EXECUTED**                                |
| **Layer 3: Live Windows 11 / Server 2022 VM Acceptance** | Install `veyonix-agent.exe` via `sc.exe create VeyonixAgent binPath= "... run --service" obj= LocalSystem`; verify `StartPending → Running → StopPending → Stopped`, failure exit code `1` on bad config, cross-user DPAPI decryption denial from standard `BUILTIN\Users` account, `sc.exe failure` recovery, and `LockDevice` in Session 1 | **BLOCKED** (no Windows VM available)           |

---

## Evidence References

- Fix applied & verified: `apps/agent/crates/enforcement-app/src/monitor.rs:41-45`; Linux verification log `steps/3474/output.txt` (`FMT_EXIT=0`, `CLIPPY_EXIT=0`, `TEST_EXIT=0`, `88` passed, `1` ignored).
- `#[cfg(windows)]` & `unsafe` scan: `steps/3373/output.txt` + full reads of `dpapi.rs`, `service.rs`, `dispatcher.rs`, `monitor.rs`, `hosts.rs`, `registry.rs`, `enforcer.rs`.

---

## Relevant Files and Source Locations

- `apps/agent/crates/enforcement-app/src/monitor.rs:7,41-67` (`DEF-013` fixed)
- `apps/agent/crates/commands/src/dispatcher.rs:34-88` (`DEF-014` + stub commands)
- `apps/agent/crates/veyonix-agent/src/service.rs:1-153` (`DEF-015`)
- `apps/agent/crates/crypto/src/dpapi.rs:1-1006`
- `apps/agent/crates/enforcement-website/src/hosts.rs:23-27,104-114`
- `apps/agent/crates/enforcement-usb/src/registry.rs:34-82`

---

## Commands Executed

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rustup target list --installed    # x86_64-unknown-linux-gnu only
cargo fmt --all -- --check        # FMT_EXIT=0
cargo clippy --workspace --all-targets --locked -- -D warnings   # CLIPPY_EXIT=0
cargo test --workspace --locked   # TEST_EXIT=0 (88 passed, 0 failed, 1 ignored)
```

---

## Results

- `DEF-013` (`monitor.rs` Windows compile bug): **Fixed locally**, Linux workspace checks remain `0` errors.
- Windows `x86_64-pc-windows-msvc` compile/clippy/test: **NOT EXECUTED / BLOCKED** (`DEF-003`).
- Live Windows VM `NT AUTHORITY\SYSTEM` acceptance: **BLOCKED** (`DEF-003`).

---

## Limitations

- Cannot compile `#[cfg(windows)]` code or call Win32 APIs (`crypt32`, `advapi32`, `kernel32`, SCM, `winreg`) on Linux `x86_64`.

---

## Recommendations

1. Push to a review branch to execute `.github/workflows/ci.yml` `rust-agent (windows-latest)` job (update `ci.yml` to add `--locked`).
2. Fix `DEF-014` (`LockDevice` Session 0 → interactive session helper) and stop returning fake `Success` for stubbed commands in `dispatcher.rs`.
3. Fix `DEF-015` (emit `ServiceState::StopPending` immediately upon `Stop`/`Shutdown` control event).
4. Harden `dpapi.rs` (`RtlSecureZeroMemory`/volatile zeroing + `FILE_FLAG_OPEN_REPARSE_POINT`), `hosts.rs` (random temp suffix + bounded retry), and `registry.rs` (`KEY_WOW64_64KEY`).
5. Execute Layer 3 live Windows VM acceptance checklist before declaring endpoint GA.

---

## Acceptance Criteria

- [x] Every `#[cfg(windows)]` block across all 18 crates audited.
- [x] `DEF-013` fixed and Linux workspace checks pass.
- [ ] `windows-latest` CI compiles, passes `cargo clippy --workspace --all-targets --locked -- -D warnings`, and passes `cargo test --workspace --locked`.
- [ ] Live Windows VM under `NT AUTHORITY\SYSTEM` passes SCM lifecycle, failure exit codes, DPAPI cross-user denial, and NTFS DACL tamper rejection (`DEF-003`).
