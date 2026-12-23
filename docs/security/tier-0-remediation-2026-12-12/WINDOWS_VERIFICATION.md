# Veyonix Tier 0 Critical Remediation — Windows Verification Status & Runbook

**Reference Findings:** `IRA-003` (Windows DPAPI & NTFS ACL Hardening), `IRA-006` (Windows Service Runtime Lifecycle)  
**Current Verification Status:** **`IMPLEMENTED_NOT_VERIFIED`** (Linux host only; no Windows machine or `x86_64-pc-windows-msvc` toolchain available locally)

---

## 1. Honest Verification Boundary

This remediation sprint executed on a Linux host (`x86_64-unknown-linux-gnu`) without Windows or a Windows cross-compilation linker. Therefore:

- **Verified locally (Linux):**
  - Cross-platform Rust logic, envelope format validation, Unix `0o700`/`0o600` atomic write + permission refusal tests, fail-closed corruption handling, SDDL policy string assertions (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`), workspace tests (`83/83`), and strict `cargo clippy --workspace --all-targets -- -D warnings`.
  - GitHub Actions CI matrix updated (`.github/workflows/ci.yml`) to build, test, and clippy-check the Rust workspace natively on `windows-latest`.
- **NOT verified locally (requires Windows host or `windows-latest` CI runner):**
  - Native Windows compilation (`#[cfg(windows)]` Win32 FFI in `dpapi.rs`, `service.rs`, `dispatcher.rs`).
  - Runtime `CryptProtectData` / `CryptUnprotectData` without `CRYPTPROTECT_LOCAL_MACHINE` under `NT AUTHORITY\SYSTEM`.
  - Runtime NTFS DACL enforcement via `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateDirectoryW`, `CreateFileW`, and `SetNamedSecurityInfoW`.
  - Real Windows Service Control Manager (`VeyonixAgent`) startup, orchestration, restart key decryption, and clean stop.

---

## 2. Mandatory Windows Acceptance Verification Runbook

Execute the following verification checklist on a staging Windows 10/11 or Windows Server host (and confirm the `rust-agent (windows-latest)` GitHub Actions job passes) **before** promoting the Windows agent beyond staging:

### Step 1 — Native Windows Build, Clippy & Unit Tests

```powershell
cd apps\agent
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --bin veyonix-agent
```

**Pass Criterion:** Zero compilation warnings/errors; all `veyonix-crypto` DPAPI & ACL tests pass natively on Windows.

### Step 2 — Windows Service Registration & First Boot (`NT AUTHORITY\SYSTEM`)

```powershell
sc.exe create VeyonixAgent binPath= "\"C:\Program Files\Veyonix\veyonix-agent.exe\" run --service --config \"C:\ProgramData\Veyonix\agent.toml\"" start= auto obj= LocalSystem
sc.exe start VeyonixAgent
sc.exe query VeyonixAgent
```

**Pass Criterion:** Service transitions `START_PENDING` -> `RUNNING`, logs show `Starting full VeyonixAgent runtime inside Windows Service`, `enforcement engine ready`, `encrypted storage engine loaded`, and Ed25519 enrollment/authentication succeeds.

### Step 3 — NTFS ACL Verification (`icacls`)

```powershell
icacls "C:\ProgramData\Veyonix"
icacls "C:\ProgramData\Veyonix\storage.key.dpapi"
```

**Pass Criterion:**

- Inheritance is disabled (`D:P`).
- Only `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` and `BUILTIN\Administrators:(OI)(CI)(F)` appear.
- `BUILTIN\Users`, `Authenticated Users`, and `Everyone` have **zero** entries.

### Step 4 — Non-Admin User Read & DPAPI Decryption Denial Test

Run under a standard non-administrator local account (`BUILTIN\Users`):

1. Attempt `Get-Content "C:\ProgramData\Veyonix\storage.key.dpapi"` -> **MUST fail with `Access is denied`**.
2. As an administrator, copy `storage.key.dpapi` to a temporary readable location for a standard user and attempt `[System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $entropy, 'CurrentUser')` and `'LocalMachine'` from the standard user session -> **BOTH MUST fail** (because the blob is bound to `NT AUTHORITY\SYSTEM` via user-scope DPAPI without `CRYPTPROTECT_LOCAL_MACHINE`, plus `VDP2` header + `VEYONIX_DPAPI_ENTROPY_V2`).

### Step 5 — Service Restart Key Persistence & Clean Stop

```powershell
sc.exe stop VeyonixAgent
sc.exe query VeyonixAgent
sc.exe start VeyonixAgent
```

**Pass Criterion:**

- Service stops cleanly with exit code `0`.
- On restart, the agent decrypts the existing `storage.key.dpapi` (does NOT re-enroll or regenerate keys), re-authenticates using its persisted Ed25519 identity, and reconnects to `/ws/v1/agent`.
- Verify `veyonix-agent.exe install` and `veyonix-agent.exe uninstall` exit with non-zero status and actionable error message.
