# Tier 0M.5 — 04: Windows Agent Service Lifecycle & DPAPI Security Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `B (Sections 3.3 & 3.4)`  
**Date:** `2026-12-28`  
**Status:** **`BLOCKED`** _(No disposable Windows 10/11 VM available on this Linux host)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Host OS:** `Linux Tonnegth 7.2.15+kali-amd64 x86_64` (no Windows VM)
- **Rust Toolchain (Linux verification only):** `rustc 1.100.1`, `cargo 1.100.1`
- **Inspected Source Modules:**
  - `apps/agent/crates/crypto/src/dpapi.rs` (`VDP2` envelope, `CryptProtectData`/`CryptUnprotectData`, `SetNamedSecurityInfoW`/`GetNamedSecurityInfoW`, `validate_windows_dacl_sddl`)
  - `apps/agent/crates/veyonix-agent/src/service.rs` (`VeyonixAgent` SCM `StartPending` -> `Running` -> `StopPending` -> `Stopped`, `catch_unwind`, `rt.enter()`, `ServiceSpecific(2)` restart trigger)

---

## 2. Test Objective

Validate on a real Windows 10/11 endpoint running under **`NT AUTHORITY\SYSTEM`**:

1. **DPAPI `VDP2` & NTFS DACL security:** Master key/device private key encrypted without `CRYPTPROTECT_LOCAL_MACHINE`, protected DACL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, standard non-admin user read/decrypt rejection, fail-closed rejection on DACL tampering or corrupted `VDP2` ciphertext, persistence across reboot, zero secrets in logs.
2. **Windows SCM lifecycle:** First install start, `Stop-Service`/`Start-Service`/`Restart-Service`, host reboot persistence, forced process crash (`Stop-Process -Force`) triggering SCM 15s auto-recovery, offline backend resilience and reconnect, graceful shutdown (`StopPending` -> `Stopped`), clean `msiexec /x` uninstall and residual service/file verification.

---

## 3. Source-Grounded Verification Completed Locally (Non-Substitutive)

- `cargo test --workspace --locked` (`130 passed, 0 failed, 1 ignored`), `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo clippy --workspace --target x86_64-pc-windows-gnu --locked -- -D warnings` all passed (`exit 0`).
- Code audit of `dpapi.rs` confirms:
  - Uses `CRYPTPROTECT_UI_FORBIDDEN = 0x1` strictly WITHOUT `CRYPTPROTECT_LOCAL_MACHINE` (`L384-L386`).
  - Wraps with magic `VDP2` and application entropy `veyonix-endpoint-agent::storage-master-key::v2` (`L38-L42`, `L54-L85`).
  - `verify_restricted_dacl` calls `GetNamedSecurityInfoW` + `validate_windows_dacl_sddl` fail-closed (`L167-L240`, `L672-L726`), rejecting inherited ACEs or trustees outside `SY`/`BA`.
- Code audit of `service.rs` confirms:
  - `catch_unwind` + `rt.enter()` prevent `StartPending` panics and guarantee `ServiceState::Stopped` with non-zero exit code on failure (`L78-L178`).
  - Reports `ServiceState::StopPending` immediately upon receiving `ServiceControl::Stop`/`Shutdown` before draining orchestrator tasks (`L120-L138`).
  - Maps `RESTART_AGENT_REQUESTED` to `ServiceExitCode::ServiceSpecific(2)` to trigger SCM restart recovery (`L162-L165`).

---

## 4. Exact Reproducible Windows 11 VM Qualification Procedure

Run inside the clean snapshot-backed **disposable Windows 11 x64 VM** (elevated PowerShell + secondary standard non-admin test user `veyonix_stduser`):

```powershell
$ErrorActionPreference = "Stop"

# 1. Verify VeyonixAgent runs as NT AUTHORITY\SYSTEM (Session 0)
$proc = Get-CimInstance Win32_Process -Filter "Name='veyonix-agent.exe'"
$owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner
Write-Host "PID=$($proc.ProcessId) SessionId=$($proc.SessionId) Owner=$($owner.Domain)\$($owner.User)"

# 2. Verify DPAPI VDP2 magic & protected DACL on key file
$keyFile = Get-ChildItem "C:\ProgramData\Veyonix" -Recurse -File | Where-Object { $_.Name -match "key|master|identity" }
foreach ($f in $keyFile) {
  $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
  $magic = [System.Text.Encoding]::ASCII.GetString($bytes[0..([Math]::Min(3, $bytes.Length-1))])
  Write-Host "FILE=$($f.FullName) MAGIC=$magic SDDL=$((Get-Acl $f.FullName).Sddl)"
}

# 3. Verify standard local user CANNOT read key file OR unprotect a copied DPAPI blob
# Run in a separate shell logged in as standard user `veyonix_stduser`:
#   Get-Content "C:\ProgramData\Veyonix\<keyfile>"  -> MUST fail Access Denied
#   If Administrator copies blob to C:\Temp\blob.bin and standard user calls
#   [System.Security.Cryptography.ProtectedData]::Unprotect(...) -> MUST fail (SYSTEM-bound DPAPI)

# 4. Corruption & DACL tamper fail-closed drill (snapshot before test!)
Stop-Service VeyonixAgent
Copy-Item $keyFile[0].FullName "$($keyFile[0].FullName).bak"
# 4a. Grant BUILTIN\Users read -> Start-Service MUST fail closed (DACL tamper rejection)
icacls $keyFile[0].FullName /grant "Users:(R)"
Start-Service VeyonixAgent -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
(Get-Service VeyonixAgent).Status   # Expect Stopped + Event Log DACL error
# Restore ACL, then corrupt 4 bytes -> Start-Service MUST fail closed without silent overwrite
Copy-Item "$($keyFile[0].FullName).bak" $keyFile[0].FullName -Force
icacls $keyFile[0].FullName /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)"

# 5. Service lifecycle: stop, start, restart, forced crash recovery (15s), reboot
Stop-Service VeyonixAgent; (Get-Service VeyonixAgent).Status      # Stopped
Start-Service VeyonixAgent; (Get-Service VeyonixAgent).Status     # Running
Restart-Service VeyonixAgent; (Get-Service VeyonixAgent).Status   # Running
Stop-Process -Name veyonix-agent -Force                           # Simulate crash
Start-Sleep -Seconds 20
(Get-Service VeyonixAgent).Status                                 # Must auto-recover to Running!
# Reboot VM: Restart-Computer -Force -> after login verify Get-Service VeyonixAgent == Running

# 6. Offline backend resilience & reconnect
# Temporarily stop backend or block backend port -> confirm service stays Running & queues telemetry
# Restore backend -> confirm automatic WebSocket/HTTP reconnect & telemetry drain

# 7. Clean uninstall & residual verification
$UninstallLog = "C:\Temp\veyonix-msi-uninstall.log"
$u = Start-Process msiexec.exe -ArgumentList "/x `"C:\Temp\veyonix-agent-0.1.0-x64.msi`" /qn /l*v `"$UninstallLog`"" -Wait -PassThru
Write-Host "MSI_UNINSTALL_EXIT_CODE=$($u.ExitCode)"
Get-Service -Name VeyonixAgent -ErrorAction SilentlyContinue      # Expect Not Found
Test-Path "C:\Program Files\Veyonix\Agent\veyonix-agent.exe"      # Expect False
```

---

## 5. Expected vs Actual Result

- **Expected Result:** Service runs cleanly in Session 0 as `NT AUTHORITY\SYSTEM`, `VDP2` key unreadable/undecryptable by standard users, fail-closed on DACL tamper or corruption, recovers automatically after forced crash within ~15s, survives host reboot and backend outage, and uninstalls cleanly (`exit 0`).
- **Actual Result:** **NOT EXECUTED — `BLOCKED`** (Windows 10/11 VM unavailable locally).
- **Pass/Fail Status:** **`BLOCKED`**

---

## 6. Relevant Logs & Limitations

- Local Rust cross-compilation & unit suite (`130 passed, 0 failed, 1 ignored`, Windows GNU strict Clippy exit `0`) passed, but Linux execution exercises the `VYX1` Unix fallback (`dpapi.rs:88-114`) rather than Win32 `CryptProtectData`/`SetNamedSecurityInfoW`.
- Real `NT AUTHORITY\SYSTEM` DPAPI and SCM lifecycle behavior remain **unverified** until executed on Windows.
