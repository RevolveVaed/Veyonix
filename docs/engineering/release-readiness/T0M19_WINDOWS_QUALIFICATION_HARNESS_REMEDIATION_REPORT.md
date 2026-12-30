# VEYONIX T0M.19 — Windows Qualification Harness Remediation & RG-08 Verification Report

- **Mission ID:** `VEYONIX-T0M.19`
- **Repository:** `RevolveVaed/Veyonix` (SHA-256 Git object format, public, personal `User` owner)
- **Pull Request:** [#8 — T0M.19: Fix Windows Q05 ACL Identity Resolution and Harden Q01-Q22 Harness](https://github.com/RevolveVaed/Veyonix/pull/8) (`OPEN`, unmerged)
- **Working Branch:** `fix/windows-qualification-q05-acl-resilience`
- **Base Branch:** `main`
- **Starting `main` SHA:** `e936d37d4c57f68957fca43eb1843a0827d8e526fc2236b512ea05b7f0b4126f`
- **Final `main` SHA:** `e936d37d4c57f68957fca43eb1843a0827d8e526fc2236b512ea05b7f0b4126f` (unchanged — PR #8 remains `OPEN` pending owner merge)
- **Engineering Verdict:** **`T0M.19 PARTIALLY VERIFIED — RG-08 REMAINS PENDING`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

> **Release & Gate Integrity Notice:** PR #8 achieved a complete, verified **22/22 (`Q01`–`Q22`) PASS** on live hosted Microsoft Windows Server 2025 Datacenter (`10.0.26100`, `ProductType: 3`) in Run `52694197466` (Artifact `18217371912`) alongside **9/9** passing mandatory `Veyonix CI` checks in Run `52694197412`. Because PR merging is reserved strictly for the repository owner, Phase 7 post-merge `workflow_dispatch` on `main` has not yet executed; accordingly, **`RG-08` remains `PENDING`** until PR #8 is merged and qualified on `main`. Passing Windows Server qualification (`ProductType: 3`) never satisfies `RG-09` (Windows 10/11 client VMs, `ProductType: 1`).

---

## 1. Mission Summary

`VEYONIX-T0M.19` diagnosed and remediated the Windows qualification harness failures originally exposed by `main` Run `52530067601` (`Q05` `IdentityNotMappedException`), hardened independent `Q05`–`Q09` execution and structured JSON validation, guaranteed `Q04`/`Q22` MSI cleanup under `try/finally` without enabling automatic pre-clean, added cross-platform and genuine Windows PowerShell 5.1/7 regression tests, and resolved two additional harness defects (`Q09` `storage.data_dir` collision with the live `LocalSystem` service and `Q12`–`Q21` `icacls.exe` missing second `/grant:r` switch) uncovered when live Windows Server 2025 execution progressed past `Q05` for the first time.

No security assertion, ACL allowlist, forbidden SID check, reparse-point check, trust/policy verification check, or `-AllowPreClean = $false` safety guard was weakened or bypassed.

---

## 2. Starting and Final `main` SHA

- **Starting `origin/main` SHA:** `e936d37d4c57f68957fca43eb1843a0827d8e526fc2236b512ea05b7f0b4126f` (PR #7 merge commit)
- **Final `origin/main` SHA:** `e936d37d4c57f68957fca43eb1843a0827d8e526fc2236b512ea05b7f0b4126f` (identical — zero unauthorized pushes, merges, or branch-protection changes)
- **Protected Branch Governance (`RG-02`):** Unchanged (`protected: true`, 9 mandatory checks pinned to GitHub Actions `app_id: 15368`, `strict: true`, `enforce_admins: true`, `allow_force_pushes: false`, `allow_deletions: false`, `rulesets: []`).

---

## 3. Exact Root Cause of Original Q05 Failure (and Secondary Harness Defects Exposed)

### 3.1 Original `Q05` Failure (`main` Run `52530067601`, Job `162520941657`, Artifact `18146739874`)

In `scripts/windows/qualification/Test-NtfsDacls.ps1` (line 191 before remediation), `Test-InstallDirNonUserWritable` called:

```powershell
$sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
```

on every `FileSystemAccessRule` returned by `(Get-Acl -LiteralPath "C:\Program Files\Veyonix\Agent").Access`. Because `$ErrorActionPreference = "Stop"` was active and no `try/catch` boundary isolated `Q05`–`Q09`, translating an unmappable `NTAccount` / AppContainer / Capability / service identity threw:

```text
System.Security.Principal.IdentityNotMappedException: Some or all identity references could not be translated.
```

That unhandled exception terminated `Test-NtfsDacls.ps1` mid-check before `Q06`–`Q09` ran, crashed `Invoke-VeyonixWindowsQualification.ps1` before `Q10`–`Q21`, `Q04` MSI uninstall, `Q22` leftover verification, or `windows-server-qualification-report.json` generation could execute, leaving `VeyonixAgent` installed on the runner.

### 3.2 Secondary Harness Defects Exposed on First Full Live Execution (PR #8 Run `52692025788`)

Once `Q05`–`Q08` passed on live Windows Server 2025 in PR #8 Run `52692025788` (Artifact `18217091742`, 11/22 PASS, 11/22 FAIL), `Q09` and `Q12`–`Q21` executed against the live MSI-installed `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` for the first time and exposed two genuine harness defects (zero product defects):

1. **`Q09` (`Test-NtfsDacls.ps1`):** The isolated Q09 test config (`$realCfg`) omitted `[storage] data_dir` and `[logging] log_dir`. Because `Q01` starts `VeyonixAgent` as `NT AUTHORITY\LocalSystem` (`<ServiceControl Start="install" />`), `C:\ProgramData\Veyonix\data\storage.key.dpapi` (user-scoped LocalSystem DPAPI blob) and `veyonix_db` (locked by the running service) already existed when `Q09` ran as `runneradmin`. `veyonix-agent.exe diagnostics --config $realCfg` defaulted `data_dir` to `C:\ProgramData\Veyonix\data` and failed opening the service's DPAPI key / locked `sled` database (`baseline=1`). **Fix:** `New-IsolatedQ09ConfigContent` configures isolated temp `data_dir` and `log_dir` paths inside `$tmpRoot` and writes BOM-free UTF-8, while preserving `allow_test_keys = false` and exact symlink/junction rejection checks.
2. **`Q12`–`Q21` (`Test-TrustAndPolicyLifecycle.ps1`):** `Set-SyBaOnlyAcl` invoked `icacls.exe $Path /inheritance:r /grant:r *S-1-5-18:(F) *S-1-5-32-544:(F)` without a second `/grant:r` switch before `*S-1-5-32-544:(F)` and without `/reset` to purge explicit inherited-derived ACEs. As a result, `BUILTIN\Administrators` (`runneradmin`) did not receive the intended protected `SY`+`BA`-only DACL, causing every `--config $cfgPath` command with `enforce_config_permissions = true` to fail closed (`ExitCode=1`). **Fix:** `Set-SyBaOnlyAcl` resets explicit ACEs (`icacls.exe $Path /reset`), applies `/inheritance:r` with explicit `/grant:r "*S-1-5-18:(F)"` and `/grant:r "*S-1-5-32-544:(F)"`, verifies the resulting protected SDDL (`D:P...`), writes BOM-free UTF-8, and surfaces sanitized non-secret stderr excerpts on any unexpected failure.

---

## 4. Why Original Identity Resolution Was Unreliable

1. `Get-Acl` exposes `.Access` as `FileSystemAccessRule` objects whose `.IdentityReference` defaults to `NTAccount` display names rather than raw binary SIDs.
2. Calling `.Translate([SecurityIdentifier])` forces a Windows Local Security Authority (LSA) name-to-SID lookup (`LsaLookupNames2`) that frequently fails with `IdentityNotMappedException` on default `%ProgramFiles%` DACLs in Windows Server 2025 and Windows 10/11 — specifically for `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES` (`S-1-15-2-1`), `ALL RESTRICTED APPLICATION PACKAGES` (`S-1-15-2-2`), capability SIDs (`S-1-15-3-*`), virtual service SIDs (`NT SERVICE\TrustedInstaller`), or unmapped/orphaned SIDs.
3. Calling `.Translate` unguarded under `$ErrorActionPreference = "Stop"` converted a normal OS metadata characteristic into a fatal harness crash.

---

## 5. Selected Identity-Resolution Design & Technical Justification

`scripts/windows/qualification/Test-NtfsDacls.ps1` now implements a layered, SID-first, fail-closed design:

1. **Primary Path — Approach C (`GetSecurityDescriptorBinaryForm()` + `RawSecurityDescriptor`):**
   - Extracts the raw self-relative binary security descriptor directly from `FileSystemSecurity` and parses its `DiscretionaryAcl` via `System.Security.AccessControl.RawSecurityDescriptor`.
   - Reads `CommonAce.SecurityIdentifier.Value` (`S-1-...`) directly from binary ACE structures with **zero LSA name translation**, eliminating `IdentityNotMappedException` completely on `%ProgramFiles%`, AppContainer, capability, service, and orphaned SIDs.
   - Evaluates write/modify/delete/control rights using a 64-bit unsigned Win32 bitmask (`0x520D0156L`, covering `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `MAXIMUM_ALLOWED`, `GENERIC_ALL`, and `GENERIC_WRITE`) to prevent PowerShell 5.1 signed `Int32` overflow.
   - Detects `NULL` DACLs (`ControlFlags` / `$null -eq $rsd.DiscretionaryAcl`) and unsupported non-Deny ACE types (e.g., callback or object ACEs) and fails **closed**.
2. **Secondary Fallback Path — Approach A/B (`GetAccessRules($true, $true, [SecurityIdentifier])` + `Resolve-AclIdentitySid`):**
   - Used only when binary descriptor extraction is unavailable (e.g., synthetic cross-platform tests or non-standard ACL objects).
   - Requests `SecurityIdentifier` references directly without `NTAccount` translation, accepts already-SID strings (`^S-1-\d+(-\d+)*$`), and wraps any `NTAccount.Translate([SecurityIdentifier])` call in an explicit `try/catch` that **never skips** failures: unresolved Allow ACEs are recorded in `unresolvedIdentities` and fail closed.

---

## 6. Security Semantics Preserved

- **`Q05` (`%ProgramFiles%\Veyonix\Agent`):** Denies write/modify/delete/ownership/generic-write/maximum-allowed access to all forbidden unprivileged SIDs (`S-1-1-0`, `S-1-5-11`, `S-1-5-32-545`, `S-1-5-7`, `S-1-5-32-546`, plus newly enforced AppContainer SIDs `S-1-15-2-1` and `S-1-15-2-2`). Read/execute (`RX`, `0x1200a9`) for `Users` or AppContainer remains permitted; explicit `Deny` ACEs are respected without relaxing allow checks; any unresolved Allow ACE with write rights, NULL DACL, or unsupported non-Deny ACE **fails closed**.
- **`Q06`–`Q08` (`%ProgramData%\Veyonix\trust`, `agent.toml`, `%ProgramData%\Veyonix`):** Enforces protected DACL (`SE_DACL_PROTECTED`, inheritance disabled), forbids inherited Allow ACEs, restricts Allow ACEs strictly to `NT AUTHORITY\SYSTEM` (`S-1-5-18`) and `BUILTIN\Administrators` (`S-1-5-32-544`), requires at least one authorized Allow ACE, rejects any unresolved Allow ACE or unsupported non-Deny ACE, and records `RawSecurityDescriptor`, `icacls`, and `Get-Acl` SDDL evidence.
- **`Q09` (Live Reparse-Point Rejection):** Executes the live MSI-installed `veyonix-agent.exe` against a real config (must exit `0`), an NTFS file symlink (must exit non-zero), and an ancestor NTFS directory junction (must exit non-zero). Fails closed if the binary is missing or is itself a reparse point.
- **`Q12`–`Q21` (Installed-Binary Trust & Policy Lifecycle):** Strictly maintains `enforce_config_permissions = true` and `allow_test_keys = false`, verifying DPAPI+AES-GCM storage, RFC 8032 key rejection, first-boot provisioning, silent-overwrite rejection, trust-bundle rotation (`v1 -> v2`), key revocation (`v3`), signed `VEYONIX-POLICY-ENVELOPE-V1` delivery, unauthorized downgrade rejection vs. authorized rollback, offline LKG restoration, reconnection sync (`v4`), and invalid/wrong-org/rollback bundle rejection with zero private key persistence or leakage.
- **Pre-Clean & OS Classification Guards:** `-AllowPreClean` remains `$false` by default (never mutating pre-existing installations); Windows Server (`ProductType: 3`) is strictly classified as `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION` (`satisfiesWindows10Or11ClientGate: false`).

---

## 7. Q05–Q09 Exception-Isolation Implementation

1. **`Test-NtfsDacls.ps1`:** Wraps `Test-InstallDirNonUserWritable` (`Q05`), `Test-StrictSyBaDacl` (`Q06`, `Q07`, `Q08`), and `Test-ReparsePointRejectionCheck` (`Q09`) in independent `try/catch` blocks so a failure in one check never suppresses remaining checks and valid JSON is always emitted on stdout alongside a non-zero exit code when any check fails.
2. **`Invoke-VeyonixWindowsQualification.ps1`:**
   - `Invoke-IsolatedChildPowerShellScript` executes child suites (`Test-NtfsDacls.ps1` and `Test-TrustAndPolicyLifecycle.ps1`) in isolated child PowerShell processes with Win32 space-safe argument quoting (`Format-WindowsStartProcessArg`), PowerShell 5.1 StrictMode-safe OS detection, and separate stdout/stderr/exit-code capture (`q05-q09-dacl-stderr.log`, `q12-q21-lifecycle-stderr.log`).
   - `Convert-ValidatedChildCheckRecords` enforces strict schema integrity: every expected check ID must appear exactly once, statuses are restricted to `PASS`/`FAIL`/`SKIPPED`/`BLOCKED`, malformed JSON or empty stdout marks every expected check `FAIL`, missing records emit `MISSING_CHECK_RECORD`, duplicate records emit `DUPLICATE_CHECK_RECORD`, and a non-zero child exit code when all parsed records claim `PASS` triggers `CHILD_INTEGRITY_VIOLATION` fail-closed.

---

## 8. Q04/Q22 Cleanup Behavior

`Invoke-QualificationLifecycleWithGuaranteedCleanup` wraps the post-install qualification body in a deterministic `try/finally` lifecycle:

- If `Q01` installs (or leaves a partial binary/service/registry entry), the `finally` block **always** runs `Q04` (`msiexec /x`) and `Q22` (post-uninstall leftover binary and service inspection), even when intermediate checks fail or throw.
- If `Q01` never installs anything — or if the `-AllowPreClean = $false` safety gate blocks due to a pre-existing installation — cleanup is **not** run and pre-existing state is untouched.
- **Live Proof on Both Failure & Success Runs:**
  - Failed intermediate PR #8 Run `52692025788` (11/22 failed on Q09 & Q12–Q21): `cleanupGuaranteed: true`, `Q04` `PASS` (`msiexec /x exit=0`), `Q22` `PASS` (`binaryPresent=False; servicePresent=False`).
  - Final passing PR #8 Run `52694197466` (22/22 passed): `cleanupGuaranteed: true`, `Q04` `PASS` (`msiexec /x exit=0`, `q04-uninstall.log` `93,922` bytes), `Q22` `PASS` (`binaryPresent=False; servicePresent=False; programDataPresent=True`).

---

## 9. PowerShell Compatibility Evidence

| Runtime Environment                                         | Verification Scope                                                                                                                                             | Result                                         |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| **Genuine Windows PowerShell 5.1** (`powershell.exe` on CI) | AST parse of all 6 `.ps1` scripts; `Verify-AuthenticodeAndRelease.ps1` fail-closed; `Test-NtfsDacls.ps1` on real `%ProgramFiles%`; `Test-QualificationHarness` | **PASS** (15/15 harness cases + live Q05 PASS) |
| **Genuine Windows PowerShell 7** (`pwsh.exe` on CI)         | `Test-QualificationHarness.ps1` (including genuine `RawSecurityDescriptor` SDDL + real `%ProgramFiles%`); live Q01–Q22 qualification harness Run `52694197466` | **PASS** (15/15 harness cases + 22/22 Q01–Q22) |
| **Linux PowerShell 7.6.6** (`pwsh` local Kali verification) | AST parse of all 6 `.ps1` scripts; cross-platform `Test-QualificationHarness.ps1`                                                                              | **PASS** (13/13 cross-platform cases)          |

---

## 10. Regression Tests and Exact Results

1. **`scripts/windows/qualification/Test-QualificationHarness.ps1`:**
   - Local Linux `pwsh 7.6.6`: **13/13 passed**, `0` failed (direct SID, resolvable NTAccount, `IdentityNotMappedException` fail-closed, null/plain-name fail-closed, 64-bit NTFS access mask bit checks, Q05 allowlist/forbidden/AppContainer/unresolved/unsupported ACE fail-closed, Q06–Q08 strict `SY`+`BA` protected DACL, child validator missing/duplicate/malformed/nonzero-exit checks, isolated child execution & space-path quoting, `try/finally` Q04/Q22 cleanup on failure & skip-when-uninstalled, summary integrity & server-vs-client verdict separation, Q09 isolated TOML/stderr redaction/lifecycle `/reset`+`/grant:r` checks).
   - Genuine Windows (`Rust Agent (windows-latest)` Run `52694197412`, Job `163077939466`): **15/15 passed** under BOTH `powershell.exe` 5.1 and `pwsh.exe` 7 (adds live `RawSecurityDescriptor` binary SDDL extraction with `S-1-15-2-1`, `S-1-15-2-2`, orphaned domain SID, LSA resolvable/unresolvable `NTAccount`, and live `%ProgramFiles%` Q05 verification).
2. **Rust Agent Workspace (`apps/agent/crates/veyonix-agent/src/main.rs`):**
   - `tests::windows_powershell_scripts_parse_cleanly_and_verifiers_fail_closed`: **PASS** (`10.38s` on `windows-latest`, Run `52694197412` Job `163077939466`).
   - Full Windows Rust workspace tests: **151 passed, 0 failed, 1 ignored** (expected doctest).
   - Local Linux Rust `cargo fmt --check`, Linux `clippy -D warnings`, Windows GNU `x86_64-pc-windows-gnu` `clippy -D warnings`, `cargo test --workspace --locked`: **PASS**.
3. **Backend Security Suite (`apps/backend/tests/unit/security/SupplyChainAndReleaseVerification.test.ts`):**
   - **7/7 tests passed** (includes `pwsh` AST parse of all 6 `.ps1` scripts and live execution of `Test-QualificationHarness.ps1`), integrated into the full **128/128** backend unit suite (19/19 files passed).

---

## 11. PR URL, Commit Hashes, and Changed Files

- **PR URL:** https://github.com/RevolveVaed/Veyonix/pull/8 (`OPEN`, `base: main`, `head: fix/windows-qualification-q05-acl-resilience`)
- **Engineering Commits on PR #8 (prior to this documentation commit):**
  1. `6ca4b55823cdd0a65409bdfa6fd01145456838758c9076e2eb93db51e4eb3c1a` — `fix(windows): resolve ACL identities without unsafe translation assumptions`
  2. `d1957704ba085c0b82baa324893403dd4e8b0d3636ba67c935d69c7149decd3d` — `fix(windows): isolate qualification checks and preserve cleanup`
  3. `8340b59c5a1f38cfdf0d515dedf4f056c708c8d3afbdfb0d9a3372bac5ed5936` — `test(windows): cover ACL failures and qualification isolation`
  4. `5cb241ebf2d2628b2dc117d115f7208042fa0044987aac2a530ea64cb3cb3000` — `fix(windows): isolate Q09 data dir and fix lifecycle ACL grants`
  5. Documentation commit (`docs(release): document T0M19 harness remediation`) adds this report and updates `T0M10_RELEASE_GATE_MATRIX.md`.
- **Changed Files on PR #8:**
  - `scripts/windows/qualification/Test-NtfsDacls.ps1`
  - `scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1`
  - `scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1`
  - `scripts/windows/qualification/Test-QualificationHarness.ps1` (new)
  - `apps/agent/crates/veyonix-agent/src/main.rs`
  - `apps/backend/tests/unit/security/SupplyChainAndReleaseVerification.test.ts`
  - `docs/engineering/release-readiness/T0M10_RELEASE_GATE_MATRIX.md`
  - `docs/engineering/release-readiness/T0M19_WINDOWS_QUALIFICATION_HARNESS_REMEDIATION_REPORT.md` (new)
- **Protected / Out-of-Scope Paths Untouched:** `.github/workflows/*`, `LICENSE`, backend runtime/migrations, frontend, primary SHA-256 clone, and original SHA-1 repository (`/home/vaed/Desktop/Veyonix/Veyonix-`).

---

## 12. Hosted CI Results (Commit `5cb241ebf2d2628b2dc117d115f7208042fa0044987aac2a530ea64cb3cb3000`)

### 12.1 Mandatory `Veyonix CI` — Run `52694197412` (`9/9 completed / success`)

| #   | Mandatory RG-02 Check Name                          | Job ID         | Conclusion |
| --- | --------------------------------------------------- | -------------- | ---------- |
| 1   | `Lint, Type Check & Format Check`                   | `163077939497` | `success`  |
| 2   | `Dependency Security Audit`                         | `163077939670` | `success`  |
| 3   | `Unit Tests`                                        | `163077939521` | `success`  |
| 4   | `Integration & E2E (PG 17 + Redis 7)`               | `163077939104` | `success`  |
| 5   | `Integration & E2E (PG 18 + Redis 8)`               | `163077939479` | `success`  |
| 6   | `Build & Schema Validation`                         | `163078377206` | `success`  |
| 7   | `Rust Agent (ubuntu-latest)`                        | `163077939561` | `success`  |
| 8   | `Rust Agent (windows-latest)`                       | `163077939466` | `success`  |
| 9   | `Docker Production Image & Live SIGTERM Validation` | `163078858743` | `success`  |

### 12.2 `Supply-Chain SBOM & Provenance Qualification` — Run `52694197434` (`completed / success`)

| Job Name                                                 | Job ID         | Conclusion |
| -------------------------------------------------------- | -------------- | ---------- |
| `Verify CycloneDX SBOM & SLSA Provenance (Read-Only)`    | `163077938654` | `success`  |
| `Attest Trusted Main SBOM & Provenance (Main Push Only)` | `163078042380` | `skipped`  |

---

## 13. Windows Qualification Run & Artifact IDs

- **Historical Failed Baseline (`main` `0d2a4977...`):** Run `52530067601` / Job `162520941657` / Artifact `18146739874` (`failure` at Q05; never reused as passing evidence).
- **Intermediate PR #8 Verification (`8340b59c...`):** Run `52692025788` / Job `163070809290` / Artifact `18217091742` (`failure`, 11/22 PASS — proved Q05–Q08 & guaranteed Q04/Q22 cleanup; surfaced Q09 & Q12–Q21 harness defects).
- **Final Passing PR #8 Verification (`5cb241eb...`):**
  - **Workflow:** `Windows Server Runtime Qualification (Non-Client)`
  - **Run ID:** `52694197466` (`https://github.com/RevolveVaed/Veyonix/actions/runs/52694197466`)
  - **Job ID:** `163077938770` (`completed / success`)
  - **Artifact ID:** `18217371912` (`windows-server-qualification-report`, `46,220` bytes)
  - **Artifact ZIP SHA-256:** `cca958f036a38d54f1a774e3dc54254b5a24f2b9b570efb26b284a99b6a15d5a`
  - **Report JSON SHA-256:** `8ff36662381f5bb2b49fc6aa0198ea8b9600aca7627f00c58bec25e48dabe19c` (`7,271` bytes, valid JSON, schema `1.2.0`)
  - **Runner OS:** `Microsoft Windows Server 2025 Datacenter`, `10.0.26100`, Build `26100`, `productType: 3` (`WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION`, `satisfiesWindows10Or11ClientGate: false`)
  - **MSI Artifact Tested:** `veyonix-agent-0.1.0-x64.msi` (`3,477,504` bytes, `SHA-256: e685227fe27c2b5e384debe4328506cefded60d8d0495b4c9d3e381d815ea27b`, `UpgradeCode: {9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`, `SigningStatus=UNSIGNED_DEV_ARTIFACT`, `NOT FOR PRODUCTION DEPLOYMENT`)
  - **Supporting Logs Verified (Zero Secrets):** `q01-install.log` (`108,210` B), `q02-sameversion-guard.log` (`85,654` B), `q03-repair.log` (`101,920` B), `q04-uninstall.log` (`93,922` B), `q05-q09-dacl-stderr.log` (`0` B), `q12-q21-lifecycle-stderr.log` (`0` B).
  - **Safety Controls:** `allowPreClean: false`, `preExistingDetected: false`, `preCleanPerformed: false`, `cleanupGuaranteed: true`, `bodyError: null`, `cleanupError: null`.
  - **Summary:** `totalChecks: 22`, `passedChecks: 22`, `failedChecks: 0`, `skippedChecks: 0`, `blockedChecks: 0`, `missingMandatoryCount: 0`, `duplicateCheckCount: 0`, `verdict: HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING`.

---

## 14. Individual Q01–Q22 Results (PR #8 Run `52694197466`, Artifact `18217371912`)

| Check | Description                                                                | Status | Verified Detail                                                                                                                                                 |
| ----- | -------------------------------------------------------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Q01` | MSI clean installation                                                     | `PASS` | `msiexec /i exit=0; binaryExists=True; installedVersion=0.1.0`                                                                                                  |
| `Q02` | MSI same-version guard & version stability (generic 1603 rejected)         | `PASS` | `exit=0; versionUnchanged=True (0.1.0); downgradeLogEvidence=True; samePackageNoOp=True; serviceHealthy=True`                                                   |
| `Q03` | MSI repair (`msiexec /fa`)                                                 | `PASS` | `msiexec /fa exit=0`                                                                                                                                            |
| `Q04` | MSI clean uninstall (`msiexec /x`)                                         | `PASS` | `msiexec /x exit=0; log=D:\a\Veyonix\Veyonix\windows-server-qualification-logs\q04-uninstall.log`                                                               |
| `Q05` | Installation directory permissions (non-user-writable)                     | `PASS` | `RawSecurityDescriptor` verified 13 ACEs on `C:\Program Files\Veyonix\Agent`; denies write/modify/control access to unprivileged principals                     |
| `Q06` | ProgramData trust directory NTFS DACL                                      | `PASS` | Protected DACL restricted strictly to SYSTEM and Administrators (`RawSecurityDescriptor`, `icacls`, `Get-Acl`)                                                  |
| `Q07` | `agent.toml` file NTFS DACL                                                | `PASS` | Protected DACL restricted strictly to SYSTEM and Administrators (`RawSecurityDescriptor`, `icacls`, `Get-Acl`)                                                  |
| `Q08` | ProgramData root NTFS DACL (`icacls` + SDDL)                               | `PASS` | Protected DACL restricted strictly to SYSTEM and Administrators (`RawSecurityDescriptor`, `icacls`, `Get-Acl`)                                                  |
| `Q09` | Symlink & NTFS junction/reparse-point rejection (live installed binary)    | `PASS` | Installed `veyonix-agent.exe` accepted valid isolated config (`exit=0`) and rejected file symlink (`exit=1`) and ancestor NTFS junction (`exit=1`)              |
| `Q10` | Service identity verification (`LocalSystem`)                              | `PASS` | `StartName=LocalSystem; StartMode=Auto; PathName="C:\Program Files\Veyonix\Agent\veyonix-agent.exe" run --service --config "C:\ProgramData\Veyonix\agent.toml"` |
| `Q11` | Windows Service Control Manager lifecycle                                  | `PASS` | `Initial=Running; AfterStart=Running; CleanStop=Stopped`                                                                                                        |
| `Q12` | Agent diagnostics with valid provisioned DPAPI+AES-GCM trust material      | `PASS` | `ExitCode=0; trustProvisioned=True; anchorCount=1.`                                                                                                             |
| `Q13` | Agent diagnostics with missing trust material & RFC 8032 rejection         | `PASS` | `DiagExit=0; trustProvisioned=False; allowTestKeys=False; rfc8032BlockedExit=1 (must be non-zero).`                                                             |
| `Q14` | First-boot trust provisioning (valid Ed25519) & silent-overwrite block     | `PASS` | `InitialProvisionExit=0 (rootFp=3f040294c3396c88...); SilentOverwriteExit=1 (must be non-zero).`                                                                |
| `Q15` | Trust-bundle rotation (`v1->v2`) via installed binary                      | `PASS` | `BundleV1Exit=0; BundleV2Exit=0; activeBundleVersion=2.`                                                                                                        |
| `Q16` | Key revocation processing via installed binary                             | `PASS` | `RevocationBundleV3Exit=0; RevokedKeyPolicyExit=1 (must be non-zero).`                                                                                          |
| `Q17` | Signed policy delivery (`VEYONIX-POLICY-ENVELOPE-V1`) via installed binary | `PASS` | `PolicySeq1Exit=0; PolicySeq2RotatedExit=0; sequence=2; keyId=qual-policy-v2.`                                                                                  |
| `Q18` | Explicit administrative rollback authorization via installed binary        | `PASS` | `UnauthorizedDowngradeExit=1 (must be non-zero); AuthorizedRollbackExit=0; sequence=3.`                                                                         |
| `Q19` | Offline boot restoration using persisted LKG trust & policy state          | `PASS` | `OfflineBundleExit=0; OfflinePolicyExit=0; persistedBundleVersion=3; cachedPolicySeq=3.`                                                                        |
| `Q20` | Reconnection & multi-rotation trust synchronization via installed binary   | `PASS` | `ReconnectBundleV4Exit=0; PolicySeq4Exit=0.`                                                                                                                    |
| `Q21` | Invalid trust-bundle rejection preserving LKG state via installed binary   | `PASS` | `TamperedExit=1; WrongOrgExit=1; RollbackExit=1; PreservedLkgBundleVersion=4.`                                                                                  |
| `Q22` | Clean uninstall & leftover-file/service inspection                         | `PASS` | `binaryPresent=False; servicePresent=False; programDataPresent=True`                                                                                            |

---

## 15. Remaining External Release Gates

| Gate    | Status      | Exact Remaining Prerequisite                                                                                                                                                                   |
| ------- | ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RG-08` | **PENDING** | Owner merges PR #8 into `main`, verifies post-merge `main` CI, and dispatches `.github/workflows/windows-runtime-qualification.yml` on `main` (Phase 7) to qualify the merged `main` SHA 22/22 |
| `RG-09` | **PENDING** | Native **Windows 10 22H2 (ESU `10.0.19045`)** and **Windows 11 (`10.0.26100`/`26200`/`26300`)** client VM (`ProductType: 1`) Q01–Q22 qualification                                             |
| `RG-11` | **PENDING** | Production FIPS 140-2/3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM for `POLICY_SIGNING` + air-gapped dual-custodian `TRUST_ANCHOR` root ceremony                                                          |
| `RG-13` | **PENDING** | Commercial CA-trusted EV/OV Authenticode code signing + RFC 3161 timestamping + offline Ed25519 release manifest signing                                                                       |
| `RG-18` | **BLOCKED** | All critical runtime, key-custody, and code-signing gates closed plus explicit owner production authorization                                                                                  |

---

## 16. Final Engineering Verdict

- **Verdict:** **`T0M.19 PARTIALLY VERIFIED — RG-08 REMAINS PENDING`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Next Authorized Owner Action (Phase 7 — Post-Merge `RG-08` Closure):**
  1. Review and merge [PR #8](https://github.com/RevolveVaed/Veyonix/pull/8) into `main` through the normal protected PR flow once final PR checks are green.
  2. Confirm post-merge `Veyonix CI` (9/9) and `Supply-Chain SBOM & Provenance Qualification` complete `success` on the new `main` SHA.
  3. Trigger `gh workflow run windows-runtime-qualification.yml --repo RevolveVaed/Veyonix --ref main`, independently inspect the downloaded `windows-server-qualification-report.json` (`22/22 PASS`, `ProductType: 3`, `cleanupGuaranteed: true`, `-AllowPreClean: false`), and update `RG-08` from `PENDING` to `PASS` in `T0M10_RELEASE_GATE_MATRIX.md`.
