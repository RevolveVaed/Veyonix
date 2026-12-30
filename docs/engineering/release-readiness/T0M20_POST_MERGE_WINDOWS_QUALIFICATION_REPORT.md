# VEYONIX T0M.20 — Post-Merge Windows Server Qualification & RG-08 Closure Report

- **Mission ID:** `VEYONIX-T0M.20`
- **Repository:** `RevolveVaed/Veyonix` (SHA-256 Git object format, public, personal `User` owner)
- **Qualified Branch:** `main`
- **Qualified Merge Commit SHA:** `56362d7e8896155d96cd4f7f4d05db1dc8b8d5e83992dbda7f49f782bf2b0f22`
- **Merged Predecessor PR:** [#8 — T0M.19: Fix Windows Q05 ACL Identity Resolution and Harden Q01-Q22 Harness](https://github.com/RevolveVaed/Veyonix/pull/8) (`MERGED` at `2026-12-30T07:11:35Z`)
- **Documentation PR Branch:** `docs/close-rg08-postmerge-qualification`
- **Final Engineering Verdict:** **`T0M.20 VERIFIED — RG-08 CLOSED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

> **Release & Gate Integrity Notice:** This mission closes **`RG-08` (DEF-026 Hosted Windows Server Runtime CI)** strictly based on an independent post-merge `workflow_dispatch` execution (`Run 52702172006`) directly against merged `main` (`56362d7e...`), NOT PR-branch runs. Hosted `windows-latest` runners execute **Microsoft Windows Server 2025 Datacenter (`ProductType: 3`)**, which **NEVER** satisfies **`RG-09` (Live Windows 10/11 Client Qualification, `ProductType: 1`)**. Veyonix remains **`NOT FOR PRODUCTION DEPLOYMENT`** while `RG-09`, `RG-11`, `RG-13`, and `RG-18` remain open.

---

## 1. Phase 0 — Merge, Branch Protection & Post-Merge CI Verification

| Check                                       | Verified Value                                                                                                                                                                                                                          | Status |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| PR #8 State                                 | `MERGED` (`mergedAt: 2026-12-30T07:11:35Z`, `autoMergeRequest: null`)                                                                                                                                                                   | `PASS` |
| PR #8 Head SHA Merged                       | `6a2229b3dd7fa472cbd9bdc37a1beb2c7c4cb6cd44ff8e39795cb79ae49e64d2`                                                                                                                                                                      | `PASS` |
| `origin/main` Merge Commit SHA              | `56362d7e8896155d96cd4f7f4d05db1dc8b8d5e83992dbda7f49f782bf2b0f22`                                                                                                                                                                      | `PASS` |
| `main` Branch Protection (`RG-02`)          | `protected: true`, `strict: true`, `enforce_admins: true`, `required_approvals: 0`, `conversation_resolution: true`, `allow_force_pushes: false`, `allow_deletions: false`, `rulesets: 0`, 9 mandatory checks pinned to `app_id: 15368` | `PASS` |
| Post-Merge `Veyonix CI`                     | [Run `52700843188`](https://github.com/RevolveVaed/Veyonix/actions/runs/52700843188) on `56362d7e...` — **9/9 `completed / success`**                                                                                                   | `PASS` |
| Post-Merge `Supply-Chain SBOM & Provenance` | [Run `52700843305`](https://github.com/RevolveVaed/Veyonix/actions/runs/52700843305) on `56362d7e...` — **2/2 `completed / success`** (Job A `163099598277` + Job B `163099720738`)                                                     | `PASS` |

### Post-Merge `Veyonix CI` Run `52700843188` (`56362d7e...`) — All Nine Mandatory Checks

| #   | Mandatory Check Name                                | Job ID         | Conclusion |
| --- | --------------------------------------------------- | -------------- | ---------- |
| 1   | `Lint, Type Check & Format Check`                   | `163099598448` | `success`  |
| 2   | `Dependency Security Audit`                         | `163099598819` | `success`  |
| 3   | `Unit Tests`                                        | `163099598674` | `success`  |
| 4   | `Integration & E2E (PG 17 + Redis 7)`               | `163099598919` | `success`  |
| 5   | `Integration & E2E (PG 18 + Redis 8)`               | `163099598832` | `success`  |
| 6   | `Build & Schema Validation`                         | `163099986669` | `success`  |
| 7   | `Rust Agent (ubuntu-latest)`                        | `163099598931` | `success`  |
| 8   | `Rust Agent (windows-latest)`                       | `163099598750` | `success`  |
| 9   | `Docker Production Image & Live SIGTERM Validation` | `163100402429` | `success`  |

---

## 2. Phase 1 — Post-Merge Windows Server Qualification Dispatch

Dispatched directly against `main` via:

```bash
gh workflow run windows-runtime-qualification.yml --repo RevolveVaed/Veyonix --ref main
```

- **Workflow:** `Windows Server Runtime Qualification (Non-Client)` (`.github/workflows/windows-runtime-qualification.yml`)
- **Run ID:** `52702172006` (`https://github.com/RevolveVaed/Veyonix/actions/runs/52702172006`)
- **Event:** `workflow_dispatch`
- **Exact Qualified Commit SHA:** `56362d7e8896155d96cd4f7f4d05db1dc8b8d5e83992dbda7f49f782bf2b0f22`
- **Job ID:** `163103974624` (`Windows Server Runtime Qualification (NOT Win10/11 Client)`)
- **Execution Window (UTC):** `2026-12-30T07:20:58Z` – `2026-12-30T07:25:44Z` (`4m46s`, `completed / success`)
- **Step Verification:** All 9 job steps (`Set up job`, `Checkout (read-only, no persisted credentials)`, `Install Rust toolchain`, `Install pinned WiX Toolset v4.0.6 and Util extension`, `Build unsigned Windows x64 MSI test artifact`, `Run Veyonix Windows Qualification Harness (Q01-Q22 on Windows Server via installed binary)`, `Upload Windows Server qualification report (zero secrets)`, `Post Checkout`, `Complete job`) completed `success`.

---

## 3. Phase 2 — Independent Artifact, Log & Security Verification

### 3.1 Artifact & Cryptographic Provenance Metadata

- **Artifact Name:** `windows-server-qualification-report`
- **Artifact ID:** `18219613827` (`46,478` bytes, uploaded `2026-12-30T07:25:41Z`)
- **Artifact ZIP SHA-256:** `4097a205ed2d545dad914661f1f27c0bf4446d26be66fd6a31aa91b8054e8121`
- **Report JSON File:** `windows-server-qualification-report.json` (`7,271` bytes, valid JSON, schema `1.2.0`)
- **Report JSON SHA-256:** `a7d4366a2e0018f6fe8177f838a1e23f7ee229ae2ca9145f20d54b9af00d0de1`
- **Built MSI Artifact Tested:** `veyonix-agent-0.1.0-x64.msi` (`3,477,504` bytes, `UpgradeCode: {9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`, `ProductVersion: 0.1.0`, `SHA-256: fa813fb37980a5b602e9b78ac24d03b2c06ae2ad738e24b94cfa5d5d5c8d9bdb`, `SigningStatus=UNSIGNED_DEV_ARTIFACT`)
- **Secret Scan Across All 7 Extracted Files:** `ZERO_SECRETS_IN_ALL_7_FILES` (no PEM private keys, `privateKey` markers, GitHub tokens, or cloud keys present).

### 3.2 Mandatory Phase 2 Gate Assertions

| Assertion                                | Independently Verified Result                                                                                                                                                      | Status |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| Q01 through Q22 all represented in order | Exact 22-element set `Q01`..`Q22` (`missingMandatoryCount: 0`, `duplicateCheckCount: 0`)                                                                                           | `PASS` |
| All 22 checks passed                     | `passedChecks: 22`, `totalChecks: 22`                                                                                                                                              | `PASS` |
| Zero failed / skipped / blocked checks   | `failedChecks: 0`, `skippedChecks: 0`, `blockedChecks: 0`                                                                                                                          | `PASS` |
| Valid JSON report                        | Parsed cleanly with `python3 json.loads` (`7,271` bytes)                                                                                                                           | `PASS` |
| Supporting logs exist                    | All 6 logs present (`q01` `108,216` B, `q02` `85,660` B, `q03` `101,930` B, `q04` `93,932` B, `q05-q09-dacl-stderr.log` `0` B, `q12-q21-lifecycle-stderr.log` `0` B)               | `PASS` |
| Q04 MSI uninstall succeeded              | `msiexec /x exit=0`; UTF-16LE `q04-uninstall.log` confirms `Removal completed successfully.` / `Removal success or error status: 0.` / `MainEngineThread is returning 0`           | `PASS` |
| Q22 confirms binary & service cleanup    | `binaryPresent=False; servicePresent=False; programDataPresent=True`                                                                                                               | `PASS` |
| Guaranteed cleanup control               | `safetyControls.cleanupGuaranteed: true`, `bodyError: null`, `cleanupError: null`                                                                                                  | `PASS` |
| Automatic pre-clean disabled             | `safetyControls.allowPreClean: false`, `preExistingDetected: false`, `preCleanPerformed: false`                                                                                    | `PASS` |
| Unsigned dev artifact label intact       | Job log & build output: `WARNING: UNSIGNED BUILD MODE (-BuildUnsigned): Producing UNSIGNED_DEV_ARTIFACT (NOT FOR PRODUCTION DEPLOYMENT).`                                          | `PASS` |
| Release classification intact            | `releaseClassification: "NOT FOR PRODUCTION DEPLOYMENT"`                                                                                                                           | `PASS` |
| Windows Server `ProductType: 3`          | `Microsoft Windows Server 2025 Datacenter`, `10.0.26100`, Build `26100`, `productType: 3`, `osArchitecture: 64-bit`                                                                | `PASS` |
| Non-client classification & verdict      | `qualificationCategory: "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"`, `satisfiesWindows10Or11ClientGate: false`, `summary.verdict: "HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING"` | `PASS` |

### 3.3 Independent Inspection of MSI Logs, Q05–Q09 ACLs, and Q12–Q21 Lifecycle

- **MSI Logs (`q01`–`q04` UTF-16LE Windows Installer verification):**
  - `q01-install.log` (`108,216` B): `Product: Veyonix Endpoint Agent -- Installation completed successfully.` / `Installation success or error status: 0.`
  - `q02-sameversion-guard.log` (`85,660` B): `Product: Veyonix Endpoint Agent -- Configuration completed successfully.` / `Reconfiguration success or error status: 0.`
  - `q03-repair.log` (`101,930` B): `Product: Veyonix Endpoint Agent -- Configuration completed successfully.` / `Reconfiguration success or error status: 0.`
  - `q04-uninstall.log` (`93,932` B): `Product: Veyonix Endpoint Agent -- Removal completed successfully.` / `Removal success or error status: 0.`
- **`Q05`–`Q09` ACL & Reparse-Point Evidence:**
  - `Q05` verified `C:\Program Files\Veyonix\Agent` directly via `RawSecurityDescriptor` (13 binary ACEs inspected with zero `IdentityNotMappedException`), confirming write/modify/control rights are denied to all unprivileged principals including `Users`, `Everyone`, `Authenticated Users`, and AppContainer SIDs.
  - `Q06` (`%ProgramData%\Veyonix\trust`), `Q07` (`agent.toml`), and `Q08` (`%ProgramData%\Veyonix`) each passed strict protected `SYSTEM` + `Administrators`-only DACL verification cross-checked via `RawSecurityDescriptor`, `icacls`, and `Get-Acl`.
  - `Q09` ran the live MSI-installed `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` against an isolated baseline config (`exit=0`) and verified fail-closed rejection of both an NTFS file symlink (`exit=1`) and an ancestor NTFS directory junction (`exit=1`).
- **`Q12`–`Q21` Installed-Binary Trust & Policy Lifecycle Evidence:**
  - Executed exclusively against the installed production binary (`enforce_config_permissions = true`, `allow_test_keys = false`) with ephemeral non-RFC8032 Ed25519 keys (`rootFp=77f63c234457f9a2...`).
  - Verified unprovisioned fail-closed diagnostics + RFC 8032 key rejection (`Q13`), first-boot provisioning + silent-overwrite block (`Q14`), provisioned DPAPI+AES-GCM diagnostics (`Q12`), trust-bundle rotation `v1 -> v2` (`Q15`), key revocation `v3` blocking revoked-key policy envelopes (`Q16`), signed `VEYONIX-POLICY-ENVELOPE-V1` delivery (`Q17`), unauthorized downgrade rejection vs. authorized rollback `seq=3` (`Q18`), offline LKG boot restoration (`Q19`), reconnection multi-rotation sync `v4` + `seq=4` (`Q20`), and tampered/wrong-org/rollback bundle rejection preserving LKG `v4` (`Q21`).

### 3.4 Complete Q01–Q22 Result Table (Run `52702172006`, Artifact `18219613827`)

| Check | Description                                                                | Status | Verified Detail                                                                                                                                                  |
| ----- | -------------------------------------------------------------------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Q01` | MSI clean installation                                                     | `PASS` | `msiexec /i exit=0; binaryExists=True; installedVersion=0.1.0`                                                                                                   |
| `Q02` | MSI same-version guard & version stability (generic 1603 rejected)         | `PASS` | `exit=0; versionUnchanged=True (0.1.0); downgradeLogEvidence=True; samePackageNoOp=True; serviceHealthy=True`                                                    |
| `Q03` | MSI repair (`msiexec /fa`)                                                 | `PASS` | `msiexec /fa exit=0`                                                                                                                                             |
| `Q04` | MSI clean uninstall (`msiexec /x`)                                         | `PASS` | `msiexec /x exit=0; log=D:\a\Veyonix\Veyonix\windows-server-qualification-logs\q04-uninstall.log`                                                                |
| `Q05` | Installation directory permissions (non-user-writable)                     | `PASS` | `PASS: Installation directory denies write/modify/control access to unprivileged principals (method=RawSecurityDescriptor; checked 13 ACEs).`                    |
| `Q06` | ProgramData trust directory NTFS DACL                                      | `PASS` | `PASS: Protected DACL restricted strictly to SYSTEM and Administrators (method=RawSecurityDescriptor; verified via RawSecurityDescriptor, icacls, and Get-Acl).` |
| `Q07` | `agent.toml` file NTFS DACL                                                | `PASS` | `PASS: Protected DACL restricted strictly to SYSTEM and Administrators (method=RawSecurityDescriptor; verified via RawSecurityDescriptor, icacls, and Get-Acl).` |
| `Q08` | ProgramData root NTFS DACL (`icacls` + SDDL)                               | `PASS` | `PASS: Protected DACL restricted strictly to SYSTEM and Administrators (method=RawSecurityDescriptor; verified via RawSecurityDescriptor, icacls, and Get-Acl).` |
| `Q09` | Symlink & NTFS junction/reparse-point rejection (live installed binary)    | `PASS` | `PASS: Installed veyonix-agent accepted valid config (exit=0) and rejected both file symlink (exit=1) and ancestor NTFS junction (exit=1).`                      |
| `Q10` | Service identity verification (`LocalSystem`)                              | `PASS` | `StartName=LocalSystem; StartMode=Auto; PathName="C:\Program Files\Veyonix\Agent\veyonix-agent.exe" run --service --config "C:\ProgramData\Veyonix\agent.toml"`  |
| `Q11` | Windows Service Control Manager lifecycle                                  | `PASS` | `Initial=Running; AfterStart=Running; CleanStop=Stopped`                                                                                                         |
| `Q12` | Agent diagnostics with valid provisioned DPAPI+AES-GCM trust material      | `PASS` | `ExitCode=0; trustProvisioned=True; anchorCount=1.`                                                                                                              |
| `Q13` | Agent diagnostics with missing trust material & RFC 8032 rejection         | `PASS` | `DiagExit=0; trustProvisioned=False; allowTestKeys=False; rfc8032BlockedExit=1 (must be non-zero).`                                                              |
| `Q14` | First-boot trust provisioning (valid Ed25519) & silent-overwrite block     | `PASS` | `InitialProvisionExit=0 (rootFp=77f63c234457f9a2...); SilentOverwriteExit=1 (must be non-zero).`                                                                 |
| `Q15` | Trust-bundle rotation (`v1->v2`) via installed binary                      | `PASS` | `BundleV1Exit=0; BundleV2Exit=0; activeBundleVersion=2.`                                                                                                         |
| `Q16` | Key revocation processing via installed binary                             | `PASS` | `RevocationBundleV3Exit=0; RevokedKeyPolicyExit=1 (must be non-zero).`                                                                                           |
| `Q17` | Signed policy delivery (`VEYONIX-POLICY-ENVELOPE-V1`) via installed binary | `PASS` | `PolicySeq1Exit=0; PolicySeq2RotatedExit=0; sequence=2; keyId=qual-policy-v2.`                                                                                   |
| `Q18` | Explicit administrative rollback authorization via installed binary        | `PASS` | `UnauthorizedDowngradeExit=1 (must be non-zero); AuthorizedRollbackExit=0; sequence=3.`                                                                          |
| `Q19` | Offline boot restoration using persisted LKG trust & policy state          | `PASS` | `OfflineBundleExit=0; OfflinePolicyExit=0; persistedBundleVersion=3; cachedPolicySeq=3.`                                                                         |
| `Q20` | Reconnection & multi-rotation trust synchronization via installed binary   | `PASS` | `ReconnectBundleV4Exit=0; PolicySeq4Exit=0.`                                                                                                                     |
| `Q21` | Invalid trust-bundle rejection preserving LKG state via installed binary   | `PASS` | `TamperedExit=1; WrongOrgExit=1; RollbackExit=1; PreservedLkgBundleVersion=4.`                                                                                   |
| `Q22` | Clean uninstall & leftover-file/service inspection                         | `PASS` | `binaryPresent=False; servicePresent=False; programDataPresent=True`                                                                                             |

---

## 4. Release Gate Matrix Summary & Remaining External Blockers

| Gate ID | Category                                                         | Status      | Notes / Exact Remaining Prerequisite                                                                                                 |
| ------- | ---------------------------------------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `RG-02` | Repository Protection (`main`)                                   | **`PASS`**  | Classic branch protection intact (`9` mandatory checks pinned to `app_id: 15368`, `enforce_admins: true`)                            |
| `RG-08` | DEF-026 Hosted Windows Server Runtime CI                         | **`PASS`**  | **CLOSED in `VEYONIX-T0M.20`:** Post-merge `main` (`56362d7e...`) Run `52702172006` / Artifact `18219613827` 22/22                   |
| `RG-15` | DEF-029 Hosted GitHub Artifact Attestations                      | **`PASS`**  | Sigstore SLSA v1.0 provenance + CycloneDX 1.5 SBOM attestations verified on `main`; post-merge Run `52700843305` green               |
| `RG-09` | **DEF-026 Live Windows 10/11 Client Qualification**              | **PENDING** | Dedicated external Windows 10 22H2 (ESU `10.0.19045`) and Windows 11 (`10.0.26100`/`26200`/`26300`) client VM lab (`ProductType: 1`) |
| `RG-11` | **DEF-027 Live Production KMS/HSM & Offline Root Custody**       | **PENDING** | Provisioned FIPS 140-2/3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM for `POLICY_SIGNING` + air-gapped dual-custodian root ceremony              |
| `RG-13` | **DEF-028 Production EV Authenticode & Offline Release Signing** | **PENDING** | Commercial CA-trusted EV/OV code-signing certificate + RFC 3161 timestamping + isolated offline Ed25519 manifest signing             |
| `RG-18` | Production Deployment Authorization                              | **BLOCKED** | Blocked by `RG-09`, `RG-11`, and `RG-13`; release remains **`NOT FOR PRODUCTION DEPLOYMENT`**                                        |

---

## 5. Final Verdict

- **Mission Verdict:** **`T0M.20 VERIFIED — RG-08 CLOSED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Governance & Safety Confirmation:** Documentation PR remains unmerged for owner review; `main` branch protection and required checks are unchanged; `.github/workflows/*` is untouched; primary SHA-256 clone and original SHA-1 repository remain untouched.
