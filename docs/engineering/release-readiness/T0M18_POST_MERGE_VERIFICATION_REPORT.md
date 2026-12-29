# VEYONIX T0M.18 — Post-Merge Attestation Verification, Windows Qualification & Release Evidence Report

## A. Executive Summary

| Field                             | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Mission ID**                    | `VEYONIX-T0M.18` — Post-Merge Attestation Verification, Windows Qualification & Release Evidence Closure                                                                                                                                                                                                                                                                                                                                                                          |
| **Repository**                    | `RevolveVaed/Veyonix` (`public`, `sha256` Git object format)                                                                                                                                                                                                                                                                                                                                                                                                                      |
| **Starting & Final `main` SHA**   | `0d2a4977c55d748cb733ee81f925bbef1e8f35396fd625d549a417495cb1cfaa` (`Merge pull request #6 from RevolveVaed/feat/secure-workflow-activation`, `protected: true`, RG-02 intact — **0 direct pushes to `main`**)                                                                                                                                                                                                                                                                    |
| **Working Branch**                | `feat/t0m18-postmerge-evidence` (clean isolated `git worktree` created from `origin/main`)                                                                                                                                                                                                                                                                                                                                                                                        |
| **Gate `RG-15 / DEF-037` Status** | **`PASS` (CLOSED — VERIFIED)** — Both independent `gh attestation verify` checks (SLSA v1.0 provenance `88333006` and CycloneDX 1.5 SBOM `88333018`) exited `0` (`Verification succeeded!`)                                                                                                                                                                                                                                                                                       |
| **Gate `RG-08 / DEF-033` Status** | **`PENDING` (NOT CLOSED)** — Live `workflow_dispatch` Run [`52530067601`](https://github.com/RevolveVaed/Veyonix/actions/runs/52530067601) on Windows Server 2025 (`10.0.26100 Datacenter`) passed MSI build & Q01/Q02/Q03 (`msiexec` exit `0`), then aborted at **Q05** (`Test-NtfsDacls.ps1:191`) due to a qualification-harness `IdentityNotMappedException` on `.Translate([SecurityIdentifier])` before Q06–Q22 or `windows-server-qualification-report.json` could complete |
| **Deprecated Action Remediation** | **COMPLETED** — Migrated `actions/attest-sbom@c604332985a26aa8cf1bdc465b92731239ec6b9e` (`v4.1.0`) -> `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6` (`v4.2.2`, native `node24`, verified upstream signature) using official SBOM mode (`sbom-path`) preserving identical `https://cyclonedx.org/bom` predicate semantics and all trust-domain invariants                                                                                                              |
| **Overall Engineering Verdict**   | **`T0M.18 PARTIALLY VERIFIED — ONE OR MORE GATES REMAIN PENDING`**                                                                                                                                                                                                                                                                                                                                                                                                                |
| **Release Classification**        | **`NOT FOR PRODUCTION DEPLOYMENT`**                                                                                                                                                                                                                                                                                                                                                                                                                                               |

---

## B. RG-15 Independent Artifact Attestation Verification Evidence (`PASS`)

### Source Run & Artifact Provenance

- **Post-Merge `main` Commit:** `0d2a4977c55d748cb733ee81f925bbef1e8f35396fd625d549a417495cb1cfaa` (`refs/heads/main`, PR #6 merged by `RevolveVaed` at `2026-12-29T11:11:23Z`)
- **Post-Merge `Veyonix CI` Run:** [Run `52508114135`](https://github.com/RevolveVaed/Veyonix/actions/runs/52508114135) — **9/9 `completed / success`** (Job IDs `162446668634`, `162446669255`, `162446669186`, `162446669104`, `162446669493`, `162447133139`, `162446669090`, `162446669062`, `162447747209`)
- **Post-Merge `Supply-Chain SBOM & Provenance Qualification` Run:** [Run `52508114105`](https://github.com/RevolveVaed/Veyonix/actions/runs/52508114105)
  - Job A (`162446668570`, `Verify CycloneDX SBOM & SLSA Provenance (Read-Only)`): `completed / success`
  - Job B (`162446959907`, `Attest Trusted Main SBOM & Provenance (Main Push Only)`): `completed / success`
- **Downloaded Trusted-Main Artifact:** `veyonix-supply-chain-attested-main` (Artifact ID `18138304954`, downloaded via `gh run download 52508114105 --repo RevolveVaed/Veyonix --name veyonix-supply-chain-attested-main --dir /tmp/veyonix-t0m18-attested-main`)
- **Locally Recomputed File Digests:**
  - `SHA256SUMS.json` (`897` bytes): **`sha256:23e5016a5283976f3874a91bd05f6bfefccdddbbb6bf703743ae52544f9a9142`** (exact match to attested subject digest)
  - `veyonix-sbom.cdx.json` (`645,861` bytes): `sha256:35cc0c0d53854a1b1d652915493794025d6d0d673dccdf9d5408b23671f3dc08`
  - `veyonix-provenance.intoto.json` (`2,449` bytes): `sha256:1e1dffd002eaeeecae5fe980569e22c9586f01d6062fefc7e66872a8362bcb2a`
- **Installed CLI Verified:** `gh version 2.108.0 (2026-12-16)`

### Independent Cryptographic Verification Results (2/2 Passed)

Both verifications were executed independently against `/tmp/veyonix-t0m18-attested-main/SHA256SUMS.json` with strict policy flags (`--repo RevolveVaed/Veyonix`, `--signer-workflow RevolveVaed/Veyonix/.github/workflows/supply-chain-attestation.yml`, `--source-ref refs/heads/main`, `--source-digest 0d2a4977c55d748cb733ee81f925bbef1e8f35396fd625d549a417495cb1cfaa`, `--deny-self-hosted-runners`):

| Check                     | Attestation ID & URL                                                       | Predicate Type                   | Exit Code (Text / JSON)                     | Verified Subject & Certificate Identity                                                                                                                                                                                                                                                                                                     | Rekor Transparency Log Timestamp                      |
| ------------------------- | -------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| **1. Build Provenance**   | [`88333006`](https://github.com/RevolveVaed/Veyonix/attestations/88333006) | `https://slsa.dev/provenance/v1` | **`0` / `0`** (`✓ Verification succeeded!`) | `SHA256SUMS.json` (`sha256:23e5016a...9a9142`); SAN `https://github.com/RevolveVaed/Veyonix/.github/workflows/supply-chain-attestation.yml@refs/heads/main`; issuer `https://token.actions.githubusercontent.com`; `sourceRepositoryRef: refs/heads/main`; `sourceRepositoryDigest: 0d2a4977...cb1cfaa`; `runnerEnvironment: github-hosted` | `https://rekor.sigstore.dev` (`2026-12-29T11:12:09Z`) |
| **2. CycloneDX 1.5 SBOM** | [`88333018`](https://github.com/RevolveVaed/Veyonix/attestations/88333018) | `https://cyclonedx.org/bom`      | **`0` / `0`** (`✓ Verification succeeded!`) | `SHA256SUMS.json` (`sha256:23e5016a...9a9142`); embedded SBOM verified as `CycloneDX 1.5` (`1,376` components); identical SAN, OIDC issuer, `refs/heads/main`, commit `0d2a4977...cb1cfaa`, and `github-hosted` runner                                                                                                                      | `https://rekor.sigstore.dev` (`2026-12-29T11:12:11Z`) |

- **Gate `RG-15` Conclusion:** Both independent verification checks passed with exit code `0`, confirming Sigstore cryptographic signatures, Rekor inclusion, repository/workflow/branch/commit bindings, and subject digest integrity. **`RG-15` is CLOSED (`PASS`).**

---

## C. RG-08 Windows Server Qualification Evidence (`PENDING` — Harness Failure at Q05)

### Execution Metadata

- **Workflow:** `.github/workflows/windows-runtime-qualification.yml` (`Windows Server Runtime Qualification (Non-Client)`)
- **Dispatch Event:** `workflow_dispatch` on `main` (`0d2a4977c55d748cb733ee81f925bbef1e8f35396fd625d549a417495cb1cfaa`)
- **Run ID & URL:** [`52530067601`](https://github.com/RevolveVaed/Veyonix/actions/runs/52530067601) — **`completed / failure`** (`5m34s`)
- **Job ID:** `162520941657` (`Windows Server Runtime Qualification (NOT Win10/11 Client)`)
- **Verified Runner OS:** `Microsoft Windows Server 2025`, version `10.0.26100`, edition `Datacenter` (Runner Image `windows-2025-vs2026` v`20261213.340.1`, PowerShell `C:\Program Files\PowerShell\7\pwsh.EXE`, GitHub Runner `2.338.2`) — **Windows Server (`ProductType == 3`), NOT Windows 10/11 Client.**
- **Pre-Harness Steps Verified (`completed / success`):**
  - Step 2: Read-only checkout of `0d2a4977...` (`persist-credentials: false`, token permissions `Contents: read`, `Metadata: read` only).
  - Step 3: Rust toolchain installed (`dtolnay/rust-toolchain@e3de266d...`).
  - Step 4: Pinned WiX Toolset `4.0.6` + `WixToolset.Util.wixext/4.0.6` installed.
  - Step 5: Built unsigned x64 MSI `veyonix-agent-0.1.0-x64.msi` (`3,477,504` bytes, SHA-256 `e1e0fe29a29bf30165ab7d2a315af40c4c2ac4ae02bd04456a62111c713ca5a8`, `SigningStatus=UNSIGNED_DEV_ARTIFACT`, explicit `NOT FOR PRODUCTION DEPLOYMENT` warning).
  - Step 6 invoked `Invoke-VeyonixWindowsQualification.ps1` **without `-AllowPreClean`**.
- **Uploaded Artifact:** `windows-server-qualification-report` (Artifact ID [`18146739874`](https://github.com/RevolveVaed/Veyonix/actions/runs/52530067601/artifacts/18146739874), `33,731` bytes, ZIP SHA-256 `96d3b436ffe17c3c0074ec2ab3bef02fa2906a63f3c15616467ecd39581282dc`) containing 4 partial log files (`q01-install.log`, `q02-sameversion-guard.log`, `q03-repair.log`, `q05-q09-dacl-stderr.log`); `windows-server-qualification-report.json` was **not** created because Step 6 terminated early at Q05.

### Exact Failure & Forensic Root-Cause Analysis

- **Failing Location:** `Invoke-VeyonixWindowsQualification.ps1:291` -> `Test-NtfsDacls.ps1:191` (`Test-InstallDirNonUserWritable` for **Q05** on `C:\Program Files\Veyonix\Agent`)
- **Verbatim Error Log (Job `162520941657`, timestamp `2026-12-29T13:29:48.047Z`):**
  ```text
  Test-NtfsDacls.ps1: D:\a\Veyonix\Veyonix\scripts\windows\qualification\Invoke-VeyonixWindowsQualification.ps1:291
  Line |
   291 | … $daclJson = & $daclScript -InstallDir $InstallDir -ProgramDataDir $Pr …
       |               ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
       | Exception calling "Translate" with "1" argument(s): "Some or all identity references could not be translated."
  ##[error]Process completed with exit code 1.
  ```
- **Classification:** **Qualification-harness defect** (NOT a confirmed agent or MSI product defect — MSI clean install, same-version guard, and `/fa` repair all exited `0` on Windows Server 2025).
- **Root Cause:** `Test-NtfsDacls.ps1` (lines 139 and 191) iterates `$acl.Access` (which materializes `NTAccount` names) and then calls `$rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value`. On Windows Server 2025, default `%ProgramFiles%` ACLs include AppContainer/Capability or special Windows identities (e.g., `APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES`, `ALL RESTRICTED APPLICATION PACKAGES`, or raw capability SIDs) whose `.Translate([SecurityIdentifier])` round-trip throws `IdentityNotMappedException` under `$ErrorActionPreference = "Stop"`. Additionally, `Invoke-VeyonixWindowsQualification.ps1:291` invokes `& $daclScript` in-process without a `try/catch` guard, causing an unhandled exception to abort Q06–Q22 and suppress writing `windows-server-qualification-report.json`.
- **Recommended Follow-Up Remediation (Separate Scope, Out of T0M.18 Code Boundary):** Update `Test-NtfsDacls.ps1` lines 135–143 and 187–195 to enumerate raw SIDs directly via `$acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])` (avoiding lossy name->SID LSA translation while failing closed on any unpermitted SID), wrap `$daclScript` in `try/catch` in `Invoke-VeyonixWindowsQualification.ps1` so partial failures still write `windows-server-qualification-report.json`, and re-dispatch `windows-runtime-qualification.yml` against `main` after merging that fix.

### Q01–Q22 Individual Status Table (Run `52530067601`)

| Check ID    | Qualification Area                                                                                        | Observed Status in Run `52530067601`       | Supporting Evidence                                                                                                                                         |
| ----------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Q01**     | MSI clean installation (`msiexec /i`)                                                                     | **EXECUTED (MSI EXIT 0; NO FINAL REPORT)** | `q01-install.log` (`108,330` bytes): `Product: Veyonix Endpoint Agent -- Installation completed successfully.`, `MainEngineThread is returning 0`           |
| **Q02**     | MSI same-version guard                                                                                    | **EXECUTED (MSI EXIT 0; NO FINAL REPORT)** | `q02-sameversion-guard.log` (`85,772` bytes): `Product: Veyonix Endpoint Agent -- Configuration completed successfully.`, `MainEngineThread is returning 0` |
| **Q03**     | MSI repair (`msiexec /fa`)                                                                                | **EXECUTED (MSI EXIT 0; NO FINAL REPORT)** | `q03-repair.log` (`102,038` bytes): `Product: Veyonix Endpoint Agent -- Configuration completed successfully.`, `MainEngineThread is returning 0`           |
| **Q04**     | MSI clean uninstall (`msiexec /x`, post-Q22)                                                              | **NOT EXECUTED**                           | Aborted at Q05 prior to teardown                                                                                                                            |
| **Q05**     | Install directory NTFS DACL (`%ProgramFiles%\Veyonix\Agent`)                                              | **FAILED (HARNESS EXCEPTION)**             | `Test-NtfsDacls.ps1:191` threw `IdentityNotMappedException` on `.Translate([SecurityIdentifier])`                                                           |
| **Q06–Q09** | `ProgramData\Veyonix`, `trust`, `agent.toml` DACLs & live symlink/junction rejection                      | **NOT EXECUTED**                           | Aborted in `Test-NtfsDacls.ps1` at Q05 (`q05-q09-dacl-stderr.log` `0` bytes)                                                                                |
| **Q10–Q11** | `VeyonixAgent` service identity (`LocalSystem`) & SCM lifecycle                                           | **NOT EXECUTED**                           | Aborted at Q05                                                                                                                                              |
| **Q12–Q22** | Installed-binary trust bundle, policy signature, rollback, offline boot, reconnection & uninstall hygiene | **NOT EXECUTED**                           | Aborted at Q05                                                                                                                                              |

- **Gate `RG-08` Conclusion:** Remains **`PENDING`**.

---

## D. Deprecated `actions/attest-sbom` Investigation & Remediation

### Upstream Finding

- In post-merge Job B (`162446959907`), `actions/attest-sbom@c604332985a26aa8cf1bdc465b92731239ec6b9e` (`v4.1.0`) succeeded and minted verified Attestation `88333018`, but emitted:
  `##[warning]actions/attest-sbom has been deprecated, please use actions/attest instead`
- Direct inspection of upstream `actions/attest-sbom@c6043329...` `action.yml` confirmed it is a thin composite wrapper that logs the deprecation warning and forwards `subject-path` and `sbom-path` directly to `actions/attest`.
- Direct inspection of upstream **`actions/attest@v4.2.2`** (`1e69f48acb82d1966a394da916b4c1698aa569d6`, committed `2026-08-04T20:34:36Z`, upstream signature `verified: true`, runtime `node24`) `action.yml`, `README.md`, and `src/sbom.ts` confirmed:
  - Passing `sbom-path` activates `actions/attest`'s official **SBOM attestation mode** (mutually exclusive with `predicate-type`/`predicate-path`).
  - `src/sbom.ts` parses and validates CycloneDX JSON (`bomFormat`, `serialNumber`, `specVersion`) and emits the exact same `predicateType: 'https://cyclonedx.org/bom'` in-toto statement signed via Sigstore OIDC.

### Exact Migration & Security Boundary Comparison

| Property                              | Before (`T0M.17`)                                                                                                                                                                                                                                                                  | After (`T0M.18`)                                                                                                                                                                                                                                                                                              |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SBOM Attestation Action               | `actions/attest-sbom@c604332985a26aa8cf1bdc465b92731239ec6b9e # v4.1.0` (deprecated wrapper)                                                                                                                                                                                       | `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2` (native `node24`, verified upstream signature)                                                                                                                                                                                             |
| Inputs                                | `subject-path: 'supply-chain-trusted/SHA256SUMS.json'`, `sbom-path: 'supply-chain-trusted/veyonix-sbom.cdx.json'`                                                                                                                                                                  | Identical (`subject-path` + `sbom-path` in official SBOM mode -> `https://cyclonedx.org/bom`)                                                                                                                                                                                                                 |
| Build Provenance Action               | `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2`                                                                                                                                                                                                | Preserved unchanged                                                                                                                                                                                                                                                                                           |
| Top-Level / Job A / Job B Permissions | Top-level `{}`; Job A `contents: read`; Job B `contents: read`, `id-token: write`, `attestations: write` (`push` to `refs/heads/main` only, `needs: [verify-sbom-and-provenance]`, `ref: ${{ github.sha }}`, `persist-credentials: false`, zero `download-artifact`, zero secrets) | **100% preserved unchanged**                                                                                                                                                                                                                                                                                  |
| Template Parity                       | `.github/workflows/supply-chain-attestation.yml` == `infra/ci-templates/supply-chain-attestation.yml`                                                                                                                                                                              | **100% preserved** (both files updated together)                                                                                                                                                                                                                                                              |
| Regression Tests                      | `SupplyChainAndReleaseVerification.test.ts` (6 tests)                                                                                                                                                                                                                              | Extended to assert zero `actions/attest-sbom`, pinned `actions/attest@1e69f48a...`, preserved `actions/attest-build-provenance@4d101475...`, exact `subject-path`/`sbom-path`, no conflicting `predicate-type`/`predicate-path`, minimal Job B write permissions, and all 12 supply-chain workflow invariants |

---

## E. Reconciled Release Gate Matrix Summary

Updated in `docs/engineering/release-readiness/T0M10_RELEASE_GATE_MATRIX.md`:

| Gate ID           | Status        | Summary                                                                                                                                                                                                                                                                                      |
| ----------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RG-01`           | **PASS**      | Git & baseline integrity verified                                                                                                                                                                                                                                                            |
| `RG-02`           | **PASS**      | `main` classic branch protection active & verified (T0M.16, 12/12 GET checks; 9 checks pinned to `app_id: 15368`, `strict: true`, `enforce_admins: true`)                                                                                                                                    |
| `RG-03` – `RG-07` | **PASS**      | Security audits, backend RLS/E2E, Rust static/cross-target, Docker/Compose, DEF-026 scripts & templates                                                                                                                                                                                      |
| **`RG-08`**       | **`PENDING`** | Activated on `main`, but live `workflow_dispatch` Run `52530067601` (Windows Server 2025) aborted at Q05 (`Test-NtfsDacls.ps1:191` `IdentityNotMappedException`); requires harness fix & re-run                                                                                              |
| **`RG-09`**       | **`PENDING`** | Native Windows 10 (22H2 ESU) & Windows 11 client VM Q01–Q22 lab execution still required (`ProductType == 1`)                                                                                                                                                                                |
| `RG-10`           | **PASS**      | Signing provider custody architecture (`SigningProvider.ts`)                                                                                                                                                                                                                                 |
| **`RG-11`**       | **`PENDING`** | Live PKCS#11 v3+ HSM (`CKM_EDDSA`), async signing delegation (`DEF-035`), and offline dual-control root trust-anchor ceremony still required                                                                                                                                                 |
| `RG-12`           | **PASS**      | Fail-closed Authenticode & manifest verification scripts                                                                                                                                                                                                                                     |
| **`RG-13`**       | **`PENDING`** | Production EV/OV Authenticode certificate, RFC 3161 timestamping, and offline release-signing enclave still required                                                                                                                                                                         |
| `RG-14`           | **PASS**      | Local zero-dep CycloneDX 1.5 SBOM + `SHA256SUMS.json` + SLSA v1.0 Provenance tooling                                                                                                                                                                                                         |
| **`RG-15`**       | **`PASS`**    | **Closed in T0M.18:** Post-merge `main` (`0d2a4977...`) Run `52508114105` Job B (`162446959907`) minted Attestation `88333006` (SLSA v1.0) & `88333018` (CycloneDX 1.5); both independently verified (`exit 0`) via `gh attestation verify` against `SHA256SUMS.json` (`sha256:23e5016a...`) |
| `RG-16` – `RG-17` | **PASS**      | Offline revocation observability & Windows platform integrity ADR                                                                                                                                                                                                                            |
| **`RG-18`**       | **`BLOCKED`** | Production deployment authorization blocked by `RG-08`, `RG-09`, `RG-11`, and `RG-13`; release remains **`NOT FOR PRODUCTION DEPLOYMENT`**                                                                                                                                                   |

---

## F. Verification Inventory

### Local Checks Executed in Isolated Worktree (`feat/t0m18-postmerge-evidence`)

- PyYAML (`6.0.3`) strict parsing & custom static Actions security audit (all 3 workflows): **PASS**
- External workflow linters (`actionlint`, `zizmor`, `yamllint`): **NOT INSTALLED ON HOST** (explicitly not marked passed)
- `pnpm exec prettier --check` & `pnpm --filter=@veyonix/backend format:check`: **PASS**
- `pnpm typecheck` (6/6 packages), `pnpm lint` (6/6 packages), ESLint on `SupplyChainAndReleaseVerification.test.ts`: **PASS**
- `git diff --check` & secret/credential/PEM scan: **PASS**
- Full backend unit & security regression tests (`pnpm --filter=@veyonix/backend test`): **19/19 files, 127/127 passed** (`SupplyChainAndReleaseVerification.test.ts` **6/6**)
- Local CycloneDX 1.5 SBOM + `SHA256SUMS.json` + SLSA v1.0 provenance generation & verification: **PASS** (`1,376` components, `3` verified artifacts, `0` errors)

### Hosted GitHub Actions Evidence Referenced

- Post-merge `main` (`0d2a4977...`) `Veyonix CI` Run [`52508114135`](https://github.com/RevolveVaed/Veyonix/actions/runs/52508114135): **9/9 `completed / success`**
- Post-merge `main` (`0d2a4977...`) `Supply-Chain` Run [`52508114105`](https://github.com/RevolveVaed/Veyonix/actions/runs/52508114105): **Job A `success`, Job B `success`** (Attestations `88333006` & `88333018` independently verified `exit 0`)
- Post-merge `main` (`0d2a4977...`) `Windows Server Runtime Qualification` Run [`52530067601`](https://github.com/RevolveVaed/Veyonix/actions/runs/52530067601): **`failure` at Q05** (`Test-NtfsDacls.ps1:191`)
- T0M.18 PR hosted CI verification runs (`Veyonix CI` 9/9 + `Supply-Chain` Job A `success` / Job B `skipped`) are recorded directly on the opened PR and final delivery handover after pushing this report commit.

---

## G. Outstanding Risks & External Prerequisites

1. **`RG-08` Qualification Harness Defect (`Test-NtfsDacls.ps1:139,191`):** Must replace `.Translate([SecurityIdentifier])` with `$acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])` and add `try/catch` isolation in `Invoke-VeyonixWindowsQualification.ps1:291` in a focused follow-up PR, then re-dispatch `windows-runtime-qualification.yml` on `main` to achieve full Q01–Q22 pass and close `RG-08`.
2. **Post-Merge Re-Verification of Migrated `actions/attest@v4.2.2`:** Because Job B only runs on `push` to `refs/heads/main`, the migrated `actions/attest@1e69f48a...` step runs in production mode after the owner merges the T0M.18 PR (at which point zero deprecation warnings and valid `gh attestation verify` on the new `main` SHA should be confirmed).
3. **External Non-CI Release Blockers:** `RG-09` (native Windows 10/11 client VMs), `RG-11` (live PKCS#11 v3+ HSM + async `signRawMessage()` + offline root trust-anchor ceremony), `RG-13` (commercial EV/OV Authenticode + RFC 3161 timestamping + offline release-signing enclave), and `RG-18` (explicit production deployment authorization).

---

## H. Final Verdict & Release Classification

- **Final Verdict:** **`T0M.18 PARTIALLY VERIFIED — ONE OR MORE GATES REMAIN PENDING`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
