# VEYONIX T0M.17 — Secure CI Workflow Activation & Supply-Chain Attestation Proposal

| Field                             | Value                                                                                                                                     |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| **Mission**                       | `VEYONIX-T0M.17` — Secure CI Workflow Activation & Supply-Chain Attestation                                                               |
| **Primary Gates**                 | `RG-08 / DEF-033` (Windows Server Runtime Qualification CI) and `RG-15 / DEF-037` (GitHub Artifact Attestations)                          |
| **Repository**                    | `RevolveVaed/Veyonix` (`public`, personal `User` owner, `sha256` Git object format)                                                       |
| **Verified `main` SHA**           | `8de733d9bf993ffd5c2562842c828a8eae15e281cc5eec80ac58ab086eb4b857` (`protected: true`, RG-02 active, `0` open PRs)                        |
| **Proposed Branch / PR Target**   | Fresh branch `feat/secure-workflow-activation` (branched from `origin/main` in a clean worktree) -> `main`                                |
| **OAuth `workflow` Scope Status** | **`ABSENT`** (`X-OAuth-Scopes: gist, read:org, repo` — owner must run `gh auth refresh -s workflow` before pushing `.github/workflows/*`) |
| **Checkpoint Status**             | **`STOPPED AT PHASE 3 — AWAITING OWNER SCOPE REFRESH & EXPLICIT APPROVAL (APPROVE T0M17 WORKFLOW ACTIVATION)`**                           |
| **Mutations Performed**           | **None (`0` changes to `.github/workflows/`, `0` GitHub API writes, `0` branches/PRs created)**                                           |
| **Release Classification**        | **`NOT FOR PRODUCTION DEPLOYMENT`**                                                                                                       |

---

## 1. Phase 1 — Live Governance & Branch Protection Preflight

Re-fetched directly from the live GitHub API on `2026-12-29` (read-only):

- **Default branch (`main`):** `8de733d9bf993ffd5c2562842c828a8eae15e281cc5eec80ac58ab086eb4b857`, `protected: true`.
- **Classic Branch Protection (`RG-02`):** Active and intact:
  - `required_pull_request_reviews`: active (`required_approving_review_count: 0`, `dismiss_stale_reviews: true`, `require_code_owner_reviews: false`, `require_last_push_approval: false`).
  - `required_status_checks.strict: true` with all **9** mandatory checks pinned strictly to GitHub Actions App ID **`15368`**:
    1. `Lint, Type Check & Format Check`
    2. `Dependency Security Audit`
    3. `Unit Tests`
    4. `Integration & E2E (PG 17 + Redis 7)`
    5. `Integration & E2E (PG 18 + Redis 8)`
    6. `Build & Schema Validation`
    7. `Rust Agent (ubuntu-latest)`
    8. `Rust Agent (windows-latest)`
    9. `Docker Production Image & Live SIGTERM Validation`
  - `enforce_admins: true`, `required_conversation_resolution: true`, `allow_force_pushes: false`, `allow_deletions: false`, `restrictions: null`.
- **Repository Rulesets:** `[]` (`0` conflicting rulesets).
- **Open Pull Requests:** `[]` (`0` open PRs).
- **Template Parity with `origin/main`:** Both `infra/ci-templates/windows-runtime-qualification.yml` and `infra/ci-templates/supply-chain-attestation.yml` have `0` diffs against `origin/main` and pass strict YAML parsing (`PyYAML 6.0.3`).
- **Available Local Linters:** `gh 2.108.0` and `Python 3 / PyYAML 6.0.3` are installed; `actionlint`, `zizmor`, `yamllint`, and `jq` are absent on this host (will be reported honestly in Phase 5 rather than marked passed).

---

## 2. Phase 2 — Authentication & OAuth Scope Preflight

- **Authenticated Account:** `RevolveVaed` (`id: 374139206`, `type: "User"`).
- **Repository Permissions:** `admin: true`, `maintain: true`, `push: true`, `triage: true`, `pull: true`.
- **Live OAuth Scopes (`X-OAuth-Scopes`):** `gist, read:org, repo` (no token value printed or extracted).
- **Blocking Auth Prerequisite:** The **`workflow`** scope is **currently absent**. GitHub rejects any push that creates or updates files under `.github/workflows/` unless the OAuth token carries the `workflow` scope.
- **Required Owner Command:**

  ```bash
  gh auth refresh -s workflow
  ```

---

## 3. Exact Proposed File Changes (Phase 4 Scope After Approval)

| #   | Target File                                                                                                        | Change Type                                                                           | Exact Scope & Security Guarantee                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| --- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `.github/workflows/windows-runtime-qualification.yml`                                                              | **Add** (copied verbatim from `infra/ci-templates/windows-runtime-qualification.yml`) | Activates hosted **Windows Server** Q01–Q22 qualification workflow (`workflow_dispatch` + `pull_request` on `apps/agent/**` & `scripts/windows/**`). Preserves explicit non-client classification (closes `RG-08` only after post-merge dispatch; **never** satisfies `RG-09`).                                                                                                                                                                                              |
| 2   | `.github/workflows/supply-chain-attestation.yml`                                                                   | **Add** (copied verbatim from `infra/ci-templates/supply-chain-attestation.yml`)      | Activates two-job trust-separated CycloneDX 1.5 SBOM + `SHA256SUMS.json` + SLSA v1.0 provenance verification (Job A read-only) and `main`-push-only OIDC GitHub Artifact Attestations (Job B).                                                                                                                                                                                                                                                                               |
| 3   | `.github/workflows/ci.yml` (line 486 only)                                                                         | **Modify** (1-line metadata reconciliation)                                           | Updates `signingStatus = "UNSIGNED_TEST_ARTIFACT"` -> `signingStatus = "UNSIGNED_DEV_ARTIFACT"` in `BUILD-METADATA.json` generation. Preserves the explicit `warning = "NOT FOR PRODUCTION DEPLOYMENT — Authenticode and offline Ed25519 production signing are not performed in CI."`, preserves `-BuildUnsigned`, and leaves all 9 mandatory job names untouched. Repo-wide grep confirmed line 486 is the **sole** remaining non-doc emitter of `UNSIGNED_TEST_ARTIFACT`. |
| 4   | `apps/backend/tests/unit/security/SupplyChainAndReleaseVerification.test.ts`                                       | **Modify**                                                                            | Extends security regression tests to assert all 8 T0M.17 workflow security invariants directly on the activated `.github/workflows/windows-runtime-qualification.yml`, `.github/workflows/supply-chain-attestation.yml`, and `.github/workflows/ci.yml` (`UNSIGNED_DEV_ARTIFACT` + `NOT FOR PRODUCTION DEPLOYMENT`, rejecting `UNSIGNED_TEST_ARTIFACT`).                                                                                                                     |
| 5   | `docs/engineering/release-readiness/T0M10_RELEASE_GATE_MATRIX.md`                                                  | **Modify**                                                                            | Updates `RG-02` to `PASS` (verified in T0M.16), updates `RG-08` and `RG-15` prerequisite notes to reflect PR activation state while keeping both **`PENDING`** until real post-merge executions & `gh attestation verify` succeed, and keeps `RG-09`, `RG-11`, `RG-13` `PENDING` and `RG-18` `BLOCKED`.                                                                                                                                                                      |
| 6   | `docs/engineering/release-readiness/T0M17_WORKFLOW_ACTIVATION_PROPOSAL.md` & `T0M17_WORKFLOW_ACTIVATION_REPORT.md` | **Add**                                                                               | Records T0M.17 preflight, approval evidence, static/regression results, PR link, and hosted 9-check + supply-chain Job A results.                                                                                                                                                                                                                                                                                                                                            |

- **Unchanged Protected Assets:** No branch-protection edits, no required-check renames or additions, no changes to `infra/ci-templates/*.yml`, no production signing/secrets, and no modifications to `/home/vaed/Desktop/Veyonix/Veyonix-` (SHA-1 repo) or pre-existing local uncommitted files (Phase 4 will use a clean `git worktree` branched from `origin/main`).

---

## 4. Complete Permission Audit (Every Job Across All Three Workflows)

| Workflow                                              | Top-Level `permissions`      | Job ID / Name                                                                                         | Job `permissions`                                                                                                                                   | Secrets Used                            | Checkout `persist-credentials` |
| ----------------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- | ------------------------------ |
| `.github/workflows/windows-runtime-qualification.yml` | `{}` (deny-all default)      | `windows-server-runtime-qualification` (`Windows Server Runtime Qualification (NOT Win10/11 Client)`) | `contents: read` only                                                                                                                               | None (`0`)                              | `false`                        |
| `.github/workflows/supply-chain-attestation.yml`      | `{}` (deny-all default)      | **Job A:** `verify-sbom-and-provenance` (`Verify CycloneDX SBOM & SLSA Provenance (Read-Only)`)       | `contents: read` only                                                                                                                               | None (`0`)                              | `false`                        |
| `.github/workflows/supply-chain-attestation.yml`      | `{}` (deny-all default)      | **Job B:** `attest-main-artifacts` (`Attest Trusted Main SBOM & Provenance (Main Push Only)`)         | `contents: read`, `id-token: write`, `attestations: write` (strictly gated by `if: github.event_name == 'push' && github.ref == 'refs/heads/main'`) | None (`0` — OIDC keyless Sigstore only) | `false`                        |
| `.github/workflows/ci.yml`                            | `contents: read` (unchanged) | All 7 jobs / 9 matrix checks (unchanged)                                                              | Inherited `contents: read` only                                                                                                                     | None (`0`)                              | Unchanged                      |

---

## 5. Third-Party Action Immutable SHA Verification (Live Upstream GitHub API)

Every `uses:` directive across both activated workflow templates is pinned to an immutable 40-character hexadecimal commit SHA (zero mutable tags) and was independently verified live on `2026-12-29` against its upstream GitHub repository:

| Action Repository                 | Pinned Commit SHA                          | Comment Ref | Live Upstream Ref Resolution                              | Commit Date (UTC)      | Upstream Signature | Used In                                |
| --------------------------------- | ------------------------------------------ | ----------- | --------------------------------------------------------- | ---------------------- | ------------------ | -------------------------------------- |
| `actions/checkout`                | `df4cb1c069e1874edd31b4311f1884172cec0e10` | `v6.0.3`    | `tag:v6.0.3` -> **`EXACT_REF_MATCH`** (SHA-256 Git aware) | `2026-06-02T14:31:30Z` | `verified: true`   | Both templates                         |
| `dtolnay/rust-toolchain`          | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` | `stable`    | `branch:stable` -> **`EXACT_REF_MATCH`**                  | `2026-12-10T02:05:09Z` | `verified: true`   | `windows-runtime-qualification.yml`    |
| `actions/upload-artifact`         | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `v7.0.2`    | `tag:v7.0.2` -> **`EXACT_REF_MATCH`**                     | `2026-10-07T10:00:52Z` | `verified: true`   | Both templates                         |
| `actions/setup-node`              | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` | `v7.2.0`    | `tag:v7.2.0` -> **`EXACT_REF_MATCH`**                     | `2026-12-02T02:44:01Z` | `verified: true`   | `supply-chain-attestation.yml`         |
| `actions/attest-build-provenance` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | `v4.2.2`    | `tag:v4.2.2` -> **`EXACT_REF_MATCH`**                     | `2026-08-06T19:54:05Z` | `verified: true`   | `supply-chain-attestation.yml` (Job B) |
| `actions/attest-sbom`             | `c604332985a26aa8cf1bdc465b92731239ec6b9e` | `v4.1.0`    | `tag:v4.1.0` -> **`EXACT_REF_MATCH`**                     | `2026-03-03T01:24:35Z` | `verified: true`   | `supply-chain-attestation.yml` (Job B) |

Upstream `action.yml` input schemas for `actions/attest-build-provenance@4d101475...` (`subject-path`) and `actions/attest-sbom@c6043329...` (`subject-path`, `sbom-path`) were verified live against the pinned SHAs.

---

## 6. Supply-Chain Trust-Boundary & Branch-Protection Compatibility Analysis

### Supply-Chain Trust Boundary (`supply-chain-attestation.yml`)

1. **Untrusted PR Domain (Job A — `verify-sbom-and-provenance`):** Runs with strictly `contents: read` (`persist-credentials: false`, zero `id-token`, zero `attestations`, zero secrets). Even a malicious fork/branch PR cannot mint OIDC tokens or attestations.
2. **Trusted Main Domain (Job B — `attest-main-artifacts`):** Guarded by `if: github.event_name == 'push' && github.ref == 'refs/heads/main'` and `needs: [verify-sbom-and-provenance]`. Performs a fresh clean checkout of `ref: ${{ github.sha }}` (`persist-credentials: false`), asserts `git rev-parse HEAD == $GITHUB_SHA`, **never** calls `actions/download-artifact` or consumes Job A / PR outputs, regenerates and verifies `veyonix-sbom.cdx.json` + `SHA256SUMS.json` + `veyonix-provenance.intoto.json` from trusted `main`, and only then invokes `actions/attest-build-provenance` and `actions/attest-sbom`.
3. **Windows Server vs. Windows 10/11 Client Boundary (`windows-runtime-qualification.yml`):** Invokes `Invoke-VeyonixWindowsQualification.ps1` without `-AllowPreClean` against the installed binary from the freshly built unsigned MSI (`-BuildUnsigned`, WiX `4.0.6`). Explicitly labels the runner as Windows Server (non-client); closing `RG-08` after post-merge dispatch **never** satisfies `RG-09`.

### Existing Branch Protection (`RG-02`) Compatibility

- All **9** mandatory check names in `.github/workflows/ci.yml` (`app_id: 15368`) remain **byte-for-byte unchanged**.
- Neither newly activated workflow is added to `main`'s required status-check list in T0M.17 (preserving clean mergeability on PRs that do not touch `apps/agent/**` or `scripts/windows/**`).
- `strict: true`, `enforce_admins: true`, `required_conversation_resolution: true`, and `required_approving_review_count: 0` remain untouched.

---

## 7. Expected GitHub Actions Triggers & Post-Merge Verification Plan

| Event                                                                 | Expected Triggered Workflows & Jobs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **T0M.17 PR (`feat/secure-workflow-activation` -> `main`)**           | 1. `Veyonix CI` — all **9/9** mandatory checks.<br>2. `Supply-Chain SBOM & Provenance Qualification` — **Job A** (`Verify CycloneDX SBOM & SLSA Provenance (Read-Only)`) runs; **Job B** (`Attest Trusted Main SBOM & Provenance`) is **skipped** (`github.event_name != 'push'`).<br>3. `Windows Server Runtime Qualification (Non-Client)` — does **not** trigger on this PR unless `apps/agent/**` or `scripts/windows/**` is modified (intended path filter).                                                   |
| **Post-Merge `push` to `main` (After Owner Merges PR)**               | 1. `Veyonix CI` — all **9/9** checks on `main`.<br>2. `Supply-Chain SBOM & Provenance Qualification` — **Job A** runs, followed by **Job B** minting live Sigstore OIDC build provenance & CycloneDX SBOM attestations on `main`. Verified via `gh attestation verify` (`gh 2.108.0`) against `--repo RevolveVaed/Veyonix --signer-workflow RevolveVaed/Veyonix/.github/workflows/supply-chain-attestation.yml` (default SLSA v1 provenance + `--predicate-type https://cyclonedx.org/bom`) before closing `RG-15`. |
| **Post-Merge Manual `workflow_dispatch` on `main` (Owner-Triggered)** | `Windows Server Runtime Qualification (Non-Client)` runs Q01–Q22 on `windows-latest` (Windows Server); verified report & logs close `RG-08` only (leaving `RG-09` open).                                                                                                                                                                                                                                                                                                                                            |

---

## 8. Rollback Plan

1. **Before PR Merge:** Simply close the `feat/secure-workflow-activation` PR and delete the feature branch; `main` and `.github/workflows/ci.yml` remain completely unaffected.
2. **After PR Merge (Through Protected `main` PR Workflow):** Revert the merge commit on a new feature branch (removing `.github/workflows/windows-runtime-qualification.yml` and `.github/workflows/supply-chain-attestation.yml`, and reverting `.github/workflows/ci.yml:486` if needed), pass all 9 existing required CI checks, and merge via PR. Because neither new workflow is added to `main`'s branch-protection required checks, reverting them cannot deadlock branch protection.

---

## 9. Mandatory Owner Checkpoint

Execution is **STOPPED** prior to modifying `.github/workflows/` or creating/pushing any branch or PR.

To proceed to Phases 4–7 (implement in a clean worktree on `feat/secure-workflow-activation`, run local static/security/regression/SBOM/SLSA validation, push, open the PR targeting `main`, observe all 9 mandatory CI checks + supply-chain Job A, and publish `T0M17_WORKFLOW_ACTIVATION_REPORT.md` leaving the PR open for owner review):

1. Refresh the GitHub CLI token with the `workflow` scope on this host:
   ```bash
   gh auth refresh -s workflow
   ```
2. Reply with the exact separate approval phrase:
   ```text
   APPROVE T0M17 WORKFLOW ACTIVATION
   ```

**Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
