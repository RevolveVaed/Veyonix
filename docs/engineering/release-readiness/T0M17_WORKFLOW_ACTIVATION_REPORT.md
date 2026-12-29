# VEYONIX T0M.17 — Secure CI Workflow Activation & Supply-Chain Attestation Report

| Field                                           | Value                                                                                                                                                                                                                |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Mission**                                     | `VEYONIX-T0M.17` — Secure CI Workflow Activation & Supply-Chain Attestation                                                                                                                                          |
| **Primary Gates**                               | `RG-08 / DEF-033` (Windows Server Runtime Qualification CI) and `RG-15 / DEF-037` (GitHub Artifact Attestations)                                                                                                     |
| **Repository**                                  | `RevolveVaed/Veyonix` (`public`, `sha256` Git object format)                                                                                                                                                         |
| **Pull Request**                                | [#6 — `T0M.17: Activate Hardened Windows Qualification and Supply-Chain Attestation`](https://github.com/RevolveVaed/Veyonix/pull/6)                                                                                 |
| **PR State**                                    | **`OPEN`** (`base: main`, `head: feat/secure-workflow-activation`, `mergeable: MERGEABLE`, **NOT merged**, **NOT approved on GitHub**)                                                                               |
| **Base (`main`) SHA (Initial & Final)**         | `8de733d9bf993ffd5c2562842c828a8eae15e281cc5eec80ac58ab086eb4b857` (`protected: true`, RG-02 intact — **0 direct pushes to `main`**)                                                                                 |
| **Activation Commit SHA (`COMMIT_1`)**          | `bfdd20c4468e6ab14d87abde375c99b31b6a998729f2de3982e1502862c14cf6` (`ci(security): activate Windows qualification and supply-chain attestation workflows`)                                                           |
| **Report Commit**                               | `docs(release): add T0M.17 workflow activation report` (adds this file as the final PR #6 commit; verified by its own hosted PR-tip runs)                                                                            |
| **Owner Authorization Evidence**                | Owner refreshed OAuth `workflow` scope (`X-OAuth-Scopes: gist, read:org, repo, workflow`) and submitted separate approval `APPROVE T0M17 WORKFLOW ACTIVATION` (`2026-12-29T15:47:33+05:30` / `2026-12-29T10:17:33Z`) |
| **Hosted CI on `bfdd20c4...` (`Veyonix CI`)**   | [Run `52499830817`](https://github.com/RevolveVaed/Veyonix/actions/runs/52499830817) — **9/9 `completed / success`**                                                                                                 |
| **Hosted CI on `bfdd20c4...` (`Supply-Chain`)** | [Run `52499831004`](https://github.com/RevolveVaed/Veyonix/actions/runs/52499831004) — Job A `completed / success`, Job B `completed / skipped`                                                                      |
| **`RG-08` / `RG-15` Status**                    | **`PENDING`** (post-merge live execution & `gh attestation verify` required after owner merges PR #6)                                                                                                                |
| **Release Classification**                      | **`NOT FOR PRODUCTION DEPLOYMENT`**                                                                                                                                                                                  |
| **Completion Verdict**                          | **`WORKFLOW ACTIVATION PR VERIFIED — READY FOR OWNER MERGE DECISION`** _(Engineering qualification verdict only — NOT a GitHub PR approval)_                                                                         |

---

## 1. Branch Topology, Owner Authorization & Exact Activated Files

- **Clean Isolation:** Implemented in an isolated `git worktree` branched freshly from `origin/main` (`8de733d9bf993ffd5c2562842c828a8eae15e281cc5eec80ac58ab086eb4b857`) on `feat/secure-workflow-activation` — the prior `feat/release-readiness-qualification` branch and all pre-existing local uncommitted files were preserved untouched.
- **Owner Authorization:** Execution paused at the Phase 3 mandatory checkpoint with `0` mutations until the repository owner refreshed the GitHub CLI `workflow` OAuth scope (`X-OAuth-Scopes: gist, read:org, repo, workflow`) and replied separately with `APPROVE T0M17 WORKFLOW ACTIVATION` at `2026-12-29T15:47:33+05:30`.
- **Exact Files Activated / Changed in PR #6:**
  1. `.github/workflows/windows-runtime-qualification.yml` — **Added** (byte-for-byte copy of `infra/ci-templates/windows-runtime-qualification.yml`).
  2. `.github/workflows/supply-chain-attestation.yml` — **Added** (byte-for-byte copy of `infra/ci-templates/supply-chain-attestation.yml`).
  3. `.github/workflows/ci.yml` — **Modified** (`+1 / -1`, line 486 only): reconciled legacy `signingStatus = "UNSIGNED_TEST_ARTIFACT"` to canonical `"UNSIGNED_DEV_ARTIFACT"` in `BUILD-METADATA.json`, preserving `NOT FOR PRODUCTION DEPLOYMENT`, `-BuildUnsigned`, and all nine mandatory `RG-02` job definitions.
  4. `apps/backend/tests/unit/security/SupplyChainAndReleaseVerification.test.ts` — **Modified**: added T0M.17 regression test asserting all 8 activated-workflow trust-isolation, 40-char SHA-pinning, `UNSIGNED_DEV_ARTIFACT`, `NOT FOR PRODUCTION DEPLOYMENT`, and 9-check preservation invariants directly on `.github/workflows/*.yml`.
  5. `docs/engineering/release-readiness/T0M10_RELEASE_GATE_MATRIX.md` — **Modified**: updated `RG-02` to `PASS` (verified in T0M.16), updated `RG-08`, `RG-15`, and `RG-18` notes while keeping `RG-08`, `RG-09`, `RG-11`, `RG-13`, and `RG-15` strictly `PENDING` and `RG-18` `BLOCKED`.
  6. `docs/engineering/release-readiness/T0M17_WORKFLOW_ACTIVATION_PROPOSAL.md` — **Added**: Phase 1–3 audit and approval proposal.
  7. `docs/engineering/release-readiness/T0M17_WORKFLOW_ACTIVATION_REPORT.md` — **Added**: this report.

---

## 2. Permission Analysis & Upstream Third-Party Action SHA Audit

### Per-Job Permission Matrix

| Workflow                                              | Top-Level `permissions` | Job                                     | Job `permissions`                                          | Secrets / Credentials                                                                                                                                                                                                                                |
| ----------------------------------------------------- | ----------------------- | --------------------------------------- | ---------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.github/workflows/windows-runtime-qualification.yml` | `{}`                    | `windows-server-runtime-qualification`  | `contents: read` only                                      | `0` secrets, `persist-credentials: false`, no `-AllowPreClean`, `-BuildUnsigned`                                                                                                                                                                     |
| `.github/workflows/supply-chain-attestation.yml`      | `{}`                    | **Job A:** `verify-sbom-and-provenance` | `contents: read` only                                      | `0` secrets, `0` OIDC/attestations, `persist-credentials: false`                                                                                                                                                                                     |
| `.github/workflows/supply-chain-attestation.yml`      | `{}`                    | **Job B:** `attest-main-artifacts`      | `contents: read`, `id-token: write`, `attestations: write` | Strictly gated by `if: github.event_name == 'push' && github.ref == 'refs/heads/main'` + `needs: [verify-sbom-and-provenance]`; clean `ref: ${{ github.sha }}` checkout + `git rev-parse HEAD == $GITHUB_SHA`; zero `download-artifact`; `0` secrets |
| `.github/workflows/ci.yml`                            | `contents: read`        | All 7 jobs (9 checks)                   | Inherited `contents: read`                                 | `0` production secrets; all 9 RG-02 job names unchanged                                                                                                                                                                                              |

### Upstream Third-Party Action SHA Audit (6/6 Verified Live on `2026-12-29`)

| Action                            | Immutable 40-Char Commit SHA               | Upstream Ref & Match                                | Upstream Signature |
| --------------------------------- | ------------------------------------------ | --------------------------------------------------- | ------------------ |
| `actions/checkout`                | `df4cb1c069e1874edd31b4311f1884172cec0e10` | `tag:v6.0.3` (`EXACT_REF_MATCH`, SHA-256 Git aware) | `verified: true`   |
| `dtolnay/rust-toolchain`          | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` | `branch:stable` (`EXACT_REF_MATCH`)                 | `verified: true`   |
| `actions/upload-artifact`         | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | `tag:v7.0.2` (`EXACT_REF_MATCH`)                    | `verified: true`   |
| `actions/setup-node`              | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` | `tag:v7.2.0` (`EXACT_REF_MATCH`)                    | `verified: true`   |
| `actions/attest-build-provenance` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | `tag:v4.2.2` (`EXACT_REF_MATCH`)                    | `verified: true`   |
| `actions/attest-sbom`             | `c604332985a26aa8cf1bdc465b92731239ec6b9e` | `tag:v4.1.0` (`EXACT_REF_MATCH`)                    | `verified: true`   |

---

## 3. Local Static, Security & Regression Verification (Phase 5)

| Check                                                                            | Status            | Exact Result                                                                                                                                                                           |
| -------------------------------------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| YAML Syntax (`PyYAML 6.0.3`)                                                     | **PASS**          | All 3 workflows under `.github/workflows/` parsed cleanly                                                                                                                              |
| External `actionlint` / `zizmor` / `yamllint`                                    | **NOT INSTALLED** | Binaries not installed on Kali host (explicitly not marked passed)                                                                                                                     |
| Custom Python Static Actions Security Audit                                      | **PASS**          | Top-level `permissions: {}`, `persist-credentials: false`, zero `pull_request_target`, zero `github.event.*` shell interpolation, zero `secrets.*`, 6/6 upstream-verified 40-char SHAs |
| Prettier (`--check` + `@veyonix/backend format:check`)                           | **PASS**          | All matched files use Prettier code style                                                                                                                                              |
| Monorepo Typecheck (`pnpm typecheck`) & Lint (`pnpm lint` + ESLint on test file) | **PASS**          | 6/6 packages + test file passed with 0 errors                                                                                                                                          |
| `git diff --check` & Secret/Credential/PEM Scan                                  | **PASS**          | 0 whitespace errors, 0 secret matches                                                                                                                                                  |
| Backend Unit & Security Regression Tests (`pnpm --filter=@veyonix/backend test`) | **PASS**          | **19/19 files, 127/127 passed** (`SupplyChainAndReleaseVerification.test.ts` **6/6**, `644ms`)                                                                                         |
| Local CycloneDX 1.5 SBOM + `SHA256SUMS.json` + SLSA v1.0 Provenance              | **PASS**          | `ok: true`, `1,376` components (`1,034` npm + `342` cargo), `3` verified artifacts, `signingState: UNSIGNED_DEV_ARTIFACT`, `0` errors                                                  |

---

## 4. Hosted GitHub Actions PR #6 Verification (`bfdd20c4...`)

### 4.1 Nine Mandatory `Veyonix CI` Checks — [Run `52499830817`](https://github.com/RevolveVaed/Veyonix/actions/runs/52499830817)

- **Head SHA:** `bfdd20c4468e6ab14d87abde375c99b31b6a998729f2de3982e1502862c14cf6` (`pull_request`)
- **Overall Conclusion:** **`success`** (**9/9 `completed / success`**)

| #   | Job ID         | Verbatim Required Check Name                        | Status / Conclusion   | Verified Details                                                                                                                                                                                                                                                                        |
| --- | -------------- | --------------------------------------------------- | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `162418595620` | `Lint, Type Check & Format Check`                   | `completed / success` | `39s`                                                                                                                                                                                                                                                                                   |
| 2   | `162418595719` | `Dependency Security Audit`                         | `completed / success` | `16s`                                                                                                                                                                                                                                                                                   |
| 3   | `162418596039` | `Unit Tests`                                        | `completed / success` | **19/19 files, 127/127 passed** (`SupplyChainAndReleaseVerification.test.ts` **6/6**, `1052ms`)                                                                                                                                                                                         |
| 4   | `162418595762` | `Integration & E2E (PG 17 + Redis 7)`               | `completed / success` | `1m47s`                                                                                                                                                                                                                                                                                 |
| 5   | `162418595269` | `Integration & E2E (PG 18 + Redis 8)`               | `completed / success` | `1m49s`                                                                                                                                                                                                                                                                                 |
| 6   | `162419010494` | `Build & Schema Validation`                         | `completed / success` | `43s`                                                                                                                                                                                                                                                                                   |
| 7   | `162418595625` | `Rust Agent (ubuntu-latest)`                        | `completed / success` | `1m16s`                                                                                                                                                                                                                                                                                 |
| 8   | `162418595475` | `Rust Agent (windows-latest)`                       | `completed / success` | `6m2s`; downloaded Artifact `18136196086` (`3,237,329` bytes) verified live `BUILD-METADATA.json` emits `"signingStatus": "UNSIGNED_DEV_ARTIFACT"` (MSI SHA-256 `42253ab7dbf160f888bf923b483b1949ae87d0652dd89bb814753239d4e09656`) with intact `NOT FOR PRODUCTION DEPLOYMENT` warning |
| 9   | `162419679905` | `Docker Production Image & Live SIGTERM Validation` | `completed / success` | `3m7s`                                                                                                                                                                                                                                                                                  |

### 4.2 Activated `Supply-Chain SBOM & Provenance Qualification` — [Run `52499831004`](https://github.com/RevolveVaed/Veyonix/actions/runs/52499831004)

- **Head SHA:** `bfdd20c4468e6ab14d87abde375c99b31b6a998729f2de3982e1502862c14cf6` (`pull_request`)
- **Overall Conclusion:** **`success`**

| Job       | Job ID         | Verbatim Job Name                                        | Status / Conclusion       | Verified Details                                                                                                                                                                                                                        |
| --------- | -------------- | -------------------------------------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Job A** | `162418595049` | `Verify CycloneDX SBOM & SLSA Provenance (Read-Only)`    | **`completed / success`** | `ok: true`, `1,376` SBOM components (`1,034` npm + `342` cargo), `3` verified artifacts, `signingState: UNSIGNED_DEV_ARTIFACT`, uploaded non-privileged artifact `veyonix-supply-chain-pr-evidence` (ID `18136330944`, `118,081` bytes) |
| **Job B** | `162418986963` | `Attest Trusted Main SBOM & Provenance (Main Push Only)` | **`completed / skipped`** | Live proof that OIDC attestation job never executes on `pull_request` events                                                                                                                                                            |

### 4.3 Live `RG-02` Enforcement Observation

- While PR #6 checks were queued/running, GitHub reported `mergeStateStatus: BLOCKED` (enforcing active `RG-02` protection).
- Once all 9 required checks completed `success`, PR #6 transitioned automatically to `mergeStateStatus: CLEAN` (`mergeable: MERGEABLE`, `state: OPEN`) with `0` approvals — empirically confirming solo-owner PR mergeability under `RG-02`.
- `Windows Server Runtime Qualification (Non-Client)` did **not** trigger on PR #6 because PR #6 modifies no paths under `apps/agent/**` or `scripts/windows/**` (intended path filter).

---

## 5. Remaining Post-Merge Requirements (`RG-08` & `RG-15`) & Open Gates

PR #6 has **NOT** been merged and remains open for the owner's merge decision. **Neither `RG-08` nor `RG-15` is closed by this PR alone.**

### Post-Merge Verification Required After Owner Merges PR #6

1. **`RG-08 / DEF-033` (Windows Server Runtime Qualification — Currently `PENDING`):**
   - Dispatch `.github/workflows/windows-runtime-qualification.yml` explicitly against `main` (`workflow_dispatch`) under the authenticated owner account.
   - Verify the uploaded `windows-server-qualification-report.json` (full Q01–Q22 pass against installed binary) and logs, confirming the runner OS is **Windows Server**.
   - Close `RG-08` only after genuine execution succeeds; **never** treat this as Windows 10/11 Client qualification (`RG-09`).
2. **`RG-15 / DEF-037` (GitHub Artifact Attestations — Currently `PENDING`):**
   - Inspect the post-merge `push` to `main` execution of `.github/workflows/supply-chain-attestation.yml`.
   - Confirm Job A passes, Job B actually executes (not skipped), OIDC Sigstore provenance & CycloneDX SBOM attestations are minted for the trusted `main` commit, and digests match.
   - Download `veyonix-supply-chain-attested-main` and verify locally with `gh 2.108.0`:
     ```bash
     gh attestation verify SHA256SUMS.json \
       --repo RevolveVaed/Veyonix \
       --signer-workflow RevolveVaed/Veyonix/.github/workflows/supply-chain-attestation.yml
     gh attestation verify SHA256SUMS.json \
       --repo RevolveVaed/Veyonix \
       --signer-workflow RevolveVaed/Veyonix/.github/workflows/supply-chain-attestation.yml \
       --predicate-type https://cyclonedx.org/bom
     ```
   - Close `RG-15` only after live `gh attestation verify` succeeds.

### Separate Open External Gates

- `RG-09` (`PENDING`): Native Windows 10/11 Client VM Q01–Q22 qualification (`ProductType == 1`).
- `RG-11` (`PENDING`): Live PKCS#11 v3+ HSM, async signing delegation (`DEF-035`), and offline dual-control root trust-anchor ceremony.
- `RG-13` (`PENDING`): Production EV/OV Authenticode signing, RFC 3161 timestamping, and offline release-signing enclave.
- `RG-18` (`BLOCKED`): Production deployment authorization.

---

## 6. Release Classification & Completion Verdict

- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Completion Verdict:** **`WORKFLOW ACTIVATION PR VERIFIED — READY FOR OWNER MERGE DECISION`**
