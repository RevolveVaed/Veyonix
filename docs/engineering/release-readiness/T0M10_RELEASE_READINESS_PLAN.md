# VEYONIX-T0M.10 — Release Readiness Plan, Phase 0 Preflight, Branch Protection Proposal & Phase 1 T0M.9 Security Audit

- **Mission ID:** `VEYONIX-T0M.10`
- **Repository:** `RevolveVaed/Veyonix` (SHA-256 object format)
- **Starting Verified `main` Commit:** `310d2162bc5f184310de755ba7a13180f28cb46937f3a489bb16f61702b5984d`
- **Working Branch:** `feat/release-readiness-qualification`
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Phase 0 Preflight Verification Evidence

| Check                                        | Result                         | Verified Evidence                                                                                                                                                                       |
| -------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository identity & object format          | **PASS**                       | `RevolveVaed/Veyonix`, `git rev-parse --show-object-format = sha256`                                                                                                                    |
| Original SHA-1 repo untouched                | **PASS**                       | `/home/vaed/Desktop/Veyonix/Veyonix-` at `91de6fb5b3a10e47284256800a629c3054292c2c`                                                                                                     |
| PR #2 merged                                 | **PASS**                       | https://github.com/RevolveVaed/Veyonix/pull/2 merged `2026-12-28T13:51:02Z` (`f72fc29ea934ac61232d81b0ddcc0a2fd33077a2a9da6ea476d141376e726e43`), CI Run #10 (`52308769084`) 9/9 passed |
| PR #3 merged                                 | **PASS**                       | https://github.com/RevolveVaed/Veyonix/pull/3 merged `2026-12-28T14:41:39Z` (`310d2162bc5f184310de755ba7a13180f28cb46937f3a489bb16f61702b5984d`)                                        |
| Post-merge `main` CI Run #12 (`52317706029`) | **PASS (9/9)**                 | https://github.com/RevolveVaed/Veyonix/actions/runs/52317706029 — all 9 jobs completed `success`                                                                                        |
| `main` branch protection & rulesets          | **DISABLED (Action Required)** | `GET /repos/RevolveVaed/Veyonix/branches/main/protection` -> `404 Branch not protected`; `GET /repos/RevolveVaed/Veyonix/rulesets` -> `[]`                                              |
| Predecessor branches preserved               | **PASS**                       | `feat/policy-integrity-hardening` (`7b10ac70...`) & `feat/policy-trust-lifecycle` (`07b48ab8...`) intact                                                                                |
| Local `gh` OAuth token scopes                | **VERIFIED**                   | `gist`, `read:org`, `repo` (**no `workflow` scope** — workflow templates staged under `infra/ci-templates/` for owner activation)                                                       |

### Exact Post-Merge `main` CI Run #12 (`52317706029`) Job Table

| Job ID         | Exact Workflow Check Name                           | Status    | Conclusion |
| -------------- | --------------------------------------------------- | --------- | ---------- |
| `161804159574` | `Lint, Type Check & Format Check`                   | completed | `success`  |
| `161804160053` | `Dependency Security Audit`                         | completed | `success`  |
| `161804160043` | `Unit Tests`                                        | completed | `success`  |
| `161804160022` | `Integration & E2E (PG 17 + Redis 7)`               | completed | `success`  |
| `161804159969` | `Integration & E2E (PG 18 + Redis 8)`               | completed | `success`  |
| `161804743819` | `Build & Schema Validation`                         | completed | `success`  |
| `161804160255` | `Rust Agent (ubuntu-latest)`                        | completed | `success`  |
| `161804160122` | `Rust Agent (windows-latest)`                       | completed | `success`  |
| `161805354963` | `Docker Production Image & Live SIGTERM Validation` | completed | `success`  |

---

## 2. Concrete `main` Branch Protection Configuration Proposal

Because `main` currently has **no branch protection or ruleset**, repository owner action is required to enforce pull-request-only integration and prevent force-push/deletion. The exact 9 verified check names from Run #12 (`52317706029`) must be used verbatim:

```bash
# Owner-executed branch protection activation for RevolveVaed/Veyonix (main):
gh api -X PUT repos/RevolveVaed/Veyonix/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  --input - <<'EOF'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "Lint, Type Check & Format Check",
      "Dependency Security Audit",
      "Unit Tests",
      "Integration & E2E (PG 17 + Redis 7)",
      "Integration & E2E (PG 18 + Redis 8)",
      "Build & Schema Validation",
      "Rust Agent (ubuntu-latest)",
      "Rust Agent (windows-latest)",
      "Docker Production Image & Live SIGTERM Validation"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "required_approving_review_count": 1,
    "require_last_push_approval": true
  },
  "restrictions": null,
  "required_linear_history": false,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_conversation_resolution": true
}
EOF
```

> **Note:** On solo-owner repositories, set `required_approving_review_count` to `0` (with PR-only merge + conversation resolution + all 9 required checks + `allow_force_pushes: false` + `allow_deletions: false`) until a second reviewer is added, then raise to `1` with `enforce_admins: true`. Do **not** activate protection silently without owner review.

---

## 3. Phase 1 Direct Security Audit of Merged T0M.9 Implementation

Direct code inspection of merged commit `310d2162bc5f184310de755ba7a13180f28cb46937f3a489bb16f61702b5984d` verified every T0M.9 security invariant and identified **two genuine defects** now remediated in T0M.10:

### Verified Intact Invariants

1. **Rollback preserves anti-replay sequences:** `AdminPolicyController.rollbackPolicy` appends a new `PolicyVersion` (`resultingVersionNumber > previousVersionNumber`), enforces `CHECK (targetVersionNumber < previousVersionNumber)` in Migration 14, acquires shared `pg_advisory_xact_lock`, and never lowers `compiled_policies.version` (`sequence`).
2. **Trust-Anchor vs Policy-Signing role separation:** Enforced independently in `TrustBundleSigningService` (`disallowedPolicyKeyFingerprint`), `apps/agent/crates/config/src/lib.rs`, and `apps/agent/crates/policy/src/trust_bundle.rs`.
3. **Wall-clock-independent anti-rollback:** `bundleVersion` monotonicity is enforced solely from encrypted persisted `TrustAnchorState`; invalid bundles never overwrite last-known-good state.
4. **Redis is strictly non-authoritative:** `RedisTrustBundleCache` uses atomic Lua monotonic CAS with org-ID boundary check and falls back cleanly to RLS-enforced PostgreSQL `signed_trust_bundles`.
5. **Fail-closed first-boot provisioning & cross-language vectors:** `agent.default.toml` ships with empty `trusted_keys` / `trust_anchors`; silent overwrite blocked; `trust-bundle-v1.vectors.json` passes identically in TS and Rust.

### Proven Audit Findings Remediated in T0M.10

| Finding ID      | Severity   | Location                                                                              | Finding                                                                                                                                                                                                                                                                                                              | Remediation Applied & Verified                                                                                                                                                                                                                                                                           |
| --------------- | ---------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `T0M10-AUD-001` | **HIGH**   | `apps/agent/crates/config/src/lib.rs`, `apps/agent/crates/policy/src/trust_bundle.rs` | Backend signers rejected RFC 8032 test seeds and `test-*`/`dev-*` key IDs in production, but the **Rust agent** accepted RFC 8032 public keys (`d75a9801...`, `3d4017c3...`, `fc51cd8e...`) and `test-*`/`dev-*` key IDs in `agent.toml`, `VEYONIX-TRUST-PROVISIONING-V1`, and `VEYONIX-TRUST-BUNDLE-V1` by default! | Added `allow_test_keys: bool` (defaults to `false` in `agent.default.toml`, `PolicyConfig`, and `TrustVerificationOptions`) and fail-closed rejection of all 3 RFC 8032 public keys and `test-*`/`dev-*` key IDs in both `veyonix-config` and `veyonix-policy`. Verified via new unit/integration tests. |
| `T0M10-AUD-002` | **MEDIUM** | `apps/agent/crates/config/src/lib.rs`                                                 | `validate_restricted_trust_file` checked `meta.file_type().is_symlink()` on the target file, but did not explicitly check Windows `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) or parent-directory symlinks/NTFS junctions.                                                                                             | Hardened `validate_restricted_trust_file` to inspect `FILE_ATTRIBUTE_REPARSE_POINT` on Windows and parent-directory symlink/reparse status on both Windows and Unix.                                                                                                                                     |

---

## 4. Workstream Roadmap for T0M.10

1. **DEF-026 (`T0M10_WINDOWS_RUNTIME_QUALIFICATION.md`):** Reusable PowerShell Q01–Q22 qualification harness + hosted Windows Server workflow template + Windows 10/11 client VM runbook.
2. **DEF-027 (`T0M10_SIGNING_KEY_CUSTODY_ADR.md`):** Verified KMS/HSM algorithm ADR + `Ed25519SigningProvider` abstraction + offline root ceremony custody.
3. **DEF-028 (`T0M10_AUTHENTICODE_RELEASE_SIGNING.md`):** 3-tier Authenticode signing separation + `Verify-AuthenticodeAndRelease.ps1`.
4. **DEF-029 (`T0M10_SOFTWARE_SUPPLY_CHAIN.md`):** Zero-dep CycloneDX 1.5 SBOM + `SHA256SUMS.json` + SLSA v1.0 Provenance generator & verifier + GitHub Artifact Attestations template.
5. **DEF-030 (`T0M10_OFFLINE_REVOCATION_OPERATIONS.md`):** Additive RLS Migration 15 + agent heartbeat trust posture + org freshness policy + fleet revocation observability API & E2E verification.
6. **DEF-031 (`T0M10_WINDOWS_PLATFORM_INTEGRITY.md`):** Honest compromised-local-Admin/`SYSTEM` ADR (WDAC, TPM 2.0 attestation, Secure Boot, event forwarding).
