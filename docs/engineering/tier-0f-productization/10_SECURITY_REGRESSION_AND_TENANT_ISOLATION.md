# 10 — Security Regression, Tenant Isolation & Adversarial Audit

**Workstream:** G — Security Verification & Regression Assurance  
**Status:** **`PASS` (Zero Regressions Across All Phase 1, Phase 2A/2B, Tier 0B–0E & Tier 0F Security Controls)**

---

## 1. Security Invariants Re-Verified Under `RLS_ENFORCE_RUNTIME_ROLE=true`

Every backend integration (`23/23`) and E2E (`75/75`) test executed against a fresh disposable **SCRAM-SHA-256 PostgreSQL 18.6** database using **separate least-privilege credentials**:

- `veyonix` (migration owner): used **strictly** during `prisma migrate deploy` and schema setup.
- `veyonix_runtime` (`NOSUPERUSER`, `NOBYPASSRLS`): used for all API and test runtime requests.
- `veyonix_maintenance`: used exclusively for privileged partition maintenance (`veyonix_ensure_telemetry_partitions`, `veyonix_drop_expired_telemetry_partition`).
- **Authenticated Redis 8.0.6:** started with `infra/docker/redis/redis.conf` (`noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled) + `--requirepass`.

| Security Control Domain                                         | Automated Suites Covering It                                                                                                                        | Verified Result                                                                                                                                           |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cross-Tenant IDOR & PostgreSQL `FORCE RLS`**                  | `PostgresRlsIsolation.test.ts` (12), `Phase1Security.e2e.test.ts` (21), `Tier0CRemediation.e2e.test.ts` (2), `Tier0FProductization.e2e.test.ts` (3) | **`PASS`** (`veyonix_verify_telemetry_partitions() = 0`)                                                                                                  |
| **Hierarchical RBAC & Explicit `DENY` Precedence**              | `Tier0FProductization.e2e.test.ts`, `frontend-runtime.test.tsx` (T0F-B)                                                                             | **`PASS`** (Site/Group/Read-Only/DENY/Revoke/Reassign/Cross-Org)                                                                                          |
| **DB Scope-Integrity Trigger (`scoped_role_assignments`)**      | Migration 11 trigger `veyonix_validate_scoped_role_assignment()`                                                                                    | **`PASS`** (deployed & enforced on INSERT/UPDATE)                                                                                                         |
| **Email Verification, Lockout & Session Org-Binding**           | `Auth.e2e.test.ts` (12), `Phase1Security.e2e.test.ts` (21), `Tier0CRemediation.e2e.test.ts` (2)                                                     | **`PASS`**                                                                                                                                                |
| **Ed25519 Device Auth, Replay Protection & WS Frame Limits**    | `AgentV1Ed25519AndRealtime.e2e.test.ts` (5), `Tier0FProductization.e2e.test.ts`                                                                     | **`PASS`**                                                                                                                                                |
| **C2 Fail-Closed Capability Guard (`422`)**                     | `Tier0FProductization.test.ts` (5), `Tier0FProductization.e2e.test.ts`, Rust `dispatcher.rs`                                                        | **`PASS`** (`QUARANTINE_DEVICE` & 3 unsafe/unsupported types rejected)                                                                                    |
| **Signed Updater Cryptography & Rollback**                      | Rust `updater.rs` (9 adversarial failure-injection tests)                                                                                           | **`PASS`** (tamper, untrusted key, downgrade, HTTP URL, bad SHA-256, rollback)                                                                            |
| **Pre-Storage Telemetry Sanitization & Read Auditing**          | `Tier0FProductization.test.ts`, `Tier0FProductization.e2e.test.ts`                                                                                  | **`PASS`** (zero query/fragment/password/Bearer leakage; `TELEMETRY_READ_AUDITED` logged)                                                                 |
| **Legal Hold, Scoped Export & Maintenance-Only Partition Drop** | `Tier0FProductization.e2e.test.ts`                                                                                                                  | **`PASS`** (`409` on hold, `403` cross-org export download, `veyonix_runtime` denied partition drop, allowlist rejects `users`, active UTC month blocked) |
| **Compiled Production Server & Graceful SIGTERM**               | `CompiledServerLifecycle.e2e.test.ts` (2), `WorkerAndObservability.e2e.test.ts` (4)                                                                 | **`PASS`** (zero unresolved ESM `@` aliases, clean exit `0`)                                                                                              |
| **Production Dependency Advisories**                            | `pnpm audit --prod --audit-level=high`                                                                                                              | **`PASS`** (`0` critical, `0` high, `3` moderate unchanged)                                                                                               |

---

## 2. Defect Caught & Fixed During Tier 0F Verification

1. **Floating Fastify Reply Headers (`PrivacyController.ts`):** ESLint `@typescript-eslint/no-floating-promises` flagged unchained `reply.header(...)` calls on `downloadExport`. Chained into `await reply.header(...).status(200).send(content)` → `eslint` now exits `0` with `0` errors and `0` warnings.
2. **Windows GNU Strict Clippy Unused Test Imports (`enforcement-usb/src/enforcer.rs`):** Linux-only `mod tests` caused strict `-D warnings` failure on `x86_64-pc-windows-gnu`. Gated cleanly with `#[cfg(all(test, not(windows)))]` → both Linux and Windows GNU Clippy pass with `0` warnings.
3. **Zero `Cargo.lock` Dependency Churn:** Instead of adding duplicate `sha2`/`hex` dependencies to `veyonix-agent/Cargo.toml`, exported `veyonix_crypto::sha256_hex` directly, keeping `cargo test/clippy/build --locked` 100% reproducible.
4. **Tier 0F E2E Audit Action Verification (`Tier0FProductization.e2e.test.ts`):** Expanded E2E test to verify the exact Prisma `IdentityAuditAction` ledger (`SCOPE_ROLE_ASSIGNED`, `SCOPE_ROLE_REVOKED`, `TELEMETRY_READ_AUDITED`, `PRIVACY_EXPORT_COMPLETED`, `PRIVACY_ERASURE_COMPLETED`, `RETENTION_POLICY_UPDATED`), `/api/v1/users/me` scopeSummary, and `/api/v1/policies/preview`.

---

## 3. Residual Security Risks Requiring External Verification

1. **Native Windows DPAPI & Session 0 Privilege Boundaries:** DPAPI `CRYPTPROTECT_LOCAL_MACHINE` + SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` are implemented and cross-compiled, but 1 Rust test (`dpapi` live Windows API test) remains `ignored` on Linux and must execute on a real Windows 10/11 VM.
2. **Production Code-Signing Key Custody:** `build-and-sign-msi.ps1` enforces zero embedded keys, but production EV/OV HSM/Key Vault provisioning and SmartScreen reputation verification remain external gates.
3. **Moderate Transitive Advisories (`3`):** Zero critical/high production advisories remain; the 3 moderate transitive advisories remain tracked from Tier 0D/0E.
