# 05 — Policy Recompilation Integrity (`DEF-020`)

**Status:** **Fixed and verified**

---

## 1. Root Cause

The prior policy compilation and assignment path had multiple correctness, concurrency, and cache-safety gaps:

1. Recompilation did not uniformly resolve all 6 hierarchy levels (`TENANT`, `ORGANIZATION`, `SITE`, `GROUP`, `USER`, `DEVICE`) across both the synchronous API path and the asynchronous BullMQ worker path.
2. Cache writes to Redis could race and overwrite a newer compiled policy version with a stale version (version rollback), or occur before PostgreSQL transaction commit.
3. Large org-wide assignments lacked a bulk query path and asynchronous BullMQ offload threshold.
4. _(Newly caught during Tier 0C E2E verification)_ `AdminPolicyController.createPolicyVersion` did not acquire a policy-scoped advisory lock before computing `nextVersionNumber`, causing concurrent version creations on the same policy to collide on `UNIQUE(policyId, versionNumber)` and return HTTP `409`.

---

## 2. Implemented Remediation

- **Atomic Version-Monotonic Redis Cache (`apps/backend/src/modules/policies/infrastructure/redis/RedisPolicyCache.ts`):**
  - Added `SET_IF_NEWER_VERSION_LUA` script and `setCompiledPolicyIfNewer(deviceId, compiled)` ensuring Redis only replaces a cached compiled policy when the incoming `version` is strictly greater than the stored `version`.
- **Bulk Assignment Repository (`apps/backend/src/modules/policies/infrastructure/prisma/PrismaPolicyAssignmentRepository.ts`):**
  - Added `findAllActiveForOrganization()` for single-query org-wide compilation and updated `findApplicableForDevice()` to support all 6 target types.
- **Transactional Recompilation Controller (`apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`):**
  - `recompilePolicyTargetsInTx()` resolves all 6 target types (`TENANT`, `ORGANIZATION`, `SITE`, `GROUP`, `USER`, `DEVICE`) with a single set-based device query and single bulk assignment query.
  - Acquires sorted `pg_advisory_xact_lock` locks across target devices to prevent deadlocks and serialize compiled version increments.
  - Offloads batches exceeding `100` devices to BullMQ (`dispatchPolicySync`) after invalidating stale Redis cache entries.
  - `publishPostCommitCache()` runs strictly **after** the PostgreSQL transaction commits; Redis errors fall back to cache invalidation so agents read authoritative PostgreSQL state.
  - **Verification-discovered fix:** Added `await tx.$executeRaw\`SELECT pg_advisory_xact_lock(hashtextextended(${\`policy-version:${existing.id}\`}, 0))\``in`createPolicyVersion`before`createVersion(...)` so parallel version updates serialize cleanly into sequential versions (`[201, 201]`).
- **Async Worker Alignment (`apps/backend/src/workers/worker-runtime.ts`):**
  - Updated `policy-sync` worker to resolve all 6 target types (including `USER`), acquire device advisory locks, and publish post-commit via `setCompiledPolicyIfNewer()`.

---

## 3. Verification Evidence

- **E2E Test (`Tier0CRemediation.e2e.test.ts` — `DEF-020` PASSED, part of `72/72` E2E passed):**
  - Seeds `ORG_ADMIN` permissions, registers and verifies an admin, creates a site, group, device, group membership, and user assignment under `ORG` RLS.
  - Creates and assigns policies at all **6** hierarchy levels (`TENANT`, `ORGANIZATION`, `SITE`, `GROUP`, `USER`, `DEVICE`).
  - Authenticates the device via Ed25519 challenge/verify and fetches `GET /api/v1/agent/policy`: asserts `version === 6` and exact deterministic merge precedence (`device` wins `shared`).
  - Directly tests `RedisPolicyCache.setCompiledPolicyIfNewer()` with a stale `version: 1` attempt after `version: 6`: confirms return value `false` and Redis retains `version: 6` and original `policyHash`.
  - Fires two concurrent `POST /api/v1/policies/:id/versions` requests with `Promise.all(...)`: asserts **`[201, 201]`** (after adding the `policy-version:` advisory lock fix).
  - Attempts to assign a policy to a foreign organization's `SITE` ID: asserts rejection (`403`/`404`) and zero mutation of Redis cached `version` or `policyHash`.
- **Additional Regression:** `WorkerAndObservability.e2e.test.ts` (`4/4`), `AgentV1Ed25519AndRealtime.e2e.test.ts` (`5/5`), `PolicyCompilerService.test.ts` (`3/3`), and `GetDevicePolicyUseCase.test.ts` (`4/4`) all **PASS**.
