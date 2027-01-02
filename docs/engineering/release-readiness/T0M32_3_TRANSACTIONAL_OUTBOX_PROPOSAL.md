# VEYONIX T0M.32.3 / T0M.32.4 — Transactional Outbox Architecture Proposal (`job_outbox`, Revision v2)

- **Proposal Status:** `PROPOSED — AWAITING EXPLICIT OWNER APPROVAL (NOT IMPLEMENTED)`
- **Original Proposal:** `VEYONIX-T0M32.3-BULLMQ-PRODUCER-RELIABILITY` (Section 7 — Outbox & Migration Boundary)
- **Independent Design Validation:** `VEYONIX-T0M32.4-OUTBOX-DESIGN-VALIDATION` — see full audit & Owner Approval Gate in [`T0M32_4_TRANSACTIONAL_OUTBOX_DESIGN_REVIEW.md`](T0M32_4_TRANSACTIONAL_OUTBOX_DESIGN_REVIEW.md)
- **Initial Target Scope:** Strictly active asynchronous **`policy-sync`** dispatch paths (3 callsites fed by 7 verified controller handlers). Future `webhooks`, `reports`, and `notifications` queues remain **explicitly deferred** until their domain delivery-state tables are designed and approved.
- **Release Governance:** `NOT FOR PRODUCTION DEPLOYMENT` · `RG-09 = PENDING` · `RG-11 = PENDING` · `RG-13 = PENDING` · `RG-18 = BLOCKED` · **Zero Prisma schema changes or SQL migrations have been created or applied.**

---

## Revision History (v1 -> v2)

Revision v2 incorporates all six mandatory design-defect remediations (`OUTBOX-DEF-01` through `OUTBOX-DEF-06`) and three inventory corrections identified during the independent T0M.32.4 validation review:

1. **Corrected Active Path Inventory:** Verified threshold is `MAX_SYNC_RECOMPILE_DEVICES = 100` (`AdminPolicyController.ts:50`, not `50`) and verified 7 active handlers feed the 3 `dispatchPolicySync` callsites (`AdminDevicesController.updateHierarchy`, `AdminDevicesController.assignDevice`, and `AdminPolicyController.updatePolicy`, `createVersion`, `rollbackPolicy`, `assignPolicy`, `deletePolicy` via `publishPostCommitCache`; there is no `publishPolicy` method).
2. **Large-Fleet Rollback Provenance (`OUTBOX-DEF-01`):** Added optional `rollbackId` to `policy-sync` v1 payload and specified required `worker-runtime.ts` reconciliation of `policy_rollbacks` so `> 100`-device rollbacks preserve monotonic sequence advancement and `rollbackMetadata`.
3. **Formal `CLAIMED` State & `leaseToken` Fencing (`OUTBOX-DEF-02`):** Added `'CLAIMED'` to `OutboxJobStatus`, added `leaseToken UUID` + `leaseExpiresAt`, and recommended **Relay-Only State Ownership (Option A)** to eliminate API-vs-relay races and keep `veyonix_app` free of status `UPDATE` grants.
4. **Safe Deduplication / Coalescing (`OUTBOX-DEF-03`):** Removed the broken unconditional `UNIQUE ("organizationId", "queueName", "idempotencyKey")` constraint; specified append-only per-mutation keys (Option A1, recommended) with partial-unique-index pre-claim coalescing (`WHERE status IN ('PENDING', 'FAILED_RETRYABLE')`, Option A2) as an owner-selectable alternative.
5. **PostgreSQL Hardening Parity (`OUTBOX-DEF-04`):** Pinned `SET search_path = pg_catalog, public, pg_temp` + `SET timezone = 'UTC'`, added an owner-only maintenance RLS policy so `FORCE ROW LEVEL SECURITY` works identically on non-superuser managed PostgreSQL, aligned grants to `veyonix_app` + `REVOKE ALL`, and specified a dedicated `veyonix_sync_outbox_scope()` immutability trigger.
6. **Retry Budget, Schema Bounds & Split Cleanup (`OUTBOX-DEF-05`, `OUTBOX-DEF-06`):** Added `isQueueProducerReady()` claim pause during Redis outages, on-claim `attempts` increment, `maxAttempts = 15`, `payloadVersion`, `deadLetteredAt`, `tenants`/`organizations` FKs, JSONB size/type bounds, dedicated split cleanup partial indexes, and a separate `veyonix_cleanup_job_outbox(...)` function preserving backward compatibility.

---

## Why This Proposal Is Required

The T0M.32.3 and T0M.32.4 audits confirmed that:

- `email_verifications` and `password_resets` already persist durable `PENDING` intents and reconcile automatically via `runDurableEmailOutboxSweep`.
- `device_commands` already persists durable `PENDING` intents and reconciles via agent REST polling fallback (`GET /api/v1/agent/commands/pending`).
- **However**, seven active handlers feeding three `dispatchPolicySync` callsites have **no durable PostgreSQL pending-intent record** when executing asynchronously:
  1. `AdminDevicesController.updateHierarchy` (`AdminDevicesController.ts:770`) — always async post-commit.
  2. `AdminDevicesController.assignDevice` (`AdminDevicesController.ts:822`) — always async post-commit.
  3. `AdminPolicyController.publishPostCommitCache` (`AdminPolicyController.ts:497`) — async post-commit whenever `targetDevices.length > MAX_SYNC_RECOMPILE_DEVICES` (`> 100` devices), invoked by `updatePolicy` (`:929`), `createVersion` (`:996`), `rollbackPolicy` (`:1678`), `assignPolicy` (`:1948`), and `deletePolicy` (`:2006`).

If Redis drops between `COMMIT` and `queue.add()`, fail-fast producers protect HTTP latency (`< 5 ms`), but the background policy compilation intent is lost unless recorded transactionally in PostgreSQL. Because adding `job_outbox` requires an owner-approved Prisma schema change and SQL migration, this document remains a **non-executed specification awaiting explicit owner sign-off**.

---

## 1. Proposed Schema (Corrected v2 — Not Applied)

> **Owner Choice Noted Below:** Timestamp columns default to `TIMESTAMP(3)` UTC (matching all 26 existing Veyonix Prisma models + pool `-c TimeZone=UTC` + function `SET timezone = 'UTC'`); if the owner selects Option T2 (`TIMESTAMPTZ(3)`), Prisma models must annotate `@db.Timestamptz(3)`.

```sql
CREATE TYPE public."OutboxJobStatus" AS ENUM (
  'PENDING',
  'CLAIMED',
  'DISPATCHED',
  'FAILED_RETRYABLE',
  'DEAD_LETTERED'
);

CREATE TABLE public."job_outbox" (
  "id"              UUID                       PRIMARY KEY DEFAULT gen_random_uuid(),
  "tenantId"        UUID                       NOT NULL,
  "organizationId"  UUID                       NOT NULL,
  "queueName"       TEXT                       NOT NULL,
  "jobName"         TEXT                       NOT NULL,
  "idempotencyKey"  TEXT                       NOT NULL,
  "payloadVersion"  INTEGER                    NOT NULL DEFAULT 1,
  "payload"         JSONB                      NOT NULL,
  "status"          public."OutboxJobStatus"   NOT NULL DEFAULT 'PENDING',
  "attempts"        INTEGER                    NOT NULL DEFAULT 0,
  "maxAttempts"     INTEGER                    NOT NULL DEFAULT 15,
  "nextAttemptAt"   TIMESTAMP(3)               NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
  "leaseToken"      UUID                       NULL,
  "lockedAt"        TIMESTAMP(3)               NULL,
  "leaseExpiresAt"  TIMESTAMP(3)               NULL,
  "lockedBy"        TEXT                       NULL,
  "dispatchedAt"    TIMESTAMP(3)               NULL,
  "deadLetteredAt"  TIMESTAMP(3)               NULL,
  "lastErrorCode"   TEXT                       NULL,
  "createdAt"       TIMESTAMP(3)               NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),
  "updatedAt"       TIMESTAMP(3)               NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC'),

  CONSTRAINT "job_outbox_tenantId_fkey"
    FOREIGN KEY ("tenantId") REFERENCES public."tenants"("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "job_outbox_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES public."organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "job_outbox_queue_check"
    CHECK ("queueName" IN ('policy-sync')),
  CONSTRAINT "job_outbox_job_name_check"
    CHECK ("jobName" IN ('sync-policy')),
  CONSTRAINT "job_outbox_idempotency_key_chk"
    CHECK ("idempotencyKey" ~ '^[A-Za-z0-9._-]{1,128}$'),
  CONSTRAINT "job_outbox_payload_version_chk"
    CHECK ("payloadVersion" >= 1),
  CONSTRAINT "job_outbox_payload_object_size_chk"
    CHECK (jsonb_typeof("payload") = 'object' AND pg_column_size("payload") <= 16384),
  CONSTRAINT "job_outbox_attempts_chk"
    CHECK ("attempts" >= 0),
  CONSTRAINT "job_outbox_max_attempts_chk"
    CHECK ("maxAttempts" BETWEEN 1 AND 50),
  CONSTRAINT "job_outbox_locked_by_chk"
    CHECK ("lockedBy" IS NULL OR length("lockedBy") BETWEEN 1 AND 128),
  CONSTRAINT "job_outbox_error_code_chk"
    CHECK ("lastErrorCode" IS NULL OR "lastErrorCode" ~ '^[A-Z0-9_]{1,64}$'),
  CONSTRAINT "job_outbox_state_invariants_chk" CHECK (
    ("status" = 'PENDING' AND "leaseToken" IS NULL AND "lockedAt" IS NULL AND "leaseExpiresAt" IS NULL AND "dispatchedAt" IS NULL AND "deadLetteredAt" IS NULL)
    OR ("status" = 'FAILED_RETRYABLE' AND "leaseToken" IS NULL AND "lockedAt" IS NULL AND "leaseExpiresAt" IS NULL AND "dispatchedAt" IS NULL AND "deadLetteredAt" IS NULL AND "attempts" >= 1)
    OR ("status" = 'CLAIMED' AND "leaseToken" IS NOT NULL AND "lockedAt" IS NOT NULL AND "leaseExpiresAt" IS NOT NULL AND "lockedBy" IS NOT NULL AND "dispatchedAt" IS NULL AND "deadLetteredAt" IS NULL AND "attempts" >= 1)
    OR ("status" = 'DISPATCHED' AND "leaseToken" IS NULL AND "lockedAt" IS NULL AND "leaseExpiresAt" IS NULL AND "dispatchedAt" IS NOT NULL AND "deadLetteredAt" IS NULL)
    OR ("status" = 'DEAD_LETTERED' AND "leaseToken" IS NULL AND "lockedAt" IS NULL AND "leaseExpiresAt" IS NULL AND "deadLetteredAt" IS NOT NULL)
  )
);

-- Index 1: Due-row claiming (PENDING / FAILED_RETRYABLE)
CREATE INDEX "job_outbox_dispatch_due_idx"
  ON public."job_outbox" ("nextAttemptAt", "createdAt", "id")
  WHERE "status" IN ('PENDING', 'FAILED_RETRYABLE');

-- Index 2: Expired lease reclamation (CLAIMED)
CREATE INDEX "job_outbox_lease_expiry_idx"
  ON public."job_outbox" ("leaseExpiresAt", "id")
  WHERE "status" = 'CLAIMED';

-- Index 3: Bounded 7-day DISPATCHED cleanup
CREATE INDEX "job_outbox_cleanup_dispatched_idx"
  ON public."job_outbox" ("dispatchedAt")
  WHERE "status" = 'DISPATCHED';

-- Index 4: Bounded 30-day DEAD_LETTERED cleanup (fixes v1 NULL dispatchedAt index bug)
CREATE INDEX "job_outbox_cleanup_dlq_idx"
  ON public."job_outbox" ("deadLetteredAt")
  WHERE "status" = 'DEAD_LETTERED';

-- Index 5: Org-scoped RLS observability queries
CREATE INDEX "job_outbox_tenant_org_status_idx"
  ON public."job_outbox" ("tenantId", "organizationId", "status", "createdAt" DESC);

-- Deduplication Index (Owner selects Option A1 OR Option A2):
-- Option A1 (Recommended — Append-Only, Zero Runtime UPDATE):
CREATE UNIQUE INDEX "job_outbox_org_queue_idempotency_uq"
  ON public."job_outbox" ("organizationId", "queueName", "idempotencyKey");
--   with per-mutation keys: 'psync-' || deviceId || '-' || mutationUuid
--   and rollback keys:      'psync-rb-' || rollbackId || '-' || deviceId
--
-- Option A2 (Alternative — Pre-Claim Coalescing, NEVER mutating CLAIMED/DISPATCHED):
-- CREATE UNIQUE INDEX "job_outbox_active_coalesce_uq"
--   ON public."job_outbox" ("organizationId", "queueName", "idempotencyKey")
--   WHERE "status" IN ('PENDING', 'FAILED_RETRYABLE');
--   with regular key 'psync-' || deviceId and non-coalesced rollback key 'psync-rb-' || rollbackId || '-' || deviceId
```

### Structured `policy-sync` Payload Contract (`payloadVersion = 1`)

```json
{
  "organizationId": "0194b1a0-0000-7000-8000-000000000001",
  "deviceId": "0194b1a0-0000-7000-8000-000000000002",
  "policyIds": ["0194b1a0-0000-7000-8000-000000000003"],
  "reason": "POLICY_UPDATED",
  "rollbackId": "0194b1a0-0000-7000-8000-000000000004"
}
```

- `rollbackId` is optional and populated ONLY by `AdminPolicyController.rollbackPolicy` when `targetDevices.length > 100`.
- Zero secrets, zero tokens, zero PII, and zero compiled policy blobs are stored in `job_outbox.payload`.

---

## 2. Transactional Write Strategy (Corrected v2)

1. Every active asynchronous `policy-sync` mutation writes its `job_outbox` row(s) **inside the exact same `withOrgContextForOrg(...)` PostgreSQL transaction** as the domain state mutation:
   - `AdminDevicesController.updateHierarchy` (1 row per mutated device).
   - `AdminDevicesController.assignDevice` (1 row per assigned device).
   - `AdminPolicyController.updatePolicy`, `createVersion`, `assignPolicy`, `deletePolicy` — **only when `targetDevices.length > 100`** (`MAX_SYNC_RECOMPILE_DEVICES`), using chunked bulk inserts (`500` rows/chunk) inside the domain transaction.
   - `AdminPolicyController.rollbackPolicy` — **only inside Stage 3 Tx 2** after CAS 1/2/3 and the `trust-bundle:<orgId>` revocation check pass, and **only when `targetDevices.length > 100`**, carrying `rollbackId` in `payload`.
2. If the transaction rolls back (validation error, RBAC failure, CAS conflict, key revocation), zero outbox rows commit.
3. **Relay-Only State Ownership (Recommended Option A):** After `COMMIT`, the API performs best-effort `redisPolicyCache.invalidate(...)` and optionally emits a non-authoritative Redis Pub/Sub wakeup hint (`PUBLISH`) so the worker relay wakes immediately (`< 20 ms`). The API **never** runs `UPDATE job_outbox` post-commit, completely eliminating API-vs-relay races and removing `UPDATE` privileges from `veyonix_runtime`.

---

## 3. Dispatch State Machine & Atomic Lease Protocol (Corrected v2)

```mermaid
stateDiagram-v2
    [*] --> PENDING : "API domain tx COMMIT (veyonix_runtime INSERT)"
    PENDING --> CLAIMED : "veyonix_outbox_claim_batch (leaseToken=T, attempts+1)"
    FAILED_RETRYABLE --> CLAIMED : "veyonix_outbox_claim_batch when nextAttemptAt <= NOW() (leaseToken=T, attempts+1)"
    CLAIMED --> CLAIMED : "Expired lease & attempts < maxAttempts -> Reclaim (new leaseToken=T', attempts+1)"
    CLAIMED --> DISPATCHED : "veyonix_outbox_mark_dispatched(id, T)"
    CLAIMED --> FAILED_RETRYABLE : "veyonix_outbox_mark_failed(id, T, retryable=true)"
    CLAIMED --> DEAD_LETTERED : "Permanent error OR attempts >= maxAttempts OR LEASE_EXHAUSTED"
    DEAD_LETTERED --> PENDING : "Operator replay via veyonix_outbox_replay_dead_letter"
```

- **Fencing Token Guarantee:** Every state completion call (`mark_dispatched`, `mark_failed`) requires `WHERE id = p_id AND status = 'CLAIMED' AND "leaseToken" = p_lease_token`. A slow worker whose lease expired and was reclaimed under `T2` receives `updated = false` and cannot overwrite the new state.
- **Lease TTL:** `60 seconds` (`leaseExpiresAt = lockedAt + make_interval(secs => 60)`).

---

## 4. Retry, Backoff, Outage-Pause & Dead-Letter Behaviour (Corrected v2)

- **Confirmed Redis Outage Pause:** If `isQueueProducerReady() === false`, the relay skips claiming (preserving `attempts` and preventing false dead-lettering during extended Redis outages) while continuing to publish backlog metrics. Recovery triggers an immediate jittered sweep (`0..250 ms`) via `onQueueProducerReady`.
- **Attempt Accounting:** `attempts` increments atomically **on claim/reclaim** so crash-looping poison rows converge deterministically to `DEAD_LETTERED` (`LEASE_EXHAUSTED`).
- **Exponential Backoff (on retryable failure):**
  $$\text{delayMs} = \min\left(300{,}000,\; 1{,}000 \times 2^{\min(\text{attempts} - 1,\; 9)}\right) + \text{jitter}(0..500\text{ ms})$$
  With default `maxAttempts = 15`, active retry persistence covers `~38.5 minutes` of intermittent faults (plus unlimited safe pausing while Redis is completely offline).
- **Closed-Enum Error Classification:**
  - _Retryable:_ `REDIS_OFFLINE`, `REDIS_TIMEOUT`, `REDIS_ERROR`, `QUEUE_CLOSED`, `TRANSIENT_NETWORK_ERROR`, `LEASE_EXPIRED_RECLAIMED`.
  - _Permanent (Immediate `DEAD_LETTERED`):_ `INVALID_PAYLOAD_SCHEMA`, `UNSUPPORTED_QUEUE`, `UNSUPPORTED_JOB_NAME`, `UNSUPPORTED_PAYLOAD_VERSION`, `SECRET_PAYLOAD_REJECTED`, `CROSS_TENANT_MISMATCH`, `IRRECOVERABLE_PRECONDITION`.
- **Poison Isolation:** Per-row `try/catch` inside each claimed batch (`LIMIT 100`) ensures one invalid row transitions to `DEAD_LETTERED` without blocking healthy rows.

---

## 5. Delivery Semantics & Duplicate-Execution Protection (Corrected v2)

- **Semantics:** Strictly **at-least-once dispatch** (never falsely claiming distributed exactly-once delivery).
- **Short-Window Transport Dedup:** Deterministic colon-free BullMQ `jobId = outbox-${id}` deduplicates crash/timeout replays while jobs remain in BullMQ (`waiting`/`active`/`delayed`/`completed` within `removeOnComplete: { count: 100 }`).
- **Authoritative Business-Effect Idempotency (PostgreSQL):**
  - `policy-sync` worker serializes per device with `pg_advisory_xact_lock(hashtextextended('device-policy:' || deviceId, 0))` and re-reads current committed domain state.
  - Regular updates skip inserting duplicate `compiled_policies` rows when `latestCompiled.policyHash === policyHash` (`T0K-DB-008`).
  - **Required Large-Fleet Rollback Fix (`OUTBOX-DEF-01`):** When `payload.rollbackId` is present, the worker loads the authoritative `policy_rollbacks` row inside the device lock, deduplicates by `latestCompiled.rollbackMetadata->>'rollbackId' === rollbackId` (instead of skipping on `policyHash`), advances monotonic `version`, and persists `effectivePolicyVersion` + `rollbackMetadata`.
  - Redis cache updates use atomic Lua `setCompiledPolicyIfNewer`, preventing stale workers from regressing cached versions.

---

## 6. Cleanup, Retention & Observability (Corrected v2)

- **Dedicated Maintenance Cleanup Function:** Add `public.veyonix_cleanup_job_outbox(p_dispatched_cutoff TIMESTAMPTZ, p_dlq_cutoff TIMESTAMPTZ, p_batch_limit INTEGER DEFAULT 10000)` rather than altering `veyonix_cleanup_expired_records(...)`, preserving zero-downtime rolling compatibility.
  - Prune `DISPATCHED` rows older than `7 days` (floor guard `>= 24 hours`) using `job_outbox_cleanup_dispatched_idx`.
  - Prune `DEAD_LETTERED` rows older than `30 days` (floor guard `>= 7 days`) using `job_outbox_cleanup_dlq_idx`.
  - `PENDING`, `CLAIMED`, and `FAILED_RETRYABLE` rows are **never** eligible for cleanup deletion.
- **Bounded-Cardinality Prometheus Metrics (Closed-Enum Labels Only):**
  - Existing: `veyonix_durable_dispatch_pending{queue}`, `veyonix_durable_dispatch_oldest_age_seconds{queue}`.
  - Added: `veyonix_durable_dispatch_dead_lettered{queue}`, `veyonix_outbox_claimed_in_flight{queue}`, `veyonix_outbox_lease_reclaimed_total{queue, outcome}`, `veyonix_outbox_dispatch_duration_seconds{queue, outcome}`, `veyonix_outbox_relay_errors_total{op, code}`, `veyonix_outbox_relay_last_success_timestamp_seconds`.

---

## 7. Security, RLS & Least-Privilege Maintenance Architecture (Corrected v2)

- **Table Isolation:**
  - `ALTER TABLE public."job_outbox" ENABLE ROW LEVEL SECURITY;`
  - `ALTER TABLE public."job_outbox" FORCE ROW LEVEL SECURITY;`
  - `REVOKE ALL ON TABLE public."job_outbox" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;`
  - Under recommended Option A1: `GRANT SELECT, INSERT ON TABLE public."job_outbox" TO veyonix_app;` (zero `UPDATE`/`DELETE`/`TRUNCATE` for runtime; zero direct table privileges for `veyonix_maintenance`).
  - Org-scoped `SELECT` and `INSERT` RLS policies for `veyonix_app` enforce `public.veyonix_rls_org_match("tenantId", "organizationId")`; zero policies for `DEVICE` scope.
  - **Managed-PG Safety (`OUTBOX-DEF-04`):** Owner-only RLS policy (`FOR ALL TO <migration_owner_role>`) gated by `current_setting('app.maintenance_authorized', true) = 'true'` ensures `SECURITY DEFINER` maintenance functions function identically even when the migration owner has `NOBYPASSRLS`.
- **Scope & Immutability Trigger (`veyonix_sync_outbox_scope()`):**
  - `SECURITY DEFINER`, `SET search_path = pg_catalog, public, pg_temp`, `SET timezone = 'UTC'`, `REVOKE ALL FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance`.
  - Validates `organizationId` exists and is active, enforces matching `tenantId`, auto-updates `updatedAt`, and blocks any `UPDATE` modifying `"tenantId"`, `"organizationId"`, `"queueName"`, `"jobName"`, `"idempotencyKey"`, `"payloadVersion"`, or `"payload"`.
- **Six Narrow `SECURITY DEFINER` Maintenance Functions:**
  - `veyonix_outbox_claim_batch`, `veyonix_outbox_mark_dispatched`, `veyonix_outbox_mark_failed`, `veyonix_outbox_get_metrics`, `veyonix_outbox_replay_dead_letter`, `veyonix_cleanup_job_outbox`.
  - Every function enforces: `SET search_path = pg_catalog, public, pg_temp`, `SET timezone = 'UTC'`, explicit `public.` qualification, `current_setting('app.maintenance_authorized', true) = 'true'` guard (SQLSTATE `42501`), `REVOKE ALL FROM PUBLIC, veyonix_app, veyonix_runtime`, and `GRANT EXECUTE TO veyonix_maintenance` ONLY.
- **Zero-Secret Payload Enforcement (`DEF-018`):** Write-time and relay-time recursive secret-key denylist + closed-enum `lastErrorCode` regex check.

---

## 8. Staged Deployment & Safe Rollback Strategy (Corrected v2 — Not Executed)

1. **Stage 1 (Schema-First Migration):** Apply additive Migration 16 via `PROCESS_ROLE=migration` (`prisma migrate deploy`). Existing API and Worker binaries remain 100% compatible.
2. **Stage 2 (Worker Deployment):** Deploy Worker with `OUTBOX-DEF-01` rollback provenance fix, outbox relay loop, `veyonix_cleanup_job_outbox` schedule, and Prometheus metrics (operates cleanly on empty table).
3. **Stage 3 (API Deployment, Flag Off):** Deploy API with transactional outbox writes behind `OUTBOX_POLICY_SYNC_ENABLED=false`.
4. **Stage 4 (Canary -> Full Activation):** Enable `OUTBOX_POLICY_SYNC_ENABLED=true` and verify end-to-end dispatch latency, metrics, and zero DLQ.
5. **Safe Rollback:** Disable `OUTBOX_POLICY_SYNC_ENABLED=false` on API pods -> keep Worker relay active for a **mandatory drain period** until `PENDING + CLAIMED + FAILED_RETRYABLE == 0` -> prefer forward-fix over dropping `job_outbox`. Destructive DDL drop is strictly a last resort after 15 minutes of verified zero inserts, DLQ archival, and PostgreSQL backup.

---

## 9. Explicit Deferred Scope

- **`webhooks`, `reports`, `notifications`:** Explicitly **`DEFERRED TO FUTURE MISSION`** until active controllers and durable domain delivery tables (`webhook_deliveries`, `report_runs`) exist.
- **`email_verifications`, `password_resets`, `device_commands`:** Unchanged; already durably reconciled via existing tables.
- **`AgentApiController.enroll`:** Separate product observation; out of initial policy-sync outbox scope.
