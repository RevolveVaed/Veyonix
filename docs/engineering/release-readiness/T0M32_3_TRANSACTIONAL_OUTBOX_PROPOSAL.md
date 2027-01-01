# VEYONIX T0M.32.3 — Transactional Outbox Architecture Proposal (`job_outbox`)

**Proposal Status:** `PROPOSED — AWAITING EXPLICIT OWNER APPROVAL (NOT IMPLEMENTED)`  
**Mission Reference:** `VEYONIX-T0M32.3-BULLMQ-PRODUCER-RELIABILITY` (Section 7 — Outbox & Migration Boundary)  
**Target Scope:** Close remaining post-commit durable dispatch gaps for async `policy-sync`, future `webhooks`, future `reports`, and critical `notifications` without modifying existing tables or migrations unilaterally.  
**Release Governance:** `NOT FOR PRODUCTION DEPLOYMENT` · No Prisma schema changes or SQL migrations were executed in T0M.32.3.

---

## Why This Proposal Is Required

The T0M.32.3 durable dispatch audit confirmed that:

- `email_verifications` and `password_resets` already persist durable `PENDING` intents and now reconcile automatically via `runDurableEmailOutboxSweep`.
- `device_commands` already persists durable `PENDING` intents and reconciles via agent REST polling fallback (`GET /api/v1/agent/commands/pending`).
- **However**, three active `policy-sync` post-commit paths (`AdminDevicesController.updateHierarchy`, `AdminDevicesController.assignDevice`, and `AdminPolicyController.publishPostCommitCache` for fleets `> 50` devices) plus future `webhooks` and `reports` queues have **no durable PostgreSQL pending-intent record**. If Redis drops between `COMMIT` and `queue.add()`, fail-fast producers protect HTTP latency (`< 5 ms`), but the background compilation/delivery intent is lost unless recorded transactionally in PostgreSQL.

Because introducing a transactional `job_outbox` table requires a Prisma schema change, SQL migration, new RLS policies, and transactional write additions inside existing controllers, T0M.32.3 **stopped at the governance boundary** and submits this specification for owner approval.

---

## 1. Proposed Schema

```sql
CREATE TYPE "OutboxJobStatus" AS ENUM (
  'PENDING',
  'DISPATCHED',
  'FAILED_RETRYABLE',
  'DEAD_LETTERED'
);

CREATE TABLE public."job_outbox" (
  "id"              UUID            PRIMARY KEY DEFAULT gen_random_uuid(),
  "tenantId"        UUID            NOT NULL,
  "organizationId"  UUID            NOT NULL,
  "queueName"       TEXT            NOT NULL,  -- Closed enum checked via CHECK constraint: 'policy-sync', 'webhooks', 'reports', 'notifications'
  "jobName"         TEXT            NOT NULL,
  "idempotencyKey"  TEXT            NOT NULL,  -- Deterministic per-intent dedup key (BullMQ v5 colon-free)
  "payload"         JSONB           NOT NULL,  -- Non-secret structured DTO ONLY (never raw tokens/passwords/PII secrets)
  "status"          "OutboxJobStatus" NOT NULL DEFAULT 'PENDING',
  "attempts"        INTEGER         NOT NULL DEFAULT 0,
  "maxAttempts"     INTEGER         NOT NULL DEFAULT 10,
  "nextAttemptAt"   TIMESTAMPTZ     NOT NULL DEFAULT now(),
  "lockedAt"        TIMESTAMPTZ     NULL,
  "lockedBy"        TEXT            NULL,
  "dispatchedAt"    TIMESTAMPTZ     NULL,
  "lastErrorCode"   TEXT            NULL,      -- Closed sanitized error code only (never raw Redis URL/credentials)
  "createdAt"       TIMESTAMPTZ     NOT NULL DEFAULT now(),
  "updatedAt"       TIMESTAMPTZ     NOT NULL DEFAULT now(),
  CONSTRAINT "job_outbox_queue_check"
    CHECK ("queueName" IN ('policy-sync', 'webhooks', 'reports', 'notifications')),
  CONSTRAINT "job_outbox_org_idempotency_uq"
    UNIQUE ("organizationId", "queueName", "idempotencyKey")
);

CREATE INDEX "job_outbox_dispatch_due_idx"
  ON public."job_outbox" ("status", "nextAttemptAt", "createdAt")
  WHERE "status" IN ('PENDING', 'FAILED_RETRYABLE');

CREATE INDEX "job_outbox_cleanup_idx"
  ON public."job_outbox" ("status", "dispatchedAt")
  WHERE "status" IN ('DISPATCHED', 'DEAD_LETTERED');

CREATE INDEX "job_outbox_tenant_org_idx"
  ON public."job_outbox" ("tenantId", "organizationId");
```

---

## 2. Transactional Write Strategy

1. Every Group A mutation (`updateHierarchy`, `assignDevice`, large-fleet `publishPolicy`/`assignPolicy`/`rollbackPolicy`, and future webhook/report triggers) writes its `job_outbox` row **inside the exact same `withOrgContextForOrg(...)` PostgreSQL transaction** as the domain state mutation (`Device`, `DeviceAssignment`, `PolicyVersion`, etc.).
2. If the transaction rolls back, the outbox intent rolls back atomically (zero phantom jobs).
3. If the transaction commits, the outbox intent is durably persisted before any network call to Redis occurs.
4. **Immediate Fast-Path Dispatch (Post-Commit):** Immediately after `COMMIT`, the API may attempt a non-blocking, bounded (`< 500 ms`) best-effort push through the fail-fast producer; if it succeeds, it updates the outbox row to `DISPATCHED` (`dispatchedAt = now()`). If Redis is unavailable, the HTTP request still returns promptly and the background outbox relay guarantees delivery after Redis recovers.

---

## 3. Dispatch State Machine

```text
  [TX COMMIT]
       │
       ▼
    PENDING ──(claim via FOR UPDATE SKIP LOCKED + enqueue succeeds)──► DISPATCHED
       │                                                                    ▲
       │ (fail-fast REDIS_OFFLINE / REDIS_TIMEOUT; attempts < maxAttempts)  │
       ▼                                                                    │
  FAILED_RETRYABLE ──(nextAttemptAt <= now() + enqueue succeeds)────────────┘
       │
       │ (attempts >= maxAttempts OR permanent payload schema rejection)
       ▼
  DEAD_LETTERED (alert via Prometheus gauge + operator runbook inspection)
```

- Stale claim lease recovery: if a relay worker crashes while holding `lockedAt`, rows with `lockedAt < now() - interval '60 seconds'` become eligible for reclaim automatically.

---

## 4. Retry and Backoff Behaviour

- Exponential backoff with bounded cap and deterministic jitter:
  $$\text{delayMs} = \min(300{,}000,\; 1{,}000 \times 2^{\min(\text{attempts}, 9)}) + \text{jitter}(0..500\text{ ms})$$
- Immediate trigger (`nextAttemptAt` honored / fast-path sweep for `PENDING` rows) whenever `worker-runtime.ts` receives a Redis `ready` or `onQueueProducerReady` transition.
- Bounded batch claim (`LIMIT 100` per tick, `SELECT ... FOR UPDATE SKIP LOCKED`) so outbox backlogs drain smoothly without saturating PostgreSQL or Redis.

---

## 5. Idempotency Strategy

- **Write-time deduplication:** `UNIQUE ("organizationId", "queueName", "idempotencyKey")` using `ON CONFLICT DO NOTHING` (or `ON CONFLICT DO UPDATE SET status='PENDING', nextAttemptAt=now()` for coalesced `policy-sync` intents targeting the same device).
- **BullMQ-time deduplication:** Deterministic colon-free BullMQ `jobId = outbox-${id}` passed to `enqueueProducerJob()`, preventing duplicate queue entries if a relay crashes between `queue.add()` and `UPDATE job_outbox SET status = 'DISPATCHED'`.

---

## 6. Duplicate-Delivery Handling

- **`policy-sync` worker:** Already serializes per device with `pg_advisory_xact_lock(hashtextextended('device-policy:' || deviceId, 0))` and skips inserting duplicate `compiled_policies` rows when `latestCompiled.policyHash === policyHash` (`T0K-DB-008`). At-least-once delivery is strictly idempotent.
- **`webhooks` worker (future):** Must persist a delivery attempt ledger keyed by `deliveryId` and send an `X-Veyonix-Delivery-Id` idempotency header to receivers.
- **`reports` worker (future):** Must transition report status atomically (`PENDING -> RUNNING -> COMPLETED`) and ignore replayed jobs once `COMPLETED`.

---

## 7. Cleanup and Retention

- Extended inside `veyonix_cleanup_expired_records(...)` (executed solely by least-privilege `veyonix_maintenance` role):
  - Delete `DISPATCHED` rows older than `7 days` (`dispatchedAt < now() - interval '7 days'`).
  - Retain `DEAD_LETTERED` rows for `30 days` for operator forensics before archival/pruning.
- Expose bounded Prometheus gauges:
  - `veyonix_durable_dispatch_pending{queue}`
  - `veyonix_durable_dispatch_oldest_age_seconds{queue}`
  - `veyonix_durable_dispatch_dead_lettered{queue}`

---

## 8. Backward Compatibility

- Additive table and enum only — zero breaking changes to existing API contracts, agent protocols, or BullMQ worker payload schemas.
- Existing `email_verifications`, `password_resets`, and `device_commands` continue operating unchanged (optional Phase 2 unification can leave them as authoritative domain tables and reserve `job_outbox` for side-effect queues lacking domain delivery columns).

---

## 9. Migration and Rollback Plan

1. **Forward migration (`prisma migrate deploy` via dedicated `PROCESS_ROLE=migration` container):**
   - Create `OutboxJobStatus` enum, `job_outbox` table, indexes, `ENABLE`/`FORCE ROW LEVEL SECURITY`, org-scoped RLS policies for `veyonix_runtime`, and narrow `SECURITY DEFINER` claim/reclaim + cleanup functions granted ONLY to `veyonix_maintenance` (never `PUBLIC`, never `veyonix_runtime` cross-org).
   - Deploy dual-path code (API writes `job_outbox` inside tx + keeps post-commit fast-path enqueue; Worker starts outbox relay).
2. **Safe Rollback Plan:**
   - Because the schema change is purely additive, rolling back application binaries to pre-outbox versions leaves `job_outbox` dormant without breaking queries.
   - To roll back data structures after draining pending rows: stop outbox relay -> verify `SELECT count(*) FROM job_outbox WHERE status IN ('PENDING','FAILED_RETRYABLE') = 0` -> drop `SECURITY DEFINER` functions -> `DROP TABLE public."job_outbox"` -> `DROP TYPE "OutboxJobStatus"`.

---

## 10. Security and RLS Implications

- **Tenant Isolation (`FORCE ROW LEVEL SECURITY`):**
  - `job_outbox` enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with `veyonix_sync_tenant_id()` trigger (matching all other org-scoped tables).
  - Under `veyonix_runtime` (`ORG` scope), API requests may ONLY `INSERT`/`SELECT`/`UPDATE` rows matching `app.tenant_id` and `app.organization_id`.
- **Cross-Org Relay Boundary (`DEF-016` least privilege):**
  - The worker relay MUST NOT grant `veyonix_runtime` cross-tenant `SELECT` on `job_outbox`. Instead, claim/update operations run through a narrowly scoped `SECURITY DEFINER` function (`SET search_path = pg_catalog, public`, `REVOKE ALL FROM PUBLIC`, `GRANT EXECUTE TO veyonix_maintenance`) executed exclusively on `maintenancePrisma` (`DATABASE_MAINTENANCE_URL`), returning only claimed rows (`id`, `organizationId`, `queueName`, `jobName`, `idempotencyKey`, `payload`) for bounded dispatch.
- **Zero-Secret Payload Policy (`DEF-018`):**
  - `job_outbox.payload` MUST reject plaintext secrets/tokens/passwords at write time using the same denylist validator as `queues/index.ts`; `lastErrorCode` stores only closed-enum error codes (never raw Redis URLs or credentials).
