# 10 — Sustained Telemetry Soaks (`EXT-07`) & Off-Host PITR Drill (`EXT-08`)

**Workstream:** H — Sustained Telemetry & Off-Host PITR  
**Gate IDs:** `EXT-07` (5-minute AND 15-minute sustained staging soaks) & `EXT-08` (Off-Host Encrypted WAL PITR Restore on PostgreSQL 17)  
**Status:** **`NOT RUN`** (Awaits staging PostgreSQL 17 + Redis 7 + Docker API/Worker + off-host encrypted backup bucket)

---

## 1. Honest Current State vs Required Evidence

- **Previously Verified Locally (Non-Equivalent to Staging Soaks / Off-Host PITR):**
  - Tier 0E 60-second local HTTP/WS soak on PG 18.6 (`500` eps sustained, `26.55 ms` P99, `46,610/46,610` persisted).
  - Tier 0G local `pg_dump -Fc` (`77 ms`), `pg_basebackup`, and `pg_restore` (`120 ms`) on PG 18.6 verifying all `12` migrations, `scoped_role_assignments`, `organization_retention_policies` (`legalHold=true`), `privacy_data_requests`, `veyonix_verify_telemetry_partitions()=0`, and least-privilege `veyonix_runtime` preservation.
- **Explicitly NOT Verified:**
  - **60-second stability does NOT prove 5-minute or 15-minute stability.**
  - **Local `pg_dump`/`pg_restore` on PG 18.6 does NOT prove off-host encrypted WAL Point-In-Time Recovery on PG 17**, and **no formal RPO/RTO SLA may be claimed until an off-host PITR drill completes on staging.**

---

## 2. Exact Staging Execution Plans

### A. `EXT-07` — 5-Minute & 15-Minute Sustained Multi-Tenant Telemetry Soaks

- **Topology:** Staging Docker Compose / VM with `postgres:17-alpine`, `redis:7-alpine` (`redis.conf`), `veyonix/backend:rc` API (`PROCESS_ROLE=api`) + Worker (`PROCESS_ROLE=worker`), `RLS_ENFORCE_RUNTIME_ROLE=true`.
- **Workload:** Real HTTP `POST /api/v1/agent/telemetry/batch` + authenticated `/ws/v1/agent` connections across `>= 3` organizations, `>= 2` sites/org, `>= 2` groups/site, and `>= 100` simulated Ed25519 devices (including duplicate `eventId` retries to test cross-partition idempotency).
- **Mandatory Measurements (Captured for BOTH 5m and 15m Runs):** Throughput (events/sec), HTTP latency `P50 / P95 / P99`, HTTP error rate (`%`), WS disconnect/reconnect count, persisted vs sent event delta (`0` lost, `0` un-deduplicated), API RSS trend (start/mid/end MB), Worker RSS trend, `pg_stat_activity` pool utilization, Redis `used_memory`, and BullMQ waiting/failed counts.

### B. `EXT-08` — Off-Host Encrypted WAL PITR Drill (PostgreSQL 17)

- **Prerequisites:** Encrypted off-host WAL archive (`pgBackRest` or managed cloud PostgreSQL 17 PITR to S3/GCS with KMS encryption).
- **Drill Steps:**
  1. Record baseline timestamp `T0`, write sentinel multi-tenant rows (Site, Group, `ScopedRoleAssignment`, `OrganizationRetentionPolicy`, `PrivacyDataRequest`, telemetry event) at `T1`, record target recovery timestamp `T_target`, then apply a simulated accidental mutation at `T2`.
  2. Restore off-host basebackup + WAL replay strictly to `recovery_target_time = T_target` on a fresh PostgreSQL 17 target instance.
  3. Verify `T1` sentinel data is present, `T2` mutation is absent, `_prisma_migrations = 12`, `veyonix_verify_telemetry_partitions() = 0`, `veyonix_runtime` has `rolsuper=f, rolbypassrls=f` and `has_function_privilege(..., 'veyonix_drop_expired_telemetry_partition', 'EXECUTE') = f`, and `veyonix_maintenance` dry-run succeeds.
  4. Record actual measured **RPO** (WAL lag seconds) and **RTO** (total end-to-end restore minutes) from the live drill log.
