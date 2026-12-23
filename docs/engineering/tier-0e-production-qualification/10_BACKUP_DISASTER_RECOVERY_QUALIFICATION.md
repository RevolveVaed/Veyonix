# 10 — Backup, Restore & Disaster Recovery Qualification

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** H — Backup, Restore & Disaster Recovery Qualification  
**Logical (`pg_dump`/`pg_restore`) & Physical (`pg_basebackup`) Local Qualification (PG 18.6):** **`PASS`**  
**PostgreSQL 17 & Off-Host Encrypted WAL Archiving (PITR Replay):** **`BLOCKED`** (No PG 17 / S3 object store on host)

---

## 1. Live Disaster Recovery Exercise Executed (Drill 1 — SCRAM-SHA-256 PG 18.6)

Tier 0E executed an authentic, automated backup-and-restore qualification against a fresh SCRAM-SHA-256 PostgreSQL `18.6` cluster with all **10 Prisma migrations** deployed and multi-tenant organizations, devices, and partitioned `telemetry_activity_events` populated:

### 1.1 Measured Backup & Restore Telemetry

| Operation                 | Exact Command Pattern                                                    |                    Measured Duration |                         Artifact Size | Result     |
| ------------------------- | ------------------------------------------------------------------------ | -----------------------------------: | ------------------------------------: | ---------- |
| Logical Backup            | `pg_dump -Fc` (custom compressed format)                                 |   **`70 ms`** (`66 ms` on 9-mig run) |      **`217,950` bytes** (`~213 KiB`) | **`PASS`** |
| Physical PITR Base Backup | `pg_basebackup -Fp -Xs -c fast` (streamed WAL)                           |                          **`90 ms`** |        **`49,932` KiB** (`~48.8 MiB`) | **`PASS`** |
| Clean-DB Restore (RTO)    | `createdb veyonix_dr_restored` + `pg_restore --no-owner --exit-on-error` | **`112 ms`** (`114 ms` on 9-mig run) | Full schema + partitions + RLS + data | **`PASS`** |

### 1.2 Post-Restore Integrity & Live Security Verification

Immediately after restoring into the brand-new database `veyonix_dr_restored`, every schema, partition, privilege, and RLS invariant was verified live:

| Post-Restore Verification                                                       | Observed Output                                                                                       | Status     |
| ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ---------- |
| `npx prisma migrate status`                                                     | `10 migrations found in prisma/migrations; Database schema is up to date!`                            | **`PASS`** |
| Partition RLS verifier (`veyonix_verify_telemetry_partitions()`)                | `PART_DEFECTS=0` (all parent + child telemetry partitions have `ENABLE` + `FORCE ROW LEVEL SECURITY`) | **`PASS`** |
| Multi-tenant row fidelity (`organizations\|devices\|telemetry_activity_events`) | `2\|2\|2` (100% row count match)                                                                      | **`PASS`** |
| Live SCRAM-SHA-256 `veyonix_runtime` RLS — Org A context                        | `TEL_ORG_A=1`, `DEV_ORG_A=1` (sees ONLY Org A rows)                                                   | **`PASS`** |
| Live SCRAM-SHA-256 `veyonix_runtime` RLS — Org B context                        | `TEL_ORG_B=1` (sees ONLY Org B rows)                                                                  | **`PASS`** |
| Live SCRAM-SHA-256 `veyonix_runtime` RLS — NO org context                       | `TEL_NO_CTX=0`, `DEV_NO_CTX=0` (fail-closed zero leakage!)                                            | **`PASS`** |
| Live `veyonix_runtime` DDL denial on restored DB                                | `CREATE TABLE public.should_fail` → denied (`POST_RESTORE_RUNTIME_DDL=DENIED_OK`)                     | **`PASS`** |

> **Critical DBA Operational Note Confirmed During Restore:** PostgreSQL roles (`veyonix`, `veyonix_app`, `veyonix_runtime`, `veyonix_maintenance`) are **cluster-global objects** NOT stored inside single-database `pg_dump` archives. Production DR runbooks MUST pair per-database `pg_dump` / WAL archives with `pg_dumpall --globals-only` (or declarative role provisioning via `init.sql` + `02-provision-roles.sh` + secrets manager) BEFORE running `pg_restore`.

---

## 2. Redis Loss & Recovery Behavior (Verified in Drill 2)

Because PostgreSQL is Veyonix's durable source of truth and Redis is used exclusively for ephemeral queues, rate limiting, challenges, and cache:

- **Verified in Drill 2:** Killing Redis live caused `/health/ready` to fail closed (`503`), preventing unverified traffic from bypassing revocation checks. Restarting Redis restored `/health/ready` to `200` automatically with zero API restart required.
- **On cold Redis volume loss:** Active WebSocket connections reconnect automatically with exponential backoff; agents re-authenticate via Ed25519 challenge-response against PostgreSQL; device revocations are re-enforced from PostgreSQL `devices.status` (fail-closed DB fallback); pending durable `device_commands` remain intact in PostgreSQL and are picked up via REST polling fallback (`GET /api/v1/agent/commands/pending`).

---

## 3. Target RPO / RTO & Production Backup Schedule

| Tier                    | Backup Mechanism                                                                                                                | Frequency                                                         |                                                           Target RPO |       Target RTO | Encryption & Off-Host Storage                                                          |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------: | ---------------: | -------------------------------------------------------------------------------------- |
| **Continuous PITR**     | PostgreSQL WAL archiving (`pgBackRest` or Managed RDS/CloudSQL PITR)                                                            | Continuous WAL stream (`archive_timeout=60s`) + daily base backup |                                                      **≤ 5 minutes** | **≤ 30 minutes** | KMS-encrypted S3 / GCS bucket with Object Lock / immutability, separate region/account |
| **Logical Snapshot**    | `pg_dump -Fc` + `pg_dumpall --globals-only` (secrets stripped)                                                                  | Daily at `02:00 UTC` (30-day retention)                           |                                                       **≤ 24 hours** | **≤ 15 minutes** | AES-256 / age / KMS encrypted prior to upload                                          |
| **Redis AOF**           | `appendonly yes`, `appendfsync everysec` (`redis.conf`)                                                                         | Continuous local AOF + volume snapshot                            | Ephemeral (`≤ 1s` on node restart; rebuildable from PG on cold loss) |  **≤ 5 minutes** | Encrypted block volume                                                                 |
| **Key & Secret Backup** | Vault / AWS Secrets Manager / GCP Secret Manager (`JWT_*`, DB passwords, TLS private keys)                                      | Versioned on every rotation                                       |                                                                **0** | **≤ 10 minutes** | Hardware-backed KMS; never stored in Git or DB backups                                 |
| **Quarterly DR Drill**  | Automated restore into isolated staging DB + `prisma migrate status` + `veyonix_verify_telemetry_partitions()` + RLS smoke test | Monthly (pilot) / Quarterly (prod)                                |                                                             Verified |         Verified | Logged in ops change control                                                           |
