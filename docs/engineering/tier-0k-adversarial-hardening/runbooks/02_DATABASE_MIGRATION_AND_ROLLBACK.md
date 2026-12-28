# Runbook 02 — Database Migration Execution & Rollback Strategy

**System:** Veyonix Control Plane (Prisma 7.10.1 + PostgreSQL)
**Migrations Baseline:** 13 immutable migrations (`20261210000000_init_baseline` through `20261225000000_tier0k_rls_pgtemp_indexes_hardening`)

---

## 1. Non-Negotiable Migration Rules

1. **NEVER** edit an already-deployed migration file (checksum drift will fail `prisma migrate deploy` and compromise auditability).
2. **NEVER** run `prisma migrate reset`, `prisma db push --force-reset`, `DROP SCHEMA`, or `TRUNCATE` against staging or production.
3. **ONLY** the dedicated one-shot migrator (`PROCESS_ROLE=migration`, `apps/backend/Dockerfile` target `migrator`) receives `DATABASE_URL` (owner credentials). API and Worker containers MUST NOT have `DATABASE_URL` in their environment (`DEF-016`).
4. In Docker Compose / container orchestrators, `api` and `worker` depend on `migrate` completing with `condition: service_completed_successfully` (`T0I-DOCKER-001`).

---

## 2. Pre-Deployment Checklist

1. Take a verified logical backup (see Runbook 01) immediately prior to applying schema changes.
2. Inspect pending migrations and check orphan integrity (for legacy databases upgrading across Phase 1+):
   ```sql
   SELECT count(*) AS orphan_devices FROM public."devices" d
   LEFT JOIN public."organizations" o ON o.id = d."organizationId"
   WHERE o.id IS NULL;

   SELECT count(*) AS orphan_tokens FROM public."enrollment_tokens" t
   LEFT JOIN public."organizations" o ON o.id = t."organizationId"
   WHERE o.id IS NULL;
   ```
3. Check for long-running transactions or blocking locks on target tables (`pg_stat_activity`, `pg_locks`) before executing DDL.
4. Set a bounded `lock_timeout` (e.g., `5s`) in migration sessions when running against live traffic.

---

## 3. Standard Execution Procedure

```bash
PROCESS_ROLE=migration DATABASE_URL="$OWNER_DATABASE_URL" \
  pnpm --filter=@veyonix/backend exec prisma migrate deploy
```

Or via Docker Compose:

```bash
docker compose --env-file .env.prod --profile migrate run --rm migrate
```

Verify post-deploy state:

1. `prisma migrate status` reports `"Database schema is up to date!"`
2. Re-running `prisma migrate deploy` is an idempotent no-op (exit code `0`).
3. `SELECT count(*) FROM public.veyonix_verify_telemetry_partitions();` returns `0`.
4. Confirm least-privilege role passwords (`veyonix_runtime`, `veyonix_maintenance`) are active and API/Worker `/health/ready` returns `200`.

---

## 4. Rollback & Recovery Procedure

Prisma does not auto-generate down-migrations; Veyonix enforces **expand-and-contract** additive migrations so application rollbacks do NOT require destructive schema drops:

1. **Failed migration (transaction rolled back by PostgreSQL):**
   - Inspect `_prisma_migrations` for `finished_at IS NULL` and `logs`.
   - Fix root cause (e.g., orphaned foreign-key record or lock timeout).
   - Mark the rolled-back entry via `prisma migrate resolve --rolled-back <migration_name>` ONLY after confirming zero partial DDL state remains.
   - Re-run `prisma migrate deploy`.
2. **Application regression after successful additive migration:**
   - Roll back API and Worker container images to the prior release tag first (additive indexes, RLS hardening, and nullable columns remain backward-compatible with N-1 application code).
   - Only if schema state itself is corrupted, execute full point-in-time / pre-migration backup restore per Runbook 01.
