# 04 — PostgreSQL 17/18 and Redis 7/8 Compatibility (`DEF-002`)

**Mission ID:** `VEYONIX-T0B-RG-01`
**Defect:** `DEF-002` (P0 — **BLOCKED** pending exact PG 17 & Redis 7 execution)
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

Local host verification runs **PostgreSQL `18.6`** and **Redis `8.0.6`** — **not** the target baseline versions **PostgreSQL `17`** and **Redis `7`**. Therefore, exact PG 17 / Redis 7 runtime parity remains **BLOCKED (`DEF-002`)** until `.github/workflows/ci.yml` (`integration-tests` job on `postgres:17-alpine` + `redis:7-alpine`) executes.

A complete static compatibility audit of **all 8 Prisma migrations (`2,477` lines SQL)**, `schema.prisma`, `infra/docker/postgres/init.sql`, `infra/docker/redis/redis.conf`, backend Redis clients, and both `IRA-007` Lua scripts confirmed **zero PostgreSQL 18-only features and zero Redis 8-only commands**. High compatibility confidence exists, **subject to live CI execution** (including fixing CI to load `redis.conf` + `--requirepass`).

---

## Investigation Scope

- Static scan of all 8 migrations in `apps/backend/prisma/migrations/` for PG 18-only syntax/functions (`uuidv7()`, `VIRTUAL` generated columns, `RETURNING OLD/NEW`, `WITHOUT OVERLAPS`, `NOT ENFORCED`, `OAUTH`).
- Audit of extensions, declarative partitioning, RLS policies, `SECURITY DEFINER` functions, event triggers, `ctid` + `FOR UPDATE SKIP LOCKED`, role creation, `ALTER DEFAULT PRIVILEGES`, and `init.sql` `ALTER SYSTEM` GUCs.
- Audit of `schema.prisma` vs migration SQL drift and missing indexes.
- Audit of `redis.conf`, `config/redis.ts`, `queues/index.ts`, `websocket/redis-registry.adapter.ts` (`UNREGISTER_IF_OWNER_LUA`, `REFRESH_IF_OWNER_LUA`), and CI `redis:7-alpine` configuration.

---

## Actual Findings

### 1. PostgreSQL 17 vs 18.6 Migration & Feature Audit

| Feature / Construct                                                                                       | Location                              | PG 17 Compatible? | Notes                                                                                                            |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------- |
| `pgcrypto`, `uuid-ossp`, `pg_trgm`, `btree_gin`                                                           | `20261210000000:2,5`, `init.sql:8-11` | **Yes**           | Standard contrib extensions in PG 17 & 18                                                                        |
| `gen_random_uuid()`                                                                                       | `schema.prisma` defaults              | **Yes**           | Built-in since PG 13                                                                                             |
| Zero PG 18-only features (`uuidv7()`, `VIRTUAL`, `RETURNING OLD/NEW`, `WITHOUT OVERLAPS`, `NOT ENFORCED`) | All 8 migrations                      | **Yes**           | Verified by automated regex scan (`steps/3372` + fresh scan)                                                     |
| Declarative `PARTITION BY RANGE ("ingestedAt")` + 6 child partitions                                      | `20261212000000:218-254`              | **Yes**           | Supported since PG 10/11                                                                                         |
| `ENABLE` + `FORCE ROW LEVEL SECURITY` on 19 parent tables + 6 child partitions                            | `20261212*`, `20261213*`              | **Yes**           | Standard PG 9.5+                                                                                                 |
| `SECURITY DEFINER` + `SET search_path = public`                                                           | `20261212*`, `20261213*`              | **Yes**           | Standard PG; `pg_proc.proconfig = {search_path=public}` verified                                                 |
| `CREATE EVENT TRIGGER ... ON ddl_command_end ... EXECUTE FUNCTION`                                        | `20261213030000:175-178`              | **Yes**           | `EXECUTE FUNCTION` supported since PG 11                                                                         |
| `pg_event_trigger_ddl_commands()`                                                                         | `20261213030000:144`                  | **Yes**           | Standard PG 9.5+                                                                                                 |
| `FOR UPDATE SKIP LOCKED` + `ctid` batch cleanup                                                           | `20261213030000:333-358`              | **Yes**           | Both `device_commands` and `telemetry_event_dedup` are non-partitioned heap tables (`relkind = 'r'`)             |
| `CREATE ROLE ... LOGIN NOSUPERUSER ... NOINHERIT` + `ALTER DEFAULT PRIVILEGES`                            | `20261213010000`, `20261213030000`    | **Yes**           | Note: verify `GRANT veyonix_app TO veyonix_runtime` semantics (`ADMIN`/`INHERIT` defaults match PG 16+)          |
| `ALTER SYSTEM` GUCs (`log_connections='off'`, `effective_io_concurrency='200'`, etc.)                     | `init.sql:33-52`                      | **Yes**           | PG 17 supports `off`/`on`; PG 18 expanded `log_connections` to accept granular lists while keeping `'off'` valid |

### 2. Schema Drift & Index Findings (PostgreSQL)

1. **`policy_assignments_strict_isolation` omits `TO veyonix_app`:** Verified live in `steps/3477` §9 (`roles = {}`, meaning `PUBLIC`). Compare with all other 18 RLS tables which scope policies `TO veyonix_app`. It remains fail-closed, but inconsistent with canonical `veyonix_rls_org_match()`.
2. **`sessions.organizationId` missing FK & index in `schema.prisma`:** Migration `20261213020000_ira009_session_organization_binding` adds `sessions_organizationId_idx` and `sessions_organizationId_fkey`, but `schema.prisma:300-320` omits both `@@index([organizationId])` and the relation to `Organization`. Running `prisma migrate diff` would report drift.
3. **Missing operational/cleanup indexes:**
   - `device_commands(status, expiresAt)` — needed by `veyonix_cleanup_expired_records()` (currently only `(deviceId, status, expiresAt)` exists).
   - `audit_logs(organizationId, createdAt DESC)` — needed by `getDashboardStats` (`OrganizationsController.ts:203-207`).
   - `refresh_tokens(expiresAt)` and `sessions(expiresAt)` — needed for future expired-session pruning.
4. **Telemetry `ALTER DEFAULT PRIVILEGES` behavior:** Verified live (`steps/3477` §6): `veyonix` grants `arwd` on new tables to `veyonix_app` (see Report `06` for `DEF-004`).

### 3. Redis 7 vs Redis 8.0.6 Compatibility Audit

| Component / Command                                                     | Location                                                           | Redis 7 Compatible?    | Notes                                                                                                         |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------ | ---------------------- | ------------------------------------------------------------------------------------------------------------- |
| `appendonly yes`, `appendfsync everysec`, `maxmemory-policy noeviction` | `infra/docker/redis/redis.conf:9-17`                               | **Yes**                | Core Redis 7.0+ directives                                                                                    |
| `rename-command FLUSHALL ""`, `FLUSHDB ""`, `DEBUG ""`                  | `redis.conf:29-31`                                                 | **Yes** _(deprecated)_ | Still honored in Redis 7 & 8; prefer Redis 7 ACLs (`ACL SETUSER default -flushall -flushdb -debug`) long-term |
| `GET`, `SETEX`, `DEL`, `EXPIRE`, `PING`, `PUBLISH`, `SUBSCRIBE`         | `redis-registry.adapter.ts`, `gateway.ts`, `AgentApiController.ts` | **Yes**                | Standard Redis commands                                                                                       |
| `GETDEL` (atomic single-use auth challenge consumption)                 | `AgentApiController.ts:338`                                        | **Yes**                | Introduced in Redis `6.2.0`                                                                                   |
| `UNREGISTER_IF_OWNER_LUA` (atomic compare-and-delete)                   | `redis-registry.adapter.ts:20-29`                                  | **Yes**                | Pure Lua 5.1 using `GET`/`DEL`; `EVAL` standard since Redis 2.6                                               |
| `REFRESH_IF_OWNER_LUA` (atomic compare-and-`EXPIRE`)                    | `redis-registry.adapter.ts:36-45`                                  | **Yes**                | Pure Lua 5.1 using `GET`/`EXPIRE` with `tonumber(ARGV[2])`                                                    |
| `BullMQ 5.79.3` + `ioredis 5.11.1`                                      | `apps/backend/package.json`                                        | **Yes**                | BullMQ 5 officially targets Redis 6.2+/7.x (with `maxRetriesPerRequest: null`)                                |
| `redisRetryDelay` never returns `null`                                  | `config/redis.ts:15-21`                                            | **Yes**                | Bounded linear backoff up to `REDIS_RETRY_MAX_DELAY_MS`                                                       |

### 4. CI Matrix Gap (`.github/workflows/ci.yml`)

- `integration-tests` (`ci.yml:95-188`) tests **only** `postgres:17-alpine` + `redis:7-alpine` (it does **not** run a matrix covering PG 18 / Redis 8).
- **Important gap:** `ci.yml:112-120` starts `redis:7-alpine` **without** mounting `infra/docker/redis/redis.conf` and **without** `--requirepass`. A separate `docker` job step (`ci.yml:302-314`) checks `redis.conf` using `sleep 2`, which is disconnected from the actual integration/E2E suite.

---

## Evidence References

- Fresh PG 18.6 migration + catalog run: `steps/3477/output.txt` (`2026-12-21T09:00:46Z`, `8/8` migrations, `19` parent RLS tables, `6` child partitions, `15` `veyonix_*` functions).
- Prior Redis 8.0.6 live `redis.conf` verification: `steps/3335/output.txt`.
- Migration static regex scan: `steps/3372/output.txt` + fresh scan in current session.

---

## Relevant Files and Source Locations

- `apps/backend/prisma/migrations/*/migration.sql` (8 files, `2,477` lines total)
- `apps/backend/prisma/schema.prisma:300-320,528-534,672-675`
- `infra/docker/postgres/init.sql:1-55`
- `infra/docker/redis/redis.conf:1-31`
- `apps/backend/src/websocket/redis-registry.adapter.ts:20-45,120-160`
- `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts:295,338`
- `.github/workflows/ci.yml:95-188,302-314`

---

## Commands Executed

```bash
python3 <regex scan all 8 migrations for PG 18-only features & SQL constructs>
DATABASE_URL="postgresql://veyonix@127.0.0.1:54399/veyonix_verify" pnpm --filter=@veyonix/backend exec prisma migrate deploy
psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 54399 -U veyonix -d veyonix_verify <catalog verification SQL>
```

---

## Results

- PG 17 static SQL compatibility: **PASS (no PG 18-only features found)**
- PG 17 live execution: **BLOCKED (`DEF-002`)**
- Redis 7 static command/Lua compatibility: **PASS (no Redis 8-only commands found)**
- Redis 7 live execution: **BLOCKED (`DEF-002`)**
- PG 18.6 live migrations + catalog verification: **PASS** (`steps/3477`, exit `0`)

---

## Limitations

- Neither `postgres:17` nor `redis:7` binaries or Docker images are available on this host.
- `prisma migrate diff` was not run against the disposable DB to measure exact drift beyond inspected `sessions.organizationId`.

---

## Recommendations

1. Push a review branch (when explicitly authorized) to execute `.github/workflows/ci.yml` on `postgres:17-alpine` and `redis:7-alpine`.
2. Expand `ci.yml` `integration-tests` to a 2-row matrix: `(postgres:17-alpine, redis:7-alpine)` and `(postgres:18-alpine, redis:8-alpine)`, and pass `--requirepass` + `redis.conf` to the Redis service.
3. Align `policy_assignments_strict_isolation` to `TO veyonix_app` and sync `sessions.organizationId` FK/index into `schema.prisma` (additive follow-up).
4. Add missing cleanup/dashboard indexes (`device_commands(status, expiresAt)`, `audit_logs(organizationId, createdAt DESC)`).
5. Migrate `redis.conf` from deprecated `rename-command` to Redis 7 ACLs during next infrastructure hardening cycle.

---

## Acceptance Criteria

- [ ] CI `integration-tests` passes `8/8` migrations, `21/21` integration tests, and `70/70` E2E tests against live `postgres:17-alpine` (`SELECT version()` confirming `PostgreSQL 17.x`) under `veyonix_runtime` and `veyonix_maintenance`.
- [ ] Same suite passes against live `redis:7-alpine` with `redis.conf` and `--requirepass` active, including `UNREGISTER_IF_OWNER_LUA` and `REFRESH_IF_OWNER_LUA`.
