# VEYONIX — INDEPENDENT TIER 0 SECURITY VERIFICATION AUDIT

## 01. Executive Verdict

**Reference Audit:** `VEYONIX-IRA-001`  
**Independent Verification Date:** `2026-12-13`  
**Repository:** `/home/vaed/Desktop/Veyonix/Veyonix-`  
**Target Branch:** `feat/hardening-and-roadmap` (local uncommitted changes atop `b7adc887ecc87611b4efaf32596fd13c556bfd57`)  
**Audit Mode:** Strictly READ-ONLY (zero existing files modified, zero commits, zero DB/Redis/service mutations)

---

## 1. Overall Independent Verdict

### **`NOT READY — SECURITY GAPS REMAIN`**

**Staging Readiness:** **NOT READY** — Material database RLS bypasses, an authentication email-verification bypass, a multi-node WebSocket routing overwrite race, deterministic Dockerfile build failures, and Windows Service lifecycle defects remain in the current working tree.  
**Production Readiness:** **NOT READY — NOT PRODUCTION-CERTIFIED** — Blocked on all P0 staging fixes above plus mandatory external runtime validation (native Windows DPAPI/ACL/SCM execution, Docker image build & `dumb-init` SIGTERM test, PostgreSQL 17 & Redis 7 exact-version CI execution, and remote GitHub Actions validation).

The prior self-reported sprint verdict (`READY FOR CONTROLLED CI & STAGING VALIDATION`) is **overturned** based on direct Level 1 source, SQL migration, Dockerfile, and protocol evidence.

---

## 2. Independent Finding Summary (`IRA-001` – `IRA-010`)

| Classification (Evidence Standard)            | Count  | Findings                                              |
| :-------------------------------------------- | :----: | :---------------------------------------------------- |
| **Confirmed secure** (`VERIFIED`)             | **1**  | `IRA-004`                                             |
| **Partially verified** (`PARTIALLY_VERIFIED`) | **3**  | `IRA-002`, `IRA-005`, `IRA-010`                       |
| **Not verified** (`IMPLEMENTED_NOT_VERIFIED`) | **1**  | `IRA-003` _(source defects also identified)_          |
| **Confirmed vulnerable** (`FAILED`)           | **5**  | `IRA-001`, `IRA-006`, `IRA-007`, `IRA-008`, `IRA-009` |
| **Total Tier 0 Findings**                     | **10** | `IRA-001` – `IRA-010`                                 |

---

## 3. Critical & High Newly Discovered Findings (Challenging Prior Claims)

### Critical / High Findings Blocking Staging

1. **`NEW-001` (HIGH — `IRA-001` / Database RLS & `SECURITY DEFINER` Boundary):**
   - **Direct cross-tenant RLS bypass on all 6 telemetry child partitions:** `ENABLE`/`FORCE ROW LEVEL SECURITY` was applied only to parent partitioned tables `telemetry_host_metrics` and `telemetry_activity_events`, while `20261213010000_ira001_runtime_rls_and_role/migration.sql:32` granted `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO veyonix_app`. In PostgreSQL, parent RLS does **not** protect direct queries against child partitions (`telemetry_host_metrics_2026_12`, `telemetry_host_metrics_2027_01`, `telemetry_host_metrics_default`, `telemetry_activity_events_2026_12`, `telemetry_activity_events_2027_01`, `telemetry_activity_events_default`). Any query executed by `veyonix_runtime` against a child partition reads or mutates all tenants' telemetry with zero RLS filtering.
   - **Default `PUBLIC` `EXECUTE` retained on all 5 `SECURITY DEFINER` functions:** Neither `20261213000000` nor `20261213010000` executes `REVOKE ALL ON FUNCTION ... FROM PUBLIC`.
   - **Global cross-tenant deletion via `veyonix_cleanup_expired_records(p_dedup_cutoff)`:** Granted to `veyonix_app` (shared by the public-facing API role `veyonix_runtime`) and `PUBLIC`, with zero minimum-age floor on `p_dedup_cutoff` (`migration.sql:714-741`). Calling it with a future timestamp deletes every tenant's `telemetry_event_dedup` rows globally. Furthermore, `veyonix_resolve_policy_scope` (`migration.sql:693-712`) has **zero callers** in the codebase — unnecessary `SECURITY DEFINER` cross-tenant lookup surface.

2. **`NEW-002` (HIGH — `IRA-009` / Complete Email-Verification Bypass):**
   - `RegisterUserUseCase` (`apps/backend/src/modules/identity/application/use-cases/RegisterUser.usecase.ts:159,317-478`) creates `isEmailVerified: false` yet immediately creates an active `Session`, an active `RefreshToken`, and a valid `accessToken` (`ORG_ADMIN` for new orgs or the invited role); `AuthController.register` (`AuthController.ts:59-66`) immediately marks that session valid in Redis and sets `veyonix_refresh`.
   - Neither `authenticate.middleware.ts:95-114` nor `RefreshTokens.usecase.ts:85-88` checks `user.isEmailVerified`. An unverified user therefore bypasses `LoginUserUseCase:100`'s `EMAIL_NOT_VERIFIED` check completely, calls protected endpoints immediately, and rotates refresh tokens indefinitely.
   - Additionally, `RefreshTokensUseCase:107-188` is non-transactional across consume/validate/issue and fails to revoke DB/Redis sessions when a user's bound organization membership is revoked (`!boundMembership`), and `authenticate.middleware.ts:83-113` never validates `dbSession.organizationId === payload.orgId`.

3. **`NEW-003` (HIGH — `IRA-008` / Deterministic `apps/backend/Dockerfile` Build Failures):**
   - **Stage 2 (`deps`) failure:** `apps/backend/package.json:72` declares `"@veyonix/eslint-config": "workspace:*"`, yet `apps/backend/Dockerfile:17-21` omits `packages/eslint-config/package.json`, breaking `pnpm install --frozen-lockfile --filter=@veyonix/backend...`.
   - **Stage 5 (`production`) failure:** `packages/shared-types/package.json` has zero runtime `dependencies` (only `devDependencies`). Under Stage 4's `pnpm install --prod`, `/app/packages/shared-types/node_modules` is never created, causing `Dockerfile:73` (`COPY --from=prod-deps /app/packages/shared-types/node_modules ...`) to fail `docker build`.
   - **Redis hardening bypassed in Compose:** `docker-compose.yml:36-47` bind-mounts `infra/docker/redis/redis.conf` but never passes `/usr/local/etc/redis/redis.conf` to `redis-server`, silently leaving `FLUSHALL`, `FLUSHDB`, and `DEBUG` enabled.
   - **`init.sql` password drift:** `infra/docker/postgres/init.sql:21` hardcodes `'veyonix_runtime_dev_password'`, breaking Compose `api`/`worker` whenever `POSTGRES_RUNTIME_PASSWORD` is customized.

4. **`NEW-004` (HIGH — `IRA-007` / WebSocket Multi-Node Routing Overwrite Race, Unbounded Frame Amplification & REST `CANCELLED` Command Overwrite):**
   - `RedisConnectionRegistry.refreshAgent` (`apps/backend/src/websocket/redis-registry.adapter.ts:90-97`) executes unconditional `SETEX` instead of Lua compare-and-EXPIRE. A stale node's 30s `livenessTimer` (`gateway.ts:259-264`) overwrites a reconnected device's live routing key on another node, blackholing real-time C2 and `policy.invalidated` frames.
   - `gateway.ts:443-616` lacks per-socket inbound frame rate limiting or concurrency caps (every frame spawns an unawaited `withDeviceContext` DB transaction).
   - `AgentApiController.reportCommandResult` (`AgentApiController.ts:784-807`) omits `CommandStatus.CANCELLED` from its terminal-state check and uses a non-atomic `findFirst` + `update` (TOCTOU race); `worker-runtime.ts:381-384` unconditionally overwrites `device_commands.status` back to `DELIVERED` after `redis.publish(...)` without `status = PENDING`.

5. **`NEW-005` (HIGH — `IRA-006` & `IRA-003` / Windows Service Lifecycle & ACL Contradictions):**
   - `service.rs:81-91` reports `ServiceState::Running` to Windows SCM _before_ creating the Tokio runtime, hardening `data_dir`, running DPAPI `get_or_create_storage_key()`, opening `StorageEngine`, or initializing `AgentOrchestrator`.
   - Early failures in `service.rs:71,79` return `Err` without reporting `ServiceState::Stopped`, hanging Windows SCM in `START_PENDING`.
   - `main.rs:156-177` ignores `orchestrator_handle` exit/errors; if enrollment/auth fails or the device is revoked, the service remains stuck in `Running` forever as a zombie.
   - `dpapi.rs:41` SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` locks out any Virtual Service Account (`NT SERVICE\VeyonixAgent`) despite the doc comment on `dpapi.rs:10`; `dpapi.rs:176-180` silently overwrites Windows DACLs on read instead of failing closed on ACL tampering; and `main.rs:187` returns non-zeroized stack `[u8; 32]`.

---

## 4. Most Important Residual Risks

1. **Cross-Layer Protocol & Telemetry Mismatches (`IRA-005`):**
   - `PolicySyncer` (`crates/policy/src/sync.rs:76-123`, `compiler.rs:33`) computes hashes using ASCII sort vs backend JS `localeCompare` (`AdminPolicyController.ts:79`) and hashes `{}` instead of `'empty'`, causing ETag/heartbeat policy drift loops; it also uses raw `reqwest::Client::new()` ignoring `tls_verify`, timeouts, `X-Veyonix-Protocol: 1`, `401`, and `403`.
   - `SystemCollector::collect_memory()` (`collector.rs:41-44`) emits `used_bytes`/`total_bytes` while `TelemetryFlusher` (`flusher.rs:53-54`) reads `used_mb`/`total_mb`, making `memoryUsedMb`/`memoryTotalMb` always `NULL`.
   - 6 of 10 `CommandType` handlers are stubs or broken in Windows Service Session 0 (`LOCK_DEVICE` via `rundll32.exe user32.dll,LockWorkStation`).
2. **Policy & Hierarchy Scope Asymmetries (`IRA-002`):**
   - Single-org `ORG_ADMIN` can create `targetType = 'TENANT'` policy assignments (`AdminPolicyController.ts:404-409`); `AdminPolicyController` vs `worker-runtime.ts` compile different target subsets; and `device_update_rollouts`, `device_assignments.userId`, `devices.siteId`, `device_groups`, and `enrollment_tokens` lack DB-level cross-org ownership triggers.
3. **Cross-Cutting Auth/Ops Hardening Gaps:**
   - `config/security.ts:30,38` disables `Secure` cookies and Helmet CSP in `NODE_ENV=staging`.
   - `JwtTokenService.ts:27-64` omits `iss`/`aud` claims; `RedisSessionCache.ts:17-20` omits `REDIS_KEY_PREFIX`; `PrismaAnalyticsRepository` holds telemetry in unbounded in-memory arrays; BullMQ `EMAIL`/`ANALYTICS`/`NOTIFICATIONS`/`REPORTS`/`WEBHOOKS` workers are no-op stubs.
4. **Unverified External Environments:**
   - Zero native Windows compilation/runtime evidence (DPAPI, `icacls`, non-admin denial, SCM).
   - Zero Docker image build or `dumb-init` SIGTERM runtime evidence.
   - Zero PostgreSQL 17 or Redis 7 test evidence (prior local run used PG 18.6 & Redis 8.0.6; no live DB/Redis daemons ran during this read-only audit).
   - Zero remote GitHub Actions execution evidence.
