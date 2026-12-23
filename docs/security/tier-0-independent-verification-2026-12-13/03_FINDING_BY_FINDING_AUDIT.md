# VEYONIX — INDEPENDENT TIER 0 SECURITY VERIFICATION AUDIT

## 03. Finding-by-Finding Audit (`IRA-001` – `IRA-010`)

Every finding below was evaluated independently against direct source code (**Level 1**), test implementation assertions (**Level 2**), read-only runtime execution where safe (**Level 3**), and prior sprint artifacts treated strictly as unverified claims (**Level 4**).

---

## `IRA-001` — Actual Runtime PostgreSQL RLS & Least-Privilege Role

- **Original Finding (HIGH — Security Blocker):** PostgreSQL RLS was unused at runtime because the application connected as the privileged database owner/superuser and never opened RLS transactions.
- **Claimed Remediation:** Dedicated `veyonix_runtime` (`NOBYPASSRLS`) role, 19 `FORCE RLS` tenant tables, `AsyncLocalStorage` Prisma proxy, startup role guard, 5 `SECURITY DEFINER` boundary functions, 67/67 E2E + 20/20 integration tests passing under `veyonix_runtime`.
- **Actual Implementation Inspected:**
  - `apps/backend/prisma/migrations/20261213010000_ira001_runtime_rls_and_role/migration.sql:1-749`
  - `apps/backend/prisma/migrations/20261212000000_phase2b_hierarchy_ed25519_commands_telemetry_rls/migration.sql:204-255,395-462`
  - `apps/backend/src/bootstrap/prisma.ts:1-532`
  - `apps/backend/src/bootstrap/container.ts:87-105`
  - `apps/backend/src/workers/worker-runtime.ts:95-112,156-412`
  - `apps/backend/src/modules/identity/infrastructure/messaging/AuditLogPublisher.ts:1-71`
  - All controllers (`AdminPolicyController.ts`, `AgentPolicyController.ts`, `AdminDevicesController.ts`, `AgentApiController.ts`, `OrganizationsController.ts`, `analytics.controller.ts`)
- **Tests Inspected:** `apps/backend/tests/integration/security/PostgresRlsIsolation.test.ts:140-647`, `WorkerAndObservability.e2e.test.ts:95-207`.
- **Independent Findings:**
  1. **CONFIRMED VULNERABILITY — Direct RLS bypass on all 6 telemetry child partitions:** `migration.sql:32` (`20261213010000`) and `migration.sql:455` (`20261212000000`) execute `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO veyonix_app`, while `ENABLE`/`FORCE ROW LEVEL SECURITY` was enabled only on parent partitioned tables `telemetry_host_metrics` and `telemetry_activity_events`. In PostgreSQL, parent RLS does **not** restrict direct queries against child partitions (`telemetry_host_metrics_2026_12`, `telemetry_host_metrics_2027_01`, `telemetry_host_metrics_default`, `telemetry_activity_events_2026_12`, `telemetry_activity_events_2027_01`, `telemetry_activity_events_default`), enabling cross-tenant reads and writes directly by `veyonix_runtime`.
  2. **CONFIRMED VULNERABILITY — Default `PUBLIC` `EXECUTE` retained on all 5 `SECURITY DEFINER` boundary functions:** Zero `REVOKE ALL ON FUNCTION ... FROM PUBLIC` statements exist in `20261213010000` (lines 577–749) or `20261213000000` (lines 43–239).
  3. **CONFIRMED VULNERABILITY — Global cross-tenant `telemetry_event_dedup` wipe via `veyonix_cleanup_expired_records`:** `migration.sql:714-741` accepts an arbitrary caller-supplied `p_dedup_cutoff TIMESTAMPTZ` with no retention floor and is executable by `veyonix_app` (shared by the public-facing API `veyonix_runtime`) and `PUBLIC`. Supplying `'9999-12-31'::timestamptz` deletes all tenants' telemetry deduplication ledgers globally.
  4. **Unused `SECURITY DEFINER` lookup oracle:** `veyonix_resolve_policy_scope(p_policy_id UUID)` (`migration.sql:693-712`) has **zero callers** in `apps/backend/src` or `apps/backend/tests`.
  5. **Positive controls confirmed in source:** `veyonix_runtime` has `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, zero DDL (`REVOKE CREATE ON SCHEMA public`), zero access to `_prisma_migrations`, startup `assertRuntimeDatabaseRole` fails closed when `RLS_ENFORCE_RUNTIME_ROLE=true`, `AsyncLocalStorage` proxy prevents nested cross-org scope switching, and `SET LOCAL` via `set_config(..., true)` prevents pool-reuse leakage.
- **Residual Risks:** 13 logical non-RLS tables (including `organization_memberships`, `roles`, `sessions`) still rely solely on application-layer checks; PostgreSQL 17 has not been tested locally or in CI; `AgentApiController.ts:209-213` `.catch(() => undefined)` on `deviceGroupMembership.create` inside `$transaction` can trigger PostgreSQL `25P02` aborted-transaction crashes.
- **Final Status:** **`Confirmed vulnerable`** (Gate `G3`: **`FAILED`**, Gate `G4`: **`PARTIALLY_VERIFIED`**, Gate `G10`: **`IMPLEMENTED_NOT_VERIFIED`**).

---

## `IRA-002` — Cross-Tenant `PolicyAssignment` & `CompiledPolicy` Scope Enforcement

- **Original Finding (CRITICAL):** `policy_assignments` lacked org/tenant isolation and target ownership validation for `TENANT`/`SITE`/`GROUP`; `veyonix_sync_compiled_policy_scope()` silently accepted spoofed `organizationId`/`tenantId`.
- **Claimed Remediation:** Migration `20261213000000` adds `tenantId`/`organizationId` to `policy_assignments`, validates all 6 `PolicyTargetType`s in trigger, hardens `veyonix_sync_compiled_policy_scope()` and `veyonix_sync_tenant_id()` (`42501`), enables `FORCE RLS`, adds atomic controller validation, maps `42501` -> sanitized `403`.
- **Actual Implementation Inspected:**
  - `apps/backend/prisma/migrations/20261213000000_ira002_policy_assignment_isolation/migration.sql:1-269`
  - `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts:106-195,365-515`
  - `apps/backend/src/modules/policies/infrastructure/prisma/PrismaPolicyAssignmentRepository.ts:37-74`
  - `apps/backend/src/modules/policies/application/use-cases/AssignPolicy.usecase.ts:1-32` (confirmed unmounted dead code — not registered in `container.ts`)
  - `apps/backend/src/presentation/error-handler.ts:159-179,240-270`
- **Tests Inspected:** `PostgresRlsIsolation.test.ts:364-522`, `Phase1Security.e2e.test.ts:505-681`.
- **Independent Findings:**
  1. **Core `policy_assignments` & `compiled_policies` fixes verified in source:** All 6 `PolicyTargetType` values (`ORGANIZATION`, `TENANT`, `SITE`, `GROUP`, `DEVICE`, `USER`) are checked both in `AdminPolicyController.assignPolicy` inside an atomic `withOrgContextForOrg` transaction and in the `BEFORE INSERT OR UPDATE` trigger `veyonix_validate_policy_assignment_scope()`. Forged body `organizationId` is rejected with `403`, cross-tenant updates raise `42501`, `compiled_policies` rejects spoofed org/tenant with `42501`, and `error-handler.ts:160-179` sanitizes `42501` to HTTP `403`.
  2. **Residual Gap — Multi-org `TENANT` assignment privilege boundary:** `AdminPolicyController.assignPolicy:404-409` allows any org-level user with `policies.manage` (not restricted to `TENANT_ADMIN`/`SUPER_ADMIN`) to create `targetType: 'TENANT'` assignments targeting `rlsCtx.tenantId`. Sibling orgs in the same tenant are currently shielded only because `worker-runtime.ts:208` filters `policy: { organizationId: device.organizationId }` and RLS enforces `ORG` scope — if tenant-wide compilation is ever enabled, this becomes a cross-organization privilege escalation.
  3. **Residual Gap — Divergent policy compilers:** `AdminPolicyController.recompilePolicyTargets:164-190` and `PrismaPolicyAssignmentRepository.findApplicableForDevice:42-58` ignore `TENANT`, `SITE`, and `GROUP` targets completely, while `worker-runtime.ts:192-218` includes them but ignores `USER` targets.
  4. **Residual Gap — Trigger edge cases & sibling hierarchy tables:** `veyonix_validate_policy_assignment_scope()` (`migration.sql:181-235`) has no fail-closed `ELSE RAISE EXCEPTION` branch for future enum values and does not check `users.deletedAt IS NULL` on `USER` targets; `policy_assignments_strict_isolation` `WITH CHECK` (`migration.sql:265-269`) omits `app.tenant_admin_authorized = 'true'`; `policy_assignments.organizationId` lacks a `NOT NULL` column constraint after backfill; and sibling tables (`device_update_rollouts.targetType/targetId`, `device_assignments.userId`, `devices.siteId`, `device_groups.siteId/parentGroupId`, `enrollment_tokens.siteId/groupId`) have zero DB cross-org ownership triggers.
  5. **Test Coverage Gap:** Neither `PostgresRlsIsolation.test.ts` nor `Phase1Security.e2e.test.ts` tests `USER` target cross-org rejection, soft-deleted `SITE`/`GROUP`/`DEVICE`, `GROUP` linked to cross-org `siteId`, or live `42501` -> HTTP `403` through Fastify's `errorHandler`.
- **Final Status:** **`Partially verified`** (Gate `G1`: **`PARTIALLY_VERIFIED`**).

---

## `IRA-003` — Windows DPAPI & Private-Key Storage Hardening

- **Original Finding (CRITICAL):** `dpapi.rs` used `CRYPTPROTECT_LOCAL_MACHINE`, allowing any local standard user on a Windows endpoint to decrypt the agent storage master key and extract the Ed25519 private key.
- **Claimed Remediation:** Removed `CRYPTPROTECT_LOCAL_MACHINE`, bound user/service-principal DPAPI with `VDP2` envelope + `VEYONIX_DPAPI_ENTROPY_V2`, added protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, atomic file creation/replacement, durable flush, Unix `0o700`/`0o600` & corruption fail-closed checks.
- **Actual Implementation Inspected:**
  - `apps/agent/crates/crypto/src/dpapi.rs:1-808`
  - `apps/agent/crates/storage/src/lib.rs:94-180`
  - `apps/agent/crates/veyonix-agent/src/main.rs:137-146,184-211`
  - `apps/agent/crates/veyonix-agent/src/orchestrator.rs:374-437`
- **Tests Inspected & Executed:** Ran `cargo test --workspace --locked` live on Linux (exit `0`, **83 passed**, including all 5 `dpapi::tests` and `main::tests::storage_key_persists_and_fails_closed_on_corruption`).
- **Independent Findings:**
  1. **Positive controls verified in source:** `CRYPTPROTECT_LOCAL_MACHINE` is completely absent from active code (only `CRYPTPROTECT_UI_FORBIDDEN = 0x1` is passed at `dpapi.rs:354,399`); `VDP2` magic and `VEYONIX_DPAPI_ENTROPY_V2` are consistent across protect/unprotect; decrypted buffers from `CryptUnprotectData` are zeroized before `LocalFree` (`dpapi.rs:414-415`); `CreateFileW` creates temp files atomically with `CREATE_NEW`, exclusive share mode `0`, `FILE_FLAG_WRITE_THROUGH`, and `&SecurityAttributes`, calls `FlushFileBuffers`, and atomically replaces via `MoveFileExW`; `orchestrator.rs:424` calls `storage.flush()` and propagates errors; error messages do not log plaintext keys.
  2. **Source Defect — SDDL contradicts Virtual Service Account deployment:** `dpapi.rs:10` claims compatibility with a dedicated Virtual Service Account, yet `WINDOWS_RESTRICTED_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"` (`dpapi.rs:41`) grants access exclusively to `LOCAL SYSTEM` (`SY`) and `BUILTIN\Administrators` (`BA`). A Virtual Service Account (`NT SERVICE\VeyonixAgent`) is neither and will fail to open its own key file after setting this DACL!
  3. **Source Defect — Windows `verify_restricted_file_permissions` masks ACL tampering:** Unlike Unix (`dpapi.rs:155-174`), which inspects `mode & 0o077 != 0` and fails closed, Windows (`dpapi.rs:176-180`) unconditionally calls `apply_restricted_dacl(path)` without checking whether an attacker previously loosened the ACL.
  4. **Source Defect — Unzeroized stack key copies:** `get_or_create_storage_key` (`main.rs:187-211`) returns plain `[u8; 32]` rather than `Zeroizing<[u8; 32]>`.
  5. **Windows Verification Boundary:** Zero Windows compilation, DPAPI runtime, `icacls`, or non-admin decryption denial evidence exists; `windows_sddl_policy_disables_inheritance_and_restricts_to_system_and_admins` (`dpapi.rs:800-807`) only checks string substrings, not real NTFS DACLs.
- **Final Status:** **`Not verified`** (Gate `G2`: **`IMPLEMENTED_NOT_VERIFIED`**).

---

## `IRA-004` — Strict Environment Boolean Parsing

- **Original Finding (HIGH):** Zod 3 `z.coerce.boolean()` coerced `"false"` and `"0"` to `true`, making it impossible to disable `SWAGGER_ENABLED` or `OTEL_ENABLED` via string env vars.
- **Claimed Remediation:** Replaced all `z.coerce.boolean()` with `envBoolean`/`optionalEnvBoolean`, defaulted `SWAGGER_ENABLED=false` in `production`/`staging`, zero remaining `z.coerce.boolean()` repo-wide.
- **Actual Implementation Inspected:**
  - `apps/backend/src/config/index.ts:3-49,70,123,156,172,175,182-190`
  - Repo-wide grep across `apps/` and `packages/` confirmed **zero** remaining `z.coerce.boolean()` or `Boolean(process.env...)` calls.
- **Tests Inspected:** `Phase2APlatformHardening.test.ts:211-299` (3 tests covering `'false'`, `'FALSE'`, `' False '`, `'0'`, `'true'`, `'TRUE'`, `' True '`, `'1'`, 10 invalid tokens including `''`/`' '`/`'yes'`/`'no'`, and `production`/`staging`/`development` defaults); `CompiledServerLifecycle.e2e.test.ts:128-198` (real `node dist/server.js` with `SWAGGER_ENABLED=false` returning `404` on `/docs/json` and `OTEL_ENABLED=yes` exiting `1`).
- **Independent Findings:** Implementation is clean, strict, and fail-closed. (Note: sandbox lacked Node binary for fresh `vitest` re-run; verified at Level 1 + Level 2 + Level 4 log.)
- **Residual Risks:** None specific to `IRA-004`.
- **Final Status:** **`Confirmed secure`** (Gate `G5`: **`VERIFIED`**).

---

## `IRA-005` — Rust / Backend Protocol Compatibility

- **Original Finding (HIGH):** Multiple wire incompatibilities between the Rust agent and `/ws/v1/agent` + REST APIs (snake_case vs camelCase, dropped WS write sink, command enum mismatch, static WS token, missing REST C2).
- **Claimed Remediation:** Aligned `WireMessage`/`MsgType`, duplex WS loop, dynamic token refresh + `4403` revocation halt, all 8 `CommandType`s, REST C2 polling/ack/result/update-check, proactive 80% TTL refresh, periodic policy sync ticker.
- **Actual Implementation Inspected:**
  - Backend: `gateway.ts`, `AgentApiController.ts`, `AgentPolicyController.ts`, `AdminDevicesController.ts`, `requireDeviceAuth.middleware.ts`, `ed25519.ts`, `AdminPolicyController.ts`.
  - Rust: `crates/websocket/src/{message.rs,connection.rs,reconnect.rs}`, `crates/network/src/{client.rs,models.rs,retry.rs}`, `crates/commands/src/{types.rs,dispatcher.rs,handlers/*}`, `crates/heartbeat/src/sender.rs`, `crates/policy/src/{sync.rs,store.rs,compiler.rs}`, `crates/telemetry/src/{collector.rs,flusher.rs,models.rs}`, `crates/crypto/src/identity.rs`, `crates/veyonix-agent/src/orchestrator.rs`.
- **Tests Inspected & Executed:** Ran `cargo test --workspace --locked` (**83 passed**) and `cargo clippy --workspace --all-targets --locked -- -D warnings` (exit `0`) live on Linux.
- **Independent Findings (Concrete Protocol Defects Missed by Unit Tests):**
  1. **`PolicySyncer` hash divergence & broken ETag (`sync.rs:76-123`, `compiler.rs:33`):** Backend sorts keys with JS `a.localeCompare(b)` (`AdminPolicyController.ts:79`, `worker-runtime.ts:86`) while Rust sorts by UTF-8 byte order (`compiler.rs:33`); any mixed-case keys cause divergent hashes and an infinite re-sync loop on every heartbeat. For newly enrolled devices with no policy, server returns `hash = 'empty'` (`AgentApiController.ts:477`) while Rust hashes `{}` to `44136fa3...`, breaking `304 Not Modified`.
  2. **`PolicySyncer` bypasses `ApiClient` & `tls_verify` (`sync.rs:76-90`):** Creates a fresh `reqwest::Client::new()` on every sync with zero timeout, ignores `config.server.tls_verify`, omits `X-Veyonix-Protocol: 1`, and ignores HTTP `401` (re-auth) and `403` (revocation).
  3. **Memory telemetry field mismatch (`collector.rs:41-44` vs `flusher.rs:53-54`):** Collector writes `"total_bytes"`/`"used_bytes"`, while flusher reads `"total_mb"`/`"used_mb"`, sending `null` for `memoryUsedMb` and `memoryTotalMb` on every batch.
  4. **Revocation `401` vs `403` mismatch & infinite retry:** `requireDeviceAuth.middleware.ts:56` returns HTTP `401` on Redis-cached revocation (vs `403` on DB revocation at line 81), and `orchestrator.rs:280-285` + `reconnect.rs:124` flatten auth `403` errors into retryable warnings rather than permanent revocation halts.
  5. **Stub & Session-0-broken command handlers (`dispatcher.rs:34-69`, `handlers/*.rs`):** `QUARANTINE_DEVICE`, `RESTART_AGENT`, `COLLECT_DIAGNOSTICS`, `ENABLE_FOCUS_MODE`, `DISABLE_FOCUS_MODE` return `SUCCEEDED` without doing the action; `UPDATE_AGENT` (`orchestrator.rs:636-666`) checks only without verifying `ed25519Signature`/`sha256` or applying; `LOCK_DEVICE` (`dispatcher.rs:37`) runs `rundll32.exe user32.dll,LockWorkStation`, which fails in Windows Service Session 0.
  6. **Zero Rust-to-Backend E2E integration test:** All Rust protocol checks are isolated unit tests using hand-crafted JSON fixtures.
- **Final Status:** **`Partially verified`** (Gate `G11`: **`PARTIALLY_VERIFIED`**).

---

## `IRA-006` — Windows Service Lifecycle

- **Original Finding (HIGH):** `service.rs` started an empty shell instead of the agent runtime; `install`/`uninstall` printed a stub message and exited `0`.
- **Claimed Remediation:** Extracted shared `run_agent_runtime`, wired into `service.rs`, made `install`/`uninstall` fail via `anyhow::bail!`.
- **Actual Implementation Inspected:**
  - `apps/agent/crates/veyonix-agent/src/main.rs:78-225`
  - `apps/agent/crates/veyonix-agent/src/service.rs:1-117`
- **Independent Findings (Confirmed Source Defects):**
  1. **False `ServiceState::Running` before initialization (`service.rs:81-91`):** `set_status(ServiceState::Running, ...)` is called **before** `tokio::runtime::Runtime::new()`, DPAPI key initialization, `StorageEngine::open()`, `EnforcementEngine` setup, and `AgentOrchestrator::new()`. Startup failures are falsely reported as successful service start to Windows SCM.
  2. **Missing `ServiceState::Stopped` on early init errors (`service.rs:64-80`):** If `veyonix_config::load()` (line 71) or `veyonix_logging::init()` (line 79) returns `Err` after `StartPending` (line 64), `run_service` returns without setting `ServiceState::Stopped`, hanging SCM until timeout.
  3. **Detached orchestrator zombie state (`main.rs:156-177`):** `orchestrator_handle` is not awaited in `tokio::select!`. If enrollment fails, auth fails, or `revoked_rx` stops the orchestrator, `run_agent_runtime` stays alive indefinitely doing nothing while reporting `Running` to SCM.
  4. **Nested Tokio runtime overhead (`main.rs:78-95`):** `#[tokio::main]` spins up a multi-threaded Tokio runtime before `service::run_as_service` blocks it in `service_dispatcher::start` and creates a second Tokio runtime in `run_service:87`.
  5. **Positive controls:** `cmd_install` (`main.rs:214`) and `cmd_uninstall` (`main.rs:221`) explicitly fail with non-zero exit via `anyhow::bail!`, and foreground + service paths share `run_agent_runtime`.
  6. **Windows SCM Boundary:** Zero native Windows SCM execution evidence.
- **Final Status:** **`Confirmed vulnerable`** (Gate `G12`: **`FAILED`**).

---

## `IRA-007` — WebSocket Authentication & Multi-Node Lifecycle

- **Original Finding (HIGH):** Post-upgrade auth, missing `AGENT_MAX_CONNECTIONS`, colliding node IDs, ghost registry leaks, unvalidated frames, and replayable terminal command states.
- **Claimed Remediation:** Pre-upgrade `preValidation` auth/revocation/capacity, unique `PROCESS_NODE_ID`, Redis TTL + Lua compare-and-delete, sync `close`/`error`, periodic sweep, Zod validation, WS & REST terminal guards.
- **Actual Implementation Inspected:**
  - `apps/backend/src/websocket/gateway.ts:1-636`
  - `apps/backend/src/websocket/redis-registry.adapter.ts:1-138`
  - `apps/backend/src/bootstrap/plugins.ts:78-82`
  - `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts:748-832`
  - `apps/backend/src/workers/worker-runtime.ts:363-387`
- **Tests Inspected:** `AgentV1Ed25519AndRealtime.e2e.test.ts:351-577`.
- **Independent Findings:**
  1. **CONFIRMED VULNERABILITY — Multi-node routing overwrite race in `refreshAgent` (`redis-registry.adapter.ts:90-97`):** `refreshAgent` calls unconditional `SETEX` (`this.registerAgent(...)`) instead of a Lua compare-and-EXPIRE script. When a device reconnects to Node 2 before its dead TCP socket on Node 1 times out (120s), Node 1's 30s sweep (`gateway.ts:259-264`) overwrites Node 2's live routing key with dead `(node1, conn1)`.
  2. **CONFIRMED VULNERABILITY — Zero inbound WS frame rate limiting / DB concurrency cap (`gateway.ts:443-616`):** Any connected device can flood frames, spawning unbounded concurrent `withDeviceContext` PostgreSQL transactions.
  3. **CONFIRMED VULNERABILITY — REST `CANCELLED` command overwrite & TOCTOU race (`AgentApiController.ts:784-807`):** `reportCommandResult` checks only `SUCCEEDED`/`FAILED`/`EXPIRED` (omitting `CommandStatus.CANCELLED`) and performs non-atomic `findFirst` + `update` instead of atomic conditional `updateMany`. Furthermore, `worker-runtime.ts:381-384` unconditionally sets `status = DELIVERED` after `redis.publish(...)`, risking regression of `ACKNOWLEDGED`/`SUCCEEDED` back to `DELIVERED`.
  4. **Positive controls verified in source:** Pre-upgrade `preValidation` runs JWT signature/expiry, `AGENT_MAX_CONNECTIONS`, fail-closed Redis revocation, and `resolveDeviceScope` before HTTP 101; `maxPayload: env.WS_MAX_PAYLOAD_BYTES` is set on `@fastify/websocket`; `UNREGISTER_IF_OWNER_LUA` accurately compares full JSON payload; `gateway.ts:542-553` `updateMany` protects against DB overwrites of `CANCELLED`/terminal commands on WS.
- **Final Status:** **`Confirmed vulnerable`** (Gate `G13`: **`FAILED`**).

---

## `IRA-008` — Docker Build, Worker Health & Redis Durability

- **Original Finding (HIGH):** Broken Docker build (`prisma.config.ts` missing `DATABASE_URL`, invalid `prisma generate`, devDeps/maps in final image), missing worker health endpoints, and Redis `allkeys-lru` eviction policy breaking BullMQ/revocation durability.
- **Claimed Remediation:** Fixed multi-stage Dockerfile (`prod-deps`, build placeholder URL, `exec prisma generate`, `.map`/`.d.ts` strip), added worker `/health/live` & `/health/ready`, switched Redis to `noeviction`.
- **Actual Implementation Inspected:**
  - `apps/backend/Dockerfile:1-99`
  - `apps/backend/package.json:72`, `packages/shared-types/package.json:21-24`, `packages/shared-config/package.json:21-27`
  - `docker-compose.yml:1-206`
  - `infra/docker/redis/redis.conf:1-31`
  - `infra/docker/postgres/init.sql:1-51`
  - `apps/backend/src/worker.ts:1-193`, `apps/backend/src/workers/worker-runtime.ts:469-528`
- **Tests Inspected:** `WorkerAndObservability.e2e.test.ts:209-283`.
- **Independent Findings:**
  1. **CONFIRMED DEFECT — `apps/backend/Dockerfile` cannot build (2 fatal defects):**
     - Stage 2 (`Dockerfile:17-21`) omits `packages/eslint-config/package.json` even though `apps/backend/package.json:72` depends on `"@veyonix/eslint-config": "workspace:*"` -> `pnpm install --frozen-lockfile` fails.
     - Stage 5 (`Dockerfile:73`) copies `/app/packages/shared-types/node_modules`, which does not exist after Stage 4's `pnpm install --prod` because `packages/shared-types/package.json` has zero runtime `dependencies`.
  2. **CONFIRMED DEFECT — `docker-compose.yml:36-47` ignores mounted `redis.conf`:** `command:` launches `redis-server --appendonly yes ...` without `/usr/local/etc/redis/redis.conf`. While `--maxmemory-policy noeviction` IS explicitly passed via CLI flag, `rename-command FLUSHALL ""`, `FLUSHDB ""`, `DEBUG ""` and AOF tuning in `redis.conf` are completely ignored.
  3. **CONFIRMED DEFECT — `infra/docker/postgres/init.sql:21` password drift:** Hardcodes `'veyonix_runtime_dev_password'` regardless of Compose's `POSTGRES_RUNTIME_PASSWORD`.
  4. **Positive controls verified in source:** `worker.ts` `/health/live` and `/health/ready` genuinely probe PostgreSQL (`SELECT 1`), Redis (`PING`), all 8 BullMQ `worker.isRunning()` flags, and shutdown state, and close the HTTP server cleanly on SIGTERM; non-root `USER veyonix` (UID 1001) and `dumb-init` entrypoint are configured in Dockerfile; placeholder `PRISMA_BUILD_DATABASE_URL` does not leak into runtime env.
  5. **Docker Runtime Boundary:** Zero `docker build` or container `dumb-init` SIGTERM runtime evidence exists.
- **Final Status:** **`Confirmed vulnerable`** (Gate `G6`: **`FAILED`**, Gate `G7`: **`PARTIALLY_VERIFIED`**, Gate `G8`: **`PARTIALLY_VERIFIED`**).

---

## `IRA-009` — Refresh Token Rotation, Session Binding & Registration Security

- **Original Finding (HIGH):** Non-atomic `markUsed` allowed refresh token double-spend under concurrency; refresh dropped multi-org session context and reverted to oldest membership; registration writes were non-transactional.
- **Claimed Remediation:** Migration `20261213020000` adds `sessions.organizationId`, atomic `consumeIfUnused`, bound-org verification on refresh, transactional `RegisterUserUseCase` + `dispatchEmail`.
- **Actual Implementation Inspected:**
  - `apps/backend/prisma/migrations/20261213020000_ira009_session_organization_binding/migration.sql:1-27`
  - `apps/backend/src/modules/identity/infrastructure/repositories/PrismaRefreshTokenRepository.ts:79-89`
  - `apps/backend/src/modules/identity/application/use-cases/RefreshTokens.usecase.ts:34-204`
  - `apps/backend/src/modules/identity/application/use-cases/RegisterUser.usecase.ts:43-481`
  - `apps/backend/src/modules/identity/application/use-cases/LoginUser.usecase.ts:42-220`
  - `apps/backend/src/modules/identity/presentation/controllers/AuthController.ts:48-153`
  - `apps/backend/src/modules/identity/presentation/middlewares/authenticate.middleware.ts:23-115`
  - `apps/backend/src/config/security.ts:34-43`
- **Tests Inspected:** `Phase1Security.e2e.test.ts:984-1082`, `Fastify5Compatibility.e2e.test.ts:835-879`, `Auth.e2e.test.ts:33-262`.
- **Independent Findings:**
  1. **CONFIRMED VULNERABILITY — Complete email-verification bypass via registration session & refresh:** `RegisterUserUseCase:159,317-478` + `AuthController.register:59-66` issue a live Redis-cached session, `veyonix_refresh` cookie, and full `ORG_ADMIN`/invited-role `accessToken` for `isEmailVerified: false` users. Neither `authenticate.middleware.ts:95-114` nor `RefreshTokensUseCase:85-88` verifies `user.isEmailVerified`, allowing unverified accounts to call all authenticated endpoints and refresh indefinitely (directly violating Section 12 Requirement #9). Moreover, the BullMQ `EMAIL` worker (`worker-runtime.ts:427-433`) is a no-op logger stub.
  2. **CONFIRMED DEFECT — Non-transactional rotation & missing session revocation on lost membership (`RefreshTokensUseCase:107-188`):** `consumeIfUnused` runs outside a DB transaction from `create(newRefreshTokenEntity)`. Worse, when `!boundMembership` (`lines 132-135`), only `revokeFamily` runs — the DB `Session` and Redis session cache remain valid until access-token expiry!
  3. **CONFIRMED DEFECT — Missing session-org verification in `authenticate.middleware.ts:83-113`:** `dbSession` is fetched, yet `dbSession.organizationId` is never compared to `payload.orgId`.
  4. **CONFIRMED DEFECT — Missing `Secure` cookie flag in staging (`config/security.ts:38`):** `secure: env.NODE_ENV === 'production'` disables `Secure` cookies when `NODE_ENV=staging`.
  5. **Positive controls verified in source:** `consumeIfUnused` (`updateMany` with `usedAt: null, revokedAt: null`) is genuinely atomic at the PostgreSQL row level; `RegisterUserUseCase` executes all user/org/membership/invitation/verification/session/refresh writes inside one `$transaction` with atomic `invitation.updateMany({ where: { id, acceptedAt: null } })`; `AuthController.refresh` handles `RefreshTokenFamilyCompromisedError` by invalidating all sessions.
- **Final Status:** **`Confirmed vulnerable`** (Gate `G14`: **`FAILED`**).

---

## `IRA-010` — CI Pipeline & Target Version Validation

- **Original Finding (HIGH):** CI ran mutating `format --check`, invalid `prisma` invocations, unpinned `pnpm`, Linux-only Rust job, and `main`-only Docker job.
- **Claimed Remediation:** Added non-mutating `format:check`, pinned `pnpm@9.15.9`, fixed `exec prisma`, added `veyonix_runtime` in PG 17/Redis 7 CI, added `windows-latest` Rust matrix, enabled PR Docker validation.
- **Actual Implementation Inspected:** `.github/workflows/ci.yml:1-297`, `apps/backend/package.json:20-21`, `package.json:5,11-26`.
- **Independent Findings:**
  1. **Positive controls verified in YAML:** `PNPM_VERSION: '9.15.9'` pinned; `format:check` uses `prettier --check` (non-mutating); `exec prisma migrate deploy` and `exec prisma validate` syntax fixed; `postgres:17-alpine` + `redis:7-alpine` + `veyonix_runtime` provisioned; `rust-agent` matrix includes `[ubuntu-latest, windows-latest]` with `cargo fmt --check`, `cargo test`, `cargo clippy -- -D warnings`; zero `continue-on-error: true`; `upload-artifact` `if: always()` does not mask test failures; no secrets exposed to PR contexts.
  2. **CI Defects Identified:**
     - `docker` job (`ci.yml:279-297`) will fail on `Dockerfile` Stage 2 & Stage 5 (`NEW-003`).
     - `ci.yml:294` (`test ! -d /app/node_modules/vitest`) checks the wrong path for pnpm workspaces (`apps/backend/node_modules/vitest` and `/app/node_modules/.pnpm/vitest@*`), producing false positives.
     - `docker` job never runs the built container to test `dumb-init` SIGTERM or `/health/live`/`/health/ready`.
     - `integration-tests` (`ci.yml:151-162`) omits explicit `RLS_ENFORCE_RUNTIME_ROLE: 'true'` on the `test:integration` step (present only on `test:e2e` at line 178).
     - Workflow triggers (`ci.yml:4-7`) only cover `[main, develop]`, not `feat/hardening-and-roadmap`.
  3. **Remote Execution Boundary:** Remote GitHub Actions has **NOT** executed (`NOT VERIFIED`).
- **Final Status:** **`Partially verified`** (Gate `G9`: **`PARTIALLY_VERIFIED`**, Gate `G10`: **`IMPLEMENTED_NOT_VERIFIED`**).
