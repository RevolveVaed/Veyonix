# VEYONIX — INDEPENDENT TIER 0 SECURITY VERIFICATION AUDIT

## 09. Prioritized Remediation Recommendations

_(Audit-only recommendations — NONE of these changes were implemented during this read-only audit.)_

---

## P0 — Must Resolve Before Controlled Staging Validation

1. **Close Telemetry Partition RLS Bypass & Lock Down `SECURITY DEFINER` Functions (`IRA-001` / `NEW-001`):**
   - Create an additive migration that:
     - Executes `REVOKE ALL ON TABLE telemetry_host_metrics_2026_12, telemetry_host_metrics_2027_01, telemetry_host_metrics_default, telemetry_activity_events_2026_12, telemetry_activity_events_2027_01, telemetry_activity_events_default FROM veyonix_app, veyonix_runtime, PUBLIC;` (and enables + forces RLS on child partitions as defense in depth; document the same requirement for future partition-creation jobs).
     - Executes `REVOKE ALL ON FUNCTION ... FROM PUBLIC;` for all 5 `SECURITY DEFINER` boundary functions (and all trigger functions), keeping `EXECUTE` granted only to the minimal required role.
     - Drops unused `veyonix_resolve_policy_scope(UUID)` (zero callers).
     - Hardens `veyonix_cleanup_expired_records(p_dedup_cutoff TIMESTAMPTZ)` to enforce a hard floor (`IF p_dedup_cutoff > NOW() - INTERVAL '1 day' THEN RAISE EXCEPTION ... USING ERRCODE = '22023'; END IF;`) and restricts `EXECUTE` to a dedicated `veyonix_worker` / maintenance role rather than the public API's `veyonix_app`.
     - Revokes `UPDATE, DELETE` on `audit_logs` from `veyonix_app`.
   - Add regression tests in `PostgresRlsIsolation.test.ts` asserting `veyonix_runtime` gets `42501` when querying child partitions directly, `PUBLIC` has zero `EXECUTE` on `SECURITY DEFINER` functions, and `veyonix_cleanup_expired_records(NOW())` is rejected.

2. **Eliminate Email-Verification Bypass & Harden Session/Refresh Lifecycle (`IRA-009` / `NEW-002`):**
   - Stop minting an active `Session`, `RefreshToken`, `accessToken`, and Redis session on `POST /api/v1/auth/register` while `isEmailVerified === false` — OR explicitly enforce `if (!user.isEmailVerified)` in **both** `authenticate.middleware.ts` and `RefreshTokensUseCase` (returning `403 EMAIL_NOT_VERIFIED`).
   - Wrap `RefreshTokensUseCase` steps 6–10 (`consumeIfUnused`, membership check, `updateLastActive`, `create(newRefreshToken)`) inside a single Prisma `$transaction`.
   - When `!boundMembership` in `RefreshTokensUseCase:132-135`, revoke both `sessionRepository.revoke(session.id, ...)` AND `sessionCache.invalidateSession(session.id, user.id)` in addition to `revokeFamily`.
   - In `authenticate.middleware.ts:83-113`, enforce `if (dbSession.organizationId && payload.orgId && dbSession.organizationId !== payload.orgId)` -> reject `401`.
   - In `AuthController.refresh:147-152`, clear the refresh cookie on `RefreshTokenFamilyCompromisedError`.
   - In `config/security.ts:30,38`, enable `cookie.secure` and `helmet.contentSecurityPolicy` for both `production` AND `staging`.
   - Add an E2E regression test asserting that an unverified newly registered user cannot access `/api/v1/users/me` or `/api/v1/auth/refresh`.

3. **Fix Fatal `apps/backend/Dockerfile` Build Bugs & Compose Redis Config (`IRA-008` / `NEW-003`):**
   - Copy `packages/eslint-config/package.json` (and `packages/tsconfig/package.json` in `prod-deps`, or copy all workspace `package.json` manifests) so `pnpm install --frozen-lockfile` succeeds in Stage 2 and Stage 4.
   - Remove the failing `COPY --from=prod-deps /app/packages/shared-types/node_modules ...` line (`Dockerfile:73`) — or use `pnpm deploy --prod --filter=@veyonix/backend /prod/backend` in Stage 4 for a self-contained production tree with zero dangling workspace symlinks.
   - Update `docker-compose.yml:36-42` so `redis` passes `/usr/local/etc/redis/redis.conf` as its first argument before CLI overrides (`redis-server /usr/local/etc/redis/redis.conf --requirepass ...`), activating `rename-command FLUSHALL ""` / `FLUSHDB ""` / `DEBUG ""`.
   - Update `.github/workflows/ci.yml:294` to inspect `/app/apps/backend/node_modules/vitest` AND `/app/node_modules/.pnpm/vitest@*`, and add a real container boot + `dumb-init` SIGTERM test.

4. **Fix WebSocket Multi-Node `refreshAgent` Race, Frame Flooding & REST `CANCELLED` Guard (`IRA-007` / `NEW-004`):**
   - Replace unconditional `SETEX` in `RedisConnectionRegistry.refreshAgent` (`redis-registry.adapter.ts:90-97`) with an atomic Lua compare-and-EXPIRE script (`if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2])) else return 0 end`).
   - Add per-socket inbound WS message rate limiting and an in-flight async concurrency cap in `gateway.ts:443-616`.
   - Update `AgentApiController.reportCommandResult:784-807` to include `CommandStatus.CANCELLED` in terminal states and use atomic `updateMany({ where: { id: found.id, deviceId: device.id, status: { in: [PENDING, DELIVERED, ACKNOWLEDGED] } }, ... })` (returning `409` if `count === 0`).
   - Update `worker-runtime.ts:381-384` to use `updateMany({ where: { id: command.id, status: CommandStatus.PENDING }, ... })` so late `DELIVERED` writes never regress `ACKNOWLEDGED`/`SUCCEEDED`.

5. **Fix Windows Service Startup Ordering & Dead-Orchestrator Zombie Bug (`IRA-006` / `NEW-005`):**
   - Refactor `service.rs` & `main.rs` so `main()` is synchronous until choosing CLI vs Windows Service (avoiding nested Tokio runtimes), initialize DPAPI storage, `StorageEngine`, `EnforcementEngine`, and `AgentOrchestrator::new()` **before** reporting `ServiceState::Running`, wrap all post-`StartPending` error paths in a guard that always reports `ServiceState::Stopped` with a non-zero `ServiceExitCode`, and `tokio::select!` on `orchestrator_handle` inside `run_agent_runtime` so fatal errors or revocation cleanly stop the service.

---

## P1 — Must Resolve Before Production Release

1. **Resolve Windows DPAPI / ACL Contradictions & Execute Native Windows Acceptance Runbook (`IRA-003`, `IRA-006`):**
   - Align `WINDOWS_RESTRICTED_SDDL` with the chosen Windows service identity: either restrict docs/installer strictly to `NT AUTHORITY\SYSTEM`, OR dynamically include the current process token SID (`GetTokenInformation(TokenUser)`) when running under a Virtual Service Account (`NT SERVICE\VeyonixAgent`).
   - Update Windows `verify_restricted_file_permissions` (`dpapi.rs:176-180`) to inspect the existing DACL via `GetNamedSecurityInfoW` and fail closed (or emit critical tamper alert) if unauthorized ACEs (`BU`/`AU`/`WD`) exist before re-applying.
   - Return `Result<Zeroizing<[u8; 32]>>` from `get_or_create_storage_key` (`main.rs:187`).
   - Execute native `windows-latest` CI + physical/VM Windows staging runbook (`WINDOWS_VERIFICATION.md`: `icacls`, non-admin decryption denial, SCM start/restart/stop).

2. **Fix Rust ↔ Backend Protocol & Telemetry Mismatches (`IRA-005`):**
   - Route `PolicySyncer` (`crates/policy/src/sync.rs`) through `ApiClient` (honoring `tls_verify`, timeouts, `X-Veyonix-Protocol: 1`, `401` re-auth, `403` revocation) and use the server-authoritative `ETag` / `data.hash` (and replace JS `localeCompare` in `AdminPolicyController.ts:79` & `worker-runtime.ts:86` with deterministic code-point comparison `a < b ? -1 : a > b ? 1 : 0`).
   - Fix memory metric keys in `SystemCollector::collect_memory()` / `TelemetryFlusher::flush()` so `memoryUsedMb` and `memoryTotalMb` convert `bytes / 1_048_576.0` instead of sending `NULL`.
   - Standardize revoked-device HTTP status to `403 DEVICE_REVOKED` in `requireDeviceAuth.middleware.ts:56` (matching DB line 81) and detect HTTP `403` in `orchestrator.rs:280` & `reconnect.rs:124` to permanently stop revoked agents.
   - Implement real Windows Session-aware `LOCK_DEVICE` (`WTSDisconnectSession` / interactive session helper), real `QUARANTINE_DEVICE`, `RESTART_AGENT`, `ENABLE_FOCUS_MODE`/`DISABLE_FOCUS_MODE`, and signed Ed25519+SHA-256 `UPDATE_AGENT` (or explicitly reject unimplemented commands with `NOT_IMPLEMENTED` instead of returning fake `SUCCEEDED`).
   - Add a real Rust-binary-to-Fastify-backend E2E integration test.

3. **Close Residual Policy & Hierarchy DB Isolation Gaps (`IRA-002`):**
   - Restrict `targetType: 'TENANT'` policy assignments in `AdminPolicyController.assignPolicy:404-409` to `TENANT_ADMIN` or `SUPER_ADMIN`.
   - Unify policy compilation between `AdminPolicyController` and `worker-runtime.ts` so all 6 target types compile identically.
   - Add same-organization DB triggers on `device_update_rollouts`, `device_assignments.userId`, `devices.siteId`, `device_groups.siteId`/`parentGroupId`, and `enrollment_tokens.siteId`/`groupId`; add a fail-closed `ELSE` branch + `users.deletedAt IS NULL` check to `veyonix_validate_policy_assignment_scope()`; set `NOT NULL` on `policy_assignments.organizationId`.
   - Replace `.catch(() => undefined)` on `deviceGroupMembership.create` inside `AgentApiController.enroll:209-213` with explicit pre-validation or a `SAVEPOINT`.

4. **Execute All Pending External CI & Target-Version Gates (`G6`, `G9`, `G10`, `G2`, `G12`):**
   - Add explicit `RLS_ENFORCE_RUNTIME_ROLE: 'true'` to `ci.yml:153-161`, fix `init.sql` runtime password parameterization (or shell entrypoint script in Compose), and verify green GitHub Actions runs on **PostgreSQL 17**, **Redis 7**, **Docker**, and **`windows-latest`**.

5. **Implement Real Email Delivery Worker & Cross-Cutting Auth Hardening:**
   - Replace the no-op `EMAIL` BullMQ worker stub (`worker-runtime.ts:427-433`) with actual SMTP/Resend transport before staging/production.
   - Add `issuer` (`iss`) and `audience` (`aud`) validation to `JwtTokenService.ts` and assert distinct `JWT_ACCESS_SECRET` / `JWT_REFRESH_SECRET` / `JWT_AGENT_SECRET` in `config/index.ts`.
   - Apply `env.REDIS_KEY_PREFIX` consistently in `RedisSessionCache.ts` (and fix `tests/e2e/setup.ts:29` cleanup key `revoked:device:*`).

---

## P2 — Should Resolve Before Scale

1. Replace in-memory `PrismaAnalyticsRepository` (`analytics.prisma.repository.ts:9-10`) with PostgreSQL-backed storage (eliminates unbounded RAM growth / OOM DoS on `/api/v1/analytics/telemetry`).
2. Add automated monthly PostgreSQL partition provisioning + retention pruning for `telemetry_host_metrics` and `telemetry_activity_events` (applying RLS/revoked grants automatically to every newly attached partition).
3. Batch telemetry event inserts in `AgentApiController.ingestTelemetryBatch` (avoid N+1 per-event roundtrips inside transactions).
4. Add jitter to `calculateRedisRetryDelay` (`config/redis.ts:15-21`) to prevent thundering-herd reconnect spikes.
5. Verify `token.userId === ctx.userId` in `LogoutUserUseCase.ts:29-35`.

---

## P3 — Future Hardening

1. Evaluate extending PostgreSQL RLS to `organization_memberships`, custom `roles`, and `sessions`.
2. Add `CREATE INDEX CONCURRENTLY` deployment guidance for zero-downtime production migrations on large tables (`audit_logs`, `telemetry_event_dedup`, `policy_assignments`).
3. Clean up the 30 unused workspace dependency manifest warnings in `apps/agent/Cargo.toml` and crate `Cargo.toml` files.
4. Pass `tls_verify` consistently to `crates/websocket/src/connection.rs` and URL-encode `check_updates` query parameters in `crates/network/src/client.rs:290`.
