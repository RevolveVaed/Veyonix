# Veyonix Tier 0 Critical Remediation — Implementation Record

**Reference Audit:** `VEYONIX-IRA-001`  
**Date:** 2026-12-12  
**Branch:** `feat/hardening-and-roadmap` (uncommitted local workspace atop `b7adc88`)  
**Protected Paths Untouched:** `LICENSE`, `main` (`43d011b`), `phase-2a/fastify-5-migration` (`1162723`)

---

## 1. IRA-002 (CRITICAL) — Cross-Tenant PolicyAssignment Target Injection & CompiledPolicy Scope Hardening

### Database & Schema

- `apps/backend/prisma/schema.prisma`: Added `tenantId` (`UUID`) and `organizationId` (`UUID`) plus composite indexes on `PolicyAssignment`.
- `apps/backend/prisma/migrations/20261213000000_ira002_policy_assignment_isolation/migration.sql`:
  - Additive columns and safe backfill on `policy_assignments` with an explicit orphan abort guard (`ERRCODE = '23503'`).
  - Hardened `veyonix_sync_tenant_id()` (`SECURITY DEFINER`, `SET search_path = public`) to forbid cross-organization and cross-tenant `UPDATE`s with SQLSTATE `42501`.
  - Hardened `veyonix_sync_compiled_policy_scope()` to reject spoofed `organizationId`/`tenantId` on `INSERT` and forbid cross-device/org/tenant `UPDATE`s with SQLSTATE `42501`.
  - Added `veyonix_validate_policy_assignment_scope()` trigger atomically verifying target ownership across all 6 `PolicyTargetType` values (`ORGANIZATION`, `TENANT`, `SITE`, `GROUP`, `DEVICE`, `USER`) before write.
  - Enabled `ENABLE` and `FORCE ROW LEVEL SECURITY` on `policy_assignments`.

### Application & Error Handling

- `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`:
  - Extended `AssignPolicyBodySchema` to explicitly inspect optional client-supplied `organizationId` and reject any mismatched/forged value with `403`.
  - Wrapped `assignPolicy` atomically inside `withOrgContextForOrg` / transaction verifying policy ownership, caller tenant/organization, and target ownership (`SITE`, `GROUP` + site consistency, `DEVICE` + site consistency, `USER` active membership, `TENANT`, `ORGANIZATION`).
- `apps/backend/src/presentation/error-handler.ts`: Mapped PostgreSQL SQLSTATE `42501` (`DriverAdapterError` / raw PG errors) to sanitized RFC 7807 `403 FORBIDDEN` responses without leaking SQL or schema internals.

---

## 2. IRA-003 (CRITICAL) — Windows DPAPI Private-Key Protection & Restrictive ACL Hardening

- `apps/agent/crates/crypto/src/dpapi.rs` & `apps/agent/crates/crypto/src/lib.rs`:
  - Removed `CRYPTPROTECT_LOCAL_MACHINE` (`0x4`) from Windows DPAPI calls; `CryptProtectData` / `CryptUnprotectData` now bind strictly to the service security principal (`CRYPTPROTECT_UI_FORBIDDEN = 0x1`) with application entropy (`VEYONIX_DPAPI_ENTROPY_V2`) and versioned envelope magic (`VDP2`).
  - Implemented `ensure_restricted_directory`, `verify_restricted_file_permissions`, and atomic `write_protected_file`:
    - On Windows (`#[cfg(windows)]`): uses Win32 `advapi32` / `kernel32` FFI (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, `CreateDirectoryW`, `CreateFileW`, `FlushFileBuffers`, `MoveFileExW`, `SetNamedSecurityInfoW`) applying protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` at creation time (disabling inheritance and excluding `BUILTIN\Users`, `Authenticated Users`, and `Everyone`).
    - On Unix (`#[cfg(unix)]`): enforces directory mode `0o700`, creates temp files atomically with `O_CREAT | O_EXCL` at mode `0o600`, calls `sync_all()`, atomically renames into place, and fails closed if key file permissions are loosened (`mode & 0o077 != 0`).
  - Fails closed on empty, truncated, or corrupted secret files (never silently regenerates an existing key).
- `apps/agent/crates/storage/src/lib.rs`: Added `StorageEngine::flush()`.
- `apps/agent/crates/veyonix-agent/src/main.rs` & `orchestrator.rs`: Enforced `ensure_restricted_directory` prior to key creation, exposed `pub(crate) get_or_create_storage_key`, and flushed `StorageEngine` immediately after persisting `credentials_ed25519`.

> **Platform Honesty:** Windows native DPAPI / NTFS SDDL runtime execution is **NOT** locally verifiable on this Linux host and is tracked as `IMPLEMENTED_NOT_VERIFIED` in `WINDOWS_VERIFICATION.md`.

---

## 3. IRA-001 (HIGH) — Runtime PostgreSQL RLS Enforcement & Role Separation

### Database Migration & Role Separation

- `apps/backend/prisma/migrations/20261213010000_ira001_runtime_rls_and_role/migration.sql`:
  - Provisioned dedicated `veyonix_runtime` (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT`, member of `veyonix_app`).
  - Revoked `CREATE ON SCHEMA public` and `ALL ON TABLE "_prisma_migrations"` from `veyonix_app` and `veyonix_runtime`.
  - Standardized fail-closed `veyonix_rls_org_match` (`ORG` + authorized `TENANT_ADMIN`) and `veyonix_rls_device_match` (least-privilege single-device `DEVICE` scope) SQL predicates.
  - Expanded `ENABLE` + `FORCE ROW LEVEL SECURITY` (with scope columns, backfills, and cross-tenant guard triggers) to 7 additional tables (`policy_versions`, `device_assignments`, `device_group_memberships`, `telemetry_event_dedup`, `enrollment_tokens`, `invitations`, `audit_logs`), bringing total RLS-protected tenant tables to **19**.
  - Added 5 narrowly scoped `SECURITY DEFINER` (`SET search_path = public`) boundary functions strictly for pre-auth lookup, atomic enrollment token consumption, and scheduled cleanup: `veyonix_resolve_device_scope`, `veyonix_consume_enrollment_token`, `veyonix_lookup_invitation_by_hash`, `veyonix_resolve_policy_scope`, `veyonix_cleanup_expired_records`.

### Runtime Context Propagation & Wiring

- `apps/backend/src/bootstrap/prisma.ts`:
  - Wrapped `PrismaClient` in an `AsyncLocalStorage`-aware proxy so repository singletons automatically execute on the active transactional `Prisma.TransactionClient` while preserving nested `$transaction` semantics.
  - Added `withOrgContext`, `withOrgContextForOrg`, `withTenantAdminContext`, `withDeviceContext`, `runInOrgRlsOnTx`, `assertRuntimeDatabaseRole`, and typed `SECURITY DEFINER` boundary callers.
- `apps/backend/src/config/index.ts`, `container.ts`, `routes.ts`, `workers/worker-runtime.ts`:
  - Added `DATABASE_RUNTIME_URL` and `RLS_ENFORCE_RUNTIME_ROLE` (defaults `true` in `production`/`staging` or when `DATABASE_RUNTIME_URL` is configured). Both API and Worker verify `rolsuper = false && rolbypassrls = false` at startup when enforced.
- Wired every tenant-scoped controller, middleware, audit publisher, WebSocket gateway, and BullMQ worker (`AdminPolicyController`, `AgentPolicyController`, `AdminDevicesController`, `AgentApiController`, `OrganizationsController`, `AnalyticsController`, `requireDeviceAuth`, `RegisterUserUseCase`, `PrismaAuditLogPublisher`, `gateway.ts`, `worker-runtime.ts`).
- `PrismaAuditLogPublisher` executes bare append-only `INSERT`s (no `RETURNING *`) so `DEVICE` contexts and `organizationId IS NULL` auth-failure logs never require `SELECT` on `audit_logs`.
- BullMQ `policy-sync` and `agent` jobs require `organizationId`, cross-check against `veyonix_resolve_device_scope`, and execute inside `withOrgContext`; `cleanup` executes via `veyonix_cleanup_expired_records`.

---

## 4. IRA-004 (HIGH) — Strict Boolean Environment Parsing & Production Defaults

- `apps/backend/src/config/index.ts`:
  - Replaced all 4 `z.coerce.boolean()` parsers (`OTEL_ENABLED`, `SMTP_SECURE`, `LOG_PRETTY`, `SWAGGER_ENABLED`) with centralized strict `envBoolean` / `optionalEnvBoolean` helpers accepting only `'true'`, `'false'`, `'1'`, `'0'` (case-insensitive) and failing fast on `''`, `'yes'`, `'no'`, `'enabled'`, `'disabled'`, or arbitrary strings.
  - Defaulted `SWAGGER_ENABLED` to `false` in `production` and `staging`.
  - Audited repository: zero remaining `z.coerce.boolean()` usages across all apps and workspace packages.

---

## 5. IRA-008 (HIGH) — Docker Production Build, Worker Healthcheck & Redis `noeviction`

- `apps/backend/Dockerfile`:
  - Added build-time placeholder `PRISMA_BUILD_DATABASE_URL` and fixed `pnpm --filter=@veyonix/backend exec prisma generate` + `build`.
  - Added `prod-deps` stage (`pnpm install --prod --frozen-lockfile`) so the runtime image omits devDependencies (`vitest`, `typescript`, `eslint`, etc.) and strips `*.map` / `*.d.ts` artifacts.
- `apps/backend/src/worker.ts` & `workers/worker-runtime.ts`:
  - Added real lightweight HTTP health server (`WORKER_HEALTH_HOST:WORKER_HEALTH_PORT`, default `0.0.0.0:3001`) exposing `/health/live` and `/health/ready` (checking live PostgreSQL, Redis, all 8 BullMQ workers running, and shutdown state) with graceful shutdown.
- `docker-compose.yml`, `infra/docker/redis/redis.conf`, `infra/docker/postgres/init.sql`:
  - Changed Redis eviction policy from `allkeys-lru` to `noeviction` in both Compose and `redis.conf` so BullMQ locks/jobs and security revocation keys are never evicted under memory pressure.
  - Added dedicated `worker` HTTP healthcheck on `/health/ready`, wired `DATABASE_RUNTIME_URL` + `RLS_ENFORCE_RUNTIME_ROLE` + `SWAGGER_ENABLED=false` for `api` and `worker`, and provisioned local dev `veyonix_runtime` role in `init.sql`.

---

## 6. IRA-010 (HIGH) — CI Pipeline & Non-Mutating Format Check

- `apps/backend/package.json` & `.prettierignore`:
  - Added non-mutating `"format:check": "prettier --ignore-path ../../.prettierignore --check src"` and ignored `apps/backend/src/generated/` in `.prettierignore`.
- `.github/workflows/ci.yml`:
  - Pinned `PNPM_VERSION: '9.15.9'`.
  - Replaced broken mutating `format --check` with `format:check`.
  - Fixed `exec prisma migrate deploy` and `exec prisma validate`.
  - Wired `veyonix_runtime` password setup + `DATABASE_RUNTIME_URL` + `RLS_ENFORCE_RUNTIME_ROLE=true` in the PostgreSQL 17 + Redis 7 integration & E2E job.
  - Added `windows-latest` matrix leg alongside `ubuntu-latest` for Rust (`cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`).
  - Enabled Docker production image build & hygiene validation on PRs as well as `main`.

---

## 7. IRA-005 & IRA-006 (HIGH) — Rust Agent Protocol Alignment & Windows Service Runtime

- `apps/agent/crates/websocket/src/{message.rs,connection.rs,reconnect.rs,error.rs,lib.rs}`:
  - Aligned `WireMessage` / `MsgType` with backend `/ws/v1/agent` schema (`type`, `timestampMs`, camelCase, `command.dispatch`, `policy.invalidated`, `session.revoke`, `command.ack`, `command.result`, `ping`, `pong`, `alert.realtime`, `error`).
  - Kept both WS read and write halves (`connect_and_run_duplex`) to send `command.ack`, `command.result`, and `pong` frames.
  - Replaced static WS token with shared `Arc<RwLock<Option<String>>>` + Ed25519 re-auth callback on `4401`/HTTP `401`, and halted reconnects permanently on `4403`/HTTP `403`/`session.revoke`.
- `apps/agent/crates/commands/src/{types.rs,dispatcher.rs,lib.rs}`: Added all canonical backend `CommandType` variants (`REFRESH_POLICY`, `SYNC_TELEMETRY`, `GET_AGENT_STATUS`, `RESTART_AGENT`, `LOCK_DEVICE`, `QUARANTINE_DEVICE`, `UPDATE_AGENT`, `COLLECT_DIAGNOSTICS`) and `DispatchedCommand` parser.
- `apps/agent/crates/network/src/{models.rs,client.rs}` & `crates/heartbeat/src/sender.rs`: Added `set_token_async`, `token_handle`, typed `HeartbeatResponse`, `get_pending_commands`, `ack_command`, `report_command_result`, and `check_updates`.
- `apps/agent/crates/veyonix-agent/src/{orchestrator.rs,main.rs,service.rs}`:
  - Added proactive JWT refresh (at 80% TTL) + reactive 401 re-auth, config-driven periodic policy sync ticker, heartbeat policy-hash drift sync, REST C2 polling fallback with bounded deduplication, and revocation shutdown.
  - Extracted shared `run_agent_runtime` invoked by both foreground CLI mode and Windows Service (`service.rs`), replacing the empty service shell.
  - Changed `install`/`uninstall` stubs to fail explicitly with actionable non-zero errors instead of exiting `0`.
  - Resolved pre-existing clippy warnings in `enforcement-app`, `enforcement-usb`, `enforcement-website`, and `enforcement-focus` so `cargo clippy --workspace --all-targets -- -D warnings` passes across all workspace crates.

---

## 8. IRA-007 (HIGH) — Backend WebSocket Gateway & Redis Registry Hardening

- `apps/backend/src/websocket/redis-registry.adapter.ts`:
  - Replaced colliding `${APP_HOST}:${APP_PORT}` node IDs with unique per-process `PROCESS_NODE_ID`.
  - Migrated to per-device TTL keys (`SETEX`) with `refreshAgent` and atomic Lua compare-and-delete (`unregisterAgentIfOwner`) keyed by `(orgId, nodeAddress, connectionId)`.
- `apps/backend/src/websocket/gateway.ts`:
  - Moved Bearer JWT verification, fail-closed Redis revocation check, device scope verification (`resolveDeviceScope`), and `AGENT_MAX_CONNECTIONS` enforcement into `preValidation` **before** HTTP 101 WebSocket upgrade.
  - Attached `close`/`error`/`pong` handlers synchronously before any async I/O to eliminate ghost entries.
  - Added periodic sweep checking JWT expiry (`4401`), live revocation (`4403`), liveness timeout, and Redis TTL refresh.
  - Validated all inbound frames with Zod, enforced command terminal-state guards (both WS and REST `reportCommandResult` reject overwriting `SUCCEEDED`/`FAILED`/`EXPIRED` commands), and recorded `COMMAND_COMPLETED` audit logs & latency metrics.

---

## 9. IRA-009 (HIGH) — Atomic Refresh Rotation, Session Org Binding & Transactional Registration

- `apps/backend/prisma/schema.prisma` & `apps/backend/prisma/migrations/20261213020000_ira009_session_organization_binding/migration.sql`: Added `sessions.organizationId` (`UUID`, indexed, FK to `organizations`).
- `apps/backend/src/modules/identity/domain/entities/Session.entity.ts` & `PrismaSessionRepository.ts`: Bound and persisted `organizationId` on sessions.
- `apps/backend/src/modules/identity/infrastructure/repositories/PrismaRefreshTokenRepository.ts`: Added atomic conditional `consumeIfUnused(id)` (`updateMany` where `usedAt IS NULL AND revokedAt IS NULL`).
- `apps/backend/src/modules/identity/application/use-cases/RefreshTokens.usecase.ts`: Enforced atomic single-winner rotation via `consumeIfUnused` (concurrent losers trigger full family & session revocation across DB + Redis) and preserved `session.organizationId` (verifying active membership in the exact bound organization).
- `apps/backend/src/modules/identity/application/use-cases/LoginUser.usecase.ts` & `RegisterUser.usecase.ts`: Persisted `organizationId` on session creation; wrapped registration writes atomically in `prisma.$transaction` and queued verification emails via `dispatchEmail` without weakening `isEmailVerified` enforcement.
