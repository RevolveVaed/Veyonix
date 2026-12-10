# VEYONIX — Project Recovery & Engineering Audit Report

> **Audit Date:** 2026-12-10  
> **Project Root:** `/home/vaed/Desktop/Veyonix/Veyonix-`  
> **Git HEAD:** `fa43479` (`main`, clean working tree)  
> **Audit Mode:** Strictly read-only static inspection (no repository files were modified or deleted; no migrations or destructive commands were run)

---

## Status Classification Legend

Every component and feature in this report uses the required status vocabulary:

| Status | Meaning |
| :--- | :--- |
| **`VERIFIED COMPLETE`** | Implementation exists, is wired cleanly without blocking defects, and matches its intended contract (note: runtime execution was not possible in this environment — see Section 10). |
| **`PARTIALLY IMPLEMENTED`** | Real foundation exists, but critical capabilities, wiring, persistence, or security controls are incomplete or stubbed. |
| **`NOT IMPLEMENTED`** | Absent from the repository or present only as an empty stub/interface. |
| **`BROKEN`** | Implemented code has confirmed runtime crashes, dead/shadowed routes, incompatible cross-component contracts, or non-functional logic. |
| **`NOT VERIFIED`** | Could not be compiled or executed at runtime in this audit environment (missing toolchains/services/Windows host). |

---

## 1. Executive Summary

The actual repository checked out at `/home/vaed/Desktop/Veyonix/Veyonix-` differs **fundamentally** from the historical Python/FastAPI handoff description:

1. **Complete Stack Divergence (Backend):** There are **zero Python files** anywhere in the repository (`find . -name '*.py'` returns empty). The backend control plane is a **TypeScript / Node.js 22+ / Fastify 4 / Prisma 5 / PostgreSQL 17 / Redis 7 / BullMQ / Awilix** monorepo (`pnpm` + `Turborepo`), not Python / FastAPI / SQLAlchemy / Alembic.
2. **Native Rust Windows Agent Started & Structurally Advanced, But Non-Operational End-to-End:** The endpoint agent (`apps/agent`) is an **18-crate Rust Cargo workspace** (`veyonix-agent` + 17 library crates), NOT Python/mitmproxy. However, **zero end-to-end flows currently work** between the Rust agent and the TypeScript backend because every HTTP/WebSocket contract mismatches, the backend registers zero WebSocket routes, Windows Service mode omits the orchestrator/enforcers, DPAPI is not implemented (raw 32-byte key stored in plaintext on disk), and all 9 command handlers plus telemetry flushing are stubs.
3. **Mid-Migration Split Brain in Backend:** `apps/backend` is split between half-removed "legacy" modules (`auth`, `users`, `agent`, `reports`, old `devices`/`policies`/`organizations` controllers/repos — several of whose Prisma repos now literally `throw new Error('Legacy')`) and partially wired "V2 Clean Architecture" modules (`identity`, `organizations`, `devices`, `policies`). Multiple V2 controllers and repositories crash on resolution because they use positional constructors while registered under Awilix `InjectionMode.PROXY` without `.classic()`.
4. **Severe Multi-Tenant Security & Authorization Gaps:** Multi-tenant isolation and RBAC are **not enforced** on registered API routes. Any authenticated user can read devices/members/stats, update organizations, invite users, assign arbitrary roles (including `SUPER_ADMIN`), and mint device enrollment tokens for **any** organization ID. Policy endpoints have **no authentication at all** and return hardcoded mock responses.
5. **Frontend Mostly Static Prototype:** Only `Login.tsx`, `Dashboard.tsx`, and an **unregistered/unreachable** `Devices.tsx` talk to the live backend (hardcoded to `http://localhost:8080`). `Register.tsx` calls a non-existent `http://localhost:3000/api/register` endpoint with the wrong payload. All other pages (`Agents`, `AgentDetail`, `Policies`, `Reports`, `Settings`, `Student`) render static mock data with `alert()` stubs.
6. **Git History Clean Working Tree, Polluted History:** Contrary to the old audit (`72632dc1`, 38 modified / 18 untracked files), `Veyonix-` has a **clean working tree** on `main` (`fa43479`, 22 commits, healthy object DB), but `.git` is **310 MB** due to historical commit `c671dc3` checking in `apps/agent/target/debug/` (including an 83 MB `.pdb` and `.exe`), and root files (`README.md`, `VERSION`, `LICENSE`, `go.env`, etc.) were accidentally overwritten with files from the Go 1.26.2 repository in commit `105acef`.
7. **Tests Cannot Be Executed Locally Here & Have Broken Configs:** `node`, `pnpm`, `cargo`, `rustc`, `node_modules`, PostgreSQL, and Redis are unavailable in this audit environment (`NOT VERIFIED` at runtime). Static inspection identified **38** backend unit tests, **10** backend integration tests, **9** backend E2E tests (unmatched by `vitest.e2e.config.ts` and guaranteed to fail due to bugs), **0** frontend tests, and **66** Rust agent unit tests (12 of 18 crates untested).

**Bottom Line:** Veyonix is at an **early-to-mid integration MVP stage** with solid architectural foundations (modular TypeScript monorepo + modular Rust workspace), but **zero production-ready end-to-end vertical slices**. Before any new features are added, the project requires a focused stabilization and security-hardening phase to fix broken DI/error handling, unify Agent↔Backend contracts, enforce tenant/RBAC isolation, replace mock controllers/in-memory stores with real PostgreSQL persistence, and remove insecure credential/key practices.

---

## 2. Actual Repository Structure

The workspace `/home/vaed/Desktop/Veyonix` contains a single directory, `Veyonix-/`, which is the actual Git repository root (`567` tracked files).

```text
/home/vaed/Desktop/Veyonix/Veyonix-/
├── .github/workflows/ci.yml        # GitHub Actions CI (Node/pnpm backend only; no Rust or frontend checks)
├── .husky/                         # Pre-commit & commit-msg hooks (commitlint + lint-staged)
├── Alpha/                          # Legacy duplicate copy of Figma-exported React prototype ("Project Alpha")
├── Alpha.zip                       # 112 KB zip archive of legacy Alpha frontend
├── apps/
│   ├── agent/                      # Native Rust endpoint agent (18 crates, 5,605 LOC)
│   │   ├── Cargo.toml              # Workspace manifest + Cargo.lock
│   │   ├── config/agent.default.toml
│   │   └── crates/
│   │       ├── veyonix-agent/      # CLI binary, orchestrator.rs, service.rs (Windows Service)
│   │       ├── config/             # Layered TOML + VEYONIX_* env config loader & validator
│   │       ├── core/               # AgentContext lifecycle & shutdown signal loop
│   │       ├── crypto/             # P-256 identity (unused), AES-256-GCM, HKDF-SHA256, HMAC-SHA256
│   │       ├── storage/            # sled KV DB with inline AES-256-GCM encryption
│   │       ├── logging/            # tracing + rolling file appender
│   │       ├── network/            # reqwest HTTP client + exponential retry
│   │       ├── policy/             # PolicyStore (in-memory), compiler (SHA-256), validator, PolicySyncer
│   │       ├── websocket/          # tokio-tungstenite WS client (read-only) + backoff reconnect
│   │       ├── commands/           # Command enum + 9 stub handlers
│   │       ├── telemetry/          # sysinfo CPU/RAM collector, sled queue, stub flusher
│   │       ├── heartbeat/          # sysinfo CPU/RAM/disk/processes heartbeat sender
│   │       ├── scheduler/          # tokio-cron-scheduler wrapper
│   │       ├── enforcement/        # EnforcementEngine trait & dispatcher
│   │       ├── enforcement-website/# OS hosts-file blocker (atomic write)
│   │       ├── enforcement-app/    # sysinfo 5s polling process killer (Windows)
│   │       ├── enforcement-usb/    # Windows HKLM\...\USBSTOR registry toggler
│   │       └── enforcement-focus/  # Schedule-based focus mode delegating to website/app enforcers
│   ├── backend/                    # TypeScript Fastify API control plane (11,219 LOC)
│   │   ├── Dockerfile              # Multi-stage Node 22 Alpine build
│   │   ├── .env.example
│   │   ├── prisma/
│   │   │   ├── schema.prisma       # 19 models (missing commands, telemetry, reports, updates, groups)
│   │   │   ├── migration.sql       # Stale manual SQL dump (missing devices & policies tables)
│   │   │   └── seed.ts             # Seeds system tenant, org, permissions, roles, admin@veyonix.com/admin
│   │   ├── src/
│   │   │   ├── server.ts, app.ts
│   │   │   ├── bootstrap/          # container.ts (Awilix DI), plugins.ts, routes.ts
│   │   │   ├── config/             # Zod env validation + database, redis, jwt, security, queues, etc.
│   │   │   ├── presentation/       # RFC 7807 error-handler.ts
│   │   │   ├── queues/             # BullMQ queue definitions & dispatchers (no workers started)
│   │   │   ├── websocket/          # gateway.ts (no WS routes), RedisConnectionRegistry, unused worker
│   │   │   ├── shared/             # errors, events, legacy guards, logger, pagination, storage, crypto
│   │   │   └── modules/
│   │   │       ├── identity/       # V2 Auth, Sessions, RefreshTokens, RBAC (active)
│   │   │       ├── organizations/  # V2 Tenants, Orgs, Memberships, Roles + dashboard-stats (active)
│   │   │       ├── devices/        # V2 Agent/Admin controllers + legacy routes/index.ts (shadowed)
│   │   │       ├── policies/       # V2 Compiler/UseCases (unwired) + mocked Admin/Agent controllers (active)
│   │   │       ├── analytics/      # Active routes using broken legacy guards + in-memory array repo
│   │   │       ├── health/         # /health, /health/live, /health/ready, /health/startup (active)
│   │   │       ├── metrics/        # /metrics Prometheus prom-client (active, unprotected)
│   │   │       ├── system/         # /system runtime info (active, unprotected)
│   │   │       ├── notifications/  # Empty 5-line route stub (active)
│   │   │       ├── ai/             # 11-line interface file only (not wired)
│   │   │       ├── auth/           # Disabled legacy module (repo throws 'Legacy')
│   │   │       ├── users/          # Disabled legacy module
│   │   │       ├── agent/          # Disabled legacy module
│   │   │       └── reports/        # Disabled legacy module (repo throws 'Legacy')
│   │   └── tests/                  # unit (38), integration (10), e2e (9), api (0, broken setup)
│   └── frontend/                   # React 18 + Vite + Tailwind + Radix UI dashboard (2,632 LOC pages/services)
│       ├── package.json            # Contains 4 wildcard ("*") deps; missing tsconfig.json
│       ├── vite.config.ts          # outDir: 'build', port: 3000 (collides with backend)
│       └── src/
│           ├── App.tsx             # Missing /devices route & auth route guards
│           ├── pages/              # Login, Register, Dashboard, Devices (orphaned), Agents, AgentDetail, Policies, Reports, Settings, Student
│           ├── components/         # Sidebar, Card, Table, Badge, Button, StatCard, shadcn/Radix ui/*
│           └── services/           # api.ts & authService.ts (unused dead code pointing to :3001)
├── packages/
│   ├── shared-types/               # Shared TS enums, API envelope, JWT payload types
│   ├── shared-config/              # Shared structured ErrorCodes
│   ├── tsconfig/                   # Base/Node/React tsconfig presets
│   └── eslint-config/              # Shared ESLint configs
├── infra/docker/                   # postgres/init.sql, redis/redis.conf
├── scripts/scaffold.ps1            # Original Windows PowerShell directory scaffolding script
├── docker-compose.yml              # Postgres 17 (port 5433), Redis 7 (6379), Mailpit, optional PgAdmin/RedisInsight
├── package.json, pnpm-workspace.yaml, turbo.json, pnpm-lock.yaml
└── [Erroneous Go Repo Artifacts]   # README.md ("The Go Programming Language"), VERSION ("go1.26.2"), go.env, PATENTS, codereview.cfg, package-lock.json
```

---

## 3. Current Technology Stack

| Layer | Actual Stack in Repository | Notes / Discrepancies |
| :--- | :--- | :--- |
| **Monorepo / Build** | `pnpm@9`, `Turborepo 2`, TypeScript 5.4, Husky 9, Commitlint 19 | Root also contains stray `package-lock.json` and Go `VERSION`/`go.env` files. |
| **Backend Runtime** | Node.js `>=22.0.0`, **Fastify 4.28**, `tsx` (dev), `tsc` (build) | **Not** Python 3.12 / FastAPI. |
| **Backend ORM / DB** | **Prisma 5.14**, PostgreSQL 17 (`postgres:17-alpine`, port `5433` in compose) | **Not** SQLAlchemy 2.0 / asyncpg / Alembic. `prisma/migrations/` is gitignored and absent. |
| **Cache / Queues** | Redis 7 (`ioredis 5.3`), **BullMQ 5.7** | Redis password set in `docker-compose.yml` (`veyonix_redis_dev_password`) but omitted in `.env.example`. |
| **DI / Validation / Auth** | `awilix 10`, `zod 3.23`, `argon2 0.41`, `jsonwebtoken 9`, `@fastify/cookie`, `@fastify/rate-limit` (in-memory) | `@fastify/jwt` is installed in `package.json` but unused (`jsonwebtoken` is used directly). |
| **Observability / Docs** | `pino 9`, `prom-client 15`, `@fastify/swagger` + `@fastify/swagger-ui` (`/docs`) | `/metrics` and `/system` have no authentication or IP restriction. |
| **Frontend** | React 18.3, Vite 6.3.5 (`@vitejs/plugin-react-swc`), TypeScript 5.4, Tailwind CSS (`*`), Radix UI, `react-router-dom` (`*`), Recharts 2.15, Lucide icons | 4 unpinned `"*"` dependencies; missing `apps/frontend/tsconfig.json`. |
| **Windows Agent** | **Rust (Edition 2021)**, 18-crate Cargo workspace (`tokio`, `reqwest`/`rustls`, `tokio-tungstenite`, `sled`, `aes-gcm`, `ring`, `p256`, `hkdf`, `sha2`, `sysinfo`, `winreg`, `windows-service`, `tokio-cron-scheduler`, `clap`, `tracing`) | **Not** Python / mitmproxy. Uses `p256` (unused) + `HMAC-SHA256`, **not** Ed25519 or Windows DPAPI. |
| **Testing** | Backend: `Vitest 1.6` (`@vitest/coverage-v8`); Agent: Rust built-in `cargo test` (`#[test]`/`#[tokio::test]`); Frontend: None | CI runs only backend lint, unit, integration, build, and Docker validation. |

---

## 4. Verified Completed Features

> **Verification Scope Note:** Because `node`, `pnpm`, `cargo`, `node_modules`, PostgreSQL, and Redis are unavailable in this audit environment, runtime execution and compilation are **`NOT VERIFIED`**. Features listed below as **`VERIFIED COMPLETE`** are verified by complete static inspection of source code, wiring, and contracts with no blocking defects found.

| Area | Feature | Status | Evidence |
| :--- | :--- | :--- | :--- |
| **Infra** | Docker Compose local infrastructure (PostgreSQL 17, Redis 7, Mailpit, optional PgAdmin/RedisInsight) | `VERIFIED COMPLETE` | `docker-compose.yml`, `infra/docker/postgres/init.sql`, `infra/docker/redis/redis.conf` |
| **Monorepo** | Shared TypeScript types, error codes, ESLint & TSConfig workspace packages | `VERIFIED COMPLETE` | `packages/shared-types/`, `packages/shared-config/`, `packages/tsconfig/`, `packages/eslint-config/` |
| **Backend** | Environment schema validation on startup via Zod (`parseEnv`) | `VERIFIED COMPLETE` | `apps/backend/src/config/index.ts` |
| **Backend** | Liveness & Readiness health probes (`GET /health/live`, `GET /health/ready`, `GET /health/startup`) | `VERIFIED COMPLETE` | `apps/backend/src/modules/health/presentation/routes/index.ts` (checks PG `SELECT 1` and Redis `PING`; returns `503` if unready) |
| **Backend** | Core Identity domain entities & value objects (`UserEntity`, `SessionEntity`, `RefreshTokenEntity`, `NormalizedEmail`, `SecurePassword`) | `VERIFIED COMPLETE` | `apps/backend/src/modules/identity/domain/` |
| **Backend** | Argon2 password hashing & SHA-256 refresh token hashing + HS256 JWT generation/verification (`JwtTokenService`) | `VERIFIED COMPLETE` | `apps/backend/src/modules/identity/infrastructure/services/` |
| **Backend** | Refresh token reuse detection & family revocation logic in `RefreshTokensUseCase` | `VERIFIED COMPLETE` | `apps/backend/src/modules/identity/application/use-cases/RefreshTokens.usecase.ts` (note: token claims & session selection still have bugs — see Section 7) |
| **Backend** | Pure domain `PolicyCompilerService` hierarchical merge (`GLOBAL -> ORG -> GROUP -> USER -> DEVICE` + priority ordering) | `VERIFIED COMPLETE` | `apps/backend/src/modules/policies/domain/services/PolicyCompilerService.ts` (note: needs prototype-pollution guard & integration wiring) |
| **Backend** | Structured request correlation IDs, Pino logging, Helmet headers, Swagger UI registration | `VERIFIED COMPLETE` | `apps/backend/src/app.ts`, `src/bootstrap/plugins.ts`, `src/shared/guards/correlation.middleware.ts` |
| **Agent (Rust)** | Layered TOML + `VEYONIX_*` env configuration with `validator` checks | `VERIFIED COMPLETE` | `apps/agent/crates/config/src/lib.rs` (note: default paths are Linux-style; see Section 7) |
| **Agent (Rust)** | AES-256-GCM encrypted `sled` key-value storage engine (`StorageEngine`) with `Zeroizing` key wrapper | `VERIFIED COMPLETE` | `apps/agent/crates/storage/src/lib.rs`, `crates/crypto/src/aead.rs` (note: master key storage on disk is insecure — see Section 8) |
| **Agent (Rust)** | Real-time host telemetry/heartbeat metric sampling via `sysinfo` (CPU, RAM, disk, running processes) | `VERIFIED COMPLETE` | `apps/agent/crates/telemetry/src/collector.rs`, `crates/heartbeat/src/sender.rs` |
| **Agent (Rust)** | Atomic OS `hosts`-file managed block manipulation (`WebsiteFilterEnforcer` / `hosts.rs`) | `VERIFIED COMPLETE` | `apps/agent/crates/enforcement-website/src/` (note: lacks domain input sanitization and DoH protection — see Section 8) |
| **Agent (Rust)** | Windows `USBSTOR` registry mass-storage blocking (`UsbBlockEnforcer`) | `VERIFIED COMPLETE` | `apps/agent/crates/enforcement-usb/src/registry.rs`, `enforcer.rs` (`NOT VERIFIED` on live Windows) |
| **Agent (Rust)** | Windows background process monitor/killer (`AppBlockEnforcer`) | `VERIFIED COMPLETE` | `apps/agent/crates/enforcement-app/src/monitor.rs`, `enforcer.rs` (`NOT VERIFIED` on live Windows) |
| **Agent (Rust)** | Structured `tracing` logging with rolling file appender | `VERIFIED COMPLETE` | `apps/agent/crates/logging/src/lib.rs` |

---

## 5. Partially Implemented Features

| Component | Feature | Status | What Exists | What Is Missing / Incomplete |
| :--- | :--- | :--- | :--- | :--- |
| **Backend** | Identity & Auth (`modules/identity`) | `PARTIALLY IMPLEMENTED` | Register, login, logout, refresh, password reset, email verify, session revoke use cases & controllers exist. | `register()` fails to cache session in Redis; `login()` hardcodes `role = 'STUDENT'`; no verification/reset email delivery; `GET /users/me/sessions` is a stub returning `[]`; account lockout is a no-op; domain errors return HTTP 500. |
| **Backend** | Multi-Tenancy & Organizations (`modules/organizations`) | `PARTIALLY IMPLEMENTED` | Prisma models (`Tenant`, `Organization`, `OrganizationMembership`), repositories, and 5 use cases (`Create`, `Update`, `InviteUser`, `AssignRole`, `ListMembers`) + `dashboard-stats`. | Zero tenant/org-scope authorization checks on any route; no RBAC permission checks; `dashboard-stats` fabricates `blockedActions` from login/session audit logs; no tenant management API. |
| **Backend** | RBAC (`Role`, `Permission`, `requirePermission`) | `PARTIALLY IMPLEMENTED` | DB tables, `PrismaRoleRepository`, `RedisSessionCache` permission caching, and `createRequirePermission` middleware factory exist. | `createRequirePermission` is **never mounted on any route**; `getPermissionsForUser` leaks permissions across orgs; `seed.ts` omits `policies.*` permissions and maps no permissions to `TENANT_ADMIN`. |
| **Backend** | Device Management (`modules/devices`) | `PARTIALLY IMPLEMENTED` | Prisma models (`Device`, `DeviceAssignment`, `EnrollmentToken`), repositories, V2 use cases, and `AdminDevicesController`/`AgentApiController`. | DI wiring crashes (`PROXY` vs `.classic()`); `AgentApiController` calls non-existent `jwtTokenService.sign()/verify()`; no Ed25519 verification; exposes `deviceSecretHash`; no device status update/revoke/delete endpoints; `routes.ts` shadows legacy `routes/index.ts`. |
| **Backend** | Policy Engine (`modules/policies`) | `PARTIALLY IMPLEMENTED` | Prisma models (`Policy`, `PolicyVersion`, `PolicyAssignment`, `CompiledPolicy`), `PolicyCompilerService`, `CompileEffectivePolicyUseCase`, `GetDevicePolicyUseCase`, `RedisPolicyCache`. | Admin routes are unauthenticated mocks (`policies: []`, `Mock Policy`); Agent route has no device auth & reads wrong `request.deviceId`; repos don't match domain interfaces and crash DI; `PolicyCompilationWorker` & `PolicyNotificationPublisher` are logger-only stubs. |
| **Backend** | Database Schema & Migrations (`prisma/`) | `PARTIALLY IMPLEMENTED` | 19 core tables in `schema.prisma` + `seed.ts`. | No `prisma/migrations/` directory (explicitly gitignored!); `prisma/migration.sql` is stale (missing devices & policies); missing tables for commands, telemetry, reports, notifications, groups, agent updates; missing FKs on `Device.organizationId` & `EnrollmentToken.organizationId`. |
| **Backend** | Audit Logging | `PARTIALLY IMPLEMENTED` | `AuditLog` model and `PrismaAuditLogPublisher` wired into Identity & Organizations use cases. | `IdentityAuditAction` enum lacks device, policy, command, and organization actions (code logs `USER_CREATED` when creating an organization); no audit log query/admin API. |
| **Backend** | BullMQ Event Bus & Queues | `PARTIALLY IMPLEMENTED` | 8 BullMQ queues defined in `src/queues/index.ts` and `BullMQEventBus` registered in container. | Zero workers are started in `server.ts` or any standalone worker entry point (`src/queues/workers/` does not exist). |
| **Frontend** | Authentication & Dashboard (`apps/frontend`) | `PARTIALLY IMPLEMENTED` | `Login.tsx` calls `/api/v1/auth/login` + `/users/me`; `Dashboard.tsx` calls `/organizations/:id/dashboard-stats`; `Devices.tsx` calls list devices + generate enrollment token. | Hardcoded `http://localhost:8080`; `Devices.tsx` not registered in `App.tsx`; `Register.tsx` broken; no AuthContext / route guards / refresh-token cookie flow; logout doesn't clear `localStorage` or call backend; 6 other pages are 100% static mocks. |
| **Agent (Rust)** | Enforcement Engine (`enforcement-*`) | `PARTIALLY IMPLEMENTED` | `EnforcementEngine`, `WebsiteFilterEnforcer`, `AppBlockEnforcer`, `UsbBlockEnforcer`, `FocusModeEnforcer` implemented. | `FocusModeEnforcer` instantiates separate sub-enforcers and clobbers/wipes permanent website/app blocks; hosts-file filtering bypassed by DoH and lacks input validation; rollback on shutdown disables endpoint controls; `NOT VERIFIED` on Windows. |
| **Agent (Rust)** | Policy Sync & Store (`crates/policy`) | `PARTIALLY IMPLEMENTED` | SHA-256 deterministic compiler, JSON schema validator, `If-None-Match` HTTP syncer. | `PolicyStore` is in-memory only (not persisted to `sled`); ring-buffer merges old versions underneath new ones (prevents key deletion); hits `/api/v1/agent/policy` which does not exist on backend; periodic sync never scheduled in orchestrator. |
| **Agent (Rust)** | Telemetry Pipeline (`crates/telemetry`) | `PARTIALLY IMPLEMENTED` | Real `sysinfo` CPU/memory collection and encrypted `sled` persistent queue (`TelemetryQueue`). | `TelemetryFlusher::flush()` pops/deletes events from `sled` and only logs them (never sends HTTP POST); no website/app/security telemetry collection. |
| **Agent (Rust)** | Windows Service (`veyonix-agent/src/service.rs`) | `PARTIALLY IMPLEMENTED` | `windows-service` SCM dispatcher & stop event handler boilerplate exists. | `run_service()` only runs `AgentContext::run()` — it **never initializes `EnforcementEngine`, `StorageEngine`, or `AgentOrchestrator`**! `install` and `uninstall` CLI commands are print stubs. |
| **Agent (Rust)** | WebSocket Client (`crates/websocket`) | `PARTIALLY IMPLEMENTED` | `tokio-tungstenite` client with Bearer header, ±30s timestamp skew replay check, and exponential reconnect. | Drops the WebSocket write half (`let (_write, mut read) = ws_stream.split()`) so agent cannot send ACKs/messages; never refreshes expired JWT on reconnect; backend has no WebSocket endpoint. |

---

## 6. Missing Features

| Category | Missing Feature | Status | Notes |
| :--- | :--- | :--- | :--- |
| **Backend** | Durable Command & Control (C2) System | `NOT IMPLEMENTED` | No `DeviceCommand` table in `schema.prisma`; legacy `POST /commands` route shadowed and backed by throwing `PrismaDevicesRepository`; `startCommandDispatcherWorker` never started; no command ACK/result endpoint. |
| **Backend** | WebSocket Gateway Endpoints & Redis Pub/Sub Subscriber | `NOT IMPLEMENTED` | `registerWebSocketGateway()` is never called and defines **zero** WebSocket routes; no subscriber listens on `veyonix:node:{targetNode}`. |
| **Backend** | Persistent Telemetry Ingestion & Query API | `NOT IMPLEMENTED` | No telemetry/analytics tables in Prisma; `PrismaAnalyticsRepository` is an unbounded RAM array; routes crash on legacy guards. |
| **Backend** | Software / Agent Update Management | `NOT IMPLEMENTED` | Zero routes, models, services, or agent logic for version checks, signed binary distribution, or self-updates. |
| **Backend** | Ed25519 Device Identity & Signature Verification | `NOT IMPLEMENTED` | `Device.publicKey` is always stored as `null`; `shared/utils/crypto.ts` contains unused ECDSA P-256 helpers; agent auth uses shared secret/HMAC instead of Ed25519. |
| **Backend** | Device Groups / Classrooms Management | `NOT IMPLEMENTED` | `PolicyTargetType` includes `GROUP`, but no `Group` / `DeviceGroup` model or API exists. |
| **Backend** | Email Delivery / Notifications / Reports / AI Modules | `NOT IMPLEMENTED` | `notifications` is a 5-line empty stub; `reports` is disabled and throws `'Legacy'`; `ai` is an 11-line interface; no SMTP/Resend mail service implementation exists despite `mailpit` in compose. |
| **Agent (Rust)** | Windows DPAPI Credential / Master Key Protection | `NOT IMPLEMENTED` | Master 32-byte key is stored raw in plaintext at `<data_dir>/storage.key` (`main.rs:170-189`). |
| **Agent (Rust)** | Real Remote Command Execution (`crates/commands`) | `NOT IMPLEMENTED` | All 9 command handlers (`SyncPolicy`, `RestartAgent`, `ShutdownAgent`, `EnableFocusMode`, `DisableFocusMode`, `CollectDiagnostics`, `RefreshCertificate`, `Ping`, `UpdateConfiguration`) are log-only stubs; `LOCK_DEVICE` does not exist. |
| **Agent (Rust)** | Windows Service Install/Uninstall, Watchdog, & Installer Pipeline | `NOT IMPLEMENTED` | `cmd_install`/`cmd_uninstall` print `"not yet implemented"`; no MSI/WiX/NSIS/InnoSetup packaging, code signing, or watchdog/auto-recovery mechanism. |
| **Frontend** | AuthContext, Protected Routes, Token Refresh, & Live CRUD UIs | `NOT IMPLEMENTED` | No React auth provider/route guard; no live UI for Policies CRUD, Device Commands, Telemetry Visualization, Reports, User/Role Admin, or Settings. |
| **CI/CD** | Rust Agent & Frontend CI Pipelines | `NOT IMPLEMENTED` | `.github/workflows/ci.yml` never builds/tests `apps/agent` or `apps/frontend`, and does not run E2E tests. |

---

## 7. Critical Bugs

| ID | Severity | Component & Location | Status | Description & Impact |
| :--- | :--- | :--- | :--- | :--- |
| **BUG-01** | **CRITICAL** | `apps/backend/src/bootstrap/container.ts:167-175, 279-281` | `BROKEN` | **Awilix DI `PROXY` vs Positional Constructor Crashes:** Container uses `InjectionMode.PROXY`, but `AdminDevicesController`, `AgentApiController`, `requireDeviceAuth`, `PrismaPolicyRepository`, `PrismaPolicyAssignmentRepository`, `PrismaCompiledPolicyRepository`, `RedisPolicyCache`, `PolicyCompilationWorker`, `PolicyNotificationPublisher`, `PolicyUpdateProducer`, `AdminPolicyController`, and `AgentPolicyController` all take positional constructor arguments and are registered **without `.classic()`**. Resolving/calling them passes the Awilix cradle object as the first arg and leaves all remaining deps `undefined`, crashing every device and policy endpoint at runtime. |
| **BUG-02** | **CRITICAL** | `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts:59`, `middlewares/requireDeviceAuth.middleware.ts:16` | `BROKEN` | **Non-Existent JWT Methods:** Calls `jwtTokenService.sign()` and `jwtTokenService.verify()`, but `JwtTokenService` (`modules/identity/infrastructure/services/JwtTokenService.ts`) only implements `generateAccessToken()` and `verifyAccessToken()`. Agent auth and heartbeat always throw `TypeError`. |
| **BUG-03** | **CRITICAL** | `apps/agent/crates/network/src/client.rs` & `policy/src/sync.rs` vs `apps/backend/src/modules/devices/` & `policies/` | `BROKEN` | **Total Agent ↔ Backend Protocol Mismatch:**<br>• **Enroll:** Agent sends `{ enroll_token, hostname, os, arch, agent_version }` and expects `{ device_id, device_secret, organization_id }`; Backend expects `{ tokenHash, hostname, os, architecture, agentVersion }` and returns `{ deviceId, deviceSecret }`.<br>• **Auth:** Agent calls `/api/v1/agent/auth/challenge` & `/api/v1/agent/auth/verify` (HMAC); Backend only has `/api/v1/agent/auth` (direct secret).<br>• **Policy:** Agent calls `GET /api/v1/agent/policy`; Backend exposes `GET /api/v1/policies/device/current` (which expects `request.deviceId`, never set by middleware, always returning 401).<br>• **WebSocket:** Agent connects to `/ws`; Backend registers zero WebSocket routes. |
| **BUG-04** | **CRITICAL** | `apps/backend/src/presentation/error-handler.ts:26` vs all V2 `*DomainError.ts` | `BROKEN` | **All Domain Errors Return HTTP 500:** `errorHandler` only maps `error instanceof AppError` (reading `error.statusCode`), Zod errors, and Fastify errors. `IdentityDomainError` (`statusHint`), `OrganizationDomainError` (`httpStatus`), `DeviceDomainError` (`httpStatus`), and `PolicyDomainError` (no status) all extend plain `Error`, so invalid logins, duplicate emails, 404s, and 403s all return HTTP `500 Internal Server Error`. |
| **BUG-05** | **CRITICAL** | `apps/backend/src/modules/identity/presentation/controllers/AuthController.ts:46-58`, `LoginUser.usecase.ts:95,104`, `RegisterUser.usecase.ts:64` | `BROKEN` | **Broken Auth Lifecycle:**<br>• `register()` never calls `sessionCache.setSessionValid()`, so the returned access token immediately fails `authenticate` with 401.<br>• `register()` creates users with `isEmailVerified: false` without creating/sending a verification token, while `login()` blocks unverified users — newly registered users can never log in.<br>• `login()` hardcodes `primaryRole = 'STUDENT'` for every user (even `SUPER_ADMIN`).<br>• `refresh()` hardcodes `role: 'STUDENT'`, `orgId: 'unknown'`, selects arbitrary `sessions[0]`, and caches literal string `'userId'` instead of actual user ID (`AuthController.ts:127`). |
| **BUG-06** | **CRITICAL** | `apps/backend/src/modules/analytics/presentation/routes/index.ts`, `auth.prisma.repository.ts`, `devices.prisma.repository.ts`, `analytics.prisma.repository.ts` | `BROKEN` | **Analytics / Telemetry Completely Non-Functional:** Routes use legacy guards (`authenticate`, `authenticateAgent`) that resolve `authRepository` and `devicesRepository` whose constructors literally `throw new Error('Legacy')`. Even if bypassed, `PrismaAnalyticsRepository` stores telemetry in volatile in-memory JS arrays (`this.visits = []`), leaking RAM and losing all data on restart. |
| **BUG-07** | **CRITICAL** | `apps/backend/src/bootstrap/routes.ts:9` + `apps/backend/src/modules/devices/presentation/routes.ts` vs `routes/index.ts` | `BROKEN` | **Shadowed Command Route:** `devices/presentation/routes.ts` shadows `devices/presentation/routes/index.ts`, making `POST /commands` dead code (and its `IssueCommandHandler` depends on throwing `PrismaDevicesRepository`). |
| **BUG-08** | **CRITICAL** | `apps/agent/crates/veyonix-agent/src/service.rs:64-85` | `BROKEN` | **Windows Service Mode Is an Empty Loop:** Running `veyonix-agent run --service` starts `AgentContext::run()` without creating `EnforcementEngine`, `StorageEngine`, or `AgentOrchestrator`. The Windows service performs zero agent work. |
| **BUG-09** | **HIGH** | `apps/agent/crates/telemetry/src/flusher.rs:19-30` & `queue.rs:22-37` | `BROKEN` | **Telemetry Silent Data Loss:** `TelemetryFlusher::flush()` calls `pop_batch(100)` (permanently deleting events from `sled` before upload) and then discards them with only an `info!` log. |
| **BUG-10** | **HIGH** | `apps/agent/crates/enforcement-focus/src/enforcer.rs:48-49, 97-117` | `BROKEN` | **FocusMode Overwrites/Wipes Permanent Policies:** Instantiates private `WebsiteFilterEnforcer`/`AppBlockEnforcer` copies; entering focus mode overwrites permanent hosts blocks, and exiting focus mode calls `website.rollback()` / `app.rollback()`, wiping all permanent website and app blocks. |
| **BUG-11** | **HIGH** | `apps/agent/crates/policy/src/store.rs:50-92` & `orchestrator.rs:65-90` | `BROKEN` | **In-Memory Policy Store + Stale Key Merging + No Token Refresh:** `PolicyStore` never persists to `sled` (offline cache fallback is always empty), merges up to 3 historical policy versions together (deleted rules persist), and `AgentOrchestrator` never refreshes expired JWTs for HTTP or WebSocket reconnects. |
| **BUG-12** | **HIGH** | `apps/frontend/src/App.tsx`, `pages/Register.tsx:91`, `pages/Login.tsx:18`, `pages/Dashboard.tsx:9,242`, `pages/Devices.tsx:5` | `BROKEN` | **Broken Frontend Routing & Endpoints:** `Devices.tsx` is never registered in `App.tsx` (Dashboard's "View All Devices" navigates to `/devices` → wildcard redirects to Login). `Register.tsx` POSTs to non-existent `http://localhost:3000/api/register` with wrong fields (`username`, `fullName`, `role`). Live pages hardcode `http://localhost:8080` while backend defaults to port `3000`. |
| **BUG-13** | **HIGH** | `.gitignore:23`, `apps/backend/prisma/migration.sql`, `.github/workflows/ci.yml:143` | `BROKEN` | **Broken Migration Pipeline:** `.gitignore` excludes `prisma/migrations/`, so no Prisma migrations exist in Git; CI's `prisma migrate deploy` applies nothing; `prisma/migration.sql` is missing all Device and Policy tables. |
| **BUG-14** | **MEDIUM** | `apps/backend/src/server.ts:35-56`, `modules/health/presentation/routes/index.ts:144`, `apps/backend/.env.example:20`, `apps/backend/Dockerfile:13,72`, `apps/frontend/vite.config.ts:54,57` | `BROKEN` | **Operational / Config Defects:** `setupGracefulShutdown` is defined but never called; `GET /health` always returns `status: 'ok'` (HTTP 200) even if PG and Redis both fail; `.env.example` omits Redis password required by `docker-compose.yml`; Dockerfile installs `pnpm@latest` instead of `pnpm@9` and does not run migrations; frontend `vite.config.ts` outputs to `build/` (Turbo expects `dist/`) and binds port `3000` (collides with backend); `apps/frontend/tsconfig.json` is missing (`pnpm typecheck` breaks). |

---

## 8. Security Vulnerabilities

| ID | Severity | Vulnerability | Location | Details |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **CRITICAL** | **Systemic Cross-Tenant IDOR & Missing RBAC Enforcement** | `organizations/presentation/routes.ts`, `OrganizationsController.ts`, `devices/presentation/routes.ts`, `AdminDevicesController.ts`, `AssignRole.usecase.ts` | None of the Organization or Device admin routes check `request.user.organizationId === params.orgId` or call `requirePermission`. Any authenticated user can list/read any org's devices, audit logs, and members, update any org, invite users to any org, mint enrollment tokens for any org, and assign `SUPER_ADMIN` to themselves in any org. |
| **SEC-02** | **CRITICAL** | **Unauthenticated Policy API** | `apps/backend/src/modules/policies/presentation/routes/index.ts:10-16` | `POST /api/v1/policies`, `GET /api/v1/policies`, `GET /api/v1/policies/:id`, and `GET /api/v1/policies/device/current` have **zero authentication or authorization middleware**. |
| **SEC-03** | **CRITICAL** | **Plaintext Agent Storage Encryption Key on Disk (No DPAPI)** | `apps/agent/crates/veyonix-agent/src/main.rs:170-189` | The 32-byte AES-256-GCM key protecting `sled` (containing `device_secret` and JWTs) is written raw and unencrypted to `<data_dir>/storage.key` without Windows DPAPI (`CryptProtectData`) or restricted ACLs. |
| **SEC-04** | **CRITICAL** | **Arbitrary Organization Join & Privilege Escalation on Registration** | `apps/backend/src/modules/identity/application/use-cases/RegisterUser.usecase.ts:71-96` | Public `POST /api/v1/auth/register` accepts any client-supplied `organizationId` without verifying org membership/invitation, signs it directly into the JWT `orgId`, and falls back to `TENANT_ADMIN` role if no org default role exists. |
| **SEC-05** | **HIGH** | **Leaked `deviceSecretHash` in API Response** | `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts:36-40`, `PrismaDeviceRepository.ts:17-19` | `GET /api/v1/organizations/:orgId/devices` serializes raw Prisma `Device` rows, exposing `deviceSecretHash` to clients. |
| **SEC-06** | **HIGH** | **Account Lockout Completely Disabled (No-Op)** | `apps/backend/src/modules/identity/infrastructure/repositories/PrismaUserRepository.ts:34-35, 129-137` | `incrementFailedLoginAttempts` is a stub returning `{ failedAttempts: 1, lockedUntil: null }` without persisting anything, and `toDomain` hardcodes `failedLoginAttempts: 0, lockedUntil: null`. No rate limit is applied to auth routes either. |
| **SEC-07** | **HIGH** | **Cross-Organization Permission Leakage** | `apps/backend/src/modules/identity/infrastructure/repositories/PrismaRoleRepository.ts:98-123` | `getPermissionsForUser(userId)` aggregates permissions across **all** organizations a user belongs to without scoping by `organizationId`. |
| **SEC-08** | **HIGH** | **Incomplete Device Status Checks & Non-Constant-Time Secret Comparison + Enrollment Race** | `AgentApiController.ts:18,41,55`, `requireDeviceAuth.middleware.ts:26` | `requireDeviceAuth` permits `REVOKED`, `QUARANTINED`, and `PENDING` devices; `AgentApiController.auth` uses `!==` instead of `crypto.timingSafeEqual`; `enroll` increments `token.uses` non-atomically (TOCTOU reuse past `maxUses`). |
| **SEC-09** | **HIGH** | **Hosts-File Injection & Production Env-Var Bypass** | `apps/agent/crates/enforcement-website/src/hosts.rs:18`, `enforcer.rs:43-51` | Domain strings are written directly to OS `hosts` without rejecting whitespace/newlines/control chars; `VEYONIX_TEST_HOSTS_PATH` is honored in release builds (not `#[cfg(test)]`). |
| **SEC-10** | **HIGH** | **Enforcement Rollback on Agent Shutdown** | `apps/agent/crates/veyonix-agent/src/main.rs:143-149` | On clean shutdown/Ctrl-C, the agent calls `engine.rollback_all()`, stripping all hosts blocks and re-enabling USB mass storage. |
| **SEC-11** | **MEDIUM** | **Rate-Limit Bypass & Non-Distributed Store** | `apps/backend/src/bootstrap/plugins.ts:53-67` | `@fastify/rate-limit` runs in-memory (no Redis store) and trusts raw spoofable `X-Forwarded-For` header in `keyGenerator`. |
| **SEC-12** | **MEDIUM** | **Prototype Pollution Vector in Policy Compiler** | `apps/backend/src/modules/policies/domain/services/PolicyCompilerService.ts:47-63` | `deepMerge` recursively merges arbitrary JSON keys without filtering `__proto__`, `constructor`, or `prototype`. |
| **SEC-13** | **MEDIUM** | **Unauthenticated Operational Endpoints & Weak Default Credentials** | `metrics/routes`, `system/routes`, `prisma/seed.ts:107`, `docker-compose.yml` | `/metrics` and `/system` expose internal metrics and runtime metadata without auth; `seed.ts` creates `admin@veyonix.com` with password `admin`; `ResetPasswordUseCase` does not invalidate Redis sessions or refresh tokens; `RedisSessionCache.invalidateAllUserSessions` calls blocking Redis `KEYS session:*`. |
| **SEC-14** | **MEDIUM** | **Frontend Token Storage & Broken Logout** | `apps/frontend/src/pages/Login.tsx:30`, `Sidebar.tsx:32-34` | Access JWT stored in `localStorage` (XSS-accessible); `Sidebar.handleLogout()` navigates to `/` without revoking session on backend or clearing `localStorage`. |

---

## 9. Git and Repository Integrity

| Check | Result |
| :--- | :--- |
| **Git Root** | `/home/vaed/Desktop/Veyonix/Veyonix-` |
| **Active Branch** | `main` (tracking `origin/main` at `https://github.com/Vaedshukla/Veyonix-.git`) |
| **Working Tree (`git status`)** | **Clean** — 0 modified files, 0 staged changes, 0 untracked files (`git diff` & `git diff --cached` empty). |
| **Branches** | Local: `main`. Remote: `origin/main`, `origin/fix/registration-api-integration-4781129911573385746` (already merged via PR #1 — stale remote branch). |
| **Stashes / Tags** | None (`git stash list` and `git tag -l` empty). |
| **Object DB (`git fsck --full`)** | **Healthy** — exit code `0`, 3,772 objects verified, zero corruption or dangling errors. |
| **Tracked Files (`git ls-files`)** | 567 tracked files. |
| **Commit Count** | 22 commits total (`4d24b59` → `fa43479`). |

### Repository Hygiene Issues Identified

1. **310 MB `.git` Bloat:** Commit `c671dc3` accidentally committed the entire Rust `apps/agent/target/debug/` build directory (3,073 files including an 83 MB `.pdb` and 10 MB `.exe`). Commit `73f3486` removed them from `HEAD`, but all binary blobs remain in Git history (`.git` = 310 MB vs ~3.9 MB working tree).
2. **Accidental Go Repository Root Files:** Commit `105acef` ("Add files via upload") overwrote root `README.md` (currently reads *"The Go Programming Language"*), `LICENSE` (Go BSD license), `CONTRIBUTING.md`, `PATENTS`, `SECURITY.md`, `VERSION` (`go1.26.2`), `codereview.cfg`, and `go.env`, alongside a stray 6-line `package-lock.json` and `Alpha.zip`.
3. **Duplicate Legacy Frontend Copies:** Both `Alpha/` (576 KB) and `Alpha.zip` (112 KB) duplicate an older version of `apps/frontend/`.
4. **Prisma Migrations Gitignored:** `.gitignore` line 23 ignores `prisma/migrations/`, preventing reproducible schema migrations from being tracked.
5. **Reconciliation with Old Audit:** The historical audit (`72632dc1`, 38 modified / 18 untracked files, 110 Python files) belonged to an **entirely different/earlier repository or branch** that is not present in this clone's Git history.

---

## 10. Test Results

### Execution Status: **`NOT VERIFIED`**

Tests **could not be executed** during this read-only audit due to environment constraints:
- `node`, `pnpm`, `npm`, `cargo`, and `rustc` are not present in the audit sandbox environment.
- `node_modules/` is not installed in `Veyonix-/` (and installing dependencies would mutate the repository).
- Local PostgreSQL (`localhost:5433` / `5432`) and Redis (`localhost:6379`) services are not running/accessible.
- Windows-specific agent features (Win32 SCM service, `winreg` `USBSTOR`, Windows process killing) cannot be verified on Linux.

### Static Test Suite Inventory & Defect Analysis

| Suite | Location | Test Files | Test Cases | Execution Status | Static Audit Findings |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Backend Unit** | `apps/backend/tests/unit/**` | 8 | **38** | `NOT VERIFIED` | Tests `RegisterUser`, `LoginUser`, `CreateOrganization`, `InviteUser`, `EnrollDevice`, `AuthenticateDevice`, `PolicyCompilerService`, `GetDevicePolicyUseCase` using mocks only. Note: `GetDevicePolicyUseCase.test.ts` calls `.mockResolvedValue` on uncast interface type `ICompiledPolicyRepository` (TS error if typechecked). Tests pass only because they mock out broken Prisma repos and never test controllers/DI/HTTP routes. |
| **Backend Integration** | `apps/backend/tests/integration/**` | 2 | **10** | `NOT VERIFIED` | Tests only `PrismaUserRepository` (5) and `PrismaSessionRepository` (5). `global-setup.ts` runs destructive `prisma db push --force-reset`; `setup.ts` omits truncating device & policy tables; CI runs `prisma migrate deploy` with no migrations directory. |
| **Backend E2E** | `apps/backend/tests/e2e/identity/Auth.e2e.test.ts` | 1 | **9** | **`BROKEN`** (static) | **1)** `vitest.e2e.config.ts` includes `tests/api/**/*.test.ts`, NOT `tests/e2e/**` — `pnpm test:e2e` discovers **0 tests**.<br>**2)** Guaranteed to fail even if run: `register` passes random `organizationId` (FK violation on `audit_logs.organizationId`); `login` fails with `EmailNotVerifiedError`; all domain errors return HTTP 500 instead of 401/403 without `success: false`. |
| **Backend API** | `apps/backend/tests/api/setup.ts` | 0 | **0** | **`BROKEN`** (static) | `setup.ts` imports non-existent `buildApp` from `../../src/app` (actual export is `createApp`). |
| **Frontend** | `apps/frontend/` | 0 | **0** | `NOT IMPLEMENTED` | Zero test files and no test runner configured in `apps/frontend/package.json`. |
| **Rust Agent Unit** | `apps/agent/crates/*/src/**` | 12 | **66** | `NOT VERIFIED` | Covers 6 crates (`crypto/aead` [3], `storage` [3], `policy` [22], `enforcement-website/hosts` [4], `enforcement-usb` [11], `enforcement-focus` [23]). **12 of 18 crates have 0 tests** (`veyonix-agent`, `config`, `core`, `logging`, `network`, `websocket`, `commands`, `telemetry`, `heartbeat`, `scheduler`, `enforcement`, `enforcement-app`). |
| **Total** | Monorepo | **23** | **123** | `NOT VERIFIED` | Historical claim of "67 passing tests" came from the older Python backend and does not apply here. |

### Untested Critical Paths
- Backend HTTP route integration (DI container bootstrap, auth middleware, RBAC permissions, multi-tenant isolation, error handler HTTP status mapping).
- Device enrollment, token exhaustion/concurrency, device authentication, and heartbeat endpoints.
- Policy CRUD, compilation worker, caching, and agent policy sync.
- WebSocket connection auth, command persistence, Redis pub/sub dispatch, and Redis outage fail-closed behavior.
- Agent orchestrator, enrollment/auth flow, telemetry flush durability, Windows service lifecycle, and Windows enforcement modules.
- All frontend pages and auth flows.

---

## 11. Comparison Against Historical Architecture

| Capability | Historical Handoff Architecture | Actual Repository State | Status |
| :--- | :--- | :--- | :--- |
| **Backend Stack** | Python 3.12+, FastAPI, SQLAlchemy 2.0, asyncpg, Alembic, Pydantic V2 | TypeScript 5.4, Node 22+, Fastify 4, Prisma 5, Zod 3, Awilix 10, BullMQ 5 | **Diverged (Rewritten)** |
| **Frontend Stack** | React 18, Vite, TypeScript, Tailwind CSS, Radix UI | React 18, Vite 6, TypeScript, Tailwind CSS (`*`), Radix UI / shadcn | **Aligned (Prototype)** |
| **Windows Agent Stack** | Evolved from Python/mitmproxy → Native Rust Windows Service | 18-crate Rust Cargo workspace (zero Python/mitmproxy) | **Aligned (Incomplete)** |
| **Multi-Tenant Isolation & RBAC** | Strict Org A ≠ Org B isolation, JWT org scoping, RBAC | DB schema supports multi-tenancy & RBAC, but **zero routes enforce org isolation or permissions** | `BROKEN` / `PARTIALLY IMPLEMENTED` |
| **Device Identity (Ed25519)** | Ed25519 device identity & signature validation | Unused P-256 keygen in agent; backend has unused ECDSA P-256 util; runtime uses shared `deviceSecret` / HMAC (and contracts mismatch) | `NOT IMPLEMENTED` |
| **DPAPI Credential Protection** | Windows DPAPI encrypted agent credentials | Raw 32-byte AES key written in plaintext to `storage.key` | `NOT IMPLEMENTED` |
| **SHA-256 Policy Integrity** | Compiled policy with SHA-256 hash & conditional retrieval | Implemented in both backend `CompileEffectivePolicyUseCase` and Rust `policy::compiler`, but backend routes are mocked and URLs mismatch | `PARTIALLY IMPLEMENTED` |
| **Durable Commands (PG + Redis Pub/Sub)** | PG durable source of truth; Redis Pub/Sub delivery; fail-closed; commands `GET_AGENT_STATUS`, `REFRESH_POLICY`, `SYNC_TELEMETRY`, `RESTART_AGENT`, `LOCK_DEVICE` | No PG command table; command route shadowed; WS gateway has no routes; Redis pub/sub subscriber absent; agent commands are 9 stubs without `LOCK_DEVICE` | `NOT IMPLEMENTED` / `BROKEN` |
| **Telemetry Ingestion & Buffering** | Durable local WAL/buffering + DB ingestion + retrieval API | Agent collects CPU/RAM to encrypted `sled`, but flusher deletes & drops batches; backend repo is an in-memory array behind crashing legacy guards | `BROKEN` |
| **Health Probes** | `GET /health/live` (`{"status":"alive"}`) & `GET /health/ready` (DB, Redis, Alembic migrations) | `GET /health/live` returns `{"status":"alive","timestamp":...}`; `GET /health/ready` checks PG & Redis (not migrations); `GET /health` always returns 200 `ok` | `PARTIALLY IMPLEMENTED` |
| **Agent Update Management** | Update-check endpoints & secure agent upgrade pipeline | Completely absent from backend and agent | `NOT IMPLEMENTED` |
| **Windows Installer & Watchdog** | Installer, service registration, automatic recovery/watchdog | Absent (`install`/`uninstall` are print stubs; no MSI/WiX/NSIS; no watchdog) | `NOT IMPLEMENTED` |

### Historical Known Problems Checklist
- **Missing/incomplete policy admin routers:** **STILL EXISTS** (currently unauthenticated mocks).
- **Missing/incomplete update management routers:** **STILL EXISTS** (completely absent).
- **Hardcoded agent responses / missing telemetry retrieval:** **STILL EXISTS** (mocked policies, in-memory telemetry repo behind broken guards).
- **Hardcoded endpoint URLs:** **STILL EXISTS** in frontend (`localhost:8080`, `localhost:3000`, `localhost:3001`) and agent default TOML (`api.veyonix.io`).
- **Hardcoded `DEVICE_ID` / PyInstaller `agent_alpha.spec`:** **OBSOLETE** (Python agent was replaced by Rust agent; `DEVICE_ID` is dynamically obtained on enrollment, though enrollment itself is currently broken due to schema mismatch).
- **Incomplete native agent enforcement & installer pipeline:** **STILL EXISTS** (Windows service skips orchestrator; no installer/watchdog; commands/flusher stubbed).
- **Wildcard frontend dependencies:** **STILL EXISTS** (`clsx`, `react-router-dom`, `tailwind-merge`, `tailwindcss` all `"*"`).
- **38 modified / 18 untracked files:** **RESOLVED / OBSOLETE** (working tree is clean in this repo).

---

## 12. Exact Current Development Phase

Reconciling the Git commit history (`671a2c7` → `fa43479`) against actual code verification:

- **Backend (`apps/backend`):** Structurally completed **Phase 2 (Identity)** and **Phase 3 (Organizations)** domain layers, and partially built **Phase 4 (Devices)** and **Phase 5 (Policy Engine)** domain/infra layers — **but stopped mid-integration before wiring DI, error handling, RBAC, multi-tenant guards, Prisma migrations, WebSocket gateway, durable commands, or persistent telemetry.**
- **Agent (`apps/agent`):** Reached commit milestone **"Phase 7.5" (Orchestrator wiring)** across 18 Rust crates — **but stopped before aligning HTTP/WS API contracts with the backend, wiring Windows Service mode, adding DPAPI, implementing real command handlers/telemetry upload, or building packaging/installer support.**
- **Frontend (`apps/frontend`):** Reached **initial prototype-to-API wiring** (only `Login`, `Dashboard`, and an unrouted `Devices` page connected) — **stopped before finishing AuthContext, fixing `Register`, routing `Devices`, pinning dependencies, or replacing mock pages.**

**Precise Overall Project Stage:**  
**Late Prototype / Pre-Alpha Control Plane & Agent Skeleton (Mid-Phase Integration, ~35–40% to MVP, ~15–20% to Production-Grade Enterprise Platform).**  
No single end-to-end user+device+policy+telemetry+command workflow functions today without fixes.

---

## 13. Prioritized Next Steps

### P0 — Security, Correctness & Unblocking Core Runtime (Must Do First)
1. **Fix Backend DI, Error Handling, & Legacy Dead Code:**
   - Fix all `.classic()` registrations (or refactor controllers/repos to `PROXY` object-injection consistently) in `apps/backend/src/bootstrap/container.ts`.
   - Unify all V2 `*DomainError` classes with `AppError` (or explicitly handle `statusHint`/`httpStatus` in `error-handler.ts`) so 4xx domain errors never return HTTP 500.
   - Delete or finish migrating legacy throwing repositories (`auth.prisma.repository.ts`, `devices.prisma.repository.ts`, `reports.prisma.repository.ts`) and legacy guards.
2. **Close Critical Multi-Tenant & Auth Security Holes:**
   - Enforce `organizationId` scoping and `createRequirePermission` RBAC middleware on every Organization, Device, Policy, and Analytics route.
   - Fix `RegisterUserUseCase` (stop trusting arbitrary client `organizationId` & stop defaulting to `TENANT_ADMIN`), `AuthController.register` (cache session in Redis), `LoginUserUseCase` (resolve real org role instead of hardcoded `'STUDENT'`), and `RefreshTokensUseCase` (preserve real `orgId`/`role`/bound `sessionId` and pass real `userId` to `sessionCache`).
   - Strip `deviceSecretHash` from device API DTOs; implement real account lockout persistence & auth route rate-limiting backed by Redis (fixing `X-Forwarded-For` trust).
   - Protect `/metrics` and `/system`, fix `GET /health` status code on failure, and remove weak hardcoded `admin` seed password in favor of env-driven bootstrap.
3. **Establish Reproducible Prisma Migrations & Missing Core Tables:**
   - Remove `prisma/migrations/` from `.gitignore`, delete stale `prisma/migration.sql`, and create baseline Prisma migrations.
   - Add missing FKs (`Device.organizationId`, `EnrollmentToken.organizationId`) and add durable PostgreSQL tables for `DeviceCommand`, `TelemetryEvent` (website visits, app usage, host metrics), `DeviceGroup`, and `AgentRelease`.

### P1 — End-to-End Agent ↔ Backend Protocol Alignment & Real Enforcement
4. **Align & Secure Device Identity, Enrollment, and Auth:**
   - Standardize one canonical Agent HTTP/JSON API contract (enroll, challenge/verify or Ed25519 signature auth, heartbeat, policy fetch, telemetry ingest, command ack) across `apps/backend` and `apps/agent`.
   - Implement real **Ed25519** device keypair generation in Rust (`veyonix-crypto`), persist `publicKey` on enrollment, verify signatures on backend, and fix `requireDeviceAuth` to reject `REVOKED`/`QUARANTINED`/`PENDING` devices.
   - Implement **Windows DPAPI** (`CryptProtectData`/`CryptUnprotectData`) in Rust to wrap the 32-byte `storage.key` (and restrict file ACLs), eliminating plaintext key storage.
5. **Complete Real Policy Engine, WebSocket Gateway & Durable Commands:**
   - Replace mocked `AdminPolicyController` with real Prisma-backed CRUD + compilation + RBAC; wire `AgentPolicyController` to `requireDeviceAuth` (`request.device.id`) + `If-None-Match` ETag (`304 Not Modified`).
   - Register real Fastify WebSocket endpoint (`/ws`) with device JWT auth, bidirectional frames, Redis Pub/Sub cross-node routing, and PostgreSQL-backed durable `DeviceCommand` lifecycle (fail-closed when PG/Redis unavailable).
   - Wire Rust `service.rs` to run `EnforcementEngine` + `StorageEngine` + `AgentOrchestrator`, implement real command handlers (including `LOCK_DEVICE`, `SYNC_POLICY`, `RESTART_AGENT`, `SYNC_TELEMETRY`, `GET_AGENT_STATUS`), fix `FocusModeEnforcer` state isolation, fix `PolicyStore` persistence & key-removal bug, sanitize hosts-file domain inputs, remove shutdown enforcement rollback, and fix `TelemetryFlusher` to delete from `sled` only after HTTP 2xx ACK.

### P2 — Frontend Stabilization & Live Integration
6. **Stabilize & Wire Management Dashboard:**
   - Pin all wildcard dependencies in `apps/frontend/package.json`, add `apps/frontend/tsconfig.json`, align Vite `outDir` (`dist`) and port (`5173`), and remove duplicate `Alpha/` & `Alpha.zip` (after confirmation).
   - Introduce centralized API client (`import.meta.env.VITE_API_URL`, `credentials: 'include'`), `AuthContext`, protected routes, token refresh, and real logout.
   - Register `/devices` in `App.tsx`, fix `Register.tsx` contract, and replace mock data in `Policies`, `Agents`/`AgentDetail`, `Reports`, and `Settings` with live backend APIs.

### P3 — Testing, CI/CD, Hygiene, & Windows Packaging
7. **Repair Tests, CI/CD, & Repo Hygiene:**
   - Fix `vitest.e2e.config.ts` and `tests/api/setup.ts`; add security regression tests (cross-tenant IDOR, RBAC denial, device revocation, replay protection, Redis fail-closed).
   - Expand `.github/workflows/ci.yml` to run `cargo test`/`clippy` (Linux + Windows cross-check), frontend typecheck/build, and backend E2E tests.
   - Replace erroneous Go root files (`README.md`, `VERSION`, `LICENSE`, `go.env`, etc.) with real Veyonix docs and optionally rewrite/clean the 310 MB `.git` history (coordinated with repo owner).
   - Implement Windows `install`/`uninstall` SCM commands, service recovery/watchdog config, agent update-check/self-update pipeline, and MSI/WiX installer build.

---

## 14. Recommended Implementation Sequence

To safely turn Veyonix into a working, secure, multi-tenant system without big-bang rewrites, execute in **5 sequential, independently verifiable phases** (starting only after your approval):

```text
Phase A (Stabilize Control Plane & Security)
   │  Fix DI crashes, error handler, Auth/JWT/RBAC/Tenant isolation,
   │  Prisma migrations + missing tables, remove legacy throwing repos.
   ▼
Phase B (Canonical Agent ↔ Backend Protocol & Secure Identity)
   │  Unify enroll/auth/heartbeat/policy/telemetry APIs, implement Ed25519
   │  verification + Windows DPAPI key wrapping, fix PolicyStore & TelemetryFlusher.
   ▼
Phase C (Real-Time C2, WebSocket Gateway & Enforcement Hardening)
   │  Implement WS /ws gateway + Redis Pub/Sub + PG durable commands,
   │  wire Rust Windows Service mode + real command handlers + FocusMode isolation.
   ▼
Phase D (Frontend Dashboard Unification & Live Wiring)
   │  Pin deps, add AuthContext/routing, wire Devices/Policies/Telemetry/Commands UI,
   │  clean up Alpha/ & Go root artifacts.
   ▼
Phase E (Production Hardening, Packaging & Verification)
      Agent auto-update & Windows MSI/service installer + watchdog,
      rate-limiting via Redis, comprehensive E2E & security regression suites in CI.
```

### Proposed Immediate Next Phase (Awaiting Approval): **Phase A — Control Plane Stabilization & Security Hardening**
- **Scope:** Strictly scoped to `apps/backend` + root `.gitignore` / Prisma migrations.
- **Concrete Deliverables:**
  1. Unblock Prisma migrations (un-ignore `prisma/migrations/`, create clean initial migration, add FKs and `DeviceCommand` + `Telemetry` tables).
  2. Fix all Awilix DI `.classic()` mismatches and map all V2 domain errors to proper HTTP 4xx status codes in `error-handler.ts`.
  3. Fix `RegisterUser`, `LoginUser`, `RefreshTokens`, `AuthController`, and `PrismaUserRepository` (real role/org resolution, Redis session caching on register, real lockout persistence, email verification flow).
  4. Enforce strict multi-tenant `orgId` ownership + RBAC `requirePermission` guards across all Organization, Device, Policy, and Analytics routes; strip `deviceSecretHash` from responses.
  5. Replace mocked `AdminPolicyController` and in-memory `PrismaAnalyticsRepository` with real Prisma persistence; remove throwing legacy repos.
  6. Fix `vitest.e2e.config.ts` & `tests/api/setup.ts` and add tenant-isolation + RBAC regression tests.
- **Exit Criteria:** Backend builds cleanly (`tsc --noEmit`), Prisma migrations apply from scratch, and all unit, integration, and E2E security tests pass with zero mocked controllers or HTTP 500 domain errors.
