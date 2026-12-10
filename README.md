# Veyonix

**Veyonix** is a unified, multi-tenant endpoint management and digital intelligence platform serving both **Education** and **Enterprise** organizations.

## Architecture Overview

Veyonix is organized as a `pnpm` + `Turborepo` monorepo combining a TypeScript control plane and a native Rust Windows endpoint agent:

- **Control Plane (`apps/backend`)**: Node.js LTS + TypeScript + Fastify modular monolith backed by Prisma, PostgreSQL 17, Redis 7, and BullMQ (separate API and background worker runtimes).
- **Management Dashboard (`apps/frontend`)**: React 18 + TypeScript + Vite + Tailwind CSS + Radix UI.
- **Windows Endpoint Agent (`apps/agent`)**: Native multi-crate Rust Windows service (`tokio`, local encrypted storage, policy enforcement, telemetry buffering, and authenticated WebSocket connectivity).
- **Shared Packages (`packages/*`)**: `@veyonix/shared-types`, `@veyonix/shared-config`, `@veyonix/tsconfig`, and `@veyonix/eslint-config`.

## Local Development Quickstart

### Prerequisites

- Node.js `>=22.0.0`
- `pnpm@9`
- Docker & Docker Compose (PostgreSQL 17 + Redis 7)
- Rust toolchain (`cargo` / `rustc`) for `apps/agent`

### 1. Start Local Infrastructure

```bash
docker compose up -d postgres redis
```

### 2. Configure Environment

```bash
cp apps/backend/.env.example apps/backend/.env
# Generate strong secrets for JWT_ACCESS_SECRET, JWT_REFRESH_SECRET, JWT_AGENT_SECRET
```

### 3. Install Dependencies & Apply Migrations

```bash
pnpm install --frozen-lockfile
pnpm db:generate
pnpm --filter=@veyonix/backend prisma:deploy
```

### 4. Run Services & Tests

```bash
# Development
pnpm backend:dev
pnpm frontend:dev

# Quality checks & tests
pnpm typecheck
pnpm lint
pnpm --filter=@veyonix/backend test
cd apps/agent && cargo test --workspace
```

> **Note:** Integration and E2E tests must always target a dedicated disposable test database (whose name ends with `_test`, such as `veyonix_test`) via `TEST_DATABASE_URL`. Never point destructive test runners at a development or production database.
