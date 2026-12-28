# ================================================================
# Veyonix Backend — Dockerfile
# Multi-stage build: deps → builder → prod-deps → production
# Node.js 22 LTS Alpine (zero devDependencies, zero source maps)
# ================================================================

# ── Stage 1: Base ─────────────────────────────────────────────
FROM node:22-alpine AS base
RUN apk add --no-cache libc6-compat openssl
WORKDIR /app

# Install pnpm (pinned to workspace packageManager version)
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate

# ── Stage 2: Full Dependencies (build + typecheck) ────────────
FROM base AS deps
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY scripts/prepare-husky.cjs ./scripts/prepare-husky.cjs
COPY apps/backend/package.json ./apps/backend/
COPY apps/frontend/package.json ./apps/frontend/
COPY packages/shared-types/package.json ./packages/shared-types/
COPY packages/shared-config/package.json ./packages/shared-config/
COPY packages/tsconfig/package.json ./packages/tsconfig/
COPY packages/eslint-config/package.json ./packages/eslint-config/

RUN pnpm install --frozen-lockfile --filter=@veyonix/backend...

# ── Stage 3: Builder ──────────────────────────────────────────
FROM base AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/apps/backend/node_modules ./apps/backend/node_modules
COPY --from=deps /app/packages/shared-types/node_modules ./packages/shared-types/node_modules
COPY --from=deps /app/packages/shared-config/node_modules ./packages/shared-config/node_modules
COPY . .

# Build-time placeholder DATABASE_URL satisfies prisma.config.ts without embedding real secrets
ARG PRISMA_BUILD_DATABASE_URL="postgresql://build:build@127.0.0.1:5432/build"

# Generate Prisma 7 ESM client
RUN DATABASE_URL="${PRISMA_BUILD_DATABASE_URL}" pnpm --filter=@veyonix/backend exec prisma generate

# Build shared workspace packages first
RUN pnpm --filter=@veyonix/shared-types build
RUN pnpm --filter=@veyonix/shared-config build

# Build backend and strip source maps / type declarations from runtime artifacts
RUN DATABASE_URL="${PRISMA_BUILD_DATABASE_URL}" pnpm --filter=@veyonix/backend build && \
    find /app/apps/backend/dist -type f \( -name "*.map" -o -name "*.d.ts" \) -delete && \
    find /app/packages/shared-types/dist /app/packages/shared-config/dist -type f -name "*.map" -delete

# ── Stage 4: Production-Only Dependencies ─────────────────────
FROM base AS prod-deps
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY scripts/prepare-husky.cjs ./scripts/prepare-husky.cjs
COPY apps/backend/package.json ./apps/backend/
COPY apps/frontend/package.json ./apps/frontend/
COPY packages/shared-types/package.json ./packages/shared-types/
COPY packages/shared-config/package.json ./packages/shared-config/
COPY packages/tsconfig/package.json ./packages/tsconfig/
COPY packages/eslint-config/package.json ./packages/eslint-config/

# Install production dependencies only (skip Husky dev hook without disabling package install scripts),
# exclude dev-only workspace packages via --filter-prod, and prune @prisma/client's optional dev peers
# (typescript & prisma CLI tooling) that pnpm unpacks from the dev-resolved lockfile snapshot.
RUN VEYONIX_SKIP_HUSKY_INSTALL=1 pnpm install --prod --frozen-lockfile --filter-prod=@veyonix/backend... && \
    rm -rf /app/node_modules/.pnpm/typescript@* \
           /app/node_modules/.pnpm/prisma@* \
           /app/node_modules/.pnpm/@prisma+dev@* \
           /app/node_modules/.pnpm/@prisma+studio-core@* \
           /app/node_modules/.pnpm/@prisma+engines@* \
           /app/node_modules/.pnpm/@electric-sql+pglite@* \
           /app/node_modules/.pnpm/node_modules/typescript \
           /app/node_modules/.pnpm/node_modules/prisma \
           /app/node_modules/.pnpm/node_modules/@prisma/dev \
           /app/node_modules/.pnpm/node_modules/@prisma/studio-core \
           /app/node_modules/.pnpm/node_modules/@prisma/engines \
           /app/node_modules/.pnpm/@prisma+client@*/node_modules/typescript \
           /app/node_modules/.pnpm/@prisma+client@*/node_modules/prisma

# ── Stage 4b: Dedicated One-Shot Migration Runner (owner role ONLY) ──
# Keeps prisma CLI out of the `production` runtime image while giving
# `docker compose --profile migrate` a real non-root migration target.
FROM base AS migrator
RUN addgroup --system --gid 1001 veyonix && \
    adduser --system --uid 1001 --ingroup veyonix veyonix
WORKDIR /app
COPY --from=deps --chown=veyonix:veyonix /app/package.json /app/pnpm-workspace.yaml /app/pnpm-lock.yaml ./
COPY --from=deps --chown=veyonix:veyonix /app/node_modules ./node_modules
COPY --from=deps --chown=veyonix:veyonix /app/apps/backend/node_modules ./apps/backend/node_modules
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/package.json ./apps/backend/package.json
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma ./apps/backend/prisma
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma.config.ts ./apps/backend/prisma.config.ts
USER veyonix
ENV PROCESS_ROLE=migration
CMD ["pnpm", "--filter=@veyonix/backend", "exec", "prisma", "migrate", "deploy"]

# ── Stage 5: Production Runtime ───────────────────────────────
FROM node:22-alpine AS production
RUN apk add --no-cache libc6-compat openssl dumb-init

# Create non-root user for security
RUN addgroup --system --gid 1001 veyonix && \
    adduser --system --uid 1001 --ingroup veyonix veyonix

WORKDIR /app
ENV NODE_ENV=production

# Copy production-only node_modules preserving pnpm symlink geometry.
# Note: @veyonix/shared-types and @veyonix/shared-config have zero production dependencies,
# so neither has a node_modules directory in prod-deps.
COPY --from=prod-deps --chown=veyonix:veyonix /app/node_modules ./node_modules
COPY --from=prod-deps --chown=veyonix:veyonix /app/apps/backend/node_modules ./apps/backend/node_modules

# Copy compiled runtime artifacts & Prisma migrations
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-types/package.json ./packages/shared-types/package.json
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-types/dist ./packages/shared-types/dist
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-config/package.json ./packages/shared-config/package.json
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-config/dist ./packages/shared-config/dist
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/dist ./apps/backend/dist
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma ./apps/backend/prisma
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma.config.ts ./apps/backend/prisma.config.ts
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/package.json ./apps/backend/package.json

WORKDIR /app/apps/backend
USER veyonix

EXPOSE 3000 3001

# Default API healthcheck (worker overrides via compose/orchestrator on WORKER_HEALTH_PORT/health/ready)
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD node --input-type=module -e "fetch('http://127.0.0.1:' + (process.env.APP_PORT || 3000) + '/health/live').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

# Use dumb-init to forward signals cleanly to Node PID
ENTRYPOINT ["dumb-init", "--"]

# Verify Prisma 7 ESM client availability then replace shell with Node so SIGTERM reaches Node directly
CMD ["sh", "-c", "node --input-type=module -e \"import('./dist/generated/prisma/client.js')\" && exec node dist/server.js"]
