# ================================================================
# Veyonix Backend — Dockerfile
# Multi-stage build: builder → production
# Node.js 22 LTS Alpine
# ================================================================

# ── Stage 1: Base ─────────────────────────────────────────────
FROM node:22-alpine AS base
RUN apk add --no-cache libc6-compat openssl
WORKDIR /app

# Install pnpm (pinned to workspace packageManager version)
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate

# ── Stage 2: Dependencies ─────────────────────────────────────
FROM base AS deps
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY apps/backend/package.json ./apps/backend/
COPY packages/shared-types/package.json ./packages/shared-types/
COPY packages/shared-config/package.json ./packages/shared-config/
COPY packages/tsconfig/package.json ./packages/tsconfig/

RUN pnpm install --frozen-lockfile --filter=@veyonix/backend...

# ── Stage 3: Builder ──────────────────────────────────────────
FROM base AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/apps/backend/node_modules ./apps/backend/node_modules
COPY . .

# Generate Prisma client
RUN pnpm --filter=@veyonix/backend prisma generate

# Build shared packages first
RUN pnpm --filter=@veyonix/shared-types build
RUN pnpm --filter=@veyonix/shared-config build

# Build backend
RUN pnpm --filter=@veyonix/backend build

# ── Stage 4: Production ───────────────────────────────────────
FROM node:22-alpine AS production
RUN apk add --no-cache libc6-compat openssl dumb-init

# Create non-root user for security
RUN addgroup --system --gid 1001 veyonix && \
    adduser --system --uid 1001 --ingroup veyonix veyonix

WORKDIR /app

# Copy workspace runtime artifacts preserving pnpm symlink geometry
COPY --from=builder --chown=veyonix:veyonix /app/node_modules ./node_modules
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-types/package.json ./packages/shared-types/package.json
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-types/dist ./packages/shared-types/dist
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-config/package.json ./packages/shared-config/package.json
COPY --from=builder --chown=veyonix:veyonix /app/packages/shared-config/dist ./packages/shared-config/dist
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/dist ./apps/backend/dist
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma ./apps/backend/prisma
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/prisma.config.ts ./apps/backend/prisma.config.ts
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/package.json ./apps/backend/package.json
COPY --from=builder --chown=veyonix:veyonix /app/apps/backend/node_modules ./apps/backend/node_modules

WORKDIR /app/apps/backend
USER veyonix

EXPOSE 3000

# Health check (honors configured APP_PORT)
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD node --input-type=module -e "fetch('http://127.0.0.1:' + (process.env.APP_PORT || 3000) + '/health/live').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

# Use dumb-init to handle signals properly
ENTRYPOINT ["dumb-init", "--"]

# Verify Prisma 7 ESM client availability then replace shell with Node so SIGTERM reaches Node directly via dumb-init
CMD ["sh", "-c", "node --input-type=module -e \"import('./dist/generated/prisma/client.js')\" && exec node dist/server.js"]
