import type { FastifyInstance, FastifyRequest } from 'fastify';
import { PrismaClient } from '@/generated/prisma/client';
import Redis from 'ioredis';
import { env } from '@config/index';
import type { PolicySigningService } from '@modules/policies/infrastructure/crypto/PolicySigningService';
import type { TrustBundleSigningService } from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';
import type {
  SigningProviderHealth,
  SigningProviderKind,
  SigningProviderStatus,
} from '@modules/policies/infrastructure/crypto/SigningProvider';
import type {
  RevocationSyncStatus,
  SigningRevocationCoordinator,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';

const SIGNING_HEALTH_PROBE_TIMEOUT_MS = 2000;
const REDIS_HEALTH_PING_TIMEOUT_MS = 1500;

async function pingRedisBounded(redis: Redis): Promise<number> {
  // Fast-fail when real ioredis client is disconnected so probes never stall waiting on offline queue
  if (typeof redis.status === 'string' && redis.status !== 'ready') {
    throw new Error(`Redis client not ready (status=${redis.status})`);
  }
  const t0 = Date.now();
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    await Promise.race([
      redis.ping(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error('Redis health ping timed out'));
        }, REDIS_HEALTH_PING_TIMEOUT_MS);
        timer.unref();
      }),
    ]);
    return Date.now() - t0;
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

interface RedactedRevocationSyncSummary {
  status: RevocationSyncStatus;
  mandatory: boolean;
  subscriberReady: boolean;
  unresolvedFailureCount: number;
  stalenessSeconds: number;
  maxStalenessMs: number;
}

interface RedactedSigningProbeSummary {
  providerKind: SigningProviderKind;
  hardwareBacked: boolean;
  status: SigningProviderStatus;
  available: boolean;
  keyId: string | null;
  keyFingerprint: string | null;
  mandatory: boolean;
  latencyMs: number;
}

function redactSigningHealth(
  health: SigningProviderHealth,
  mandatory: boolean,
  latencyMs: number,
): RedactedSigningProbeSummary {
  return {
    providerKind: health.providerKind,
    hardwareBacked: health.hardwareBacked,
    status: health.status,
    available: health.available,
    keyId: health.keyId,
    keyFingerprint: health.keyFingerprint,
    mandatory,
    latencyMs,
  };
}

function resolveOptional<T>(request: FastifyRequest, key: string): T | null {
  try {
    if (
      request.container &&
      typeof request.container.hasRegistration === 'function' &&
      !request.container.hasRegistration(key)
    ) {
      return null;
    }
    return request.container.resolve<T>(key);
  } catch {
    return null;
  }
}

async function probeSigningProviders(request: FastifyRequest): Promise<{
  policySigning: {
    check: 'ok' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedSigningProbeSummary;
  } | null;
  trustAnchor: {
    check: 'ok' | 'offline-only' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedSigningProbeSummary;
  } | null;
  revocationSync: {
    check: 'ok' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedRevocationSyncSummary;
  } | null;
}> {
  const policySvc = resolveOptional<PolicySigningService>(request, 'policySigningService');
  const trustSvc = resolveOptional<TrustBundleSigningService>(request, 'trustBundleSigningService');
  const revCoordinator = resolveOptional<SigningRevocationCoordinator>(
    request,
    'signingRevocationCoordinator',
  );

  let policySigning: {
    check: 'ok' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedSigningProbeSummary;
  } | null = null;

  if (policySvc) {
    const mandatory = policySvc.isReadinessMandatory();
    const t0 = Date.now();
    try {
      const health = await policySvc.getProviderHealth({
        timeoutMs: SIGNING_HEALTH_PROBE_TIMEOUT_MS,
      });
      const latencyMs = Date.now() - t0;
      const summary = redactSigningHealth(health, mandatory, latencyMs);
      if (health.status === 'HEALTHY') {
        policySigning = { check: 'ok', ready: true, started: true, summary };
      } else if (!mandatory) {
        policySigning = { check: 'unconfigured', ready: true, started: true, summary };
      } else {
        policySigning = {
          check: 'error',
          ready: false,
          started: health.status !== 'UNINITIALIZED',
          summary,
        };
      }
    } catch {
      const latencyMs = Date.now() - t0;
      policySigning = {
        check: mandatory ? 'error' : 'unconfigured',
        ready: !mandatory,
        started: !mandatory,
        summary: {
          providerKind: policySvc.getProviderKind(),
          hardwareBacked: false,
          status: 'UNAVAILABLE',
          available: false,
          keyId: null,
          keyFingerprint: null,
          mandatory,
          latencyMs,
        },
      };
    }
  }

  let trustAnchor: {
    check: 'ok' | 'offline-only' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedSigningProbeSummary;
  } | null = null;

  if (trustSvc) {
    const mandatory = trustSvc.isReadinessMandatory();
    const t0 = Date.now();
    try {
      const health = await trustSvc.getProviderHealth({
        timeoutMs: SIGNING_HEALTH_PROBE_TIMEOUT_MS,
      });
      const latencyMs = Date.now() - t0;
      const summary = redactSigningHealth(health, mandatory, latencyMs);
      if (health.status === 'HEALTHY') {
        trustAnchor = { check: 'ok', ready: true, started: true, summary };
      } else if (health.status === 'OFFLINE_ONLY') {
        trustAnchor = { check: 'offline-only', ready: true, started: true, summary };
      } else if (!mandatory) {
        trustAnchor = { check: 'unconfigured', ready: true, started: true, summary };
      } else {
        trustAnchor = {
          check: 'error',
          ready: false,
          started: health.status !== 'UNINITIALIZED',
          summary,
        };
      }
    } catch {
      const latencyMs = Date.now() - t0;
      trustAnchor = {
        check: mandatory ? 'error' : 'unconfigured',
        ready: !mandatory,
        started: !mandatory,
        summary: {
          providerKind: trustSvc.getProviderKind(),
          hardwareBacked: false,
          status: 'UNAVAILABLE',
          available: false,
          keyId: null,
          keyFingerprint: null,
          mandatory,
          latencyMs,
        },
      };
    }
  }

  let revocationSync: {
    check: 'ok' | 'unconfigured' | 'error';
    ready: boolean;
    started: boolean;
    summary: RedactedRevocationSyncSummary;
  } | null = null;

  if (revCoordinator) {
    const snap = revCoordinator.getHealthSnapshot();
    const summary: RedactedRevocationSyncSummary = {
      status: snap.status,
      mandatory: snap.mandatory,
      subscriberReady: snap.subscriberReady,
      unresolvedFailureCount: snap.unresolvedFailureCount,
      stalenessSeconds: snap.stalenessSeconds,
      maxStalenessMs: snap.maxStalenessMs,
    };
    if (snap.status === 'HEALTHY') {
      revocationSync = { check: 'ok', ready: true, started: true, summary };
    } else if (snap.status === 'DISABLED' || !snap.mandatory) {
      revocationSync = { check: 'unconfigured', ready: true, started: true, summary };
    } else {
      revocationSync = {
        check: 'error',
        ready: false,
        started: snap.status !== 'INITIALIZING',
        summary,
      };
    }
  }

  return { policySigning, trustAnchor, revocationSync };
}

/**
 * Health Check Routes
 *
 * GET /health         — Overall health summary (DB, Redis, signing providers)
 * GET /health/ready   — Kubernetes readiness probe (fails closed when mandatory signing provider is unhealthy)
 * GET /health/startup — Kubernetes startup probe (DB + mandatory signing provider initialization)
 * GET /health/live    — Kubernetes liveness probe (dependency-free process liveness)
 */
export async function healthRoutes(app: FastifyInstance): Promise<void> {
  // Liveness — is the process alive? (Exempt from Redis rate limiter and dependency checks so external outages never cause K8s CrashLoopBackOff — T0K-BE-013 / T0M.31)
  app.get(
    '/live',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Liveness probe',
        description: 'Returns 200 if the process is alive. Used by Kubernetes.',
        response: {
          200: {
            type: 'object',
            properties: {
              status: { type: 'string' },
              timestamp: { type: 'string' },
            },
          },
        },
      },
    },
    async (_request, reply) => {
      await reply.send({ status: 'alive', timestamp: new Date().toISOString() });
    },
  );

  // Readiness — are all required dependencies ready? (Exempt from Redis rate limiter)
  app.get(
    '/ready',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Readiness probe',
        description:
          'Checks DB, Redis, WebSocket subscriber, and configured signing provider readiness. Used by Kubernetes.',
      },
    },
    async (request, reply) => {
      const checks: Record<string, 'ok' | 'error' | 'offline-only' | 'unconfigured'> = {};
      let isReady = true;

      // Check PostgreSQL
      try {
        const prisma = request.container.resolve<PrismaClient>('prisma');
        await prisma.$queryRaw`SELECT 1`;
        checks['postgresql'] = 'ok';
      } catch {
        checks['postgresql'] = 'error';
        isReady = false;
      }

      // Check Redis (fast-fail when disconnected, bounded ping when ready)
      try {
        const redis = request.container.resolve<Redis>('redis');
        await pingRedisBounded(redis);
        checks['redis'] = 'ok';
      } catch {
        checks['redis'] = 'error';
        isReady = false;
      }

      // Check WebSocket Redis Pub/Sub subscriber when registered (T0K-REDIS-007)
      if (typeof app.isWsSubscriberReady === 'function') {
        const subOk = app.isWsSubscriberReady();
        checks['wsSubscriber'] = subOk ? 'ok' : 'error';
        if (!subOk) {
          isReady = false;
        }
      }

      // Check BullMQ fail-fast producer Redis client readiness when registered (T0M.32.3)
      if (typeof app.isQueueProducerReady === 'function') {
        const prodOk = app.isQueueProducerReady();
        checks['queueProducer'] = prodOk ? 'ok' : 'error';
        if (!prodOk) {
          isReady = false;
        }
      }

      // Check configured/mandatory Ed25519 signing providers & multi-replica revocation sync (T0M.31 / T0M.32 — redacted metadata only)
      const signingProbes = await probeSigningProviders(request);
      const signing: Record<string, RedactedSigningProbeSummary | RedactedRevocationSyncSummary> =
        {};
      if (signingProbes.policySigning) {
        checks['policySigning'] = signingProbes.policySigning.check;
        signing['policySigning'] = signingProbes.policySigning.summary;
        if (!signingProbes.policySigning.ready) {
          isReady = false;
        }
      }
      if (signingProbes.trustAnchor) {
        checks['trustAnchor'] = signingProbes.trustAnchor.check;
        signing['trustAnchor'] = signingProbes.trustAnchor.summary;
        if (!signingProbes.trustAnchor.ready) {
          isReady = false;
        }
      }
      if (signingProbes.revocationSync) {
        checks['signingRevocationSync'] = signingProbes.revocationSync.check;
        signing['revocationSync'] = signingProbes.revocationSync.summary;
        if (!signingProbes.revocationSync.ready) {
          isReady = false;
        }
      }

      const statusCode = isReady ? 200 : 503;
      await reply.status(statusCode).send({
        status: isReady ? 'ready' : 'not-ready',
        checks,
        ...(Object.keys(signing).length > 0 ? { signing } : {}),
        timestamp: new Date().toISOString(),
      });
    },
  );

  // Startup — is the app fully initialized (including mandatory signing providers)?
  app.get(
    '/startup',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Startup probe',
        description:
          'Verifies DB connection and mandatory signing provider initialization on startup.',
        response: {
          200: {
            type: 'object',
            properties: {
              status: { type: 'string' },
              timestamp: { type: 'string' },
            },
          },
          503: {
            type: 'object',
            properties: {
              status: { type: 'string' },
              timestamp: { type: 'string' },
            },
          },
        },
      },
    },
    async (request, reply) => {
      try {
        const prisma = request.container.resolve<PrismaClient>('prisma');
        await prisma.$queryRaw`SELECT 1`;

        const signingProbes = await probeSigningProviders(request);
        if (
          (signingProbes.policySigning && !signingProbes.policySigning.started) ||
          (signingProbes.trustAnchor && !signingProbes.trustAnchor.started) ||
          (signingProbes.revocationSync && !signingProbes.revocationSync.started)
        ) {
          await reply.status(503).send({ status: 'starting', timestamp: new Date().toISOString() });
          return;
        }

        await reply.send({ status: 'started', timestamp: new Date().toISOString() });
      } catch {
        await reply.status(503).send({ status: 'starting', timestamp: new Date().toISOString() });
      }
    },
  );

  // Overall health summary (exempt from Redis rate limiter so degraded diagnostics still return during Redis outage — T0M.32.2)
  app.get(
    '/',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Health check',
        description: 'Returns overall system health with redacted dependency status.',
      },
    },
    async (request, reply) => {
      const start = Date.now();
      const dependencies: Record<
        string,
        {
          status: string;
          latencyMs?: number;
          providerKind?: SigningProviderKind;
          hardwareBacked?: boolean;
          providerStatus?: SigningProviderStatus | RevocationSyncStatus;
          keyId?: string | null;
          stalenessSeconds?: number;
          unresolvedFailureCount?: number;
        }
      > = {};

      let isHealthy = true;

      // PostgreSQL latency
      try {
        const prisma = request.container.resolve<PrismaClient>('prisma');
        const t0 = Date.now();
        await prisma.$queryRaw`SELECT 1`;
        dependencies['postgresql'] = { status: 'ok', latencyMs: Date.now() - t0 };
      } catch {
        dependencies['postgresql'] = { status: 'error' };
        isHealthy = false;
      }

      // Redis latency (bounded, fast-fail when disconnected)
      try {
        const redis = request.container.resolve<Redis>('redis');
        const latencyMs = await pingRedisBounded(redis);
        dependencies['redis'] = { status: 'ok', latencyMs };
      } catch {
        dependencies['redis'] = { status: 'error' };
        isHealthy = false;
      }

      // WebSocket Redis Pub/Sub subscriber status (T0K-REDIS-007 / T0M.32.2)
      if (typeof app.isWsSubscriberReady === 'function') {
        const subOk = app.isWsSubscriberReady();
        dependencies['wsSubscriber'] = { status: subOk ? 'ok' : 'error' };
        if (!subOk) {
          isHealthy = false;
        }
      }

      // BullMQ fail-fast producer Redis connection status (T0M.32.3)
      if (typeof app.isQueueProducerReady === 'function') {
        const prodOk = app.isQueueProducerReady();
        dependencies['queueProducer'] = { status: prodOk ? 'ok' : 'error' };
        if (!prodOk) {
          isHealthy = false;
        }
      }

      // Redacted signing provider status (T0M.31)
      const signingProbes = await probeSigningProviders(request);
      if (signingProbes.policySigning) {
        dependencies['policySigning'] = {
          status: signingProbes.policySigning.check,
          latencyMs: signingProbes.policySigning.summary.latencyMs,
          providerKind: signingProbes.policySigning.summary.providerKind,
          hardwareBacked: signingProbes.policySigning.summary.hardwareBacked,
          providerStatus: signingProbes.policySigning.summary.status,
          keyId: signingProbes.policySigning.summary.keyId,
        };
        if (!signingProbes.policySigning.ready) {
          isHealthy = false;
        }
      }
      if (signingProbes.trustAnchor) {
        dependencies['trustAnchor'] = {
          status: signingProbes.trustAnchor.check,
          latencyMs: signingProbes.trustAnchor.summary.latencyMs,
          providerKind: signingProbes.trustAnchor.summary.providerKind,
          hardwareBacked: signingProbes.trustAnchor.summary.hardwareBacked,
          providerStatus: signingProbes.trustAnchor.summary.status,
          keyId: signingProbes.trustAnchor.summary.keyId,
        };
        if (!signingProbes.trustAnchor.ready) {
          isHealthy = false;
        }
      }
      if (signingProbes.revocationSync) {
        dependencies['signingRevocationSync'] = {
          status: signingProbes.revocationSync.check,
          providerStatus: signingProbes.revocationSync.summary.status,
          stalenessSeconds: signingProbes.revocationSync.summary.stalenessSeconds,
          unresolvedFailureCount: signingProbes.revocationSync.summary.unresolvedFailureCount,
        };
        if (!signingProbes.revocationSync.ready) {
          isHealthy = false;
        }
      }

      await reply.status(isHealthy ? 200 : 503).send({
        status: isHealthy ? 'ok' : 'degraded',
        version: env.APP_VERSION,
        uptime: process.uptime(),
        responseTimeMs: Date.now() - start,
        dependencies,
        timestamp: new Date().toISOString(),
      });
    },
  );
}
