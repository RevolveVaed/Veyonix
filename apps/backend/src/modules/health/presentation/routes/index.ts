import type { FastifyInstance } from 'fastify';
import { PrismaClient } from '@/generated/prisma/client';
import Redis from 'ioredis';
import { env } from '@config/index';

/**
 * Health Check Routes
 *
 * GET /health         — Overall health summary
 * GET /health/ready   — Kubernetes readiness probe
 * GET /health/live    — Kubernetes liveness probe
 */
export async function healthRoutes(app: FastifyInstance): Promise<void> {
  // Liveness — is the process alive? (Exempt from Redis rate limiter so Redis outage never causes K8s CrashLoopBackOff — T0K-BE-013)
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

  // Readiness — are all dependencies ready? (Exempt from Redis rate limiter so probe always returns accurate dependency status)
  app.get(
    '/ready',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Readiness probe',
        description: 'Checks DB and Redis connectivity. Used by Kubernetes.',
      },
    },
    async (request, reply) => {
      const checks: Record<string, 'ok' | 'error'> = {};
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

      // Check Redis
      try {
        const redis = request.container.resolve<Redis>('redis');
        await redis.ping();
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

      const statusCode = isReady ? 200 : 503;
      await reply.status(statusCode).send({
        status: isReady ? 'ready' : 'not-ready',
        checks,
        timestamp: new Date().toISOString(),
      });
    },
  );

  // Startup — is the app fully initialized?
  app.get(
    '/startup',
    {
      config: { rateLimit: false },
      schema: {
        tags: ['Health'],
        summary: 'Startup probe',
        description: 'Verifies DB and Cache connection initialization on startup.',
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
        await reply.send({ status: 'started', timestamp: new Date().toISOString() });
      } catch {
        await reply.status(503).send({ status: 'starting', timestamp: new Date().toISOString() });
      }
    },
  );

  // Overall health summary
  app.get(
    '/',
    {
      schema: {
        tags: ['Health'],
        summary: 'Health check',
        description: 'Returns overall system health with dependency status.',
      },
    },
    async (request, reply) => {
      const start = Date.now();
      const dependencies: Record<string, { status: string; latencyMs?: number }> = {};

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

      // Redis latency
      try {
        const redis = request.container.resolve<Redis>('redis');
        const t0 = Date.now();
        await redis.ping();
        dependencies['redis'] = { status: 'ok', latencyMs: Date.now() - t0 };
      } catch {
        dependencies['redis'] = { status: 'error' };
        isHealthy = false;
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
