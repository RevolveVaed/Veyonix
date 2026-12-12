import type { FastifyInstance } from 'fastify';
import { register, collectDefaultMetrics } from 'prom-client';
import {
  createOpsAuthMiddleware,
  type OpsAuthMiddlewareDeps,
} from '@shared/guards/ops-auth.middleware';

// Collect Node.js default metrics (CPU, memory, GC, etc.) — idempotent across test reloads
if (!register.getSingleMetric('veyonix_process_cpu_user_seconds_total')) {
  collectDefaultMetrics({ prefix: 'veyonix_' });
}

/**
 * Prometheus Metrics endpoint.
 * Protected — requires valid X-Metrics-Token or SUPER_ADMIN session.
 */
export async function metricsRoutes(
  app: FastifyInstance,
  deps: OpsAuthMiddlewareDeps,
): Promise<void> {
  const requireOpsAccess = createOpsAuthMiddleware(deps);

  app.get(
    '/',
    {
      preHandler: [requireOpsAccess],
      schema: {
        tags: ['System'],
        summary: 'Prometheus metrics',
        description:
          'Exposes Prometheus-compatible metrics (text/plain; version=0.0.4; charset=utf-8) for authorized operators/scrapers.',
      },
    },
    async (_request, reply) => {
      const metrics = await register.metrics();
      await reply.type('text/plain; version=0.0.4; charset=utf-8').send(metrics);
    },
  );
}
