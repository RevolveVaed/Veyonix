import type { FastifyInstance } from 'fastify';
import { env } from '@config/index';
import {
  createOpsAuthMiddleware,
  type OpsAuthMiddlewareDeps,
} from '@shared/guards/ops-auth.middleware';

export async function systemRoutes(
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
        summary: 'System info',
        description: 'Returns system and version metadata for authorized operators.',
      },
    },
    async (_request, reply) => {
      await reply.send({
        success: true,
        data: {
          name: env.APP_NAME,
          version: env.APP_VERSION,
          environment: env.NODE_ENV,
          nodeVersion: process.version,
          uptime: process.uptime(),
          timestamp: new Date().toISOString(),
        },
      });
    },
  );
}
