import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { env } from '@config/index';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '@modules/identity/presentation/middlewares/authenticate.middleware';
import type { IRoleRepository } from '@modules/identity/domain/repositories/IRoleRepository';

export interface OpsAuthMiddlewareDeps {
  authMiddlewareDeps: AuthMiddlewareDeps;
  roleRepository: IRoleRepository;
}

/**
 * Protects internal operational endpoints (`/metrics`, `/system`).
 *
 * Access is granted ONLY when:
 * 1. `METRICS_TOKEN` is configured AND header `x-metrics-token` matches via constant-time check, OR
 * 2. Caller presents a valid Bearer JWT whose session passes fail-closed verification
 *    AND the user is verified as a system `SUPER_ADMIN` in PostgreSQL.
 */
export function createOpsAuthMiddleware(deps: OpsAuthMiddlewareDeps) {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);

  return async function requireOpsAccess(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> {
    // 1. Optional service-to-service metrics scrape token
    const providedToken = request.headers['x-metrics-token'];
    if (env.METRICS_TOKEN && typeof providedToken === 'string') {
      const expectedBuf = Buffer.from(env.METRICS_TOKEN, 'utf8');
      const actualBuf = Buffer.from(providedToken, 'utf8');
      if (
        expectedBuf.length === actualBuf.length &&
        crypto.timingSafeEqual(expectedBuf, actualBuf)
      ) {
        return;
      }
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Invalid metrics authentication token.' },
      });
      return;
    }

    // 2. Otherwise require authenticated SUPER_ADMIN session
    await authenticate(request, reply);
    if (reply.sent || !request.user) {
      return;
    }

    const isSuperAdmin = deps.roleRepository.isSuperAdmin
      ? await deps.roleRepository.isSuperAdmin(request.user.id)
      : false;

    if (!isSuperAdmin) {
      await reply.status(403).send({
        success: false,
        error: {
          code: 'FORBIDDEN',
          message: 'System SUPER_ADMIN privileges are required to access this endpoint.',
        },
      });
    }
  };
}
