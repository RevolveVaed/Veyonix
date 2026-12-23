import type { FastifyRequest, FastifyReply } from 'fastify';
import { DeviceStatus, type PrismaClient } from '@/generated/prisma/client';
import { resolveDeviceScope } from '@/bootstrap/prisma';
import type { AgentTokenPayload } from '../../../identity/domain/services/ITokenService';
import type { JwtTokenService } from '../../../identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';

export interface DeviceAuthMiddlewareDeps {
  prisma: PrismaClient;
  tokenService: JwtTokenService;
  sessionCache: RedisSessionCache;
}

/**
 * Verifies an endpoint agent JWT (signed with JWT_AGENT_SECRET), checks fail-closed
 * Redis revocation status, and verifies the device is ACTIVE in PostgreSQL via
 * the narrowly scoped SECURITY DEFINER `veyonix_resolve_device_scope` boundary.
 */
export function createRequireDeviceAuth(deps: DeviceAuthMiddlewareDeps) {
  return async function requireDeviceAuth(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> {
    const authHeader = request.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Missing or invalid authorization header.' },
      });
      return;
    }

    const token = authHeader.slice(7);
    let payload: AgentTokenPayload;
    try {
      payload = deps.tokenService.verifyAgentToken(token);
    } catch {
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_AGENT_TOKEN', message: 'Invalid or expired device token.' },
      });
      return;
    }

    if (payload.type !== 'device' || !payload.sub) {
      await reply.status(403).send({
        success: false,
        error: { code: 'INVALID_TOKEN_TYPE', message: 'Invalid token type for device endpoint.' },
      });
      return;
    }

    // Fail-closed Redis revocation check (throws ServiceUnavailableError 503 on Redis failure)
    const isRevoked = await deps.sessionCache.isDeviceRevoked(payload.sub);
    if (isRevoked) {
      await reply.status(401).send({
        success: false,
        error: { code: 'DEVICE_REVOKED', message: 'This device has been revoked.' },
      });
      return;
    }

    const device = await resolveDeviceScope(deps.prisma, payload.sub);
    if (!device || device.deletedAt) {
      await reply.status(401).send({
        success: false,
        error: { code: 'DEVICE_NOT_FOUND', message: 'Device not found.' },
      });
      return;
    }

    if (payload.orgId && device.organizationId !== payload.orgId) {
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_AGENT_TOKEN', message: 'Device organization mismatch.' },
      });
      return;
    }

    if (device.status !== DeviceStatus.ACTIVE) {
      await reply.status(403).send({
        success: false,
        error: { code: 'DEVICE_INACTIVE', message: 'Device is not active.' },
      });
      return;
    }

    request.device = {
      id: device.id,
      organizationId: device.organizationId,
      tenantId: device.tenantId,
      status: device.status,
    };
    request.deviceId = device.id;
  };
}
