import type { FastifyRequest, FastifyReply } from 'fastify';
import type { JwtTokenService } from '../../infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';

export interface AuthMiddlewareDeps {
  tokenService: JwtTokenService;
  sessionCache: RedisSessionCache;
  userRepository: IUserRepository;
  sessionRepository: ISessionRepository;
}

/**
 * Fastify preHandler hook that validates the JWT Bearer token and session revocation state.
 *
 * Security invariants:
 * 1. Verifies HS256 JWT signature & expiry using JWT_ACCESS_SECRET.
 * 2. Checks session validity in Redis — FAILS CLOSED (HTTP 503) if Redis is unavailable.
 * 3. Cross-checks DB session revocation/expiry & user active state so revoked/expired
 *    sessions and deactivated users are always rejected.
 */
export function createAuthMiddleware(deps: AuthMiddlewareDeps) {
  return async function authenticate(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const authHeader = request.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      await reply.status(401).send({
        success: false,
        error: {
          code: 'UNAUTHORIZED',
          message: 'Missing or malformed Authorization header.',
        },
      });
      return;
    }

    const token = authHeader.slice(7);

    let payload: ReturnType<JwtTokenService['verifyAccessToken']>;
    try {
      payload = deps.tokenService.verifyAccessToken(token);
    } catch {
      await reply.status(401).send({
        success: false,
        error: {
          code: 'AUTH_TOKEN_INVALID',
          message: 'The access token is invalid or has expired.',
        },
      });
      return;
    }

    if (!payload.sub || !payload.sessionId) {
      await reply.status(401).send({
        success: false,
        error: {
          code: 'AUTH_TOKEN_INVALID',
          message: 'Access token is missing required claims.',
        },
      });
      return;
    }

    // Session check — throws ServiceUnavailableError (503) if Redis is down (fail-closed)
    const isCachedValid = await deps.sessionCache.isSessionValid(payload.sessionId);
    if (!isCachedValid) {
      await reply.status(401).send({
        success: false,
        error: {
          code: 'AUTH_SESSION_EXPIRED',
          message: 'Your session has expired or been revoked. Please log in again.',
        },
      });
      return;
    }

    // Verify DB session & user are still active (guards against DB-level revocations/expiry)
    const [dbSession, user] = await Promise.all([
      deps.sessionRepository.findById(payload.sessionId),
      deps.userRepository.findById(payload.sub),
    ]);

    if (!dbSession || dbSession.userId !== payload.sub || !dbSession.isValid()) {
      await deps.sessionCache.invalidateSession(payload.sessionId, payload.sub);
      await reply.status(401).send({
        success: false,
        error: {
          code: 'AUTH_SESSION_EXPIRED',
          message: 'Your session has expired or been revoked. Please log in again.',
        },
      });
      return;
    }

    // Enforce strict organization binding between DB session and JWT orgId claim (including null <-> '')
    if ((dbSession.organizationId ?? '') !== (payload.orgId ?? '')) {
      await deps.sessionCache.invalidateSession(payload.sessionId, payload.sub);
      await reply.status(401).send({
        success: false,
        error: {
          code: 'AUTH_SESSION_EXPIRED',
          message: 'Your session organization context is invalid. Please log in again.',
        },
      });
      return;
    }

    if (!user || !user.isActive) {
      await deps.sessionCache.invalidateSession(payload.sessionId, payload.sub);
      await reply.status(401).send({
        success: false,
        error: {
          code: 'ACCOUNT_INACTIVE',
          message: 'User account is inactive or no longer exists.',
        },
      });
      return;
    }

    // IRA-009 defense-in-depth: never allow an unverified user to access protected APIs
    // even if a pre-existing or out-of-band session record exists.
    if (!user.isEmailVerified) {
      await deps.sessionCache.invalidateSession(payload.sessionId, payload.sub);
      await reply.status(403).send({
        success: false,
        error: {
          code: 'EMAIL_NOT_VERIFIED',
          message: 'You must verify your email address before accessing protected resources.',
        },
      });
      return;
    }

    request.user = {
      id: payload.sub,
      email: user.email,
      fullName: user.fullName,
      role: payload.role as never,
      organizationId: payload.orgId,
      sessionId: payload.sessionId,
    };
  };
}
