import type { FastifyRequest, FastifyReply } from 'fastify';
import type Redis from 'ioredis';
import { env } from '@config/index';
import { AppError } from '@shared/errors/AppError';
import { ServiceUnavailableError } from '@shared/errors/DomainError';

export interface IdentityRateLimitOptions {
  /** Logical bucket namespace (e.g. `c2-commands`, `privacy-ops`, `policy-write`, `agent-telemetry`) */
  bucket: string;
  /** Maximum requests allowed within `windowMs` per resolved identity key */
  max: number;
  /** Sliding/fixed window duration in milliseconds */
  windowMs: number;
  /** Key resolver invoked AFTER authentication middleware (uses cryptographically verified identity) */
  keyResolver: (request: FastifyRequest) => string;
}

const FIXED_WINDOW_INCR_LUA = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  pttl = tonumber(ARGV[1])
end
return {current, pttl}
`;

/**
 * Cryptographically verified per-tenant / per-user / per-device Redis rate-limiter preHandler.
 *
 * Unlike IP-only `onRequest` rate limiting, this guard executes AFTER `authenticate` or
 * `requireDeviceAuth` so rate buckets are keyed on verified `(organizationId, userId)` or
 * `deviceId` (preventing school/enterprise NAT self-DoS while blocking per-tenant abuse).
 * Fails closed (503) when Redis is unavailable.
 */
export function createIdentityRateLimit(options: IdentityRateLimitOptions) {
  return async function identityRateLimitHook(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> {
    const redis = request.container.resolve<Redis>('redis');
    const identityKey = options.keyResolver(request);
    const redisKey = `${env.REDIS_KEY_PREFIX}rl:id:${options.bucket}:${identityKey}`;

    let count = 0;
    let ttlMs = options.windowMs;
    try {
      const result = (await redis.eval(
        FIXED_WINDOW_INCR_LUA,
        1,
        redisKey,
        String(options.windowMs),
      )) as [number, number];
      count = Number(result?.[0] ?? 0);
      ttlMs = Math.max(0, Number(result?.[1] ?? options.windowMs));
    } catch {
      throw new ServiceUnavailableError(
        'Critical rate-limiting infrastructure (Redis) is temporarily unavailable.',
      );
    }

    const remaining = Math.max(0, options.max - count);
    void reply.header('x-ratelimit-limit', String(options.max));
    void reply.header('x-ratelimit-remaining', String(remaining));
    void reply.header('x-ratelimit-reset', String(Math.ceil(ttlMs / 1000)));

    if (count > options.max) {
      const retryAfterSecs = Math.max(1, Math.ceil(ttlMs / 1000));
      void reply.header('retry-after', String(retryAfterSecs));
      throw new AppError({
        code: 'RATE_LIMIT_EXCEEDED',
        message: `Rate limit exceeded for ${options.bucket}. Retry after ${retryAfterSecs} seconds.`,
        statusCode: 429,
      });
    }
  };
}
