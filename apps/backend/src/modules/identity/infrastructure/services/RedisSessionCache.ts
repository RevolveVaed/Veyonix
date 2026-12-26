import type Redis from 'ioredis';
import { ServiceUnavailableError } from '@shared/errors/DomainError';
import { env } from '@config/index';

/**
 * Redis-backed session, permission, and device-revocation validation cache.
 *
 * Security invariants:
 * 1. Fails CLOSED when Redis is unreachable — throws ServiceUnavailableError (HTTP 503)
 *    so outages never silently bypass authentication or revocation checks.
 * 2. Tracks per-user sessions via a Redis Set (`user:sessions:{userId}`) instead of
 *    blocking `KEYS session:*` scans.
 * 3. Scopes cached permissions strictly by `(userId, organizationId)` to prevent
 *    cross-organization permission leakage.
 */
/**
 * Lua script to add a session ID to `user:sessions:{userId}` and ONLY extend
 * (never shrink!) the Set TTL so a shorter login session never truncates an
 * earlier longer `rememberMe` session tracking TTL (T0K-REDIS-008).
 */
const TRACK_USER_SESSION_LUA = `
redis.call('SADD', KEYS[1], ARGV[1])
local currentTtl = redis.call('TTL', KEYS[1])
local requestedTtl = tonumber(ARGV[2])
if currentTtl < 0 or currentTtl < requestedTtl then
  redis.call('EXPIRE', KEYS[1], requestedTtl)
end
return 1
`;

export class RedisSessionCache {
  private readonly keyPrefix: string;
  private readonly userSessionsPrefix: string;
  private readonly permKeyPrefix: string;
  private readonly revokedDevicePrefix: string;

  constructor(private readonly redis: Redis) {
    const ns = env.REDIS_KEY_PREFIX;
    this.keyPrefix = `${ns}session:`;
    this.userSessionsPrefix = `${ns}user:sessions:`;
    this.permKeyPrefix = `${ns}permissions:`;
    this.revokedDevicePrefix = `${ns}revoked:device:`;
  }

  private sessionKey(sessionId: string): string {
    return `${this.keyPrefix}${sessionId}`;
  }

  private userSessionsKey(userId: string): string {
    return `${this.userSessionsPrefix}${userId}`;
  }

  private permKey(userId: string, organizationId: string): string {
    return `${this.permKeyPrefix}${userId}:${organizationId}`;
  }

  private revokedDeviceKey(deviceId: string): string {
    return `${this.revokedDevicePrefix}${deviceId}`;
  }

  async setSessionValid(sessionId: string, userId: string, ttlSeconds: number): Promise<void> {
    try {
      await this.redis.setex(this.sessionKey(sessionId), ttlSeconds, userId);
      await this.redis.eval(
        TRACK_USER_SESSION_LUA,
        1,
        this.userSessionsKey(userId),
        sessionId,
        String(ttlSeconds),
      );
    } catch {
      throw new ServiceUnavailableError('Session store is temporarily unavailable.');
    }
  }

  async isSessionValid(sessionId: string): Promise<boolean> {
    try {
      const result = await this.redis.exists(this.sessionKey(sessionId));
      return result === 1;
    } catch {
      // Fail closed: Redis failure must NEVER bypass session/revocation checks
      throw new ServiceUnavailableError('Authentication session store is temporarily unavailable.');
    }
  }

  async invalidateSession(sessionId: string, userId?: string): Promise<void> {
    try {
      const resolvedUserId = userId ?? (await this.redis.get(this.sessionKey(sessionId)));
      const pipeline = this.redis.pipeline();
      pipeline.del(this.sessionKey(sessionId));
      if (resolvedUserId) {
        pipeline.srem(this.userSessionsKey(resolvedUserId), sessionId);
      }
      const results = await pipeline.exec();
      if (!results || results.some(([err]) => err !== null)) {
        throw new Error('Redis pipeline failed while invalidating session');
      }
    } catch {
      throw new ServiceUnavailableError('Session store is temporarily unavailable.');
    }
  }

  async invalidateAllUserSessions(userId: string): Promise<void> {
    try {
      const setKey = this.userSessionsKey(userId);
      const sessionIds = await this.redis.smembers(setKey);
      const keysToDelete = sessionIds.map((sid) => this.sessionKey(sid));
      keysToDelete.push(setKey);
      if (keysToDelete.length > 0) {
        await this.redis.del(...keysToDelete);
      }
    } catch {
      throw new ServiceUnavailableError('Session store is temporarily unavailable.');
    }
  }

  // Organization-scoped permission cache
  async cachePermissions(
    userId: string,
    organizationId: string,
    permissions: string[],
    version: number,
    ttlSeconds: number,
  ): Promise<void> {
    try {
      const payload = JSON.stringify({ permissions, version });
      await this.redis.setex(this.permKey(userId, organizationId), ttlSeconds, payload);
    } catch {
      throw new ServiceUnavailableError('Authorization cache is temporarily unavailable.');
    }
  }

  async getPermissions(
    userId: string,
    organizationId: string,
    requiredVersion?: number,
  ): Promise<string[] | null> {
    try {
      const raw = await this.redis.get(this.permKey(userId, organizationId));
      if (!raw) return null;
      const parsed = JSON.parse(raw) as { permissions: string[]; version: number };
      if (requiredVersion !== undefined && parsed.version < requiredVersion) {
        await this.redis.del(this.permKey(userId, organizationId));
        return null;
      }
      return parsed.permissions;
    } catch {
      throw new ServiceUnavailableError('Authorization cache is temporarily unavailable.');
    }
  }

  async invalidatePermissions(userId: string, organizationId: string): Promise<void> {
    try {
      await this.redis.del(this.permKey(userId, organizationId));
    } catch {
      throw new ServiceUnavailableError('Authorization cache is temporarily unavailable.');
    }
  }

  // Device revocation markers (fail closed on Redis failure)
  async markDeviceRevoked(
    deviceId: string,
    ttlSeconds = env.DEVICE_REVOCATION_CACHE_TTL,
  ): Promise<void> {
    try {
      await this.redis.setex(this.revokedDeviceKey(deviceId), ttlSeconds, '1');
    } catch {
      throw new ServiceUnavailableError('Revocation store is temporarily unavailable.');
    }
  }

  async clearDeviceRevoked(deviceId: string): Promise<void> {
    try {
      await this.redis.del(this.revokedDeviceKey(deviceId));
    } catch {
      throw new ServiceUnavailableError('Revocation store is temporarily unavailable.');
    }
  }

  async isDeviceRevoked(deviceId: string): Promise<boolean> {
    try {
      const result = await this.redis.exists(this.revokedDeviceKey(deviceId));
      return result === 1;
    } catch {
      throw new ServiceUnavailableError('Device revocation check is temporarily unavailable.');
    }
  }
}
