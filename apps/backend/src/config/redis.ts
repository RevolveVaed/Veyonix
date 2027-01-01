/**
 * Veyonix Backend — Redis Configuration
 */
import type { RedisOptions } from 'ioredis';
import { env } from './index';

export const redisUrl = env.REDIS_URL;
export const redisKeyPrefix = env.REDIS_KEY_PREFIX;

/**
 * Redacts embedded credentials from a Redis connection URI for safe logging and exceptions.
 * Never returns raw passwords, usernames, or unparseable credential-bearing strings.
 */
export function redactRedisUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username) {
      parsed.username = '***';
    }
    if (parsed.password) {
      parsed.password = '***';
    }
    return parsed.toString();
  } catch {
    return '[REDACTED_INVALID_REDIS_URL]';
  }
}

/**
 * Bounded exponential backoff for Redis reconnection.
 * Never returns `null` so API/Worker pods recover automatically even after
 * extended Redis restarts instead of wedging permanently in HTTP 503.
 */
export function calculateRedisRetryDelay(
  times: number,
  baseDelayMs: number = env.REDIS_RETRY_BASE_DELAY_MS,
  maxDelayMs: number = env.REDIS_RETRY_MAX_DELAY_MS,
): number {
  return Math.min(Math.max(1, times) * baseDelayMs, maxDelayMs);
}

export const redisConfig: Partial<RedisOptions> = {
  password: env.REDIS_PASSWORD,
  db: env.REDIS_DB,
  maxRetriesPerRequest: env.REDIS_MAX_RETRIES_PER_REQUEST,
  enableReadyCheck: true,
  connectTimeout: env.REDIS_CONNECT_TIMEOUT_MS,
  commandTimeout: env.REDIS_COMMAND_TIMEOUT_MS,
  retryStrategy(times: number): number {
    return calculateRedisRetryDelay(times);
  },
  reconnectOnError(err: Error): boolean {
    const targetErrors = ['READONLY', 'ECONNRESET', 'ECONNREFUSED'];
    return targetErrors.some((e) => err.message.includes(e));
  },
};

/**
 * Redis key prefixes for namespacing
 */
export const RedisKeys = {
  // Auth
  refreshTokenFamily: (familyId: string) => `rt:family:${familyId}`,
  rateLimitAuth: (ip: string) => `rl:auth:${ip}`,
  rateLimitGlobal: (ip: string) => `rl:global:${ip}`,

  // Sessions
  session: (sessionId: string) => `session:${sessionId}`,
  userSessions: (userId: string) => `user:sessions:${userId}`,

  // Cache
  userCache: (userId: string) => `cache:user:${userId}`,
  orgCache: (orgId: string) => `cache:org:${orgId}`,
  policyCache: (policyId: string) => `cache:policy:${policyId}`,

  // Devices
  deviceOnline: (deviceId: string) => `device:online:${deviceId}`,
  deviceCommands: (deviceId: string) => `device:commands:${deviceId}`,
  agentHeartbeat: (deviceId: string) => `agent:heartbeat:${deviceId}`,

  // Queues
  emailQueue: 'queue:email',
  notificationQueue: 'queue:notifications',
  webhookQueue: 'queue:webhooks',
  reportQueue: 'queue:reports',

  // Feature flags
  featureFlags: (tenantId: string) => `flags:${tenantId}`,
} as const;

/**
 * TTLs in seconds
 */
export const RedisTTL = {
  userCache: 300, // 5 minutes
  orgCache: 600, // 10 minutes
  policyCache: 120, // 2 minutes
  session: 604800, // 7 days
  agentHeartbeat: 90, // 90 seconds (device considered offline if missed)
  featureFlags: 60, // 1 minute
} as const;
