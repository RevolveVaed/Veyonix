import { env } from './index';

export type DeviceHeartbeatStatus = 'healthy' | 'degraded' | 'offline';

export const agentConfig = {
  heartbeat: {
    intervalMs: env.AGENT_HEARTBEAT_INTERVAL_MS,
    offlineThresholdMs: env.AGENT_OFFLINE_THRESHOLD_MS,
    healthyMinutes: env.HEARTBEAT_HEALTHY_MINUTES,
    degradedMinutes: env.HEARTBEAT_DEGRADED_MINUTES,
  },
  connection: {
    maxConnections: env.AGENT_MAX_CONNECTIONS,
  },
  certificate: {
    ttlDays: env.AGENT_JWT_CERTIFICATE_TTL_DAYS,
  },
  protocol: {
    version: 'v1',
    supportedVersions: ['v1'],
  },
  // Polling fallback interval when WebSocket is not available
  pollIntervalMs: 10000,
} as const;

/**
 * Classifies endpoint heartbeat freshness consistently across dashboard & admin APIs
 * using `HEARTBEAT_HEALTHY_MINUTES` (default 5) and `HEARTBEAT_DEGRADED_MINUTES` (default 15).
 */
export function classifyDeviceHeartbeat(
  lastSeenAt: Date | null | undefined,
  nowMs: number = Date.now(),
  healthyMinutes: number = env.HEARTBEAT_HEALTHY_MINUTES,
  degradedMinutes: number = env.HEARTBEAT_DEGRADED_MINUTES,
): DeviceHeartbeatStatus {
  if (!lastSeenAt) {
    return 'offline';
  }
  const ageMs = Math.max(0, nowMs - lastSeenAt.getTime());
  if (ageMs <= healthyMinutes * 60_000) {
    return 'healthy';
  }
  if (ageMs <= degradedMinutes * 60_000) {
    return 'degraded';
  }
  return 'offline';
}
