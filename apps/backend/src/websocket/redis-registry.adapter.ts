import * as crypto from 'node:crypto';
import * as os from 'node:os';
import type Redis from 'ioredis';

import { ConnectionRegistry } from './registry.interface';
import { env } from '@config/index';

/**
 * Stable per-process unique node identifier so multi-replica deployments never
 * collide on identical bind addresses (e.g., `0.0.0.0:3000`).
 */
const PROCESS_NODE_ID =
  process.env['VEYONIX_NODE_ID']?.trim() ||
  `${os.hostname()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;

/**
 * Lua compare-and-delete script ensuring an older WebSocket close event NEVER
 * deletes a newer reconnected session's Redis routing key.
 */
const UNREGISTER_IF_OWNER_LUA = `
local current = redis.call('GET', KEYS[1])
if not current then
  return 0
end
if current == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`;

/**
 * Lua compare-and-EXPIRE script (IRA-007 & T0K-REDIS-007) ensuring a stale node's periodic
 * liveness refresh NEVER overwrites a newer reconnected node's Redis routing key.
 * Returns:
 *   1  = caller owns key and TTL was refreshed
 *   0  = key is missing (e.g., Redis restarted/evicted — caller may verify DB ACTIVE & re-register)
 *  -1  = key is owned by a different node or newer connectionId (caller MUST disconnect)
 */
const REFRESH_IF_OWNER_LUA = `
local current = redis.call('GET', KEYS[1])
if not current then
  return 0
end
if current == ARGV[1] then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
  return 1
end
return -1
`;

export interface AgentConnectionRecord {
  orgId: string;
  nodeAddress: string;
  connectionId?: string;
}

function serializeConnectionRecord(
  orgId: string,
  nodeAddress: string,
  connectionId?: string,
): string {
  const record: AgentConnectionRecord = {
    orgId,
    nodeAddress,
    ...(connectionId ? { connectionId } : {}),
  };
  return JSON.stringify(record);
}

export class RedisConnectionRegistry implements ConnectionRegistry {
  private readonly redis: Redis;
  private readonly keyPrefix: string;
  private readonly currentNodeAddress: string;
  private readonly ttlSeconds: number;

  constructor(
    dependencies: { redis: Redis },
    options?: { nodeAddress?: string; ttlSeconds?: number },
  ) {
    this.redis = dependencies.redis;
    this.keyPrefix = `${env.REDIS_KEY_PREFIX}ws:conn:`;
    this.currentNodeAddress = options?.nodeAddress ?? PROCESS_NODE_ID;
    this.ttlSeconds = Math.max(
      30,
      options?.ttlSeconds ?? Math.ceil(env.AGENT_OFFLINE_THRESHOLD_MS / 1000),
    );
  }

  static getProcessNodeId(): string {
    return PROCESS_NODE_ID;
  }

  static getNodeChannel(nodeAddress: string): string {
    return `${env.REDIS_KEY_PREFIX}ws:node:${nodeAddress}`;
  }

  static getBroadcastChannel(): string {
    return `${env.REDIS_KEY_PREFIX}ws:broadcast`;
  }

  private deviceKey(deviceId: string): string {
    return `${this.keyPrefix}${deviceId}`;
  }

  getNodeAddress(): string {
    return this.currentNodeAddress;
  }

  async registerAgent(
    deviceId: string,
    orgId: string,
    nodeAddress: string,
    connectionId?: string,
  ): Promise<void> {
    const serialized = serializeConnectionRecord(orgId, nodeAddress, connectionId);
    await this.redis.setex(this.deviceKey(deviceId), this.ttlSeconds, serialized);
  }

  /**
   * Atomically refreshes TTL ONLY if the caller still owns the active routing key
   * for `(orgId, nodeAddress, connectionId)`. Returns `false` if ownership has
   * moved to another node or newer connection (never overwrites).
   */
  async refreshAgentStatus(
    deviceId: string,
    orgId: string,
    nodeAddress: string,
    connectionId: string,
  ): Promise<'refreshed' | 'missing' | 'superseded'> {
    const expectedValue = serializeConnectionRecord(orgId, nodeAddress, connectionId);
    const result = Number(
      await this.redis.eval(
        REFRESH_IF_OWNER_LUA,
        1,
        this.deviceKey(deviceId),
        expectedValue,
        String(this.ttlSeconds),
      ),
    );
    if (result === 1) return 'refreshed';
    if (result === 0) return 'missing';
    return 'superseded';
  }

  async refreshAgent(
    deviceId: string,
    orgId: string,
    nodeAddress: string,
    connectionId: string,
  ): Promise<boolean> {
    return (
      (await this.refreshAgentStatus(deviceId, orgId, nodeAddress, connectionId)) === 'refreshed'
    );
  }

  async unregisterAgent(deviceId: string): Promise<void> {
    await this.redis.del(this.deviceKey(deviceId));
  }

  /**
   * Atomically deletes the Redis routing record ONLY if it still belongs to
   * `(orgId, nodeAddress, connectionId)`.
   */
  async unregisterAgentIfOwner(
    deviceId: string,
    orgId: string,
    nodeAddress: string,
    connectionId: string,
  ): Promise<boolean> {
    const expectedValue = serializeConnectionRecord(orgId, nodeAddress, connectionId);
    const deleted = await this.redis.eval(
      UNREGISTER_IF_OWNER_LUA,
      1,
      this.deviceKey(deviceId),
      expectedValue,
    );
    return Number(deleted) === 1;
  }

  async getAgentRecord(deviceId: string): Promise<AgentConnectionRecord | null> {
    const raw = await this.redis.get(this.deviceKey(deviceId));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as AgentConnectionRecord;
    } catch {
      return null;
    }
  }

  async getAgentNode(deviceId: string): Promise<string | null> {
    const record = await this.getAgentRecord(deviceId);
    return record?.nodeAddress ?? null;
  }

  async isLocal(deviceId: string): Promise<boolean> {
    const node = await this.getAgentNode(deviceId);
    return node === this.currentNodeAddress;
  }
}
