import type Redis from 'ioredis';
import type { CompiledPolicy } from '@/generated/prisma/client';
import { env } from '@config/index';

/**
 * Atomic Lua compare-and-set (version-monotonic) script (DEF-020).
 * Ensures an older concurrent policy compilation can NEVER overwrite/roll back
 * a newer compiled policy version already stored in Redis.
 *
 * Returns 1 if written, 0 if skipped because cached version is strictly newer.
 */
const SET_IF_NEWER_VERSION_LUA = `
local existing = redis.call('GET', KEYS[1])
if existing then
  local ok, decoded = pcall(cjson.decode, existing)
  if ok and decoded and decoded.version then
    if tonumber(decoded.version) > tonumber(ARGV[2]) then
      return 0
    end
  end
end
redis.call('SETEX', KEYS[1], tonumber(ARGV[3]), ARGV[1])
return 1
`;

export class RedisPolicyCache {
  private readonly TTL_SECONDS = 3600; // 1 hour

  constructor(private readonly redis: Redis) {}

  private keyFor(deviceId: string): string {
    return `${env.REDIS_KEY_PREFIX}policy:compiled:${deviceId}`;
  }

  async setCompiledPolicyIfNewer(deviceId: string, policy: CompiledPolicy): Promise<boolean> {
    const written = await this.redis.eval(
      SET_IF_NEWER_VERSION_LUA,
      1,
      this.keyFor(deviceId),
      JSON.stringify(policy),
      String(policy.version),
      String(this.TTL_SECONDS),
    );
    return Number(written) === 1;
  }

  async setCompiledPolicy(deviceId: string, policy: CompiledPolicy): Promise<void> {
    await this.setCompiledPolicyIfNewer(deviceId, policy);
  }

  async getCompiledPolicy(
    deviceId: string,
    expectedOrganizationId?: string,
  ): Promise<CompiledPolicy | null> {
    const data = await this.redis.get(this.keyFor(deviceId));
    if (!data) return null;
    const parsed = JSON.parse(data) as CompiledPolicy;
    // Defense-in-depth org boundary check on cached policy reads (T0K-REDIS-008)
    if (expectedOrganizationId && parsed.organizationId !== expectedOrganizationId) {
      return null;
    }
    return {
      ...parsed,
      compiledAt: new Date(parsed.compiledAt),
    };
  }

  async invalidate(deviceId: string, _organizationId?: string): Promise<void> {
    await this.redis.del(this.keyFor(deviceId));
  }
}
