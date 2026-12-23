import type Redis from 'ioredis';
import type { CompiledPolicy } from '@/generated/prisma/client';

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
  private readonly PREFIX = 'policy:compiled:';
  private readonly TTL_SECONDS = 3600; // 1 hour

  constructor(private readonly redis: Redis) {}

  async setCompiledPolicyIfNewer(deviceId: string, policy: CompiledPolicy): Promise<boolean> {
    const written = await this.redis.eval(
      SET_IF_NEWER_VERSION_LUA,
      1,
      `${this.PREFIX}${deviceId}`,
      JSON.stringify(policy),
      String(policy.version),
      String(this.TTL_SECONDS),
    );
    return Number(written) === 1;
  }

  async setCompiledPolicy(deviceId: string, policy: CompiledPolicy): Promise<void> {
    await this.setCompiledPolicyIfNewer(deviceId, policy);
  }

  async getCompiledPolicy(deviceId: string): Promise<CompiledPolicy | null> {
    const data = await this.redis.get(`${this.PREFIX}${deviceId}`);
    if (!data) return null;
    const parsed = JSON.parse(data) as CompiledPolicy;
    return {
      ...parsed,
      compiledAt: new Date(parsed.compiledAt),
    };
  }

  async invalidate(deviceId: string): Promise<void> {
    await this.redis.del(`${this.PREFIX}${deviceId}`);
  }
}
