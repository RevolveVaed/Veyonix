import type Redis from 'ioredis';
import type { CompiledPolicy } from '@prisma/client';

export class RedisPolicyCache {
  private readonly PREFIX = 'policy:compiled:';
  private readonly TTL_SECONDS = 3600; // 1 hour

  constructor(private readonly redis: Redis) {}

  async setCompiledPolicy(deviceId: string, policy: CompiledPolicy): Promise<void> {
    await this.redis.setex(
      `${this.PREFIX}${deviceId}`,
      this.TTL_SECONDS,
      JSON.stringify(policy),
    );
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
