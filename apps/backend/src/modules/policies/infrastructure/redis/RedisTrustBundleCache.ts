/**
 * Optional Redis read-through cache for Signed Trust Bundles (DEF-022).
 *
 * Security invariants:
 * - PostgreSQL (`signed_trust_bundles`) is ALWAYS the durable source of truth.
 * - Uses atomic Lua monotonic `bundleVersion` compare-and-set so stale writes
 *   can never overwrite or downgrade a newer cached trust bundle.
 * - Enforces organizationId boundary verification on read so cross-org cache
 *   poisoning is discarded cleanly and falls back to RLS-protected PostgreSQL.
 */
import type Redis from 'ioredis';
import type { SignedTrustBundleEnvelope } from '@veyonix/shared-types';
import { env } from '@config/index';

export interface CachedSignedTrustBundle {
  id: string;
  organizationId: string;
  bundleVersion: number;
  issuerKeyId: string;
  payloadSha256: string;
  envelope: SignedTrustBundleEnvelope;
  issuedAt: string;
  expiresAt: string | null;
}

const SET_IF_NEWER_BUNDLE_VERSION_LUA = `
local existing = redis.call('GET', KEYS[1])
if existing then
  local ok, decoded = pcall(cjson.decode, existing)
  if ok and decoded and decoded.bundleVersion then
    if tonumber(decoded.bundleVersion) > tonumber(ARGV[2]) then
      return 0
    end
  end
end
redis.call('SETEX', KEYS[1], tonumber(ARGV[3]), ARGV[1])
return 1
`;

export class RedisTrustBundleCache {
  private readonly TTL_SECONDS = 300; // 5 minutes — short TTL, PG authoritative

  constructor(private readonly redis: Redis) {}

  private keyFor(organizationId: string): string {
    return `${env.REDIS_KEY_PREFIX}trust:bundle:${organizationId}`;
  }

  async setLatestIfNewer(
    organizationId: string,
    record: CachedSignedTrustBundle,
  ): Promise<boolean> {
    const written = await this.redis.eval(
      SET_IF_NEWER_BUNDLE_VERSION_LUA,
      1,
      this.keyFor(organizationId),
      JSON.stringify(record),
      String(record.bundleVersion),
      String(this.TTL_SECONDS),
    );
    return Number(written) === 1;
  }

  async getLatest(expectedOrganizationId: string): Promise<CachedSignedTrustBundle | null> {
    const raw = await this.redis.get(this.keyFor(expectedOrganizationId));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as CachedSignedTrustBundle;
      if (parsed.organizationId !== expectedOrganizationId) {
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  async invalidate(organizationId: string): Promise<void> {
    await this.redis.del(this.keyFor(organizationId));
  }
}
