/**
 * Versioned signing-key revocation notification contract (VEYONIX-T0M.32).
 *
 * The event is a *hint*: it tells a replica which (organization, role, keyId)
 * to re-verify against PostgreSQL. It carries no key material, signatures,
 * credentials, policy payloads or vendor errors, and receivers never trust it
 * as proof of revocation.
 */
import { z } from 'zod';

export const SIGNING_REVOCATION_EVENT_VERSION = 1;
export const SIGNING_REVOCATION_CHANNEL_SUFFIX = 'signing:revocation:v1';
export const SIGNING_REVOCATION_MAX_EVENT_BYTES = 2048;

export const SIGNING_KEY_ROLES = ['POLICY_SIGNING', 'TRUST_ANCHOR'] as const;
export type SigningRevocationRole = (typeof SIGNING_KEY_ROLES)[number];

const KEY_ID_REGEX = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_64_REGEX = /^[0-9a-f]{64}$/;

export const SigningRevocationEventSchema = z
  .object({
    v: z.literal(SIGNING_REVOCATION_EVENT_VERSION),
    eventId: z.string().uuid(),
    organizationId: z.string().uuid(),
    role: z.enum(SIGNING_KEY_ROLES),
    keyId: z.string().regex(KEY_ID_REGEX),
    keyFingerprint: z.string().regex(HEX_64_REGEX),
    createdAt: z.string().datetime({ offset: true }),
  })
  .strict();

export type SigningRevocationEvent = z.infer<typeof SigningRevocationEventSchema>;

export type ParsedRevocationEvent =
  | { ok: true; event: SigningRevocationEvent }
  | { ok: false; reason: 'oversized' | 'malformed' | 'unsupported_version' };

/** Strict, size-capped parser. Never throws; never echoes payload contents. */
export function parseSigningRevocationEvent(raw: unknown): ParsedRevocationEvent {
  if (typeof raw !== 'string') return { ok: false, reason: 'malformed' };
  if (Buffer.byteLength(raw, 'utf8') > SIGNING_REVOCATION_MAX_EVENT_BYTES) {
    return { ok: false, reason: 'oversized' };
  }
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (json === null || typeof json !== 'object' || Array.isArray(json)) {
    return { ok: false, reason: 'malformed' };
  }
  const version = (json as Record<string, unknown>)['v'];
  if (version !== SIGNING_REVOCATION_EVENT_VERSION) {
    return { ok: false, reason: version === undefined ? 'malformed' : 'unsupported_version' };
  }
  const parsed = SigningRevocationEventSchema.safeParse(json);
  return parsed.success ? { ok: true, event: parsed.data } : { ok: false, reason: 'malformed' };
}

export function buildSigningRevocationEvent(input: {
  eventId: string;
  organizationId: string;
  role: SigningRevocationRole;
  keyId: string;
  keyFingerprint: string;
  now: Date;
}): SigningRevocationEvent {
  return SigningRevocationEventSchema.parse({
    v: SIGNING_REVOCATION_EVENT_VERSION,
    eventId: input.eventId,
    organizationId: input.organizationId,
    role: input.role,
    keyId: input.keyId,
    keyFingerprint: input.keyFingerprint.toLowerCase(),
    createdAt: input.now.toISOString(),
  });
}

export function signingRevocationChannel(redisKeyPrefix: string): string {
  return `${redisKeyPrefix}${SIGNING_REVOCATION_CHANNEL_SUFFIX}`;
}
