/**
 * Veyonix Signed Policy Delivery Protocol (VEYONIX-POLICY-ENVELOPE-V1)
 *
 * Deterministic cross-language canonicalization, signing, and verification
 * matching the native Rust endpoint agent (`veyonix-policy::envelope`) byte-for-byte.
 *
 * Trust Domain Isolation:
 * - Strictly separate from `veyonix-auth-v1` (device authentication) and
 *   `VEYONIX-UPDATE-MANIFEST-V1` (agent release manifests).
 */
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import {
  POLICY_ENVELOPE_DOMAIN_V1,
  POLICY_ENVELOPE_FORMAT_V1,
  type PolicyAudienceScope,
  type PolicyEnvelopePayload,
  type PolicyRollbackAuthorization,
  type SignedPolicyEnvelope,
} from '@veyonix/shared-types';

export { POLICY_ENVELOPE_DOMAIN_V1, POLICY_ENVELOPE_FORMAT_V1 };
export type {
  PolicyAudienceScope,
  PolicyEnvelopePayload,
  PolicyRollbackAuthorization,
  SignedPolicyEnvelope,
};

// RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const KEY_ID_REGEX = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX_128_REGEX = /^[0-9a-fA-F]{128}$/;

export const RFC8032_TEST_SEEDS = new Set<string>([
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
  '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
  'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
]);

/** RFC 8032 Section 7.1 public keys blocked in non-test environments. */
export const RFC8032_TEST_PUBLIC_KEYS = new Set<string>([
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
  'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
]);

const NON_PRODUCTION_KEY_ID_SEGMENTS = new Set<string>(['test', 'dev']);

/**
 * Canonical segment-based classification for development/test-only signing key IDs (T0M.30).
 * Splits normalized identifiers on `-`, `_`, and `.` so `dev-*`, `*-dev-*`, `*-dev`,
 * `*_dev_*`, `*.dev.*`, `test-*`, `*-test-*`, `*-test`, `*_test_*`, `*.test.*`, and
 * exact `dev`/`test` are deterministically blocked without false positives on words
 * such as `device-*` or `latest-*`.
 */
export function isTestOrDevKeyId(keyId: string): boolean {
  const normalized = keyId.trim().toLowerCase();
  if (!normalized) return false;
  const segments = normalized.split(/[-_.]+/).filter(Boolean);
  return segments.some((segment) => NON_PRODUCTION_KEY_ID_SEGMENTS.has(segment));
}

export interface ParsedEd25519SigningKey {
  privateKeyObject: crypto.KeyObject;
  publicKeyObject: crypto.KeyObject;
  publicKeyHex: string;
  keyFingerprint: string;
  isRfc8032TestSeed: boolean;
}

export interface PolicyTrustStore {
  trustedKeys: Record<string, string>;
  revokedKeyIds: Set<string>;
}

export interface PolicyAudience {
  expectedOrganizationId: string;
  expectedDeviceId: string;
}

export interface PolicyReplayState {
  lastAcceptedSequence: number;
  lastAcceptedPolicyVersion: number;
  lastEnvelopeId: string;
  lastPolicyHash: string;
}

export type PolicyVerificationMode = 'LIVE_SYNC' | 'OFFLINE_BOOT_RESTORE';

export type PolicyVerificationErrorCode =
  | 'TRUST_STORE_UNAVAILABLE'
  | 'UNSUPPORTED_ENVELOPE_VERSION'
  | 'INVALID_SIGNING_DOMAIN'
  | 'UNTRUSTED_SIGNING_KEY'
  | 'REVOKED_SIGNING_KEY'
  | 'MALFORMED_SIGNATURE'
  | 'INVALID_SIGNATURE'
  | 'DUPLICATE_JSON_FIELD'
  | 'PAYLOAD_HASH_MISMATCH'
  | 'AUDIENCE_MISMATCH'
  | 'REPLAY_DETECTED'
  | 'UNAUTHORIZED_ROLLBACK'
  | 'INVALID_SCHEMA'
  | 'INVALID_ENVELOPE';

export class PolicyEnvelopeError extends Error {
  constructor(
    public readonly code: PolicyVerificationErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'PolicyEnvelopeError';
  }
}

export interface VerifiedPolicyEnvelope {
  keyId: string;
  envelope: SignedPolicyEnvelope;
  payload: PolicyEnvelopePayload;
  isAuthorizedRollback: boolean;
  isIdempotentRedelivery: boolean;
}

export function validatePolicyKeyId(keyId: string): void {
  if (!KEY_ID_REGEX.test(keyId)) {
    throw new PolicyEnvelopeError(
      'INVALID_ENVELOPE',
      `Invalid policy signing keyId format (length=${keyId.length}).`,
    );
  }
}

/**
 * Deterministic locale-independent canonical JSON serialization.
 * Matches Rust `veyonix_policy::envelope::canonical_json_string` byte-for-byte.
 */
export function canonicalJsonStringify(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'boolean' || kind === 'string') {
    return JSON.stringify(value);
  }
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new PolicyEnvelopeError(
        'INVALID_SCHEMA',
        'Non-finite numbers are prohibited in canonical policy JSON.',
      );
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind !== 'object') {
    throw new PolicyEnvelopeError(
      'INVALID_SCHEMA',
      `Unsupported JSON value type '${kind}' in canonical policy JSON.`,
    );
  }

  const obj = value as object;
  if (seen.has(obj)) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'Circular reference in policy JSON.');
  }
  seen.add(obj);

  try {
    if (Array.isArray(obj)) {
      return `[${obj.map((item) => canonicalJsonStringify(item === undefined ? null : item, seen)).join(',')}]`;
    }

    const entries = Object.entries(obj as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonStringify(v, seen)}`)
      .join(',')}}`;
  } finally {
    seen.delete(obj);
  }
}

/**
 * Computes lowercase 64-char SHA-256 hex digest over canonical JSON of a policy configuration.
 */
export function computePolicyConfigurationHash(configuration: Record<string, unknown>): string {
  if (configuration === null || typeof configuration !== 'object' || Array.isArray(configuration)) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'Policy configuration must be a JSON object.');
  }
  const canonical = canonicalJsonStringify(configuration);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Constructs the exact versioned, domain-separated, length-prefixed Ed25519 signing message:
 *
 *   "VEYONIX-POLICY-ENVELOPE-V1" (26 ASCII bytes)
 *   || formatVersion (u32 big-endian)
 *   || len(keyId_utf8) (u32 big-endian) || keyId_utf8
 *   || len(payload_utf8) (u32 big-endian) || payload_utf8
 */
export function buildPolicySigningMessage(
  formatVersion: number,
  keyId: string,
  payloadBytes: Buffer,
): Buffer {
  if (!Number.isInteger(formatVersion) || formatVersion < 0 || formatVersion > 0xffffffff) {
    throw new PolicyEnvelopeError(
      'UNSUPPORTED_ENVELOPE_VERSION',
      `Invalid formatVersion: ${formatVersion}`,
    );
  }
  validatePolicyKeyId(keyId);

  const domainBuf = Buffer.from(POLICY_ENVELOPE_DOMAIN_V1, 'ascii');
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32BE(formatVersion, 0);

  const keyIdBuf = Buffer.from(keyId, 'utf8');
  const keyIdLenBuf = Buffer.alloc(4);
  keyIdLenBuf.writeUInt32BE(keyIdBuf.length, 0);

  const payloadLenBuf = Buffer.alloc(4);
  payloadLenBuf.writeUInt32BE(payloadBytes.length, 0);

  return Buffer.concat([domainBuf, versionBuf, keyIdLenBuf, keyIdBuf, payloadLenBuf, payloadBytes]);
}

/**
 * Parses an Ed25519 private signing key from:
 * - 64-char hex raw 32-byte seed (RFC 8032)
 * - PKCS#8 PEM string
 * - Raw PKCS#8 DER Buffer
 */
export function parseEd25519PrivateKey(input: string | Buffer): ParsedEd25519SigningKey {
  let privateKeyObject: crypto.KeyObject;
  let isRfc8032TestSeed = false;

  if (Buffer.isBuffer(input)) {
    if (input.length === 32) {
      isRfc8032TestSeed = RFC8032_TEST_SEEDS.has(input.toString('hex').toLowerCase());
      const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, input]);
      privateKeyObject = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    } else {
      privateKeyObject = crypto.createPrivateKey({ key: input, format: 'der', type: 'pkcs8' });
    }
  } else {
    const trimmed = input.trim();
    if (HEX_64_REGEX.test(trimmed)) {
      const normalizedHex = trimmed.toLowerCase();
      isRfc8032TestSeed = RFC8032_TEST_SEEDS.has(normalizedHex);
      const seed = Buffer.from(normalizedHex, 'hex');
      const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
      privateKeyObject = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    } else if (trimmed.includes('PRIVATE KEY-----')) {
      privateKeyObject = crypto.createPrivateKey(trimmed);
    } else {
      throw new Error(
        'Unsupported Ed25519 private key format (expected 64-char hex seed or PKCS#8 PEM).',
      );
    }
  }

  if (privateKeyObject.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected Ed25519 private key, got '${privateKeyObject.asymmetricKeyType}'.`);
  }

  // Detect RFC 8032 test seeds even when supplied as PKCS#8 PEM/DER
  const exportedPkcs8 = privateKeyObject.export({ format: 'der', type: 'pkcs8' }) as Buffer;
  if (exportedPkcs8.length >= 32) {
    const tailSeedHex = exportedPkcs8.subarray(exportedPkcs8.length - 32).toString('hex');
    if (RFC8032_TEST_SEEDS.has(tailSeedHex.toLowerCase())) {
      isRfc8032TestSeed = true;
    }
  }

  const publicKeyObject = crypto.createPublicKey(privateKeyObject);
  const spki = publicKeyObject.export({ format: 'der', type: 'spki' }) as Buffer;
  if (spki.length !== ED25519_SPKI_PREFIX.length + 32) {
    throw new Error('Unexpected Ed25519 SPKI export length.');
  }
  const rawPub = spki.subarray(ED25519_SPKI_PREFIX.length);
  const publicKeyHex = rawPub.toString('hex');
  const keyFingerprint = crypto.createHash('sha256').update(rawPub).digest('hex');

  return {
    privateKeyObject,
    publicKeyObject,
    publicKeyHex,
    keyFingerprint,
    isRfc8032TestSeed,
  };
}

/**
 * Loads an Ed25519 private key from a local file, refusing symbolic links.
 */
export function loadEd25519PrivateKeyFromFile(filePath: string): ParsedEd25519SigningKey {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink()) {
    throw new Error('Refusing to load policy signing key from symbolic link.');
  }
  const raw = fs.readFileSync(filePath);
  if (raw.length === 32) {
    return parseEd25519PrivateKey(raw);
  }
  try {
    return parseEd25519PrivateKey(raw);
  } catch {
    return parseEd25519PrivateKey(raw.toString('utf8'));
  }
}

/**
 * Strict RFC 8259 scanner rejecting duplicate object keys at any nesting depth
 * (including Unicode-escaped duplicate keys).
 */
export function rejectDuplicateJsonKeys(input: string): void {
  let pos = 0;
  let depth = 0;
  const len = input.length;

  const skipWs = (): void => {
    while (pos < len) {
      const c = input.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  };

  const parseStringToken = (): string => {
    if (input[pos] !== '"') {
      throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Expected JSON string token.');
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = input[pos];
      if (ch === '\\') {
        pos += 2;
        if (pos > len) {
          throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Unterminated escape in JSON string.');
        }
      } else if (ch === '"') {
        pos += 1;
        return JSON.parse(input.slice(start, pos)) as string;
      } else {
        pos += 1;
      }
    }
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Unterminated JSON string.');
  };

  const scanValue = (): void => {
    skipWs();
    if (pos >= len) {
      throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Unexpected end of JSON input.');
    }
    const ch = input[pos];
    if (ch === '{') {
      depth += 1;
      if (depth > 64) {
        throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'JSON nesting depth exceeded.');
      }
      pos += 1;
      skipWs();
      const keys = new Set<string>();
      if (input[pos] === '}') {
        pos += 1;
        depth -= 1;
        return;
      }
      while (pos < len) {
        skipWs();
        const key = parseStringToken();
        if (keys.has(key)) {
          throw new PolicyEnvelopeError(
            'DUPLICATE_JSON_FIELD',
            `Duplicate JSON object key '${key}' is prohibited.`,
          );
        }
        keys.add(key);
        skipWs();
        if (input[pos] !== ':') {
          throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Expected ":" after JSON object key.');
        }
        pos += 1;
        scanValue();
        skipWs();
        if (input[pos] === ',') {
          pos += 1;
          continue;
        }
        if (input[pos] === '}') {
          pos += 1;
          depth -= 1;
          return;
        }
        throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Expected "," or "}" in JSON object.');
      }
      throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Unterminated JSON object.');
    } else if (ch === '[') {
      depth += 1;
      if (depth > 64) {
        throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'JSON nesting depth exceeded.');
      }
      pos += 1;
      skipWs();
      if (input[pos] === ']') {
        pos += 1;
        depth -= 1;
        return;
      }
      while (pos < len) {
        scanValue();
        skipWs();
        if (input[pos] === ',') {
          pos += 1;
          continue;
        }
        if (input[pos] === ']') {
          pos += 1;
          depth -= 1;
          return;
        }
        throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Expected "," or "]" in JSON array.');
      }
      throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Unterminated JSON array.');
    } else if (ch === '"') {
      parseStringToken();
    } else if (ch === 't' && input.startsWith('true', pos)) {
      pos += 4;
    } else if (ch === 'f' && input.startsWith('false', pos)) {
      pos += 5;
    } else if (ch === 'n' && input.startsWith('null', pos)) {
      pos += 4;
    } else {
      const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(input.slice(pos));
      if (!match) {
        throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Invalid JSON token.');
      }
      pos += match[0].length;
    }
  };

  scanValue();
  skipWs();
  if (pos !== len) {
    throw new PolicyEnvelopeError(
      'INVALID_ENVELOPE',
      'Trailing non-whitespace characters in JSON.',
    );
  }
}

export interface SignPolicyEnvelopeInput {
  keyId: string;
  signingKey: ParsedEd25519SigningKey;
  envelopeId: string;
  policyId: string;
  policyVersion: number;
  sequence: number;
  organizationId: string;
  scope: PolicyAudienceScope;
  deviceId?: string;
  configuration: Record<string, unknown>;
  compiledAt: string;
  issuedAt: string;
  rollback?: PolicyRollbackAuthorization;
}

export type PreparePolicyEnvelopeInput = Omit<SignPolicyEnvelopeInput, 'signingKey'>;

export interface PreparedPolicyEnvelopeSigningData {
  keyId: string;
  policyHash: string;
  payloadCanonical: string;
  signingMessage: Buffer;
}

/**
 * Validates and deterministically canonicalizes a `PolicyEnvelopePayload`, returning
 * the exact length-prefixed `VEYONIX-POLICY-ENVELOPE-V1` signing transcript bytes
 * without requiring private key material (T0M.31 async provider boundary).
 */
export function preparePolicyEnvelopeForSigning(
  input: PreparePolicyEnvelopeInput,
): PreparedPolicyEnvelopeSigningData {
  validatePolicyKeyId(input.keyId);

  if (input.scope === 'DEVICE' && (!input.deviceId || !input.deviceId.trim())) {
    throw new PolicyEnvelopeError('AUDIENCE_MISMATCH', 'DEVICE-scoped policy requires deviceId.');
  }
  if (input.scope === 'ORGANIZATION' && input.deviceId !== undefined) {
    throw new PolicyEnvelopeError(
      'AUDIENCE_MISMATCH',
      'ORGANIZATION-scoped policy must not set deviceId.',
    );
  }
  if (!Number.isSafeInteger(input.policyVersion) || input.policyVersion < 0) {
    throw new PolicyEnvelopeError(
      'INVALID_SCHEMA',
      'policyVersion must be a non-negative integer.',
    );
  }
  if (!Number.isSafeInteger(input.sequence) || input.sequence < 0) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'sequence must be a non-negative integer.');
  }
  if (input.rollback) {
    if (input.rollback.targetPolicyVersion !== input.policyVersion) {
      throw new PolicyEnvelopeError(
        'UNAUTHORIZED_ROLLBACK',
        'rollback.targetPolicyVersion must match payload policyVersion.',
      );
    }
    if (!input.rollback.reason || !input.rollback.reason.trim()) {
      throw new PolicyEnvelopeError('UNAUTHORIZED_ROLLBACK', 'rollback.reason must be non-empty.');
    }
  }

  const policyHash = computePolicyConfigurationHash(input.configuration);
  const payloadObj: PolicyEnvelopePayload = {
    envelopeId: input.envelopeId,
    policyId: input.policyId,
    policyVersion: input.policyVersion,
    sequence: input.sequence,
    organizationId: input.organizationId,
    scope: input.scope,
    ...(input.scope === 'DEVICE' ? { deviceId: input.deviceId } : {}),
    policyHash,
    configuration: input.configuration,
    compiledAt: input.compiledAt,
    issuedAt: input.issuedAt,
    ...(input.rollback ? { rollback: input.rollback } : {}),
  };

  const payloadCanonical = canonicalJsonStringify(payloadObj);
  const signingMessage = buildPolicySigningMessage(
    POLICY_ENVELOPE_FORMAT_V1,
    input.keyId,
    Buffer.from(payloadCanonical, 'utf8'),
  );

  return {
    keyId: input.keyId,
    policyHash,
    payloadCanonical,
    signingMessage,
  };
}

export function assembleSignedPolicyEnvelope(params: {
  keyId: string;
  payloadCanonical: string;
  signatureHex: string;
}): SignedPolicyEnvelope {
  return {
    formatVersion: POLICY_ENVELOPE_FORMAT_V1,
    signingDomain: POLICY_ENVELOPE_DOMAIN_V1,
    keyId: params.keyId,
    payload: params.payloadCanonical,
    signature: params.signatureHex,
  };
}

/**
 * Signs a canonical `PolicyEnvelopePayload` into a `VEYONIX-POLICY-ENVELOPE-V1` envelope.
 */
export function signPolicyEnvelope(input: SignPolicyEnvelopeInput): SignedPolicyEnvelope {
  const prepared = preparePolicyEnvelopeForSigning(input);
  const signatureHex = crypto
    .sign(null, prepared.signingMessage, input.signingKey.privateKeyObject)
    .toString('hex');

  return assembleSignedPolicyEnvelope({
    keyId: prepared.keyId,
    payloadCanonical: prepared.payloadCanonical,
    signatureHex,
  });
}

function verifyEd25519RawHex(publicKeyHex: string, message: Buffer, signatureHex: string): boolean {
  const pubTrimmed = publicKeyHex.trim();
  const sigTrimmed = signatureHex.trim();
  if (!HEX_64_REGEX.test(pubTrimmed)) {
    throw new PolicyEnvelopeError(
      'TRUST_STORE_UNAVAILABLE',
      'Pinned policy public key must be 64 hexadecimal characters.',
    );
  }
  if (!HEX_128_REGEX.test(sigTrimmed)) {
    throw new PolicyEnvelopeError(
      'MALFORMED_SIGNATURE',
      'Policy Ed25519 signature must be 128 hexadecimal characters.',
    );
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubTrimmed, 'hex')]);
  const pubObj = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return crypto.verify(null, message, pubObj, Buffer.from(sigTrimmed, 'hex'));
}

const ALLOWED_OUTER_KEYS = new Set([
  'formatVersion',
  'signingDomain',
  'keyId',
  'payload',
  'signature',
]);
const ALLOWED_PAYLOAD_KEYS = new Set([
  'envelopeId',
  'policyId',
  'policyVersion',
  'sequence',
  'organizationId',
  'scope',
  'deviceId',
  'policyHash',
  'configuration',
  'compiledAt',
  'issuedAt',
  'rollback',
]);
const ALLOWED_ROLLBACK_KEYS = new Set(['targetPolicyVersion', 'previousPolicyVersion', 'reason']);

function isValidRfc3339(value: unknown): value is string {
  if (typeof value !== 'string' || !value.trim()) return false;
  const isoRegex = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
  if (!isoRegex.test(value)) return false;
  return !Number.isNaN(Date.parse(value));
}

/**
 * Full verify-before-parse verification matching the Rust agent state machine identically.
 */
export function verifyPolicyEnvelopeJson(
  rawJson: string,
  trustStore: PolicyTrustStore,
  audience: PolicyAudience,
  replayState: PolicyReplayState | null,
  mode: PolicyVerificationMode,
): VerifiedPolicyEnvelope {
  rejectDuplicateJsonKeys(rawJson);

  let parsedOuter: unknown;
  try {
    parsedOuter = JSON.parse(rawJson);
  } catch {
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Envelope JSON is malformed.');
  }

  if (parsedOuter === null || typeof parsedOuter !== 'object' || Array.isArray(parsedOuter)) {
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'Envelope root must be a JSON object.');
  }

  const outerObj = parsedOuter as Record<string, unknown>;
  for (const key of Object.keys(outerObj)) {
    if (!ALLOWED_OUTER_KEYS.has(key)) {
      throw new PolicyEnvelopeError(
        'INVALID_ENVELOPE',
        `Unknown field '${key}' in signed policy envelope.`,
      );
    }
  }

  const formatVersion = outerObj['formatVersion'];
  if (typeof formatVersion !== 'number' || !Number.isInteger(formatVersion)) {
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'formatVersion must be an integer.');
  }
  if (formatVersion !== POLICY_ENVELOPE_FORMAT_V1) {
    throw new PolicyEnvelopeError(
      'UNSUPPORTED_ENVELOPE_VERSION',
      `Unsupported policy envelope formatVersion: ${formatVersion}.`,
    );
  }

  const signingDomain = outerObj['signingDomain'];
  if (signingDomain !== POLICY_ENVELOPE_DOMAIN_V1) {
    throw new PolicyEnvelopeError(
      'INVALID_SIGNING_DOMAIN',
      `Invalid signingDomain '${String(signingDomain)}'.`,
    );
  }

  const keyId = outerObj['keyId'];
  const payloadStr = outerObj['payload'];
  const signature = outerObj['signature'];

  if (typeof keyId !== 'string') {
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'keyId must be a string.');
  }
  validatePolicyKeyId(keyId);

  if (typeof payloadStr !== 'string' || payloadStr.length === 0) {
    throw new PolicyEnvelopeError('INVALID_ENVELOPE', 'payload must be a non-empty JSON string.');
  }
  if (typeof signature !== 'string') {
    throw new PolicyEnvelopeError('MALFORMED_SIGNATURE', 'signature must be a hex string.');
  }

  // Trust store fail-closed checks (revocation takes strict precedence)
  if (!trustStore || Object.keys(trustStore.trustedKeys).length === 0) {
    throw new PolicyEnvelopeError(
      'TRUST_STORE_UNAVAILABLE',
      'Policy trust store contains no pinned verification keys.',
    );
  }
  if (trustStore.revokedKeyIds.has(keyId)) {
    throw new PolicyEnvelopeError(
      'REVOKED_SIGNING_KEY',
      `Policy signing key '${keyId}' is revoked.`,
    );
  }
  const pinnedPublicKeyHex = trustStore.trustedKeys[keyId];
  if (!pinnedPublicKeyHex) {
    throw new PolicyEnvelopeError(
      'UNTRUSTED_SIGNING_KEY',
      `Policy signing key '${keyId}' is not pinned in the trust store.`,
    );
  }

  // Verify Ed25519 signature over raw UTF-8 bytes of payload BEFORE parsing payload JSON
  const signingMessage = buildPolicySigningMessage(
    formatVersion,
    keyId,
    Buffer.from(payloadStr, 'utf8'),
  );
  const sigValid = verifyEd25519RawHex(pinnedPublicKeyHex, signingMessage, signature);
  if (!sigValid) {
    throw new PolicyEnvelopeError('INVALID_SIGNATURE', 'Ed25519 signature verification failed.');
  }

  // Parse inner payload ONLY after cryptographic verification succeeded
  rejectDuplicateJsonKeys(payloadStr);
  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(payloadStr);
  } catch {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'Signed policy payload is not valid JSON.');
  }
  if (parsedPayload === null || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'Signed policy payload must be a JSON object.');
  }

  const p = parsedPayload as Record<string, unknown>;
  for (const key of Object.keys(p)) {
    if (!ALLOWED_PAYLOAD_KEYS.has(key)) {
      throw new PolicyEnvelopeError('INVALID_SCHEMA', `Unknown field '${key}' in policy payload.`);
    }
  }

  if (typeof p['envelopeId'] !== 'string' || !p['envelopeId'].trim()) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'envelopeId must be a non-empty string.');
  }
  if (typeof p['policyId'] !== 'string' || !p['policyId'].trim()) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'policyId must be a non-empty string.');
  }
  if (
    typeof p['policyVersion'] !== 'number' ||
    !Number.isSafeInteger(p['policyVersion']) ||
    p['policyVersion'] < 0
  ) {
    throw new PolicyEnvelopeError(
      'INVALID_SCHEMA',
      'policyVersion must be a non-negative integer.',
    );
  }
  if (
    typeof p['sequence'] !== 'number' ||
    !Number.isSafeInteger(p['sequence']) ||
    p['sequence'] < 0
  ) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'sequence must be a non-negative integer.');
  }
  if (typeof p['organizationId'] !== 'string' || !p['organizationId'].trim()) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'organizationId must be a non-empty string.');
  }
  if (p['scope'] !== 'DEVICE' && p['scope'] !== 'ORGANIZATION') {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'scope must be DEVICE or ORGANIZATION.');
  }
  if (!isValidRfc3339(p['compiledAt']) || !isValidRfc3339(p['issuedAt'])) {
    throw new PolicyEnvelopeError(
      'INVALID_SCHEMA',
      'compiledAt and issuedAt must be valid RFC 3339 timestamps.',
    );
  }
  if (typeof p['policyHash'] !== 'string' || !HEX_64_REGEX.test(p['policyHash'])) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'policyHash must be 64 hex characters.');
  }
  if (
    p['configuration'] === null ||
    typeof p['configuration'] !== 'object' ||
    Array.isArray(p['configuration'])
  ) {
    throw new PolicyEnvelopeError('INVALID_SCHEMA', 'configuration must be a JSON object.');
  }

  const configuration = p['configuration'] as Record<string, unknown>;
  const computedHash = computePolicyConfigurationHash(configuration);
  if (computedHash !== p['policyHash'].toLowerCase()) {
    throw new PolicyEnvelopeError(
      'PAYLOAD_HASH_MISMATCH',
      `Configuration hash mismatch: expected ${p['policyHash']}, computed ${computedHash}.`,
    );
  }

  // Audience verification
  if (p['organizationId'] !== audience.expectedOrganizationId) {
    throw new PolicyEnvelopeError(
      'AUDIENCE_MISMATCH',
      `Policy organizationId '${p['organizationId']}' does not match device organization.`,
    );
  }
  if (p['scope'] === 'DEVICE') {
    if (typeof p['deviceId'] !== 'string' || p['deviceId'] !== audience.expectedDeviceId) {
      throw new PolicyEnvelopeError(
        'AUDIENCE_MISMATCH',
        'DEVICE-scoped policy deviceId does not match this endpoint.',
      );
    }
  } else if (p['deviceId'] !== undefined) {
    throw new PolicyEnvelopeError(
      'AUDIENCE_MISMATCH',
      'ORGANIZATION-scoped policy must not specify deviceId.',
    );
  }

  // Validate optional rollback structure
  let rollback: PolicyRollbackAuthorization | undefined;
  if (p['rollback'] !== undefined) {
    if (
      p['rollback'] === null ||
      typeof p['rollback'] !== 'object' ||
      Array.isArray(p['rollback'])
    ) {
      throw new PolicyEnvelopeError('UNAUTHORIZED_ROLLBACK', 'rollback field must be an object.');
    }
    const rb = p['rollback'] as Record<string, unknown>;
    for (const k of Object.keys(rb)) {
      if (!ALLOWED_ROLLBACK_KEYS.has(k)) {
        throw new PolicyEnvelopeError('UNAUTHORIZED_ROLLBACK', `Unknown rollback field '${k}'.`);
      }
    }
    if (
      typeof rb['targetPolicyVersion'] !== 'number' ||
      !Number.isSafeInteger(rb['targetPolicyVersion']) ||
      rb['targetPolicyVersion'] < 0
    ) {
      throw new PolicyEnvelopeError(
        'UNAUTHORIZED_ROLLBACK',
        'rollback.targetPolicyVersion must be a non-negative integer.',
      );
    }
    if (typeof rb['reason'] !== 'string' || !rb['reason'].trim()) {
      throw new PolicyEnvelopeError('UNAUTHORIZED_ROLLBACK', 'rollback.reason must be non-empty.');
    }
    if (
      rb['previousPolicyVersion'] !== undefined &&
      (typeof rb['previousPolicyVersion'] !== 'number' ||
        !Number.isSafeInteger(rb['previousPolicyVersion']) ||
        rb['previousPolicyVersion'] < 0)
    ) {
      throw new PolicyEnvelopeError(
        'UNAUTHORIZED_ROLLBACK',
        'rollback.previousPolicyVersion must be a non-negative integer when provided.',
      );
    }
    if (rb['targetPolicyVersion'] !== p['policyVersion']) {
      throw new PolicyEnvelopeError(
        'UNAUTHORIZED_ROLLBACK',
        'rollback.targetPolicyVersion does not match payload policyVersion.',
      );
    }
    rollback = {
      targetPolicyVersion: rb['targetPolicyVersion'],
      ...(rb['previousPolicyVersion'] !== undefined
        ? { previousPolicyVersion: rb['previousPolicyVersion'] }
        : {}),
      reason: rb['reason'],
    };
  }

  const sequence = p['sequence'];
  const policyVersion = p['policyVersion'];
  const envelopeId = p['envelopeId'];
  const policyHash = p['policyHash'].toLowerCase();

  let isAuthorizedRollback = false;
  let isIdempotentRedelivery = false;

  if (mode === 'OFFLINE_BOOT_RESTORE') {
    if (replayState) {
      if (sequence < replayState.lastAcceptedSequence) {
        throw new PolicyEnvelopeError(
          'REPLAY_DETECTED',
          `Cached boot policy sequence ${sequence} is older than persisted floor ${replayState.lastAcceptedSequence}.`,
        );
      }
      if (
        sequence !== replayState.lastAcceptedSequence ||
        envelopeId !== replayState.lastEnvelopeId ||
        policyHash !== replayState.lastPolicyHash
      ) {
        throw new PolicyEnvelopeError(
          'REPLAY_DETECTED',
          'Cached boot policy envelope does not match persisted replay state.',
        );
      }
    }
  } else if (replayState) {
    if (sequence < replayState.lastAcceptedSequence) {
      throw new PolicyEnvelopeError(
        'REPLAY_DETECTED',
        `Rejected stale policy envelope sequence ${sequence} (< ${replayState.lastAcceptedSequence}).`,
      );
    }
    if (sequence === replayState.lastAcceptedSequence) {
      if (envelopeId === replayState.lastEnvelopeId && policyHash === replayState.lastPolicyHash) {
        isIdempotentRedelivery = true;
      } else {
        throw new PolicyEnvelopeError(
          'REPLAY_DETECTED',
          `Conflicting policy envelope at already-accepted sequence ${sequence}.`,
        );
      }
    } else if (policyVersion < replayState.lastAcceptedPolicyVersion) {
      if (!rollback) {
        throw new PolicyEnvelopeError(
          'UNAUTHORIZED_ROLLBACK',
          `Policy version decrement (${replayState.lastAcceptedPolicyVersion} -> ${policyVersion}) requires signed rollback authorization.`,
        );
      }
      if (
        rollback.previousPolicyVersion !== undefined &&
        rollback.previousPolicyVersion !== replayState.lastAcceptedPolicyVersion
      ) {
        throw new PolicyEnvelopeError(
          'UNAUTHORIZED_ROLLBACK',
          `Rollback previousPolicyVersion (${rollback.previousPolicyVersion}) does not match active version (${replayState.lastAcceptedPolicyVersion}).`,
        );
      }
      isAuthorizedRollback = true;
    }
  }

  const envelope: SignedPolicyEnvelope = {
    formatVersion: POLICY_ENVELOPE_FORMAT_V1,
    signingDomain: POLICY_ENVELOPE_DOMAIN_V1,
    keyId,
    payload: payloadStr,
    signature: signature.toLowerCase(),
  };

  const payload: PolicyEnvelopePayload = {
    envelopeId,
    policyId: p['policyId'],
    policyVersion,
    sequence,
    organizationId: p['organizationId'],
    scope: p['scope'],
    ...(p['scope'] === 'DEVICE' ? { deviceId: p['deviceId'] as string } : {}),
    policyHash,
    configuration,
    compiledAt: p['compiledAt'],
    issuedAt: p['issuedAt'],
    ...(rollback ? { rollback } : {}),
  };

  return {
    keyId,
    envelope,
    payload,
    isAuthorizedRollback,
    isIdempotentRedelivery,
  };
}
