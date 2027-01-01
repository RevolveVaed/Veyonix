/**
 * Veyonix Signed Trust Bundle & Provisioning Protocol
 * (`VEYONIX-TRUST-BUNDLE-V1` / `VEYONIX-TRUST-PROVISIONING-V1`)
 *
 * Deterministic cross-language canonicalization, signing, and 10-step fail-closed
 * verification matching the native Rust endpoint agent (`veyonix-policy::trust_bundle`)
 * byte-for-byte.
 *
 * Trust Domain Isolation:
 * - Strictly separate from `VEYONIX-POLICY-ENVELOPE-V1` (operational policy signing),
 *   `VEYONIX-UPDATE-MANIFEST-V1` (agent release signing), and `veyonix-auth-v1` (device auth).
 * - Only Trust Anchors (root keys) may sign trust bundles. Ordinary policy signing keys
 *   are NEVER accepted as trust-bundle issuers.
 */
import * as crypto from 'node:crypto';
import {
  TRUST_BUNDLE_DOMAIN_V1,
  TRUST_BUNDLE_FORMAT_V1,
  TRUST_PROVISIONING_ARTIFACT_V1,
  type SignedTrustBundleEnvelope,
  type TrustBundlePayload,
  type TrustBundleScope,
  type TrustKeyLifecycleStatus,
  type TrustPolicySigningKeyEntry,
  type TrustProvisioningArtifact,
  type TrustRootAnchorEntry,
} from '@veyonix/shared-types';
import {
  canonicalJsonStringify,
  rejectDuplicateJsonKeys,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
  type PolicyTrustStore,
} from './PolicyEnvelopeCrypto';

export { TRUST_BUNDLE_DOMAIN_V1, TRUST_BUNDLE_FORMAT_V1, TRUST_PROVISIONING_ARTIFACT_V1 };
export type {
  SignedTrustBundleEnvelope,
  TrustBundlePayload,
  TrustBundleScope,
  TrustKeyLifecycleStatus,
  TrustPolicySigningKeyEntry,
  TrustProvisioningArtifact,
  TrustRootAnchorEntry,
};

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;
const HEX_128_REGEX = /^[0-9a-fA-F]{128}$/;
const ISO_RFC3339_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const VALID_KEY_STATUSES = new Set<TrustKeyLifecycleStatus>([
  'ACTIVE',
  'NEXT',
  'RETIRED',
  'REVOKED',
]);
const MIN_PLAUSIBLE_EPOCH_MS = Date.UTC(2025, 0, 1, 0, 0, 0);

export const DEFAULT_CLOCK_SKEW_TOLERANCE_SECS = 300;

export type TrustBundleErrorCode =
  | 'TRUST_ANCHOR_UNAVAILABLE'
  | 'UNSUPPORTED_BUNDLE_VERSION'
  | 'INVALID_SIGNING_DOMAIN'
  | 'UNTRUSTED_TRUST_ANCHOR'
  | 'REVOKED_TRUST_ANCHOR'
  | 'MALFORMED_SIGNATURE'
  | 'INVALID_SIGNATURE'
  | 'DUPLICATE_JSON_FIELD'
  | 'INVALID_BUNDLE_ENVELOPE'
  | 'INVALID_BUNDLE_SCHEMA'
  | 'KEY_ROLE_SEPARATION_VIOLATION'
  | 'NO_ACTIVE_TRUST_ANCHOR'
  | 'AUDIENCE_MISMATCH'
  | 'BUNDLE_ROLLBACK_DETECTED'
  | 'BUNDLE_EQUIVOCATION'
  | 'BUNDLE_EXPIRED'
  | 'BUNDLE_NOT_YET_VALID'
  | 'INVALID_PROVISIONING_ARTIFACT'
  | 'TRUST_ALREADY_PROVISIONED';

export class TrustBundleError extends Error {
  constructor(
    public readonly code: TrustBundleErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'TrustBundleError';
  }
}

export interface TrustAnchorState {
  trustAnchors: Record<string, string>;
  revokedRootKeyIds: Set<string>;
  activeBundleVersion: number;
  activeBundleId: string | null;
  activeBundleSha256: string | null;
  policySigningKeys: Record<string, TrustPolicySigningKeyEntry>;
  revokedPolicyKeyIds: Set<string>;
  highestObservedIssuedAt: string | null;
}

export interface TrustBundleAudience {
  expectedOrganizationId: string;
}

export type TrustVerificationMode = 'LIVE_SYNC' | 'OFFLINE_BOOT_RESTORE';

export interface TrustVerificationOptions {
  /** Override wall-clock time (ms since epoch) for deterministic tests; `null` simulates unavailable clock. */
  nowMs?: number | null;
  clockSkewToleranceSecs?: number;
}

export interface VerifiedTrustBundle {
  issuerKeyId: string;
  envelope: SignedTrustBundleEnvelope;
  payload: TrustBundlePayload;
  payloadSha256: string;
  isIdempotentRedelivery: boolean;
  staleOfflineGrace: boolean;
  clockRollbackSuspected: boolean;
  nextTrustState: TrustAnchorState;
  derivedPolicyTrustStore: PolicyTrustStore;
}

function validateKeyIdStrict(keyId: string, label: string): void {
  try {
    validatePolicyKeyId(keyId);
  } catch {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      `Invalid ${label} format (length=${keyId.length}).`,
    );
  }
}

function isValidRfc3339(value: unknown): value is string {
  if (typeof value !== 'string' || !value.trim()) return false;
  if (!ISO_RFC3339_REGEX.test(value)) return false;
  return !Number.isNaN(Date.parse(value));
}

export function computePublicKeyFingerprint(publicKeyHex: string): string {
  const normalized = publicKeyHex.trim().toLowerCase();
  if (!HEX_64_REGEX.test(normalized)) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      'Ed25519 public key must be 64 hexadecimal characters.',
    );
  }
  return crypto.createHash('sha256').update(Buffer.from(normalized, 'hex')).digest('hex');
}

/**
 * Constructs the exact domain-separated, length-prefixed Ed25519 signing message:
 *
 *   "VEYONIX-TRUST-BUNDLE-V1" (23 ASCII bytes)
 *   || formatVersion (u32 big-endian)
 *   || len(issuerKeyId_utf8) (u32 big-endian) || issuerKeyId_utf8
 *   || len(payload_utf8) (u32 big-endian) || payload_utf8
 */
export function buildTrustBundleSigningMessage(
  formatVersion: number,
  issuerKeyId: string,
  payloadBytes: Buffer,
): Buffer {
  if (!Number.isInteger(formatVersion) || formatVersion < 0 || formatVersion > 0xffffffff) {
    throw new TrustBundleError(
      'UNSUPPORTED_BUNDLE_VERSION',
      `Invalid trust bundle formatVersion: ${formatVersion}`,
    );
  }
  validateKeyIdStrict(issuerKeyId, 'issuerKeyId');

  const domainBuf = Buffer.from(TRUST_BUNDLE_DOMAIN_V1, 'ascii');
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32BE(formatVersion, 0);

  const keyIdBuf = Buffer.from(issuerKeyId, 'utf8');
  const keyIdLenBuf = Buffer.alloc(4);
  keyIdLenBuf.writeUInt32BE(keyIdBuf.length, 0);

  const payloadLenBuf = Buffer.alloc(4);
  payloadLenBuf.writeUInt32BE(payloadBytes.length, 0);

  return Buffer.concat([domainBuf, versionBuf, keyIdLenBuf, keyIdBuf, payloadLenBuf, payloadBytes]);
}

function validateKeyEntry(raw: unknown, label: string): TrustRootAnchorEntry {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', `${label} entry must be an object.`);
  }
  const obj = raw as Record<string, unknown>;
  const allowed = new Set([
    'keyId',
    'publicKeyHex',
    'status',
    'notBefore',
    'notAfter',
    'revokedAt',
    'revocationReason',
  ]);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        `Unknown field '${k}' in ${label} entry.`,
      );
    }
  }
  if (typeof obj['keyId'] !== 'string') {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', `${label}.keyId must be a string.`);
  }
  validateKeyIdStrict(obj['keyId'], `${label}.keyId`);

  if (typeof obj['publicKeyHex'] !== 'string' || !HEX_64_REGEX.test(obj['publicKeyHex'].trim())) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      `${label}.publicKeyHex must be 64 hexadecimal characters.`,
    );
  }
  const status = obj['status'] as TrustKeyLifecycleStatus;
  if (typeof status !== 'string' || !VALID_KEY_STATUSES.has(status)) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      `${label}.status must be ACTIVE, NEXT, RETIRED, or REVOKED.`,
    );
  }

  let notBefore: string | undefined;
  let notAfter: string | undefined;
  let revokedAt: string | undefined;
  let revocationReason: string | undefined;

  if (obj['notBefore'] !== undefined) {
    if (!isValidRfc3339(obj['notBefore'])) {
      throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', `${label}.notBefore must be RFC 3339.`);
    }
    notBefore = obj['notBefore'];
  }
  if (obj['notAfter'] !== undefined) {
    if (!isValidRfc3339(obj['notAfter'])) {
      throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', `${label}.notAfter must be RFC 3339.`);
    }
    notAfter = obj['notAfter'];
  }
  if (notBefore && notAfter && Date.parse(notAfter) <= Date.parse(notBefore)) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      `${label}.notAfter must be strictly later than notBefore.`,
    );
  }
  if (obj['revokedAt'] !== undefined) {
    if (!isValidRfc3339(obj['revokedAt'])) {
      throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', `${label}.revokedAt must be RFC 3339.`);
    }
    revokedAt = obj['revokedAt'];
  }
  if (obj['revocationReason'] !== undefined) {
    if (typeof obj['revocationReason'] !== 'string' || obj['revocationReason'].length > 500) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        `${label}.revocationReason must be a string <= 500 chars.`,
      );
    }
    revocationReason = obj['revocationReason'];
  }

  return {
    keyId: obj['keyId'],
    publicKeyHex: obj['publicKeyHex'].trim().toLowerCase(),
    status,
    ...(notBefore ? { notBefore } : {}),
    ...(notAfter ? { notAfter } : {}),
    ...(revokedAt ? { revokedAt } : {}),
    ...(revocationReason ? { revocationReason } : {}),
  };
}

function validateAndNormalizePayload(raw: unknown): TrustBundlePayload {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      'Trust bundle payload must be a JSON object.',
    );
  }
  const p = raw as Record<string, unknown>;
  const allowedPayloadKeys = new Set([
    'bundleId',
    'bundleVersion',
    'scope',
    'organizationId',
    'issuedAt',
    'expiresAt',
    'rootAnchors',
    'revokedRootKeyIds',
    'policySigningKeys',
    'revokedPolicyKeyIds',
  ]);
  for (const key of Object.keys(p)) {
    if (!allowedPayloadKeys.has(key)) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        `Unknown field '${key}' in trust bundle payload.`,
      );
    }
  }

  if (typeof p['bundleId'] !== 'string' || !p['bundleId'].trim() || p['bundleId'].length > 128) {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', 'bundleId must be a non-empty string.');
  }
  if (
    typeof p['bundleVersion'] !== 'number' ||
    !Number.isSafeInteger(p['bundleVersion']) ||
    p['bundleVersion'] < 1
  ) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      'bundleVersion must be a positive integer >= 1.',
    );
  }
  if (p['scope'] !== 'ORGANIZATION' && p['scope'] !== 'GLOBAL') {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', 'scope must be ORGANIZATION or GLOBAL.');
  }
  if (p['scope'] === 'ORGANIZATION') {
    if (
      typeof p['organizationId'] !== 'string' ||
      !p['organizationId'].trim() ||
      p['organizationId'].length > 128
    ) {
      throw new TrustBundleError(
        'AUDIENCE_MISMATCH',
        'ORGANIZATION-scoped trust bundle requires non-empty organizationId.',
      );
    }
  } else if (p['organizationId'] !== undefined) {
    throw new TrustBundleError(
      'AUDIENCE_MISMATCH',
      'GLOBAL-scoped trust bundle must not specify organizationId.',
    );
  }

  if (!isValidRfc3339(p['issuedAt'])) {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', 'issuedAt must be valid RFC 3339.');
  }
  let expiresAt: string | undefined;
  if (p['expiresAt'] !== undefined) {
    if (!isValidRfc3339(p['expiresAt'])) {
      throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', 'expiresAt must be valid RFC 3339.');
    }
    if (Date.parse(p['expiresAt']) <= Date.parse(p['issuedAt'])) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        'expiresAt must be strictly later than issuedAt.',
      );
    }
    expiresAt = p['expiresAt'];
  }

  if (!Array.isArray(p['rootAnchors']) || p['rootAnchors'].length === 0) {
    throw new TrustBundleError(
      'NO_ACTIVE_TRUST_ANCHOR',
      'Trust bundle must declare at least one root anchor.',
    );
  }
  if (!Array.isArray(p['policySigningKeys'])) {
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', 'policySigningKeys must be an array.');
  }
  if (!Array.isArray(p['revokedRootKeyIds']) || !Array.isArray(p['revokedPolicyKeyIds'])) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      'revokedRootKeyIds and revokedPolicyKeyIds must be arrays.',
    );
  }

  const rootAnchors: TrustRootAnchorEntry[] = [];
  const rootKeyIds = new Set<string>();
  const rootPubKeys = new Set<string>();
  for (const item of p['rootAnchors']) {
    const entry = validateKeyEntry(item, 'rootAnchors');
    if (rootKeyIds.has(entry.keyId)) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        `Duplicate root anchor keyId '${entry.keyId}'.`,
      );
    }
    rootKeyIds.add(entry.keyId);
    rootPubKeys.add(entry.publicKeyHex);
    rootAnchors.push(entry);
  }

  const revokedRootKeyIds: string[] = [];
  const revokedRootSet = new Set<string>();
  for (const rawId of p['revokedRootKeyIds']) {
    if (typeof rawId !== 'string') {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        'revokedRootKeyIds entries must be strings.',
      );
    }
    validateKeyIdStrict(rawId, 'revokedRootKeyIds');
    if (!revokedRootSet.has(rawId)) {
      revokedRootSet.add(rawId);
      revokedRootKeyIds.push(rawId);
    }
  }

  const policySigningKeys: TrustPolicySigningKeyEntry[] = [];
  const policyKeyIds = new Set<string>();
  for (const item of p['policySigningKeys']) {
    const entry = validateKeyEntry(item, 'policySigningKeys');
    if (policyKeyIds.has(entry.keyId)) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        `Duplicate policy signing keyId '${entry.keyId}'.`,
      );
    }
    if (rootKeyIds.has(entry.keyId) || rootPubKeys.has(entry.publicKeyHex)) {
      throw new TrustBundleError(
        'KEY_ROLE_SEPARATION_VIOLATION',
        `Key '${entry.keyId}' violates strict separation between trust anchors and policy signing keys.`,
      );
    }
    policyKeyIds.add(entry.keyId);
    policySigningKeys.push(entry);
  }

  const revokedPolicyKeyIds: string[] = [];
  const revokedPolicySet = new Set<string>();
  for (const rawId of p['revokedPolicyKeyIds']) {
    if (typeof rawId !== 'string') {
      throw new TrustBundleError(
        'INVALID_BUNDLE_SCHEMA',
        'revokedPolicyKeyIds entries must be strings.',
      );
    }
    validateKeyIdStrict(rawId, 'revokedPolicyKeyIds');
    if (!revokedPolicySet.has(rawId)) {
      revokedPolicySet.add(rawId);
      revokedPolicyKeyIds.push(rawId);
    }
  }

  // Safety invariant: bundle MUST retain at least one ACTIVE non-revoked trust anchor
  const activeRoots = rootAnchors.filter(
    (r) => r.status === 'ACTIVE' && !revokedRootSet.has(r.keyId),
  );
  if (activeRoots.length === 0) {
    throw new TrustBundleError(
      'NO_ACTIVE_TRUST_ANCHOR',
      'Trust bundle would leave zero active non-revoked trust anchors.',
    );
  }

  return {
    bundleId: p['bundleId'],
    bundleVersion: p['bundleVersion'],
    scope: p['scope'],
    ...(p['scope'] === 'ORGANIZATION' ? { organizationId: p['organizationId'] as string } : {}),
    issuedAt: p['issuedAt'],
    ...(expiresAt ? { expiresAt } : {}),
    rootAnchors,
    revokedRootKeyIds,
    policySigningKeys,
    revokedPolicyKeyIds,
  };
}

export interface SignTrustBundleInput {
  issuerKeyId: string;
  signingKey: ParsedEd25519SigningKey;
  payload: TrustBundlePayload;
}

export interface PreparedTrustBundleSigningData {
  issuerKeyId: string;
  canonicalPayload: string;
  payloadSha256: string;
  signingMessage: Buffer;
}

/**
 * Validates and deterministically canonicalizes a `TrustBundlePayload`, returning
 * the exact `VEYONIX-TRUST-BUNDLE-V1` transcript without requiring private key material
 * (T0M.31 async provider boundary).
 */
export function prepareTrustBundleForSigning(input: {
  issuerKeyId: string;
  payload: TrustBundlePayload;
}): PreparedTrustBundleSigningData {
  validateKeyIdStrict(input.issuerKeyId, 'issuerKeyId');
  const normalizedPayload = validateAndNormalizePayload(input.payload);
  const canonicalPayload = canonicalJsonStringify(normalizedPayload);
  const payloadBuf = Buffer.from(canonicalPayload, 'utf8');
  const payloadSha256 = crypto.createHash('sha256').update(payloadBuf).digest('hex');

  const signingMessage = buildTrustBundleSigningMessage(
    TRUST_BUNDLE_FORMAT_V1,
    input.issuerKeyId,
    payloadBuf,
  );

  return {
    issuerKeyId: input.issuerKeyId,
    canonicalPayload,
    payloadSha256,
    signingMessage,
  };
}

export function assembleSignedTrustBundleEnvelope(params: {
  issuerKeyId: string;
  canonicalPayload: string;
  signatureHex: string;
}): SignedTrustBundleEnvelope {
  return {
    formatVersion: TRUST_BUNDLE_FORMAT_V1,
    signingDomain: TRUST_BUNDLE_DOMAIN_V1,
    issuerKeyId: params.issuerKeyId,
    payload: params.canonicalPayload,
    signature: params.signatureHex,
  };
}

export function signTrustBundleEnvelope(input: SignTrustBundleInput): {
  envelope: SignedTrustBundleEnvelope;
  payloadSha256: string;
} {
  const prepared = prepareTrustBundleForSigning({
    issuerKeyId: input.issuerKeyId,
    payload: input.payload,
  });
  const signatureHex = crypto
    .sign(null, prepared.signingMessage, input.signingKey.privateKeyObject)
    .toString('hex');

  return {
    envelope: assembleSignedTrustBundleEnvelope({
      issuerKeyId: prepared.issuerKeyId,
      canonicalPayload: prepared.canonicalPayload,
      signatureHex,
    }),
    payloadSha256: prepared.payloadSha256,
  };
}

function verifyEd25519RawHex(publicKeyHex: string, message: Buffer, signatureHex: string): boolean {
  const pubTrimmed = publicKeyHex.trim();
  const sigTrimmed = signatureHex.trim();
  if (!HEX_64_REGEX.test(pubTrimmed)) {
    throw new TrustBundleError(
      'TRUST_ANCHOR_UNAVAILABLE',
      'Pinned trust anchor public key must be 64 hexadecimal characters.',
    );
  }
  if (!HEX_128_REGEX.test(sigTrimmed)) {
    throw new TrustBundleError(
      'MALFORMED_SIGNATURE',
      'Trust bundle Ed25519 signature must be 128 hexadecimal characters.',
    );
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubTrimmed, 'hex')]);
  const pubObj = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return crypto.verify(null, message, pubObj, Buffer.from(sigTrimmed, 'hex'));
}

export function derivePolicyTrustStoreFromState(state: TrustAnchorState): PolicyTrustStore {
  const trustedKeys: Record<string, string> = {};
  const revokedKeyIds = new Set<string>(state.revokedPolicyKeyIds);

  for (const [keyId, entry] of Object.entries(state.policySigningKeys)) {
    if (entry.status === 'REVOKED') {
      revokedKeyIds.add(keyId);
      continue;
    }
    if (!revokedKeyIds.has(keyId) && (entry.status === 'ACTIVE' || entry.status === 'NEXT')) {
      trustedKeys[keyId] = entry.publicKeyHex.toLowerCase();
    }
  }

  return { trustedKeys, revokedKeyIds };
}

/**
 * Full 10-step verify-before-parse verification of a `VEYONIX-TRUST-BUNDLE-V1` JSON envelope.
 * Matches Rust `veyonix_policy::trust_bundle::verify_signed_trust_bundle_json` identically.
 */
export function verifyTrustBundleEnvelopeJson(
  rawJson: string,
  currentTrustState: TrustAnchorState,
  audience: TrustBundleAudience,
  mode: TrustVerificationMode,
  options: TrustVerificationOptions = {},
): VerifiedTrustBundle {
  try {
    rejectDuplicateJsonKeys(rawJson);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Duplicate JSON field.';
    if (msg.includes('Duplicate JSON object key')) {
      throw new TrustBundleError('DUPLICATE_JSON_FIELD', msg);
    }
    throw new TrustBundleError('INVALID_BUNDLE_ENVELOPE', msg);
  }

  let parsedOuter: unknown;
  try {
    parsedOuter = JSON.parse(rawJson);
  } catch {
    throw new TrustBundleError('INVALID_BUNDLE_ENVELOPE', 'Trust bundle JSON is malformed.');
  }
  if (parsedOuter === null || typeof parsedOuter !== 'object' || Array.isArray(parsedOuter)) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_ENVELOPE',
      'Trust bundle envelope root must be a JSON object.',
    );
  }

  const outerObj = parsedOuter as Record<string, unknown>;
  const allowedOuter = new Set([
    'formatVersion',
    'signingDomain',
    'issuerKeyId',
    'payload',
    'signature',
  ]);
  for (const key of Object.keys(outerObj)) {
    if (!allowedOuter.has(key)) {
      throw new TrustBundleError(
        'INVALID_BUNDLE_ENVELOPE',
        `Unknown field '${key}' in signed trust bundle envelope.`,
      );
    }
  }

  const formatVersion = outerObj['formatVersion'];
  if (typeof formatVersion !== 'number' || !Number.isInteger(formatVersion)) {
    throw new TrustBundleError('INVALID_BUNDLE_ENVELOPE', 'formatVersion must be an integer.');
  }
  if (formatVersion !== TRUST_BUNDLE_FORMAT_V1) {
    throw new TrustBundleError(
      'UNSUPPORTED_BUNDLE_VERSION',
      `Unsupported trust bundle formatVersion: ${formatVersion}.`,
    );
  }

  const signingDomain = outerObj['signingDomain'];
  if (signingDomain !== TRUST_BUNDLE_DOMAIN_V1) {
    throw new TrustBundleError(
      'INVALID_SIGNING_DOMAIN',
      `Invalid trust bundle signingDomain '${String(signingDomain)}'.`,
    );
  }

  const issuerKeyId = outerObj['issuerKeyId'];
  const payloadStr = outerObj['payload'];
  const signature = outerObj['signature'];

  if (typeof issuerKeyId !== 'string') {
    throw new TrustBundleError('INVALID_BUNDLE_ENVELOPE', 'issuerKeyId must be a string.');
  }
  validateKeyIdStrict(issuerKeyId, 'issuerKeyId');
  if (typeof payloadStr !== 'string' || payloadStr.length === 0) {
    throw new TrustBundleError(
      'INVALID_BUNDLE_ENVELOPE',
      'payload must be a non-empty JSON string.',
    );
  }
  if (typeof signature !== 'string') {
    throw new TrustBundleError('MALFORMED_SIGNATURE', 'signature must be a hex string.');
  }

  // Step 3: Resolve issuer strictly against established Trust Anchors (NEVER policy signing keys)
  if (!currentTrustState || Object.keys(currentTrustState.trustAnchors).length === 0) {
    throw new TrustBundleError(
      'TRUST_ANCHOR_UNAVAILABLE',
      'No provisioned trust anchors available to verify trust bundle.',
    );
  }
  if (currentTrustState.revokedRootKeyIds.has(issuerKeyId)) {
    throw new TrustBundleError(
      'REVOKED_TRUST_ANCHOR',
      `Trust bundle issuer '${issuerKeyId}' is a revoked trust anchor.`,
    );
  }
  const anchorPubHex = currentTrustState.trustAnchors[issuerKeyId];
  if (!anchorPubHex) {
    throw new TrustBundleError(
      'UNTRUSTED_TRUST_ANCHOR',
      `Trust bundle issuer '${issuerKeyId}' is not a pinned trust anchor.`,
    );
  }

  // Step 4: Verify Ed25519 signature over raw UTF-8 payload bytes BEFORE parsing payload
  const payloadBuf = Buffer.from(payloadStr, 'utf8');
  const signingMessage = buildTrustBundleSigningMessage(formatVersion, issuerKeyId, payloadBuf);
  const sigValid = verifyEd25519RawHex(anchorPubHex, signingMessage, signature);
  if (!sigValid) {
    throw new TrustBundleError(
      'INVALID_SIGNATURE',
      'Trust bundle Ed25519 signature verification failed.',
    );
  }

  // Step 5 & 6: Duplicate-key scan + strict schema + role separation validation
  try {
    rejectDuplicateJsonKeys(payloadStr);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Duplicate JSON field.';
    if (msg.includes('Duplicate JSON object key')) {
      throw new TrustBundleError('DUPLICATE_JSON_FIELD', msg);
    }
    throw new TrustBundleError('INVALID_BUNDLE_SCHEMA', msg);
  }

  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(payloadStr);
  } catch {
    throw new TrustBundleError(
      'INVALID_BUNDLE_SCHEMA',
      'Signed trust bundle payload is malformed.',
    );
  }
  const payload = validateAndNormalizePayload(parsedPayload);
  const payloadSha256 = crypto.createHash('sha256').update(payloadBuf).digest('hex');

  // Step 7: Audience binding
  if (
    payload.scope === 'ORGANIZATION' &&
    payload.organizationId !== audience.expectedOrganizationId
  ) {
    throw new TrustBundleError(
      'AUDIENCE_MISMATCH',
      `Trust bundle organizationId '${payload.organizationId}' does not match expected organization.`,
    );
  }

  // Step 8: Monotonic anti-rollback (strictly clock-independent!)
  let isIdempotentRedelivery = false;
  if (mode === 'OFFLINE_BOOT_RESTORE') {
    if (currentTrustState.activeBundleVersion > 0) {
      if (payload.bundleVersion < currentTrustState.activeBundleVersion) {
        throw new TrustBundleError(
          'BUNDLE_ROLLBACK_DETECTED',
          `Cached trust bundle version ${payload.bundleVersion} is older than persisted floor ${currentTrustState.activeBundleVersion}.`,
        );
      }
      if (
        payload.bundleVersion !== currentTrustState.activeBundleVersion ||
        (currentTrustState.activeBundleId &&
          payload.bundleId !== currentTrustState.activeBundleId) ||
        (currentTrustState.activeBundleSha256 &&
          payloadSha256 !== currentTrustState.activeBundleSha256)
      ) {
        throw new TrustBundleError(
          'BUNDLE_EQUIVOCATION',
          'Cached trust bundle does not match persisted monotonic trust state.',
        );
      }
    }
  } else if (currentTrustState.activeBundleVersion > 0) {
    if (payload.bundleVersion < currentTrustState.activeBundleVersion) {
      throw new TrustBundleError(
        'BUNDLE_ROLLBACK_DETECTED',
        `Rejected stale trust bundle version ${payload.bundleVersion} (< ${currentTrustState.activeBundleVersion}).`,
      );
    }
    if (payload.bundleVersion === currentTrustState.activeBundleVersion) {
      if (
        currentTrustState.activeBundleId === payload.bundleId &&
        currentTrustState.activeBundleSha256 === payloadSha256
      ) {
        isIdempotentRedelivery = true;
      } else {
        throw new TrustBundleError(
          'BUNDLE_EQUIVOCATION',
          `Conflicting trust bundle content at already-accepted bundleVersion ${payload.bundleVersion}.`,
        );
      }
    }
  }

  // Step 9: Explicit offline & clock semantics (DEF-024)
  const skewMs = (options.clockSkewToleranceSecs ?? DEFAULT_CLOCK_SKEW_TOLERANCE_SECS) * 1000;
  const nowMs = options.nowMs === undefined ? Date.now() : options.nowMs;
  const issuedMs = Date.parse(payload.issuedAt);
  const expiresMs = payload.expiresAt ? Date.parse(payload.expiresAt) : null;

  let clockRollbackSuspected = false;
  let staleOfflineGrace = false;

  if (nowMs === null || !Number.isFinite(nowMs) || nowMs < MIN_PLAUSIBLE_EPOCH_MS) {
    clockRollbackSuspected = true;
  } else if (currentTrustState.highestObservedIssuedAt) {
    const highWaterMs = Date.parse(currentTrustState.highestObservedIssuedAt);
    if (Number.isFinite(highWaterMs) && nowMs + skewMs < highWaterMs) {
      clockRollbackSuspected = true;
    }
  }

  if (mode === 'LIVE_SYNC') {
    if (nowMs !== null && Number.isFinite(nowMs) && !clockRollbackSuspected) {
      if (issuedMs > nowMs + skewMs) {
        throw new TrustBundleError(
          'BUNDLE_NOT_YET_VALID',
          `Trust bundle issuedAt '${payload.issuedAt}' is in the future beyond clock-skew tolerance.`,
        );
      }
      if (expiresMs !== null && nowMs - skewMs > expiresMs) {
        throw new TrustBundleError(
          'BUNDLE_EXPIRED',
          `Live trust bundle expired at '${payload.expiresAt}'.`,
        );
      }
    } else if (expiresMs !== null && nowMs !== null && nowMs - skewMs > expiresMs) {
      throw new TrustBundleError(
        'BUNDLE_EXPIRED',
        `Live trust bundle expired at '${payload.expiresAt}'.`,
      );
    }
  } else {
    // OFFLINE_BOOT_RESTORE: preserve LKG protection past expiresAt with explicit stale warning
    if (
      expiresMs !== null &&
      nowMs !== null &&
      Number.isFinite(nowMs) &&
      nowMs - skewMs > expiresMs
    ) {
      staleOfflineGrace = true;
    }
  }

  // Step 10: Compute next atomic trust state
  const nextRevokedRoots = new Set<string>([
    ...currentTrustState.revokedRootKeyIds,
    ...payload.revokedRootKeyIds,
  ]);
  const nextAnchors: Record<string, string> = {};
  for (const r of payload.rootAnchors) {
    if (r.status === 'REVOKED') {
      nextRevokedRoots.add(r.keyId);
      continue;
    }
    if (!nextRevokedRoots.has(r.keyId) && (r.status === 'ACTIVE' || r.status === 'NEXT')) {
      nextAnchors[r.keyId] = r.publicKeyHex.toLowerCase();
    }
  }
  if (Object.keys(nextAnchors).length === 0) {
    throw new TrustBundleError(
      'NO_ACTIVE_TRUST_ANCHOR',
      'Resulting trust state would contain zero active non-revoked trust anchors.',
    );
  }

  const nextRevokedPolicyKeys = new Set<string>([
    ...currentTrustState.revokedPolicyKeyIds,
    ...payload.revokedPolicyKeyIds,
  ]);
  const nextPolicySigningKeys: Record<string, TrustPolicySigningKeyEntry> = {};
  for (const pk of payload.policySigningKeys) {
    if (pk.status === 'REVOKED') {
      nextRevokedPolicyKeys.add(pk.keyId);
    }
    nextPolicySigningKeys[pk.keyId] = pk;
  }

  let nextHighWater = currentTrustState.highestObservedIssuedAt;
  if (!nextHighWater || issuedMs > Date.parse(nextHighWater)) {
    nextHighWater = payload.issuedAt;
  }

  const nextTrustState: TrustAnchorState = {
    trustAnchors: nextAnchors,
    revokedRootKeyIds: nextRevokedRoots,
    activeBundleVersion: payload.bundleVersion,
    activeBundleId: payload.bundleId,
    activeBundleSha256: payloadSha256,
    policySigningKeys: nextPolicySigningKeys,
    revokedPolicyKeyIds: nextRevokedPolicyKeys,
    highestObservedIssuedAt: nextHighWater,
  };

  const derivedPolicyTrustStore = derivePolicyTrustStoreFromState(nextTrustState);

  return {
    issuerKeyId,
    envelope: {
      formatVersion: TRUST_BUNDLE_FORMAT_V1,
      signingDomain: TRUST_BUNDLE_DOMAIN_V1,
      issuerKeyId,
      payload: payloadStr,
      signature: signature.toLowerCase(),
    },
    payload,
    payloadSha256,
    isIdempotentRedelivery,
    staleOfflineGrace,
    clockRollbackSuspected,
    nextTrustState,
    derivedPolicyTrustStore,
  };
}
