/**
 * Veyonix Production Ed25519 Signing-Key Custody Provider Architecture
 * (Mission VEYONIX-T0M.10 — DEF-027)
 *
 * Security invariants:
 * 1. Preserves RFC 8032 PureEdDSA (`Ed25519`) signing semantics and domain separation
 *    (`VEYONIX-POLICY-ENVELOPE-V1` and `VEYONIX-TRUST-BUNDLE-V1`) — NEVER silently
 *    downgrades or swaps to ECDSA, RSA, or incompatible Ed25519ph (HashEdDSA).
 * 2. Strict separation between development env/file providers (`LOCAL_DEV_ENV`) and
 *    production hardware/KMS/offline custody providers (`AWS_KMS`, `GCP_CLOUD_KMS`,
 *    `PKCS11_HSM`, `OFFLINE_CEREMONY`).
 * 3. Production providers NEVER fall back to local/dev file-based signing on outage;
 *    they fail CLOSED with HTTP 503 (`SIGNING_PROVIDER_UNAVAILABLE`).
 * 4. Enforces provider-verified constraints (e.g., AWS KMS `ECC_NIST_EDWARDS25519` +
 *    `ED25519_SHA_512` `MessageType: RAW` 4,096-byte ceiling) explicitly rather than
 *    silently truncating or switching signing algorithms.
 * 5. Cryptographically self-verifies every external KMS/HSM signature against the
 *    key's pinned Ed25519 public key before returning it.
 */
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import { AppError } from '@shared/errors/AppError';
import {
  isTestOrDevKeyId,
  loadEd25519PrivateKeyFromFile,
  parseEd25519PrivateKey,
  RFC8032_TEST_PUBLIC_KEYS,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
} from './PolicyEnvelopeCrypto';
import { computePublicKeyFingerprint } from './TrustBundleCrypto';
import { scrubSecretString } from '@shared/security/secret-redaction';

export { isTestOrDevKeyId, RFC8032_TEST_PUBLIC_KEYS };

export type SigningProviderKind =
  'LOCAL_DEV_ENV' | 'AWS_KMS' | 'GCP_CLOUD_KMS' | 'PKCS11_HSM' | 'OFFLINE_CEREMONY';

export type SigningKeyRole = 'POLICY_SIGNING' | 'TRUST_ANCHOR';

export type SigningProviderStatus =
  'HEALTHY' | 'UNINITIALIZED' | 'UNAVAILABLE' | 'REVOKED' | 'OFFLINE_ONLY';

export type SigningErrorCode =
  | 'SIGNING_PROVIDER_UNAVAILABLE'
  | 'SIGNING_PROVIDER_TIMEOUT'
  | 'SIGNING_PROVIDER_CANCELLED'
  | 'SIGNING_PROVIDER_UNINITIALIZED'
  | 'SIGNING_PROVIDER_KEY_REVOKED'
  | 'SIGNING_PROVIDER_KEY_MISMATCH'
  | 'SIGNING_PROVIDER_KEY_POLICY_VIOLATION'
  | 'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED'
  | 'SIGNING_PROVIDER_CLOSED'
  | 'SIGNING_REVOCATION_STATE_UNVERIFIED'
  | 'OFFLINE_SIGNING_REQUIRED';

export interface SigningRequestOptions {
  /** Caller cancellation signal (e.g., Fastify request abort). */
  signal?: AbortSignal;
  /** Per-call timeout ceiling in milliseconds. */
  timeoutMs?: number;
  /** Optional request correlation identifier for redacted server diagnostics. */
  correlationId?: string;
}

export interface SigningHealthCheckOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export const DEFAULT_SIGNING_PROVIDER_TIMEOUT_MS = 5000;

/** AWS KMS `ECC_NIST_EDWARDS25519` + `ED25519_SHA_512` (`MessageType: RAW`) hard payload ceiling. */
export const AWS_KMS_ED25519_RAW_MAX_BYTES = 4096;

export class SigningProviderUnavailableError extends AppError {
  /** Redacted server-side diagnostic detail; never serialized into HTTP responses. */
  public readonly internalReason?: string;

  constructor(
    message = 'Signing provider is unavailable; refusing unsigned operation and refusing fallback.',
    code = 'SIGNING_PROVIDER_UNAVAILABLE',
    internalReason?: string,
  ) {
    super({ code, message, statusCode: 503 });
    this.name = 'SigningProviderUnavailableError';
    if (internalReason) {
      Object.defineProperty(this, 'internalReason', {
        value: scrubSecretString(internalReason),
        enumerable: false,
        configurable: false,
        writable: false,
      });
    }
  }
}

export class SigningProviderPayloadLimitError extends AppError {
  constructor(providerKind: SigningProviderKind, actualBytes: number, maxBytes: number) {
    super({
      code: 'KMS_PAYLOAD_LIMIT_EXCEEDED',
      message: `Signing provider '${providerKind}' PureEdDSA raw message limit exceeded (${actualBytes} > ${maxBytes} bytes). Refusing silent algorithm downgrade.`,
      statusCode: 422,
    });
    this.name = 'SigningProviderPayloadLimitError';
  }
}

export interface SigningProviderHealth {
  providerKind: SigningProviderKind;
  role: SigningKeyRole;
  algorithm: 'Ed25519';
  hardwareBacked: boolean;
  available: boolean;
  status: SigningProviderStatus;
  keyId: string | null;
  publicKeyHex: string | null;
  keyFingerprint: string | null;
  maxRawPayloadBytes: number | null;
  revokedKeyIds: string[];
  detail: string;
  checkedAt: string;
}

export interface Ed25519SignatureResult {
  keyId: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface Ed25519SigningProvider {
  readonly kind: SigningProviderKind;
  readonly role: SigningKeyRole;
  readonly hardwareBacked: boolean;
  readonly maxRawPayloadBytes: number | null;

  initialize?(options?: SigningHealthCheckOptions): Promise<void>;
  isAvailable(): boolean;
  getKeyId(): string | null;
  getPublicKeyHex(): string | null;
  getKeyFingerprint(): string | null;
  getRevokedKeyIds(): string[];
  revokeKeyId(keyId: string): void;
  healthCheck(options?: SigningHealthCheckOptions): Promise<SigningProviderHealth>;
  signRawMessage(message: Buffer, options?: SigningRequestOptions): Promise<Ed25519SignatureResult>;
  close(): Promise<void>;
}

function clampTimeoutMs(
  timeoutMs?: number,
  fallback = DEFAULT_SIGNING_PROVIDER_TIMEOUT_MS,
): number {
  const effective = timeoutMs ?? fallback;
  if (!Number.isFinite(effective) || effective <= 0) {
    return fallback;
  }
  return Math.max(10, Math.min(effective, 60_000));
}

/**
 * Wraps an asynchronous provider/transport operation with deterministic timeout
 * and caller `AbortSignal` propagation (T0M.31). Cleans up timers and abort
 * listeners unconditionally in `finally` to prevent leaks across long-lived pools.
 */
export async function runWithTimeoutAndAbort<T>(
  operation: (linkedSignal: AbortSignal) => Promise<T>,
  options: {
    signal?: AbortSignal;
    timeoutMs?: number;
    defaultTimeoutMs?: number;
    providerKind: SigningProviderKind;
    operationLabel: string;
  },
): Promise<T> {
  if (options.signal?.aborted) {
    throw new SigningProviderUnavailableError(
      `Signing provider operation '${options.operationLabel}' cancelled by caller.`,
      'SIGNING_PROVIDER_CANCELLED',
    );
  }

  const timeoutMs = clampTimeoutMs(options.timeoutMs, options.defaultTimeoutMs);
  const linkedController = new AbortController();
  let timer: ReturnType<typeof setTimeout> | null = null;
  let onCallerAbort: (() => void) | null = null;

  const racePromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      linkedController.abort(new Error('timeout'));
      reject(
        new SigningProviderUnavailableError(
          `External ${options.providerKind} ${options.operationLabel} timed out; refusing unsigned operation and local fallback.`,
          'SIGNING_PROVIDER_TIMEOUT',
          `${options.operationLabel} exceeded ${timeoutMs}ms deadline`,
        ),
      );
    }, timeoutMs);
    timer.unref();

    if (options.signal) {
      onCallerAbort = () => {
        linkedController.abort(options.signal?.reason ?? new Error('aborted'));
        reject(
          new SigningProviderUnavailableError(
            `External ${options.providerKind} ${options.operationLabel} cancelled by caller.`,
            'SIGNING_PROVIDER_CANCELLED',
          ),
        );
      };
      options.signal.addEventListener('abort', onCallerAbort, { once: true });
    }
  });

  try {
    return await Promise.race([operation(linkedController.signal), racePromise]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
    if (options.signal && onCallerAbort) {
      options.signal.removeEventListener('abort', onCallerAbort);
    }
  }
}

/**
 * Explicit fail-closed null-object provider when signing keys/providers are not configured.
 * Guarantees deterministic `UNAVAILABLE` health reporting and HTTP 503 rejection on sign.
 */
export class UnconfiguredEd25519Provider implements Ed25519SigningProvider {
  public readonly kind: SigningProviderKind = 'LOCAL_DEV_ENV';
  public readonly role: SigningKeyRole;
  public readonly hardwareBacked = false;
  public readonly maxRawPayloadBytes = null;

  private readonly reason: string;
  private closed = false;

  constructor(role: SigningKeyRole, reason?: string) {
    this.role = role;
    this.reason = reason ?? `${role} signing provider is not configured.`;
  }

  public async initialize(): Promise<void> {
    // Nothing to initialize; remains fail-closed unavailable
  }

  public isAvailable(): boolean {
    return false;
  }

  public getKeyId(): string | null {
    return null;
  }

  public getPublicKeyHex(): string | null {
    return null;
  }

  public getKeyFingerprint(): string | null {
    return null;
  }

  public getRevokedKeyIds(): string[] {
    return [];
  }

  public revokeKeyId(_keyId: string): void {
    // No active key to revoke
  }

  public async healthCheck(): Promise<SigningProviderHealth> {
    return {
      providerKind: this.kind,
      role: this.role,
      algorithm: 'Ed25519',
      hardwareBacked: false,
      available: false,
      status: 'UNAVAILABLE',
      keyId: null,
      publicKeyHex: null,
      keyFingerprint: null,
      maxRawPayloadBytes: null,
      revokedKeyIds: [],
      detail: this.closed ? `${this.role} signing provider has been closed.` : this.reason,
      checkedAt: new Date().toISOString(),
    };
  }

  public async signRawMessage(
    _message: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Ed25519SignatureResult> {
    if (options?.signal?.aborted) {
      throw new SigningProviderUnavailableError(
        `${this.role} signing request cancelled by caller.`,
        'SIGNING_PROVIDER_CANCELLED',
      );
    }
    throw new SigningProviderUnavailableError(
      this.closed ? `${this.role} signing provider has been closed.` : this.reason,
      this.closed ? 'SIGNING_PROVIDER_CLOSED' : 'SIGNING_PROVIDER_UNAVAILABLE',
    );
  }

  public async close(): Promise<void> {
    this.closed = true;
  }
}

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function createEd25519PublicKeyObject(publicKeyHex: string): crypto.KeyObject {
  const normalized = publicKeyHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new Error('Ed25519 publicKeyHex must be exactly 64 hexadecimal characters.');
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(normalized, 'hex')]);
  return crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
}

/**
 * Local development / environment-backed Ed25519 provider (`LOCAL_DEV_ENV`).
 * Explicitly marked `hardwareBacked = false` and strictly blocks RFC 8032 / dev/test
 * keys whenever `allowTestKeys` is false.
 */
export class LocalEnvEd25519Provider implements Ed25519SigningProvider {
  public readonly kind: SigningProviderKind = 'LOCAL_DEV_ENV';
  public readonly role: SigningKeyRole;
  public readonly hardwareBacked = false;
  public readonly maxRawPayloadBytes = null;

  private activeKeyId: string | null = null;
  private activeKey: ParsedEd25519SigningKey | null = null;
  private closed = false;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private disallowedPeerFingerprint: string | null;
  private readonly disallowedPeerKeyIds: Set<string>;
  private unavailableReason: string | null = null;

  constructor(params: {
    role: SigningKeyRole;
    keyId?: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
    revokedKeyIds?: string[];
    allowTestKeys?: boolean;
    disallowedPeerFingerprint?: string | null;
    disallowedPeerKeyIds?: string[];
  }) {
    this.role = params.role;
    this.allowTestKeys = params.allowTestKeys ?? false;
    this.disallowedPeerFingerprint = params.disallowedPeerFingerprint?.trim().toLowerCase() ?? null;
    this.disallowedPeerKeyIds = new Set(
      (params.disallowedPeerKeyIds ?? []).map((k) => k.trim()).filter(Boolean),
    );
    this.revokedKeyIds = new Set((params.revokedKeyIds ?? []).map((k) => k.trim()).filter(Boolean));

    const keyId = params.keyId?.trim();
    const hasMaterial = Boolean(
      params.privateKeyHex?.trim() || params.privateKeyPem?.trim() || params.privateKeyFile?.trim(),
    );
    if (!keyId || !hasMaterial) {
      this.unavailableReason = `${this.role} local signing key is not configured.`;
      return;
    }

    try {
      this.rotateKey({
        keyId,
        privateKeyHex: params.privateKeyHex,
        privateKeyPem: params.privateKeyPem,
        privateKeyFile: params.privateKeyFile,
      });
    } catch (err) {
      this.activeKeyId = null;
      this.activeKey = null;
      this.unavailableReason = err instanceof Error ? err.message : 'Key initialization failed.';
    }
  }

  public rotateKey(params: {
    keyId: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
  }): void {
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);
    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing to activate revoked ${this.role} key '${keyId}'.`);
    }
    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new Error(
        `Refusing to activate development/test-only ${this.role} key '${keyId}' in production.`,
      );
    }
    if (this.disallowedPeerKeyIds.has(keyId)) {
      throw new Error(
        `${this.role} keyId '${keyId}' collides with a key identifier reserved for another signing role.`,
      );
    }

    let parsed: ParsedEd25519SigningKey;
    if (params.privateKeyHex?.trim()) {
      parsed = parseEd25519PrivateKey(params.privateKeyHex);
    } else if (params.privateKeyPem?.trim()) {
      parsed = parseEd25519PrivateKey(params.privateKeyPem);
    } else if (params.privateKeyFile?.trim()) {
      parsed = loadEd25519PrivateKeyFromFile(params.privateKeyFile.trim());
    } else {
      throw new Error('No Ed25519 private key material supplied.');
    }

    if (!this.allowTestKeys && parsed.isRfc8032TestSeed) {
      throw new Error(`Refusing to use RFC 8032 test seed for production ${this.role} key.`);
    }
    if (
      this.disallowedPeerFingerprint &&
      parsed.keyFingerprint === this.disallowedPeerFingerprint
    ) {
      throw new Error(
        `${this.role} key MUST be cryptographically distinct from the peer signing role key.`,
      );
    }

    this.activeKeyId = keyId;
    this.activeKey = parsed;
    this.unavailableReason = null;
  }

  public clearKey(reason = 'Key cleared.'): void {
    this.activeKeyId = null;
    this.activeKey = null;
    this.unavailableReason = reason;
  }

  public async initialize(): Promise<void> {
    // Local keys are parsed synchronously on construction / rotateKey
  }

  public enforcePeerRoleSeparation(params: {
    peerKeyId?: string | null;
    peerKeyFingerprint?: string | null;
  }): void {
    const peerKeyId = params.peerKeyId?.trim();
    const peerFp = params.peerKeyFingerprint?.trim().toLowerCase() ?? null;
    if (peerKeyId) {
      this.disallowedPeerKeyIds.add(peerKeyId);
    }
    if (peerFp) {
      this.disallowedPeerFingerprint = peerFp;
    }
    if (
      (peerKeyId && this.activeKeyId === peerKeyId) ||
      (peerFp && this.activeKey?.keyFingerprint.toLowerCase() === peerFp)
    ) {
      this.activeKeyId = null;
      this.activeKey = null;
      this.unavailableReason = `${this.role} key violated cross-role separation; fail-closed.`;
    }
  }

  public isAvailable(): boolean {
    return (
      !this.closed &&
      this.activeKeyId !== null &&
      this.activeKey !== null &&
      !this.revokedKeyIds.has(this.activeKeyId)
    );
  }

  public getKeyId(): string | null {
    return this.isAvailable() ? this.activeKeyId : null;
  }

  public getPublicKeyHex(): string | null {
    return this.isAvailable() && this.activeKey ? this.activeKey.publicKeyHex : null;
  }

  public getKeyFingerprint(): string | null {
    return this.isAvailable() && this.activeKey ? this.activeKey.keyFingerprint : null;
  }

  public getRevokedKeyIds(): string[] {
    return Array.from(this.revokedKeyIds);
  }

  public revokeKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (!normalized) return;
    this.revokedKeyIds.add(normalized);
    if (this.activeKeyId === normalized) {
      this.activeKeyId = null;
      this.activeKey = null;
      this.unavailableReason = `Active ${this.role} key '${normalized}' has been revoked.`;
    }
  }

  public async healthCheck(): Promise<SigningProviderHealth> {
    const avail = this.isAvailable();
    return {
      providerKind: this.kind,
      role: this.role,
      algorithm: 'Ed25519',
      hardwareBacked: this.hardwareBacked,
      available: avail,
      status: avail ? 'HEALTHY' : 'UNAVAILABLE',
      keyId: this.getKeyId(),
      publicKeyHex: this.getPublicKeyHex(),
      keyFingerprint: this.getKeyFingerprint(),
      maxRawPayloadBytes: this.maxRawPayloadBytes,
      revokedKeyIds: this.getRevokedKeyIds(),
      detail: avail
        ? 'Local environment Ed25519 provider active (NOT hardware-backed HSM).'
        : (this.unavailableReason ?? 'Local signing key unavailable.'),
      checkedAt: new Date().toISOString(),
    };
  }

  public async signRawMessage(
    message: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Ed25519SignatureResult> {
    if (options?.signal?.aborted) {
      throw new SigningProviderUnavailableError(
        `${this.role} signing request cancelled by caller.`,
        'SIGNING_PROVIDER_CANCELLED',
      );
    }
    if (this.closed) {
      throw new SigningProviderUnavailableError(
        `${this.role} signing provider has been closed.`,
        'SIGNING_PROVIDER_CLOSED',
      );
    }
    if (!this.isAvailable() || !this.activeKey || !this.activeKeyId) {
      throw new SigningProviderUnavailableError(
        this.unavailableReason ?? `${this.role} signing provider unavailable.`,
      );
    }
    const signatureHex = crypto
      .sign(null, message, this.activeKey.privateKeyObject)
      .toString('hex');
    return {
      keyId: this.activeKeyId,
      publicKeyHex: this.activeKey.publicKeyHex,
      keyFingerprint: this.activeKey.keyFingerprint,
      signatureHex,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    this.activeKeyId = null;
    this.activeKey = null;
    this.unavailableReason = `${this.role} signing provider closed.`;
  }

  public toJSON(): Record<string, unknown> {
    return {
      kind: this.kind,
      role: this.role,
      hardwareBacked: this.hardwareBacked,
      available: this.isAvailable(),
      keyId: this.getKeyId(),
      keyFingerprint: this.getKeyFingerprint(),
    };
  }

  public [util.inspect.custom](): string {
    return `LocalEnvEd25519Provider { role: ${this.role}, available: ${this.isAvailable()}, keyId: ${JSON.stringify(this.getKeyId())}, privateKey: "[REDACTED]" }`;
  }
}

/**
 * Low-level transport contract implemented by real AWS KMS (`ECC_NIST_EDWARDS25519` +
 * `ED25519_SHA_512`), GCP Cloud KMS (`EC_SIGN_ED25519`), or PKCS#11 v3.0+ HSM (`CKM_EDDSA`)
 * SDK adapters — or deterministic test doubles in automated qualification suites.
 */
export interface ExternalEd25519KmsTransport {
  readonly transportName: string;
  getPublicKeyHex(externalKeyRef: string, options?: SigningHealthCheckOptions): Promise<string>;
  signPureEd25519(
    externalKeyRef: string,
    rawMessage: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Buffer>;
  ping(options?: SigningHealthCheckOptions): Promise<{ ok: boolean; detail: string }>;
  close?(): Promise<void>;
}

export interface RotateExternalKeyOptions {
  /** Optional expected 64-char Ed25519 public key hex to verify against external key metadata. */
  expectedPublicKeyHex?: string;
  /** Optional expected 64-char SHA-256 public key fingerprint to verify against external key metadata. */
  expectedKeyFingerprint?: string;
}

interface ActiveExternalKeySlot {
  readonly keyId: string;
  readonly externalKeyRef: string;
  readonly publicKeyHex: string;
  readonly keyFingerprint: string;
  readonly publicKeyObject: crypto.KeyObject;
}

const ROTATION_PROBE_DOMAIN = 'VEYONIX-SIGNING-PROVIDER-ROTATION-PROBE-V1';

/**
 * Production external KMS/HSM Ed25519 signing provider adapter (`AWS_KMS`, `GCP_CLOUD_KMS`,
 * `PKCS11_HSM`). Enforces fail-closed outage handling (ZERO fallback to local/dev keys),
 * atomic transactional key rotation, provider payload-limit verification, key-role
 * separation, sanitized client errors, and cryptographic signature self-verification.
 */
export class ExternalKmsEd25519Provider implements Ed25519SigningProvider {
  public readonly kind: Exclude<SigningProviderKind, 'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY'>;
  public readonly role: SigningKeyRole;
  public readonly hardwareBacked: boolean;
  public readonly maxRawPayloadBytes: number | null;

  private configuredKeyId: string | null;
  private configuredExternalKeyRef: string | null;
  private readonly expectedInitialPublicKeyHex: string | null;
  private readonly expectedInitialKeyFingerprint: string | null;
  private activeSlot: ActiveExternalKeySlot | null = null;
  private activeKeyRevoked = false;
  private closed = false;
  private readonly defaultTimeoutMs: number;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private disallowedPeerFingerprint: string | null;
  private readonly disallowedPeerKeyIds: Set<string>;
  private readonly transport: ExternalEd25519KmsTransport;

  /** Serializes concurrent rotation calls so swaps remain strictly atomic. */
  private rotationChain: Promise<void> = Promise.resolve();
  /** Tracks in-flight signing calls per keyId so superseded keys retire only after draining. */
  private readonly inFlightByKeyId = new Map<string, number>();
  private readonly pendingRetirementKeyIds = new Set<string>();
  private readonly retiredKeyIds: string[] = [];

  constructor(params: {
    kind: Exclude<SigningProviderKind, 'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY'>;
    role: SigningKeyRole;
    hardwareBacked: boolean;
    keyId: string;
    externalKeyRef: string;
    transport: ExternalEd25519KmsTransport;
    revokedKeyIds?: string[];
    allowTestKeys?: boolean;
    disallowedPeerFingerprint?: string | null;
    disallowedPeerKeyIds?: string[];
    expectedPublicKeyHex?: string;
    expectedKeyFingerprint?: string;
    defaultTimeoutMs?: number;
  }) {
    const keyId = params.keyId.trim();
    const externalKeyRef = params.externalKeyRef.trim();
    validatePolicyKeyId(keyId);
    if (!externalKeyRef) {
      throw new Error(`External key reference must be non-empty for provider '${params.kind}'.`);
    }

    this.kind = params.kind;
    this.role = params.role;
    this.hardwareBacked = params.hardwareBacked;
    this.maxRawPayloadBytes = params.kind === 'AWS_KMS' ? AWS_KMS_ED25519_RAW_MAX_BYTES : null;
    this.defaultTimeoutMs = clampTimeoutMs(params.defaultTimeoutMs);
    this.allowTestKeys = params.allowTestKeys ?? false;
    this.disallowedPeerFingerprint = params.disallowedPeerFingerprint?.trim().toLowerCase() ?? null;
    this.disallowedPeerKeyIds = new Set(
      (params.disallowedPeerKeyIds ?? []).map((k) => k.trim()).filter(Boolean),
    );
    this.revokedKeyIds = new Set((params.revokedKeyIds ?? []).map((k) => k.trim()).filter(Boolean));
    this.transport = params.transport;
    this.expectedInitialPublicKeyHex = params.expectedPublicKeyHex?.trim().toLowerCase() ?? null;
    this.expectedInitialKeyFingerprint =
      params.expectedKeyFingerprint?.trim().toLowerCase() ?? null;

    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new Error(
        `Refusing test/dev keyId '${keyId}' on production provider '${params.kind}'.`,
      );
    }
    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing revoked keyId '${keyId}' on provider '${params.kind}'.`);
    }
    if (this.disallowedPeerKeyIds.has(keyId)) {
      throw new Error(
        `Refusing ${this.role} keyId '${keyId}' reserved for an incompatible signing role.`,
      );
    }

    this.configuredKeyId = keyId;
    this.configuredExternalKeyRef = externalKeyRef;
  }

  private async resolveAndValidateCandidate(
    keyId: string,
    externalKeyRef: string,
    options: {
      expectedPublicKeyHex?: string | null;
      expectedKeyFingerprint?: string | null;
      selfVerifyProbe: boolean;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
  ): Promise<ActiveExternalKeySlot> {
    if (this.closed) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signing provider has been closed.`,
        'SIGNING_PROVIDER_CLOSED',
      );
    }
    validatePolicyKeyId(keyId);
    if (!externalKeyRef) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} key configuration is invalid.`,
        'SIGNING_PROVIDER_UNAVAILABLE',
        'Empty externalKeyRef supplied.',
      );
    }
    if (this.revokedKeyIds.has(keyId)) {
      throw new SigningProviderUnavailableError(
        `Refusing revoked key '${keyId}' on external ${this.kind} provider.`,
        'SIGNING_PROVIDER_KEY_REVOKED',
      );
    }
    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new SigningProviderUnavailableError(
        `Refusing development or test key identifier on production ${this.kind} provider.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    if (this.disallowedPeerKeyIds.has(keyId)) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} ${this.role} key identifier conflicts with an incompatible signing role.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }

    let pubHex: string;
    try {
      const rawPub = await runWithTimeoutAndAbort(
        (linkedSignal) =>
          this.transport.getPublicKeyHex(externalKeyRef, {
            signal: linkedSignal,
            timeoutMs: options.timeoutMs ?? this.defaultTimeoutMs,
          }),
        {
          signal: options.signal,
          timeoutMs: options.timeoutMs,
          defaultTimeoutMs: this.defaultTimeoutMs,
          providerKind: this.kind,
          operationLabel: 'public key retrieval',
        },
      );
      pubHex = rawPub.trim().toLowerCase();
    } catch (err) {
      if (err instanceof SigningProviderUnavailableError) {
        throw err;
      }
      throw new SigningProviderUnavailableError(
        `External ${this.kind} public key retrieval failed; refusing unsigned operation and local fallback.`,
        'SIGNING_PROVIDER_UNAVAILABLE',
        err instanceof Error ? err.message : 'External transport public key retrieval failed',
      );
    }

    if (!/^[0-9a-f]{64}$/.test(pubHex)) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} returned an invalid Ed25519 public key format.`,
        'SIGNING_PROVIDER_UNAVAILABLE',
      );
    }
    if (!this.allowTestKeys && RFC8032_TEST_PUBLIC_KEYS.has(pubHex)) {
      throw new SigningProviderUnavailableError(
        `Refusing RFC 8032 test public key returned by ${this.kind} in production mode.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }

    const expectedPub = options.expectedPublicKeyHex?.trim().toLowerCase() ?? null;
    if (expectedPub && pubHex !== expectedPub) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} candidate public key does not match expected pinned public key.`,
        'SIGNING_PROVIDER_KEY_MISMATCH',
      );
    }

    const fp = computePublicKeyFingerprint(pubHex);
    const expectedFp = options.expectedKeyFingerprint?.trim().toLowerCase() ?? null;
    if (expectedFp && fp !== expectedFp) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} candidate key fingerprint does not match expected pinned fingerprint.`,
        'SIGNING_PROVIDER_KEY_MISMATCH',
      );
    }

    if (this.disallowedPeerFingerprint && fp === this.disallowedPeerFingerprint) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} ${this.role} key matches disallowed peer role key fingerprint.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }

    const publicKeyObject = createEd25519PublicKeyObject(pubHex);

    if (options.selfVerifyProbe) {
      const probeMessage = Buffer.from(`${ROTATION_PROBE_DOMAIN}:${this.role}:${keyId}`, 'utf8');
      let probeSig: Buffer;
      try {
        probeSig = await runWithTimeoutAndAbort(
          (linkedSignal) =>
            this.transport.signPureEd25519(externalKeyRef, probeMessage, {
              signal: linkedSignal,
              timeoutMs: options.timeoutMs ?? this.defaultTimeoutMs,
            }),
          {
            signal: options.signal,
            timeoutMs: options.timeoutMs,
            defaultTimeoutMs: this.defaultTimeoutMs,
            providerKind: this.kind,
            operationLabel: 'candidate probe signing',
          },
        );
      } catch (err) {
        if (err instanceof SigningProviderUnavailableError) {
          throw err;
        }
        throw new SigningProviderUnavailableError(
          `External ${this.kind} candidate key probe signing failed; previous active key preserved.`,
          'SIGNING_PROVIDER_UNAVAILABLE',
          err instanceof Error ? err.message : 'Candidate probe signing failed',
        );
      }

      if (!Buffer.isBuffer(probeSig) || probeSig.length !== 64) {
        throw new SigningProviderUnavailableError(
          `External ${this.kind} candidate key returned a malformed Ed25519 signature during self-verification.`,
          'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
        );
      }

      const verified = crypto.verify(null, probeMessage, publicKeyObject, probeSig);
      if (!verified) {
        throw new SigningProviderUnavailableError(
          `External ${this.kind} candidate key failed PureEdDSA self-verification against pinned public key.`,
          'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
        );
      }
    }

    return Object.freeze({
      keyId,
      externalKeyRef,
      publicKeyHex: pubHex,
      keyFingerprint: fp,
      publicKeyObject,
    });
  }

  private scheduleSafeRetirement(previousKeyId: string): void {
    const activeCount = this.inFlightByKeyId.get(previousKeyId) ?? 0;
    if (activeCount <= 0) {
      this.pendingRetirementKeyIds.delete(previousKeyId);
      if (!this.retiredKeyIds.includes(previousKeyId)) {
        this.retiredKeyIds.push(previousKeyId);
      }
    } else {
      this.pendingRetirementKeyIds.add(previousKeyId);
    }
  }

  public getRetiredKeyIds(): string[] {
    return [...this.retiredKeyIds];
  }

  public getInFlightSigningCount(keyId?: string): number {
    if (keyId) {
      return this.inFlightByKeyId.get(keyId) ?? 0;
    }
    let total = 0;
    for (const count of this.inFlightByKeyId.values()) {
      total += count;
    }
    return total;
  }

  public async initialize(options?: SigningHealthCheckOptions): Promise<void> {
    if (this.closed) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signing provider has been closed.`,
        'SIGNING_PROVIDER_CLOSED',
      );
    }
    if (this.activeKeyRevoked || !this.configuredKeyId || !this.configuredExternalKeyRef) {
      throw new SigningProviderUnavailableError('No active external KMS/HSM key configured.');
    }
    const candidate = await this.resolveAndValidateCandidate(
      this.configuredKeyId,
      this.configuredExternalKeyRef,
      {
        expectedPublicKeyHex: this.expectedInitialPublicKeyHex,
        expectedKeyFingerprint: this.expectedInitialKeyFingerprint,
        selfVerifyProbe: false,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      },
    );
    this.activeSlot = candidate;
  }

  public enforcePeerRoleSeparation(params: {
    peerKeyId?: string | null;
    peerKeyFingerprint?: string | null;
  }): void {
    const peerKeyId = params.peerKeyId?.trim();
    const peerFp = params.peerKeyFingerprint?.trim().toLowerCase() ?? null;
    if (peerKeyId) {
      this.disallowedPeerKeyIds.add(peerKeyId);
    }
    if (peerFp) {
      this.disallowedPeerFingerprint = peerFp;
    }
    if (
      this.activeSlot &&
      ((peerKeyId && this.activeSlot.keyId === peerKeyId) ||
        (peerFp && this.activeSlot.keyFingerprint.toLowerCase() === peerFp))
    ) {
      const prevId = this.activeSlot.keyId;
      this.activeSlot = null;
      this.scheduleSafeRetirement(prevId);
    }
  }

  /**
   * Atomically rotates the active external KMS/HSM key (T0M.30 Phase A).
   *
   * Resolves, validates, and PureEdDSA self-verifies the candidate key BEFORE mutating
   * any active state. On any error, the previously healthy active key and cached public
   * key remain completely intact, and concurrent `signRawMessage()` calls never observe
   * partially updated key metadata.
   */
  public async rotateExternalKey(
    nextKeyId: string,
    nextExternalKeyRef: string,
    options: RotateExternalKeyOptions = {},
  ): Promise<void> {
    const runRotation = async (): Promise<void> => {
      const trimmedKeyId = nextKeyId.trim();
      const trimmedRef = nextExternalKeyRef.trim();

      validatePolicyKeyId(trimmedKeyId);
      if (!trimmedRef) {
        throw new Error(`External key reference must be non-empty for provider '${this.kind}'.`);
      }
      if (this.revokedKeyIds.has(trimmedKeyId)) {
        throw new Error(`Cannot rotate to revoked key '${trimmedKeyId}'.`);
      }
      if (!this.allowTestKeys && isTestOrDevKeyId(trimmedKeyId)) {
        throw new Error(
          `Refusing test/dev keyId '${trimmedKeyId}' on production provider '${this.kind}'.`,
        );
      }
      if (this.disallowedPeerKeyIds.has(trimmedKeyId)) {
        throw new Error(
          `Cannot rotate ${this.role} provider to keyId '${trimmedKeyId}' reserved for another signing role.`,
        );
      }

      // Stage, validate, and PureEdDSA self-verify candidate WITHOUT mutating activeSlot
      const candidateSlot = await this.resolveAndValidateCandidate(trimmedKeyId, trimmedRef, {
        expectedPublicKeyHex: options.expectedPublicKeyHex,
        expectedKeyFingerprint: options.expectedKeyFingerprint,
        selfVerifyProbe: true,
      });

      // Re-check revocation after async transport awaits (guards concurrent revokeKeyId())
      if (this.revokedKeyIds.has(trimmedKeyId)) {
        throw new SigningProviderUnavailableError(
          `Candidate key '${trimmedKeyId}' was revoked during rotation; refusing activation.`,
          'SIGNING_PROVIDER_KEY_REVOKED',
        );
      }

      const previousSlot = this.activeSlot;

      // Atomic commit of immutable active slot
      this.activeSlot = candidateSlot;
      this.configuredKeyId = candidateSlot.keyId;
      this.configuredExternalKeyRef = candidateSlot.externalKeyRef;
      this.activeKeyRevoked = false;

      if (previousSlot && previousSlot.keyId !== candidateSlot.keyId) {
        this.scheduleSafeRetirement(previousSlot.keyId);
      }
    };

    const nextExecution = this.rotationChain.then(runRotation, runRotation);
    this.rotationChain = nextExecution.catch(() => undefined);
    await nextExecution;
  }

  public isAvailable(): boolean {
    const slot = this.activeSlot;
    return (
      !this.closed && slot !== null && !this.activeKeyRevoked && !this.revokedKeyIds.has(slot.keyId)
    );
  }

  public getKeyId(): string | null {
    const slot = this.activeSlot;
    return !this.closed &&
      slot !== null &&
      !this.activeKeyRevoked &&
      !this.revokedKeyIds.has(slot.keyId)
      ? slot.keyId
      : null;
  }

  public getPublicKeyHex(): string | null {
    const slot = this.activeSlot;
    return !this.closed &&
      slot !== null &&
      !this.activeKeyRevoked &&
      !this.revokedKeyIds.has(slot.keyId)
      ? slot.publicKeyHex
      : null;
  }

  public getKeyFingerprint(): string | null {
    const slot = this.activeSlot;
    return !this.closed &&
      slot !== null &&
      !this.activeKeyRevoked &&
      !this.revokedKeyIds.has(slot.keyId)
      ? slot.keyFingerprint
      : null;
  }

  public getRevokedKeyIds(): string[] {
    return Array.from(this.revokedKeyIds);
  }

  public revokeKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (!normalized) return;
    this.revokedKeyIds.add(normalized);
    if (this.activeSlot?.keyId === normalized || this.configuredKeyId === normalized) {
      const prevId = this.activeSlot?.keyId ?? this.configuredKeyId;
      this.activeKeyRevoked = true;
      this.activeSlot = null;
      this.configuredKeyId = null;
      this.configuredExternalKeyRef = null;
      if (prevId) {
        this.scheduleSafeRetirement(prevId);
      }
    }
  }

  public async healthCheck(options?: SigningHealthCheckOptions): Promise<SigningProviderHealth> {
    const checkedAt = new Date().toISOString();
    if (this.closed) {
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: false,
        status: 'UNAVAILABLE',
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: `External ${this.kind} signing provider has been closed.`,
        checkedAt,
      };
    }

    const slot = this.activeSlot;
    if (
      this.activeKeyRevoked ||
      (slot !== null && this.revokedKeyIds.has(slot.keyId)) ||
      (this.configuredKeyId !== null && this.revokedKeyIds.has(this.configuredKeyId))
    ) {
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: false,
        status: 'REVOKED',
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: 'Active external signing key has been revoked.',
        checkedAt,
      };
    }

    if (!slot) {
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: false,
        status: 'UNINITIALIZED',
        keyId: this.configuredKeyId,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: `External ${this.kind} provider has not been initialized yet (call initialize() before signing).`,
        checkedAt,
      };
    }

    try {
      const pingRes = await runWithTimeoutAndAbort(
        (linkedSignal) =>
          this.transport.ping({
            signal: linkedSignal,
            timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
          }),
        {
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
          defaultTimeoutMs: this.defaultTimeoutMs,
          providerKind: this.kind,
          operationLabel: 'health check',
        },
      );
      const healthy = Boolean(pingRes.ok) && !this.closed;
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: healthy,
        status: healthy ? 'HEALTHY' : 'UNAVAILABLE',
        keyId: healthy ? slot.keyId : null,
        publicKeyHex: healthy ? slot.publicKeyHex : null,
        keyFingerprint: healthy ? slot.keyFingerprint : null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: healthy
          ? `External ${this.kind} signing provider healthy.`
          : `External ${this.kind} signing provider unavailable (fail-closed, zero fallback).`,
        checkedAt,
      };
    } catch {
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: false,
        status: 'UNAVAILABLE',
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: `External ${this.kind} health check failed (fail-closed, zero fallback).`,
        checkedAt,
      };
    }
  }

  public async signRawMessage(
    message: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Ed25519SignatureResult> {
    if (options?.signal?.aborted) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signing request cancelled by caller.`,
        'SIGNING_PROVIDER_CANCELLED',
      );
    }
    if (this.closed) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signing provider has been closed.`,
        'SIGNING_PROVIDER_CLOSED',
      );
    }

    // Capture an immutable snapshot of the active key slot so concurrent rotations
    // can never cause torn reads or mixed keyId / signature verification.
    const slot = this.activeSlot;
    if (!slot || this.activeKeyRevoked || this.revokedKeyIds.has(slot.keyId)) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} ${this.role} provider unavailable; refusing unsigned operation and local fallback.`,
      );
    }

    if (this.maxRawPayloadBytes !== null && message.length > this.maxRawPayloadBytes) {
      throw new SigningProviderPayloadLimitError(
        this.kind,
        message.length,
        this.maxRawPayloadBytes,
      );
    }

    this.inFlightByKeyId.set(slot.keyId, (this.inFlightByKeyId.get(slot.keyId) ?? 0) + 1);
    try {
      let sigBytes: Buffer;
      try {
        sigBytes = await runWithTimeoutAndAbort(
          (linkedSignal) =>
            this.transport.signPureEd25519(slot.externalKeyRef, message, {
              signal: linkedSignal,
              timeoutMs: options?.timeoutMs ?? this.defaultTimeoutMs,
              correlationId: options?.correlationId,
            }),
          {
            signal: options?.signal,
            timeoutMs: options?.timeoutMs,
            defaultTimeoutMs: this.defaultTimeoutMs,
            providerKind: this.kind,
            operationLabel: 'signing operation',
          },
        );
      } catch (err) {
        if (err instanceof SigningProviderUnavailableError) {
          throw err;
        }
        throw new SigningProviderUnavailableError(
          `External ${this.kind} signing failed; refusing unsigned operation and local fallback.`,
          'SIGNING_PROVIDER_UNAVAILABLE',
          err instanceof Error ? err.message : 'External transport signing error',
        );
      }

      if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== 64) {
        throw new SigningProviderUnavailableError(
          `External ${this.kind} returned a malformed Ed25519 signature.`,
          'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
        );
      }

      // Cryptographically self-verify the external KMS/HSM signature against snapshot public key
      const verified = crypto.verify(null, message, slot.publicKeyObject, sigBytes);
      if (!verified) {
        throw new SigningProviderUnavailableError(
          `External ${this.kind} signature failed PureEdDSA self-verification against pinned public key.`,
          'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
        );
      }

      return {
        keyId: slot.keyId,
        publicKeyHex: slot.publicKeyHex,
        keyFingerprint: slot.keyFingerprint,
        signatureHex: sigBytes.toString('hex'),
      };
    } finally {
      const remaining = (this.inFlightByKeyId.get(slot.keyId) ?? 1) - 1;
      if (remaining <= 0) {
        this.inFlightByKeyId.delete(slot.keyId);
        if (this.pendingRetirementKeyIds.has(slot.keyId)) {
          this.pendingRetirementKeyIds.delete(slot.keyId);
          if (!this.retiredKeyIds.includes(slot.keyId)) {
            this.retiredKeyIds.push(slot.keyId);
          }
        }
      } else {
        this.inFlightByKeyId.set(slot.keyId, remaining);
      }
    }
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const prevId = this.activeSlot?.keyId ?? this.configuredKeyId;
    this.activeSlot = null;
    if (prevId) {
      this.scheduleSafeRetirement(prevId);
    }
    if (typeof this.transport.close === 'function') {
      await this.transport.close();
    }
  }

  public toJSON(): Record<string, unknown> {
    return {
      kind: this.kind,
      role: this.role,
      hardwareBacked: this.hardwareBacked,
      transport: this.transport.transportName,
      available: this.isAvailable(),
      keyId: this.getKeyId(),
      keyFingerprint: this.getKeyFingerprint(),
      maxRawPayloadBytes: this.maxRawPayloadBytes,
    };
  }

  public [util.inspect.custom](): string {
    return `ExternalKmsEd25519Provider { kind: ${this.kind}, role: ${this.role}, transport: ${this.transport.transportName}, available: ${this.isAvailable()}, keyId: ${JSON.stringify(this.getKeyId())} }`;
  }
}

/**
 * Air-gapped offline Trust Anchor custody provider (`OFFLINE_CEREMONY`).
 * Exposes ONLY public Trust Anchor metadata online and refuses all online signing calls
 * with HTTP 503 `OFFLINE_SIGNING_REQUIRED` so a compromised online control plane can
 * never forge root-signed `VEYONIX-TRUST-BUNDLE-V1` envelopes.
 */
export class OfflineCeremonyTrustAnchorProvider implements Ed25519SigningProvider {
  public readonly kind: SigningProviderKind = 'OFFLINE_CEREMONY';
  public readonly role: SigningKeyRole = 'TRUST_ANCHOR';
  public readonly hardwareBacked = true;
  public readonly maxRawPayloadBytes = null;

  private readonly keyId: string;
  private readonly publicKeyHex: string;
  private readonly keyFingerprint: string;
  private readonly revokedKeyIds: Set<string>;

  constructor(params: {
    keyId: string;
    publicKeyHex: string;
    revokedKeyIds?: string[];
    allowTestKeys?: boolean;
    disallowedPeerFingerprint?: string | null;
    disallowedPeerKeyIds?: string[];
  }) {
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);
    const pubHex = params.publicKeyHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) {
      throw new Error('Offline trust anchor publicKeyHex must be 64 hexadecimal characters.');
    }
    if (!(params.allowTestKeys ?? false)) {
      if (isTestOrDevKeyId(keyId) || RFC8032_TEST_PUBLIC_KEYS.has(pubHex)) {
        throw new Error('Refusing RFC 8032 or dev/test key as offline production Trust Anchor.');
      }
    }
    const disallowedPeerKeyIds = new Set(
      (params.disallowedPeerKeyIds ?? []).map((k) => k.trim()).filter(Boolean),
    );
    if (disallowedPeerKeyIds.has(keyId)) {
      throw new Error(
        `Offline trust anchor keyId '${keyId}' conflicts with an incompatible signing role.`,
      );
    }
    const fingerprint = computePublicKeyFingerprint(pubHex);
    const disallowedPeerFp = params.disallowedPeerFingerprint?.trim().toLowerCase() ?? null;
    if (disallowedPeerFp && fingerprint === disallowedPeerFp) {
      throw new Error(
        'Offline trust anchor key MUST be cryptographically distinct from the operational POLICY_SIGNING key.',
      );
    }
    this.keyId = keyId;
    this.publicKeyHex = pubHex;
    this.keyFingerprint = fingerprint;
    this.revokedKeyIds = new Set((params.revokedKeyIds ?? []).map((k) => k.trim()).filter(Boolean));
  }

  public isAvailable(): boolean {
    return false; // Online signing is intentionally impossible in offline custody mode
  }

  public getKeyId(): string | null {
    return this.revokedKeyIds.has(this.keyId) ? null : this.keyId;
  }

  public getPublicKeyHex(): string | null {
    return this.revokedKeyIds.has(this.keyId) ? null : this.publicKeyHex;
  }

  public getKeyFingerprint(): string | null {
    return this.revokedKeyIds.has(this.keyId) ? null : this.keyFingerprint;
  }

  public getRevokedKeyIds(): string[] {
    return Array.from(this.revokedKeyIds);
  }

  public revokeKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (normalized) this.revokedKeyIds.add(normalized);
  }

  public async healthCheck(): Promise<SigningProviderHealth> {
    return {
      providerKind: this.kind,
      role: this.role,
      algorithm: 'Ed25519',
      hardwareBacked: true,
      available: false,
      status: this.revokedKeyIds.has(this.keyId) ? 'REVOKED' : 'OFFLINE_ONLY',
      keyId: this.getKeyId(),
      publicKeyHex: this.getPublicKeyHex(),
      keyFingerprint: this.getKeyFingerprint(),
      maxRawPayloadBytes: null,
      revokedKeyIds: this.getRevokedKeyIds(),
      detail:
        'Trust Anchor private key is held in offline air-gapped custody; online signing is disabled by design.',
      checkedAt: new Date().toISOString(),
    };
  }

  public async initialize(): Promise<void> {
    // Public metadata already verified synchronously in constructor
  }

  public async signRawMessage(
    _message: Buffer,
    _options?: SigningRequestOptions,
  ): Promise<Ed25519SignatureResult> {
    throw new SigningProviderUnavailableError(
      'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.',
      'OFFLINE_SIGNING_REQUIRED',
    );
  }

  public async close(): Promise<void> {
    // Stateless public-key metadata only
  }

  public toJSON(): Record<string, unknown> {
    return {
      kind: this.kind,
      role: this.role,
      hardwareBacked: this.hardwareBacked,
      available: false,
      status: this.revokedKeyIds.has(this.keyId) ? 'REVOKED' : 'OFFLINE_ONLY',
      keyId: this.getKeyId(),
      keyFingerprint: this.getKeyFingerprint(),
    };
  }

  public [util.inspect.custom](): string {
    return `OfflineCeremonyTrustAnchorProvider { role: ${this.role}, available: false, keyId: ${JSON.stringify(this.getKeyId())}, keyFingerprint: ${JSON.stringify(this.getKeyFingerprint())} }`;
  }
}
