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
  loadEd25519PrivateKeyFromFile,
  parseEd25519PrivateKey,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
} from './PolicyEnvelopeCrypto';
import { computePublicKeyFingerprint } from './TrustBundleCrypto';

export type SigningProviderKind =
  'LOCAL_DEV_ENV' | 'AWS_KMS' | 'GCP_CLOUD_KMS' | 'PKCS11_HSM' | 'OFFLINE_CEREMONY';

export type SigningKeyRole = 'POLICY_SIGNING' | 'TRUST_ANCHOR';

export type SigningProviderStatus =
  'HEALTHY' | 'UNINITIALIZED' | 'UNAVAILABLE' | 'REVOKED' | 'OFFLINE_ONLY';

/** AWS KMS `ECC_NIST_EDWARDS25519` + `ED25519_SHA_512` (`MessageType: RAW`) hard payload ceiling. */
export const AWS_KMS_ED25519_RAW_MAX_BYTES = 4096;

/** RFC 8032 Section 7.1 public keys blocked in non-test environments. */
export const RFC8032_TEST_PUBLIC_KEYS = new Set<string>([
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
  'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
]);

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function isTestOrDevKeyId(keyId: string): boolean {
  const lower = keyId.trim().toLowerCase();
  return (
    lower.startsWith('test-') ||
    lower.includes('-test-') ||
    lower.endsWith('-test') ||
    lower.startsWith('dev-') ||
    lower.includes('-dev-') ||
    lower.endsWith('-dev')
  );
}

export class SigningProviderUnavailableError extends AppError {
  constructor(
    message = 'Signing provider is unavailable; refusing unsigned operation and refusing fallback.',
    code = 'SIGNING_PROVIDER_UNAVAILABLE',
  ) {
    super({ code, message, statusCode: 503 });
    this.name = 'SigningProviderUnavailableError';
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

  isAvailable(): boolean;
  getKeyId(): string | null;
  getPublicKeyHex(): string | null;
  getKeyFingerprint(): string | null;
  getRevokedKeyIds(): string[];
  revokeKeyId(keyId: string): void;
  healthCheck(): Promise<SigningProviderHealth>;
  signRawMessage(message: Buffer): Promise<Ed25519SignatureResult>;
}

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
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private readonly disallowedPeerFingerprint: string | null;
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
  }) {
    this.role = params.role;
    this.allowTestKeys = params.allowTestKeys ?? false;
    this.disallowedPeerFingerprint = params.disallowedPeerFingerprint ?? null;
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
      throw new Error(`Refusing to activate test/dev ${this.role} key '${keyId}' in production.`);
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

  public isAvailable(): boolean {
    return (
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

  public async signRawMessage(message: Buffer): Promise<Ed25519SignatureResult> {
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
  getPublicKeyHex(externalKeyRef: string): Promise<string>;
  signPureEd25519(externalKeyRef: string, rawMessage: Buffer): Promise<Buffer>;
  ping(): Promise<{ ok: boolean; detail: string }>;
}

/**
 * Production external KMS/HSM Ed25519 signing provider adapter (`AWS_KMS`, `GCP_CLOUD_KMS`,
 * `PKCS11_HSM`). Enforces fail-closed outage handling (ZERO fallback to local/dev keys),
 * provider payload-limit verification, key-role separation, and cryptographic signature
 * self-verification on every call.
 */
export class ExternalKmsEd25519Provider implements Ed25519SigningProvider {
  public readonly kind: Exclude<SigningProviderKind, 'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY'>;
  public readonly role: SigningKeyRole;
  public readonly hardwareBacked: boolean;
  public readonly maxRawPayloadBytes: number | null;

  private activeKeyId: string | null;
  private activeExternalKeyRef: string | null;
  private cachedPublicKeyHex: string | null = null;
  private cachedFingerprint: string | null = null;
  private activeKeyRevoked = false;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private readonly disallowedPeerFingerprint: string | null;
  private readonly transport: ExternalEd25519KmsTransport;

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
  }) {
    validatePolicyKeyId(params.keyId.trim());
    this.kind = params.kind;
    this.role = params.role;
    this.hardwareBacked = params.hardwareBacked;
    this.maxRawPayloadBytes = params.kind === 'AWS_KMS' ? AWS_KMS_ED25519_RAW_MAX_BYTES : null;
    this.allowTestKeys = params.allowTestKeys ?? false;
    this.disallowedPeerFingerprint = params.disallowedPeerFingerprint ?? null;
    this.revokedKeyIds = new Set((params.revokedKeyIds ?? []).map((k) => k.trim()).filter(Boolean));
    this.transport = params.transport;

    const keyId = params.keyId.trim();
    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new Error(
        `Refusing test/dev keyId '${keyId}' on production provider '${params.kind}'.`,
      );
    }
    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing revoked keyId '${keyId}' on provider '${params.kind}'.`);
    }

    this.activeKeyId = keyId;
    this.activeExternalKeyRef = params.externalKeyRef.trim();
  }

  public async initialize(): Promise<void> {
    if (!this.activeKeyId || !this.activeExternalKeyRef) {
      throw new SigningProviderUnavailableError('No active external KMS/HSM key configured.');
    }
    let pubHex: string;
    try {
      pubHex = (await this.transport.getPublicKeyHex(this.activeExternalKeyRef))
        .trim()
        .toLowerCase();
    } catch (err) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} public key retrieval failed (no local fallback permitted): ${err instanceof Error ? err.message : 'unknown error'}`,
      );
    }

    if (!/^[0-9a-f]{64}$/.test(pubHex)) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} returned invalid 32-byte Ed25519 public key hex.`,
      );
    }
    if (!this.allowTestKeys && RFC8032_TEST_PUBLIC_KEYS.has(pubHex)) {
      throw new SigningProviderUnavailableError(
        `Refusing RFC 8032 test public key returned by ${this.kind} in production mode.`,
      );
    }

    const fp = computePublicKeyFingerprint(pubHex);
    if (this.disallowedPeerFingerprint && fp === this.disallowedPeerFingerprint) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} ${this.role} key matches disallowed peer role key fingerprint.`,
      );
    }

    this.cachedPublicKeyHex = pubHex;
    this.cachedFingerprint = fp;
  }

  public async rotateExternalKey(nextKeyId: string, nextExternalKeyRef: string): Promise<void> {
    const trimmed = nextKeyId.trim();
    validatePolicyKeyId(trimmed);
    if (this.revokedKeyIds.has(trimmed)) {
      throw new Error(`Cannot rotate to revoked key '${trimmed}'.`);
    }
    if (!this.allowTestKeys && isTestOrDevKeyId(trimmed)) {
      throw new Error(
        `Refusing test/dev keyId '${trimmed}' on production provider '${this.kind}'.`,
      );
    }
    this.activeKeyId = trimmed;
    this.activeExternalKeyRef = nextExternalKeyRef.trim();
    this.activeKeyRevoked = false;
    this.cachedPublicKeyHex = null;
    this.cachedFingerprint = null;
    await this.initialize();
  }

  public isAvailable(): boolean {
    return (
      this.activeKeyId !== null &&
      this.activeExternalKeyRef !== null &&
      this.cachedPublicKeyHex !== null &&
      !this.revokedKeyIds.has(this.activeKeyId)
    );
  }

  public getKeyId(): string | null {
    return this.isAvailable() ? this.activeKeyId : null;
  }

  public getPublicKeyHex(): string | null {
    return this.isAvailable() ? this.cachedPublicKeyHex : null;
  }

  public getKeyFingerprint(): string | null {
    return this.isAvailable() ? this.cachedFingerprint : null;
  }

  public getRevokedKeyIds(): string[] {
    return Array.from(this.revokedKeyIds);
  }

  public revokeKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (!normalized) return;
    this.revokedKeyIds.add(normalized);
    if (this.activeKeyId === normalized) {
      this.activeKeyRevoked = true;
      this.activeKeyId = null;
      this.activeExternalKeyRef = null;
      this.cachedPublicKeyHex = null;
      this.cachedFingerprint = null;
    }
  }

  public async healthCheck(): Promise<SigningProviderHealth> {
    const checkedAt = new Date().toISOString();
    if (
      this.activeKeyRevoked ||
      (this.activeKeyId !== null && this.revokedKeyIds.has(this.activeKeyId))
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

    if (!this.activeKeyId || !this.activeExternalKeyRef || this.cachedPublicKeyHex === null) {
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: false,
        status: 'UNINITIALIZED',
        keyId: this.activeKeyId,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: `External ${this.kind} provider has not been initialized yet (call initialize() before signing).`,
        checkedAt,
      };
    }

    try {
      const pingRes = await this.transport.ping();
      const healthy = pingRes.ok && this.cachedPublicKeyHex !== null;
      return {
        providerKind: this.kind,
        role: this.role,
        algorithm: 'Ed25519',
        hardwareBacked: this.hardwareBacked,
        available: healthy,
        status: healthy ? 'HEALTHY' : 'UNAVAILABLE',
        keyId: healthy ? this.activeKeyId : null,
        publicKeyHex: healthy ? this.cachedPublicKeyHex : null,
        keyFingerprint: healthy ? this.cachedFingerprint : null,
        maxRawPayloadBytes: this.maxRawPayloadBytes,
        revokedKeyIds: this.getRevokedKeyIds(),
        detail: pingRes.detail,
        checkedAt,
      };
    } catch (err) {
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
        detail: `External ${this.kind} health check failed (fail-closed, zero fallback): ${err instanceof Error ? err.message : 'unreachable'}`,
        checkedAt,
      };
    }
  }

  public async signRawMessage(message: Buffer): Promise<Ed25519SignatureResult> {
    if (
      !this.isAvailable() ||
      !this.activeKeyId ||
      !this.activeExternalKeyRef ||
      !this.cachedPublicKeyHex ||
      !this.cachedFingerprint
    ) {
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

    let sigBytes: Buffer;
    try {
      sigBytes = await this.transport.signPureEd25519(this.activeExternalKeyRef, message);
    } catch (err) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signing failed (fail-closed, zero local fallback): ${err instanceof Error ? err.message : 'unknown error'}`,
      );
    }

    if (sigBytes.length !== 64) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} returned malformed Ed25519 signature (${sigBytes.length} bytes, expected 64).`,
      );
    }

    // Cryptographically self-verify the external KMS/HSM signature against pinned public key
    const pubObj = createEd25519PublicKeyObject(this.cachedPublicKeyHex);
    const verified = crypto.verify(null, message, pubObj, sigBytes);
    if (!verified) {
      throw new SigningProviderUnavailableError(
        `External ${this.kind} signature failed PureEdDSA self-verification against pinned public key.`,
      );
    }

    return {
      keyId: this.activeKeyId,
      publicKeyHex: this.cachedPublicKeyHex,
      keyFingerprint: this.cachedFingerprint,
      signatureHex: sigBytes.toString('hex'),
    };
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
    this.keyId = keyId;
    this.publicKeyHex = pubHex;
    this.keyFingerprint = computePublicKeyFingerprint(pubHex);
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

  public async signRawMessage(_message: Buffer): Promise<Ed25519SignatureResult> {
    throw new SigningProviderUnavailableError(
      'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.',
      'OFFLINE_SIGNING_REQUIRED',
    );
  }
}
