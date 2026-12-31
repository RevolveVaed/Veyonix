/**
 * Isolated Backend Trust Anchor Signing Service (VEYONIX-T0M.9 — DEF-022)
 *
 * Security invariants:
 * - Strictly separated from `PolicySigningService` (policy envelopes), device auth keys,
 *   and release-update signing keys.
 * - Private root/trust-anchor keys live ONLY inside this isolated service and are NEVER
 *   exposed via API responses, structured logs, inspect/JSON serialization, or PostgreSQL.
 * - Fails CLOSED with HTTP 503 (`TRUST_BUNDLE_SIGNING_UNAVAILABLE`) whenever the trust
 *   anchor signing key is absent, invalid, or revoked.
 */
import * as util from 'node:util';
import type { SignedTrustBundleEnvelope, TrustBundlePayload } from '@veyonix/shared-types';
import { AppError } from '@shared/errors/AppError';
import {
  isTestOrDevKeyId,
  loadEd25519PrivateKeyFromFile,
  parseEd25519PrivateKey,
  RFC8032_TEST_PUBLIC_KEYS,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
} from './PolicyEnvelopeCrypto';
import { computePublicKeyFingerprint, signTrustBundleEnvelope } from './TrustBundleCrypto';
import type { SigningProviderHealth } from './SigningProvider';

export class TrustBundleSigningUnavailableError extends AppError {
  constructor(
    message = 'Trust bundle signing service is unavailable; refusing unsigned trust distribution.',
    code = 'TRUST_BUNDLE_SIGNING_UNAVAILABLE',
  ) {
    super({
      code,
      message,
      statusCode: 503,
    });
    this.name = 'TrustBundleSigningUnavailableError';
  }
}

export interface TrustBundleSigningServiceConfig {
  providerKind?: 'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY';
  keyId?: string;
  /** Public-only Ed25519 key (64 hex chars) for OFFLINE_CEREMONY verification mode (zero private key). */
  publicKeyHex?: string;
  privateKeyHex?: string;
  privateKeyPem?: string;
  privateKeyFile?: string;
  revokedKeyIds?: string[];
  allowTestKeys?: boolean;
  /** Key identifier of PolicySigningService, used to enforce key-role separation. */
  disallowedPolicyKeyId?: string | null;
  /** Public key fingerprint of PolicySigningService, used to enforce key-role separation. */
  disallowedPolicyKeyFingerprint?: string | null;
}

export interface TrustAnchorPublicMetadata {
  available: boolean;
  keyId: string | null;
  publicKeyHex: string | null;
  keyFingerprint: string | null;
  revokedKeyIds: string[];
  offlineOnly?: boolean;
}

interface ActiveAnchorSlot {
  keyId: string;
  signingKey: ParsedEd25519SigningKey;
}

interface OfflinePublicAnchorSlot {
  readonly keyId: string;
  readonly publicKeyHex: string;
  readonly keyFingerprint: string;
}

export class TrustBundleSigningService {
  private activeSlot: ActiveAnchorSlot | null = null;
  private offlinePublicAnchor: OfflinePublicAnchorSlot | null = null;
  private readonly offlineMode: boolean;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private readonly disallowedPolicyKeyId: string | null;
  private readonly disallowedPolicyKeyFingerprint: string | null;
  private unavailableReason: string | null = null;

  constructor(config: TrustBundleSigningServiceConfig = {}) {
    this.revokedKeyIds = new Set(
      (config.revokedKeyIds ?? []).map((id) => id.trim()).filter(Boolean),
    );
    this.allowTestKeys = config.allowTestKeys ?? false;
    this.disallowedPolicyKeyId = config.disallowedPolicyKeyId?.trim() || null;
    this.disallowedPolicyKeyFingerprint =
      config.disallowedPolicyKeyFingerprint?.trim().toLowerCase() ?? null;

    const keyId = config.keyId?.trim();
    const hasPrivateMaterial = Boolean(
      config.privateKeyHex?.trim() || config.privateKeyPem?.trim() || config.privateKeyFile?.trim(),
    );
    const hasPublicOnlyMaterial = Boolean(config.publicKeyHex?.trim());
    this.offlineMode =
      config.providerKind === 'OFFLINE_CEREMONY' || (hasPublicOnlyMaterial && !hasPrivateMaterial);

    if (this.offlineMode) {
      if (hasPrivateMaterial) {
        this.unavailableReason =
          'OFFLINE_CEREMONY trust anchor prohibits online private key material; refusing initialization.';
        return;
      }
      if (!keyId || !hasPublicOnlyMaterial) {
        this.unavailableReason =
          'Incomplete OFFLINE_CEREMONY trust anchor configuration (keyId and publicKeyHex required).';
        return;
      }
      try {
        this.configureOfflinePublicAnchor({
          keyId,
          publicKeyHex: config.publicKeyHex!,
        });
      } catch (err) {
        this.offlinePublicAnchor = null;
        this.unavailableReason =
          err instanceof Error ? err.message : 'Failed to initialize offline trust anchor.';
      }
      return;
    }

    if (!keyId && !hasPrivateMaterial) {
      this.unavailableReason = 'Trust anchor signing key is not configured.';
      return;
    }
    if (!keyId || !hasPrivateMaterial) {
      this.unavailableReason = 'Incomplete trust anchor signing key configuration.';
      return;
    }

    try {
      this.configureAnchorKey({
        keyId,
        privateKeyHex: config.privateKeyHex,
        privateKeyPem: config.privateKeyPem,
        privateKeyFile: config.privateKeyFile,
      });
    } catch (err) {
      this.activeSlot = null;
      this.unavailableReason =
        err instanceof Error ? err.message : 'Failed to initialize trust anchor signing key.';
    }
  }

  /**
   * Configures a public-key-only OFFLINE_CEREMONY trust anchor for verification metadata.
   * Never creates or loads private key material and never enables online signing.
   */
  public configureOfflinePublicAnchor(params: { keyId: string; publicKeyHex: string }): void {
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);
    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing revoked offline trust anchor key '${keyId}'.`);
    }
    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new Error(
        `Refusing development/test-only offline trust anchor key '${keyId}' in production.`,
      );
    }
    if (this.disallowedPolicyKeyId && keyId === this.disallowedPolicyKeyId) {
      throw new Error(
        `Offline trust anchor keyId '${keyId}' must be distinct from the operational POLICY_SIGNING keyId.`,
      );
    }

    const pubHex = params.publicKeyHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pubHex)) {
      throw new Error('Offline trust anchor publicKeyHex must be 64 hexadecimal characters.');
    }
    if (!this.allowTestKeys && RFC8032_TEST_PUBLIC_KEYS.has(pubHex)) {
      throw new Error('Refusing RFC 8032 test public key as production offline trust anchor.');
    }

    const fingerprint = computePublicKeyFingerprint(pubHex);
    if (
      this.disallowedPolicyKeyFingerprint &&
      fingerprint === this.disallowedPolicyKeyFingerprint
    ) {
      throw new Error(
        'Offline trust anchor key MUST be cryptographically distinct from the operational policy signing key.',
      );
    }

    this.activeSlot = null;
    this.offlinePublicAnchor = Object.freeze({
      keyId,
      publicKeyHex: pubHex,
      keyFingerprint: fingerprint,
    });
    this.unavailableReason =
      'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.';
  }

  public configureAnchorKey(params: {
    keyId: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
  }): void {
    if (this.offlineMode) {
      throw new Error(
        'Refusing to load online private key into an OFFLINE_CEREMONY trust anchor service.',
      );
    }
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);

    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing to activate revoked trust anchor key '${keyId}'.`);
    }
    if (!this.allowTestKeys && isTestOrDevKeyId(keyId)) {
      throw new Error(
        `Refusing to activate development/test-only trust anchor key '${keyId}' in production.`,
      );
    }
    if (this.disallowedPolicyKeyId && keyId === this.disallowedPolicyKeyId) {
      throw new Error(
        `Trust anchor keyId '${keyId}' must be distinct from the operational POLICY_SIGNING keyId.`,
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
      throw new Error('No trust anchor private key material supplied.');
    }

    if (!this.allowTestKeys && parsed.isRfc8032TestSeed) {
      throw new Error('Refusing to use RFC 8032 test seed as a production trust anchor key.');
    }

    if (
      this.disallowedPolicyKeyFingerprint &&
      parsed.keyFingerprint.toLowerCase() === this.disallowedPolicyKeyFingerprint
    ) {
      throw new Error(
        'Trust anchor key MUST be cryptographically distinct from the operational policy signing key.',
      );
    }

    this.activeSlot = { keyId, signingKey: parsed };
    this.unavailableReason = null;
  }

  public revokeAnchorKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (!normalized) return;
    this.revokedKeyIds.add(normalized);
    if (this.activeSlot && this.activeSlot.keyId === normalized) {
      this.activeSlot = null;
      this.unavailableReason = `Active trust anchor key '${normalized}' has been revoked.`;
    }
  }

  public clearActiveKey(reason = 'Trust anchor signing key cleared.'): void {
    this.activeSlot = null;
    this.unavailableReason = reason;
  }

  public isOfflineOnly(): boolean {
    return this.offlineMode;
  }

  public isAvailable(): boolean {
    if (this.offlineMode) {
      return false;
    }
    return this.activeSlot !== null && !this.revokedKeyIds.has(this.activeSlot.keyId);
  }

  public getPublicMetadata(): TrustAnchorPublicMetadata {
    if (this.offlineMode) {
      const anchor = this.offlinePublicAnchor;
      const active = anchor !== null && !this.revokedKeyIds.has(anchor.keyId);
      return {
        available: false,
        offlineOnly: true,
        keyId: active ? anchor.keyId : null,
        publicKeyHex: active ? anchor.publicKeyHex : null,
        keyFingerprint: active ? anchor.keyFingerprint : null,
        revokedKeyIds: Array.from(this.revokedKeyIds),
      };
    }

    if (!this.activeSlot || !this.isAvailable()) {
      return {
        available: false,
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        revokedKeyIds: Array.from(this.revokedKeyIds),
      };
    }
    return {
      available: true,
      keyId: this.activeSlot.keyId,
      publicKeyHex: this.activeSlot.signingKey.publicKeyHex,
      keyFingerprint: this.activeSlot.signingKey.keyFingerprint,
      revokedKeyIds: Array.from(this.revokedKeyIds),
    };
  }

  public async getProviderHealth(): Promise<SigningProviderHealth> {
    const meta = this.getPublicMetadata();
    if (this.offlineMode) {
      const anchor = this.offlinePublicAnchor;
      const revoked = anchor !== null && this.revokedKeyIds.has(anchor.keyId);
      return {
        providerKind: 'OFFLINE_CEREMONY',
        role: 'TRUST_ANCHOR',
        algorithm: 'Ed25519',
        hardwareBacked: true,
        available: false,
        status: revoked ? 'REVOKED' : anchor ? 'OFFLINE_ONLY' : 'UNAVAILABLE',
        keyId: meta.keyId,
        publicKeyHex: meta.publicKeyHex,
        keyFingerprint: meta.keyFingerprint,
        maxRawPayloadBytes: null,
        revokedKeyIds: meta.revokedKeyIds,
        detail: anchor
          ? 'Trust Anchor private key is held in offline air-gapped custody; online signing is disabled by design.'
          : (this.unavailableReason ?? 'Offline trust anchor public metadata unavailable.'),
        checkedAt: new Date().toISOString(),
      };
    }

    return {
      providerKind: 'LOCAL_DEV_ENV',
      role: 'TRUST_ANCHOR',
      algorithm: 'Ed25519',
      hardwareBacked: false,
      available: meta.available,
      status: meta.available ? 'HEALTHY' : 'UNAVAILABLE',
      keyId: meta.keyId,
      publicKeyHex: meta.publicKeyHex,
      keyFingerprint: meta.keyFingerprint,
      maxRawPayloadBytes: null,
      revokedKeyIds: meta.revokedKeyIds,
      detail: meta.available
        ? 'Environment/mounted-file Ed25519 trust-anchor signer active (offline air-gapped HSM root ceremony required for production).'
        : (this.unavailableReason ?? 'Trust anchor signing key unavailable.'),
      checkedAt: new Date().toISOString(),
    };
  }

  public signBundle(payload: TrustBundlePayload): {
    envelope: SignedTrustBundleEnvelope;
    payloadSha256: string;
    issuerKeyId: string;
  } {
    if (this.offlineMode) {
      throw new TrustBundleSigningUnavailableError(
        'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.',
        'OFFLINE_SIGNING_REQUIRED',
      );
    }
    if (!this.activeSlot || this.revokedKeyIds.has(this.activeSlot.keyId)) {
      throw new TrustBundleSigningUnavailableError(
        this.unavailableReason
          ? `Trust bundle signing unavailable: ${this.unavailableReason}`
          : 'Trust bundle signing service is unavailable; refusing unsigned distribution.',
      );
    }

    const { envelope, payloadSha256 } = signTrustBundleEnvelope({
      issuerKeyId: this.activeSlot.keyId,
      signingKey: this.activeSlot.signingKey,
      payload,
    });
    return {
      envelope,
      payloadSha256,
      issuerKeyId: this.activeSlot.keyId,
    };
  }

  public toJSON(): TrustAnchorPublicMetadata {
    return this.getPublicMetadata();
  }

  public [util.inspect.custom](): string {
    const meta = this.getPublicMetadata();
    return `TrustBundleSigningService { available: ${meta.available}, keyId: ${JSON.stringify(meta.keyId)}, keyFingerprint: ${JSON.stringify(meta.keyFingerprint)}, privateKey: "[REDACTED]" }`;
  }
}
