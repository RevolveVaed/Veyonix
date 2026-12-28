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
  loadEd25519PrivateKeyFromFile,
  parseEd25519PrivateKey,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
} from './PolicyEnvelopeCrypto';
import { signTrustBundleEnvelope } from './TrustBundleCrypto';
import type { SigningProviderHealth } from './SigningProvider';

export class TrustBundleSigningUnavailableError extends AppError {
  constructor(
    message = 'Trust bundle signing service is unavailable; refusing unsigned trust distribution.',
  ) {
    super({
      code: 'TRUST_BUNDLE_SIGNING_UNAVAILABLE',
      message,
      statusCode: 503,
    });
    this.name = 'TrustBundleSigningUnavailableError';
  }
}

export interface TrustBundleSigningServiceConfig {
  keyId?: string;
  privateKeyHex?: string;
  privateKeyPem?: string;
  privateKeyFile?: string;
  revokedKeyIds?: string[];
  allowTestKeys?: boolean;
  /** Public key fingerprint of PolicySigningService, used to enforce key-role separation. */
  disallowedPolicyKeyFingerprint?: string | null;
}

export interface TrustAnchorPublicMetadata {
  available: boolean;
  keyId: string | null;
  publicKeyHex: string | null;
  keyFingerprint: string | null;
  revokedKeyIds: string[];
}

interface ActiveAnchorSlot {
  keyId: string;
  signingKey: ParsedEd25519SigningKey;
}

function isTestKeyId(keyId: string): boolean {
  const lower = keyId.toLowerCase();
  return lower.startsWith('test-') || lower.includes('-test-') || lower.endsWith('-test');
}

export class TrustBundleSigningService {
  private activeSlot: ActiveAnchorSlot | null = null;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private readonly disallowedPolicyKeyFingerprint: string | null;
  private unavailableReason: string | null = null;

  constructor(config: TrustBundleSigningServiceConfig = {}) {
    this.revokedKeyIds = new Set(
      (config.revokedKeyIds ?? []).map((id) => id.trim()).filter(Boolean),
    );
    this.allowTestKeys = config.allowTestKeys ?? false;
    this.disallowedPolicyKeyFingerprint = config.disallowedPolicyKeyFingerprint ?? null;

    const keyId = config.keyId?.trim();
    const hasKeyMaterial = Boolean(
      config.privateKeyHex?.trim() || config.privateKeyPem?.trim() || config.privateKeyFile?.trim(),
    );

    if (!keyId && !hasKeyMaterial) {
      this.unavailableReason = 'Trust anchor signing key is not configured.';
      return;
    }
    if (!keyId || !hasKeyMaterial) {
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

  public configureAnchorKey(params: {
    keyId: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
  }): void {
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);

    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing to activate revoked trust anchor key '${keyId}'.`);
    }
    if (!this.allowTestKeys && isTestKeyId(keyId)) {
      throw new Error(`Refusing to activate test-only trust anchor key '${keyId}' in production.`);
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
      parsed.keyFingerprint === this.disallowedPolicyKeyFingerprint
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

  public isAvailable(): boolean {
    return this.activeSlot !== null && !this.revokedKeyIds.has(this.activeSlot.keyId);
  }

  public getPublicMetadata(): TrustAnchorPublicMetadata {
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
