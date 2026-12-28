/**
 * Isolated Backend Policy Signing Service (VEYONIX-T0M.8)
 *
 * Security invariants:
 * - Private signing keys live ONLY inside this isolated service and are NEVER exposed
 *   through API responses, structured logs, inspect/JSON serialization, or DB records.
 * - Strictly separated from device Ed25519 keys and agent release-signing keys.
 * - Fails CLOSED with HTTP 503 (`POLICY_SIGNING_UNAVAILABLE`) whenever the signing key
 *   is absent, invalid, or revoked. NEVER falls back to unsigned policy delivery.
 */
import * as util from 'node:util';
import { uuidv7 } from 'uuidv7';
import type {
  PolicyAudienceScope,
  PolicyRollbackAuthorization,
  SignedPolicyEnvelope,
} from '@veyonix/shared-types';
import { AppError } from '@shared/errors/AppError';
import {
  computePolicyConfigurationHash,
  loadEd25519PrivateKeyFromFile,
  parseEd25519PrivateKey,
  signPolicyEnvelope,
  validatePolicyKeyId,
  type ParsedEd25519SigningKey,
} from './PolicyEnvelopeCrypto';
import type { SigningProviderHealth } from './SigningProvider';

export class PolicySigningUnavailableError extends AppError {
  constructor(message = 'Policy signing service is unavailable; refusing unsigned delivery.') {
    super({
      code: 'POLICY_SIGNING_UNAVAILABLE',
      message,
      statusCode: 503,
    });
    this.name = 'PolicySigningUnavailableError';
  }
}

export interface PolicySigningServiceConfig {
  keyId?: string;
  privateKeyHex?: string;
  privateKeyPem?: string;
  privateKeyFile?: string;
  revokedKeyIds?: string[];
  allowTestKeys?: boolean;
}

export interface PolicySigningPublicMetadata {
  available: boolean;
  keyId: string | null;
  publicKeyHex: string | null;
  keyFingerprint: string | null;
  revokedKeyIds: string[];
}

export interface SignDevicePolicyInput {
  policyId: string;
  policyVersion: number;
  sequence: number;
  organizationId: string;
  deviceId: string;
  configuration: Record<string, unknown>;
  compiledAt: Date | string;
  envelopeId?: string;
  issuedAt?: Date | string;
  rollback?: PolicyRollbackAuthorization;
}

export interface SignOrgPolicyInput {
  policyId: string;
  policyVersion: number;
  sequence: number;
  organizationId: string;
  configuration: Record<string, unknown>;
  compiledAt: Date | string;
  envelopeId?: string;
  issuedAt?: Date | string;
  rollback?: PolicyRollbackAuthorization;
}

interface ActiveKeySlot {
  keyId: string;
  signingKey: ParsedEd25519SigningKey;
}

function isTestKeyId(keyId: string): boolean {
  const lower = keyId.toLowerCase();
  return lower.startsWith('test-') || lower.includes('-test-') || lower.endsWith('-test');
}

export class PolicySigningService {
  private activeSlot: ActiveKeySlot | null = null;
  private readonly revokedKeyIds: Set<string>;
  private readonly allowTestKeys: boolean;
  private unavailableReason: string | null = null;

  constructor(config: PolicySigningServiceConfig = {}) {
    this.revokedKeyIds = new Set(
      (config.revokedKeyIds ?? []).map((id) => id.trim()).filter(Boolean),
    );
    this.allowTestKeys = config.allowTestKeys ?? false;

    const keyId = config.keyId?.trim();
    const hasKeyMaterial = Boolean(
      config.privateKeyHex?.trim() || config.privateKeyPem?.trim() || config.privateKeyFile?.trim(),
    );

    if (!keyId && !hasKeyMaterial) {
      this.unavailableReason = 'Policy signing key is not configured.';
      return;
    }

    if (!keyId || !hasKeyMaterial) {
      this.unavailableReason = 'Incomplete policy signing key configuration.';
      return;
    }

    try {
      this.configureKey({
        keyId,
        privateKeyHex: config.privateKeyHex,
        privateKeyPem: config.privateKeyPem,
        privateKeyFile: config.privateKeyFile,
      });
    } catch (err) {
      this.activeSlot = null;
      this.unavailableReason =
        err instanceof Error ? err.message : 'Failed to initialize policy signing key.';
    }
  }

  /**
   * Explicitly configures or rotates the active policy-signing keypair.
   * Rejects revoked key IDs and test keys when `allowTestKeys` is false.
   */
  public configureKey(params: {
    keyId: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
  }): void {
    const keyId = params.keyId.trim();
    validatePolicyKeyId(keyId);

    if (this.revokedKeyIds.has(keyId)) {
      throw new Error(`Refusing to activate revoked policy signing key '${keyId}'.`);
    }
    if (!this.allowTestKeys && isTestKeyId(keyId)) {
      throw new Error(
        `Refusing to activate test-only policy signing key '${keyId}' in production.`,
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
      throw new Error('No policy signing private key material supplied.');
    }

    if (!this.allowTestKeys && parsed.isRfc8032TestSeed) {
      throw new Error('Refusing to use RFC 8032 test seed as a production policy signing key.');
    }

    this.activeSlot = { keyId, signingKey: parsed };
    this.unavailableReason = null;
  }

  /**
   * Revokes a key ID immediately. If the revoked ID matches the active signing key,
   * the service transitions immediately to fail-closed unavailable state.
   */
  public revokeKeyId(keyId: string): void {
    const normalized = keyId.trim();
    if (!normalized) return;
    this.revokedKeyIds.add(normalized);
    if (this.activeSlot && this.activeSlot.keyId === normalized) {
      this.activeSlot = null;
      this.unavailableReason = `Active policy signing key '${normalized}' has been revoked.`;
    }
  }

  /**
   * Disables signing cleanly (e.g., for fail-closed outage testing).
   */
  public clearActiveKey(reason = 'Policy signing key cleared.'): void {
    this.activeSlot = null;
    this.unavailableReason = reason;
  }

  public isAvailable(): boolean {
    return this.activeSlot !== null && !this.revokedKeyIds.has(this.activeSlot.keyId);
  }

  public getPublicMetadata(): PolicySigningPublicMetadata {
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
      role: 'POLICY_SIGNING',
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
        ? 'Environment/mounted-file Ed25519 policy signer active (production KMS/HSM adapter pending external custody provisioning).'
        : (this.unavailableReason ?? 'Policy signing key unavailable.'),
      checkedAt: new Date().toISOString(),
    };
  }

  private requireActiveSlot(): ActiveKeySlot {
    if (!this.activeSlot || this.revokedKeyIds.has(this.activeSlot.keyId)) {
      throw new PolicySigningUnavailableError(
        this.unavailableReason
          ? `Policy signing unavailable: ${this.unavailableReason}`
          : 'Policy signing service is unavailable; refusing unsigned delivery.',
      );
    }
    return this.activeSlot;
  }

  public signDevicePolicy(input: SignDevicePolicyInput): {
    envelope: SignedPolicyEnvelope;
    policyHash: string;
  } {
    return this.signScopedPolicy({
      ...input,
      scope: 'DEVICE',
    });
  }

  public signOrganizationPolicy(input: SignOrgPolicyInput): {
    envelope: SignedPolicyEnvelope;
    policyHash: string;
  } {
    return this.signScopedPolicy({
      ...input,
      scope: 'ORGANIZATION',
      deviceId: undefined,
    });
  }

  private signScopedPolicy(params: {
    policyId: string;
    policyVersion: number;
    sequence: number;
    organizationId: string;
    scope: PolicyAudienceScope;
    deviceId?: string;
    configuration: Record<string, unknown>;
    compiledAt: Date | string;
    envelopeId?: string;
    issuedAt?: Date | string;
    rollback?: PolicyRollbackAuthorization;
  }): { envelope: SignedPolicyEnvelope; policyHash: string } {
    const slot = this.requireActiveSlot();

    const compiledAtIso =
      params.compiledAt instanceof Date ? params.compiledAt.toISOString() : params.compiledAt;
    const issuedAtIso =
      params.issuedAt instanceof Date
        ? params.issuedAt.toISOString()
        : (params.issuedAt ?? new Date().toISOString());

    const policyHash = computePolicyConfigurationHash(params.configuration);
    const envelope = signPolicyEnvelope({
      keyId: slot.keyId,
      signingKey: slot.signingKey,
      envelopeId: params.envelopeId ?? uuidv7(),
      policyId: params.policyId,
      policyVersion: params.policyVersion,
      sequence: params.sequence,
      organizationId: params.organizationId,
      scope: params.scope,
      deviceId: params.deviceId,
      configuration: params.configuration,
      compiledAt: compiledAtIso,
      issuedAt: issuedAtIso,
      rollback: params.rollback,
    });

    return { envelope, policyHash };
  }

  public toJSON(): PolicySigningPublicMetadata {
    return this.getPublicMetadata();
  }

  public [util.inspect.custom](): string {
    const meta = this.getPublicMetadata();
    return `PolicySigningService { available: ${meta.available}, keyId: ${JSON.stringify(meta.keyId)}, keyFingerprint: ${JSON.stringify(meta.keyFingerprint)}, privateKey: "[REDACTED]" }`;
  }
}
