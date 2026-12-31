/**
 * Isolated Backend Policy Signing Service (VEYONIX-T0M.8 / T0M.31)
 *
 * Security invariants:
 * - Delegates all Ed25519 signing operations asynchronously to an injected
 *   `Ed25519SigningProvider` (`LocalEnvEd25519Provider`, `ExternalKmsEd25519Provider`,
 *   or `UnconfiguredEd25519Provider`).
 * - Private signing keys NEVER escape the provider boundary and are NEVER exposed
 *   through API responses, structured logs, inspect/JSON serialization, or DB records.
 * - Fails CLOSED with HTTP 503 (`POLICY_SIGNING_UNAVAILABLE` or specific sanitized
 *   signing-provider codes on timeout/cancellation/closed/self-verification failure).
 *   NEVER falls back to unsigned policy delivery or local software signing.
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
  assembleSignedPolicyEnvelope,
  preparePolicyEnvelopeForSigning,
} from './PolicyEnvelopeCrypto';
import {
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  SigningProviderPayloadLimitError,
  SigningProviderUnavailableError,
  type Ed25519SigningProvider,
  type SigningHealthCheckOptions,
  type SigningProviderHealth,
  type SigningProviderKind,
  type SigningRequestOptions,
} from './SigningProvider';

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
  /** Public key fingerprint of peer TRUST_ANCHOR / offline-ceremony key to enforce cross-role separation. */
  disallowedPeerFingerprint?: string | null;
  /** Key identifiers reserved for peer roles (e.g. TRUST_ANCHOR) that cannot be used for POLICY_SIGNING. */
  disallowedPeerKeyIds?: string[];
}

export interface PolicySigningServiceProviderOptions {
  provider: Ed25519SigningProvider;
  configured?: boolean;
  readinessMandatory?: boolean;
}

export interface PolicySigningPublicMetadata {
  available: boolean;
  providerKind?: SigningProviderKind;
  hardwareBacked?: boolean;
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

const PASSTHROUGH_SIGNING_CODES = new Set<string>([
  'SIGNING_PROVIDER_TIMEOUT',
  'SIGNING_PROVIDER_CANCELLED',
  'SIGNING_PROVIDER_CLOSED',
  'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
  'SIGNING_PROVIDER_KEY_MISMATCH',
  'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
]);

function isProviderOptions(
  input: PolicySigningServiceConfig | PolicySigningServiceProviderOptions,
): input is PolicySigningServiceProviderOptions {
  return 'provider' in input && input.provider !== undefined;
}

export class PolicySigningService {
  private readonly provider: Ed25519SigningProvider;
  private readonly configured: boolean;
  private readonly readinessMandatory: boolean;
  private closed = false;

  constructor(
    configOrOptions: PolicySigningServiceConfig | PolicySigningServiceProviderOptions = {},
  ) {
    if (isProviderOptions(configOrOptions)) {
      if (configOrOptions.provider.role !== 'POLICY_SIGNING') {
        throw new Error(
          `PolicySigningService requires a POLICY_SIGNING provider (got '${configOrOptions.provider.role}').`,
        );
      }
      this.provider = configOrOptions.provider;
      this.configured = configOrOptions.configured ?? true;
      this.readinessMandatory = configOrOptions.readinessMandatory ?? this.configured;
      return;
    }

    const config = configOrOptions;
    const hasKeyId = Boolean(config.keyId?.trim());
    const hasKeyMaterial = Boolean(
      config.privateKeyHex?.trim() || config.privateKeyPem?.trim() || config.privateKeyFile?.trim(),
    );
    this.configured = hasKeyId || hasKeyMaterial;
    this.readinessMandatory = this.configured;

    this.provider = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: config.keyId,
      privateKeyHex: config.privateKeyHex,
      privateKeyPem: config.privateKeyPem,
      privateKeyFile: config.privateKeyFile,
      revokedKeyIds: config.revokedKeyIds,
      allowTestKeys: config.allowTestKeys,
      disallowedPeerFingerprint: config.disallowedPeerFingerprint,
      disallowedPeerKeyIds: config.disallowedPeerKeyIds,
    });
  }

  public getProviderKind(): SigningProviderKind {
    return this.provider.kind;
  }

  public isConfigured(): boolean {
    return this.configured;
  }

  public isReadinessMandatory(): boolean {
    return this.readinessMandatory;
  }

  /**
   * Explicitly configures or rotates the active local development policy-signing keypair.
   * Strictly prohibited when backed by an external KMS/HSM provider (refuses local fallback).
   */
  public configureKey(params: {
    keyId: string;
    privateKeyHex?: string;
    privateKeyPem?: string;
    privateKeyFile?: string;
  }): void {
    if (!(this.provider instanceof LocalEnvEd25519Provider)) {
      throw new Error(
        `Refusing local software key injection into non-local POLICY_SIGNING provider '${this.provider.kind}'.`,
      );
    }
    this.provider.rotateKey(params);
  }

  /**
   * Registers peer-role (e.g. TRUST_ANCHOR or offline ceremony) key identifiers and
   * public-key fingerprints that are strictly disallowed for POLICY_SIGNING.
   */
  public enforcePeerRoleSeparation(params: {
    peerKeyId?: string | null;
    peerKeyFingerprint?: string | null;
  }): void {
    if (
      this.provider instanceof LocalEnvEd25519Provider ||
      this.provider instanceof ExternalKmsEd25519Provider
    ) {
      this.provider.enforcePeerRoleSeparation(params);
    }
  }

  /**
   * Revokes a key ID immediately. If the revoked ID matches the active signing key,
   * the underlying provider transitions immediately to fail-closed unavailable state.
   */
  public revokeKeyId(keyId: string): void {
    this.provider.revokeKeyId(keyId);
  }

  /**
   * Disables local signing cleanly (e.g., for fail-closed outage testing in dev/test).
   */
  public clearActiveKey(reason = 'Policy signing key cleared.'): void {
    if (this.provider instanceof LocalEnvEd25519Provider) {
      this.provider.clearKey(reason);
      return;
    }
    const activeId = this.provider.getKeyId();
    if (activeId) {
      this.provider.revokeKeyId(activeId);
    }
  }

  public isAvailable(): boolean {
    return !this.closed && this.provider.isAvailable();
  }

  public getPublicMetadata(): PolicySigningPublicMetadata {
    const available = this.isAvailable();
    if (!available) {
      return {
        available: false,
        providerKind: this.provider.kind,
        hardwareBacked: this.provider.hardwareBacked,
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        revokedKeyIds: this.provider.getRevokedKeyIds(),
      };
    }
    return {
      available: true,
      providerKind: this.provider.kind,
      hardwareBacked: this.provider.hardwareBacked,
      keyId: this.provider.getKeyId(),
      publicKeyHex: this.provider.getPublicKeyHex(),
      keyFingerprint: this.provider.getKeyFingerprint(),
      revokedKeyIds: this.provider.getRevokedKeyIds(),
    };
  }

  public async getProviderHealth(
    options?: SigningHealthCheckOptions,
  ): Promise<SigningProviderHealth> {
    return this.provider.healthCheck(options);
  }

  public async signDevicePolicy(
    input: SignDevicePolicyInput,
    options?: SigningRequestOptions,
  ): Promise<{
    envelope: SignedPolicyEnvelope;
    policyHash: string;
  }> {
    return this.signScopedPolicy(
      {
        ...input,
        scope: 'DEVICE',
      },
      options,
    );
  }

  public async signOrganizationPolicy(
    input: SignOrgPolicyInput,
    options?: SigningRequestOptions,
  ): Promise<{
    envelope: SignedPolicyEnvelope;
    policyHash: string;
  }> {
    return this.signScopedPolicy(
      {
        ...input,
        scope: 'ORGANIZATION',
        deviceId: undefined,
      },
      options,
    );
  }

  private async signScopedPolicy(
    params: {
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
    },
    options?: SigningRequestOptions,
  ): Promise<{ envelope: SignedPolicyEnvelope; policyHash: string }> {
    if (options?.signal?.aborted) {
      throw new SigningProviderUnavailableError(
        'Policy signing request cancelled by caller.',
        'SIGNING_PROVIDER_CANCELLED',
      );
    }
    if (this.closed) {
      throw new SigningProviderUnavailableError(
        'Policy signing service has been closed; refusing unsigned delivery.',
        'SIGNING_PROVIDER_CLOSED',
      );
    }

    const compiledAtIso =
      params.compiledAt instanceof Date ? params.compiledAt.toISOString() : params.compiledAt;
    const issuedAtIso =
      params.issuedAt instanceof Date
        ? params.issuedAt.toISOString()
        : (params.issuedAt ?? new Date().toISOString());
    const envelopeId = params.envelopeId ?? uuidv7();

    // Bounded 1-retry guard: if an atomic external key rotation swaps the active keyId
    // between reading `provider.getKeyId()` and `provider.signRawMessage(...)`, re-prepare
    // the transcript with the post-rotation keyId so signed transcript keyId and envelope.keyId
    // can NEVER disagree.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const candidateKeyId = this.provider.getKeyId();
      if (!candidateKeyId || !this.provider.isAvailable()) {
        throw new PolicySigningUnavailableError(
          'Policy signing service is unavailable; refusing unsigned delivery.',
        );
      }

      const prepared = preparePolicyEnvelopeForSigning({
        keyId: candidateKeyId,
        envelopeId,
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

      let sigResult;
      try {
        sigResult = await this.provider.signRawMessage(prepared.signingMessage, options);
      } catch (err) {
        if (err instanceof SigningProviderPayloadLimitError) {
          throw err;
        }
        if (err instanceof SigningProviderUnavailableError) {
          if (PASSTHROUGH_SIGNING_CODES.has(err.code)) {
            throw err;
          }
          throw new PolicySigningUnavailableError(
            'Policy signing service is unavailable; refusing unsigned delivery.',
          );
        }
        throw new PolicySigningUnavailableError(
          'Policy signing service is unavailable; refusing unsigned delivery.',
        );
      }

      if (sigResult.keyId === prepared.keyId) {
        const envelope = assembleSignedPolicyEnvelope({
          keyId: sigResult.keyId,
          payloadCanonical: prepared.payloadCanonical,
          signatureHex: sigResult.signatureHex,
        });
        return { envelope, policyHash: prepared.policyHash };
      }
      // Concurrent rotation observed between prepare and sign — retry once with the updated active keyId
    }

    throw new SigningProviderUnavailableError(
      'Active policy signing key rotated concurrently during signing; refusing inconsistent envelope.',
      'SIGNING_PROVIDER_KEY_MISMATCH',
    );
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.provider.close();
  }

  public toJSON(): PolicySigningPublicMetadata {
    return this.getPublicMetadata();
  }

  public [util.inspect.custom](): string {
    const meta = this.getPublicMetadata();
    return `PolicySigningService { providerKind: ${this.provider.kind}, available: ${meta.available}, keyId: ${JSON.stringify(meta.keyId)}, keyFingerprint: ${JSON.stringify(meta.keyFingerprint)}, privateKey: "[REDACTED]" }`;
  }
}
