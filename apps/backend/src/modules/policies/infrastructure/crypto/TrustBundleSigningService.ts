/**
 * Isolated Backend Trust Anchor Signing Service (VEYONIX-T0M.9 / T0M.31 — DEF-022)
 *
 * Security invariants:
 * - Delegates all Ed25519 trust-bundle signing operations asynchronously to an injected
 *   `Ed25519SigningProvider` (`OfflineCeremonyTrustAnchorProvider`,
 *   `ExternalKmsEd25519Provider`, `LocalEnvEd25519Provider`, or `UnconfiguredEd25519Provider`).
 * - Strictly separated from `PolicySigningService` (policy envelopes), device auth keys,
 *   and release-update signing keys.
 * - Private root/trust-anchor keys NEVER escape the provider boundary and are NEVER
 *   exposed via API responses, structured logs, inspect/JSON serialization, or PostgreSQL.
 * - In `OFFLINE_CEREMONY` mode, exposes public verification metadata only and rejects
 *   all online signing calls with HTTP 503 (`OFFLINE_SIGNING_REQUIRED`).
 * - Fails CLOSED with HTTP 503 (`TRUST_BUNDLE_SIGNING_UNAVAILABLE` or specific sanitized
 *   provider codes) whenever unavailable, timed out, cancelled, or revoked.
 */
import * as util from 'node:util';
import type { SignedTrustBundleEnvelope, TrustBundlePayload } from '@veyonix/shared-types';
import { AppError } from '@shared/errors/AppError';
import {
  assembleSignedTrustBundleEnvelope,
  prepareTrustBundleForSigning,
} from './TrustBundleCrypto';
import {
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  OfflineCeremonyTrustAnchorProvider,
  SigningProviderPayloadLimitError,
  SigningProviderUnavailableError,
  UnconfiguredEd25519Provider,
  type Ed25519SigningProvider,
  type SigningHealthCheckOptions,
  type SigningProviderHealth,
  type SigningProviderKind,
  type SigningRequestOptions,
} from './SigningProvider';
import {
  SigningRevocationRejectedError,
  type SigningRevocationCoordinator,
} from '../revocation/SigningRevocationCoordinator';
import { NOOP_SIGNING_AUDIT, type SigningAuditEmitter } from '../revocation/SigningAuditEmitter';
import {
  NOOP_SIGNING_METRICS,
  type SigningMetricOutcome,
  type SigningMetricsRecorder,
} from '@modules/metrics/signing-metrics';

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

export interface TrustBundleSigningServiceProviderOptions {
  provider: Ed25519SigningProvider;
  configured?: boolean;
  readinessMandatory?: boolean;
  revocationCoordinator?: SigningRevocationCoordinator;
  metrics?: SigningMetricsRecorder;
  auditEmitter?: SigningAuditEmitter;
}

export interface TrustAnchorPublicMetadata {
  available: boolean;
  providerKind?: SigningProviderKind;
  hardwareBacked?: boolean;
  keyId: string | null;
  publicKeyHex: string | null;
  keyFingerprint: string | null;
  revokedKeyIds: string[];
  offlineOnly?: boolean;
}

const PASSTHROUGH_SIGNING_CODES = new Set<string>([
  'SIGNING_PROVIDER_TIMEOUT',
  'SIGNING_PROVIDER_CANCELLED',
  'SIGNING_PROVIDER_CLOSED',
  'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
  'SIGNING_PROVIDER_KEY_MISMATCH',
  'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
  'SIGNING_REVOCATION_STATE_UNVERIFIED',
]);

function classifyTrustSigningErrorOutcome(code: string): SigningMetricOutcome {
  switch (code) {
    case 'SIGNING_PROVIDER_TIMEOUT':
      return 'timeout';
    case 'SIGNING_PROVIDER_CANCELLED':
      return 'cancelled';
    case 'SIGNING_PROVIDER_KEY_REVOKED':
      return 'revoked';
    case 'SIGNING_REVOCATION_STATE_UNVERIFIED':
      return 'unverified';
    case 'SIGNING_PROVIDER_UNAVAILABLE':
    case 'SIGNING_PROVIDER_UNINITIALIZED':
    case 'SIGNING_PROVIDER_CLOSED':
    case 'OFFLINE_SIGNING_REQUIRED':
    case 'TRUST_BUNDLE_SIGNING_UNAVAILABLE':
      return 'unavailable';
    default:
      return 'error';
  }
}

function isProviderOptions(
  input: TrustBundleSigningServiceConfig | TrustBundleSigningServiceProviderOptions,
): input is TrustBundleSigningServiceProviderOptions {
  return 'provider' in input && input.provider !== undefined;
}

export class TrustBundleSigningService {
  private readonly provider: Ed25519SigningProvider;
  private readonly offlineMode: boolean;
  private readonly configured: boolean;
  private readonly readinessMandatory: boolean;
  private readonly revocationCoordinator?: SigningRevocationCoordinator;
  private readonly metrics: SigningMetricsRecorder;
  private readonly audit: SigningAuditEmitter;
  private lastHealthUp: boolean | null = null;
  private closed = false;
  private readonly initUnavailableReason: string | null = null;

  constructor(
    configOrOptions:
      TrustBundleSigningServiceConfig | TrustBundleSigningServiceProviderOptions = {},
  ) {
    if (isProviderOptions(configOrOptions)) {
      if (configOrOptions.provider.role !== 'TRUST_ANCHOR') {
        throw new Error(
          `TrustBundleSigningService requires a TRUST_ANCHOR provider (got '${configOrOptions.provider.role}').`,
        );
      }
      this.provider = configOrOptions.provider;
      this.offlineMode = configOrOptions.provider.kind === 'OFFLINE_CEREMONY';
      this.configured = configOrOptions.configured ?? true;
      this.readinessMandatory = configOrOptions.readinessMandatory ?? this.configured;
      this.revocationCoordinator = configOrOptions.revocationCoordinator;
      this.metrics = configOrOptions.metrics ?? NOOP_SIGNING_METRICS;
      this.audit = configOrOptions.auditEmitter ?? NOOP_SIGNING_AUDIT;
      return;
    }

    this.metrics = NOOP_SIGNING_METRICS;
    this.audit = NOOP_SIGNING_AUDIT;

    const config = configOrOptions;
    const keyId = config.keyId?.trim();
    const hasPrivateMaterial = Boolean(
      config.privateKeyHex?.trim() || config.privateKeyPem?.trim() || config.privateKeyFile?.trim(),
    );
    const hasPublicOnlyMaterial = Boolean(config.publicKeyHex?.trim());
    this.offlineMode =
      config.providerKind === 'OFFLINE_CEREMONY' || (hasPublicOnlyMaterial && !hasPrivateMaterial);
    this.configured = Boolean(keyId || hasPrivateMaterial || hasPublicOnlyMaterial);
    this.readinessMandatory = this.configured;

    const disallowedPeerKeyIds = config.disallowedPolicyKeyId ? [config.disallowedPolicyKeyId] : [];

    if (this.offlineMode) {
      if (hasPrivateMaterial || !keyId || !hasPublicOnlyMaterial) {
        this.initUnavailableReason = hasPrivateMaterial
          ? 'OFFLINE_CEREMONY trust anchor prohibits online private key material; refusing initialization.'
          : 'Incomplete OFFLINE_CEREMONY trust anchor configuration (keyId and publicKeyHex required).';
        this.provider = new UnconfiguredEd25519Provider('TRUST_ANCHOR', this.initUnavailableReason);
        return;
      }
      try {
        this.provider = new OfflineCeremonyTrustAnchorProvider({
          keyId,
          publicKeyHex: config.publicKeyHex!,
          revokedKeyIds: config.revokedKeyIds,
          allowTestKeys: config.allowTestKeys,
          disallowedPeerFingerprint: config.disallowedPolicyKeyFingerprint,
          disallowedPeerKeyIds,
        });
      } catch (err) {
        this.initUnavailableReason =
          err instanceof Error ? err.message : 'Failed to initialize offline trust anchor.';
        this.provider = new UnconfiguredEd25519Provider('TRUST_ANCHOR', this.initUnavailableReason);
      }
      return;
    }

    this.provider = new LocalEnvEd25519Provider({
      role: 'TRUST_ANCHOR',
      keyId: config.keyId,
      privateKeyHex: config.privateKeyHex,
      privateKeyPem: config.privateKeyPem,
      privateKeyFile: config.privateKeyFile,
      revokedKeyIds: config.revokedKeyIds,
      allowTestKeys: config.allowTestKeys,
      disallowedPeerFingerprint: config.disallowedPolicyKeyFingerprint,
      disallowedPeerKeyIds,
    });
  }

  public getProviderKind(): SigningProviderKind {
    return this.offlineMode ? 'OFFLINE_CEREMONY' : this.provider.kind;
  }

  public isConfigured(): boolean {
    return this.configured;
  }

  public isReadinessMandatory(): boolean {
    return this.readinessMandatory;
  }

  public isOfflineOnly(): boolean {
    return this.offlineMode;
  }

  /**
   * Configures or rotates a local development trust-anchor signing keypair.
   * Strictly prohibited in `OFFLINE_CEREMONY` or external KMS/HSM custody modes.
   */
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
    if (!(this.provider instanceof LocalEnvEd25519Provider)) {
      throw new Error(
        `Refusing local software key injection into non-local TRUST_ANCHOR provider '${this.provider.kind}'.`,
      );
    }
    this.provider.rotateKey(params);
  }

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

  public revokeAnchorKeyId(keyId: string): void {
    this.provider.revokeKeyId(keyId);
  }

  public clearActiveKey(reason = 'Trust anchor signing key cleared.'): void {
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
    if (this.closed || this.offlineMode) {
      return false;
    }
    return this.provider.isAvailable();
  }

  public getPublicMetadata(): TrustAnchorPublicMetadata {
    if (this.offlineMode) {
      const keyId = this.closed ? null : this.provider.getKeyId();
      return {
        available: false,
        offlineOnly: true,
        providerKind: 'OFFLINE_CEREMONY',
        hardwareBacked: true,
        keyId,
        publicKeyHex: keyId ? this.provider.getPublicKeyHex() : null,
        keyFingerprint: keyId ? this.provider.getKeyFingerprint() : null,
        revokedKeyIds: this.provider.getRevokedKeyIds(),
      };
    }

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
    let health: SigningProviderHealth;
    if (this.offlineMode && this.provider instanceof UnconfiguredEd25519Provider) {
      health = {
        providerKind: 'OFFLINE_CEREMONY',
        role: 'TRUST_ANCHOR',
        algorithm: 'Ed25519',
        hardwareBacked: true,
        available: false,
        status: 'UNAVAILABLE',
        keyId: null,
        publicKeyHex: null,
        keyFingerprint: null,
        maxRawPayloadBytes: null,
        revokedKeyIds: this.provider.getRevokedKeyIds(),
        detail: this.initUnavailableReason ?? 'Offline trust anchor public metadata unavailable.',
        checkedAt: new Date().toISOString(),
      };
    } else {
      health = await this.provider.healthCheck(options);
    }
    const up = health.status === 'HEALTHY' || health.status === 'OFFLINE_ONLY';
    this.metrics.providerUp('TRUST_ANCHOR', health.providerKind, up);
    if (this.lastHealthUp !== null && this.lastHealthUp !== up) {
      this.audit.emit({
        event: up ? 'SIGNING_PROVIDER_RECOVERED' : 'SIGNING_PROVIDER_DEGRADED',
        severity: up ? 'INFO' : 'WARNING',
        role: 'TRUST_ANCHOR',
        provider: health.providerKind,
        keyId: health.keyId ?? undefined,
        outcome: health.status,
      });
    }
    this.lastHealthUp = up;
    return health;
  }

  public async signBundle(
    payload: TrustBundlePayload,
    options?: SigningRequestOptions,
  ): Promise<{
    envelope: SignedTrustBundleEnvelope;
    payloadSha256: string;
    issuerKeyId: string;
  }> {
    const startNs = process.hrtime.bigint();
    const elapsedSeconds = () => Number(process.hrtime.bigint() - startNs) / 1e9;
    const providerKind = this.getProviderKind();
    const orgId = payload.scope === 'ORGANIZATION' ? payload.organizationId : undefined;
    const recordFailure = (
      outcome: SigningMetricOutcome,
      errorCode: string,
      keyId?: string,
    ): void => {
      this.metrics.operation({
        role: 'TRUST_ANCHOR',
        provider: providerKind,
        outcome,
        errorCode,
        seconds: elapsedSeconds(),
      });
      this.audit.emit({
        event: 'SIGNING_OPERATION_FAILED',
        severity:
          outcome === 'revoked' || errorCode === 'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED'
            ? 'CRITICAL'
            : 'WARNING',
        role: 'TRUST_ANCHOR',
        provider: providerKind,
        organizationId: orgId,
        keyId,
        outcome,
        errorCode,
        correlationId: options?.correlationId,
      });
    };

    if (options?.signal?.aborted) {
      recordFailure('cancelled', 'SIGNING_PROVIDER_CANCELLED');
      throw new SigningProviderUnavailableError(
        'Trust bundle signing request cancelled by caller.',
        'SIGNING_PROVIDER_CANCELLED',
      );
    }
    if (this.closed) {
      recordFailure('unavailable', 'SIGNING_PROVIDER_CLOSED');
      throw new SigningProviderUnavailableError(
        'Trust bundle signing service has been closed; refusing unsigned distribution.',
        'SIGNING_PROVIDER_CLOSED',
      );
    }
    if (this.offlineMode) {
      recordFailure('unavailable', 'OFFLINE_SIGNING_REQUIRED');
      throw new TrustBundleSigningUnavailableError(
        'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.',
        'OFFLINE_SIGNING_REQUIRED',
      );
    }

    // Bounded 1-retry guard against concurrent external key rotation between prepare and sign
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const candidateKeyId = this.provider.getKeyId();
      if (!candidateKeyId || !this.provider.isAvailable()) {
        recordFailure('unavailable', 'TRUST_BUNDLE_SIGNING_UNAVAILABLE');
        throw new TrustBundleSigningUnavailableError(
          'Trust bundle signing service is unavailable; refusing unsigned distribution.',
        );
      }

      if (orgId && this.revocationCoordinator) {
        try {
          await this.revocationCoordinator.assertNotRevoked({
            organizationId: orgId,
            role: 'TRUST_ANCHOR',
            keyId: candidateKeyId,
            correlationId: options?.correlationId,
          });
        } catch (err) {
          if (err instanceof SigningRevocationRejectedError) {
            recordFailure('revoked', 'SIGNING_PROVIDER_KEY_REVOKED', candidateKeyId);
            throw new TrustBundleSigningUnavailableError(
              'Trust anchor signing key has been revoked for this organization; refusing distribution.',
            );
          }
          if (err instanceof SigningProviderUnavailableError) {
            recordFailure(classifyTrustSigningErrorOutcome(err.code), err.code, candidateKeyId);
            throw err;
          }
          recordFailure('unverified', 'SIGNING_REVOCATION_STATE_UNVERIFIED', candidateKeyId);
          throw new SigningProviderUnavailableError(
            'Unable to verify authoritative trust-anchor revocation state.',
            'SIGNING_REVOCATION_STATE_UNVERIFIED',
          );
        }
      }

      const prepared = prepareTrustBundleForSigning({
        issuerKeyId: candidateKeyId,
        payload,
      });

      let sigResult;
      try {
        sigResult = await this.provider.signRawMessage(prepared.signingMessage, options);
      } catch (err) {
        if (err instanceof SigningProviderPayloadLimitError) {
          recordFailure('error', err.code, candidateKeyId);
          throw err;
        }
        if (err instanceof SigningProviderUnavailableError) {
          recordFailure(classifyTrustSigningErrorOutcome(err.code), err.code, candidateKeyId);
          if (err.code === 'OFFLINE_SIGNING_REQUIRED') {
            throw new TrustBundleSigningUnavailableError(err.message, 'OFFLINE_SIGNING_REQUIRED');
          }
          if (PASSTHROUGH_SIGNING_CODES.has(err.code)) {
            throw err;
          }
          throw new TrustBundleSigningUnavailableError(
            'Trust bundle signing service is unavailable; refusing unsigned distribution.',
          );
        }
        recordFailure('unavailable', 'TRUST_BUNDLE_SIGNING_UNAVAILABLE', candidateKeyId);
        throw new TrustBundleSigningUnavailableError(
          'Trust bundle signing service is unavailable; refusing unsigned distribution.',
        );
      }

      if (sigResult.keyId === prepared.issuerKeyId) {
        if (
          orgId &&
          this.revocationCoordinator?.isRevokedInMemory(orgId, 'TRUST_ANCHOR', sigResult.keyId)
        ) {
          recordFailure('revoked', 'SIGNING_PROVIDER_KEY_REVOKED', sigResult.keyId);
          throw new TrustBundleSigningUnavailableError(
            'Trust anchor signing key was revoked while signing was in flight; bundle withheld.',
          );
        }

        const envelope = assembleSignedTrustBundleEnvelope({
          issuerKeyId: sigResult.keyId,
          canonicalPayload: prepared.canonicalPayload,
          signatureHex: sigResult.signatureHex,
        });
        this.metrics.operation({
          role: 'TRUST_ANCHOR',
          provider: providerKind,
          outcome: 'success',
          seconds: elapsedSeconds(),
        });
        return {
          envelope,
          payloadSha256: prepared.payloadSha256,
          issuerKeyId: sigResult.keyId,
        };
      }
    }

    recordFailure('error', 'SIGNING_PROVIDER_KEY_MISMATCH');
    throw new SigningProviderUnavailableError(
      'Active trust anchor key rotated concurrently during signing; refusing inconsistent trust bundle.',
      'SIGNING_PROVIDER_KEY_MISMATCH',
    );
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.metrics.providerUp('TRUST_ANCHOR', this.getProviderKind(), false);
    await this.provider.close();
  }

  public toJSON(): TrustAnchorPublicMetadata {
    return this.getPublicMetadata();
  }

  public [util.inspect.custom](): string {
    const meta = this.getPublicMetadata();
    return `TrustBundleSigningService { providerKind: ${this.getProviderKind()}, available: ${meta.available}, keyId: ${JSON.stringify(meta.keyId)}, keyFingerprint: ${JSON.stringify(meta.keyFingerprint)}, privateKey: "[REDACTED]" }`;
  }
}
