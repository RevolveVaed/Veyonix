/**
 * Veyonix Signing Provider Runtime Composition & Factory Boundary (VEYONIX-T0M.31)
 *
 * Centralizes provider instantiation, eager asynchronous startup initialization,
 * symmetric cross-role separation verification, fail-closed unprovisioned external
 * transport handling, and graceful shutdown disposal.
 *
 * Security invariants:
 * 1. Production/staging NEVER allow `LOCAL_DEV_ENV` or raw private-key env/file material.
 * 2. Selecting an external provider kind (`PKCS11_HSM`, `AWS_KMS`, `GCP_CLOUD_KMS`)
 *    without a concrete registered vendor transport fails CLOSED with zero fallback to
 *    `LOCAL_DEV_ENV`.
 * 3. `OFFLINE_CEREMONY` trust anchors are strictly public-only and NEVER hold online
 *    private key material.
 * 4. Derived Ed25519 public-key fingerprints and keyIds are cross-validated between
 *    `POLICY_SIGNING` and `TRUST_ANCHOR` after initialization (and enforced on future
 *    rotations).
 * 5. Startup initialization failure closes sibling providers and aborts deterministically
 *    without leaking credentials, tokens, or raw vendor errors.
 */
import {
  DEFAULT_SIGNING_PROVIDER_TIMEOUT_MS,
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  OfflineCeremonyTrustAnchorProvider,
  SigningProviderUnavailableError,
  UnconfiguredEd25519Provider,
  type Ed25519SigningProvider,
  type ExternalEd25519KmsTransport,
  type SigningHealthCheckOptions,
  type SigningKeyRole,
  type SigningProviderKind,
} from './SigningProvider';
import { computePublicKeyFingerprint } from './TrustBundleCrypto';
import { PolicySigningService } from './PolicySigningService';
import { TrustBundleSigningService } from './TrustBundleSigningService';
import type { SigningRevocationCoordinator } from '../revocation/SigningRevocationCoordinator';
import { NOOP_SIGNING_AUDIT, type SigningAuditEmitter } from '../revocation/SigningAuditEmitter';
import {
  NOOP_SIGNING_METRICS,
  type SigningMetricsRecorder,
} from '@modules/metrics/signing-metrics';

export type ExternalSigningProviderKind = Exclude<
  SigningProviderKind,
  'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY'
>;

export interface SigningRuntimeEnvConfig {
  NODE_ENV: 'development' | 'test' | 'staging' | 'production';
  POLICY_SIGNING_PROVIDER?: 'LOCAL_DEV_ENV' | 'PKCS11_HSM' | 'AWS_KMS' | 'GCP_CLOUD_KMS';
  POLICY_SIGNING_KEY_ID?: string;
  POLICY_SIGNING_EXTERNAL_KEY_REF?: string;
  POLICY_SIGNING_PRIVATE_KEY_HEX?: string;
  POLICY_SIGNING_PRIVATE_KEY_PEM?: string;
  POLICY_SIGNING_PRIVATE_KEY_FILE?: string;
  POLICY_SIGNING_REVOKED_KEY_IDS?: string;
  POLICY_SIGNING_REQUIRED?: boolean;
  SIGNING_PROVIDER_TIMEOUT_MS?: number;
  TRUST_ANCHOR_PROVIDER?: 'LOCAL_DEV_ENV' | 'OFFLINE_CEREMONY' | 'PKCS11_HSM';
  TRUST_ANCHOR_KEY_ID?: string;
  TRUST_ANCHOR_EXTERNAL_KEY_REF?: string;
  TRUST_ANCHOR_PUBLIC_KEY_HEX?: string;
  TRUST_ANCHOR_PRIVATE_KEY_HEX?: string;
  TRUST_ANCHOR_PRIVATE_KEY_PEM?: string;
  TRUST_ANCHOR_PRIVATE_KEY_FILE?: string;
  TRUST_ANCHOR_REVOKED_KEY_IDS?: string;
}

export interface SigningRuntimeLogger {
  info(obj: Record<string, unknown>, msg?: string): void;
  warn(obj: Record<string, unknown>, msg?: string): void;
  error(obj: Record<string, unknown>, msg?: string): void;
}

export interface CreateSigningProvidersOptions {
  /** Optional concrete vendor transport for POLICY_SIGNING external KMS/HSM providers. */
  externalPolicyTransport?: ExternalEd25519KmsTransport;
  /** Optional concrete vendor transport for TRUST_ANCHOR external HSM providers. */
  externalTrustAnchorTransport?: ExternalEd25519KmsTransport;
  /** Optional pinned public key hex for POLICY_SIGNING external provider startup verification. */
  expectedPolicyPublicKeyHex?: string;
  /** Optional pinned fingerprint for POLICY_SIGNING external provider startup verification. */
  expectedPolicyKeyFingerprint?: string;
  /** Optional pinned public key hex for TRUST_ANCHOR external provider startup verification. */
  expectedTrustAnchorPublicKeyHex?: string;
  /** Optional pinned fingerprint for TRUST_ANCHOR external provider startup verification. */
  expectedTrustAnchorKeyFingerprint?: string;
}

export interface SigningProviderFactoryResult {
  policyProvider: Ed25519SigningProvider;
  trustAnchorProvider: Ed25519SigningProvider;
  policyConfigured: boolean;
  trustAnchorConfigured: boolean;
  policyReadinessMandatory: boolean;
  trustAnchorReadinessMandatory: boolean;
}

export interface InitializeSigningRuntimeParams extends CreateSigningProvidersOptions {
  env: SigningRuntimeEnvConfig;
  logger?: SigningRuntimeLogger;
  /**
   * When true (default), startup initialization fails fast if a configured external
   * KMS/HSM provider fails `initialize()`, if cross-role key separation is violated,
   * or if `POLICY_SIGNING_REQUIRED=true` while the policy signer is unavailable.
   * Set to false only in controlled diagnostic tests that inspect degraded startup probes.
   */
  failFastOnInitError?: boolean;
  /** Optional timeout/signal for eager startup provider initialization. */
  initOptions?: SigningHealthCheckOptions;
  /** Optional multi-replica revocation coordinator wired into signing services (T0M.32). */
  revocationCoordinator?: SigningRevocationCoordinator;
  /** Optional bounded-cardinality signing metrics recorder (T0M.32). */
  metrics?: SigningMetricsRecorder;
  /** Optional redacted signing lifecycle audit emitter (T0M.32). */
  auditEmitter?: SigningAuditEmitter;
}

export interface InitializedSigningRuntime {
  policyProvider: Ed25519SigningProvider;
  trustAnchorProvider: Ed25519SigningProvider;
  policySigningService: PolicySigningService;
  trustBundleSigningService: TrustBundleSigningService;
  close(): Promise<void>;
}

/**
 * Fail-closed placeholder transport used when an external custody provider kind
 * (`PKCS11_HSM`, `AWS_KMS`, `GCP_CLOUD_KMS`) is requested without a concrete vendor
 * transport adapter registered. Guarantees zero fallback to `LOCAL_DEV_ENV`.
 */
export class UnprovisionedExternalKmsTransport implements ExternalEd25519KmsTransport {
  public readonly transportName: string;

  constructor(
    private readonly providerKind: ExternalSigningProviderKind,
    private readonly role: SigningKeyRole,
  ) {
    this.transportName = `unprovisioned-${providerKind.toLowerCase()}-${role.toLowerCase()}`;
  }

  public async getPublicKeyHex(): Promise<string> {
    throw new SigningProviderUnavailableError(
      `External ${this.providerKind} ${this.role} transport is not provisioned in this runtime; refusing local fallback.`,
      'SIGNING_PROVIDER_UNAVAILABLE',
      `No concrete ${this.providerKind} transport adapter registered for ${this.role} (vendor HSM/KMS integration deferred to post-T0M.31 qualification).`,
    );
  }

  public async signPureEd25519(): Promise<Buffer> {
    throw new SigningProviderUnavailableError(
      `External ${this.providerKind} ${this.role} transport is not provisioned in this runtime; refusing unsigned operation and local fallback.`,
      'SIGNING_PROVIDER_UNAVAILABLE',
      `No concrete ${this.providerKind} transport adapter registered for ${this.role}.`,
    );
  }

  public async ping(): Promise<{ ok: boolean; detail: string }> {
    return {
      ok: false,
      detail: `External ${this.providerKind} ${this.role} transport is not provisioned (fail-closed, zero fallback).`,
    };
  }

  public async close(): Promise<void> {
    // Nothing to release
  }
}

function parseCsvList(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function hasAnyLocalPrivateKeyMaterial(params: {
  hex?: string;
  pem?: string;
  file?: string;
}): boolean {
  return Boolean(params.hex?.trim() || params.pem?.trim() || params.file?.trim());
}

/**
 * Instantiates the `POLICY_SIGNING` and `TRUST_ANCHOR` `Ed25519SigningProvider`
 * implementations from validated environment configuration without invoking network I/O.
 * Call `initializeSigningRuntime()` to perform eager async initialization and cross-role
 * public-key verification.
 */
export function createSigningProvidersFromEnv(
  envConfig: SigningRuntimeEnvConfig,
  options: CreateSigningProvidersOptions = {},
): SigningProviderFactoryResult {
  const isProdLike = envConfig.NODE_ENV === 'production' || envConfig.NODE_ENV === 'staging';
  const allowTestKeys = !isProdLike;
  const defaultTimeoutMs =
    envConfig.SIGNING_PROVIDER_TIMEOUT_MS ?? DEFAULT_SIGNING_PROVIDER_TIMEOUT_MS;

  const policyHasLocalMaterial = hasAnyLocalPrivateKeyMaterial({
    hex: envConfig.POLICY_SIGNING_PRIVATE_KEY_HEX,
    pem: envConfig.POLICY_SIGNING_PRIVATE_KEY_PEM,
    file: envConfig.POLICY_SIGNING_PRIVATE_KEY_FILE,
  });
  const trustHasLocalMaterial = hasAnyLocalPrivateKeyMaterial({
    hex: envConfig.TRUST_ANCHOR_PRIVATE_KEY_HEX,
    pem: envConfig.TRUST_ANCHOR_PRIVATE_KEY_PEM,
    file: envConfig.TRUST_ANCHOR_PRIVATE_KEY_FILE,
  });

  // Defense in depth: strictly forbid LOCAL_DEV_ENV or raw private-key material in production/staging
  if (isProdLike) {
    if (envConfig.POLICY_SIGNING_PROVIDER === 'LOCAL_DEV_ENV' || policyHasLocalMaterial) {
      throw new SigningProviderUnavailableError(
        `Refusing LOCAL_DEV_ENV or raw private-key policy signing material in ${envConfig.NODE_ENV}; configure an external KMS/HSM provider.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    if (envConfig.TRUST_ANCHOR_PROVIDER === 'LOCAL_DEV_ENV' || trustHasLocalMaterial) {
      throw new SigningProviderUnavailableError(
        `Refusing LOCAL_DEV_ENV or online private-key trust anchor material in ${envConfig.NODE_ENV}; use OFFLINE_CEREMONY or external HSM.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
  }

  const policyRevokedKeyIds = parseCsvList(envConfig.POLICY_SIGNING_REVOKED_KEY_IDS);
  const trustRevokedKeyIds = parseCsvList(envConfig.TRUST_ANCHOR_REVOKED_KEY_IDS);

  const trustPreknownKeyId = envConfig.TRUST_ANCHOR_KEY_ID?.trim() || null;
  const trustPreknownFp = envConfig.TRUST_ANCHOR_PUBLIC_KEY_HEX?.trim()
    ? computePublicKeyFingerprint(envConfig.TRUST_ANCHOR_PUBLIC_KEY_HEX)
    : null;
  const policyPreknownKeyId = envConfig.POLICY_SIGNING_KEY_ID?.trim() || null;

  // ── 1. Construct POLICY_SIGNING provider ─────────────────────────────────
  let policyProvider: Ed25519SigningProvider;
  let policyConfigured = false;

  const policyProviderKind = envConfig.POLICY_SIGNING_PROVIDER;
  const isPolicyExternal =
    policyProviderKind === 'PKCS11_HSM' ||
    policyProviderKind === 'AWS_KMS' ||
    policyProviderKind === 'GCP_CLOUD_KMS';

  if (isPolicyExternal) {
    if (policyHasLocalMaterial) {
      throw new SigningProviderUnavailableError(
        `POLICY_SIGNING_PROVIDER=${policyProviderKind} prohibits local private key material.`,
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    const keyId = envConfig.POLICY_SIGNING_KEY_ID?.trim();
    if (!keyId) {
      throw new SigningProviderUnavailableError(
        `POLICY_SIGNING_PROVIDER=${policyProviderKind} requires POLICY_SIGNING_KEY_ID.`,
        'SIGNING_PROVIDER_UNAVAILABLE',
      );
    }
    const externalKeyRef = envConfig.POLICY_SIGNING_EXTERNAL_KEY_REF?.trim() || keyId;
    const transport =
      options.externalPolicyTransport ??
      new UnprovisionedExternalKmsTransport(policyProviderKind, 'POLICY_SIGNING');

    policyProvider = new ExternalKmsEd25519Provider({
      kind: policyProviderKind,
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId,
      externalKeyRef,
      transport,
      revokedKeyIds: policyRevokedKeyIds,
      allowTestKeys,
      disallowedPeerFingerprint: trustPreknownFp,
      disallowedPeerKeyIds: trustPreknownKeyId ? [trustPreknownKeyId] : [],
      expectedPublicKeyHex: options.expectedPolicyPublicKeyHex,
      expectedKeyFingerprint: options.expectedPolicyKeyFingerprint,
      defaultTimeoutMs,
    });
    policyConfigured = true;
  } else if (
    policyProviderKind === 'LOCAL_DEV_ENV' ||
    Boolean(policyPreknownKeyId) ||
    policyHasLocalMaterial
  ) {
    policyProvider = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: envConfig.POLICY_SIGNING_KEY_ID,
      privateKeyHex: envConfig.POLICY_SIGNING_PRIVATE_KEY_HEX,
      privateKeyPem: envConfig.POLICY_SIGNING_PRIVATE_KEY_PEM,
      privateKeyFile: envConfig.POLICY_SIGNING_PRIVATE_KEY_FILE,
      revokedKeyIds: policyRevokedKeyIds,
      allowTestKeys,
      disallowedPeerFingerprint: trustPreknownFp,
      disallowedPeerKeyIds: trustPreknownKeyId ? [trustPreknownKeyId] : [],
    });
    policyConfigured = true;
  } else {
    policyProvider = new UnconfiguredEd25519Provider(
      'POLICY_SIGNING',
      'Policy signing provider is not configured; agent policy delivery endpoints will fail closed (HTTP 503).',
    );
    policyConfigured = false;
  }

  // ── 2. Construct TRUST_ANCHOR provider ───────────────────────────────────
  let trustAnchorProvider: Ed25519SigningProvider;
  let trustAnchorConfigured = false;

  const trustProviderKind = envConfig.TRUST_ANCHOR_PROVIDER;
  const isTrustOffline =
    trustProviderKind === 'OFFLINE_CEREMONY' ||
    (Boolean(envConfig.TRUST_ANCHOR_PUBLIC_KEY_HEX?.trim()) &&
      trustProviderKind === undefined &&
      !trustHasLocalMaterial);
  const isTrustExternalHsm = trustProviderKind === 'PKCS11_HSM';

  const policyFpSoFar = policyProvider.getKeyFingerprint();
  const policyKeyIdsForSeparation = [policyPreknownKeyId, policyProvider.getKeyId()].filter(
    (v): v is string => Boolean(v),
  );

  if (isTrustOffline) {
    if (trustHasLocalMaterial) {
      throw new SigningProviderUnavailableError(
        'OFFLINE_CEREMONY trust anchor prohibits online private key material.',
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    const keyId = envConfig.TRUST_ANCHOR_KEY_ID?.trim();
    const pubHex = envConfig.TRUST_ANCHOR_PUBLIC_KEY_HEX?.trim();
    if (!keyId || !pubHex) {
      throw new SigningProviderUnavailableError(
        'OFFLINE_CEREMONY trust anchor requires both TRUST_ANCHOR_KEY_ID and TRUST_ANCHOR_PUBLIC_KEY_HEX.',
        'SIGNING_PROVIDER_UNAVAILABLE',
      );
    }
    trustAnchorProvider = new OfflineCeremonyTrustAnchorProvider({
      keyId,
      publicKeyHex: pubHex,
      revokedKeyIds: trustRevokedKeyIds,
      allowTestKeys,
      disallowedPeerFingerprint: policyFpSoFar,
      disallowedPeerKeyIds: policyKeyIdsForSeparation,
    });
    trustAnchorConfigured = true;
  } else if (isTrustExternalHsm) {
    if (trustHasLocalMaterial || envConfig.TRUST_ANCHOR_PUBLIC_KEY_HEX?.trim()) {
      throw new SigningProviderUnavailableError(
        'TRUST_ANCHOR_PROVIDER=PKCS11_HSM must not be combined with raw local key env variables.',
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    const keyId = envConfig.TRUST_ANCHOR_KEY_ID?.trim();
    if (!keyId) {
      throw new SigningProviderUnavailableError(
        'TRUST_ANCHOR_PROVIDER=PKCS11_HSM requires TRUST_ANCHOR_KEY_ID.',
        'SIGNING_PROVIDER_UNAVAILABLE',
      );
    }
    const externalKeyRef = envConfig.TRUST_ANCHOR_EXTERNAL_KEY_REF?.trim() || keyId;
    const transport =
      options.externalTrustAnchorTransport ??
      new UnprovisionedExternalKmsTransport('PKCS11_HSM', 'TRUST_ANCHOR');

    trustAnchorProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'TRUST_ANCHOR',
      hardwareBacked: true,
      keyId,
      externalKeyRef,
      transport,
      revokedKeyIds: trustRevokedKeyIds,
      allowTestKeys,
      disallowedPeerFingerprint: policyFpSoFar,
      disallowedPeerKeyIds: policyKeyIdsForSeparation,
      expectedPublicKeyHex: options.expectedTrustAnchorPublicKeyHex,
      expectedKeyFingerprint: options.expectedTrustAnchorKeyFingerprint,
      defaultTimeoutMs,
    });
    trustAnchorConfigured = true;
  } else if (
    trustProviderKind === 'LOCAL_DEV_ENV' ||
    Boolean(trustPreknownKeyId) ||
    trustHasLocalMaterial
  ) {
    trustAnchorProvider = new LocalEnvEd25519Provider({
      role: 'TRUST_ANCHOR',
      keyId: envConfig.TRUST_ANCHOR_KEY_ID,
      privateKeyHex: envConfig.TRUST_ANCHOR_PRIVATE_KEY_HEX,
      privateKeyPem: envConfig.TRUST_ANCHOR_PRIVATE_KEY_PEM,
      privateKeyFile: envConfig.TRUST_ANCHOR_PRIVATE_KEY_FILE,
      revokedKeyIds: trustRevokedKeyIds,
      allowTestKeys,
      disallowedPeerFingerprint: policyFpSoFar,
      disallowedPeerKeyIds: policyKeyIdsForSeparation,
    });
    trustAnchorConfigured = true;
  } else {
    trustAnchorProvider = new UnconfiguredEd25519Provider(
      'TRUST_ANCHOR',
      'Trust anchor signing provider is not configured; trust bundle publication endpoints will fail closed (HTTP 503).',
    );
    trustAnchorConfigured = false;
  }

  return {
    policyProvider,
    trustAnchorProvider,
    policyConfigured,
    trustAnchorConfigured,
    policyReadinessMandatory: Boolean(envConfig.POLICY_SIGNING_REQUIRED) || policyConfigured,
    trustAnchorReadinessMandatory: trustAnchorConfigured,
  };
}

function enforcePeerSeparationOnProvider(
  provider: Ed25519SigningProvider,
  peerKeyId: string | null,
  peerKeyFingerprint: string | null,
): void {
  if (!peerKeyId && !peerKeyFingerprint) return;
  if (
    provider instanceof LocalEnvEd25519Provider ||
    provider instanceof ExternalKmsEd25519Provider
  ) {
    provider.enforcePeerRoleSeparation({ peerKeyId, peerKeyFingerprint });
  }
}

/**
 * Composes, eagerly initializes, cross-role validates, and wraps both signing providers
 * into their application-facing services (`PolicySigningService` and
 * `TrustBundleSigningService`) with an idempotent shutdown handle.
 */
export async function initializeSigningRuntime(
  params: InitializeSigningRuntimeParams,
): Promise<InitializedSigningRuntime> {
  const failFast = params.failFastOnInitError ?? true;
  const metrics = params.metrics ?? NOOP_SIGNING_METRICS;
  const audit = params.auditEmitter ?? NOOP_SIGNING_AUDIT;
  const created = createSigningProvidersFromEnv(params.env, params);
  const {
    policyProvider,
    trustAnchorProvider,
    policyConfigured,
    trustAnchorConfigured,
    policyReadinessMandatory,
    trustAnchorReadinessMandatory,
  } = created;

  const closeBothSafely = async (): Promise<void> => {
    await Promise.allSettled([policyProvider.close(), trustAnchorProvider.close()]);
  };

  // Eager async initialization (resolves & validates external KMS/HSM public keys before serving traffic)
  try {
    if (typeof policyProvider.initialize === 'function') {
      await policyProvider.initialize(params.initOptions);
    }
  } catch (err) {
    const errCode = err instanceof SigningProviderUnavailableError ? err.code : 'INIT_FAILED';
    metrics.providerUp('POLICY_SIGNING', policyProvider.kind, false);
    audit.emit({
      event: 'SIGNING_PROVIDER_INIT_FAILED',
      severity: 'CRITICAL',
      role: 'POLICY_SIGNING',
      provider: policyProvider.kind,
      errorCode: errCode,
    });
    if (failFast) {
      await closeBothSafely();
      throw err;
    }
    params.logger?.error(
      {
        role: 'POLICY_SIGNING',
        providerKind: policyProvider.kind,
        errorCode: errCode,
      },
      'Policy signing provider failed startup initialization (fail-closed)',
    );
  }

  try {
    if (typeof trustAnchorProvider.initialize === 'function') {
      await trustAnchorProvider.initialize(params.initOptions);
    }
  } catch (err) {
    const errCode = err instanceof SigningProviderUnavailableError ? err.code : 'INIT_FAILED';
    metrics.providerUp('TRUST_ANCHOR', trustAnchorProvider.kind, false);
    audit.emit({
      event: 'SIGNING_PROVIDER_INIT_FAILED',
      severity: 'CRITICAL',
      role: 'TRUST_ANCHOR',
      provider: trustAnchorProvider.kind,
      errorCode: errCode,
    });
    if (failFast) {
      await closeBothSafely();
      throw err;
    }
    params.logger?.error(
      {
        role: 'TRUST_ANCHOR',
        providerKind: trustAnchorProvider.kind,
        errorCode: errCode,
      },
      'Trust anchor provider failed startup initialization (fail-closed)',
    );
  }

  // Post-init symmetric cross-role separation verification (catches identical external HSM keys!)
  const policyKeyId = policyProvider.getKeyId();
  const policyFp = policyProvider.getKeyFingerprint();
  const trustKeyId = trustAnchorProvider.getKeyId();
  const trustFp = trustAnchorProvider.getKeyFingerprint();

  const keyIdCollision = Boolean(policyKeyId && trustKeyId && policyKeyId === trustKeyId);
  const fingerprintCollision = Boolean(policyFp && trustFp && policyFp === trustFp);

  enforcePeerSeparationOnProvider(policyProvider, trustKeyId, trustFp);
  enforcePeerSeparationOnProvider(trustAnchorProvider, policyKeyId, policyFp);

  if (keyIdCollision || fingerprintCollision) {
    metrics.providerUp('POLICY_SIGNING', policyProvider.kind, false);
    metrics.providerUp('TRUST_ANCHOR', trustAnchorProvider.kind, false);
    audit.emit({
      event: 'SIGNING_PROVIDER_INIT_FAILED',
      severity: 'CRITICAL',
      errorCode: 'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
    });
    if (failFast) {
      await closeBothSafely();
      throw new SigningProviderUnavailableError(
        'Cross-role key separation violation detected between POLICY_SIGNING and TRUST_ANCHOR during startup initialization.',
        'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      );
    }
    params.logger?.error(
      { keyIdCollision, fingerprintCollision },
      'Cross-role signing key collision detected; providers transitioned to fail-closed state',
    );
  }

  // Enforce POLICY_SIGNING_REQUIRED at startup when failFast is active
  if (params.env.POLICY_SIGNING_REQUIRED && !policyProvider.isAvailable() && failFast) {
    metrics.providerUp('POLICY_SIGNING', policyProvider.kind, false);
    audit.emit({
      event: 'SIGNING_PROVIDER_INIT_FAILED',
      severity: 'CRITICAL',
      role: 'POLICY_SIGNING',
      provider: policyProvider.kind,
      errorCode: 'SIGNING_PROVIDER_UNAVAILABLE',
    });
    await closeBothSafely();
    throw new SigningProviderUnavailableError(
      'POLICY_SIGNING_REQUIRED=true but policy signing provider is unavailable at startup; refusing to boot.',
      'SIGNING_PROVIDER_UNAVAILABLE',
    );
  }

  const policySigningService = new PolicySigningService({
    provider: policyProvider,
    configured: policyConfigured,
    readinessMandatory: policyReadinessMandatory,
    revocationCoordinator: params.revocationCoordinator,
    metrics,
    auditEmitter: audit,
  });
  const trustBundleSigningService = new TrustBundleSigningService({
    provider: trustAnchorProvider,
    configured: trustAnchorConfigured,
    readinessMandatory: trustAnchorReadinessMandatory,
    revocationCoordinator: params.revocationCoordinator,
    metrics,
    auditEmitter: audit,
  });

  // Redacted startup audit logging & initial provider availability gauges (zero private material or secrets)
  const policyMeta = policySigningService.getPublicMetadata();
  metrics.providerUp('POLICY_SIGNING', policyProvider.kind, policyMeta.available);
  if (policyMeta.available) {
    audit.emit({
      event: 'SIGNING_PROVIDER_INITIALIZED',
      severity: 'INFO',
      role: 'POLICY_SIGNING',
      provider: policyProvider.kind,
      keyId: policyMeta.keyId ?? undefined,
      outcome: 'HEALTHY',
    });
    params.logger?.info(
      {
        providerKind: policyProvider.kind,
        hardwareBacked: policyProvider.hardwareBacked,
        keyId: policyMeta.keyId,
        keyFingerprint: policyMeta.keyFingerprint,
      },
      'Policy signing service initialized (Ed25519 VEYONIX-POLICY-ENVELOPE-V1)',
    );
  } else {
    if (policyReadinessMandatory) {
      audit.emit({
        event: 'SIGNING_PROVIDER_DEGRADED',
        severity: 'WARNING',
        role: 'POLICY_SIGNING',
        provider: policyProvider.kind,
        outcome: 'UNAVAILABLE',
      });
    }
    params.logger?.warn(
      {
        providerKind: policyProvider.kind,
        available: false,
        configured: policyConfigured,
        mandatory: policyReadinessMandatory,
      },
      'Policy signing service unavailable — agent policy delivery endpoints will fail closed (HTTP 503)',
    );
  }

  const trustMeta = trustBundleSigningService.getPublicMetadata();
  const trustUp =
    trustMeta.available || Boolean(trustBundleSigningService.isOfflineOnly() && trustMeta.keyId);
  metrics.providerUp('TRUST_ANCHOR', trustAnchorProvider.kind, trustUp);
  if (trustMeta.available) {
    audit.emit({
      event: 'SIGNING_PROVIDER_INITIALIZED',
      severity: 'INFO',
      role: 'TRUST_ANCHOR',
      provider: trustAnchorProvider.kind,
      keyId: trustMeta.keyId ?? undefined,
      outcome: 'HEALTHY',
    });
    params.logger?.info(
      {
        providerKind: trustAnchorProvider.kind,
        hardwareBacked: trustAnchorProvider.hardwareBacked,
        keyId: trustMeta.keyId,
        keyFingerprint: trustMeta.keyFingerprint,
      },
      'Trust bundle signing service initialized (Ed25519 VEYONIX-TRUST-BUNDLE-V1)',
    );
  } else if (trustBundleSigningService.isOfflineOnly() && trustMeta.keyId) {
    audit.emit({
      event: 'SIGNING_PROVIDER_INITIALIZED',
      severity: 'INFO',
      role: 'TRUST_ANCHOR',
      provider: trustAnchorProvider.kind,
      keyId: trustMeta.keyId,
      outcome: 'OFFLINE_ONLY',
    });
    params.logger?.info(
      {
        providerKind: trustAnchorProvider.kind,
        hardwareBacked: trustAnchorProvider.hardwareBacked,
        keyId: trustMeta.keyId,
        keyFingerprint: trustMeta.keyFingerprint,
        offlineOnly: true,
      },
      'Trust anchor public verification metadata loaded in OFFLINE_CEREMONY mode (online signing disabled)',
    );
  } else {
    if (trustAnchorReadinessMandatory) {
      audit.emit({
        event: 'SIGNING_PROVIDER_DEGRADED',
        severity: 'WARNING',
        role: 'TRUST_ANCHOR',
        provider: trustAnchorProvider.kind,
        outcome: 'UNAVAILABLE',
      });
    }
    params.logger?.warn(
      {
        providerKind: trustAnchorProvider.kind,
        available: false,
        configured: trustAnchorConfigured,
      },
      'Trust bundle signing service unavailable — trust bundle publication endpoints will fail closed (HTTP 503)',
    );
  }

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    await Promise.allSettled([policySigningService.close(), trustBundleSigningService.close()]);
  };

  return {
    policyProvider,
    trustAnchorProvider,
    policySigningService,
    trustBundleSigningService,
    close,
  };
}
