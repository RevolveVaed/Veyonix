// ============================================================
// Veyonix Signed Trust Bundle & Provisioning Protocol
// (VEYONIX-TRUST-BUNDLE-V1 / VEYONIX-TRUST-PROVISIONING-V1)
// Shared contracts between Control Plane (TypeScript) and Agent (Rust)
// Mission: VEYONIX-T0M.9 (DEF-021 / DEF-022 / DEF-024 / DEF-025)
// ============================================================

export const TRUST_BUNDLE_DOMAIN_V1 = 'VEYONIX-TRUST-BUNDLE-V1' as const;
export const TRUST_BUNDLE_FORMAT_V1 = 1 as const;
export const TRUST_PROVISIONING_ARTIFACT_V1 = 'VEYONIX-TRUST-PROVISIONING-V1' as const;

export type TrustBundleScope = 'ORGANIZATION' | 'GLOBAL';

export type TrustKeyLifecycleStatus = 'ACTIVE' | 'NEXT' | 'RETIRED' | 'REVOKED';

export interface TrustRootAnchorEntry {
  keyId: string;
  publicKeyHex: string;
  status: TrustKeyLifecycleStatus;
  notBefore?: string;
  notAfter?: string;
  revokedAt?: string;
  revocationReason?: string;
}

export interface TrustPolicySigningKeyEntry {
  keyId: string;
  publicKeyHex: string;
  status: TrustKeyLifecycleStatus;
  notBefore?: string;
  notAfter?: string;
  revokedAt?: string;
  revocationReason?: string;
}

export interface TrustBundlePayload {
  bundleId: string;
  bundleVersion: number;
  scope: TrustBundleScope;
  organizationId?: string;
  issuedAt: string;
  expiresAt?: string;
  rootAnchors: TrustRootAnchorEntry[];
  revokedRootKeyIds: string[];
  policySigningKeys: TrustPolicySigningKeyEntry[];
  revokedPolicyKeyIds: string[];
}

export interface SignedTrustBundleEnvelope {
  formatVersion: 1;
  signingDomain: typeof TRUST_BUNDLE_DOMAIN_V1;
  issuerKeyId: string;
  /** Exact compact canonical UTF-8 JSON string of TrustBundlePayload, verified before parsing. */
  payload: string;
  /** 128 lowercase hex characters encoding the 64-byte Ed25519 signature. */
  signature: string;
}

export interface TrustProvisioningArtifact {
  formatVersion: 1;
  artifactType: typeof TRUST_PROVISIONING_ARTIFACT_V1;
  provisioningId: string;
  provisioningVersion: number;
  organizationId: string;
  trustAnchors: Record<string, string>;
  initialTrustBundle?: SignedTrustBundleEnvelope | null;
  createdAt: string;
}

export interface CompiledPolicyRollbackMetadata {
  rollbackId: string;
  policyId: string;
  targetPolicyVersion: number;
  previousPolicyVersion?: number;
  targetVersionId: string;
  reason: string;
  actorId: string;
  rolledBackAt: string;
}

// ============================================================
// Offline Revocation & Trust Freshness Observability (DEF-030)
// ============================================================

export type TrustBundleObservabilityStatus =
  | 'FRESH'
  | 'AUTHENTIC_STALE'
  | 'EXPIRED_BY_POLICY'
  | 'INVALID'
  | 'REVOKED'
  | 'UNAVAILABLE'
  | 'UNPROVISIONED';

export type RevocationSyncStatus = 'SYNCHRONIZED' | 'LAGGING' | 'UNPROVISIONED' | 'NOT_PUBLISHED';

export interface AgentTrustPostureReport {
  bundleVersion?: number;
  lastTrustSyncAt?: string;
  trustBundleStatus: TrustBundleObservabilityStatus;
  policySequence?: number;
  offlineDurationSecs?: number;
  clockRollbackDetected: boolean;
  reconnectedAfterOffline: boolean;
  revokedKeyCount?: number;
}

export interface OrganizationTrustFreshnessPolicy {
  organizationId: string;
  maxTrustBundleStalenessHours: number | null;
  offlineAlertThresholdHours: number;
  checkinExpectedIntervalMins: number;
  enforceStaleBundleExpiry: boolean;
  escalationSeverity: 'INFO' | 'WARNING' | 'CRITICAL';
  updatedAt: string | null;
}

export interface DeviceRevocationObservabilityEntry {
  deviceId: string;
  hostname: string;
  status: string;
  trustBundleVersion: number | null;
  latestOrgBundleVersion: number | null;
  revocationSyncStatus: RevocationSyncStatus;
  trustBundleStatus: TrustBundleObservabilityStatus;
  lastTrustSyncAt: string | null;
  lastPolicySequence: number | null;
  lastSeenAt: string;
  timeOfflineSecs: number;
  clockRollbackDetectedAt: string | null;
  lastReconnectedAt: string | null;
  alertTriggered: boolean;
  alertReasons: string[];
}

export interface FleetRevocationObservabilitySummary {
  organizationId: string;
  latestOrgBundleVersion: number | null;
  latestOrgBundleIssuedAt: string | null;
  policy: OrganizationTrustFreshnessPolicy;
  counts: {
    totalDevices: number;
    fresh: number;
    authenticStale: number;
    expiredByPolicy: number;
    invalid: number;
    revoked: number;
    unavailable: number;
    unprovisioned: number;
    revocationLagging: number;
    offlineAlertDevices: number;
    clockRollbackAlerts: number;
  };
  devices: DeviceRevocationObservabilityEntry[];
}
