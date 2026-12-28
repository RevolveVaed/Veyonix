// ============================================================
// Veyonix Signed Policy Delivery Protocol (VEYONIX-POLICY-ENVELOPE-V1)
// Shared contracts between Control Plane (TypeScript) and Agent (Rust)
// ============================================================

export const POLICY_ENVELOPE_DOMAIN_V1 = 'VEYONIX-POLICY-ENVELOPE-V1' as const;
export const POLICY_ENVELOPE_FORMAT_V1 = 1 as const;

export type PolicyAudienceScope = 'DEVICE' | 'ORGANIZATION';

export interface PolicyRollbackAuthorization {
  targetPolicyVersion: number;
  previousPolicyVersion?: number;
  reason: string;
}

export interface PolicyEnvelopePayload {
  envelopeId: string;
  policyId: string;
  policyVersion: number;
  sequence: number;
  organizationId: string;
  scope: PolicyAudienceScope;
  deviceId?: string;
  policyHash: string;
  configuration: Record<string, unknown>;
  compiledAt: string;
  issuedAt: string;
  rollback?: PolicyRollbackAuthorization;
}

export interface SignedPolicyEnvelope {
  formatVersion: 1;
  signingDomain: typeof POLICY_ENVELOPE_DOMAIN_V1;
  keyId: string;
  /** Exact canonical UTF-8 JSON string of PolicyEnvelopePayload, signed before parsing. */
  payload: string;
  /** 128 lowercase hex characters encoding the 64-byte Ed25519 signature. */
  signature: string;
}

export interface PolicyTrustStoreConfig {
  trustedKeys: Record<string, string>;
  revokedKeyIds: string[];
}
