/**
 * Bounded-cardinality signing metrics recorder (VEYONIX-T0M.32).
 *
 * All label values are mapped onto closed enumerations here, so no caller can leak
 * organization/device/user/correlation ids, fingerprints, key references or raw
 * vendor error strings into Prometheus label space.
 */
import { veyonixMetrics } from './metrics.registry';

export type SigningMetricRole = 'POLICY_SIGNING' | 'TRUST_ANCHOR';
export type SigningMetricOutcome =
  'success' | 'unavailable' | 'timeout' | 'cancelled' | 'revoked' | 'unverified' | 'error';

const PROVIDERS = new Set([
  'LOCAL_DEV_ENV',
  'AWS_KMS',
  'GCP_CLOUD_KMS',
  'PKCS11_HSM',
  'OFFLINE_CEREMONY',
]);

const ERROR_CODES = new Set([
  'SIGNING_PROVIDER_UNAVAILABLE',
  'SIGNING_PROVIDER_TIMEOUT',
  'SIGNING_PROVIDER_CANCELLED',
  'SIGNING_PROVIDER_UNINITIALIZED',
  'SIGNING_PROVIDER_KEY_REVOKED',
  'SIGNING_PROVIDER_KEY_MISMATCH',
  'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
  'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED',
  'SIGNING_PROVIDER_CLOSED',
  'SIGNING_REVOCATION_STATE_UNVERIFIED',
  'OFFLINE_SIGNING_REQUIRED',
  'KMS_PAYLOAD_LIMIT_EXCEEDED',
  'POLICY_SIGNING_UNAVAILABLE',
  'TRUST_BUNDLE_SIGNING_UNAVAILABLE',
]);

const REVOCATION_EVENT_OUTCOMES = new Set([
  'applied',
  'applied_local_commit',
  'duplicate',
  'already_revoked',
  'not_revoked_in_db',
  'fingerprint_mismatch',
  'unknown_org',
  'malformed',
  'oversized',
  'unsupported_version',
  'db_error',
  'published',
  'publish_failed',
]);

const RECONCILE_TRIGGERS = new Set(['startup', 'reconnect', 'event', 'staleness']);
const RECONCILE_OUTCOMES = new Set(['success', 'revoked_found', 'failure']);

export type RevocationSubscriberTransition =
  | 'initial_connect_attempt'
  | 'initial_connect_failed'
  | 'subscribed'
  | 'reconnect_attempt'
  | 'reconnect_failed'
  | 'subscribe_failed'
  | 'disconnected'
  | 'subscription_restored'
  | 'shutdown_cancelled';

const SUBSCRIBER_TRANSITIONS = new Set<string>([
  'initial_connect_attempt',
  'initial_connect_failed',
  'subscribed',
  'reconnect_attempt',
  'reconnect_failed',
  'subscribe_failed',
  'disconnected',
  'subscription_restored',
  'shutdown_cancelled',
]);

export function boundedErrorCode(code: string | undefined): string {
  if (!code) return 'none';
  return ERROR_CODES.has(code) ? code : 'other';
}

function boundedProvider(provider: string): string {
  return PROVIDERS.has(provider) ? provider : 'other';
}

export interface SigningMetricsRecorder {
  operation(params: {
    role: SigningMetricRole;
    provider: string;
    outcome: SigningMetricOutcome;
    errorCode?: string;
    seconds: number;
  }): void;
  providerUp(role: SigningMetricRole, provider: string, up: boolean): void;
  revocationEvent(outcome: string): void;
  reconciliation(trigger: string, outcome: string): void;
  subscriberTransition?(transition: RevocationSubscriberTransition): void;
}

export const prometheusSigningMetrics: SigningMetricsRecorder = {
  operation({ role, provider, outcome, errorCode, seconds }) {
    const p = boundedProvider(provider);
    veyonixMetrics.signingOperationsTotal.inc({
      role,
      provider: p,
      outcome,
      error_code: boundedErrorCode(errorCode),
    });
    veyonixMetrics.signingDurationSeconds.observe({ role, provider: p }, Math.max(0, seconds));
  },
  providerUp(role, provider, up) {
    veyonixMetrics.signingProviderUp.set({ role, provider: boundedProvider(provider) }, up ? 1 : 0);
  },
  revocationEvent(outcome) {
    veyonixMetrics.signingRevocationEventsTotal.inc({
      outcome: REVOCATION_EVENT_OUTCOMES.has(outcome) ? outcome : 'other',
    });
  },
  reconciliation(trigger, outcome) {
    veyonixMetrics.signingReconciliationTotal.inc({
      trigger: RECONCILE_TRIGGERS.has(trigger) ? trigger : 'other',
      outcome: RECONCILE_OUTCOMES.has(outcome) ? outcome : 'other',
    });
  },
  subscriberTransition(transition) {
    veyonixMetrics.signingRevocationSubscriberTransitionsTotal.inc({
      transition: SUBSCRIBER_TRANSITIONS.has(transition) ? transition : 'other',
    });
  },
};

export const NOOP_SIGNING_METRICS: SigningMetricsRecorder = {
  operation: () => undefined,
  providerUp: () => undefined,
  revocationEvent: () => undefined,
  reconciliation: () => undefined,
  subscriberTransition: () => undefined,
};
