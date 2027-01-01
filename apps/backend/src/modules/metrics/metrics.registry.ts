/**
 * Veyonix Backend — Prometheus Metrics Registry
 *
 * Exposes default Node.js runtime metrics plus Veyonix operational business
 * counters & gauges (idempotent across Vitest/hot-reload imports).
 */
import { Counter, Gauge, Histogram, collectDefaultMetrics, register } from 'prom-client';

if (!register.getSingleMetric('veyonix_process_cpu_user_seconds_total')) {
  collectDefaultMetrics({ prefix: 'veyonix_' });
}

function getOrCreateGauge(name: string, help: string, labelNames: string[] = []): Gauge {
  const existing = register.getSingleMetric(name);
  if (existing) return existing as Gauge;
  return new Gauge({ name, help, labelNames });
}

function getOrCreateCounter(name: string, help: string, labelNames: string[] = []): Counter {
  const existing = register.getSingleMetric(name);
  if (existing) return existing as Counter;
  return new Counter({ name, help, labelNames });
}

function getOrCreateHistogram(
  name: string,
  help: string,
  labelNames: string[] = [],
  buckets?: number[],
): Histogram {
  const existing = register.getSingleMetric(name);
  if (existing) return existing as Histogram;
  return new Histogram({ name, help, labelNames, ...(buckets ? { buckets } : {}) });
}

let signingStalenessProvider: (() => number) | null = null;

/** Registers the process-wide source for the revocation-sync staleness gauge (T0M.32). */
export function setSigningStalenessProvider(provider: (() => number) | null): void {
  signingStalenessProvider = provider;
}

function getOrCreateStalenessGauge(): Gauge {
  const name = 'veyonix_signing_revocation_sync_staleness_seconds';
  const existing = register.getSingleMetric(name);
  if (existing) return existing as Gauge;
  return new Gauge({
    name,
    help: 'Seconds since the last successful authoritative (PostgreSQL) signing-revocation verification on this replica; 0 until the first verification',
    collect() {
      this.set(signingStalenessProvider ? signingStalenessProvider() : 0);
    },
  });
}

export const veyonixMetrics = {
  wsConnectedAgents: getOrCreateGauge(
    'veyonix_ws_connected_agents',
    'Number of currently connected Windows endpoint agents over WebSocket',
  ),
  commandsIssuedTotal: getOrCreateCounter(
    'veyonix_commands_issued_total',
    'Total durable device commands issued',
    ['type', 'status'],
  ),
  commandsLatencySeconds: getOrCreateHistogram(
    'veyonix_commands_latency_seconds',
    'End-to-end command completion latency in seconds',
    ['type'],
    [0.1, 0.5, 1, 2.5, 5, 15, 30, 60],
  ),
  telemetryEventsIngestedTotal: getOrCreateCounter(
    'veyonix_telemetry_events_ingested_total',
    'Total telemetry events accepted or deduplicated',
    ['outcome'],
  ),
  policyCompilationsTotal: getOrCreateCounter(
    'veyonix_policy_compilations_total',
    'Total device policy compilations executed',
    ['status'],
  ),
  authFailuresTotal: getOrCreateCounter(
    'veyonix_auth_failures_total',
    'Total authentication failures by principal kind',
    ['kind', 'reason'],
  ),
  workerJobsProcessedTotal: getOrCreateCounter(
    'veyonix_worker_jobs_processed_total',
    'Total BullMQ worker jobs processed by queue and status',
    ['queue', 'status'],
  ),

  // ── Signing runtime (T0M.32) — closed-enum labels only, never ids/fingerprints/vendor text ──
  signingOperationsTotal: getOrCreateCounter(
    'veyonix_signing_operations_total',
    'Signing attempts by role, provider kind, outcome and whitelisted error code',
    ['role', 'provider', 'outcome', 'error_code'],
  ),
  signingDurationSeconds: getOrCreateHistogram(
    'veyonix_signing_duration_seconds',
    'Signing operation latency in seconds by role and provider kind',
    ['role', 'provider'],
    [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
  ),
  signingProviderUp: getOrCreateGauge(
    'veyonix_signing_provider_up',
    'Signing provider availability (1 = healthy or offline-only by design, 0 = unavailable)',
    ['role', 'provider'],
  ),
  signingRevocationEventsTotal: getOrCreateCounter(
    'veyonix_signing_revocation_events_total',
    'Signing-key revocation notification processing outcomes',
    ['outcome'],
  ),
  signingReconciliationTotal: getOrCreateCounter(
    'veyonix_signing_reconciliation_total',
    'Authoritative revocation-state reconciliation outcomes by trigger',
    ['trigger', 'outcome'],
  ),
  signingRevocationSubscriberTransitionsTotal: getOrCreateCounter(
    'veyonix_signing_revocation_subscriber_transitions_total',
    'Signing revocation Redis subscriber supervisor lifecycle transitions',
    ['transition'],
  ),
  signingRevocationSyncStalenessSeconds: getOrCreateStalenessGauge(),

  // ── BullMQ Producer & Durable Dispatch Observability (T0M.32.3) ──
  // Strictly low-cardinality closed-enum labels only (queue, outcome, reason, layer);
  // never tenant/org/device/user IDs, payloads, credentials, or Redis URLs.
  queueProducerEnqueueTotal: getOrCreateCounter(
    'veyonix_queue_producer_enqueue_total',
    'BullMQ producer enqueue outcomes by queue, outcome, and sanitized error reason',
    ['queue', 'outcome', 'reason'],
  ),
  queueDuplicateDispatchTotal: getOrCreateCounter(
    'veyonix_queue_duplicate_dispatch_total',
    'Duplicate job dispatches detected at producer jobId dedup or worker authoritative DB idempotency layer',
    ['queue', 'layer'],
  ),
  durableDispatchRetriesTotal: getOrCreateCounter(
    'veyonix_durable_dispatch_retries_total',
    'Durable outbox reconciliation dispatch retry attempts by queue and outcome',
    ['queue', 'outcome'],
  ),
  durableDispatchPending: getOrCreateGauge(
    'veyonix_durable_dispatch_pending',
    'Current count of pending durable PostgreSQL intents awaiting background dispatch',
    ['queue'],
  ),
  durableDispatchOldestAgeSeconds: getOrCreateGauge(
    'veyonix_durable_dispatch_oldest_age_seconds',
    'Age in seconds of the oldest pending durable dispatch record in PostgreSQL',
    ['queue'],
  ),
  workerRedisRecoveryTotal: getOrCreateCounter(
    'veyonix_worker_redis_recovery_total',
    'Worker runtime Redis connectivity lifecycle transitions',
    ['outcome'],
  ),
};

export { register as metricsRegister };
