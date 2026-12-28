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
};

export { register as metricsRegister };
