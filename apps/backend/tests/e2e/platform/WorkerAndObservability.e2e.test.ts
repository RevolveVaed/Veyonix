import { describe, it, expect, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { trace, context } from '@opentelemetry/api';
import { Queue } from 'bullmq';

import { createApp } from '@/app';
import { createPrismaClient } from '@/bootstrap/prisma';
import { buildBullMqConnection, getBullMqPrefix } from '@/queues';
import { QueueNames } from '@config/queues';
import { startWorkerRuntime } from '@/workers/worker-runtime';
import { getActiveTraceContext } from '@/telemetry/otel';
import { loggerConfig } from '@config/logger';
import {
  CommandStatus,
  CommandType,
  DeviceStatus,
  EnrollmentStatus,
  OrganizationType,
  ProductEdition,
} from '@/generated/prisma/client';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_ROOT = path.resolve(__dirname, '../../..');
const DIST_WORKER = path.join(BACKEND_ROOT, 'dist/worker.js');

async function waitForCondition(
  check: () => Promise<boolean>,
  timeoutMs = 10_000,
  intervalMs = 150,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for worker condition`);
}

describe('Phase 3 — Standalone BullMQ Worker Runtime & Observability (OTel + Prometheus)', () => {
  const managedPrisma = createPrismaClient({
    connectionString: process.env['DATABASE_URL']!,
    poolMin: 1,
    poolMax: 4,
  });
  const { prisma } = managedPrisma;

  afterAll(async () => {
    await managedPrisma.disconnect();
  });

  it('exposes custom Veyonix Prometheus business metrics at /metrics', async () => {
    const app = await createApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/metrics',
        headers: {
          'x-metrics-token': process.env['METRICS_TOKEN'] ?? 'test-metrics-token-0123456789',
        },
      });
      expect(res.statusCode).toBe(200);
      expect(res.body).toContain('veyonix_ws_connected_agents');
      expect(res.body).toContain('veyonix_commands_issued_total');
      expect(res.body).toContain('veyonix_telemetry_events_ingested_total');
      expect(res.body).toContain('veyonix_policy_compilations_total');
      expect(res.body).toContain('veyonix_worker_jobs_processed_total');
    } finally {
      await app.close();
    }
  });

  it('correlates active OpenTelemetry trace_id and span_id in Pino logger mixin', () => {
    // No active span -> empty object
    const mixin = loggerConfig.mixin as (() => Record<string, unknown>) | undefined;
    expect(mixin ? mixin() : {}).toEqual({});

    const fakeSpan = trace.wrapSpanContext({
      traceId: '11111111111111111111111111111111',
      spanId: '2222222222222222',
      traceFlags: 1,
    });
    const spanCtx = trace.setSpan(context.active(), fakeSpan);
    const correlated = getActiveTraceContext(spanCtx);

    expect(correlated).toEqual({
      trace_id: '11111111111111111111111111111111',
      span_id: '2222222222222222',
    });
  });

  it('executes real BullMQ cleanup and policy-sync jobs in worker runtime and persists results to PostgreSQL', async () => {
    const tenant = await prisma.tenant.create({
      data: { name: 'Worker Test Tenant', slug: `wrk-t-${crypto.randomUUID().slice(0, 8)}` },
    });
    const org = await prisma.organization.create({
      data: {
        tenantId: tenant.id,
        name: 'Worker Test Org',
        slug: `wrk-o-${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.ENTERPRISE,
        productEdition: ProductEdition.ENTERPRISE,
      },
    });
    const device = await prisma.device.create({
      data: {
        organizationId: org.id,
        hostname: 'worker-test-pc',
        os: 'windows',
        architecture: 'x86_64',
        status: DeviceStatus.ACTIVE,
        enrollmentStatus: EnrollmentStatus.COMPLETED,
        deviceSecretHash: 'unused-ed25519',
        agentVersion: '0.2.0',
      },
    });
    const policy = await prisma.policy.create({
      data: {
        organizationId: org.id,
        name: 'USB Hardening',
        category: 'SECURITY',
        status: 'ACTIVE',
      },
    });
    await prisma.policyVersion.create({
      data: {
        policyId: policy.id,
        versionNumber: 1,
        configuration: { usbBlock: { enabled: true } },
        createdBy: crypto.randomUUID(),
      },
    });
    await prisma.policyAssignment.create({
      data: {
        policyId: policy.id,
        targetType: 'ORGANIZATION',
        targetId: org.id,
        priority: 10,
        assignedBy: crypto.randomUUID(),
      },
    });
    const expiredCmd = await prisma.deviceCommand.create({
      data: {
        organizationId: org.id,
        deviceId: device.id,
        type: CommandType.REFRESH_POLICY,
        status: CommandStatus.PENDING,
        expiresAt: new Date(Date.now() - 60_000), // already expired
      },
    });

    const connection = buildBullMqConnection();
    const prefix = getBullMqPrefix();
    const testCleanupQueue = new Queue(QueueNames.CLEANUP, { connection, prefix });
    const testPolicySyncQueue = new Queue(QueueNames.POLICY_SYNC, { connection, prefix });
    const workerRuntime = await startWorkerRuntime();
    try {
      await testCleanupQueue.add('expire-commands-test', { pruneDedupOlderThanDays: 45 });
      await testPolicySyncQueue.add('compile-policy-test', {
        organizationId: org.id,
        deviceId: device.id,
        policyIds: [policy.id],
        reason: 'POLICY_UPDATED',
      });

      await waitForCondition(async () => {
        const cmd = await prisma.deviceCommand.findUnique({ where: { id: expiredCmd.id } });
        const compiled = await prisma.compiledPolicy.findFirst({ where: { deviceId: device.id } });
        return cmd?.status === CommandStatus.EXPIRED && compiled !== null;
      });

      const cmdAfter = await prisma.deviceCommand.findUniqueOrThrow({
        where: { id: expiredCmd.id },
      });
      expect(cmdAfter.status).toBe(CommandStatus.EXPIRED);

      const compiledAfter = await prisma.compiledPolicy.findFirstOrThrow({
        where: { deviceId: device.id },
        orderBy: { version: 'desc' },
      });
      expect(compiledAfter.version).toBe(1);
      expect(compiledAfter.policyHash).toMatch(/^[a-f0-9]{64}$/);
      expect(compiledAfter.configuration).toEqual({ usbBlock: { enabled: true } });

      // IRA-001: Cross-tenant or missing organizationId in worker job MUST fail closed
      const forgedOrgId = crypto.randomUUID();
      const forgedJob = await testPolicySyncQueue.add(
        'compile-policy-forged-org',
        {
          organizationId: forgedOrgId,
          deviceId: device.id,
          policyIds: [policy.id],
          reason: 'MANUAL',
        },
        { attempts: 1 },
      );
      await waitForCondition(async () => (await forgedJob.getState()) === 'failed', 10_000, 100);
      const countAfterForged = await prisma.compiledPolicy.count({
        where: { deviceId: device.id },
      });
      expect(countAfterForged).toBe(1);
    } finally {
      await testCleanupQueue.close();
      await testPolicySyncQueue.close();
      await workerRuntime.close();
    }
  });

  it('boots real compiled dist/worker.js process, serves /health/live & /health/ready, and exits 0 cleanly on duplicate SIGTERM', async () => {
    expect(fs.existsSync(DIST_WORKER)).toBe(true);
    const logs: string[] = [];
    const workerHealthPort = 39201;

    const child = spawn(process.execPath, [DIST_WORKER], {
      cwd: BACKEND_ROOT,
      env: {
        ...process.env,
        NODE_ENV: 'test',
        LOG_LEVEL: 'info',
        WORKER_HEALTH_HOST: '127.0.0.1',
        WORKER_HEALTH_PORT: String(workerHealthPort),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    child.stdout.on('data', (chunk: Buffer) => logs.push(chunk.toString('utf8')));
    child.stderr.on('data', (chunk: Buffer) => logs.push(chunk.toString('utf8')));

    try {
      await waitForCondition(
        async () => logs.join('').includes('Worker health server listening'),
        15_000,
        150,
      );

      // IRA-008: Verify real HTTP worker health probes
      const liveRes = await fetch(`http://127.0.0.1:${workerHealthPort}/health/live`);
      expect(liveRes.status).toBe(200);
      const liveBody = (await liveRes.json()) as { status: string; service: string };
      expect(liveBody.status).toBe('alive');
      expect(liveBody.service).toBe('veyonix-worker');

      const readyRes = await fetch(`http://127.0.0.1:${workerHealthPort}/health/ready`);
      expect(readyRes.status).toBe(200);
      const readyBody = (await readyRes.json()) as {
        status: string;
        checks: { postgres: boolean; redis: boolean; workersRunning: number; totalWorkers: number };
      };
      expect(readyBody.status).toBe('ready');
      expect(readyBody.checks.postgres).toBe(true);
      expect(readyBody.checks.redis).toBe(true);
      expect(readyBody.checks.workersRunning).toBe(readyBody.checks.totalWorkers);
      expect(readyBody.checks.totalWorkers).toBe(8);

      const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
        (resolve, reject) => {
          const timer = setTimeout(() => {
            child.kill('SIGKILL');
            reject(new Error(`Worker hung on SIGTERM. Logs:\n${logs.join('')}`));
          }, 8000);
          child.once('exit', (code, signal) => {
            clearTimeout(timer);
            resolve({ code, signal });
          });
        },
      );

      child.kill('SIGTERM');
      child.kill('SIGTERM');

      const { code, signal } = await exitPromise;
      const combined = logs.join('');
      expect(signal).toBeNull();
      expect(code).toBe(0);
      expect(combined).toContain('BullMQ workers closed');
      expect(combined).toContain('Worker PostgreSQL disconnected');
      expect(combined).toContain('Worker stopped gracefully');
    } finally {
      if (child.exitCode === null && !child.killed) {
        child.kill('SIGKILL');
      }
    }
  });
});
