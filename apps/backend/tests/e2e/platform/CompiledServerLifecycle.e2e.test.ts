import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_ROOT = path.resolve(__dirname, '../../..');
const DIST_SERVER = path.join(BACKEND_ROOT, 'dist/server.js');

async function waitForServer(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // Server still booting
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for compiled server at ${url}`);
}

describe('Phase 2A/2B — T-22: Real Compiled Production Server TCP & SIGTERM Lifecycle', () => {
  it('verifies dist/server.js has zero unresolved aliases, boots over TCP, serves HTTP, and shuts down cleanly on duplicate SIGTERM', async () => {
    // 1. Verify production ESM artifact integrity (zero unresolved TypeScript path aliases)
    expect(fs.existsSync(DIST_SERVER)).toBe(true);
    const serverSource = fs.readFileSync(DIST_SERVER, 'utf8');
    expect(serverSource).not.toMatch(/(require\(|from\s+)["']@(config|modules|shared|)\//);

    // 2. Spawn real compiled production server over TCP on an ephemeral port
    const port = 39199;
    const baseUrl = `http://127.0.0.1:${port}`;
    const logs: string[] = [];

    const child = spawn(process.execPath, [DIST_SERVER], {
      cwd: BACKEND_ROOT,
      env: {
        ...process.env,
        NODE_ENV: 'test',
        LOG_LEVEL: 'info',
        APP_PORT: String(port),
        APP_HOST: '127.0.0.1',
        APP_BASE_URL: baseUrl,
        SWAGGER_ENABLED: 'true',
        METRICS_TOKEN: process.env['METRICS_TOKEN'] ?? 'test-metrics-token-0123456789',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    child.stdout.on('data', (chunk: Buffer) => logs.push(chunk.toString('utf8')));
    child.stderr.on('data', (chunk: Buffer) => logs.push(chunk.toString('utf8')));

    try {
      await waitForServer(`${baseUrl}/health/live`);

      // 3. Real TCP HTTP checks
      const liveRes = await fetch(`${baseUrl}/health/live`);
      expect(liveRes.status).toBe(200);
      expect(liveRes.headers.get('x-content-type-options')).toBe('nosniff');
      expect(liveRes.headers.get('x-correlation-id')).toBeTruthy();
      const liveBody = (await liveRes.json()) as { status: string };
      expect(liveBody.status).toBe('alive');

      const readyRes = await fetch(`${baseUrl}/health/ready`);
      expect(readyRes.status).toBe(200);
      const readyBody = (await readyRes.json()) as { status: string };
      expect(readyBody.status).toBe('ready');

      const docsRes = await fetch(`${baseUrl}/docs/json`);
      expect(docsRes.status).toBe(200);
      const spec = (await docsRes.json()) as { openapi: string };
      expect(spec.openapi).toBe('3.1.0');

      const unauthMetrics = await fetch(`${baseUrl}/metrics`);
      expect(unauthMetrics.status).toBe(401);

      const authMetrics = await fetch(`${baseUrl}/metrics`, {
        headers: {
          'x-metrics-token': process.env['METRICS_TOKEN'] ?? 'test-metrics-token-0123456789',
        },
      });
      expect(authMetrics.status).toBe(200);
      const metricsText = await authMetrics.text();
      expect(metricsText).toContain('# HELP veyonix_');

      // Disallowed CORS origin over real TCP must NOT return 500
      const corsRes = await fetch(`${baseUrl}/health/live`, {
        headers: { Origin: 'https://evil-tcp.example' },
      });
      expect(corsRes.status).toBe(200);
      expect(corsRes.headers.get('access-control-allow-origin')).toBeNull();

      // 4. Send duplicate SIGTERM to prove graceful shutdown + duplicate-signal guard
      const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(
        (resolve, reject) => {
          const timer = setTimeout(() => {
            child.kill('SIGKILL');
            reject(new Error(`Server hung on SIGTERM. Logs:\n${logs.join('')}`));
          }, 5000);
          child.once('exit', (code, signal) => {
            clearTimeout(timer);
            resolve({ code, signal });
          });
        },
      );

      child.kill('SIGTERM');
      child.kill('SIGTERM');

      const { code, signal } = await exitPromise;
      const combinedLogs = logs.join('');
      expect(signal).toBeNull();
      expect(code).toBe(0);
      expect(combinedLogs).toContain('Shutdown signal received');
      expect(combinedLogs).toContain('BullMQ queues closed');
      expect(combinedLogs).toContain('PostgreSQL disconnected');
      expect(combinedLogs).toContain('Redis disconnected');
      expect(combinedLogs).toContain('Server stopped gracefully');
    } finally {
      if (child.exitCode === null && !child.killed) {
        child.kill('SIGKILL');
      }
    }
  });
});
