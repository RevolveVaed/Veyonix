/**
 * Veyonix Backend — Standalone BullMQ Worker Process Entry Point
 *
 * Runs independently from `src/server.ts` so HTTP/WS traffic and background
 * compilation/dispatch/retention workloads scale and restart independently.
 * Exposes lightweight `/health/live` and `/health/ready` HTTP probes on
 * `WORKER_HEALTH_HOST:WORKER_HEALTH_PORT` for container/orchestrator checks.
 */
import 'dotenv/config';
import * as http from 'node:http';
import pino from 'pino';

import { env } from '@config/index';
import { loggerConfig } from '@config/logger';
import { startTelemetry, shutdownTelemetry } from '@/telemetry/otel';
import { startWorkerRuntime, type WorkerRuntimeHandle } from './workers/worker-runtime';

const logger = pino(loggerConfig);
const SHUTDOWN_TIMEOUT_MS = env.SHUTDOWN_TIMEOUT_MS;

function createWorkerHealthServer(
  getRuntime: () => WorkerRuntimeHandle | null,
  isShuttingDown: () => boolean,
): http.Server {
  return http.createServer((req, res) => {
    const urlPath = (req.url ?? '/').split('?')[0];

    if (req.method !== 'GET') {
      res.writeHead(405, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ status: 'method_not_allowed' }));
      return;
    }

    if (urlPath === '/health/live') {
      const alive = !isShuttingDown() && getRuntime() !== null;
      res.writeHead(alive ? 200 : 503, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          status: alive ? 'alive' : 'shutting_down',
          service: 'veyonix-worker',
        }),
      );
      return;
    }

    if (urlPath === '/health/ready' || urlPath === '/health') {
      const runtime = getRuntime();
      if (!runtime || isShuttingDown()) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ status: 'not_ready', service: 'veyonix-worker' }));
        return;
      }

      void runtime
        .checkHealth()
        .then((health) => {
          res.writeHead(health.healthy ? 200 : 503, { 'content-type': 'application/json' });
          res.end(
            JSON.stringify({
              status: health.healthy ? 'ready' : 'degraded',
              service: 'veyonix-worker',
              checks: {
                postgres: health.postgres,
                redis: health.redis,
                workersRunning: health.workersRunning,
                totalWorkers: health.totalWorkers,
              },
            }),
          );
        })
        .catch(() => {
          res.writeHead(503, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ status: 'degraded', service: 'veyonix-worker' }));
        });
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ status: 'not_found' }));
  });
}

async function closeHttpServer(server: http.Server): Promise<void> {
  if (!server.listening) return;
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
  });
}

async function bootstrapWorker(): Promise<void> {
  startTelemetry(
    env.OTEL_SERVICE_NAME === 'veyonix-api' ? 'veyonix-worker' : env.OTEL_SERVICE_NAME,
  );

  let runtime: WorkerRuntimeHandle | null = null;
  let shuttingDown = false;
  const healthServer = createWorkerHealthServer(
    () => runtime,
    () => shuttingDown,
  );

  try {
    runtime = await startWorkerRuntime(logger);

    await new Promise<void>((resolve, reject) => {
      healthServer.once('error', reject);
      healthServer.listen(env.WORKER_HEALTH_PORT, env.WORKER_HEALTH_HOST, () => {
        healthServer.off('error', reject);
        resolve();
      });
    });

    logger.info(
      { host: env.WORKER_HEALTH_HOST, port: env.WORKER_HEALTH_PORT },
      'Worker health server listening',
    );

    setupGracefulShutdown(
      () => {
        shuttingDown = true;
      },
      async () => {
        await closeHttpServer(healthServer);
        await runtime!.close();
        await shutdownTelemetry();
      },
    );
  } catch (error) {
    logger.fatal({ err: error }, 'Failed to start worker runtime');
    await closeHttpServer(healthServer).catch(() => undefined);
    if (runtime) {
      await runtime.close().catch(() => undefined);
    }
    await shutdownTelemetry().catch(() => undefined);
    logger.flush();
    process.exit(1);
  }
}

function setupGracefulShutdown(markShuttingDown: () => void, stopFn: () => Promise<void>): void {
  const signals: NodeJS.Signals[] = ['SIGTERM', 'SIGINT'];
  let isShuttingDown = false;

  signals.forEach((signal) => {
    process.on(signal, () => {
      if (isShuttingDown) {
        logger.warn({ signal }, 'Duplicate worker shutdown signal ignored');
        return;
      }
      isShuttingDown = true;
      markShuttingDown();
      logger.info({ signal }, 'Worker shutdown signal received');

      const forceExitTimer = setTimeout(() => {
        logger.fatal(
          { timeoutMs: SHUTDOWN_TIMEOUT_MS },
          'Worker graceful shutdown timed out — forcing process exit',
        );
        logger.flush();
        process.exit(1);
      }, SHUTDOWN_TIMEOUT_MS);
      forceExitTimer.unref();

      void stopFn()
        .then(() => {
          clearTimeout(forceExitTimer);
          logger.info('Worker stopped gracefully');
          logger.flush();
          process.exit(0);
        })
        .catch((err) => {
          clearTimeout(forceExitTimer);
          logger.error({ err }, 'Error during worker graceful shutdown');
          logger.flush();
          process.exit(1);
        });
    });
  });
}

void bootstrapWorker();

process.on('unhandledRejection', (reason: unknown) => {
  logger.fatal({ reason }, 'Worker Unhandled Promise Rejection — shutting down');
  logger.flush();
  process.exit(1);
});

process.on('uncaughtException', (error: Error) => {
  logger.fatal({ err: error }, 'Worker Uncaught Exception — shutting down');
  logger.flush();
  process.exit(1);
});
