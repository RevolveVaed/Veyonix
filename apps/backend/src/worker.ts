/**
 * Veyonix Backend — Standalone BullMQ Worker Process Entry Point
 *
 * Runs independently from `src/server.ts` so HTTP/WS traffic and background
 * compilation/dispatch/retention workloads scale and restart independently.
 */
import 'dotenv/config';
import pino from 'pino';

import { env } from '@config/index';
import { loggerConfig } from '@config/logger';
import { startTelemetry, shutdownTelemetry } from '@/telemetry/otel';
import { startWorkerRuntime, type WorkerRuntimeHandle } from './workers/worker-runtime';

const logger = pino(loggerConfig);
const SHUTDOWN_TIMEOUT_MS = env.SHUTDOWN_TIMEOUT_MS;

async function bootstrapWorker(): Promise<void> {
  startTelemetry(
    env.OTEL_SERVICE_NAME === 'veyonix-api' ? 'veyonix-worker' : env.OTEL_SERVICE_NAME,
  );

  let runtime: WorkerRuntimeHandle | null = null;
  try {
    runtime = await startWorkerRuntime(logger);
    setupGracefulShutdown(async () => {
      await runtime!.close();
      await shutdownTelemetry();
    });
  } catch (error) {
    logger.fatal({ err: error }, 'Failed to start worker runtime');
    if (runtime) {
      await runtime.close().catch(() => undefined);
    }
    await shutdownTelemetry().catch(() => undefined);
    logger.flush();
    process.exit(1);
  }
}

function setupGracefulShutdown(stopFn: () => Promise<void>): void {
  const signals: NodeJS.Signals[] = ['SIGTERM', 'SIGINT'];
  let isShuttingDown = false;

  signals.forEach((signal) => {
    process.on(signal, () => {
      if (isShuttingDown) {
        logger.warn({ signal }, 'Duplicate worker shutdown signal ignored');
        return;
      }
      isShuttingDown = true;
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
