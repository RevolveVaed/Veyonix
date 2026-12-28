/**
 * Veyonix Backend — Server Entry Point
 *
 * This file boots the Fastify application and starts listening.
 * It handles graceful shutdown on SIGTERM/SIGINT.
 */
import 'dotenv/config'; // Load .env before any config is parsed
import pino from 'pino';

import { env } from '@config/index';
import { loggerConfig } from '@config/logger';
import { closeAllQueues } from '@/queues';
import { startTelemetry, shutdownTelemetry } from '@/telemetry/otel';
import { createApp } from './app';

const logger = pino(loggerConfig);
const SHUTDOWN_TIMEOUT_MS = env.SHUTDOWN_TIMEOUT_MS;

async function bootstrap(): Promise<void> {
  startTelemetry(env.OTEL_SERVICE_NAME);
  let app: Awaited<ReturnType<typeof createApp>> | null = null;
  try {
    app = await createApp();
    setupGracefulShutdown(async () => {
      await app!.close();
      await shutdownTelemetry();
    });

    await app.listen({ port: env.APP_PORT, host: env.APP_HOST });
    logger.info(
      { port: env.APP_PORT, host: env.APP_HOST, env: env.NODE_ENV },
      `🚀 ${env.APP_NAME} API is running`,
    );
    logger.info(`📡 API: ${env.APP_BASE_URL}/api/v1`);
    if (env.SWAGGER_ENABLED) {
      logger.info(`📚 Swagger: ${env.APP_BASE_URL}${env.SWAGGER_ROUTE_PREFIX}`);
    }
  } catch (error) {
    logger.fatal({ err: error }, 'Failed to start server');
    if (app) {
      try {
        await app.close();
      } catch (closeErr) {
        logger.error({ err: closeErr }, 'Error closing resources after listen failure');
      }
    } else {
      try {
        const queueReport = await closeAllQueues();
        if (queueReport.failures.length > 0) {
          logger.error(
            {
              failures: queueReport.failures.map((f) => ({
                queue: f.queue,
                message: f.error.message,
              })),
            },
            'BullMQ queue close reported errors after startup failure',
          );
        }
      } catch (closeErr) {
        logger.error({ err: closeErr }, 'Error closing BullMQ queues after startup failure');
      }
    }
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
        logger.warn({ signal }, 'Duplicate shutdown signal ignored — shutdown already in progress');
        return;
      }
      isShuttingDown = true;
      logger.info({ signal }, 'Shutdown signal received');

      const forceExitTimer = setTimeout(() => {
        logger.fatal(
          { timeoutMs: SHUTDOWN_TIMEOUT_MS },
          'Graceful shutdown timed out — forcing process exit',
        );
        logger.flush();
        process.exit(1);
      }, SHUTDOWN_TIMEOUT_MS);
      forceExitTimer.unref();

      void stopFn()
        .then(() => {
          clearTimeout(forceExitTimer);
          logger.info('Server stopped gracefully');
          logger.flush();
          process.exit(0);
        })
        .catch((err) => {
          clearTimeout(forceExitTimer);
          logger.error({ err }, 'Error during graceful shutdown');
          logger.flush();
          process.exit(1);
        });
    });
  });
}

void bootstrap();

// Handle unhandled promise rejections (structured Pino logging only — never raw console.error)
process.on('unhandledRejection', (reason: unknown) => {
  if (reason instanceof Error) {
    logger.fatal({ err: reason }, `Unhandled Promise Rejection: ${reason.message} — shutting down`);
  } else {
    logger.fatal({ reason }, 'Unhandled Promise Rejection — shutting down');
  }
  logger.flush();
  process.exit(1);
});

// Handle uncaught exceptions
process.on('uncaughtException', (error: Error) => {
  logger.fatal({ err: error }, 'Uncaught Exception — shutting down');
  logger.flush();
  process.exit(1);
});
