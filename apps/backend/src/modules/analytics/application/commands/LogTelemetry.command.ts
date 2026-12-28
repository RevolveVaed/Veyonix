import { z } from 'zod';
import { PolicyAction } from '@veyonix/shared-types';
import { env } from '@config/index';

export const MAX_TELEMETRY_BATCH_SIZE = env.TELEMETRY_MAX_BATCH_SIZE;

export const logTelemetrySchema = z.object({
  visits: z
    .array(
      z.object({
        url: z.string().url().max(2048),
        domain: z.string().max(255),
        title: z.string().max(512).optional(),
        category: z.string().max(128).optional(),
        durationMs: z.number().int().nonnegative().max(86_400_000).optional(),
        action: z.enum(PolicyAction),
        visitedAt: z.coerce.date(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH_SIZE)
    .default([]),

  appUsages: z
    .array(
      z.object({
        appName: z.string().min(1).max(255),
        bundleId: z.string().max(255).optional(),
        durationMs: z.number().int().nonnegative().max(86_400_000),
        startedAt: z.coerce.date(),
        endedAt: z.coerce.date().optional(),
        isBlocked: z.boolean(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH_SIZE)
    .default([]),
});

export type LogTelemetryCommand = z.infer<typeof logTelemetrySchema>;
