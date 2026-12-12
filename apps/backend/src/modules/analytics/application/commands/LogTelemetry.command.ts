import { z } from 'zod';
import { PolicyAction } from '@veyonix/shared-types';
import { env } from '@config/index';

export const MAX_TELEMETRY_BATCH_SIZE = env.TELEMETRY_MAX_BATCH_SIZE;

export const logTelemetrySchema = z.object({
  visits: z
    .array(
      z.object({
        url: z.string().url(),
        domain: z.string(),
        title: z.string().optional(),
        category: z.string().optional(),
        durationMs: z.number().int().optional(),
        action: z.nativeEnum(PolicyAction),
        visitedAt: z.coerce.date(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH_SIZE)
    .default([]),

  appUsages: z
    .array(
      z.object({
        appName: z.string().min(1),
        bundleId: z.string().optional(),
        durationMs: z.number().int(),
        startedAt: z.coerce.date(),
        endedAt: z.coerce.date().optional(),
        isBlocked: z.boolean(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH_SIZE)
    .default([]),
});

export type LogTelemetryCommand = z.infer<typeof logTelemetrySchema>;
