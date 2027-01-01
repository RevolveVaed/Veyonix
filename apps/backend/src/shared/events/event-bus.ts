/**
 * Veyonix — Domain Event Bus
 *
 * Lightweight typed event bus backed by BullMQ.
 * Domain events are published from command handlers after
 * successful state changes, and consumed by workers.
 *
 * This decouples modules: auth doesn't import notifications —
 * it just emits UserRegistered, and notifications subscribes.
 */
import type { Queue } from 'bullmq';
import {
  analyticsQueue,
  emailQueue,
  notificationsQueue,
  policySyncQueue,
  agentQueue,
  enqueueProducerJob,
} from '@/queues';

// ── Domain Event Base ─────────────────────────────────────────

export interface DomainEvent<T = unknown> {
  type: string;
  occurredAt: string; // ISO 8601
  aggregateId: string; // The ID of the entity this event is about
  organizationId?: string;
  payload: T;
  metadata?: Record<string, unknown>;
}

// ── Event Type Registry ───────────────────────────────────────

export enum DomainEventType {
  // Auth
  USER_REGISTERED = 'auth.user_registered',
  USER_EMAIL_VERIFIED = 'auth.user_email_verified',
  PASSWORD_RESET_REQUESTED = 'auth.password_reset_requested',
  USER_LOGGED_IN = 'auth.user_logged_in',
  USER_LOGGED_OUT = 'auth.user_logged_out',
  USER_LOGIN_FAILED = 'auth.user_login_failed',

  // Devices
  DEVICE_ENROLLED = 'device.enrolled',
  DEVICE_ONLINE = 'device.online',
  DEVICE_OFFLINE = 'device.offline',
  DEVICE_COMMAND_ISSUED = 'device.command_issued',
  DEVICE_COMMAND_COMPLETED = 'device.command_completed',

  // Policies
  POLICY_CREATED = 'policy.created',
  POLICY_UPDATED = 'policy.updated',
  POLICY_ASSIGNED = 'policy.assigned',
  POLICY_UNASSIGNED = 'policy.unassigned',

  // Analytics
  WEBSITE_BLOCKED = 'analytics.website_blocked',
  FOCUS_SESSION_COMPLETED = 'analytics.focus_session_completed',
  ALERT_GENERATED = 'analytics.alert_generated',

  // Subscriptions
  SUBSCRIPTION_CREATED = 'billing.subscription_created',
  SUBSCRIPTION_EXPIRED = 'billing.subscription_expired',
  SUBSCRIPTION_RENEWED = 'billing.subscription_renewed',
}

// ── Queue routing map ─────────────────────────────────────────
// Each event type maps to which queues should receive it.

type QueueName = 'analytics' | 'email' | 'notifications' | 'policy-sync' | 'agent';

const eventRoutes: Partial<Record<DomainEventType, QueueName[]>> = {
  [DomainEventType.USER_REGISTERED]: ['email', 'notifications'],
  [DomainEventType.USER_EMAIL_VERIFIED]: ['notifications'],
  [DomainEventType.PASSWORD_RESET_REQUESTED]: ['email'],
  [DomainEventType.DEVICE_ENROLLED]: ['notifications', 'analytics'],
  [DomainEventType.DEVICE_ONLINE]: ['analytics'],
  [DomainEventType.DEVICE_OFFLINE]: ['analytics', 'notifications'],
  [DomainEventType.POLICY_UPDATED]: ['policy-sync'],
  [DomainEventType.POLICY_ASSIGNED]: ['policy-sync', 'analytics'],
  [DomainEventType.ALERT_GENERATED]: ['notifications'],
  [DomainEventType.SUBSCRIPTION_EXPIRED]: ['notifications'],
  [DomainEventType.DEVICE_COMMAND_ISSUED]: ['agent'],
  [DomainEventType.FOCUS_SESSION_COMPLETED]: ['analytics'],
};

const queueMap: Record<QueueName, Queue> = {
  analytics: analyticsQueue,
  email: emailQueue,
  notifications: notificationsQueue,
  'policy-sync': policySyncQueue,
  agent: agentQueue,
};

// ── Event Publisher ───────────────────────────────────────────

/**
 * Publish a domain event.
 *
 * The event is routed to all configured queues for the event type.
 * Workers in those queues handle the actual side effects.
 *
 * Usage:
 *   await publishEvent(DomainEventType.USER_REGISTERED, {
 *     aggregateId: user.id,
 *     organizationId: user.organizationId,
 *     payload: { email: user.email, role: user.role },
 *   });
 */
/**
 * Sanitizes BullMQ v5 custom jobId values (BullMQ v5 forbids `:` in custom jobId — T0K-REDIS-001).
 */
export function buildSafeBullMqJobId(type: string, aggregateId: string, suffix?: string): string {
  const safeType = type.replace(/[^a-zA-Z0-9_-]/g, '-');
  const safeAgg = aggregateId.replace(/[^a-zA-Z0-9_-]/g, '-');
  const safeSuffix = (suffix ?? `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`).replace(
    /[^a-zA-Z0-9_-]/g,
    '-',
  );
  return `${safeType}-${safeAgg}-${safeSuffix}`;
}

/**
 * Translates a typed `DomainEvent` into the exact queue DTO expected by the target
 * BullMQ worker (prevents poison-pill schema mismatches — T0K-REDIS-001).
 */
export function adaptDomainEventForQueue<T>(
  queueName: QueueName,
  event: DomainEvent<T>,
): Record<string, unknown> | null {
  const payload = (event.payload ?? {}) as Record<string, unknown>;
  switch (queueName) {
    case 'notifications':
      return {
        userId: typeof payload['userId'] === 'string' ? payload['userId'] : event.aggregateId,
        organizationId: event.organizationId ?? '',
        title: typeof payload['type'] === 'string' ? payload['type'] : event.type,
        body:
          typeof payload['message'] === 'string'
            ? payload['message']
            : `Domain event ${event.type} occurred.`,
        channels: ['in-app'],
        metadata: {
          eventType: event.type,
          aggregateId: event.aggregateId,
          occurredAt: event.occurredAt,
          ...(typeof payload['severity'] === 'string' ? { severity: payload['severity'] } : {}),
          ...(typeof payload['deviceId'] === 'string' ? { deviceId: payload['deviceId'] } : {}),
        },
      };
    case 'analytics': {
      const deviceId =
        typeof payload['deviceId'] === 'string' ? payload['deviceId'] : event.aggregateId;
      return {
        type: 'BEHAVIOR_EVENT',
        deviceId,
        payload: {
          eventType: event.type,
          organizationId: event.organizationId ?? null,
          occurredAt: event.occurredAt,
          ...payload,
        },
      };
    }
    case 'policy-sync':
      if (!event.organizationId || typeof payload['deviceId'] !== 'string') {
        return null;
      }
      return {
        organizationId: event.organizationId,
        deviceId: payload['deviceId'],
        policyIds: Array.isArray(payload['policyIds']) ? payload['policyIds'] : [],
        reason: 'POLICY_UPDATED',
      };
    case 'agent':
      if (
        !event.organizationId ||
        typeof payload['deviceId'] !== 'string' ||
        typeof payload['commandId'] !== 'string'
      ) {
        return null;
      }
      return {
        organizationId: event.organizationId,
        deviceId: payload['deviceId'],
        commandId: payload['commandId'],
        type: typeof payload['type'] === 'string' ? payload['type'] : 'REFRESH_POLICY',
        payload: payload['payload'] ?? {},
      };
    case 'email':
      // Security-sensitive emails MUST use dedicated DEF-018 dispatchers (never generic event-bus payloads)
      return null;
  }
}

export async function publishEvent<T>(
  type: DomainEventType,
  options: {
    aggregateId: string;
    organizationId?: string;
    payload: T;
    metadata?: Record<string, unknown>;
  },
): Promise<{ queued: number; failed: number }> {
  const event: DomainEvent<T> = {
    type,
    occurredAt: new Date().toISOString(),
    aggregateId: options.aggregateId,
    organizationId: options.organizationId,
    payload: options.payload,
    metadata: options.metadata,
  };

  const routes = eventRoutes[type] ?? [];
  const tasks: Array<{ queueName: QueueName; promise: Promise<unknown> }> = [];

  for (const queueName of routes) {
    const adapted = adaptDomainEventForQueue(queueName, event);
    if (!adapted) continue;
    tasks.push({
      queueName,
      promise: enqueueProducerJob(queueMap[queueName], type, adapted, {
        jobId: buildSafeBullMqJobId(type, options.aggregateId),
      }),
    });
  }

  const results = await Promise.allSettled(tasks.map((t) => t.promise));
  let queued = 0;
  let failed = 0;
  results.forEach((res, idx) => {
    if (res.status === 'fulfilled') {
      queued += 1;
    } else {
      failed += 1;
      const qName = tasks[idx]?.queueName ?? 'unknown';
      const errName = res.reason instanceof Error ? res.reason.name : 'Error';
      const errCode =
        res.reason &&
        typeof res.reason === 'object' &&
        typeof (res.reason as { code?: unknown }).code === 'string'
          ? String((res.reason as { code?: unknown }).code)
          : 'EVENT_BUS_ENQUEUE_ERROR';
      process.stderr.write(
        `[event-bus] Failed to enqueue domain event '${type}' onto '${qName}': ${errName} (${errCode})\n`,
      );
    }
  });
  return { queued, failed };
}
