/**
 * Multi-Replica Signing-Key Revocation Coordinator (VEYONIX-T0M.32)
 *
 * Authority & consistency model (see `T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md`):
 * - PostgreSQL (`policy_trust_keys`) is the SOLE authoritative record of key status.
 * - Redis Pub/Sub is strictly an invalidation/notification hint; never authoritative.
 * - All revocations are scoped by `(organizationId, role, keyId)` so revoking a key
 *   in Org A NEVER causes cross-tenant DoS on Org B.
 * - `REVOKED` is terminal and latches permanently for the lifetime of this process once
 *   confirmed from PostgreSQL (or from the committing local transaction). `RETIRED`,
 *   `ACTIVE`, and `NEXT` keys NEVER latch as revoked.
 * - Startup & reconnect reconciliation: replicas start with empty freshness and bump a
 *   monotonic `freshnessEpoch` on every Redis disconnect/reconnect, forcing an
 *   authoritative org-scoped RLS DB verification before the next signature.
 * - Bounded staleness (G2): even if Pub/Sub is degraded or a message is lost, every
 *   signing operation requires a fresh authoritative DB check within `maxStalenessMs`.
 *   If PostgreSQL cannot be queried when freshness is expired, signing FAILS CLOSED
 *   (`SIGNING_REVOCATION_STATE_UNVERIFIED`, HTTP 503).
 */
import type { EventEmitter } from 'node:events';
import { uuidv7 } from 'uuidv7';
import Redis from 'ioredis';
import type { PrismaClient, TrustKeyRole, TrustKeyStatus } from '@/generated/prisma/client';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import { ForbiddenError } from '@shared/errors/DomainError';
import { SigningProviderUnavailableError, type SigningKeyRole } from '../crypto/SigningProvider';
import {
  buildSigningRevocationEvent,
  parseSigningRevocationEvent,
  signingRevocationChannel,
  type SigningRevocationEvent,
  type SigningRevocationRole,
} from './SigningRevocationEvent';
import { NOOP_SIGNING_AUDIT, type SigningAuditEmitter } from './SigningAuditEmitter';
import {
  NOOP_SIGNING_METRICS,
  type RevocationSubscriberTransition,
  type SigningMetricsRecorder,
} from '@modules/metrics/signing-metrics';

export const DEFAULT_REVOCATION_MAX_STALENESS_MS = 15_000;
export const DEFAULT_SUBSCRIBER_RETRY_BASE_MS = 250;
export const DEFAULT_SUBSCRIBER_RETRY_MAX_MS = 15_000;
export const DEFAULT_SUBSCRIBER_ATTEMPT_TIMEOUT_MS = 5_000;
const MAX_SEEN_EVENT_IDS = 4_096;
const MAX_FRESHNESS_ENTRIES = 8_192;
const SHUTDOWN_DRAIN_TIMEOUT_MS = 2_000;
const SUBSCRIBER_CLOSE_QUIT_TIMEOUT_MS = 1_000;

export type RevocationSyncStatus = 'DISABLED' | 'INITIALIZING' | 'HEALTHY' | 'DEGRADED';

export type RedisSubscriberLifecycleState =
  'IDLE' | 'CONNECTING' | 'SUBSCRIBING' | 'SUBSCRIBED' | 'RETRY_SCHEDULED' | 'CLOSED';

export type RevocationPropagationOutcome = 'PUBLISHED' | 'LOCAL_ONLY_RECONCILIATION_PENDING';

export type RevocationReconcileTrigger = 'startup' | 'reconnect' | 'event' | 'staleness';

export interface AuthoritativeTrustKeyRecord {
  status: TrustKeyStatus;
  role: TrustKeyRole;
  keyFingerprint: string;
}

export type AuthoritativeKeyLookupResult =
  | { kind: 'FOUND'; record: AuthoritativeTrustKeyRecord }
  | { kind: 'NOT_FOUND' }
  | { kind: 'UNKNOWN_ORG' };

/**
 * Authoritative org-scoped DB lookup seam. Default implementation runs inside
 * `withOrgContextForOrg` (PostgreSQL RLS) so no cross-tenant query ever occurs.
 */
export interface RevocationAuthoritativeStore {
  lookupKeyForOrganization(params: {
    organizationId: string;
    keyId: string;
  }): Promise<AuthoritativeKeyLookupResult>;
}

/**
 * Minimal Pub/Sub adapter seam wrapping ioredis (or an in-memory multi-replica bus in unit tests).
 */
export interface RevocationPubSubAdapter {
  publish(channel: string, payload: string): Promise<void>;
  subscribe(
    channel: string,
    handlers: {
      onMessage: (rawPayload: string) => void;
      onDisconnect: () => void;
      onReconnect: () => void;
    },
  ): Promise<void>;
  isSubscriberReady(): boolean;
  getSupervisorState?(): RedisSubscriberLifecycleState;
  close(): Promise<void>;
}

/**
 * Minimal ioredis-compatible subscriber surface used by the supervised Redis adapter
 * (allows deterministic unit testing without weakening production ioredis behaviour).
 */
export interface RedisSubscriberClientLike extends Pick<EventEmitter, 'on' | 'off' | 'once'> {
  readonly status: string;
  connect(): Promise<unknown>;
  subscribe(...channels: string[]): Promise<unknown>;
  unsubscribe(...channels: string[]): Promise<unknown>;
  quit(): Promise<unknown>;
  disconnect(reconnect?: boolean): void;
}

export interface RedisRevocationPubSubOptions {
  publisher: Redis;
  redisUrl: string;
  redisOptions: Partial<import('ioredis').RedisOptions>;
  onSubscriberError?: (err: Error) => void;
  onLifecycleTransition?: (transition: RevocationSubscriberTransition) => void;
  baseRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  attemptTimeoutMs?: number;
  createClient?: (
    url: string,
    options: Partial<import('ioredis').RedisOptions>,
  ) => RedisSubscriberClientLike;
  random?: () => number;
}

export interface RevocationSyncHealthSnapshot {
  status: RevocationSyncStatus;
  mandatory: boolean;
  subscriberReady: boolean;
  unresolvedFailureCount: number;
  latchedRevocationCount: number;
  stalenessSeconds: number;
  maxStalenessMs: number;
}

export interface SigningRevocationCoordinatorOptions {
  enabled: boolean;
  channel: string;
  store: RevocationAuthoritativeStore;
  pubSub: RevocationPubSubAdapter;
  maxStalenessMs?: number;
  auditEmitter?: SigningAuditEmitter;
  metrics?: SigningMetricsRecorder;
  /** Optional clock override for deterministic staleness tests. */
  now?: () => number;
  /** Optional callback invoked after an org-scoped revocation is authoritatively latched. */
  onRevocationLatched?: (params: {
    organizationId: string;
    role: SigningKeyRole;
    keyId: string;
  }) => void;
}

export class SigningRevocationRejectedError extends SigningProviderUnavailableError {
  constructor(role: SigningKeyRole, reason?: string) {
    super(
      reason ?? `${role} signing key has been revoked for this organization; refusing operation.`,
      'SIGNING_PROVIDER_KEY_REVOKED',
    );
    this.name = 'SigningRevocationRejectedError';
  }
}

function makeLatchKey(organizationId: string, role: SigningKeyRole, keyId: string): string {
  return `${organizationId}:${role}:${keyId}`;
}

export function createPrismaRevocationStore(prisma: PrismaClient): RevocationAuthoritativeStore {
  return {
    async lookupKeyForOrganization({ organizationId, keyId }) {
      try {
        const row = await withOrgContextForOrg(prisma, organizationId, async (tx) =>
          tx.policyTrustKey.findUnique({
            where: {
              organizationId_keyId: {
                organizationId,
                keyId,
              },
            },
            select: {
              status: true,
              role: true,
              keyFingerprint: true,
            },
          }),
        );
        if (!row) {
          return { kind: 'NOT_FOUND' };
        }
        return {
          kind: 'FOUND',
          record: {
            status: row.status,
            role: row.role,
            keyFingerprint: row.keyFingerprint.toLowerCase(),
          },
        };
      } catch (err) {
        if (err instanceof ForbiddenError) {
          return { kind: 'UNKNOWN_ORG' };
        }
        throw err;
      }
    },
  };
}

const SAFE_ERRNO_CODE = /^[A-Z0-9_]{1,40}$/;

function sanitizeSubscriberError(err: unknown): Error {
  const rawCode =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : '';
  const safeCode = SAFE_ERRNO_CODE.test(rawCode) ? rawCode : 'REDIS_SUBSCRIBER_ERROR';
  const safeName =
    err instanceof Error && /^[A-Za-z0-9_]{1,64}$/.test(err.name) ? err.name : 'Error';
  const sanitized = new Error(`Redis subscriber error (${safeCode})`) as NodeJS.ErrnoException;
  sanitized.name = safeName;
  sanitized.code = safeCode;
  return sanitized;
}

/**
 * Bounded exponential backoff with 25% jitter for supervised Redis subscriber recovery.
 * Exponent is clamped to avoid overflow across multi-day outages.
 */
export function calculateSupervisedRetryDelayMs(params: {
  attempt: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  random?: () => number;
}): number {
  const safeAttempt = Math.max(1, Math.floor(params.attempt));
  const safeBase = Math.max(1, Math.floor(params.baseDelayMs ?? DEFAULT_SUBSCRIBER_RETRY_BASE_MS));
  const safeMax = Math.max(
    safeBase,
    Math.floor(params.maxDelayMs ?? DEFAULT_SUBSCRIBER_RETRY_MAX_MS),
  );
  const exponent = Math.min(30, safeAttempt - 1);
  const exponential = Math.min(safeMax, safeBase * Math.pow(2, exponent));
  const rawRng = (params.random ?? Math.random)();
  const rng = Number.isFinite(rawRng) ? Math.min(1, Math.max(0, rawRng)) : 0.5;
  const jittered = Math.round(exponential * (0.75 + 0.25 * rng));
  return Math.min(safeMax, Math.max(1, jittered));
}

/**
 * Supervised Redis Pub/Sub adapter (VEYONIX-T0M.32.1).
 *
 * Retry ownership model:
 * - This supervisor is the SINGLE authoritative retry owner for the dedicated subscriber.
 * - Each dedicated ioredis client is configured with `lazyConnect: true`, `retryStrategy: () => null`,
 *   `reconnectOnError: () => false`, `autoResubscribe: false`, and `enableOfflineQueue: false` so
 *   ioredis internal reconnect timers and implicit resubscribe can never race with supervisor state
 *   or wedge a failed client in terminal `end` or unsubscribed `ready` status.
 * - Every connection/reconnection attempt creates at most one fresh client bound to a monotonic
 *   `activeGeneration` token, awaits `connect()` AND explicit `SUBSCRIBE <channel>` within a bounded
 *   timeout, and reports `isSubscriberReady() === true` ONLY while `state === 'SUBSCRIBED'` and the
 *   active socket is `ready`.
 * - Shared `params.publisher` is NEVER closed by this adapter.
 */
export function createRedisRevocationPubSub(
  params: RedisRevocationPubSubOptions,
): RevocationPubSubAdapter {
  const baseRetryDelayMs = Math.max(
    1,
    Math.floor(params.baseRetryDelayMs ?? DEFAULT_SUBSCRIBER_RETRY_BASE_MS),
  );
  const maxRetryDelayMs = Math.max(
    baseRetryDelayMs,
    Math.floor(params.maxRetryDelayMs ?? DEFAULT_SUBSCRIBER_RETRY_MAX_MS),
  );
  const configuredConnectTimeout =
    typeof params.redisOptions.connectTimeout === 'number' && params.redisOptions.connectTimeout > 0
      ? params.redisOptions.connectTimeout
      : DEFAULT_SUBSCRIBER_ATTEMPT_TIMEOUT_MS;
  const attemptTimeoutMs = Math.max(
    50,
    Math.floor(
      params.attemptTimeoutMs ??
        Math.min(configuredConnectTimeout, DEFAULT_SUBSCRIBER_ATTEMPT_TIMEOUT_MS),
    ),
  );
  const clientFactory =
    params.createClient ??
    ((url: string, opts: Partial<import('ioredis').RedisOptions>) =>
      new Redis(url, opts) as unknown as RedisSubscriberClientLike);
  const random = params.random ?? Math.random;

  let state: RedisSubscriberLifecycleState = 'IDLE';
  let closed = false;
  let activeGeneration = 0;
  let activeClient: RedisSubscriberClientLike | null = null;
  let subscribedChannel: string | null = null;
  let activeHandlers: {
    onMessage: (rawPayload: string) => void;
    onDisconnect: () => void;
    onReconnect: () => void;
  } | null = null;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let attemptTimeoutTimer: ReturnType<typeof setTimeout> | null = null;
  let cancelActiveAttempt: (() => void) | null = null;
  let retryAttempt = 0;
  let attemptInFlight: Promise<boolean> | null = null;
  let disconnectedNotified = false;

  const clientListeners = new WeakMap<
    RedisSubscriberClientLike,
    {
      error: (err: unknown) => void;
      close: () => void;
      end: () => void;
      message: (ch: string, msg: string) => void;
    }
  >();

  const emitTransition = (transition: RevocationSubscriberTransition): void => {
    try {
      params.onLifecycleTransition?.(transition);
    } catch {
      // Observability callback failures must never interrupt subscriber recovery.
    }
  };

  const clearRetryTimer = (): boolean => {
    if (retryTimer !== null) {
      clearTimeout(retryTimer);
      retryTimer = null;
      return true;
    }
    return false;
  };

  const clearAttemptTimer = (): void => {
    if (attemptTimeoutTimer !== null) {
      clearTimeout(attemptTimeoutTimer);
      attemptTimeoutTimer = null;
    }
    cancelActiveAttempt = null;
  };

  const detachAndDisconnectClient = (sub: RedisSubscriberClientLike | null): void => {
    if (!sub) return;
    const listeners = clientListeners.get(sub);
    if (listeners) {
      sub.off('message', listeners.message);
      sub.off('close', listeners.close);
      sub.off('end', listeners.end);
      sub.off('error', listeners.error);
      clientListeners.delete(sub);
    }

    // Absorb any late socket errors emitted during disconnect without leaking listeners
    const noopError = () => undefined;
    if (sub.status !== 'end') {
      sub.on('error', noopError);
      sub.once('end', () => {
        sub.off('error', noopError);
      });
    }
    try {
      sub.disconnect(false);
    } catch {
      // Ignore already-closed disconnect errors
    }
    if (sub.status === 'end') {
      sub.off('error', noopError);
    }
  };

  const awaitWithBoundedTimeout = async <T>(
    operation: Promise<T>,
    timeoutMs: number,
    timeoutMessage: string,
  ): Promise<T> => {
    clearAttemptTimer();
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      const abort = (reason: Error) => {
        clearAttemptTimer();
        if (!settled) {
          settled = true;
          reject(reason);
        }
      };
      cancelActiveAttempt = () => abort(new Error('Redis subscriber closed during active attempt'));
      attemptTimeoutTimer = setTimeout(() => {
        abort(new Error(timeoutMessage));
      }, timeoutMs);
      attemptTimeoutTimer.unref();

      operation.then(
        (value) => {
          clearAttemptTimer();
          if (!settled) {
            settled = true;
            resolve(value);
          }
        },
        (err: unknown) => {
          clearAttemptTimer();
          if (!settled) {
            settled = true;
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        },
      );
    });
  };

  const scheduleNextRetry = (): void => {
    if (closed || retryTimer !== null || attemptInFlight !== null || !subscribedChannel) {
      return;
    }
    retryAttempt += 1;
    const delayMs = calculateSupervisedRetryDelayMs({
      attempt: retryAttempt,
      baseDelayMs: baseRetryDelayMs,
      maxDelayMs: maxRetryDelayMs,
      random,
    });
    state = 'RETRY_SCHEDULED';
    retryTimer = setTimeout(() => {
      retryTimer = null;
      if (closed) return;
      void runAttempt(false);
    }, delayMs);
    retryTimer.unref();
  };

  const runAttempt = (isInitial: boolean): Promise<boolean> => {
    if (closed || !subscribedChannel || !activeHandlers) {
      return Promise.resolve(false);
    }
    if (attemptInFlight !== null) {
      return attemptInFlight;
    }

    const channel = subscribedChannel;
    const handlers = activeHandlers;

    const task = (async (): Promise<boolean> => {
      clearRetryTimer();
      if (closed) return false;

      // Ensure any prior client is completely torn down before creating a fresh one
      if (activeClient) {
        const previous = activeClient;
        activeClient = null;
        detachAndDisconnectClient(previous);
      }

      activeGeneration += 1;
      const gen = activeGeneration;
      state = 'CONNECTING';
      emitTransition(isInitial ? 'initial_connect_attempt' : 'reconnect_attempt');

      let closedDuringAttempt = false;
      let reachedSubscribing = false;

      const clientOptions: Partial<import('ioredis').RedisOptions> = {
        ...params.redisOptions,
        connectTimeout: attemptTimeoutMs,
        lazyConnect: true,
        retryStrategy: () => null,
        reconnectOnError: () => false,
        autoResubscribe: false,
        enableOfflineQueue: false,
        maxRetriesPerRequest: 1,
      };

      let sub: RedisSubscriberClientLike;
      try {
        sub = clientFactory(params.redisUrl, clientOptions);
      } catch (err) {
        if (!closed && gen === activeGeneration) {
          activeGeneration += 1;
          params.onSubscriberError?.(sanitizeSubscriberError(err));
          emitTransition(isInitial ? 'initial_connect_failed' : 'reconnect_failed');
          state = 'RETRY_SCHEDULED';
        }
        return false;
      }

      activeClient = sub;

      const handleClientClosed = () => {
        if (closed || gen !== activeGeneration) return;
        if (state === 'CONNECTING' || state === 'SUBSCRIBING') {
          closedDuringAttempt = true;
          return;
        }
        if (state === 'SUBSCRIBED') {
          activeGeneration += 1;
          activeClient = null;
          detachAndDisconnectClient(sub);
          state = 'RETRY_SCHEDULED';
          emitTransition('disconnected');
          if (!disconnectedNotified) {
            disconnectedNotified = true;
            handlers.onDisconnect();
          }
          scheduleNextRetry();
        }
      };

      const errorListener = (err: unknown) => {
        if (closed || gen !== activeGeneration) return;
        params.onSubscriberError?.(sanitizeSubscriberError(err));
      };
      const closeListener = () => {
        handleClientClosed();
      };
      const endListener = () => {
        handleClientClosed();
      };
      const messageListener = (ch: string, msg: string) => {
        if (closed || gen !== activeGeneration || state !== 'SUBSCRIBED') return;
        if (ch === channel) {
          handlers.onMessage(msg);
        }
      };

      clientListeners.set(sub, {
        error: errorListener,
        close: closeListener,
        end: endListener,
        message: messageListener,
      });
      sub.on('error', errorListener);
      sub.on('close', closeListener);
      sub.on('end', endListener);
      sub.on('message', messageListener);

      try {
        await awaitWithBoundedTimeout(
          sub.connect(),
          attemptTimeoutMs,
          'Redis subscriber connect timed out',
        );

        if (closed || gen !== activeGeneration || closedDuringAttempt || sub.status !== 'ready') {
          throw new Error('Redis subscriber did not remain ready after connect');
        }

        reachedSubscribing = true;
        state = 'SUBSCRIBING';

        await awaitWithBoundedTimeout(
          sub.subscribe(channel),
          attemptTimeoutMs,
          'Redis subscriber channel SUBSCRIBE timed out',
        );

        if (closed || gen !== activeGeneration || closedDuringAttempt || sub.status !== 'ready') {
          throw new Error('Redis subscriber did not remain ready after SUBSCRIBE');
        }

        state = 'SUBSCRIBED';
        retryAttempt = 0;
        disconnectedNotified = false;

        if (isInitial) {
          emitTransition('subscribed');
        } else {
          emitTransition('subscription_restored');
          handlers.onReconnect();
        }
        return true;
      } catch {
        clearAttemptTimer();
        if (activeClient === sub) {
          activeClient = null;
        }
        detachAndDisconnectClient(sub);

        if (!closed && gen === activeGeneration) {
          activeGeneration += 1;
          const failureTransition: RevocationSubscriberTransition = reachedSubscribing
            ? 'subscribe_failed'
            : isInitial
              ? 'initial_connect_failed'
              : 'reconnect_failed';
          emitTransition(failureTransition);
          state = 'RETRY_SCHEDULED';
        }
        return false;
      }
    })();

    attemptInFlight = task;
    return task.finally(() => {
      if (attemptInFlight === task) {
        attemptInFlight = null;
      }
      if (!closed && state === 'RETRY_SCHEDULED' && retryTimer === null) {
        scheduleNextRetry();
      }
    });
  };

  return {
    async publish(channel: string, payload: string): Promise<void> {
      await params.publisher.publish(channel, payload);
    },

    async subscribe(channel, handlers): Promise<void> {
      if (closed) return;

      // Idempotent guard: repeated calls for the active channel never spawn duplicate clients
      if (subscribedChannel !== null) {
        if (state === 'SUBSCRIBED') return;
        if (attemptInFlight !== null) {
          const ok = await attemptInFlight;
          if (!ok && !closed) {
            throw new Error(
              'Signing revocation Redis subscriber connection failed; supervisor retrying.',
            );
          }
          return;
        }
        return;
      }

      subscribedChannel = channel;
      activeHandlers = handlers;

      const ok = await runAttempt(true);
      if (!ok && !closed) {
        throw new Error(
          'Signing revocation Redis subscriber initial connection/subscription failed; supervisor retrying.',
        );
      }
    },

    isSubscriberReady(): boolean {
      return (
        !closed &&
        state === 'SUBSCRIBED' &&
        activeClient !== null &&
        activeClient.status === 'ready'
      );
    },

    getSupervisorState(): RedisSubscriberLifecycleState {
      return state;
    },

    async close(): Promise<void> {
      if (closed) return;
      const hadActiveRecoveryOrAttempt =
        retryTimer !== null ||
        state === 'CONNECTING' ||
        state === 'SUBSCRIBING' ||
        state === 'RETRY_SCHEDULED';

      closed = true;
      state = 'CLOSED';
      activeGeneration += 1;
      clearRetryTimer();
      const cancelAttempt = cancelActiveAttempt;
      clearAttemptTimer();
      cancelAttempt?.();

      if (hadActiveRecoveryOrAttempt) {
        emitTransition('shutdown_cancelled');
      }

      const sub = activeClient;
      activeClient = null;
      if (sub) {
        const listeners = clientListeners.get(sub);
        if (listeners) {
          sub.off('message', listeners.message);
          sub.off('close', listeners.close);
          sub.off('end', listeners.end);
          sub.off('error', listeners.error);
          clientListeners.delete(sub);
        }

        const noopError = () => undefined;
        if (sub.status !== 'end') {
          sub.on('error', noopError);
          sub.once('end', () => {
            sub.off('error', noopError);
          });
        }

        try {
          if (subscribedChannel && sub.status === 'ready') {
            await Promise.race([
              sub.unsubscribe(subscribedChannel).then(() => sub.quit()),
              new Promise<void>((resolve) => {
                const t = setTimeout(resolve, SUBSCRIBER_CLOSE_QUIT_TIMEOUT_MS);
                t.unref();
              }),
            ]);
          }
        } catch {
          // Fallback to immediate disconnect below
        } finally {
          try {
            sub.disconnect(false);
          } catch {
            // Ignore already-closed disconnect errors
          }
          if (sub.status === 'end') {
            sub.off('error', noopError);
          }
        }
      }

      if (attemptInFlight) {
        await Promise.race([
          attemptInFlight.catch(() => false),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, SUBSCRIBER_CLOSE_QUIT_TIMEOUT_MS);
            t.unref();
          }),
        ]);
      }
    },
  };
}

export class SigningRevocationCoordinator {
  private readonly enabled: boolean;
  private readonly channel: string;
  private readonly store: RevocationAuthoritativeStore;
  private readonly pubSub: RevocationPubSubAdapter;
  private readonly maxStalenessMs: number;
  private readonly audit: SigningAuditEmitter;
  private readonly metrics: SigningMetricsRecorder;
  private readonly now: () => number;
  private readonly onRevocationLatched?: SigningRevocationCoordinatorOptions['onRevocationLatched'];

  private started = false;
  private closed = false;
  private subscriberConnected = false;
  private lastReportedDegraded = false;
  private freshnessEpoch = 1;
  private lastAuthoritativeSyncAtMs: number | null = null;

  /** Permanent process-lifetime latch of confirmed DB revocations: `${orgId}:${role}:${keyId}`. */
  private readonly revokedLatch = new Set<string>();
  /** Bounded insertion-order freshness cache: `${orgId}:${role}:${keyId}` -> verification timestamp + epoch. */
  private readonly freshnessCache = new Map<string, { verifiedAtMs: number; epoch: number }>();
  /** Bounded insertion-order eventId deduplication set. */
  private readonly seenEventIds = new Set<string>();
  /** Orgs with an unresolved DB verification error (degrades readiness until successfully reconciled). */
  private readonly unresolvedFailureOrgs = new Set<string>();
  /** Coalesces concurrent authoritative DB lookups for the same `(orgId, role, keyId)`. */
  private readonly inFlightLookups = new Map<string, Promise<void>>();
  /** Tracks in-flight async Pub/Sub event handlers for clean shutdown draining. */
  private readonly inFlightEventTasks = new Set<Promise<void>>();

  constructor(options: SigningRevocationCoordinatorOptions) {
    this.enabled = options.enabled;
    this.channel = options.channel;
    this.store = options.store;
    this.pubSub = options.pubSub;
    this.maxStalenessMs = Math.max(
      100,
      options.maxStalenessMs ?? DEFAULT_REVOCATION_MAX_STALENESS_MS,
    );
    this.audit = options.auditEmitter ?? NOOP_SIGNING_AUDIT;
    this.metrics = options.metrics ?? NOOP_SIGNING_METRICS;
    this.now = options.now ?? (() => Date.now());
    this.onRevocationLatched = options.onRevocationLatched;
  }

  public static getChannelName(redisKeyPrefix: string): string {
    return signingRevocationChannel(redisKeyPrefix);
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public getFreshnessEpoch(): number {
    return this.freshnessEpoch;
  }

  public getStalenessSeconds(): number {
    if (this.lastAuthoritativeSyncAtMs === null) return 0;
    return Math.max(0, (this.now() - this.lastAuthoritativeSyncAtMs) / 1000);
  }

  public getHealthSnapshot(): RevocationSyncHealthSnapshot {
    if (!this.enabled) {
      return {
        status: 'DISABLED',
        mandatory: false,
        subscriberReady: false,
        unresolvedFailureCount: 0,
        latchedRevocationCount: this.revokedLatch.size,
        stalenessSeconds: 0,
        maxStalenessMs: this.maxStalenessMs,
      };
    }

    const subReady = !this.closed && this.subscriberConnected && this.pubSub.isSubscriberReady();
    let status: RevocationSyncStatus;
    if (!this.started && !this.closed) {
      status = 'INITIALIZING';
    } else if (this.closed || !subReady || this.unresolvedFailureOrgs.size > 0) {
      status = 'DEGRADED';
    } else {
      status = 'HEALTHY';
    }

    return {
      status,
      mandatory: true,
      subscriberReady: subReady,
      unresolvedFailureCount: this.unresolvedFailureOrgs.size,
      latchedRevocationCount: this.revokedLatch.size,
      stalenessSeconds: this.getStalenessSeconds(),
      maxStalenessMs: this.maxStalenessMs,
    };
  }

  /**
   * Starts the dedicated revocation subscriber. If Redis is unavailable at startup,
   * transitions cleanly to `DEGRADED` (failing `/health/ready` while keeping `/health/live`
   * alive and allowing bounded-staleness DB-backed signing) instead of crashing or hanging.
   */
  public async start(): Promise<void> {
    if (!this.enabled || this.started || this.closed) return;
    this.started = true;

    try {
      await this.pubSub.subscribe(this.channel, {
        onMessage: (raw) => {
          this.enqueueIncomingMessage(raw);
        },
        onDisconnect: () => {
          this.handleSubscriberDisconnect();
        },
        onReconnect: () => {
          this.handleSubscriberReconnect();
        },
      });
      if (this.closed) {
        this.subscriberConnected = false;
        return;
      }
      if (!this.pubSub.isSubscriberReady()) {
        // Never report healthy unless the adapter confirms an active channel subscription
        this.subscriberConnected = false;
        this.bumpFreshnessEpoch();
        this.emitDegradedTransition('REDIS_SUBSCRIBER_NOT_SUBSCRIBED');
        return;
      }
      this.subscriberConnected = true;
      this.lastReportedDegraded = false;
      this.audit.emit({
        event: 'SIGNING_REVOCATION_SYNC_RECOVERED',
        severity: 'INFO',
        outcome: 'subscribed',
      });
    } catch {
      if (this.closed) {
        this.subscriberConnected = false;
        return;
      }
      this.subscriberConnected = false;
      this.bumpFreshnessEpoch();
      this.emitDegradedTransition('REDIS_UNAVAILABLE');
    }
  }

  private bumpFreshnessEpoch(): void {
    this.freshnessEpoch += 1;
    this.freshnessCache.clear();
  }

  private emitDegradedTransition(errorCode: string): void {
    if (!this.lastReportedDegraded) {
      this.lastReportedDegraded = true;
      this.audit.emit({
        event: 'SIGNING_REVOCATION_SYNC_DEGRADED',
        severity: 'WARNING',
        errorCode,
      });
    }
  }

  private emitRecoveredTransitionIfNeeded(): void {
    if (
      this.lastReportedDegraded &&
      this.subscriberConnected &&
      this.unresolvedFailureOrgs.size === 0
    ) {
      this.lastReportedDegraded = false;
      this.audit.emit({
        event: 'SIGNING_REVOCATION_SYNC_RECOVERED',
        severity: 'INFO',
        outcome: 'recovered',
      });
    }
  }

  private handleSubscriberDisconnect(): void {
    if (this.closed) return;
    const wasConnected = this.subscriberConnected;
    this.subscriberConnected = false;
    // Deduplicate repeated disconnect callbacks while preserving epoch invalidation
    if (wasConnected || !this.lastReportedDegraded) {
      // Any missed Pub/Sub events while disconnected MUST force fresh DB checks
      this.bumpFreshnessEpoch();
      this.emitDegradedTransition('REDIS_SUBSCRIBER_DISCONNECTED');
    }
  }

  private handleSubscriberReconnect(): void {
    if (this.closed) return;
    // Never mark connected or emit recovery unless the dedicated subscriber confirms an active subscription
    if (!this.pubSub.isSubscriberReady()) {
      this.subscriberConnected = false;
      this.emitDegradedTransition('REDIS_SUBSCRIBER_NOT_SUBSCRIBED');
      return;
    }
    // Idempotently ignore duplicate recovery callbacks when already connected & subscribed
    if (this.subscriberConnected) {
      return;
    }
    this.subscriberConnected = true;
    // Bump epoch again on reconnect so every org re-verifies from PostgreSQL before next sign
    this.bumpFreshnessEpoch();
    this.metrics.reconciliation('reconnect', 'success');
    this.audit.emit({
      event: 'SIGNING_REVOCATION_RECONCILED',
      severity: 'INFO',
      outcome: 'reconnect_epoch_invalidated',
    });
    this.emitRecoveredTransitionIfNeeded();
  }

  private rememberEventId(eventId: string): boolean {
    if (this.seenEventIds.has(eventId)) return false;
    if (this.seenEventIds.size >= MAX_SEEN_EVENT_IDS) {
      const oldest = this.seenEventIds.values().next().value;
      if (oldest !== undefined) {
        this.seenEventIds.delete(oldest);
      }
    }
    this.seenEventIds.add(eventId);
    return true;
  }

  private recordFreshness(latchKey: string, epoch: number): void {
    const ts = this.now();
    this.lastAuthoritativeSyncAtMs = ts;
    if (this.freshnessCache.has(latchKey)) {
      this.freshnessCache.delete(latchKey);
    } else if (this.freshnessCache.size >= MAX_FRESHNESS_ENTRIES) {
      const oldest = this.freshnessCache.keys().next().value;
      if (oldest !== undefined) {
        this.freshnessCache.delete(oldest);
      }
    }
    this.freshnessCache.set(latchKey, { verifiedAtMs: ts, epoch });
  }

  private invalidateOrgFreshness(organizationId: string): void {
    const prefix = `${organizationId}:`;
    for (const key of Array.from(this.freshnessCache.keys())) {
      if (key.startsWith(prefix)) {
        this.freshnessCache.delete(key);
      }
    }
  }

  private latchRevocation(organizationId: string, role: SigningKeyRole, keyId: string): boolean {
    const latchKey = makeLatchKey(organizationId, role, keyId);
    if (this.revokedLatch.has(latchKey)) {
      return false;
    }
    this.revokedLatch.add(latchKey);
    this.freshnessCache.delete(latchKey);
    if (this.onRevocationLatched) {
      try {
        this.onRevocationLatched({ organizationId, role, keyId });
      } catch {
        // Provider-local callback failure NEVER disables the authoritative coordinator latch!
        this.audit.emit({
          event: 'SIGNING_PROVIDER_DEGRADED',
          severity: 'WARNING',
          role,
          organizationId,
          keyId,
          errorCode: 'PROVIDER_LOCAL_REVOCATION_CALLBACK_FAILED',
        });
      }
    }
    return true;
  }

  private enqueueIncomingMessage(rawMessage: string): void {
    if (this.closed) return;
    const task = this.handleIncomingMessage(rawMessage)
      .then(() => undefined)
      .catch(() => undefined);
    this.inFlightEventTasks.add(task);
    void task.finally(() => {
      this.inFlightEventTasks.delete(task);
    });
  }

  /**
   * Processes one raw Pub/Sub message through the strict fail-closed verification pipeline:
   * size cap -> JSON -> strict schema -> eventId dedupe -> authoritative RLS DB lookup ->
   * status === REVOKED & fingerprint match -> permanent latch.
   */
  public async handleIncomingMessage(rawMessage: string): Promise<string> {
    if (this.closed) return 'closed';

    const parsed = parseSigningRevocationEvent(rawMessage);
    if (!parsed.ok) {
      this.metrics.revocationEvent(parsed.reason);
      this.audit.emit({
        event: 'SIGNING_REVOCATION_EVENT_REJECTED',
        severity: 'WARNING',
        outcome: parsed.reason,
      });
      return parsed.reason;
    }

    const evt: SigningRevocationEvent = parsed.event;
    if (!this.rememberEventId(evt.eventId)) {
      this.metrics.revocationEvent('duplicate');
      return 'duplicate';
    }

    const latchKey = makeLatchKey(evt.organizationId, evt.role, evt.keyId);
    if (this.revokedLatch.has(latchKey)) {
      this.metrics.revocationEvent('already_revoked');
      return 'already_revoked';
    }

    try {
      const lookup = await this.store.lookupKeyForOrganization({
        organizationId: evt.organizationId,
        keyId: evt.keyId,
      });

      if (lookup.kind === 'UNKNOWN_ORG') {
        this.metrics.revocationEvent('unknown_org');
        this.audit.emit({
          event: 'SIGNING_REVOCATION_EVENT_REJECTED',
          severity: 'WARNING',
          role: evt.role,
          organizationId: evt.organizationId,
          keyId: evt.keyId,
          outcome: 'unknown_org',
        });
        return 'unknown_org';
      }

      this.lastAuthoritativeSyncAtMs = this.now();
      this.unresolvedFailureOrgs.delete(evt.organizationId);
      this.emitRecoveredTransitionIfNeeded();

      if (
        lookup.kind !== 'FOUND' ||
        lookup.record.role !== evt.role ||
        lookup.record.status !== 'REVOKED'
      ) {
        this.metrics.revocationEvent('not_revoked_in_db');
        this.metrics.reconciliation('event', 'success');
        this.audit.emit({
          event: 'SIGNING_REVOCATION_EVENT_REJECTED',
          severity: 'WARNING',
          role: evt.role,
          organizationId: evt.organizationId,
          keyId: evt.keyId,
          outcome: 'not_revoked_in_db',
        });
        return 'not_revoked_in_db';
      }

      if (lookup.record.keyFingerprint !== evt.keyFingerprint) {
        this.metrics.revocationEvent('fingerprint_mismatch');
        this.audit.emit({
          event: 'SIGNING_REVOCATION_EVENT_REJECTED',
          severity: 'WARNING',
          role: evt.role,
          organizationId: evt.organizationId,
          keyId: evt.keyId,
          outcome: 'fingerprint_mismatch',
        });
        return 'fingerprint_mismatch';
      }

      const newlyLatched = this.latchRevocation(evt.organizationId, evt.role, evt.keyId);
      const outcome = newlyLatched ? 'applied' : 'already_revoked';
      this.metrics.revocationEvent(outcome);
      this.metrics.reconciliation('event', 'revoked_found');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_APPLIED',
        severity: 'CRITICAL',
        role: evt.role,
        organizationId: evt.organizationId,
        keyId: evt.keyId,
        outcome,
      });
      return outcome;
    } catch {
      // Fail closed: invalidate freshness for this org & degrade readiness until verified against DB
      this.invalidateOrgFreshness(evt.organizationId);
      this.unresolvedFailureOrgs.add(evt.organizationId);
      this.metrics.revocationEvent('db_error');
      this.metrics.reconciliation('event', 'failure');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_RECONCILE_FAILED',
        severity: 'CRITICAL',
        role: evt.role,
        organizationId: evt.organizationId,
        keyId: evt.keyId,
        errorCode: 'SIGNING_REVOCATION_STATE_UNVERIFIED',
      });
      this.emitDegradedTransition('SIGNING_REVOCATION_STATE_UNVERIFIED');
      return 'db_error';
    }
  }

  /**
   * Called strictly AFTER the PostgreSQL transaction committing a revocation succeeds.
   * Latches locally immediately, then publishes best-effort to Redis Pub/Sub.
   * A Redis publish error NEVER rolls back or undoes the committed DB revocation.
   */
  public async recordCommittedRevocationAndPublish(input: {
    organizationId: string;
    role: SigningRevocationRole;
    keyId: string;
    keyFingerprint: string;
    committedAt?: Date;
    correlationId?: string;
  }): Promise<RevocationPropagationOutcome> {
    const event = buildSigningRevocationEvent({
      eventId: uuidv7(),
      organizationId: input.organizationId,
      role: input.role,
      keyId: input.keyId,
      keyFingerprint: input.keyFingerprint,
      now: input.committedAt ?? new Date(this.now()),
    });

    // Apply authoritative local latch immediately (this replica just committed it)
    this.rememberEventId(event.eventId);
    this.latchRevocation(event.organizationId, event.role, event.keyId);
    this.metrics.revocationEvent('applied_local_commit');
    this.audit.emit({
      event: 'SIGNING_REVOCATION_APPLIED',
      severity: 'CRITICAL',
      role: event.role,
      organizationId: event.organizationId,
      keyId: event.keyId,
      outcome: 'applied_local_commit',
      correlationId: input.correlationId,
    });

    if (!this.enabled || this.closed) {
      return 'LOCAL_ONLY_RECONCILIATION_PENDING';
    }

    try {
      await this.pubSub.publish(this.channel, JSON.stringify(event));
      this.metrics.revocationEvent('published');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_PUBLISHED',
        severity: 'INFO',
        role: event.role,
        organizationId: event.organizationId,
        keyId: event.keyId,
        outcome: 'published',
        correlationId: input.correlationId,
      });
      return 'PUBLISHED';
    } catch {
      this.metrics.revocationEvent('publish_failed');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_PUBLISH_FAILED',
        severity: 'WARNING',
        role: event.role,
        organizationId: event.organizationId,
        keyId: event.keyId,
        errorCode: 'REDIS_PUBLISH_FAILED',
        correlationId: input.correlationId,
      });
      return 'LOCAL_ONLY_RECONCILIATION_PENDING';
    }
  }

  /**
   * Synchronous post-sign G2 race guard: checks whether a revocation latched for
   * `(organizationId, role, keyId)` while an external signing operation was in flight.
   */
  public isRevokedInMemory(organizationId: string, role: SigningKeyRole, keyId: string): boolean {
    return this.revokedLatch.has(makeLatchKey(organizationId, role, keyId));
  }

  /**
   * Forces an authoritative org-scoped PostgreSQL reconciliation for a single
   * `(organizationId, role, keyId)` tuple (startup, reconnect, or explicit verification).
   */
  public async reconcileOrganizationKey(params: {
    organizationId: string;
    role: SigningKeyRole;
    keyId: string;
    trigger: RevocationReconcileTrigger;
    correlationId?: string;
  }): Promise<{ revoked: boolean }> {
    const latchKey = makeLatchKey(params.organizationId, params.role, params.keyId);
    if (this.revokedLatch.has(latchKey)) {
      return { revoked: true };
    }

    const epochAtStart = this.freshnessEpoch;
    try {
      const lookup = await this.store.lookupKeyForOrganization({
        organizationId: params.organizationId,
        keyId: params.keyId,
      });

      if (lookup.kind === 'UNKNOWN_ORG') {
        throw new SigningProviderUnavailableError(
          'Unable to verify signing-key revocation state for unknown organization.',
          'SIGNING_REVOCATION_STATE_UNVERIFIED',
        );
      }

      this.unresolvedFailureOrgs.delete(params.organizationId);
      this.emitRecoveredTransitionIfNeeded();

      if (
        lookup.kind === 'FOUND' &&
        lookup.record.role === params.role &&
        lookup.record.status === 'REVOKED'
      ) {
        this.latchRevocation(params.organizationId, params.role, params.keyId);
        this.lastAuthoritativeSyncAtMs = this.now();
        this.metrics.reconciliation(params.trigger, 'revoked_found');
        this.audit.emit({
          event: 'SIGNING_REVOCATION_APPLIED',
          severity: 'CRITICAL',
          role: params.role,
          organizationId: params.organizationId,
          keyId: params.keyId,
          outcome: `reconciled_${params.trigger}`,
          correlationId: params.correlationId,
        });
        return { revoked: true };
      }

      this.recordFreshness(latchKey, epochAtStart);
      this.metrics.reconciliation(params.trigger, 'success');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_RECONCILED',
        severity: 'INFO',
        role: params.role,
        organizationId: params.organizationId,
        keyId: params.keyId,
        outcome: params.trigger,
        correlationId: params.correlationId,
      });
      return { revoked: false };
    } catch (err) {
      this.invalidateOrgFreshness(params.organizationId);
      this.unresolvedFailureOrgs.add(params.organizationId);
      this.metrics.reconciliation(params.trigger, 'failure');
      this.audit.emit({
        event: 'SIGNING_REVOCATION_RECONCILE_FAILED',
        severity: 'CRITICAL',
        role: params.role,
        organizationId: params.organizationId,
        keyId: params.keyId,
        errorCode: 'SIGNING_REVOCATION_STATE_UNVERIFIED',
        correlationId: params.correlationId,
      });
      this.emitDegradedTransition('SIGNING_REVOCATION_STATE_UNVERIFIED');
      if (err instanceof SigningProviderUnavailableError) {
        throw err;
      }
      throw new SigningProviderUnavailableError(
        'Authoritative signing-key revocation state could not be verified; refusing signing.',
        'SIGNING_REVOCATION_STATE_UNVERIFIED',
        err instanceof Error ? err.message : 'Authoritative revocation DB lookup failed',
      );
    }
  }

  /**
   * Pre-sign G2 enforcement gate:
   * - Rejects immediately if `(organizationId, role, keyId)` is already latched as revoked.
   * - Passes fast if verified within `maxStalenessMs` under the current `freshnessEpoch`
   *   and the organization has no unresolved verification failure.
   * - Otherwise performs a single coalesced authoritative RLS DB lookup; fails closed
   *   (`SIGNING_REVOCATION_STATE_UNVERIFIED`) if PostgreSQL is unreachable or `REVOKED`.
   */
  public async assertNotRevoked(params: {
    organizationId: string;
    role: SigningKeyRole;
    keyId: string;
    correlationId?: string;
  }): Promise<void> {
    if (!this.enabled) return;

    const latchKey = makeLatchKey(params.organizationId, params.role, params.keyId);
    if (this.revokedLatch.has(latchKey)) {
      throw new SigningRevocationRejectedError(params.role);
    }

    const cached = this.freshnessCache.get(latchKey);
    const hasUnresolvedFailure = this.unresolvedFailureOrgs.has(params.organizationId);
    if (
      cached &&
      !hasUnresolvedFailure &&
      cached.epoch === this.freshnessEpoch &&
      this.now() - cached.verifiedAtMs <= this.maxStalenessMs
    ) {
      return;
    }

    const trigger: RevocationReconcileTrigger =
      cached === undefined
        ? this.freshnessEpoch > 1
          ? 'reconnect'
          : 'startup'
        : cached.epoch !== this.freshnessEpoch
          ? 'reconnect'
          : 'staleness';

    let pending = this.inFlightLookups.get(latchKey);
    if (!pending) {
      pending = this.reconcileOrganizationKey({
        organizationId: params.organizationId,
        role: params.role,
        keyId: params.keyId,
        trigger,
        correlationId: params.correlationId,
      })
        .then(({ revoked }) => {
          if (revoked) {
            throw new SigningRevocationRejectedError(params.role);
          }
        })
        .finally(() => {
          this.inFlightLookups.delete(latchKey);
        });
      this.inFlightLookups.set(latchKey, pending);
    }

    await pending;

    if (this.revokedLatch.has(latchKey)) {
      throw new SigningRevocationRejectedError(params.role);
    }
  }

  /**
   * Idempotent graceful shutdown: stops accepting new events, drains in-flight
   * notification handlers with a bounded deadline, and closes the dedicated subscriber.
   */
  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.subscriberConnected = false;

    const closePubSubPromise = this.pubSub.close().catch(() => undefined);
    if (this.inFlightEventTasks.size > 0) {
      await Promise.race([
        Promise.allSettled(Array.from(this.inFlightEventTasks)),
        new Promise<void>((resolve) => {
          const t = setTimeout(resolve, SHUTDOWN_DRAIN_TIMEOUT_MS);
          t.unref();
        }),
      ]);
    }
    await closePubSubPromise;
    this.inFlightLookups.clear();
    this.freshnessCache.clear();
  }
}
