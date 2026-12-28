/**
 * Veyonix WebSocket Gateway (/ws/v1/agent)
 *
 * Security-hardened real-time control plane channel (IRA-007):
 * - Authenticates & checks revocation/capacity in `preValidation` BEFORE HTTP 101 WS upgrade
 * - Enforces `AGENT_MAX_CONNECTIONS`
 * - Uses per-process unique node IDs, per-device Redis TTLs, and atomic compare-and-delete
 * - Registers `close`/`error` handlers synchronously so disconnects never leak ghost entries
 * - Runs periodic JWT expiry, revocation, and liveness (ping/pong) sweeps
 * - Validates all inbound frames strictly via Zod and enforces command terminal-state guards
 * - Executes all DB writes inside least-privilege `DEVICE` PostgreSQL RLS transactions
 */
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { WebSocket } from 'ws';
import Redis from 'ioredis';
import { uuidv7 } from 'uuidv7';
import { z } from 'zod';

import { env } from '@config/index';
import { redisConfig, redisUrl } from '@config/redis';
import { resolveDeviceScope, withDeviceContext } from '@/bootstrap/prisma';
import {
  CommandStatus,
  DeviceStatus,
  type Prisma,
  type PrismaClient,
} from '@/generated/prisma/client';
import type { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '@modules/identity/domain/services/IAuditLogger';
import { veyonixMetrics } from '@modules/metrics/metrics.registry';
import {
  ACKABLE_COMMAND_STATUSES,
  NON_TERMINAL_COMMAND_STATUSES,
  isTerminalCommandStatus,
} from '@modules/devices/domain/command-state';
import { sanitizeTelemetryPayload } from '@modules/privacy/domain/TelemetrySanitizer';
import { RedisConnectionRegistry } from './redis-registry.adapter';

export interface AgentWsFrame<T = unknown> {
  id: string;
  type:
    | 'command.dispatch'
    | 'policy.invalidated'
    | 'session.revoke'
    | 'ping'
    | 'command.ack'
    | 'command.result'
    | 'pong'
    | 'alert.realtime'
    | 'error';
  timestampMs: number;
  payload: T;
}

export interface ConnectedAgent {
  connectionId: string;
  socket: WebSocket;
  deviceId: string;
  organizationId: string;
  tenantId: string;
  tokenExpMs: number;
  connectedAt: Date;
  lastActivityAt: number;
  consecutiveRedisErrors: number;
}

interface VerifiedWsUpgradeContext {
  deviceId: string;
  organizationId: string;
  tenantId: string;
  tokenExpMs: number;
}

const WS_UPGRADE_CTX_SYMBOL = Symbol.for('veyonix.wsUpgradeContext');

const InboundCommandAckPayloadSchema = z.object({
  commandId: z.string().uuid(),
});

const InboundCommandResultPayloadSchema = z.object({
  commandId: z.string().uuid(),
  status: z.enum(['SUCCEEDED', 'FAILED']),
  resultPayload: z.record(z.string(), z.unknown()).optional(),
  errorCode: z.string().max(64).optional(),
  errorMessage: z.string().max(2000).optional(),
});

const InboundWsFrameSchema = z.object({
  id: z.string().max(128).optional(),
  type: z.enum(['command.ack', 'command.result', 'ping', 'pong']),
  timestampMs: z.number().finite().optional(),
  payload: z.record(z.string(), z.unknown()).default({}),
});

export class LocalWsRegistry {
  private readonly agents = new Map<string, ConnectedAgent>();

  registerAgent(deviceId: string, agent: ConnectedAgent): void {
    const existing = this.agents.get(deviceId);
    if (existing && existing.socket !== agent.socket) {
      try {
        existing.socket.close(4000, 'Replaced by newer connection');
      } catch {
        // ignore
      }
    }
    this.agents.set(deviceId, agent);
    veyonixMetrics.wsConnectedAgents.set(this.agents.size);
  }

  unregisterAgent(deviceId: string, socket?: WebSocket): void {
    const current = this.agents.get(deviceId);
    if (!current) return;
    if (socket && current.socket !== socket) return;
    this.agents.delete(deviceId);
    veyonixMetrics.wsConnectedAgents.set(this.agents.size);
  }

  getAgent(deviceId: string): ConnectedAgent | undefined {
    return this.agents.get(deviceId);
  }

  listAgents(): ConnectedAgent[] {
    return Array.from(this.agents.values());
  }

  size(): number {
    return this.agents.size;
  }

  closeAll(): void {
    for (const agent of this.agents.values()) {
      try {
        agent.socket.close(1001, 'Server shutting down');
      } catch {
        // ignore
      }
    }
    this.agents.clear();
    veyonixMetrics.wsConnectedAgents.set(0);
  }

  getStats(): { connectedAgents: number } {
    return { connectedAgents: this.agents.size };
  }
}

export function sendAgentFrame<T>(
  socket: WebSocket,
  type: AgentWsFrame<T>['type'],
  payload: T,
): void {
  if (socket.readyState !== socket.OPEN) return;
  const frame: AgentWsFrame<T> = {
    id: uuidv7(),
    type,
    timestampMs: Date.now(),
    payload,
  };
  try {
    socket.send(JSON.stringify(frame));
  } catch {
    // Socket closed mid-send
  }
}

export async function registerWebSocketGateway(app: FastifyInstance): Promise<void> {
  const localRegistry = new LocalWsRegistry();
  app.decorate('wsRegistry', localRegistry);

  const prisma = app.container.resolve<PrismaClient>('prisma');
  const redis = app.container.resolve<Redis>('redis');
  const tokenService = app.container.resolve<JwtTokenService>('jwtTokenService');
  const sessionCache = app.container.resolve<RedisSessionCache>('sessionCache');
  const auditLogger = app.container.resolve<IAuditLogger>('auditLogger');
  const connectionRegistry = new RedisConnectionRegistry({ redis });
  const nodeAddress = connectionRegistry.getNodeAddress();

  // Dedicated Redis subscriber for cross-node command fanout & forced revocation disconnect
  const subscriber = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
  });
  subscriber.on('error', (err) => {
    app.log.error({ err }, 'WebSocket Redis Pub/Sub subscriber error');
  });
  // Expose subscriber readiness probe for `/health/ready` (T0K-REDIS-007)
  app.decorate('isWsSubscriberReady', () => subscriber.status === 'ready');

  const nodeChannel = RedisConnectionRegistry.getNodeChannel(nodeAddress);
  const broadcastChannel = RedisConnectionRegistry.getBroadcastChannel();

  await subscriber.subscribe(nodeChannel, broadcastChannel);

  subscriber.on('message', (_channel, rawMessage) => {
    try {
      const msg = JSON.parse(rawMessage) as {
        type: string;
        deviceId?: string;
        payload?: unknown;
        policyHash?: string;
        version?: number;
        reason?: string;
      };
      if (!msg.deviceId) return;
      const connected = localRegistry.getAgent(msg.deviceId);
      if (!connected) return;

      if (msg.type === 'session.revoke') {
        sendAgentFrame(connected.socket, 'session.revoke', {
          reason: msg.reason ?? 'DEVICE_REVOKED',
        });
        connected.socket.close(4403, 'Device revoked');
        localRegistry.unregisterAgent(msg.deviceId, connected.socket);
        void connectionRegistry
          .unregisterAgentIfOwner(
            msg.deviceId,
            connected.organizationId,
            nodeAddress,
            connected.connectionId,
          )
          .catch(() => undefined);
      } else if (msg.type === 'command.dispatch') {
        sendAgentFrame(connected.socket, 'command.dispatch', msg.payload);
      } else if (msg.type === 'policy.invalidated') {
        sendAgentFrame(connected.socket, 'policy.invalidated', {
          policyHash: msg.policyHash,
          version: msg.version,
        });
      }
    } catch (err) {
      app.log.warn({ err }, 'Failed to process Redis Pub/Sub WS message');
    }
  });

  // Periodic sweep: enforce JWT expiration, revocation, liveness timeout, and Redis TTL refresh
  // T0K-REDIS-007 & T0K-BE-009: Bounded-concurrency batching (50/chunk), safe post-Redis-restart
  // re-registration (no fleet mass-disconnect storm), and fail-closed cutoff after repeated Redis errors.
  const SWEEP_BATCH_SIZE = 50;
  const MAX_CONSECUTIVE_REDIS_ERRORS = 3;
  let sweepInProgress = false;
  const sweepIntervalMs = Math.max(
    10_000,
    Math.min(env.AGENT_HEARTBEAT_INTERVAL_MS, Math.floor(env.AGENT_OFFLINE_THRESHOLD_MS / 2)),
  );
  const livenessTimer = setInterval(() => {
    if (sweepInProgress) return;
    sweepInProgress = true;
    void (async () => {
      try {
        const now = Date.now();
        const agents = localRegistry.listAgents();
        for (let i = 0; i < agents.length; i += SWEEP_BATCH_SIZE) {
          const chunk = agents.slice(i, i + SWEEP_BATCH_SIZE);
          await Promise.all(
            chunk.map(async (agent) => {
              if (now >= agent.tokenExpMs) {
                sendAgentFrame(agent.socket, 'error', {
                  code: 'TOKEN_EXPIRED',
                  message: 'Device JWT expired; re-authenticate.',
                });
                agent.socket.close(4401, 'Device token expired');
                return;
              }

              if (now - agent.lastActivityAt > env.AGENT_OFFLINE_THRESHOLD_MS) {
                app.log.warn(
                  { deviceId: agent.deviceId },
                  'Closing stale WebSocket agent (no pong)',
                );
                agent.socket.terminate();
                return;
              }

              try {
                const revoked = await sessionCache.isDeviceRevoked(agent.deviceId);
                if (revoked) {
                  sendAgentFrame(agent.socket, 'session.revoke', { reason: 'DEVICE_REVOKED' });
                  agent.socket.close(4403, 'Device revoked');
                  return;
                }
                const refreshStatus = await connectionRegistry.refreshAgentStatus(
                  agent.deviceId,
                  agent.organizationId,
                  nodeAddress,
                  agent.connectionId,
                );
                agent.consecutiveRedisErrors = 0;

                if (refreshStatus === 'superseded') {
                  app.log.info(
                    { deviceId: agent.deviceId, connectionId: agent.connectionId },
                    'Closing superseded WebSocket agent (ownership transferred to newer connection)',
                  );
                  agent.socket.close(4000, 'Replaced by newer connection');
                  return;
                }

                if (refreshStatus === 'missing') {
                  // Redis restarted or key expired during brief outage: confirm ACTIVE in PG & re-register
                  const scope = await resolveDeviceScope(prisma, agent.deviceId);
                  if (
                    !scope ||
                    scope.deletedAt ||
                    scope.status !== DeviceStatus.ACTIVE ||
                    scope.organizationId !== agent.organizationId
                  ) {
                    sendAgentFrame(agent.socket, 'session.revoke', { reason: 'DEVICE_REVOKED' });
                    agent.socket.close(4403, 'Device inactive or revoked');
                    return;
                  }
                  await connectionRegistry.registerAgent(
                    agent.deviceId,
                    agent.organizationId,
                    nodeAddress,
                    agent.connectionId,
                  );
                }

                sendAgentFrame(agent.socket, 'ping', { serverTime: now });
              } catch (err) {
                agent.consecutiveRedisErrors += 1;
                app.log.warn(
                  {
                    err,
                    deviceId: agent.deviceId,
                    consecutiveRedisErrors: agent.consecutiveRedisErrors,
                  },
                  'WebSocket liveness sweep check error',
                );
                if (agent.consecutiveRedisErrors >= MAX_CONSECUTIVE_REDIS_ERRORS) {
                  sendAgentFrame(agent.socket, 'error', {
                    code: 'SERVICE_UNAVAILABLE',
                    message: 'Revocation infrastructure unavailable; reconnecting.',
                  });
                  agent.socket.close(1011, 'Revocation store unavailable');
                }
              }
            }),
          );
        }
      } finally {
        sweepInProgress = false;
      }
    })();
  }, sweepIntervalMs);
  livenessTimer.unref();

  app.get(
    '/ws/v1/agent',
    {
      websocket: true,
      preValidation: async (request, reply) => {
        const authHeader = request.headers.authorization;
        const token =
          authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

        if (!token) {
          await reply.status(401).send({
            success: false,
            error: { code: 'UNAUTHORIZED', message: 'Missing Bearer token.' },
          });
          return;
        }

        let payload: { sub: string; orgId: string; type: string; exp?: number };
        try {
          payload = tokenService.verifyAgentToken(token) as {
            sub: string;
            orgId: string;
            type: string;
            exp?: number;
          };
          if (payload.type !== 'device' || !payload.sub || !payload.orgId) {
            await reply.status(401).send({
              success: false,
              error: { code: 'INVALID_AGENT_TOKEN', message: 'Invalid agent token.' },
            });
            return;
          }
        } catch {
          await reply.status(401).send({
            success: false,
            error: { code: 'INVALID_AGENT_TOKEN', message: 'Invalid or expired agent token.' },
          });
          return;
        }

        const deviceId = payload.sub;
        const organizationId = payload.orgId;

        // Enforce max concurrent WS connections BEFORE upgrade (replacement for same device is allowed)
        if (
          !localRegistry.getAgent(deviceId) &&
          localRegistry.size() >= env.AGENT_MAX_CONNECTIONS
        ) {
          await reply.status(503).send({
            success: false,
            error: {
              code: 'WS_CAPACITY_REACHED',
              message: 'Maximum concurrent agent WebSocket connections reached.',
            },
          });
          return;
        }

        // Fail-closed Redis revocation check BEFORE upgrade
        let revoked: boolean;
        try {
          revoked = await sessionCache.isDeviceRevoked(deviceId);
        } catch {
          await reply.status(503).send({
            success: false,
            error: {
              code: 'SERVICE_UNAVAILABLE',
              message: 'Authorization infrastructure is temporarily unavailable.',
            },
          });
          return;
        }

        if (revoked) {
          await reply.status(403).send({
            success: false,
            error: { code: 'DEVICE_REVOKED', message: 'Device has been revoked.' },
          });
          return;
        }

        const device = await resolveDeviceScope(prisma, deviceId);
        if (
          !device ||
          device.deletedAt ||
          device.status !== DeviceStatus.ACTIVE ||
          device.organizationId !== organizationId
        ) {
          await reply.status(403).send({
            success: false,
            error: { code: 'DEVICE_INACTIVE', message: 'Device is inactive or revoked.' },
          });
          return;
        }

        const tokenExpMs = payload.exp ? payload.exp * 1000 : Date.now() + env.JWT_AGENT_TTL * 1000;

        (request as FastifyRequest & Record<symbol, VerifiedWsUpgradeContext>)[
          WS_UPGRADE_CTX_SYMBOL
        ] = {
          deviceId,
          organizationId,
          tenantId: device.tenantId,
          tokenExpMs,
        };
      },
    },
    (socket, request) => {
      const ctx = (
        request as FastifyRequest & Record<symbol, VerifiedWsUpgradeContext | undefined>
      )[WS_UPGRADE_CTX_SYMBOL];

      if (!ctx) {
        socket.close(4401, 'Unauthorized');
        return;
      }

      const { deviceId, organizationId, tenantId, tokenExpMs } = ctx;
      const connectionId = uuidv7();
      let closed = false;

      const agentRecord: ConnectedAgent = {
        connectionId,
        socket,
        deviceId,
        organizationId,
        tenantId,
        tokenExpMs,
        connectedAt: new Date(),
        lastActivityAt: Date.now(),
        consecutiveRedisErrors: 0,
      };

      const cleanup = () => {
        if (closed) return;
        closed = true;
        localRegistry.unregisterAgent(deviceId, socket);
        void connectionRegistry
          .unregisterAgentIfOwner(deviceId, organizationId, nodeAddress, connectionId)
          .catch(() => undefined);
      };

      // Attach close/error/pong handlers synchronously BEFORE any async I/O
      socket.on('close', cleanup);
      socket.on('error', cleanup);
      socket.on('pong', () => {
        agentRecord.lastActivityAt = Date.now();
      });

      localRegistry.registerAgent(deviceId, agentRecord);

      void connectionRegistry
        .registerAgent(deviceId, organizationId, nodeAddress, connectionId)
        .then(() => {
          if (closed) {
            return connectionRegistry.unregisterAgentIfOwner(
              deviceId,
              organizationId,
              nodeAddress,
              connectionId,
            );
          }
          return undefined;
        })
        .catch((err) => {
          app.log.error({ err, deviceId }, 'Failed to register WebSocket agent in Redis');
          socket.close(1011, 'Routing registry unavailable');
          cleanup();
        });

      // Per-socket inbound abuse controls (IRA-007):
      // fixed-window frame rate limiter, bounded in-flight concurrency, and malformed-frame cutoff
      let windowStartMs = Date.now();
      let framesInWindow = 0;
      let rateLimitViolations = 0;
      let inFlightFrames = 0;
      let invalidFrameCount = 0;

      const recordInvalidFrame = (code: string, message: string): void => {
        invalidFrameCount += 1;
        if (invalidFrameCount >= env.WS_MAX_INVALID_FRAMES) {
          sendAgentFrame(socket, 'error', {
            code: 'TOO_MANY_INVALID_FRAMES',
            message: 'Closing connection after repeated invalid WebSocket frames.',
          });
          socket.close(1008, 'Too many invalid frames');
          return;
        }
        sendAgentFrame(socket, 'error', { code, message });
      };

      socket.on('message', (raw: Buffer | string) => {
        const now = Date.now();
        agentRecord.lastActivityAt = now;

        // 1. Explicit byte-size guard
        const byteLength =
          typeof raw === 'string' ? Buffer.byteLength(raw, 'utf8') : raw.byteLength;
        if (byteLength > env.WS_MAX_PAYLOAD_BYTES) {
          sendAgentFrame(socket, 'error', {
            code: 'PAYLOAD_TOO_LARGE',
            message: `WebSocket frame exceeds maximum allowed ${env.WS_MAX_PAYLOAD_BYTES} bytes.`,
          });
          socket.close(1009, 'Message too big');
          return;
        }

        // 2. Per-socket frame rate limit window
        if (now - windowStartMs >= env.WS_RATE_LIMIT_WINDOW_MS) {
          windowStartMs = now;
          framesInWindow = 0;
          rateLimitViolations = 0;
        }
        framesInWindow += 1;
        if (framesInWindow > env.WS_MAX_FRAMES_PER_WINDOW) {
          rateLimitViolations += 1;
          sendAgentFrame(socket, 'error', {
            code: 'RATE_LIMITED',
            message: 'WebSocket frame rate limit exceeded.',
          });
          if (rateLimitViolations >= 3) {
            socket.close(1008, 'Frame rate limit exceeded');
          }
          return;
        }

        // 3. Bounded in-flight async concurrency per socket (prevents DB/pool exhaustion)
        if (inFlightFrames >= env.WS_MAX_INFLIGHT_FRAMES) {
          sendAgentFrame(socket, 'error', {
            code: 'BACKPRESSURE',
            message: 'Too many concurrent in-flight WebSocket frames.',
          });
          return;
        }

        inFlightFrames += 1;
        void (async () => {
          try {
            if (Date.now() >= tokenExpMs) {
              sendAgentFrame(socket, 'error', {
                code: 'TOKEN_EXPIRED',
                message: 'Device JWT expired.',
              });
              socket.close(4401, 'Device token expired');
              return;
            }

            const text = typeof raw === 'string' ? raw : raw.toString('utf8');
            let parsedJson: unknown;
            try {
              parsedJson = JSON.parse(text);
            } catch {
              recordInvalidFrame('INVALID_JSON', 'WebSocket frame must be valid JSON.');
              return;
            }

            const parsed = InboundWsFrameSchema.safeParse(parsedJson);
            if (!parsed.success) {
              recordInvalidFrame('INVALID_FRAME', 'Invalid WebSocket frame schema.');
              return;
            }

            const frame = parsed.data;
            if (frame.type === 'ping') {
              sendAgentFrame(socket, 'pong', { serverTime: Date.now() });
              return;
            }
            if (frame.type === 'pong') {
              return;
            }

            if (frame.type === 'command.ack' || frame.type === 'command.result') {
              // T0K-BE-009: Fail closed if device was revoked (check Redis + verify ACTIVE in DB tx)
              let isRevoked = false;
              try {
                isRevoked = await sessionCache.isDeviceRevoked(deviceId);
              } catch {
                sendAgentFrame(socket, 'error', {
                  code: 'SERVICE_UNAVAILABLE',
                  message: 'Revocation verification unavailable.',
                });
                socket.close(1011, 'Revocation verification unavailable');
                return;
              }
              if (isRevoked) {
                sendAgentFrame(socket, 'session.revoke', { reason: 'DEVICE_REVOKED' });
                socket.close(4403, 'Device revoked');
                return;
              }
            }

            if (frame.type === 'command.ack') {
              const ackPayload = InboundCommandAckPayloadSchema.safeParse(frame.payload);
              if (!ackPayload.success) {
                recordInvalidFrame(
                  'INVALID_PAYLOAD',
                  'command.ack requires a valid UUID commandId.',
                );
                return;
              }
              const ackNow = new Date();
              await withDeviceContext(prisma, { tenantId, organizationId, deviceId }, async () => {
                const activeDev = await prisma.device.findFirst({
                  where: { id: deviceId, status: DeviceStatus.ACTIVE, deletedAt: null },
                  select: { id: true },
                });
                if (!activeDev) return;
                // T0K-BE-008: Enforce expiresAt > now on WS command.ack
                await prisma.deviceCommand.updateMany({
                  where: {
                    id: ackPayload.data.commandId,
                    deviceId,
                    status: { in: [...ACKABLE_COMMAND_STATUSES] },
                    expiresAt: { gt: ackNow },
                  },
                  data: { status: CommandStatus.ACKNOWLEDGED, ackedAt: ackNow },
                });
              });
              return;
            }

            if (frame.type === 'command.result') {
              const resPayload = InboundCommandResultPayloadSchema.safeParse(frame.payload);
              if (!resPayload.success) {
                recordInvalidFrame('INVALID_PAYLOAD', 'command.result payload failed validation.');
                return;
              }

              const completedAt = new Date();
              const statusVal =
                resPayload.data.status === 'SUCCEEDED'
                  ? CommandStatus.SUCCEEDED
                  : CommandStatus.FAILED;
              const sanitizedResult = resPayload.data.resultPayload
                ? sanitizeTelemetryPayload(resPayload.data.resultPayload)
                : null;

              const completedMeta = await withDeviceContext(
                prisma,
                { tenantId, organizationId, deviceId },
                async () => {
                  const activeDev = await prisma.device.findFirst({
                    where: { id: deviceId, status: DeviceStatus.ACTIVE, deletedAt: null },
                    select: { id: true },
                  });
                  if (!activeDev) {
                    return { deviceRevoked: true as const };
                  }
                  const existing = await prisma.deviceCommand.findFirst({
                    where: { id: resPayload.data.commandId, deviceId },
                  });
                  if (!existing) return null;

                  // Strict terminal-state guard: never overwrite SUCCEEDED/FAILED/EXPIRED/CANCELLED
                  if (isTerminalCommandStatus(existing.status)) {
                    return { alreadyTerminal: true as const, existing };
                  }

                  // T0K-BE-008: Reject expired commands on WS command.result
                  if (existing.expiresAt <= completedAt) {
                    return { expired: true as const, existing };
                  }

                  const updated = await prisma.deviceCommand.updateMany({
                    where: {
                      id: existing.id,
                      deviceId,
                      status: { in: [...NON_TERMINAL_COMMAND_STATUSES] },
                      expiresAt: { gt: completedAt },
                    },
                    data: {
                      status: statusVal,
                      completedAt,
                      ...(sanitizedResult
                        ? {
                            resultPayload: sanitizedResult as Prisma.InputJsonValue,
                          }
                        : {}),
                      ...(resPayload.data.errorCode
                        ? { errorCode: resPayload.data.errorCode }
                        : {}),
                      ...(resPayload.data.errorMessage
                        ? { errorMessage: resPayload.data.errorMessage }
                        : {}),
                    },
                  });

                  if (updated.count === 0) {
                    return { alreadyTerminal: true as const, existing };
                  }

                  await auditLogger.log({
                    action: 'COMMAND_COMPLETED',
                    targetId: deviceId,
                    organizationId,
                    source: 'AGENT',
                    severity: statusVal === CommandStatus.SUCCEEDED ? 'INFO' : 'WARNING',
                    details: {
                      commandId: existing.id,
                      type: existing.type,
                      status: statusVal,
                      transport: 'websocket',
                    },
                  });

                  return { alreadyTerminal: false as const, existing, updatedCount: updated.count };
                },
              );

              if (!completedMeta) {
                sendAgentFrame(socket, 'error', {
                  code: 'NOT_FOUND',
                  message: 'Command not found for this device.',
                });
              } else if ('deviceRevoked' in completedMeta) {
                sendAgentFrame(socket, 'session.revoke', { reason: 'DEVICE_REVOKED' });
                socket.close(4403, 'Device revoked');
              } else if ('expired' in completedMeta) {
                sendAgentFrame(socket, 'error', {
                  code: 'COMMAND_EXPIRED',
                  message: `Command ${resPayload.data.commandId} has expired.`,
                });
              } else if (completedMeta.alreadyTerminal) {
                sendAgentFrame(socket, 'error', {
                  code: 'COMMAND_ALREADY_FINALIZED',
                  message: `Command ${resPayload.data.commandId} is already finalized.`,
                });
              } else if (completedMeta.updatedCount > 0) {
                const latencySeconds = Math.max(
                  0,
                  (completedAt.getTime() - completedMeta.existing.createdAt.getTime()) / 1000,
                );
                veyonixMetrics.commandsLatencySeconds.observe(
                  { type: completedMeta.existing.type },
                  latencySeconds,
                );
              }
            }
          } catch (err) {
            app.log.warn({ err, deviceId }, 'Failed to handle WebSocket frame from agent');
          } finally {
            inFlightFrames = Math.max(0, inFlightFrames - 1);
          }
        })();
      });
    },
  );

  app.addHook('onClose', async () => {
    clearInterval(livenessTimer);
    localRegistry.closeAll();
    try {
      await subscriber.unsubscribe(nodeChannel, broadcastChannel);
      await subscriber.quit();
    } catch {
      subscriber.disconnect();
    }
  });
}

declare module 'fastify' {
  interface FastifyInstance {
    wsRegistry: LocalWsRegistry;
    isWsSubscriberReady?: () => boolean;
  }
}
