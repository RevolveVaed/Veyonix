/**
 * Veyonix WebSocket Gateway (/ws/v1/agent)
 *
 * Authenticates endpoint agents with Ed25519-derived short-lived Device JWTs,
 * tracks live device-to-node routing in Redis, fans out commands & policy
 * invalidations via Redis Pub/Sub, and enforces immediate forced disconnect
 * upon device revocation.
 */
import type { FastifyInstance } from 'fastify';
import type { WebSocket } from 'ws';
import Redis from 'ioredis';
import { uuidv7 } from 'uuidv7';

import { redisConfig, redisUrl } from '@config/redis';
import {
  CommandStatus,
  DeviceStatus,
  type Prisma,
  type PrismaClient,
} from '@/generated/prisma/client';
import type { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import type { IDeviceRepository } from '@modules/devices/infrastructure/repositories/PrismaDeviceRepository';
import { veyonixMetrics } from '@modules/metrics/metrics.registry';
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
  socket: WebSocket;
  deviceId: string;
  organizationId: string;
  connectedAt: Date;
}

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
  const deviceRepository = app.container.resolve<IDeviceRepository>('deviceRepository');
  const connectionRegistry = new RedisConnectionRegistry({ redis });

  // Dedicated Redis subscriber for cross-node command fanout & forced revocation disconnect
  const subscriber = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
  });
  subscriber.on('error', (err) => {
    app.log.error({ err }, 'WebSocket Redis Pub/Sub subscriber error');
  });

  const nodeChannel = RedisConnectionRegistry.getNodeChannel(connectionRegistry.getNodeAddress());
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
        void connectionRegistry.unregisterAgent(msg.deviceId).catch(() => undefined);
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

  app.get('/ws/v1/agent', { websocket: true }, (socket, request) => {
    const authHeader = request.headers.authorization;
    const token =
      authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

    if (!token) {
      socket.close(4401, 'Missing Bearer token');
      return;
    }

    let payload: { sub: string; orgId: string; type: string };
    try {
      payload = tokenService.verifyAgentToken(token);
      if (payload.type !== 'device') {
        socket.close(4401, 'Invalid agent token');
        return;
      }
    } catch {
      socket.close(4401, 'Invalid or expired agent token');
      return;
    }

    const deviceId = payload.sub;
    const organizationId = payload.orgId;

    void (async () => {
      try {
        const revoked = await sessionCache.isDeviceRevoked(deviceId);
        if (revoked) {
          socket.close(4403, 'Device revoked');
          return;
        }
        const device = await deviceRepository.findById(deviceId);
        if (
          !device ||
          device.status !== DeviceStatus.ACTIVE ||
          device.organizationId !== organizationId
        ) {
          socket.close(4403, 'Device inactive or revoked');
          return;
        }

        localRegistry.registerAgent(deviceId, {
          socket,
          deviceId,
          organizationId,
          connectedAt: new Date(),
        });
        await connectionRegistry.registerAgent(
          deviceId,
          organizationId,
          connectionRegistry.getNodeAddress(),
        );
      } catch {
        socket.close(1011, 'Authorization infrastructure unavailable');
        return;
      }

      socket.on('message', (raw: Buffer | string) => {
        void (async () => {
          try {
            const text = typeof raw === 'string' ? raw : raw.toString('utf8');
            const frame = JSON.parse(text) as Partial<AgentWsFrame<Record<string, unknown>>>;
            if (!frame.type || !frame.payload) return;

            if (frame.type === 'command.ack' && typeof frame.payload['commandId'] === 'string') {
              await prisma.deviceCommand.updateMany({
                where: {
                  id: frame.payload['commandId'],
                  deviceId,
                  status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
                },
                data: { status: CommandStatus.ACKNOWLEDGED, ackedAt: new Date() },
              });
            } else if (
              frame.type === 'command.result' &&
              typeof frame.payload['commandId'] === 'string'
            ) {
              const statusVal =
                frame.payload['status'] === 'SUCCEEDED'
                  ? CommandStatus.SUCCEEDED
                  : CommandStatus.FAILED;
              await prisma.deviceCommand.updateMany({
                where: { id: frame.payload['commandId'], deviceId },
                data: {
                  status: statusVal,
                  completedAt: new Date(),
                  ...(frame.payload['resultPayload']
                    ? { resultPayload: frame.payload['resultPayload'] as Prisma.InputJsonValue }
                    : {}),
                  ...(typeof frame.payload['errorCode'] === 'string'
                    ? { errorCode: frame.payload['errorCode'] }
                    : {}),
                  ...(typeof frame.payload['errorMessage'] === 'string'
                    ? { errorMessage: frame.payload['errorMessage'] }
                    : {}),
                },
              });
            } else if (frame.type === 'ping') {
              sendAgentFrame(socket, 'pong', { serverTime: Date.now() });
            }
          } catch (err) {
            app.log.warn({ err, deviceId }, 'Malformed WebSocket frame from agent');
          }
        })();
      });

      socket.on('close', () => {
        localRegistry.unregisterAgent(deviceId, socket);
        void connectionRegistry.unregisterAgent(deviceId).catch(() => undefined);
      });
    })();
  });

  app.addHook('onClose', async () => {
    localRegistry.closeAll();
    try {
      await subscriber.unsubscribe(nodeChannel, broadcastChannel);
      await Promise.race([
        subscriber.quit(),
        new Promise<void>((resolve) => {
          const t = setTimeout(resolve, 1500);
          t.unref();
        }),
      ]);
    } catch {
      // Fallback to immediate disconnect
    }
    subscriber.disconnect();
  });

  app.log.info('🔌 Authenticated WebSocket gateway registered at /ws/v1/agent');
}

declare module 'fastify' {
  interface FastifyInstance {
    wsRegistry: LocalWsRegistry;
  }
}
