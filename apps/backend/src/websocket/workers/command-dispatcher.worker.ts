import { Worker } from 'bullmq';
import type Redis from 'ioredis';

import type { ConnectionRegistry } from '../registry.interface';
import { RedisConnectionRegistry } from '../redis-registry.adapter';
import { buildBullMqConnection } from '@/queues';
import { QueueNames } from '@config/queues';

export interface AgentCommandJobData {
  deviceId: string;
  commandId: string;
  type: string;
  payload?: unknown;
}

export function startCommandDispatcherWorker(
  connectionRegistry: ConnectionRegistry,
  redisClient: Redis,
): Worker<AgentCommandJobData> {
  return new Worker<AgentCommandJobData>(
    QueueNames.AGENT,
    async (job) => {
      if (job.name !== 'agent-command') return;

      const { deviceId, commandId, type, payload } = job.data;
      const targetNode = await connectionRegistry.getAgentNode(deviceId);

      if (!targetNode) {
        // Device offline: durable PG record stays PENDING for heartbeat/REST fallback
        return;
      }

      const channel = RedisConnectionRegistry.getNodeChannel(targetNode);
      await redisClient.publish(
        channel,
        JSON.stringify({
          type: 'command.dispatch',
          deviceId,
          payload: {
            commandId,
            type,
            payload: payload ?? {},
          },
        }),
      );
    },
    {
      connection: buildBullMqConnection(),
    },
  );
}
