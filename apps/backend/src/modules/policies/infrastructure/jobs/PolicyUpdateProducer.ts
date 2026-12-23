import { BullMQEventBus } from '@shared/events/bullmq-event-bus';
import { DomainEventType } from '@shared/events/event-bus';

export class PolicyUpdateProducer {
  constructor(private readonly eventBus: BullMQEventBus) {}

  async requestCompilation(deviceId: string, reason: string): Promise<void> {
    await this.eventBus.publish(DomainEventType.POLICY_UPDATED, {
      aggregateId: deviceId,
      payload: {
        deviceId,
        reason,
        timestamp: new Date().toISOString(),
      },
    });
  }
}
