import { EventBus } from './event-bus.interface';
import { DomainEventType, publishEvent } from './event-bus';

export class BullMQEventBus implements EventBus {
  async publish<T>(
    type: DomainEventType,
    options: {
      aggregateId: string;
      organizationId?: string;
      payload: T;
      metadata?: Record<string, unknown>;
    },
  ): Promise<void> {
    await publishEvent(type, options);
  }
}
