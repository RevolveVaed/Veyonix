import { CommandStatus } from '@/generated/prisma/client';

/**
 * Canonical durable device command state machine guards (IRA-007).
 *
 * Shared across WebSocket gateway, Agent REST API, and BullMQ worker runtime
 * so terminal states (SUCCEEDED, FAILED, EXPIRED, CANCELLED) can NEVER be
 * overwritten or regressed under concurrent delivery/completion/cancellation.
 */
export const TERMINAL_COMMAND_STATUSES: readonly CommandStatus[] = [
  CommandStatus.SUCCEEDED,
  CommandStatus.FAILED,
  CommandStatus.EXPIRED,
  CommandStatus.CANCELLED,
] as const;

export const NON_TERMINAL_COMMAND_STATUSES: readonly CommandStatus[] = [
  CommandStatus.PENDING,
  CommandStatus.DELIVERED,
  CommandStatus.ACKNOWLEDGED,
] as const;

export const ACKABLE_COMMAND_STATUSES: readonly CommandStatus[] = [
  CommandStatus.PENDING,
  CommandStatus.DELIVERED,
] as const;

export const EXPIRABLE_COMMAND_STATUSES: readonly CommandStatus[] = [
  CommandStatus.PENDING,
  CommandStatus.DELIVERED,
] as const;

export function isTerminalCommandStatus(status: CommandStatus): boolean {
  return (
    status === CommandStatus.SUCCEEDED ||
    status === CommandStatus.FAILED ||
    status === CommandStatus.EXPIRED ||
    status === CommandStatus.CANCELLED
  );
}
