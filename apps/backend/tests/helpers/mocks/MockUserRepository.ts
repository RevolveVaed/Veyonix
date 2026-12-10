import { vi } from 'vitest';

export function createMockUserRepository() {
  return {
    findById: vi.fn(),
    findByNormalizedEmail: vi.fn(),
    findByOrganization: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    softDelete: vi.fn(),
    incrementFailedLoginAttempts: vi.fn().mockResolvedValue({ failedAttempts: 1, lockedUntil: null }),
    resetFailedLoginAttempts: vi.fn().mockResolvedValue(undefined),
  };
}

export type MockUserRepository = ReturnType<typeof createMockUserRepository>;
