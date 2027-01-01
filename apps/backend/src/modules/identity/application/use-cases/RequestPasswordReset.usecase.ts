import { PrismaClient } from '@/generated/prisma/client';
import { uuidv7 } from 'uuidv7';
import { dispatchPasswordResetEmail } from '@/queues';
import {
  derivePasswordResetToken,
  generateVerificationNonce,
  hashVerificationToken,
} from '../../infrastructure/services/VerificationTokenService';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import type { ITokenService } from '../../domain/services/ITokenService';
import { NormalizedEmail } from '../../domain/value-objects/NormalizedEmail';
import { PasswordResetRequestedEvent } from '../../domain/events/PasswordResetRequestedEvent';

export interface RequestPasswordResetDeps {
  userRepository: IUserRepository;
  auditLogger: IAuditLogger;
  tokenService: ITokenService;
  prisma: PrismaClient;
  config: { resetTokenTtlSeconds: number };
}

export interface RequestPasswordResetContext {
  ipAddress?: string | null;
  correlationId?: string | null;
}

export class RequestPasswordResetUseCase {
  constructor(private readonly deps: RequestPasswordResetDeps) {}

  /**
   * Creates a single-use HKDF-derived password reset record and enqueues a non-secret
   * email job (`T0K-REDIS-003`). Returns null if the email doesn't exist to prevent enumeration.
   */
  async execute(
    email: string,
    ctx: RequestPasswordResetContext = {},
  ): Promise<PasswordResetRequestedEvent | null> {
    const normalizedEmail = NormalizedEmail.create(email);
    const user = await this.deps.userRepository.findByNormalizedEmail(normalizedEmail.value);

    // Always respond 200 to prevent enumeration
    if (!user || !user.isActive) return null;

    // Invalidate any previously unused reset tokens for this user
    await this.deps.prisma.passwordReset.updateMany({
      where: { userId: user.id, usedAt: null },
      data: { usedAt: new Date() },
    });

    // T0K-REDIS-003: Derive token deterministically from persisted nonce so ZERO plaintext reset tokens enter Redis
    const passwordResetId = uuidv7();
    const tokenNonce = generateVerificationNonce();
    const rawToken = derivePasswordResetToken({
      passwordResetId,
      userId: user.id,
      nonce: tokenNonce,
    });
    const tokenHash = hashVerificationToken(rawToken);

    const expiresAt = new Date();
    expiresAt.setSeconds(expiresAt.getSeconds() + this.deps.config.resetTokenTtlSeconds);

    await this.deps.prisma.passwordReset.create({
      data: {
        id: passwordResetId,
        userId: user.id,
        tokenHash,
        tokenNonce,
        deliveryStatus: 'PENDING',
        expiresAt,
        requestedFromIp: ctx.ipAddress,
      },
    });

    // Enqueue non-secret job reference; if Redis is transiently down, durable outbox reconciliation retries PENDING rows
    await dispatchPasswordResetEmail({
      passwordResetId,
      userId: user.id,
      correlationId: ctx.correlationId,
    }).catch((err: unknown) => {
      const errName = err instanceof Error ? err.name : 'Error';
      const errCode =
        err && typeof err === 'object' && typeof (err as { code?: unknown }).code === 'string'
          ? String((err as { code?: unknown }).code)
          : 'QUEUE_DISPATCH_ERROR';
      process.stderr.write(
        `[password-reset] Failed to enqueue reset email job for ${passwordResetId}: ${errName} (${errCode})\n`,
      );
    });

    await this.deps.auditLogger.log({
      action: 'PASSWORD_RESET_REQUESTED',
      actorId: user.id,
      targetId: user.id,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
    });

    return new PasswordResetRequestedEvent(user.id, user.email, tokenHash, ctx.correlationId);
  }
}
