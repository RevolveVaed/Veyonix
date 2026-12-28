import type { FastifyRequest, FastifyReply } from 'fastify';
import {
  LoginUserSchema,
  RegisterUserSchema,
  RefreshTokenSchema,
  RequestPasswordResetSchema,
  ResetPasswordSchema,
  VerifyEmailSchema,
  RevokeSessionSchema,
} from '../../application/dtos/auth.dto';
import type { RegisterUserUseCase } from '../../application/use-cases/RegisterUser.usecase';
import type { LoginUserUseCase } from '../../application/use-cases/LoginUser.usecase';
import type { LogoutUserUseCase } from '../../application/use-cases/LogoutUser.usecase';
import type { RefreshTokensUseCase } from '../../application/use-cases/RefreshTokens.usecase';
import type { RequestPasswordResetUseCase } from '../../application/use-cases/RequestPasswordReset.usecase';
import type { ResetPasswordUseCase } from '../../application/use-cases/ResetPassword.usecase';
import type { VerifyEmailUseCase } from '../../application/use-cases/VerifyEmail.usecase';
import type { RevokeSessionUseCase } from '../../application/use-cases/RevokeSession.usecase';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import {
  EmailNotVerifiedError,
  InvalidRefreshTokenError,
  RefreshTokenFamilyCompromisedError,
} from '../../domain/errors/IdentityDomainError';
import { env } from '@config/index';
import { securityConfig } from '@config/security';

export interface AuthControllerDeps {
  registerUserUseCase: RegisterUserUseCase;
  loginUserUseCase: LoginUserUseCase;
  logoutUserUseCase: LogoutUserUseCase;
  refreshTokensUseCase: RefreshTokensUseCase;
  requestPasswordResetUseCase: RequestPasswordResetUseCase;
  resetPasswordUseCase: ResetPasswordUseCase;
  verifyEmailUseCase: VerifyEmailUseCase;
  revokeSessionUseCase: RevokeSessionUseCase;
  sessionCache: RedisSessionCache;
}

const REFRESH_TOKEN_COOKIE = securityConfig.cookie.name;
const COOKIE_OPTIONS = {
  httpOnly: securityConfig.cookie.httpOnly,
  secure: securityConfig.cookie.secure,
  sameSite: securityConfig.cookie.sameSite,
  path: securityConfig.cookie.path,
  maxAge: securityConfig.cookie.maxAgeSeconds,
};

export class AuthController {
  constructor(private readonly deps: AuthControllerDeps) {}

  async register(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = RegisterUserSchema.parse(request.body);
    const ctx = {
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
    };

    // IRA-009: Registration creates an unverified account only.
    // Do NOT create a session, do NOT cache in Redis, and do NOT set a refresh cookie
    // until email verification completes and the user explicitly logs in.
    const { result } = await this.deps.registerUserUseCase.execute(dto, ctx);

    await reply.status(201).send({ success: true, data: result });
  }

  async login(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = LoginUserSchema.parse(request.body);
    const ctx = {
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
    };

    const { result, refreshToken } = await this.deps.loginUserUseCase.execute(dto, ctx);

    const cookieMaxAge = dto.rememberMe
      ? securityConfig.cookie.rememberMeMaxAgeSeconds
      : securityConfig.cookie.maxAgeSeconds;

    await this.deps.sessionCache.setSessionValid(result.session.id, result.user.id, cookieMaxAge);

    void reply.setCookie(REFRESH_TOKEN_COOKIE, refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: cookieMaxAge,
    });
    await reply.status(200).send({ success: true, data: result });
  }

  async logout(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const rawRefreshToken = request.cookies?.[REFRESH_TOKEN_COOKIE] ?? null;
    const correlationId = (request.headers['x-correlation-id'] as string) ?? null;

    await this.deps.logoutUserUseCase.execute({
      userId: request.user.id,
      sessionId: request.user.sessionId,
      rawRefreshToken,
      correlationId,
      ipAddress: request.ip,
    });

    await this.deps.sessionCache.invalidateSession(request.user.sessionId, request.user.id);

    void reply.clearCookie(REFRESH_TOKEN_COOKIE, { path: securityConfig.cookie.path });
    await reply.status(200).send({ success: true, data: null });
  }

  async refresh(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const secFetchSite = request.headers['sec-fetch-site'];
    if (typeof secFetchSite === 'string' && secFetchSite.toLowerCase() === 'cross-site') {
      await reply.status(403).send({
        success: false,
        error: {
          code: 'CSRF_REJECTED',
          message: 'Cross-site token refresh is prohibited.',
        },
      });
      return;
    }

    const cookieToken = request.cookies?.[REFRESH_TOKEN_COOKIE];
    const originHeader = request.headers['origin'];
    if (cookieToken && typeof originHeader === 'string' && originHeader.length > 0) {
      const forwardedHost = request.headers['x-forwarded-host'];
      const hostHeader =
        typeof forwardedHost === 'string' && forwardedHost.length > 0
          ? forwardedHost.split(',')[0]?.trim()
          : request.headers.host;
      const sameHostMatch =
        typeof hostHeader === 'string' &&
        (originHeader === `https://${hostHeader}` || originHeader === `http://${hostHeader}`);
      const allowlistedOrigin =
        securityConfig.cors.origins.includes(originHeader) || env.NODE_ENV === 'development';
      if (!sameHostMatch && !allowlistedOrigin) {
        await reply.status(403).send({
          success: false,
          error: {
            code: 'CSRF_REJECTED',
            message: 'Untrusted Origin header on cookie-authenticated token refresh.',
          },
        });
        return;
      }
    }

    const bodyResult = RefreshTokenSchema.safeParse(request.body);
    const rawToken = cookieToken ?? (bodyResult.success ? bodyResult.data.refreshToken : null);

    if (!rawToken) {
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_REFRESH_TOKEN', message: 'No refresh token provided.' },
      });
      return;
    }

    const ctx = {
      ipAddress: request.ip,
      userAgent: request.headers['user-agent'] ?? null,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
    };

    try {
      const { result, newRefreshToken, userId } = await this.deps.refreshTokensUseCase.execute(
        rawToken,
        ctx,
      );

      await this.deps.sessionCache.setSessionValid(result.session.id, userId, env.JWT_REFRESH_TTL);

      void reply.setCookie(REFRESH_TOKEN_COOKIE, newRefreshToken, COOKIE_OPTIONS);
      await reply.status(200).send({ success: true, data: result });
    } catch (error) {
      if (error instanceof RefreshTokenFamilyCompromisedError) {
        if (error.userId) {
          await this.deps.sessionCache.invalidateAllUserSessions(error.userId);
        }
        void reply.clearCookie(REFRESH_TOKEN_COOKIE, { path: securityConfig.cookie.path });
      } else if (
        error instanceof EmailNotVerifiedError ||
        error instanceof InvalidRefreshTokenError
      ) {
        void reply.clearCookie(REFRESH_TOKEN_COOKIE, { path: securityConfig.cookie.path });
      }
      throw error;
    }
  }

  async requestPasswordReset(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = RequestPasswordResetSchema.parse(request.body);
    const ctx = {
      ipAddress: request.ip,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
    };
    await this.deps.requestPasswordResetUseCase.execute(dto.email, ctx);
    await reply.status(200).send({
      success: true,
      data: { message: 'If this email is registered, a password reset link has been sent.' },
    });
  }

  async resetPassword(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = ResetPasswordSchema.parse(request.body);
    const ctx = {
      ipAddress: request.ip,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
    };
    await this.deps.resetPasswordUseCase.execute(dto.token, dto.newPassword, ctx);
    await reply.status(200).send({
      success: true,
      data: { message: 'Password has been reset successfully. Please log in.' },
    });
  }

  async verifyEmail(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = VerifyEmailSchema.parse(request.body);
    const ctx = {
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      organizationId: dto.organizationId ?? null,
    };
    await this.deps.verifyEmailUseCase.execute(dto.token, ctx);
    await reply.status(200).send({
      success: true,
      data: { message: 'Email verified successfully.' },
    });
  }

  async revokeSession(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }
    const dto = RevokeSessionSchema.parse(request.body);
    await this.deps.revokeSessionUseCase.execute(dto.sessionId, {
      requestingUserId: request.user.id,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
    });
    await this.deps.sessionCache.invalidateSession(dto.sessionId, request.user.id);
    await reply.status(200).send({ success: true, data: null });
  }
}
