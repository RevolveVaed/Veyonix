import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import type {
  ITokenService,
  AccessTokenPayload,
  AgentTokenPayload,
} from '../../domain/services/ITokenService';

export interface JwtTokenServiceConfig {
  accessSecret: string;
  accessTtlSeconds: number;
  refreshSecret: string;
  agentSecret?: string;
  agentTtlSeconds?: number;
}

/**
 * JWT-based token service.
 *
 * Access tokens: Short-lived signed user JWTs (15 minutes, signed with JWT_ACCESS_SECRET).
 * Agent tokens: Short-lived signed device JWTs (signed with separate JWT_AGENT_SECRET).
 * Refresh tokens: Long-lived cryptographically random opaque strings hashed with SHA-256.
 */
export class JwtTokenService implements ITokenService {
  constructor(private readonly config: JwtTokenServiceConfig) {}

  generateAccessToken(payload: Omit<AccessTokenPayload, 'iat' | 'exp'>): string {
    return jwt.sign(payload, this.config.accessSecret, {
      expiresIn: this.config.accessTtlSeconds,
      algorithm: 'HS256',
    });
  }

  generateRefreshToken(): string {
    // A cryptographically random 64-byte opaque token (128-char hex string)
    return crypto.randomBytes(64).toString('hex');
  }

  verifyAccessToken(token: string): AccessTokenPayload {
    const payload = jwt.verify(token, this.config.accessSecret, {
      algorithms: ['HS256'],
    }) as AccessTokenPayload;
    return payload;
  }

  generateAgentToken(payload: Omit<AgentTokenPayload, 'iat' | 'exp'>): string {
    if (!this.config.agentSecret) {
      throw new Error('JWT agent secret is not configured.');
    }
    return jwt.sign(payload, this.config.agentSecret, {
      expiresIn: this.config.agentTtlSeconds ?? 3600,
      algorithm: 'HS256',
    });
  }

  verifyAgentToken(token: string): AgentTokenPayload {
    if (!this.config.agentSecret) {
      throw new Error('JWT agent secret is not configured.');
    }
    const payload = jwt.verify(token, this.config.agentSecret, {
      algorithms: ['HS256'],
    }) as AgentTokenPayload;
    return payload;
  }

  hashToken(token: string): string {
    return crypto.createHash('sha256').update(token).digest('hex');
  }
}
