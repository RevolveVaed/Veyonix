import * as crypto from 'node:crypto';
import { env } from '@config/index';

const VERIFICATION_HKDF_SALT = 'veyonix-email-verification-v1';
const VERIFICATION_HKDF_INFO = 'token-derivation';
const PASSWORD_RESET_HKDF_SALT = 'veyonix-password-reset-v1';
const PASSWORD_RESET_HKDF_INFO = 'password-reset-token-derivation';

export interface VerificationTokenDerivationInput {
  verificationId: string;
  userId: string;
  organizationId: string | null;
  nonce: string;
  masterSecret?: string;
}

export interface PasswordResetTokenDerivationInput {
  passwordResetId: string;
  userId: string;
  nonce: string;
  masterSecret?: string;
}

/**
 * Generates a cryptographically random 128-bit nonce persisted in PostgreSQL.
 * The nonce itself is NOT a valid verification token — the bearer token requires
 * HKDF + HMAC-SHA256 derivation with the server master secret.
 */
export function generateVerificationNonce(): string {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Deterministically derives a 256-bit opaque email-verification bearer token from
 * `(verificationId, userId, organizationId, nonce)` using HKDF-SHA256 + HMAC-SHA256.
 *
 * Security invariants (DEF-018):
 * - Plaintext verification tokens are NEVER stored in Redis BullMQ job payloads.
 * - Plaintext verification tokens are NEVER stored in PostgreSQL (only SHA-256 `tokenHash` + `tokenNonce`).
 * - BullMQ retries re-derive the exact same single valid token and verify `SHA256(token) === tokenHash`
 *   so retries never mint multiple competing valid verification tokens.
 */
export function deriveVerificationToken(input: VerificationTokenDerivationInput): string {
  const secret = input.masterSecret ?? env.JWT_ACCESS_SECRET;
  const derivedKey = Buffer.from(
    crypto.hkdfSync('sha256', secret, VERIFICATION_HKDF_SALT, VERIFICATION_HKDF_INFO, 32),
  );
  const message = `${input.verificationId}:${input.userId}:${input.organizationId ?? ''}:${input.nonce}`;
  return crypto.createHmac('sha256', derivedKey).update(message, 'utf8').digest('hex');
}

/**
 * Deterministically derives a 256-bit opaque password-reset token from
 * `(passwordResetId, userId, nonce)` using HKDF-SHA256 + HMAC-SHA256 (T0K-REDIS-003).
 * Ensures ZERO plaintext password-reset tokens or recipient email PII ever enter Redis.
 */
export function derivePasswordResetToken(input: PasswordResetTokenDerivationInput): string {
  const secret = input.masterSecret ?? env.JWT_ACCESS_SECRET;
  const derivedKey = Buffer.from(
    crypto.hkdfSync('sha256', secret, PASSWORD_RESET_HKDF_SALT, PASSWORD_RESET_HKDF_INFO, 32),
  );
  const message = `${input.passwordResetId}:${input.userId}:${input.nonce}`;
  return crypto.createHmac('sha256', derivedKey).update(message, 'utf8').digest('hex');
}

/**
 * Computes the SHA-256 hex digest persisted in `email_verifications.tokenHash`.
 */
export function hashVerificationToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Constant-time comparison between a candidate token digest and stored SHA-256 hash.
 */
export function verificationTokenMatchesHash(rawToken: string, storedHash: string): boolean {
  const candidate = Buffer.from(hashVerificationToken(rawToken), 'hex');
  const stored = Buffer.from(storedHash, 'hex');
  if (candidate.length !== stored.length) return false;
  return crypto.timingSafeEqual(candidate, stored);
}
