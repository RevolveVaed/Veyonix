/**
 * Veyonix Backend — Native Ed25519 Device Identity Cryptography
 *
 * Uses Node.js built-in OpenSSL Ed25519 (`node:crypto`) — zero external native
 * crypto dependencies required.
 */
import * as crypto from 'node:crypto';
import { AppError } from '@shared/errors/AppError';

// RFC 8410 ASN.1 DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export interface ParsedEd25519PublicKey {
  keyObject: crypto.KeyObject;
  rawBytes: Buffer;
  canonicalHex: string;
  fingerprintSha256: string;
}

/**
 * Parses and validates an Ed25519 public key supplied as:
 * - 64-character hex string (raw 32-byte key)
 * - Base64 string encoding a raw 32-byte key
 * - PEM-encoded SPKI Ed25519 public key
 */
export function parseEd25519PublicKey(input: string): ParsedEd25519PublicKey {
  const trimmed = input.trim();
  let keyObject: crypto.KeyObject;
  let rawBytes: Buffer;

  try {
    if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      keyObject = crypto.createPublicKey(trimmed);
      if (keyObject.asymmetricKeyType !== 'ed25519') {
        throw new Error('Key is not Ed25519');
      }
      const spki = keyObject.export({ type: 'spki', format: 'der' }) as Buffer;
      if (spki.length !== ED25519_SPKI_PREFIX.length + 32) {
        throw new Error('Unexpected Ed25519 SPKI length');
      }
      rawBytes = spki.subarray(ED25519_SPKI_PREFIX.length);
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      rawBytes = Buffer.from(trimmed, 'hex');
      const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
      keyObject = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    } else {
      const decoded = Buffer.from(trimmed, 'base64');
      if (decoded.length !== 32) {
        throw new Error('Expected 32-byte Ed25519 public key');
      }
      rawBytes = decoded;
      const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
      keyObject = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    }
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      message:
        'Invalid ed25519PublicKey. Provide a 32-byte Ed25519 public key (hex, base64, or PEM SPKI).',
      statusCode: 422,
    });
  }

  const canonicalHex = rawBytes.toString('hex');
  const fingerprintSha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');

  return { keyObject, rawBytes, canonicalHex, fingerprintSha256 };
}

export function buildCanonicalAuthChallengeMessage(
  deviceId: string,
  challengeId: string,
  nonce: string,
): string {
  return `veyonix-auth-v1:${deviceId}:${challengeId}:${nonce}`;
}

export function parseEd25519Signature(signature: string): Buffer | null {
  const trimmed = signature.trim();
  if (/^[0-9a-fA-F]{128}$/.test(trimmed)) {
    return Buffer.from(trimmed, 'hex');
  }
  const decoded = Buffer.from(trimmed, 'base64');
  return decoded.length === 64 ? decoded : null;
}

export function verifyEd25519ChallengeSignature(params: {
  publicKey: string;
  deviceId: string;
  challengeId: string;
  nonce: string;
  signature: string;
}): boolean {
  const sigBuf = parseEd25519Signature(params.signature);
  if (!sigBuf) return false;

  try {
    const { keyObject } = parseEd25519PublicKey(params.publicKey);
    const message = Buffer.from(
      buildCanonicalAuthChallengeMessage(params.deviceId, params.challengeId, params.nonce),
      'utf8',
    );
    return crypto.verify(null, message, keyObject, sigBuf);
  } catch {
    return false;
  }
}
