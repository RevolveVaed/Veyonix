import * as crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';

export interface TestEd25519Identity {
  publicKeyHex: string;
  privateKey: crypto.KeyObject;
}

export function generateTestEd25519Identity(): TestEd25519Identity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const rawPubKey = spkiDer.subarray(spkiDer.length - 32);
  return {
    publicKeyHex: rawPubKey.toString('hex'),
    privateKey,
  };
}

export function signChallenge(
  privateKey: crypto.KeyObject,
  deviceId: string,
  challengeId: string,
  nonce: string,
): string {
  const msg = Buffer.from(`veyonix-auth-v1:${deviceId}:${challengeId}:${nonce}`, 'utf8');
  return crypto.sign(null, msg, privateKey).toString('base64');
}

export async function authenticateAgentWithEd25519(
  app: FastifyInstance,
  deviceId: string,
  privateKey: crypto.KeyObject,
  remoteAddress: string,
): Promise<{ statusCode: number; accessToken?: string }> {
  const challengeRes = await app.inject({
    method: 'POST',
    url: '/api/v1/agent/auth/challenge',
    remoteAddress,
    payload: { deviceId },
  });
  if (challengeRes.statusCode !== 200) {
    return { statusCode: challengeRes.statusCode };
  }
  const { challengeId, nonce } = challengeRes.json().data as {
    challengeId: string;
    nonce: string;
  };
  const signature = signChallenge(privateKey, deviceId, challengeId, nonce);
  const verifyRes = await app.inject({
    method: 'POST',
    url: '/api/v1/agent/auth/verify',
    remoteAddress,
    payload: { deviceId, challengeId, signature },
  });
  if (verifyRes.statusCode !== 200) {
    return { statusCode: verifyRes.statusCode };
  }
  return {
    statusCode: 200,
    accessToken: verifyRes.json().data.accessToken as string,
  };
}
