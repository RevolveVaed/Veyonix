/**
 * Veyonix Backend — Secret Redaction & Sanitization Primitives (VEYONIX-T0M.30)
 *
 * Zero-dependency pure utility module shared by Pino logger configuration,
 * signing provider error constructors, and the global Fastify error handler.
 */

/**
 * Exact normalized (lowercase alphanumeric) field names that MUST be redacted
 * regardless of nesting depth or casing (camelCase, snake_case, SCREAMING_SNAKE_CASE).
 *
 * Intentionally excludes safe public metadata keys (`keyId`, `keyFingerprint`,
 * `publicKeyHex`, `issuerKeyId`, `revokedKeyIds`, `providerKind`, `keyVersion`).
 */
const SENSITIVE_EXACT_KEYS = new Set<string>([
  'password',
  'passwd',
  'newpassword',
  'currentpassword',
  'passwordhash',
  'passphrase',
  'pin',
  'hsmpin',
  'pkcs11pin',
  'userpin',
  'sopin',
  'tokenpin',
  'pinvalue',
  'pinsource',
  'hsmpassword',
  'pkcs11password',
  'token',
  'authtoken',
  'refreshtoken',
  'accesstoken',
  'enrollmenttoken',
  'invitationtoken',
  'verificationtoken',
  'verificationurl',
  'rawtoken',
  'secret',
  'clientsecret',
  'apisecret',
  'secretaccesskey',
  'devicesecret',
  'devicesecrethash',
  'transportsecret',
  'providersecret',
  'credentials',
  'providercredentials',
  'transportcredentials',
  'hsmcredentials',
  'authorization',
  'cookie',
  'xmetricstoken',
  'xapikey',
  'xdevicesignature',
  'connectionstring',
  'databaseurl',
  'databaseruntimeurl',
  'databasemaintenanceurl',
  'redisurl',
  'redispassword',
  'smtppass',
  'artifactpath',
  'privatekey',
  'privatekeyhex',
  'privatekeypem',
  'privatekeyfile',
  'privatekeyder',
  'ed25519privatekey',
  'signingkey',
  'signingkeymaterial',
  'seed',
  'keyseed',
  'privateseed',
  'rawseed',
  'pkcs8',
  'pkcs8der',
  'pkcs8pem',
  'pem',
  'pemblock',
  'keymaterial',
  'rawkey',
  'rawkeymaterial',
  'exportedkey',
  'importedkey',
  'keyimportpayload',
  'keyexportpayload',
  'wrappedkey',
  'unwrappedkey',
  'policysigningprivatekeyhex',
  'policysigningprivatekeypem',
  'policysigningprivatekeyfile',
  'trustanchorprivatekeyhex',
  'trustanchorprivatekeypem',
  'trustanchorprivatekeyfile',
]);

const SENSITIVE_KEY_PATTERNS = [
  /privatekey/,
  /secretkey/,
  /clientsecret/,
  /transportsecret/,
  /providercredentials?/,
  /hsmcredentials?/,
  /keymaterial/,
  /keyimport/,
  /keyexport/,
  /exportedkey/,
  /importedkey/,
  /wrappedkey/,
  /pkcs8/,
  /(?:^|hsm|pkcs11|user|so|token)pin(?:value|source)?$/,
  /passphrase/,
  /password/,
];

export function isSensitiveFieldKey(key: string): boolean {
  const normalized = key.replace(/[^A-Za-z0-9]/g, '').toLowerCase();
  if (!normalized) return false;
  // Never redact explicit public key metadata fields
  if (
    normalized === 'publickey' ||
    normalized === 'publickeyhex' ||
    normalized === 'keyid' ||
    normalized === 'keyfingerprint' ||
    normalized === 'issuerkeyid' ||
    normalized === 'revokedkeyids' ||
    normalized === 'keyversion' ||
    normalized === 'providerkind'
  ) {
    return false;
  }
  if (SENSITIVE_EXACT_KEYS.has(normalized)) {
    return true;
  }
  return SENSITIVE_KEY_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function scrubSecretString(value: string | undefined): string | undefined {
  if (!value) return value;
  return value
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi,
      '[REDACTED_PEM_PRIVATE_KEY]',
    )
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*(?:[\r\n]+[\s\S]*)?/gi,
      '[REDACTED_PEM_PRIVATE_KEY]',
    )
    .replace(
      /\b(postgres(?:ql)?|rediss?|mongodb(?:\+srv)?|mysql|amqps?):\/\/[^\s"'<>]+/gi,
      '[REDACTED_URI]',
    )
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\b(pin-value|pin-source)\s*=\s*[^;\s&'"\]]+/gi, '$1=[REDACTED]')
    .replace(
      /\b(token|password|passwd|passphrase|secret|apikey|api_key|hsm_pin|hsmpin|pkcs11_pin|pkcs11pin|user_pin|userpin|so_pin|sopin|pin|private_key(?:_hex|_pem|_file)?|privatekey(?:hex|pem|file)?|signing_key|signingkey|key_seed|key_material|client_secret|transport_secret|credentials)\s*([=:])\s*(?:"[^"]*"|'[^']*'|[^\s&'",;}\]]+)/gi,
      '$1$2[REDACTED]',
    );
}

export const scrubLogString = scrubSecretString;

export function redactSensitiveValue(
  value: unknown,
  maxDepth = 10,
  seen = new WeakSet<object>(),
): unknown {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return scrubSecretString(value);
  if (typeof value !== 'object') return value;
  if (value instanceof Date) return value.toISOString();
  if (Buffer.isBuffer(value)) return '[REDACTED_BUFFER]';
  if (maxDepth <= 0) return '[REDACTED_DEPTH_LIMIT]';

  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  try {
    if (value instanceof Error) {
      const sanitizedError: Record<string, unknown> = {
        type: value.constructor?.name ?? 'Error',
        message: scrubSecretString(value.message) ?? '',
        ...(value.stack ? { stack: scrubSecretString(value.stack) } : {}),
      };
      const errWithCause = value as Error & { cause?: unknown; code?: unknown };
      if (errWithCause.code !== undefined) {
        sanitizedError['code'] =
          typeof errWithCause.code === 'string'
            ? scrubSecretString(errWithCause.code)
            : errWithCause.code;
      }
      if (errWithCause.cause !== undefined) {
        sanitizedError['cause'] = redactSensitiveValue(errWithCause.cause, maxDepth - 1, seen);
      }
      for (const key of Object.keys(value)) {
        if (key === 'message' || key === 'stack' || key === 'name' || key === 'cause') continue;
        const propVal = (value as unknown as Record<string, unknown>)[key];
        sanitizedError[key] = isSensitiveFieldKey(key)
          ? '[REDACTED]'
          : redactSensitiveValue(propVal, maxDepth - 1, seen);
      }
      return sanitizedError;
    }

    if (Array.isArray(value)) {
      return value.map((item) => redactSensitiveValue(item, maxDepth - 1, seen));
    }

    const output: Record<string, unknown> = {};
    for (const [key, propVal] of Object.entries(value as Record<string, unknown>)) {
      if (isSensitiveFieldKey(key)) {
        output[key] = '[REDACTED]';
      } else {
        output[key] = redactSensitiveValue(propVal, maxDepth - 1, seen);
      }
    }
    return output;
  } finally {
    seen.delete(value);
  }
}
