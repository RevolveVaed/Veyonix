/**
 * Veyonix Telemetry & Privacy Data Sanitizer (Tier 0F / Hardened in Tier 0G — T0G-SEC-006)
 *
 * Minimizes sensitive data structurally BEFORE persistence to PostgreSQL, Redis,
 * BullMQ, logs, analytics queries, or export files:
 * - Parses URLs structurally with WHATWG `URL` (not regex-only)
 * - Strips URL query strings (`?...`), fragments (`#...`), percent-encoded query/fragment
 *   delimiters (`%3F`, `%23`, double-encoded `%253F`), and embedded credentials (`user:pass@`)
 * - Blocks unsafe/PII schemes (`javascript:`, `data:`, `vbscript:`, `blob:`, `file:`, `mailto:`)
 * - Drops prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * - Recursively strips/redacts case-insensitive sensitive JSON keys, auth headers, JWTs,
 *   URLs nested inside payload values, and oversized strings
 */

const SENSITIVE_KEY_PATTERNS = [
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'authorization',
  'x-auth',
  'cookie',
  'set-cookie',
  'apikey',
  'api_key',
  'x-api-key',
  'access_key',
  'accesskey',
  'credential',
  'session',
  'sessionid',
  'session_id',
  'jwt',
  'bearer',
  'otp',
  'passcode',
  'private_key',
  'privatekey',
  'ssn',
  'aadhaar',
  'pan_number',
  'credit_card',
  'card_number',
  'cvv',
];

const EXACT_SENSITIVE_KEYS = new Set(['pan', 'auth', 'key']);
const PROTOTYPE_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const URL_FIELD_KEYS = new Set([
  'url',
  'href',
  'referrer',
  'referer',
  'location',
  'targeturl',
  'target_url',
  'redirecturi',
  'redirect_uri',
  'callbackurl',
  'callback_url',
]);

const UNSAFE_OR_PII_SCHEMES = [
  'javascript:',
  'data:',
  'vbscript:',
  'blob:',
  'file:',
  'mailto:',
  'tel:',
];

const MAX_TARGET_LENGTH = 512;
const MAX_STRING_VALUE_LENGTH = 1024;
const MAX_JSON_DEPTH = 6;
const MAX_OBJECT_KEYS = 64;

// Separate non-global regex for `.test()` so `lastIndex` state can NEVER cause alternate-match bypasses!
const JWT_LIKE_TEST_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/;
const JWT_LIKE_REPLACE_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const BEARER_LIKE_REPLACE_REGEX = /\b(Bearer|Basic|ApiKey|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const EMBEDDED_URL_REGEX = /^(https?|ftp|wss?):\/\/|^\/\/[a-z0-9.-]+\.[a-z]{2,}/i;
const INLINE_URL_REPLACE_REGEX =
  /\b(?:https?|ftp|wss?|postgres(?:ql)?|rediss?|mongodb(?:\+srv)?|mysql|amqps?):\/\/[^\s"'<>]+/gi;
const CONNECTION_URI_SCHEME_REGEX =
  /^(postgres(?:ql)?|rediss?|mongodb(?:\+srv)?|mysql|amqps?):\/\//i;
const PEM_BLOCK_REPLACE_REGEX =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const KNOWN_API_KEY_REPLACE_REGEX =
  /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{30,})\b/g;
const INLINE_KV_SECRET_REPLACE_REGEX =
  /\b(password|passwd|pwd|secret|token|api_?key|access_?key|authorization|cookie|session_?id)\s*[:=]\s*([^\s,;'"&]{4,})/gi;

function isSensitiveKey(key: string): boolean {
  const normalized = key
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '');
  if (EXACT_SENSITIVE_KEYS.has(normalized)) return true;
  return SENSITIVE_KEY_PATTERNS.some((pattern) => normalized.includes(pattern));
}

function isUrlFieldKey(key: string): boolean {
  const normalized = key
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, '');
  return URL_FIELD_KEYS.has(normalized);
}

function stripInvalidUnicode(value: string): string {
  // Strip unpaired UTF-16 surrogates & ASCII control characters (prevents java\tscript: / mailto\n: smuggling)
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\uD800-\uDFFF]|[\x00-\x1F\x7F]/g, '');
}

export function scrubInlineSecrets(value: string): string {
  const cleaned = stripInvalidUnicode(value);
  const scrubbed = cleaned
    .replace(PEM_BLOCK_REPLACE_REGEX, '[REDACTED_PRIVATE_KEY]')
    .replace(INLINE_URL_REPLACE_REGEX, (matched) => {
      if (CONNECTION_URI_SCHEME_REGEX.test(matched)) {
        return '[REDACTED_CONNECTION_URI]';
      }
      return sanitizeTelemetryUrl(matched).sanitizedUrl;
    })
    .replace(JWT_LIKE_REPLACE_REGEX, '[REDACTED_JWT]')
    .replace(KNOWN_API_KEY_REPLACE_REGEX, '[REDACTED_API_KEY]')
    .replace(BEARER_LIKE_REPLACE_REGEX, '$1 [REDACTED]')
    .replace(INLINE_KV_SECRET_REPLACE_REGEX, '$1=[REDACTED]');
  return scrubbed.length > MAX_STRING_VALUE_LENGTH
    ? `${scrubbed.slice(0, MAX_STRING_VALUE_LENGTH)}…`
    : scrubbed;
}

function decodeBounded(segment: string): string {
  let current = segment;
  for (let i = 0; i < 5; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

/**
 * Structurally normalizes a URL or domain target:
 * - Strips userinfo (`user:pass@`), query strings (`?...`), fragments (`#...`),
 *   and percent-encoded / double-encoded `?`/`#` smuggling in path segments
 * - Lowercases scheme and host
 * - Preserves normalized origin + safe path (or clean hostname when no scheme is provided)
 * - Redacts `javascript:`, `data:`, `vbscript:`, `blob:`, `file:`, `mailto:`, `tel:` URIs
 */
export function sanitizeTelemetryUrl(raw: string): {
  sanitizedUrl: string;
  domain: string;
  strippedQueryOrFragment: boolean;
} {
  if (typeof raw !== 'string') {
    return { sanitizedUrl: '', domain: '', strippedQueryOrFragment: false };
  }
  const trimmed = stripInvalidUnicode(raw).trim();
  if (!trimmed) {
    return { sanitizedUrl: '', domain: '', strippedQueryOrFragment: false };
  }

  const lower = trimmed.toLowerCase();
  if (
    UNSAFE_OR_PII_SCHEMES.some((scheme) => lower.startsWith(scheme)) ||
    CONNECTION_URI_SCHEME_REGEX.test(trimmed)
  ) {
    return {
      sanitizedUrl: CONNECTION_URI_SCHEME_REGEX.test(trimmed)
        ? '[REDACTED_CONNECTION_URI]'
        : '[REDACTED_UNSAFE_URI]',
      domain: 'unsafe-uri',
      strippedQueryOrFragment: true,
    };
  }

  const isProtocolRelative = trimmed.startsWith('//');
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  const parseCandidate = isProtocolRelative
    ? `https:${trimmed}`
    : hasScheme
      ? trimmed
      : `https://${trimmed}`;

  try {
    const parsed = new URL(parseCandidate);
    const hadSensitiveParts =
      Boolean(parsed.search) ||
      Boolean(parsed.hash) ||
      Boolean(parsed.username) ||
      Boolean(parsed.password);

    parsed.username = '';
    parsed.password = '';
    parsed.search = '';
    parsed.hash = '';

    const normalizedHost = parsed.hostname.toLowerCase();
    let strippedInPath = false;

    const rawSegments = parsed.pathname.split('/');
    const safeSegments: string[] = [];
    for (const seg of rawSegments) {
      if (!seg) {
        safeSegments.push('');
        continue;
      }
      const decoded = decodeBounded(seg);
      // Detect encoded query/fragment or semicolon matrix param smuggling inside path (`%3Ftoken=`, `;jsessionid=`)
      const queryIdx = decoded.search(/[?#;]/);
      if (queryIdx !== -1) {
        strippedInPath = true;
        const prefix = decoded.slice(0, queryIdx);
        if (prefix) {
          safeSegments.push(
            JWT_LIKE_TEST_REGEX.test(prefix) ||
              /^[0-9a-f]{24,}$/i.test(prefix) ||
              /^[A-Za-z0-9_-]{32,}$/.test(prefix)
              ? '[REDACTED_TOKEN]'
              : encodeURIComponent(prefix),
          );
        }
        // Truncate remaining query/fragment or strip matrix params cleanly
        if (decoded[queryIdx] === ';' && queryIdx > 0) {
          continue;
        }
        break;
      }

      if (
        JWT_LIKE_TEST_REGEX.test(decoded) ||
        /^[0-9a-f]{24,}$/i.test(decoded) ||
        (/^[A-Za-z0-9_-]{32,}$/.test(decoded) &&
          /[0-9]/.test(decoded) &&
          /[A-Za-z]/.test(decoded)) ||
        /^(token|otp|secret|code|password|api_key|jsessionid)=/i.test(decoded)
      ) {
        strippedInPath = true;
        safeSegments.push('[REDACTED_TOKEN]');
      } else {
        safeSegments.push(seg);
      }
    }

    const safePath = safeSegments.join('/');
    const origin =
      hasScheme || isProtocolRelative
        ? `${parsed.protocol}//${parsed.host.toLowerCase()}`
        : normalizedHost;
    const combined = safePath && safePath !== '/' ? `${origin}${safePath}` : origin;
    const sanitizedUrl =
      combined.length > MAX_TARGET_LENGTH ? combined.slice(0, MAX_TARGET_LENGTH) : combined;

    return {
      sanitizedUrl,
      domain: normalizedHost,
      strippedQueryOrFragment: hadSensitiveParts || strippedInPath || safePath !== parsed.pathname,
    };
  } catch {
    // Fallback for non-URL targets (e.g. executable name `Discord.exe` or malformed strings):
    // strip raw or percent-encoded `?`/`#`/`;` defensively and scrub inline secrets.
    const decoded = decodeBounded(trimmed);
    const withoutQuery = decoded.split(/[?#;]/, 1)[0] ?? '';
    const cleaned = scrubInlineSecrets(withoutQuery).slice(0, MAX_TARGET_LENGTH);
    return {
      sanitizedUrl: cleaned,
      domain: cleaned.toLowerCase().slice(0, 255),
      strippedQueryOrFragment: withoutQuery.length < decoded.length,
    };
  }
}

/**
 * Recursively sanitizes structured telemetry JSON payloads and HTTP headers before storage.
 */
export function sanitizeTelemetryPayload(
  input: unknown,
  depth = 0,
): Record<string, unknown> | null {
  if (input === null || input === undefined || typeof input !== 'object' || Array.isArray(input)) {
    return null;
  }
  return sanitizeObjectInternal(input as Record<string, unknown>, depth);
}

function sanitizeValueInternal(val: unknown, depth: number): unknown {
  if (val === null || val === undefined) return null;
  if (typeof val === 'boolean' || typeof val === 'number') {
    return Number.isFinite(val as number) || typeof val === 'boolean' ? val : null;
  }
  if (typeof val === 'string') {
    const trimmed = stripInvalidUnicode(val).trim();
    const lower = trimmed.toLowerCase();
    if (
      EMBEDDED_URL_REGEX.test(trimmed) ||
      CONNECTION_URI_SCHEME_REGEX.test(trimmed) ||
      UNSAFE_OR_PII_SCHEMES.some((scheme) => lower.startsWith(scheme))
    ) {
      return sanitizeTelemetryUrl(trimmed).sanitizedUrl;
    }
    return scrubInlineSecrets(trimmed);
  }
  if (depth >= MAX_JSON_DEPTH) {
    return '[TRUNCATED_DEPTH]';
  }
  if (Array.isArray(val)) {
    return val.slice(0, 50).map((item) => sanitizeValueInternal(item, depth + 1));
  }
  if (typeof val === 'object') {
    return sanitizeObjectInternal(val as Record<string, unknown>, depth + 1);
  }
  return null;
}

function sanitizeObjectInternal(
  obj: Record<string, unknown>,
  depth: number,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  // T0K-BE-012: Detect structured header/key-value pair objects (`{ name: "Authorization", value: "Bearer ..." }`)
  const rawNameKey =
    typeof obj['name'] === 'string'
      ? obj['name']
      : typeof obj['key'] === 'string'
        ? obj['key']
        : typeof obj['header'] === 'string'
          ? obj['header']
          : null;
  const redactValueField = rawNameKey !== null && isSensitiveKey(rawNameKey);

  const entries = Object.entries(obj).slice(0, MAX_OBJECT_KEYS);
  for (const [key, val] of entries) {
    // Drop prototype-pollution keys unconditionally (T0G-SEC-006)
    if (PROTOTYPE_POLLUTION_KEYS.has(key)) {
      continue;
    }
    if (isSensitiveKey(key) || (redactValueField && key.toLowerCase() === 'value')) {
      out[key] = '[REDACTED]';
      continue;
    }
    if (isUrlFieldKey(key) && typeof val === 'string') {
      out[key] = sanitizeTelemetryUrl(val).sanitizedUrl;
      continue;
    }
    out[key] = sanitizeValueInternal(val, depth);
  }
  return out;
}
