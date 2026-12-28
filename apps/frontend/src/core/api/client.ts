/**
 * Veyonix Frontend — Centralized Typed API Client
 *
 * Security model (Tier 0M.5 — F1):
 * - Short-lived access JWTs, user profile objects, and organization IDs are held
 *   STRICTLY in JavaScript module memory (never written to `localStorage` or
 *   `sessionStorage`), eliminating persistent token theft via browser storage.
 * - Session continuity across page reloads uses the backend's `HttpOnly; SameSite=Strict;
 *   Path=/api/v1/auth` refresh-token cookie via single-flight `POST /api/v1/auth/refresh`
 *   with `X-Requested-With: Veyonix` and `Content-Type: application/json` CSRF defenses.
 * - Only a non-secret boolean presence hint (`veyonix_session_active`) and non-secret
 *   cross-tab sync signal (`veyonix_auth_event`) touch `localStorage`.
 */

const metaEnv = (import.meta as ImportMeta & { env?: Record<string, string | undefined> }).env;
export const API_BASE_URL = (metaEnv?.VITE_API_URL ?? '').replace(/\/+$/, '');
export const APP_NAME = metaEnv?.VITE_APP_NAME || 'Veyonix';

export interface ApiErrorShape {
  code: string;
  message: string;
  status: number;
  details?: unknown;
}

export class ApiError extends Error {
  public readonly code: string;
  public readonly status: number;
  public readonly details?: unknown;

  constructor(shape: ApiErrorShape) {
    super(shape.message);
    this.name = 'ApiError';
    this.code = shape.code;
    this.status = shape.status;
    this.details = shape.details;
  }
}

/** Non-secret hint indicating an HttpOnly refresh cookie may exist for F5 session restore. */
export const SESSION_HINT_KEY = 'veyonix_session_active';
/** Non-secret cross-tab auth lifecycle event key (never carries tokens or PII). */
export const AUTH_SYNC_EVENT_KEY = 'veyonix_auth_event';

const LEGACY_SENSITIVE_STORAGE_KEYS = [
  'veyonix_access_token',
  'veyonix_user',
  'veyonix_org_id',
  'token',
  'authToken',
  'orgId',
  'user',
] as const;

let inMemoryAccessToken: string | null = null;
let inMemoryUser: unknown | null = null;
let inMemoryOrgId: string | null = null;

const authExpiredListeners = new Set<() => void>();

export function subscribeAuthExpired(listener: () => void): () => void {
  authExpiredListeners.add(listener);
  return () => {
    authExpiredListeners.delete(listener);
  };
}

function getStorage(): Storage | null {
  return typeof globalThis !== 'undefined' && 'localStorage' in globalThis
    ? globalThis.localStorage
    : null;
}

function purgeLegacySensitiveStorageKeys(storage: Storage | null): void {
  if (!storage) return;
  for (const key of LEGACY_SENSITIVE_STORAGE_KEYS) {
    try {
      storage.removeItem(key);
    } catch {
      // Ignore storage access errors in restricted browser contexts
    }
  }
}

function emitCrossTabAuthEvent(type: 'login' | 'logout'): void {
  const payload = JSON.stringify({ type, ts: Date.now() });
  const storage = getStorage();
  if (storage) {
    try {
      storage.setItem(AUTH_SYNC_EVENT_KEY, payload);
    } catch {
      // Ignore quota/privacy-mode errors
    }
  }
  if (typeof globalThis !== 'undefined' && 'BroadcastChannel' in globalThis) {
    try {
      const ch = new globalThis.BroadcastChannel('veyonix_auth');
      ch.postMessage({ type });
      ch.close();
    } catch {
      // Ignore BroadcastChannel unavailability
    }
  }
}

export function hasSessionHint(): boolean {
  try {
    return getStorage()?.getItem(SESSION_HINT_KEY) === '1';
  } catch {
    return false;
  }
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token || null;
  const storage = getStorage();
  purgeLegacySensitiveStorageKeys(storage);
  if (storage) {
    try {
      if (inMemoryAccessToken) {
        storage.setItem(SESSION_HINT_KEY, '1');
      } else {
        storage.removeItem(SESSION_HINT_KEY);
      }
    } catch {
      // Ignore storage restrictions
    }
  }
}

export function getStoredOrgId(): string | null {
  return inMemoryOrgId;
}

export function setStoredOrgId(orgId: string | null): void {
  inMemoryOrgId = orgId || null;
  purgeLegacySensitiveStorageKeys(getStorage());
}

export function clearAuthStorage(notifyExpired = false, broadcastLogout = false): void {
  inMemoryAccessToken = null;
  inMemoryUser = null;
  inMemoryOrgId = null;

  const storage = getStorage();
  purgeLegacySensitiveStorageKeys(storage);
  if (storage) {
    try {
      storage.removeItem(SESSION_HINT_KEY);
    } catch {
      // Ignore storage restrictions
    }
  }

  if (broadcastLogout) {
    emitCrossTabAuthEvent('logout');
  }

  if (notifyExpired) {
    for (const listener of authExpiredListeners) {
      try {
        listener();
      } catch {
        // Ignore subscriber errors during session teardown
      }
    }
  }
}

export function getStoredUser<T = Record<string, unknown>>(): T | null {
  return (inMemoryUser as T | null) ?? null;
}

export function setStoredUser(user: unknown | null): void {
  inMemoryUser = user ?? null;
  purgeLegacySensitiveStorageKeys(getStorage());
}

export function notifyCrossTabLogin(): void {
  emitCrossTabAuthEvent('login');
}

let refreshInFlight: Promise<string | null> | null = null;

async function attemptSilentRefresh(): Promise<string | null> {
  if (refreshInFlight) return refreshInFlight;

  refreshInFlight = (async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'Veyonix',
        },
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        // T0K-FE-010: Only wipe local credentials on definitive auth rejection (401/403).
        // Transient 5xx / 429 failures must NOT force-logout the operator.
        if (res.status === 401 || res.status === 403) {
          clearAuthStorage(true, true);
        }
        return null;
      }
      let json: { data?: { accessToken?: string } } | null = null;
      try {
        json = (await res.json()) as { data?: { accessToken?: string } };
      } catch {
        return null;
      }
      const newToken = json?.data?.accessToken ?? null;
      if (newToken) {
        setAccessToken(newToken);
      } else {
        clearAuthStorage(true, true);
      }
      return newToken;
    } catch {
      return null;
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

/**
 * Restores a short-lived in-memory access token after a page reload using the
 * backend's `HttpOnly; SameSite=Strict` refresh cookie (Tier 0M.5 — F1).
 */
export async function restoreSessionFromCookie(): Promise<string | null> {
  if (inMemoryAccessToken) return inMemoryAccessToken;
  return attemptSilentRefresh();
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  skipAuth?: boolean;
  skipRefresh?: boolean;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { body, skipAuth = false, skipRefresh = false, headers: customHeaders, ...rest } = options;

  const buildHeaders = (token: string | null): Record<string, string> => {
    const h: Record<string, string> = {};
    if (body !== undefined) {
      h['Content-Type'] = 'application/json';
    }
    if (!skipAuth && token) {
      h['Authorization'] = `Bearer ${token}`;
    }
    if (customHeaders) {
      Object.assign(h, customHeaders as Record<string, string>);
    }
    return h;
  };

  const execute = (token: string | null) =>
    fetch(`${API_BASE_URL}${path}`, {
      ...rest,
      credentials: 'include',
      headers: buildHeaders(token),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });

  let response = await execute(getAccessToken());

  if (response.status === 401 && !skipAuth && !skipRefresh) {
    const refreshedToken = await attemptSilentRefresh();
    if (refreshedToken) {
      response = await execute(refreshedToken);
    }
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = response.headers.get('content-type') ?? '';
  let payload: Record<string, unknown> | null = null;
  if (contentType.includes('application/json')) {
    try {
      payload = (await response.json()) as Record<string, unknown>;
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const errObj = payload?.error as
      string | { code?: string; message?: string; details?: unknown } | undefined;
    const message =
      (typeof errObj === 'object' ? errObj?.message : errObj) ||
      (typeof payload?.detail === 'string' ? payload.detail : undefined) ||
      (typeof payload?.message === 'string' ? payload.message : undefined) ||
      `Request failed with HTTP ${response.status}`;
    const code = (typeof errObj === 'object' ? errObj?.code : undefined) || 'HTTP_ERROR';
    throw new ApiError({
      code,
      message,
      status: response.status,
      details: typeof errObj === 'object' ? errObj?.details : payload?.errors,
    });
  }

  return (payload?.data !== undefined ? payload.data : payload) as T;
}

/**
 * Authenticated binary/blob download helper sharing single-flight 401 silent refresh
 * and typed `ApiError` error normalization (T0K-FE-013).
 */
export async function apiRequestBlob(path: string, options: RequestOptions = {}): Promise<Blob> {
  const {
    body: _unusedBody,
    skipAuth = false,
    skipRefresh = false,
    headers: customHeaders,
    ...rest
  } = options;
  void _unusedBody;

  const execute = (token: string | null) => {
    const h: Record<string, string> = {};
    if (!skipAuth && token) {
      h['Authorization'] = `Bearer ${token}`;
    }
    if (customHeaders) {
      Object.assign(h, customHeaders as Record<string, string>);
    }
    return fetch(`${API_BASE_URL}${path}`, {
      ...rest,
      credentials: 'include',
      headers: h,
    });
  };

  let response = await execute(getAccessToken());
  if (response.status === 401 && !skipAuth && !skipRefresh) {
    const refreshedToken = await attemptSilentRefresh();
    if (refreshedToken) {
      response = await execute(refreshedToken);
    }
  }

  if (!response.ok) {
    let message = `Download failed with HTTP ${response.status}`;
    let code = 'HTTP_ERROR';
    const contentType = response.headers.get('content-type') ?? '';
    if (contentType.includes('application/json')) {
      try {
        const payload = (await response.json()) as {
          error?: { code?: string; message?: string };
          message?: string;
        };
        message = payload?.error?.message || payload?.message || message;
        code = payload?.error?.code || code;
      } catch {
        // Ignore malformed JSON on binary endpoint failure
      }
    }
    throw new ApiError({ code, message, status: response.status });
  }

  return response.blob();
}
