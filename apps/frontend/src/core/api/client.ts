/**
 * Veyonix Frontend — Centralized Typed API Client
 *
 * Uses `import.meta.env.VITE_API_URL` (defaults to same-origin `""`, routed
 * through the reverse proxy in production or Vite dev proxy in development).
 * Supports HttpOnly refresh-token cookies with single-flight silent 401 refresh.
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

const TOKEN_STORAGE_KEY = 'veyonix_access_token';
const USER_STORAGE_KEY = 'veyonix_user';
const ORG_STORAGE_KEY = 'veyonix_org_id';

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

export function getAccessToken(): string | null {
  return getStorage()?.getItem(TOKEN_STORAGE_KEY) ?? null;
}

export function setAccessToken(token: string | null): void {
  const storage = getStorage();
  if (!storage) return;
  if (token) {
    storage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    storage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export function getStoredOrgId(): string | null {
  return getStorage()?.getItem(ORG_STORAGE_KEY) ?? null;
}

export function setStoredOrgId(orgId: string | null): void {
  const storage = getStorage();
  if (!storage) return;
  if (orgId) {
    storage.setItem(ORG_STORAGE_KEY, orgId);
  } else {
    storage.removeItem(ORG_STORAGE_KEY);
  }
}

export function clearAuthStorage(notifyExpired = false): void {
  const storage = getStorage();
  if (storage) {
    storage.removeItem(TOKEN_STORAGE_KEY);
    storage.removeItem(USER_STORAGE_KEY);
    storage.removeItem(ORG_STORAGE_KEY);
    // Clean up any legacy keys from older builds
    storage.removeItem('token');
    storage.removeItem('authToken');
    storage.removeItem('orgId');
    storage.removeItem('user');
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
  const raw = getStorage()?.getItem(USER_STORAGE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export function setStoredUser(user: unknown | null): void {
  const storage = getStorage();
  if (!storage) return;
  if (user) {
    storage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
  } else {
    storage.removeItem(USER_STORAGE_KEY);
  }
}

let refreshInFlight: Promise<string | null> | null = null;

async function attemptSilentRefresh(): Promise<string | null> {
  if (refreshInFlight) return refreshInFlight;

  refreshInFlight = (async () => {
    try {
      const res = await fetch(`${API_BASE_URL}/api/v1/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        clearAuthStorage(true);
        return null;
      }
      const json = (await res.json()) as { data?: { accessToken?: string } };
      const newToken = json.data?.accessToken ?? null;
      if (newToken) {
        setAccessToken(newToken);
      } else {
        clearAuthStorage(true);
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
  const payload = contentType.includes('application/json') ? await response.json() : null;

  if (!response.ok) {
    const errObj = payload?.error;
    const message =
      (typeof errObj === 'object' ? errObj?.message : errObj) ||
      payload?.detail ||
      payload?.message ||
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
