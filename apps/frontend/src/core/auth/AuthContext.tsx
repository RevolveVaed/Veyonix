import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { Navigate } from 'react-router-dom';
import {
  AUTH_SYNC_EVENT_KEY,
  SESSION_HINT_KEY,
  apiRequest,
  clearAuthStorage,
  getAccessToken,
  getStoredOrgId,
  getStoredUser,
  hasSessionHint,
  notifyCrossTabLogin,
  restoreSessionFromCookie,
  setAccessToken,
  setStoredOrgId,
  setStoredUser,
  subscribeAuthExpired,
} from '../api/client';

export interface UserScopeSummary {
  isSuperAdmin: boolean;
  organizationId: string;
  membershipActive: boolean;
  orgPermissions: string[];
  deniedOrgPermissions: string[];
  scopedGrants: Array<{
    id: string;
    roleId: string;
    roleName: string;
    scopeType: 'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE';
    scopeId: string;
    effect: 'ALLOW' | 'DENY';
    permissions: string[];
    revokedAt: string | null;
  }>;
  effectiveScopeLevel: 'PLATFORM' | 'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE' | 'NONE';
}

export interface AssignedDeviceSummary {
  id: string;
  hostname: string;
  os: string;
  status: string;
  agentVersion: string;
  lastSeenAt: string;
}

export interface AuthUser {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  isEmailVerified?: boolean;
  lastLoginAt?: string | null;
  organizationId?: string;
  role?: string;
  permissions?: string[];
  scopeSummary?: UserScopeSummary | null;
  assignedDevices?: AssignedDeviceSummary[];
}

export interface LoginResult {
  accessToken: string;
  user: AuthUser;
}

export interface RegisterPayload {
  email: string;
  password: string;
  firstName: string;
  lastName: string;
  organizationName?: string;
  productEdition?: 'EDUCATION' | 'ENTERPRISE';
  invitationToken?: string;
}

export interface RegisterResult {
  requiresEmailVerification?: boolean;
  user?: AuthUser;
}

export interface PermissionCheckOptions {
  /** Require an organization-wide (non-site/group-only) grant (T0K-FE-008). */
  requireOrgWide?: boolean;
}

interface AuthContextValue {
  user: AuthUser | null;
  organizationId: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  hasPermission: (permissionKey: string, options?: PermissionCheckOptions) => boolean;
  hasAdminConsoleAccess: boolean;
  login: (email: string, password: string) => Promise<AuthUser | null>;
  register: (payload: RegisterPayload) => Promise<RegisterResult>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<AuthUser | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function permMatches(granted: string, required: string): boolean {
  if (granted === '*.*' || granted === required) return true;
  if (granted.endsWith('.*')) {
    return required.startsWith(`${granted.slice(0, -2)}.`);
  }
  return false;
}

export function evaluateUserPermission(
  user: AuthUser | null,
  permissionKey: string,
  options?: PermissionCheckOptions,
): boolean {
  if (!user) return false;
  if (user.scopeSummary?.isSuperAdmin || user.role === 'SUPER_ADMIN') return true;
  // T0K-FE-008: Inactive organization memberships must fail closed in UI gating
  if (user.scopeSummary && user.scopeSummary.membershipActive === false) {
    return false;
  }
  if (user.scopeSummary?.deniedOrgPermissions?.some((k) => permMatches(k, permissionKey))) {
    return false;
  }

  const orgPerms = user.scopeSummary?.orgPermissions ?? user.permissions ?? [];
  if (orgPerms.some((k) => permMatches(k, permissionKey))) {
    return true;
  }

  if (options?.requireOrgWide) {
    return false;
  }

  const activeGrants = (user.scopeSummary?.scopedGrants ?? []).filter((g) => !g.revokedAt);
  const matchingAllow = activeGrants.some(
    (g) =>
      g.effect === 'ALLOW' &&
      g.permissions.some((k) => permMatches(k, permissionKey)) &&
      !activeGrants.some(
        (d) =>
          d.effect === 'DENY' &&
          d.scopeType === g.scopeType &&
          d.scopeId === g.scopeId &&
          d.permissions.some((k) => permMatches(k, permissionKey)),
      ),
  );
  return matchingAllow;
}

const ADMIN_CONSOLE_PERMISSIONS = [
  'devices.read',
  'devices.manage',
  'policies.read',
  'policies.manage',
  'analytics.read',
  'organizations.read',
  'organizations.manage',
  'audit.read',
  'users.read',
];

export function userHasAdminConsoleAccess(user: AuthUser | null): boolean {
  if (!user) return false;
  return ADMIN_CONSOLE_PERMISSIONS.some((p) => evaluateUserPermission(user, p));
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getAccessToken()));
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser<AuthUser>());
  const [organizationId, setOrganizationId] = useState<string | null>(() => getStoredOrgId());
  const [isLoading, setIsLoading] = useState<boolean>(
    () => typeof window !== 'undefined' && !getAccessToken() && hasSessionHint(),
  );
  const bootstrapFetchedRef = useRef<boolean>(false);

  const refreshProfile = useCallback(async (): Promise<AuthUser | null> => {
    const token = getAccessToken();
    if (!token) return null;
    try {
      const profile = await apiRequest<AuthUser>('/api/v1/users/me');
      setUser(profile);
      setStoredUser(profile);
      // T0K-FE-007: Always overwrite or clear stale orgId on profile refresh
      const nextOrgId = profile.organizationId ?? null;
      setOrganizationId(nextOrgId);
      setStoredOrgId(nextOrgId);
      bootstrapFetchedRef.current = true;
      return profile;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    const clearLocalReactState = () => {
      bootstrapFetchedRef.current = false;
      setHasToken(false);
      setUser(null);
      setOrganizationId(null);
    };

    const unsubscribe = subscribeAuthExpired(clearLocalReactState);

    const handleAuthSyncEvent = (eventType: string | undefined) => {
      if (eventType === 'logout') {
        clearAuthStorage(false, false);
        clearLocalReactState();
      } else if (eventType === 'login' && !getAccessToken()) {
        setIsLoading(true);
        void restoreSessionFromCookie()
          .then(async (tok) => {
            if (tok) {
              setHasToken(true);
              await refreshProfile();
            }
          })
          .finally(() => setIsLoading(false));
      }
    };

    // Tier 0M.5 (F1): Synchronize logout/login across tabs using non-secret lifecycle signals
    const handleStorage = (event: StorageEvent) => {
      if (event.key === null || (event.key === SESSION_HINT_KEY && event.newValue === null)) {
        handleAuthSyncEvent('logout');
        return;
      }
      if (event.key === AUTH_SYNC_EVENT_KEY && event.newValue) {
        try {
          const parsed = JSON.parse(event.newValue) as { type?: string };
          handleAuthSyncEvent(parsed.type);
        } catch {
          // Ignore malformed sync payload
        }
      }
    };

    let channel: BroadcastChannel | null = null;
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('storage', handleStorage);
    }
    if (typeof globalThis !== 'undefined' && 'BroadcastChannel' in globalThis) {
      try {
        channel = new globalThis.BroadcastChannel('veyonix_auth');
        channel.onmessage = (ev: MessageEvent<{ type?: string }>) => {
          handleAuthSyncEvent(ev.data?.type);
        };
      } catch {
        channel = null;
      }
    }

    return () => {
      unsubscribe();
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('storage', handleStorage);
      }
      if (channel) {
        try {
          channel.close();
        } catch {
          // Ignore close error
        }
      }
    };
  }, [refreshProfile]);

  useEffect(() => {
    if (bootstrapFetchedRef.current) return;

    // Tier 0M.5 (F1): On page reload, rehydrate short-lived in-memory access token via
    // HttpOnly SameSite=Strict refresh cookie before ProtectedRoute redirects.
    if (!getAccessToken() && hasSessionHint()) {
      bootstrapFetchedRef.current = true;
      setIsLoading(true);
      void restoreSessionFromCookie()
        .then(async (token) => {
          if (token) {
            setHasToken(true);
            await refreshProfile();
          } else {
            setHasToken(false);
            setUser(null);
            setOrganizationId(null);
          }
        })
        .finally(() => setIsLoading(false));
      return;
    }

    if (getAccessToken() && (!user || !user.permissions)) {
      bootstrapFetchedRef.current = true;
      setIsLoading(true);
      void refreshProfile().finally(() => setIsLoading(false));
    }
  }, [user, refreshProfile]);

  const hasPermission = useCallback(
    (permissionKey: string, options?: PermissionCheckOptions): boolean =>
      evaluateUserPermission(user, permissionKey, options),
    [user],
  );

  const hasAdminConsoleAccess = userHasAdminConsoleAccess(user);

  const login = useCallback(
    async (email: string, password: string): Promise<AuthUser | null> => {
      const res = await apiRequest<LoginResult>('/api/v1/auth/login', {
        method: 'POST',
        body: { email, password },
        skipAuth: true,
        skipRefresh: true,
      });
      setAccessToken(res.accessToken);
      setHasToken(true);
      setUser(res.user);
      setStoredUser(res.user);
      const nextOrgId = res.user.organizationId ?? null;
      setOrganizationId(nextOrgId);
      setStoredOrgId(nextOrgId);
      bootstrapFetchedRef.current = true;
      notifyCrossTabLogin();
      const hydrated = await refreshProfile();
      return hydrated ?? res.user;
    },
    [refreshProfile],
  );

  const register = useCallback(async (payload: RegisterPayload): Promise<RegisterResult> => {
    return apiRequest<RegisterResult>('/api/v1/auth/register', {
      method: 'POST',
      body: payload,
      skipAuth: true,
      skipRefresh: true,
    });
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    try {
      if (getAccessToken()) {
        await apiRequest('/api/v1/auth/logout', { method: 'POST', skipRefresh: true });
      }
    } catch {
      // Clear local session regardless of server availability
    } finally {
      bootstrapFetchedRef.current = false;
      clearAuthStorage(false, true);
      setHasToken(false);
      setUser(null);
      setOrganizationId(null);
    }
  }, []);

  const isAuthenticated = hasToken && Boolean(getAccessToken());

  return (
    <AuthContext.Provider
      value={{
        user,
        organizationId,
        isAuthenticated,
        isLoading,
        hasPermission,
        hasAdminConsoleAccess,
        login,
        register,
        logout,
        refreshProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>');
  }
  return ctx;
}

export function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, isLoading } = useAuth();
  if (isLoading) return null;
  if (!isAuthenticated) {
    return <Navigate to="/" replace />;
  }
  return <>{children}</>;
}
