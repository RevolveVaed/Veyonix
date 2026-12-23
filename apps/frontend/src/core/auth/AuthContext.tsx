import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Navigate } from 'react-router-dom';
import {
  apiRequest,
  clearAuthStorage,
  getAccessToken,
  getStoredOrgId,
  getStoredUser,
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
}

interface AuthContextValue {
  user: AuthUser | null;
  organizationId: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  hasPermission: (permissionKey: string) => boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: RegisterPayload) => Promise<void>;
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

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getAccessToken()));
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser<AuthUser>());
  const [organizationId, setOrganizationId] = useState<string | null>(() => getStoredOrgId());
  const [isLoading, setIsLoading] = useState<boolean>(false);

  useEffect(() => {
    return subscribeAuthExpired(() => {
      setHasToken(false);
      setUser(null);
      setOrganizationId(null);
    });
  }, []);

  const refreshProfile = useCallback(async (): Promise<AuthUser | null> => {
    const token = getAccessToken();
    if (!token) return null;
    try {
      const profile = await apiRequest<AuthUser>('/api/v1/users/me');
      setUser(profile);
      setStoredUser(profile);
      if (profile.organizationId) {
        setOrganizationId(profile.organizationId);
        setStoredOrgId(profile.organizationId);
      }
      return profile;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    if (getAccessToken() && (!user || !user.permissions)) {
      setIsLoading(true);
      void refreshProfile().finally(() => setIsLoading(false));
    }
  }, [user, refreshProfile]);

  const hasPermission = useCallback(
    (permissionKey: string): boolean => {
      if (!user) return false;
      if (user.scopeSummary?.isSuperAdmin || user.role === 'SUPER_ADMIN') return true;
      if (user.scopeSummary?.deniedOrgPermissions?.some((k) => permMatches(k, permissionKey))) {
        return false;
      }
      if (user.permissions?.some((k) => permMatches(k, permissionKey))) return true;
      if (
        user.scopeSummary?.scopedGrants?.some(
          (g) => g.effect === 'ALLOW' && g.permissions.some((k) => permMatches(k, permissionKey)),
        )
      ) {
        return true;
      }
      return false;
    },
    [user],
  );

  const login = useCallback(
    async (email: string, password: string): Promise<void> => {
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
      if (res.user.organizationId) {
        setOrganizationId(res.user.organizationId);
        setStoredOrgId(res.user.organizationId);
      }
      await refreshProfile();
    },
    [refreshProfile],
  );

  const register = useCallback(async (payload: RegisterPayload): Promise<void> => {
    await apiRequest('/api/v1/auth/register', {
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
      clearAuthStorage();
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
