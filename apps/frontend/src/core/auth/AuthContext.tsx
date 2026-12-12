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
} from '../api/client';

export interface AuthUser {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  organizationId?: string;
  role?: string;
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
  login: (email: string, password: string) => Promise<void>;
  register: (payload: RegisterPayload) => Promise<void>;
  logout: () => Promise<void>;
  refreshProfile: () => Promise<AuthUser | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser<AuthUser>());
  const [organizationId, setOrganizationId] = useState<string | null>(() => getStoredOrgId());
  const [isLoading, setIsLoading] = useState<boolean>(false);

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
    if (getAccessToken() && !user) {
      setIsLoading(true);
      void refreshProfile().finally(() => setIsLoading(false));
    }
  }, [user, refreshProfile]);

  const login = useCallback(
    async (email: string, password: string): Promise<void> => {
      const res = await apiRequest<LoginResult>('/api/v1/auth/login', {
        method: 'POST',
        body: { email, password },
        skipAuth: true,
        skipRefresh: true,
      });
      setAccessToken(res.accessToken);
      setUser(res.user);
      setStoredUser(res.user);
      if (res.user.organizationId) {
        setOrganizationId(res.user.organizationId);
        setStoredOrgId(res.user.organizationId);
      } else {
        await refreshProfile();
      }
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
      setUser(null);
      setOrganizationId(null);
    }
  }, []);

  const isAuthenticated = Boolean(getAccessToken());

  return (
    <AuthContext.Provider
      value={{
        user,
        organizationId,
        isAuthenticated,
        isLoading,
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
