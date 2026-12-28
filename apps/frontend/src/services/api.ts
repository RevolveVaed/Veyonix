/**
 * Compatibility facade over centralized `@/core/api/client`.
 * All requests derive their origin from `import.meta.env.VITE_API_URL` (zero hardcoded ports).
 */
import {
  apiRequest,
  clearAuthStorage,
  getAccessToken,
  getStoredUser,
  setAccessToken,
  setStoredUser,
} from '../core/api/client';

export interface RegisterData {
  firstName: string;
  lastName: string;
  email: string;
  password: string;
  organizationName?: string;
  productEdition?: 'EDUCATION' | 'ENTERPRISE';
}

export interface LoginData {
  email: string;
  password: string;
}

export interface User {
  id: string;
  firstName: string;
  lastName: string;
  email: string;
  isEmailVerified?: boolean;
  lastLoginAt?: string | null;
  organizationId?: string;
  role?: string;
}

export interface AuthResponse {
  accessToken: string;
  user: User;
}

export interface RegisterResponse {
  requiresEmailVerification: boolean;
  accessToken: string | null;
  session: null;
  user: User;
}

export async function registerUser(data: RegisterData): Promise<RegisterResponse> {
  return apiRequest<RegisterResponse>('/api/v1/auth/register', {
    method: 'POST',
    body: data,
    skipAuth: true,
    skipRefresh: true,
  });
}

export async function loginUser(data: LoginData): Promise<AuthResponse> {
  const result = await apiRequest<AuthResponse>('/api/v1/auth/login', {
    method: 'POST',
    body: data,
    skipAuth: true,
    skipRefresh: true,
  });
  if (result.accessToken) {
    setAccessToken(result.accessToken);
    setStoredUser(result.user);
  }
  return result;
}

export async function logoutUser(): Promise<void> {
  try {
    await apiRequest('/api/v1/auth/logout', { method: 'POST', skipRefresh: true });
  } finally {
    clearAuthStorage();
  }
}

export function getCurrentUser(): User | null {
  return getStoredUser<User>();
}

export function isAuthenticated(): boolean {
  return Boolean(getAccessToken());
}

export function getAuthToken(): string | null {
  return getAccessToken();
}
