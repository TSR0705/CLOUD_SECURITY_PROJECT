'use client';

import React, { createContext, useContext, useEffect, useState, useCallback, useRef } from 'react';
import type {
  User,
  UserRole,
  AuthContextValue,
  LoginResponse,
  RefreshResponse,
} from '../../types/auth';

import { configureApiAuth } from '../api/client';
import { problemMessage } from '../api/problem-message';

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const refreshTimerRef = useRef<NodeJS.Timeout | null>(null);
  const tokenRef = useRef<string | null>(null);
  tokenRef.current = accessToken;
  const refreshInFlight = useRef<Promise<string | null> | null>(null);

  const clearRefreshTimer = useCallback(() => {
    if (refreshTimerRef.current) {
      clearTimeout(refreshTimerRef.current);
      refreshTimerRef.current = null;
    }
  }, []);

  const scheduleRefresh = useCallback(
    (expiresInSeconds: number) => {
      clearRefreshTimer();
      // Proactively refresh 60 seconds before expiration
      const delayMs = Math.max(10_000, (expiresInSeconds - 60) * 1000);
      refreshTimerRef.current = setTimeout(() => {
        void refresh();
      }, delayMs);
    },
    [clearRefreshTimer],
  );

  const refresh = useCallback(async (): Promise<string | null> => {
    try {
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });

      if (!res.ok) {
        setAccessToken(null);
        setUser(null);
        return null;
      }

      const data: RefreshResponse = await res.json();
      tokenRef.current = data.accessToken;
      setAccessToken(data.accessToken);
      scheduleRefresh(data.expiresIn);
      return data.accessToken;
    } catch {
      setAccessToken(null);
      setUser(null);
      return null;
    }
  }, [scheduleRefresh]);

  const login = useCallback(
    async (email: string, password: string): Promise<void> => {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ email, password }),
      });

      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(problemMessage(res.status, errData, 'Login failed'));
      }

      const data: LoginResponse = await res.json();
      tokenRef.current = data.accessToken;
      setUser(data.user);
      setAccessToken(data.accessToken);
      scheduleRefresh(data.expiresIn);
    },
    [scheduleRefresh],
  );

  const logout = useCallback(async (): Promise<void> => {
    clearRefreshTimer();
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } finally {
      setUser(null);
      setAccessToken(null);
      window.location.href = '/login';
    }
  }, [clearRefreshTimer]);

  const hasRole = useCallback(
    (requiredRoles?: UserRole[]): boolean => {
      if (!requiredRoles || requiredRoles.length === 0) return true;
      if (!user) return false;
      return requiredRoles.includes(user.role);
    },
    [user],
  );

  // One refresh at a time. The API rotates the refresh token and treats a second use of the old
  // one as token theft (revoking the session), so concurrent callers - React StrictMode's double
  // mount in development, or parallel 401 retries - must share a single in-flight request.
  const refreshOnce = useCallback((): Promise<string | null> => {
    if (!refreshInFlight.current) {
      refreshInFlight.current = refresh().finally(() => {
        refreshInFlight.current = null;
      });
    }
    return refreshInFlight.current;
  }, [refresh]);

  // Initial session restoration on mount
  useEffect(() => {
    let mounted = true;
    async function initAuth() {
      try {
        const token = await refreshOnce();
        if (token && mounted) {
          // Token refreshed, fetch user profile
          const meRes = await fetch('/api/v1/auth/me', {
            headers: { Authorization: `Bearer ${token}` },
          }).catch(() => null);

          if (meRes && meRes.ok) {
            const userData = (await meRes.json()) as { user?: User } & Partial<User>;
            const profile = (userData.user ?? userData) as User;
            if (mounted) setUser(profile);
          }
        }
      } finally {
        if (mounted) setIsLoading(false);
      }
    }

    void initAuth();
    return () => {
      mounted = false;
      clearRefreshTimer();
    };
  }, [refreshOnce, clearRefreshTimer]);

  // Every API service call reads the in-memory token and refreshes once on 401.
  configureApiAuth({
    getToken: () => tokenRef.current,
    refresh: refreshOnce,
  });

  const value: AuthContextValue = {
    user,
    accessToken,
    isLoading,
    isAuthenticated: !!accessToken && !!user,
    login,
    logout,
    refresh,
    hasRole,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
