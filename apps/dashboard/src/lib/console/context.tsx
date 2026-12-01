'use client';

/**
 * Customer console session (P40). The access token lives only in memory; the refresh token is an
 * HttpOnly cookie scoped to /api/v1/console, rotated by the API. Completely separate from the
 * operator dashboard session (different endpoints, cookie and token audience).
 */
import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { problemMessage } from '../api/problem-message';

export interface ConsoleOrg {
  id: string;
  name: string;
  slug: string;
  status: string;
  plan: string;
  role: 'owner' | 'admin' | 'developer' | 'viewer';
}

export interface ConsoleMe {
  user: { id: string; email: string; displayName: string | null; createdAt: string };
  organizations: ConsoleOrg[];
}

export class ConsoleError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code?: string,
  ) {
    super(message);
  }
}

interface Ctx {
  me: ConsoleMe | null;
  loading: boolean;
  org: ConsoleOrg | null;
  setOrgId: (id: string) => void;
  api: <T>(path: string, init?: { method?: string; body?: unknown }) => Promise<T>;
  login: (email: string, password: string) => Promise<void>;
  register: (input: {
    email: string;
    password: string;
    displayName: string;
    organizationName: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
}

const ConsoleContext = createContext<Ctx | null>(null);
const BASE = '/api/v1/console';

async function parse(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

export function ConsoleProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<ConsoleMe | null>(null);
  const [loading, setLoading] = useState(true);
  const [orgId, setOrgIdState] = useState<string | null>(null);
  const token = useRef<string | null>(null);
  const refreshing = useRef<Promise<boolean> | null>(null);

  const refresh = useCallback(async (): Promise<boolean> => {
    if (!refreshing.current) {
      refreshing.current = (async () => {
        const res = await fetch(`${BASE}/refresh`, { method: 'POST', credentials: 'same-origin' });
        if (!res.ok) {
          token.current = null;
          return false;
        }
        const data = (await res.json()) as { accessToken: string };
        token.current = data.accessToken;
        return true;
      })().finally(() => {
        refreshing.current = null;
      });
    }
    return refreshing.current;
  }, []);

  const api = useCallback(
    async <T,>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> => {
      const send = () =>
        fetch(`${BASE}${path}`, {
          method: init.method ?? 'GET',
          credentials: 'same-origin',
          headers: {
            Accept: 'application/json',
            ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
            ...(token.current ? { Authorization: `Bearer ${token.current}` } : {}),
          },
          ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
        });
      let res = await send();
      if (res.status === 401 && (await refresh())) res = await send();
      const data = (await parse(res)) as Record<string, unknown> | null;
      if (!res.ok) {
        throw new ConsoleError(
          res.status,
          problemMessage(res.status, data, `Request failed (${res.status})`),
          typeof data?.code === 'string' ? data.code : undefined,
        );
      }
      return data as T;
    },
    [refresh],
  );

  const reload = useCallback(async () => {
    try {
      const data = await api<ConsoleMe>('/me');
      setMe(data);
      setOrgIdState((cur) =>
        cur && data.organizations.some((o) => o.id === cur)
          ? cur
          : (data.organizations[0]?.id ?? null),
      );
    } catch {
      setMe(null);
    }
  }, [api]);

  useEffect(() => {
    void (async () => {
      if (await refresh()) await reload();
      setLoading(false);
    })();
  }, [refresh, reload]);

  const takeTokens = useCallback(
    async (res: Response) => {
      const data = (await parse(res)) as Record<string, unknown> | null;
      if (!res.ok) {
        throw new ConsoleError(res.status, problemMessage(res.status, data, 'Request failed'));
      }
      token.current = String(data?.accessToken ?? '');
      await reload();
    },
    [reload],
  );

  const login = useCallback(
    async (email: string, password: string) => {
      await takeTokens(
        await fetch(`${BASE}/login`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email, password }),
        }),
      );
    },
    [takeTokens],
  );

  const register = useCallback<Ctx['register']>(
    async (input) => {
      await takeTokens(
        await fetch(`${BASE}/register`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(input),
        }),
      );
    },
    [takeTokens],
  );

  const logout = useCallback(async () => {
    await fetch(`${BASE}/logout`, { method: 'POST', credentials: 'same-origin' }).catch(
      () => undefined,
    );
    token.current = null;
    setMe(null);
  }, []);

  const org = me?.organizations.find((o) => o.id === orgId) ?? null;
  return (
    <ConsoleContext.Provider
      value={{ me, loading, org, setOrgId: setOrgIdState, api, login, register, logout, reload }}
    >
      {children}
    </ConsoleContext.Provider>
  );
}

export function useConsole(): Ctx {
  const ctx = useContext(ConsoleContext);
  if (!ctx) throw new Error('useConsole must be used inside ConsoleProvider');
  return ctx;
}

export const ROLE_RANK = { viewer: 1, developer: 2, admin: 3, owner: 4 } as const;
export function can(role: ConsoleOrg['role'] | undefined, min: keyof typeof ROLE_RANK): boolean {
  return !!role && ROLE_RANK[role] >= ROLE_RANK[min];
}

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

export function when(iso: string | null | undefined): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString();
}
