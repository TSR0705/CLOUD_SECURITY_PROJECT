'use client';

/**
 * Shared pieces for the platform-owner console (/admin). Everything here reuses the operator
 * dashboard's existing patterns: the Quarantine sub-navigation for the section tabs, the User
 * Management table and status badges, and the dark chart panels.
 */
import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Building2, LayoutDashboard, Users } from 'lucide-react';
import { apiClient, errorMessage } from '../../../lib/api/client';
import { useAuth } from '../../../lib/auth/context';

export function useAdmin<T>(
  path: string | null,
  opts: { refreshMs?: number } = {},
): {
  data: T | null;
  error: string | null;
  loading: boolean;
  fetching: boolean;
  reload: () => void;
} {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fetching, setFetching] = useState(Boolean(path));
  const [tick, setTick] = useState(0);
  const { refreshMs } = opts;
  useEffect(() => {
    if (!path) return;
    let live = true;
    setFetching(true);
    apiClient.get<T>(path).then(
      (d) => {
        if (!live) return;
        setData(d);
        setError(null);
        setFetching(false);
      },
      (e: unknown) => {
        if (!live) return;
        setError(errorMessage(e));
        setFetching(false);
      },
    );
    return () => {
      live = false;
    };
  }, [path, tick]);
  // Same 30-second refresh as the Overview screen, paused while the tab is hidden.
  useEffect(() => {
    if (!path || !refreshMs) return;
    const t = setInterval(() => {
      if (document.visibilityState === 'visible') setTick((x) => x + 1);
    }, refreshMs);
    return () => clearInterval(t);
  }, [path, refreshMs]);
  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading: fetching && data === null, fetching, reload };
}

export function AdminOnly({ children }: { children: React.ReactNode }) {
  const { hasRole } = useAuth();
  if (!hasRole(['admin'])) {
    return (
      <p className="p-6 text-sm text-neutral-400">
        The platform owner console is for administrators.
      </p>
    );
  }
  return <>{children}</>;
}

const TABS = [
  { href: '/admin', label: 'Platform Overview', icon: LayoutDashboard },
  { href: '/admin/organizations', label: 'Organizations', icon: Building2 },
  { href: '/admin/customers', label: 'Customer Accounts', icon: Users },
] as const;

/** Section tabs, styled like the Quarantine sub-navigation. */
export function AdminNav() {
  const pathname = usePathname() ?? '';
  return (
    <div
      role="tablist"
      className="flex flex-wrap items-center gap-2 border-b border-[#242724] pb-3 select-none"
    >
      {TABS.map(({ href, label, icon: Icon }) => {
        const active = href === '/admin' ? pathname === '/admin' : pathname.startsWith(href);
        return (
          <Link
            key={href}
            href={href}
            role="tab"
            aria-selected={active}
            className={`flex items-center gap-2 rounded-xl px-4 py-2 text-xs transition-all ${
              active
                ? 'bg-[#d2f84b] text-black font-bold shadow-xs'
                : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:border-[#383e38]'
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            <span>{label}</span>
          </Link>
        );
      })}
    </div>
  );
}

export {
  panel,
  panelTitle,
  tbl,
  TotalChip,
  TableSearch,
  selectClass,
  STATUS_HEX,
  statusColor,
  StatusPill,
  Initials,
  usePage,
  when,
  bytes,
} from '../../../components/ui/data-kit';
