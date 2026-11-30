'use client';

import React from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { ShieldCheck, LogOut } from 'lucide-react';
import { useConsole } from '../../lib/console/context';
import { cn } from '../../lib/utils';

export function Panel({
  title,
  description,
  actions,
  children,
  className,
}: {
  title?: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cn(
        'rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] p-5',
        className,
      )}
    >
      {(title || actions) && (
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            {title && (
              <h2 className="text-base font-semibold text-[var(--color-text-primary)]">{title}</h2>
            )}
            {description && (
              <p className="mt-1 text-sm text-[var(--color-text-secondary)]">{description}</p>
            )}
          </div>
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <label className="block text-sm">
      <span className="mb-1 block font-medium text-[var(--color-text-primary)]">{label}</span>
      {children}
      {hint && (
        <span className="mt-1 block text-xs text-[var(--color-text-secondary)]">{hint}</span>
      )}
    </label>
  );
}

export const inputClass =
  'h-10 w-full rounded-sm border border-[var(--color-border)] bg-[var(--color-bg)] px-3 text-sm text-[var(--color-text-primary)] outline-none focus:border-[var(--color-accent)]';

export function Btn({
  variant = 'default',
  className,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'default' | 'accent' | 'danger' | 'ghost';
}) {
  return (
    <button
      {...props}
      className={cn(
        'inline-flex h-9 items-center justify-center gap-2 rounded-sm px-4 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        variant === 'accent' &&
          'bg-[var(--color-accent)] font-semibold text-[#101110] hover:bg-[var(--color-accent-hover)]',
        variant === 'default' &&
          'border border-[var(--color-border)] text-[var(--color-text-primary)] hover:bg-[var(--color-surface-hover)]',
        variant === 'danger' &&
          'border border-[var(--color-status-critical)] text-[var(--color-status-critical)] hover:bg-[rgba(239,85,85,0.12)]',
        variant === 'ghost' &&
          'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]',
        className,
      )}
    />
  );
}

export function Notice({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'error' | 'success' | 'warning';
  children: React.ReactNode;
}) {
  const color =
    tone === 'error'
      ? 'var(--color-status-critical)'
      : tone === 'success'
        ? '#24c875'
        : tone === 'warning'
          ? '#e8b84c'
          : 'var(--color-text-secondary)';
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className="rounded-sm border px-3 py-2 text-sm"
      style={{ borderColor: color, color }}
    >
      {children}
    </div>
  );
}

const STATUS_TONE: Record<string, string> = {
  PROMOTED: '#24c875',
  ALLOW: '#24c875',
  active: '#24c875',
  BLOCKED: '#ef5555',
  BLOCK: '#ef5555',
  ERROR: '#ef5555',
  revoked: '#ef5555',
  suspended: '#ef5555',
  IN_REVIEW: '#e8b84c',
  QUARANTINE: '#e8b84c',
  expired: '#e8b84c',
};

export function Pill({ value }: { value: string | null | undefined }) {
  const v = value ?? '—';
  const c = STATUS_TONE[v] ?? 'var(--color-text-secondary)';
  return (
    <span
      className="inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium"
      style={{ borderColor: c, color: c }}
    >
      {v.replace(/_/g, ' ')}
    </span>
  );
}

export function UsageBar({ label, used, limit }: { label: string; used: number; limit: number }) {
  const pct = Math.min(100, limit > 0 ? Math.round((used / limit) * 100) : 0);
  return (
    <div>
      <div className="mb-1 flex justify-between text-sm">
        <span className="text-[var(--color-text-primary)]">{label}</span>
        <span className="text-[var(--color-text-secondary)]">
          {used.toLocaleString()} / {limit.toLocaleString()}
        </span>
      </div>
      <div className="h-2 rounded-full bg-[var(--color-bg)]">
        <div
          className="h-2 rounded-full"
          style={{
            width: `${pct}%`,
            background: pct >= 90 ? '#ef5555' : pct >= 75 ? '#e8b84c' : 'var(--color-accent)',
          }}
        />
      </div>
      {pct >= 90 && (
        <p className="mt-1 text-xs" style={{ color: '#ef5555' }}>
          Almost at the developer-beta limit.
        </p>
      )}
    </div>
  );
}

/** Signed-in frame: header with organisation switcher and navigation. */
export function ConsoleShell({ children }: { children: React.ReactNode }) {
  const { me, org, setOrgId, logout } = useConsole();
  const pathname = usePathname();
  const router = useRouter();
  const nav = [
    { href: '/console', label: 'Overview' },
    { href: '/console/team', label: 'Team' },
    { href: '/console/docs', label: 'Quick start' },
  ];
  return (
    <div className="min-h-screen bg-[var(--color-bg)] text-[var(--color-text-primary)]">
      <header className="border-b border-[var(--color-border)] bg-[var(--color-surface)]">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-4 px-4 py-3">
          <Link href="/console" className="flex items-center gap-2 font-semibold">
            <ShieldCheck className="h-5 w-5 text-[var(--color-accent)]" /> SUG Console
          </Link>
          <nav className="flex gap-1" aria-label="Console">
            {nav.map((n) => (
              <Link
                key={n.href}
                href={n.href}
                className={cn(
                  'rounded-sm px-3 py-1.5 text-sm',
                  pathname === n.href
                    ? 'bg-[var(--color-surface-hover)] text-[var(--color-text-primary)]'
                    : 'text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)]',
                )}
              >
                {n.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3">
            {me && me.organizations.length > 0 && (
              <select
                aria-label="Organization"
                className="h-9 rounded-sm border border-[var(--color-border)] bg-[var(--color-bg)] px-2 text-sm"
                value={org?.id ?? ''}
                onChange={(e) => setOrgId(e.target.value)}
              >
                {me.organizations.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name} ({o.role})
                  </option>
                ))}
              </select>
            )}
            <span className="hidden text-sm text-[var(--color-text-secondary)] sm:inline">
              {me?.user.email}
            </span>
            <Btn
              variant="ghost"
              aria-label="Sign out"
              onClick={async () => {
                await logout();
                router.push('/console/login');
              }}
            >
              <LogOut className="h-4 w-4" /> Sign out
            </Btn>
          </div>
        </div>
      </header>
      {org?.status === 'suspended' && (
        <div className="mx-auto mt-4 max-w-6xl px-4">
          <Notice tone="error">
            This organization is suspended by the platform operator. API keys are disabled and
            changes are blocked.
          </Notice>
        </div>
      )}
      <main className="mx-auto max-w-6xl px-4 py-6">{children}</main>
    </div>
  );
}

/** Redirects to sign-in when there is no session; renders children inside the shell otherwise. */
export function RequireCustomer({ children }: { children: React.ReactNode }) {
  const { me, loading } = useConsole();
  const router = useRouter();
  React.useEffect(() => {
    if (!loading && !me) router.replace('/console/login');
  }, [loading, me, router]);
  if (loading || !me) {
    return <div className="p-8 text-sm text-[var(--color-text-secondary)]">Loading…</div>;
  }
  return <ConsoleShell>{children}</ConsoleShell>;
}
