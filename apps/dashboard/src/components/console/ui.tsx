'use client';

/**
 * Customer console building blocks. Every class here is taken from an existing operator
 * dashboard component so the console looks like the rest of the product:
 *   - shell: the dashboard layout (top header, icon sidebar, dotted grid) and its sidebar items
 *   - panels, tables, badges: components/ui/data-kit (User Management table, chart panels)
 *   - inputs and buttons: the Add User form and the owner-console action buttons
 *   - confirmation dialog: the Delete User dialog
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  AlertTriangle,
  BookOpen,
  ChevronDown,
  LayoutDashboard,
  Loader2,
  LogOut,
  Menu,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import { useConsole } from '../../lib/console/context';
import { cn } from '../../lib/utils';
import { SidebarItem } from '../layout/sidebar-item';
import { DrawerBrand, DrawerLink, NavDrawer } from '../layout/nav-drawer';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';
import { Tooltip } from '../ui/tooltip';
import { Button } from '../ui/button';
import { panel, StatusPill } from '../ui/data-kit';
import type { NavItem } from '../../types/navigation';

/** Dashboard panel with the owner-console section heading. */
export function Panel({
  title,
  description,
  actions,
  children,
  className,
}: {
  title?: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={cn(panel, className)}>
      {(title || actions) && (
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-[#242724] pb-4">
          <div>
            {title && <h2 className="text-base font-semibold text-white">{title}</h2>}
            {description && <p className="mt-1 text-xs text-neutral-400">{description}</p>}
          </div>
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

/** Label + control, as in the Add User form. */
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
    <label className="block">
      <span className="mb-1 block text-xs font-medium text-neutral-300">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-neutral-500">{hint}</span>}
    </label>
  );
}

/** Input and select class from the Add User form. */
export const inputClass =
  'w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3.5 py-2 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors disabled:opacity-60';

/** Buttons from the owner console: lime primary, dark secondary, red-outline danger. */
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
        'inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2 text-xs transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed',
        variant === 'accent' &&
          'bg-[#d2f84b] hover:bg-[#e2fa6c] font-bold text-black shadow-sm active:scale-95',
        variant === 'default' &&
          'border border-[#242724] bg-[#141614] text-neutral-300 hover:text-white hover:border-[#383e38]',
        variant === 'danger' &&
          'border border-red-900/60 bg-transparent font-semibold text-[#ef5555] hover:bg-[#201515]',
        variant === 'ghost' && 'px-0 text-neutral-400 hover:text-white',
        className,
      )}
    />
  );
}

/** Message strips: the suspended-organization banner and the badge colours. */
export function Notice({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'error' | 'success' | 'warning';
  children: React.ReactNode;
}) {
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn(
        'rounded-xl border px-4 py-2.5 text-xs',
        tone === 'error' && 'border-red-900/50 bg-[#1a1111] text-red-300',
        tone === 'success' && 'border-[#24c875]/30 bg-[#19331e] text-[#24c875]',
        tone === 'warning' && 'border-[#e8b84c]/30 bg-[#332614] text-[#e8b84c]',
        tone === 'info' && 'border-[#2a2c2a] bg-[#0e100e] text-neutral-300',
      )}
    >
      {children}
    </div>
  );
}

/** Status / decision badge (User Management style). */
export function Pill({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-neutral-500">—</span>;
  return <StatusPill status={value} />;
}

/** Code sample block, using the dashboard's input surface. */
export function CodeBlock({ children }: { children: string }) {
  return (
    <pre
      tabIndex={0}
      className="overflow-x-auto rounded-xl border border-[#242724] bg-[#0e100e] p-4 font-mono text-[11px] leading-relaxed text-neutral-200"
    >
      <code>{children}</code>
    </pre>
  );
}

/** Section tabs in the style of the owner-console / Quarantine sub-navigation. */
export function TabBar<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: readonly T[];
  active: T;
  onChange: (t: T) => void;
}) {
  return (
    <div
      role="tablist"
      className="flex flex-wrap items-center gap-2 border-b border-[#242724] pb-3 select-none"
    >
      {tabs.map((t) => (
        <button
          key={t}
          type="button"
          role="tab"
          aria-selected={active === t}
          onClick={() => onChange(t)}
          className={cn(
            'flex items-center gap-2 rounded-xl px-4 py-2 text-xs transition-all cursor-pointer',
            active === t
              ? 'bg-[#d2f84b] text-black font-bold shadow-xs'
              : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:border-[#383e38]',
          )}
        >
          {t}
        </button>
      ))}
    </div>
  );
}

/** Confirmation dialog cloned from the Delete User dialog (replaces window.confirm). */
export function ConfirmDialog({
  open,
  title,
  subtitle,
  children,
  confirmLabel,
  danger = false,
  onClose,
  onConfirm,
}: {
  open: boolean;
  title: string;
  subtitle: string;
  children: React.ReactNode;
  confirmLabel: string;
  danger?: boolean;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && open) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  useEffect(() => {
    if (open) setError(null);
  }, [open]);
  useDialogFocus(open);
  if (!open) return null;
  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="console-confirm-title"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-md rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white animate-in fade-in zoom-in-95 duration-150">
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div
              className={cn(
                'flex h-9 w-9 items-center justify-center rounded-xl',
                danger
                  ? 'bg-[#331616] border border-[#ef5555]/30 text-[#ef5555]'
                  : 'bg-[#242b1a] border border-[#3e4a24] text-[#d2f84b]',
              )}
            >
              {danger ? <AlertTriangle className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
            </div>
            <div>
              <h2 id="console-confirm-title" className="text-base font-semibold text-white">
                {title}
              </h2>
              <p className="text-xs text-neutral-400">{subtitle}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white transition-colors p-1 rounded-lg"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="mt-4 text-xs text-neutral-300 space-y-2">
          {children}
          {error && (
            <p
              role="alert"
              className="rounded-lg border border-red-900/60 bg-[#1a1111] px-2.5 py-1.5 text-red-300"
            >
              {error}
            </p>
          )}
        </div>
        <div className="mt-6 flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            disabled={busy}
            className="rounded-xl"
          >
            Cancel
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => void confirm()}
            disabled={busy}
            className={
              danger
                ? 'rounded-xl font-semibold bg-[#ef5555] hover:bg-[#ff6b6b] text-white'
                : 'rounded-xl font-semibold bg-[#d2f84b] hover:bg-[#e2fa6c] text-black'
            }
          >
            {busy ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
                Working...
              </>
            ) : (
              confirmLabel
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

const CONSOLE_NAV: NavItem[] = [
  { id: 'console-overview', title: 'Overview', href: '/console', icon: LayoutDashboard },
  { id: 'console-team', title: 'Team', href: '/console/team', icon: Users },
  { id: 'console-docs', title: 'Quick Start', href: '/console/docs', icon: BookOpen },
];

/** The S-ribbon brand mark from the dashboard top header. */
function BrandMark() {
  return (
    <div className="flex h-9 w-9 items-center justify-center shrink-0 transition-transform duration-200 group-hover:scale-105">
      <svg
        width="28"
        height="28"
        viewBox="0 0 28 28"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <path
          d="M20 6.5C18.6 5.1 16.4 5.1 15 6.5L8.5 13C7.1 14.4 7.1 16.6 8.5 18L9.5 19C10.9 20.4 13.1 20.4 14.5 19L21 12.5C22.4 11.1 22.4 8.9 21 7.5L20 6.5Z"
          stroke="white"
          strokeWidth="2.75"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path
          d="M13.5 19L14.5 20C15.9 21.4 18.1 21.4 19.5 20L22.5 17"
          stroke="white"
          strokeWidth="2.75"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
}

/** Signed-in frame: the dashboard layout with console navigation and the organization switcher. */
export function ConsoleShell({ children }: { children: React.ReactNode }) {
  const { me, org, setOrgId, logout } = useConsole();
  const pathname = usePathname() ?? '';
  const router = useRouter();
  const [profileOpen, setProfileOpen] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);
  // Mobile navigation drawer (below lg the icon rail is hidden, as in the operator dashboard).
  const [navOpen, setNavOpen] = useState(false);
  const closeNav = useCallback(() => setNavOpen(false), []);
  useEffect(() => {
    setNavOpen(false);
  }, [pathname]);

  // Project and file pages belong to Overview in the navigation.
  const isActive = (href: string) =>
    href === '/console'
      ? pathname === '/console' ||
        pathname.startsWith('/console/projects') ||
        pathname.startsWith('/console/files')
      : pathname === href || pathname.startsWith(`${href}/`);

  useEffect(() => {
    function onDown(e: MouseEvent) {
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') setProfileOpen(false);
    }
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, []);

  const signOut = async () => {
    setProfileOpen(false);
    await logout();
    router.push('/console/login');
  };

  const displayName = me?.user.displayName || me?.user.email.split('@')[0] || 'Signed in';
  const initials =
    displayName
      .split(/[\s._-]+/)
      .filter(Boolean)
      .map((p) => p.charAt(0))
      .join('')
      .slice(0, 2)
      .toUpperCase() || '?';
  const role = org?.role ? org.role.charAt(0).toUpperCase() + org.role.slice(1) : '';

  return (
    <div className="h-dvh w-full overflow-hidden bg-[#0b0c0b] bg-dotted-grid text-neutral-100 flex flex-col px-3 pt-2 sm:px-4 lg:px-5 lg:pt-3 antialiased selection:bg-[#d2f84b] selection:text-[#0a0b0a]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[70] focus:rounded-xl focus:bg-[#d2f84b] focus:px-4 focus:py-2 focus:text-sm focus:font-bold focus:text-black"
      >
        Skip to main content
      </a>
      <header className="relative flex h-14 w-full shrink-0 items-center justify-between gap-3 select-none z-40">
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={() => setNavOpen(true)}
            aria-label="Open navigation"
            aria-haspopup="dialog"
            aria-expanded={navOpen}
            aria-controls="console-mobile-navigation"
            className="lg:hidden flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#151715] border border-[#242724] text-neutral-300 hover:text-white hover:bg-[#1a1d1a] transition-colors"
          >
            <Menu className="h-5 w-5" />
          </button>
          <Link
            href="/console"
            className="flex min-w-0 items-center gap-3 group outline-none"
            aria-label="Developer console home"
          >
            <BrandMark />
            <span className="whitespace-nowrap text-sm sm:text-base font-semibold tracking-tight text-white">
              <span className="sm:hidden">SUG</span>
              <span className="hidden sm:inline">Secure Upload Gateway</span>
            </span>
          </Link>
        </div>

        <div className="flex items-center gap-3">
          {me && me.organizations.length > 0 && (
            <div className="hidden sm:flex items-center rounded-xl border border-[#242724] bg-[#151715] px-3 py-1.5 shadow-sm">
              <select
                aria-label="Organization"
                className="bg-transparent text-xs md:text-sm font-medium text-neutral-200 focus:outline-none cursor-pointer max-w-[220px]"
                value={org?.id ?? ''}
                onChange={(e) => setOrgId(e.target.value)}
              >
                {me.organizations.map((o) => (
                  <option key={o.id} value={o.id} className="bg-[#141614]">
                    {o.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="relative" ref={profileRef}>
            <button
              type="button"
              onClick={() => setProfileOpen((p) => !p)}
              aria-label="User account menu"
              aria-expanded={profileOpen}
              className="flex items-center gap-2.5 rounded-xl px-2 py-1 hover:bg-[#151715] transition-colors outline-none cursor-pointer group"
            >
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[#222522] border border-[#2d312d] text-xs font-bold text-neutral-200 group-hover:border-[#383d38]">
                {initials}
              </div>
              <div className="hidden sm:flex flex-col text-left">
                <span className="text-xs font-semibold text-white leading-tight">
                  {displayName}
                </span>
                <span className="text-[11px] text-neutral-400 leading-tight">{role}</span>
              </div>
              <ChevronDown className="h-3.5 w-3.5 text-neutral-400 group-hover:text-white ml-0.5" />
            </button>

            {profileOpen && (
              <div className="absolute right-0 mt-2 w-64 rounded-2xl border border-[#242724] bg-[#141614] p-2 shadow-2xl z-50 animate-in fade-in slide-in-from-top-2 duration-150">
                <div className="flex flex-col px-3 py-2 border-b border-[#242724]">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-bold text-white">{displayName}</span>
                    {role && (
                      <span className="rounded-full bg-[#1b2216] border border-[#d2f84b]/40 px-1.5 py-0.2 text-[9px] font-mono text-[#d2f84b] uppercase">
                        {role}
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] text-neutral-400 font-mono truncate">
                    {me?.user.email ?? ''}
                  </span>
                  {org && (
                    <span className="mt-1 text-[11px] text-neutral-500 truncate">{org.name}</span>
                  )}
                  {me && me.organizations.length > 1 && (
                    <select
                      aria-label="Switch organization"
                      className="sm:hidden mt-2 w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] cursor-pointer"
                      value={org?.id ?? ''}
                      onChange={(e) => {
                        setOrgId(e.target.value);
                        setProfileOpen(false);
                      }}
                    >
                      {me.organizations.map((o) => (
                        <option key={o.id} value={o.id}>
                          {o.name}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => void signOut()}
                    className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2 text-xs font-medium text-red-400 hover:text-red-300 hover:bg-[#201515] transition-colors cursor-pointer"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    <span>Sign Out</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </header>

      <div className="flex flex-1 min-h-0 gap-3 sm:gap-4 lg:gap-5 mt-1 overflow-hidden">
        <aside
          aria-label="Console Navigation"
          className="relative hidden lg:flex flex-col items-center w-14 shrink-0 min-h-0 pt-4 pb-3 select-none z-30"
        >
          <nav
            className="flex flex-1 min-h-0 flex-col items-center gap-2.5 w-full overflow-y-auto overflow-x-hidden no-scrollbar py-1"
            aria-label="Console Sections"
          >
            <div
              className="flex flex-col items-center gap-2 shrink-0"
              role="group"
              aria-label="Developer Console"
            >
              {CONSOLE_NAV.map((item) => (
                <SidebarItem
                  key={item.id}
                  item={item}
                  isActive={isActive(item.href)}
                  groupTitle="Developer Console"
                />
              ))}
            </div>
          </nav>
          <div className="flex shrink-0 flex-col items-center gap-2 pt-3 mt-2 w-full border-t border-[#222522]">
            <Tooltip
              content={
                <div className="flex flex-col gap-0.5">
                  <span className="font-medium text-white">Sign Out</span>
                  <span className="text-[10px] text-red-400 font-mono tracking-wide uppercase">
                    End Session
                  </span>
                </div>
              }
              side="right"
            >
              <button
                type="button"
                onClick={() => void signOut()}
                aria-label="Sign out of the developer console"
                className="group relative flex h-10 w-10 items-center justify-center rounded-xl bg-[#141514] border border-[#222522] text-neutral-400 hover:text-red-400 hover:bg-[#201515] hover:border-red-900/40 transition-all duration-150 outline-none cursor-pointer"
              >
                <LogOut className="h-5 w-5 shrink-0 stroke-[1.75] transition-transform duration-150 group-hover:scale-105" />
              </button>
            </Tooltip>
          </div>
        </aside>

        <main
          id="main-content"
          role="main"
          tabIndex={0}
          className="flex-1 h-full min-h-0 overflow-y-auto overflow-x-hidden min-w-0 pr-1 pb-6 scroll-smooth"
        >
          {org?.status === 'suspended' && (
            <div className="mb-5 rounded-2xl border border-red-900/50 bg-[#1a1111] px-5 py-3 text-xs text-red-300">
              This organization is suspended by the platform operator. API keys are disabled and
              changes are blocked.
            </div>
          )}
          {children}
        </main>
      </div>

      <NavDrawer
        id="console-mobile-navigation"
        open={navOpen}
        onClose={closeNav}
        label="Developer console navigation"
        header={<DrawerBrand title="Developer Console" />}
        footer={
          <button
            type="button"
            onClick={() => {
              closeNav();
              void signOut();
            }}
            className="flex min-h-11 w-full items-center gap-2.5 rounded-xl px-3 text-sm font-medium text-red-400 transition-colors hover:bg-[#201515] hover:text-red-300 cursor-pointer"
          >
            <LogOut className="h-4 w-4" />
            <span>Sign Out</span>
          </button>
        }
      >
        <div className="space-y-1">
          {CONSOLE_NAV.map((item) => (
            <DrawerLink
              key={item.id}
              href={item.href}
              icon={item.icon}
              active={isActive(item.href)}
              onNavigate={closeNav}
            >
              {item.title}
            </DrawerLink>
          ))}
        </div>
      </NavDrawer>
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
    // Same loading screen as the operator dashboard.
    return (
      <div className="flex h-screen w-full items-center justify-center bg-[#0b0c0b] bg-dotted-grid">
        <div className="flex flex-col items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#d2f84b]/10 border border-[#d2f84b]">
            <span className="h-3 w-3 rounded-full bg-[#d2f84b]" />
          </div>
          <span className="font-mono text-xs uppercase tracking-widest text-neutral-400">
            LOADING DEVELOPER CONSOLE...
          </span>
        </div>
      </div>
    );
  }
  return <ConsoleShell>{children}</ConsoleShell>;
}
