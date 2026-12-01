'use client';

import React, { useState, useRef, useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { dashboardService } from '../../lib/api/dashboard-service';
import { useHeaderRange, RANGE_LABEL } from '../../lib/range/range-context';
import Link from 'next/link';
import {
  Bell,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  Menu,
  Shield,
  LogOut,
  CheckCircle2,
  AlertTriangle,
  Activity,
  Sliders,
} from 'lucide-react';
import { useAuth } from '../../lib/auth/context';
import { cn } from '../../lib/utils';

export interface TopHeaderProps {
  onOpenMobileDrawer?: (() => void) | undefined;
  mobileDrawerOpen?: boolean | undefined;
  mobileDrawerId?: string | undefined;
  className?: string | undefined;
}

export function TopHeader({
  onOpenMobileDrawer,
  mobileDrawerOpen = false,
  mobileDrawerId,
  className,
}: TopHeaderProps) {
  const { user, logout } = useAuth();
  const [profileOpen, setProfileOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const range = useHeaderRange();
  const profileQuery = useQuery({
    queryKey: ['me'],
    queryFn: () => dashboardService.getProfile(),
    enabled: !!user,
    staleTime: 60_000,
  });
  const notifQuery = useQuery({
    queryKey: ['notifications'],
    queryFn: () => dashboardService.getNotifications(),
    enabled: !!user,
    refetchInterval: 30_000,
  });
  const notifications = notifQuery.data?.items ?? [];

  const profileRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);

  // Close dropdowns on outside click
  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (profileRef.current && !profileRef.current.contains(event.target as Node)) {
        setProfileOpen(false);
      }
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setNotificationsOpen(false);
      }
    }
    // Escape closes an open dropdown (keyboard users).
    function handleKey(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setProfileOpen(false);
        setNotificationsOpen(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, []);

  // Header label: today's real date on point-in-time screens, otherwise the reporting window.
  const formattedDate = React.useMemo(() => {
    if (range.isPointInTime || range.effective === '24h') {
      const now = new Date();
      return `Today, ${now.toLocaleString('en-US', { month: 'short' })} ${now.getDate()}`;
    }
    return RANGE_LABEL[range.effective];
  }, [range.isPointInTime, range.effective]);

  const handlePrevDay = () => range.step(-1);
  const handleNextDay = () => range.step(1);

  // User display name & role (from the signed-in account)
  const emailPrefix = user?.email ? user.email.split('@')[0] : '';
  const displayName =
    profileQuery.data?.name ||
    (emailPrefix ?? '').replace(/[._-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()) ||
    'Signed in';
  const displayRole = user?.role ? user.role.charAt(0).toUpperCase() + user.role.slice(1) : '';
  const initials =
    displayName
      .split(' ')
      .filter((p) => p.length > 0)
      .map((p) => p.charAt(0))
      .join('')
      .substring(0, 2)
      .toUpperCase() || '?';

  const ago = (iso: string) => {
    const m = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
    return m < 60
      ? `${m}m ago`
      : m < 1440
        ? `${Math.round(m / 60)}h ago`
        : `${Math.round(m / 1440)}d ago`;
  };

  return (
    <header
      className={cn(
        'relative flex h-14 w-full shrink-0 items-center justify-between select-none z-40',
        className,
      )}
    >
      {/* Left: Mobile Menu Toggle + Brand Logo */}
      <div className="flex items-center gap-3">
        {onOpenMobileDrawer && (
          <button
            type="button"
            onClick={onOpenMobileDrawer}
            aria-label="Open navigation"
            aria-haspopup="dialog"
            aria-expanded={mobileDrawerOpen}
            aria-controls={mobileDrawerId}
            className="lg:hidden flex h-10 w-10 items-center justify-center rounded-xl bg-[#151715] border border-[#242724] text-neutral-300 hover:text-white hover:bg-[#1a1d1a] transition-colors"
          >
            <Menu className="h-5 w-5" />
          </button>
        )}

        <Link
          href="/overview"
          className="flex items-center gap-3 group outline-none"
          aria-label="Secure Upload Gateway Home"
        >
          {/* S-Ribbon Emblem */}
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

          <span className="whitespace-nowrap text-sm sm:text-base font-semibold tracking-tight text-white transition-colors group-hover:text-neutral-100">
            <span className="sm:hidden">SUG</span>
            <span className="hidden sm:inline">Secure Upload Gateway</span>
          </span>
        </Link>
      </div>

      {/* Right: Date Selector, Notification Bell, User Profile Dropdown */}
      <div className="flex items-center gap-3">
        {/* Date Selector Pill */}
        <div className="hidden sm:flex items-center gap-1.5 rounded-xl border border-[#242724] bg-[#151715] px-3 py-1.5 text-sm text-neutral-200 shadow-sm">
          <button
            type="button"
            onClick={handlePrevDay}
            disabled={range.isPointInTime || !range.canPrev}
            title={
              range.isPointInTime
                ? 'This screen shows the current state'
                : 'Shorter reporting window'
            }
            aria-label="Shorter reporting window"
            className="p-0.5 text-neutral-400 hover:text-white transition-colors cursor-pointer rounded disabled:opacity-30 disabled:cursor-not-allowed"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
          <span className="font-medium text-xs md:text-sm px-1 min-w-[96px] text-center">
            {formattedDate}
          </span>
          <button
            type="button"
            onClick={handleNextDay}
            disabled={range.isPointInTime || !range.canNext}
            title={
              range.isPointInTime
                ? 'This screen shows the current state'
                : 'Longer reporting window'
            }
            aria-label="Longer reporting window"
            className="p-0.5 text-neutral-400 hover:text-white transition-colors cursor-pointer rounded disabled:opacity-30 disabled:cursor-not-allowed"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>

        {/* Notification Bell with Indicator */}
        <div className="relative" ref={notifRef}>
          <button
            type="button"
            onClick={() => setNotificationsOpen((prev) => !prev)}
            aria-label="View security notifications"
            aria-expanded={notificationsOpen}
            className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-[#242724] bg-[#151715] text-neutral-300 hover:text-white hover:bg-[#1a1d1a] transition-colors outline-none cursor-pointer"
          >
            <Bell className="h-4.5 w-4.5 stroke-[1.75]" />
            {/* Notification Indicator Dot */}
            {notifications.length > 0 && (
              <span className="absolute top-2.5 right-2.5 h-2.5 w-2.5 rounded-full bg-[#dfff83] ring-2 ring-[#151715]" />
            )}
          </button>

          {/* Notifications Dropdown Drawer */}
          {notificationsOpen && (
            <div className="fixed inset-x-3 top-16 sm:absolute sm:inset-x-auto sm:right-0 sm:top-auto sm:mt-2 sm:w-80 rounded-2xl border border-[#242724] bg-[#141614] p-3 shadow-2xl z-50 animate-in fade-in slide-in-from-top-2 duration-150">
              <div className="flex items-center justify-between pb-2 border-b border-[#242724] px-1">
                <span className="text-xs font-semibold uppercase tracking-wider text-neutral-300">
                  Security Alerts
                </span>
                <span className="rounded-full bg-[#20241b] border border-[#d2f84b]/40 px-2 py-0.5 text-[10px] font-mono text-[#d2f84b]">
                  {notifications.length} in 24h
                </span>
              </div>
              <div className="mt-2 space-y-2 max-h-72 overflow-y-auto">
                {notifQuery.isError && (
                  <div className="p-2.5 text-[11px] text-red-300">
                    Could not load alerts from the gateway.
                  </div>
                )}
                {!notifQuery.isError && notifications.length === 0 && (
                  <div className="flex items-start gap-2.5 rounded-xl bg-[#191b19] p-2.5 border border-[#242724]">
                    <CheckCircle2 className="h-4 w-4 text-[#24c875] shrink-0 mt-0.5" />
                    <span className="text-[11px] text-neutral-400">
                      No warning or critical events in the last 24 hours.
                    </span>
                  </div>
                )}
                {notifications.map((n) => (
                  <Link
                    key={n.id}
                    href={n.href}
                    onClick={() => setNotificationsOpen(false)}
                    className="flex items-start gap-2.5 rounded-xl bg-[#191b19] p-2.5 border border-[#242724] hover:border-[#333733]"
                  >
                    <AlertTriangle
                      className={cn(
                        'h-4 w-4 shrink-0 mt-0.5',
                        n.severity === 'Critical' ? 'text-[#ef5555]' : 'text-[#e8b84c]',
                      )}
                    />
                    <div className="flex flex-col gap-0.5 min-w-0">
                      <span className="text-xs font-medium text-white">{n.title}</span>
                      <span className="text-[11px] text-neutral-400 break-words">{n.detail}</span>
                      <span className="text-[10px] text-neutral-500 font-mono">{ago(n.at)}</span>
                    </div>
                  </Link>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* User Profile Trigger & Dropdown */}
        <div className="relative" ref={profileRef}>
          <button
            type="button"
            onClick={() => setProfileOpen((prev) => !prev)}
            aria-label="User account menu"
            aria-expanded={profileOpen}
            className="flex items-center gap-2.5 rounded-xl px-2 py-1 hover:bg-[#151715] transition-colors outline-none cursor-pointer group"
          >
            {/* Avatar Squircle with Initials */}
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-[#222522] border border-[#2d312d] text-xs font-bold text-neutral-200 group-hover:border-[#383d38]">
              {initials}
            </div>

            {/* Name & Role Text */}
            <div className="hidden sm:flex flex-col text-left">
              <span className="text-xs font-semibold text-white leading-tight group-hover:text-neutral-100">
                {displayName}
              </span>
              <span className="text-[11px] text-neutral-400 leading-tight group-hover:text-neutral-300">
                {displayRole}
              </span>
            </div>

            <ChevronDown className="h-3.5 w-3.5 text-neutral-400 group-hover:text-white ml-0.5" />
          </button>

          {/* User Profile Dropdown Menu */}
          {profileOpen && (
            <div className="absolute right-0 mt-2 w-64 rounded-2xl border border-[#242724] bg-[#141614] p-2 shadow-2xl z-50 animate-in fade-in slide-in-from-top-2 duration-150">
              {/* Operator Identity Header */}
              <div className="flex flex-col px-3 py-2 border-b border-[#242724]">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold text-white">{displayName}</span>
                  <span className="rounded-full bg-[#1b2216] border border-[#d2f84b]/40 px-1.5 py-0.2 text-[9px] font-mono text-[#d2f84b] uppercase">
                    {displayRole}
                  </span>
                </div>
                <span className="text-[11px] text-neutral-400 font-mono truncate">
                  {user?.email ?? ''}
                </span>
              </div>

              {/* Navigation Quick Links */}
              <div className="py-1">
                <Link
                  href="/settings"
                  onClick={() => setProfileOpen(false)}
                  className="flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs text-neutral-300 hover:text-white hover:bg-[#1b1e1b] transition-colors"
                >
                  <Sliders className="h-3.5 w-3.5 text-neutral-400" />
                  <span>Security Preferences</span>
                </Link>
                {user?.role === 'admin' && (
                  <Link
                    href="/health"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs text-neutral-300 hover:text-white hover:bg-[#1b1e1b] transition-colors"
                  >
                    <Activity className="h-3.5 w-3.5 text-neutral-400" />
                    <span>Cluster Health</span>
                  </Link>
                )}
                {user?.role !== 'analyst' && (
                  <Link
                    href="/audit"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2.5 rounded-xl px-3 py-2 text-xs text-neutral-300 hover:text-white hover:bg-[#1b1e1b] transition-colors"
                  >
                    <Shield className="h-3.5 w-3.5 text-neutral-400" />
                    <span>Audit Trail</span>
                  </Link>
                )}
              </div>

              {/* Sign Out Action */}
              <div className="pt-1 border-t border-[#242724]">
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen(false);
                    void logout();
                  }}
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
  );
}
