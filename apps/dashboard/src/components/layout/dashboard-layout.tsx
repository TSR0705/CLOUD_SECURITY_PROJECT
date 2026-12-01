'use client';

import React, { useState, useEffect, useCallback } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { ShieldOff } from 'lucide-react';
import { NAVIGATION_GROUPS } from '../../lib/constants/navigation';
import { TopHeader } from './top-header';
import { Sidebar } from './sidebar';
import { MobileDrawer, MOBILE_NAV_ID } from './mobile-drawer';
import { useAuth } from '../../lib/auth/context';
import { cn } from '../../lib/utils';

export interface DashboardLayoutProps {
  children: React.ReactNode;
  className?: string | undefined;
}

export function DashboardLayout({ children, className }: DashboardLayoutProps) {
  const { isAuthenticated, isLoading, user } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  const navItem = NAVIGATION_GROUPS.flatMap((g) => g.items).find(
    (i) => pathname === i.href || pathname.startsWith(`${i.href}/`),
  );
  const denied = Boolean(
    user && navItem?.requiredRoles?.length && !navItem.requiredRoles.includes(user.role),
  );
  // Single source of truth for the mobile navigation drawer.
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState(false);
  const openDrawer = useCallback(() => setMobileDrawerOpen(true), []);
  const closeDrawer = useCallback(() => setMobileDrawerOpen(false), []);
  // Close it after a route change (only when the path actually changes, not on every render).
  useEffect(() => {
    setMobileDrawerOpen(false);
  }, [pathname]);

  // Authentication guard: redirect to /login if unauthenticated
  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.replace('/login');
    }
  }, [isLoading, isAuthenticated, router]);

  // Loading state while verifying in-memory EdDSA token / session
  if (isLoading) {
    return (
      <div className="flex h-screen w-full items-center justify-center bg-[#0b0c0b] bg-dotted-grid">
        <div className="flex flex-col items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#d2f84b]/10 border border-[#d2f84b]">
            <span className="h-3 w-3 rounded-full bg-[#d2f84b]" />
          </div>
          <span className="font-mono text-xs uppercase tracking-widest text-neutral-400">
            SECURE GATEWAY INITIALIZING...
          </span>
        </div>
      </div>
    );
  }

  return (
    <div
      className={cn(
        'h-dvh w-full overflow-hidden bg-[#0b0c0b] bg-dotted-grid text-neutral-100 flex flex-col px-3 pt-2 sm:px-4 lg:px-5 lg:pt-3 antialiased selection:bg-[#d2f84b] selection:text-[#0a0b0a]',
        className,
      )}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[70] focus:rounded-xl focus:bg-[#d2f84b] focus:px-4 focus:py-2 focus:text-sm focus:font-bold focus:text-black"
      >
        Skip to main content
      </a>
      {/* Global Top Header */}
      <TopHeader
        onOpenMobileDrawer={openDrawer}
        mobileDrawerOpen={mobileDrawerOpen}
        mobileDrawerId={MOBILE_NAV_ID}
      />

      {/* Main Grid Frame: Left Sidebar + Page Content Canvas */}
      <div className="flex flex-1 min-h-0 gap-3 sm:gap-4 lg:gap-5 mt-1 overflow-hidden">
        {/* Left Sidebar (Icon-Only Navigation, hidden on small screens) */}
        <Sidebar className="hidden lg:flex h-full" />

        {/* Page Content Viewport */}
        <main
          id="main-content"
          role="main"
          tabIndex={0}
          className="flex-1 h-full min-h-0 overflow-y-auto overflow-x-hidden min-w-0 pr-1 pb-6 scroll-smooth"
        >
          {denied ? (
            <div
              className="flex min-h-[60vh] flex-col items-center justify-center gap-3 rounded-2xl border border-[#242724] bg-[#141614] p-8 text-center"
              role="alert"
            >
              <ShieldOff className="h-8 w-8 text-[#e8b84c]" />
              <h2 className="text-lg font-bold text-white">Access restricted</h2>
              <p className="max-w-md text-xs text-neutral-400">
                {navItem?.title} requires the {navItem?.requiredRoles?.join(' or ')} role. You are
                signed in as {user?.role}. The API enforces the same rule.
              </p>
              <Link
                href="/overview"
                className="rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c]"
              >
                Back to Overview
              </Link>
            </div>
          ) : (
            children
          )}
        </main>
      </div>

      {/* Responsive Mobile Navigation Drawer */}
      <MobileDrawer open={mobileDrawerOpen} onClose={closeDrawer} />
    </div>
  );
}
