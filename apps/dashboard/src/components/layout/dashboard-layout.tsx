'use client';

import React, { useState, useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { TopHeader } from './top-header';
import { Sidebar } from './sidebar';
import { MobileDrawer } from './mobile-drawer';
import { useAuth } from '../../lib/auth/context';
import { cn } from '../../lib/utils';

export interface DashboardLayoutProps {
  children: React.ReactNode;
  className?: string | undefined;
}

export function DashboardLayout({ children, className }: DashboardLayoutProps) {
  const { isAuthenticated, isLoading } = useAuth();
  const router = useRouter();
  const [mobileDrawerOpen, setMobileDrawerOpen] = useState(false);

  // Authentication guard: redirect to /login if unauthenticated
  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      router.push('/login');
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
        'min-h-screen w-full bg-[#0b0c0b] bg-dotted-grid text-neutral-100 flex flex-col p-3 sm:p-5 md:p-6 lg:p-7 antialiased selection:bg-[#d2f84b] selection:text-[#0a0b0a]',
        className,
      )}
    >
      {/* Global Top Header */}
      <TopHeader onOpenMobileDrawer={() => setMobileDrawerOpen(true)} />

      {/* Main Grid Frame: Left Sidebar + Page Content Canvas */}
      <div className="flex flex-1 gap-3 sm:gap-5 md:gap-6 lg:gap-7 mt-1.5 sm:mt-2 md:mt-2.5 overflow-hidden">
        {/* Left Sidebar (Icon-Only Navigation, hidden on small screens) */}
        <Sidebar className="hidden lg:flex" />

        {/* Page Content Viewport */}
        <main
          id="main-content"
          role="main"
          className="flex-1 overflow-y-auto overflow-x-hidden min-w-0 pr-0.5"
        >
          {children}
        </main>
      </div>

      {/* Responsive Mobile Navigation Drawer */}
      <MobileDrawer open={mobileDrawerOpen} onClose={() => setMobileDrawerOpen(false)} />
    </div>
  );
}
