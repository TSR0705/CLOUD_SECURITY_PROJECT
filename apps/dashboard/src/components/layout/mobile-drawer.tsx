'use client';

import React, { useEffect } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { X, LogOut } from 'lucide-react';
import { NAVIGATION_GROUPS } from '../../lib/constants/navigation';
import { useAuth } from '../../lib/auth/context';
import { cn } from '../../lib/utils';

export interface MobileDrawerProps {
  open: boolean;
  onClose: () => void;
}

export function MobileDrawer({ open, onClose }: MobileDrawerProps) {
  const pathname = usePathname();
  const { hasRole, logout } = useAuth();

  // Close drawer on path change
  useEffect(() => {
    onClose();
  }, [pathname, onClose]);

  // Close drawer on Escape key
  useEffect(() => {
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    if (open) {
      window.addEventListener('keydown', handleKeyDown);
      return () => window.removeEventListener('keydown', handleKeyDown);
    }
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 lg:hidden">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/70 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Drawer Panel */}
      <div className="fixed inset-y-0 left-0 flex w-[280px] flex-col border-r border-[#242724] bg-[#0f110f] shadow-2xl animate-in slide-in-from-left duration-200">
        {/* Brand Header */}
        <div className="flex h-16 items-center justify-between border-b border-[#242724] px-4">
          <div className="flex items-center gap-2.5">
            <svg
              width="24"
              height="24"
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
            </svg>
            <span className="text-sm font-semibold tracking-tight text-white">
              Secure Upload Gateway
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-neutral-400 hover:bg-[#1c1f1c] hover:text-white"
            aria-label="Close navigation drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 12 Navigation Items in 4 Groups */}
        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAVIGATION_GROUPS.map((group) => {
            const visibleItems = group.items.filter((item) => hasRole(item.requiredRoles));
            if (visibleItems.length === 0) return null;

            return (
              <div key={group.id} className="space-y-1">
                <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500 font-mono">
                  {group.title}
                </div>
                {visibleItems.map((item) => {
                  const Icon = item.icon;
                  const isActive = pathname === item.href || pathname.startsWith(`${item.href}/`);
                  return (
                    <Link
                      key={item.id}
                      href={item.href}
                      onClick={onClose}
                      className={cn(
                        'flex h-10 items-center gap-3 rounded-xl px-3 text-xs font-medium transition-all duration-150',
                        isActive
                          ? 'bg-[#d2f84b] text-[#0a0b0a] font-semibold'
                          : 'text-neutral-400 hover:bg-[#181a18] hover:text-white',
                      )}
                    >
                      <Icon className={cn('h-4 w-4 shrink-0', isActive ? 'text-[#0a0b0a]' : '')} />
                      <span className="truncate">{item.title}</span>
                    </Link>
                  );
                })}
              </div>
            );
          })}
        </div>

        {/* Bottom Sign Out */}
        <div className="border-t border-[#242724] p-3">
          <button
            type="button"
            onClick={() => {
              onClose();
              void logout();
            }}
            className="flex w-full items-center gap-2.5 rounded-xl px-3 py-2.5 text-xs font-medium text-red-400 hover:text-red-300 hover:bg-[#201515] transition-colors cursor-pointer"
          >
            <LogOut className="h-4 w-4" />
            <span>Sign Out of Console</span>
          </button>
        </div>
      </div>
    </div>
  );
}
