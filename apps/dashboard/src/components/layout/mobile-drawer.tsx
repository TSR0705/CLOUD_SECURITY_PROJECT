'use client';

import React from 'react';
import { usePathname } from 'next/navigation';
import { LogOut } from 'lucide-react';
import { NAVIGATION_GROUPS } from '../../lib/constants/navigation';
import { useAuth } from '../../lib/auth/context';
import { DrawerBrand, DrawerLink, NavDrawer } from './nav-drawer';

export const MOBILE_NAV_ID = 'mobile-navigation';

export interface MobileDrawerProps {
  open: boolean;
  onClose: () => void;
}

/** Operator dashboard navigation for viewports below `lg` (the icon sidebar is hidden there). */
export function MobileDrawer({ open, onClose }: MobileDrawerProps) {
  const pathname = usePathname();
  const { hasRole, logout } = useAuth();

  return (
    <NavDrawer
      id={MOBILE_NAV_ID}
      open={open}
      onClose={onClose}
      label="Main navigation"
      header={<DrawerBrand title="Secure Upload Gateway" />}
      footer={
        <button
          type="button"
          onClick={() => {
            onClose();
            void logout();
          }}
          className="flex min-h-11 w-full items-center gap-2.5 rounded-xl px-3 text-sm font-medium text-red-400 transition-colors hover:bg-[#201515] hover:text-red-300 cursor-pointer"
        >
          <LogOut className="h-4 w-4" />
          <span>Sign Out of Console</span>
        </button>
      }
    >
      <div className="space-y-5">
        {NAVIGATION_GROUPS.map((group) => {
          const visibleItems = group.items.filter((item) => hasRole(item.requiredRoles));
          if (visibleItems.length === 0) return null;
          return (
            <div key={group.id} className="space-y-1" role="group" aria-label={group.title}>
              <div className="px-2 pb-1 font-mono text-[10px] font-semibold uppercase tracking-wider text-neutral-500">
                {group.title}
              </div>
              {visibleItems.map((item) => (
                <DrawerLink
                  key={item.id}
                  href={item.href}
                  icon={item.icon}
                  active={pathname === item.href || pathname.startsWith(`${item.href}/`)}
                  onNavigate={onClose}
                >
                  {item.title}
                </DrawerLink>
              ))}
            </div>
          );
        })}
      </div>
    </NavDrawer>
  );
}
