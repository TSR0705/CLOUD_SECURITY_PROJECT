'use client';

import React from 'react';
import { usePathname } from 'next/navigation';
import { LogOut, Settings as SettingsIcon } from 'lucide-react';
import { NAVIGATION_GROUPS } from '../../lib/constants/navigation';
import { useAuth } from '../../lib/auth/context';
import { SidebarGroup } from './sidebar-group';
import { SidebarItem } from './sidebar-item';
import { Tooltip } from '../ui/tooltip';
import { cn } from '../../lib/utils';
import type { NavGroup, NavItem } from '../../types/navigation';

export { SidebarItem } from './sidebar-item';
export { SidebarGroup } from './sidebar-group';

export interface SidebarProps {
  className?: string | undefined;
  onItemClick?: (() => void) | undefined;
}

export function Sidebar({ className, onItemClick }: SidebarProps) {
  const pathname = usePathname();
  const { hasRole, logout } = useAuth();

  // Extract Settings from administration group so it can be anchored cleanly at the bottom
  const topGroups: NavGroup[] = NAVIGATION_GROUPS.map((group) => {
    if (group.id === 'administration') {
      return {
        ...group,
        items: group.items.filter((item) => item.id !== 'settings'),
      };
    }
    return group;
  });

  const settingsItem: NavItem = {
    id: 'settings',
    title: 'Settings',
    href: '/settings',
    icon: SettingsIcon,
    description: 'Security console preferences and API endpoints',
  };

  const isSettingsActive = pathname === '/settings' || pathname.startsWith('/settings/');

  const settingsProps: React.ComponentProps<typeof SidebarItem> = {
    item: settingsItem,
    isActive: isSettingsActive,
    groupTitle: 'Administration',
  };
  if (onItemClick) {
    settingsProps.onClick = onItemClick;
  }

  return (
    <aside
      aria-label="Main Navigation"
      className={cn(
        'relative flex flex-col items-center w-14 shrink-0 min-h-0 pt-4 pb-3 select-none z-30',
        className,
      )}
    >
      {/* Top Navigation Groups */}
      <nav
        className="flex flex-1 min-h-0 flex-col items-center gap-2.5 w-full overflow-y-auto overflow-x-hidden no-scrollbar py-1"
        aria-label="Application Sections"
      >
        {topGroups.map((group, index) => {
          const groupProps: React.ComponentProps<typeof SidebarGroup> = {
            group,
            pathname,
            hasRole,
            showDivider: index > 0,
          };
          if (onItemClick) {
            groupProps.onItemClick = onItemClick;
          }
          return <SidebarGroup key={group.id} {...groupProps} />;
        })}
      </nav>

      {/* Bottom Utility Actions (Settings & Logout) */}
      <div className="flex shrink-0 flex-col items-center gap-2 pt-3 mt-2 w-full border-t border-[#222522]">
        <SidebarItem {...settingsProps} />

        <Tooltip
          content={
            <div className="flex flex-col gap-0.5">
              <span className="font-medium text-white">Sign Out</span>
              <span className="text-[10px] text-red-400 font-mono tracking-wide uppercase">
                Terminate Session
              </span>
            </div>
          }
          side="right"
        >
          <button
            type="button"
            onClick={() => void logout()}
            aria-label="Sign out of control plane"
            className="group relative flex h-10 w-10 items-center justify-center rounded-xl bg-[#141514] border border-[#222522] text-neutral-400 hover:text-red-400 hover:bg-[#201515] hover:border-red-900/40 transition-all duration-150 outline-none cursor-pointer"
          >
            <LogOut className="h-5 w-5 shrink-0 stroke-[1.75] transition-transform duration-150 group-hover:scale-105" />
          </button>
        </Tooltip>
      </div>
    </aside>
  );
}
