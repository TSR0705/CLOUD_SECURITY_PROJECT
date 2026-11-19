'use client';

import React from 'react';
import type { NavGroup, UserRole } from '../../types/navigation';
import { SidebarItem } from './sidebar-item';

export interface SidebarGroupProps {
  group: NavGroup;
  pathname: string;
  hasRole?: ((roles?: UserRole[]) => boolean) | undefined;
  onItemClick?: (() => void) | undefined;
  showDivider?: boolean | undefined;
}

export function SidebarGroup({
  group,
  pathname,
  hasRole,
  onItemClick,
  showDivider = false,
}: SidebarGroupProps) {
  const visibleItems = group.items.filter((item) => {
    if (!hasRole || !item.requiredRoles || item.requiredRoles.length === 0) return true;
    return hasRole(item.requiredRoles);
  });

  if (visibleItems.length === 0) return null;

  return (
    <div
      className="flex flex-col items-center gap-2 shrink-0"
      role="group"
      aria-label={group.title}
    >
      {showDivider && <div className="w-6 h-[1px] bg-[#222522] my-1 mx-auto" aria-hidden="true" />}
      {visibleItems.map((item) => {
        const isActive = pathname === item.href || pathname.startsWith(`${item.href}/`);
        const itemProps: React.ComponentProps<typeof SidebarItem> = {
          item,
          isActive,
        };
        if (group.title) {
          itemProps.groupTitle = group.title;
        }
        if (onItemClick) {
          itemProps.onClick = onItemClick;
        }
        return <SidebarItem key={item.id} {...itemProps} />;
      })}
    </div>
  );
}
