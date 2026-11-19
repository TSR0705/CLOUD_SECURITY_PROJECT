'use client';

import React from 'react';
import Link from 'next/link';
import type { NavItem } from '../../types/navigation';
import { Tooltip } from '../ui/tooltip';
import { cn } from '../../lib/utils';

export interface SidebarItemProps {
  item: NavItem;
  isActive: boolean;
  groupTitle?: string | undefined;
  onClick?: (() => void) | undefined;
  className?: string | undefined;
}

export function SidebarItem({ item, isActive, groupTitle, onClick, className }: SidebarItemProps) {
  const Icon = item.icon;

  const linkProps: React.ComponentProps<typeof Link> = {
    href: item.href,
    'aria-label': `${item.title}${groupTitle ? ` (${groupTitle})` : ''}`,
    className: cn(
      'group relative flex h-10 w-10 shrink-0 items-center justify-center rounded-xl transition-all duration-150 outline-none select-none',
      isActive
        ? 'bg-[#d2f84b] border border-[#d2f84b] text-[#0a0b0a] font-semibold'
        : 'bg-[#141514] border border-[#222522] text-neutral-400 hover:text-white hover:bg-[#1a1d1a] hover:border-[#303430]',
      className,
    ),
  };

  if (isActive) {
    linkProps['aria-current'] = 'page';
  }
  if (onClick) {
    linkProps.onClick = onClick;
  }

  const content = (
    <Link {...linkProps}>
      <Icon
        className={cn(
          'h-5 w-5 shrink-0 transition-transform duration-150 group-hover:scale-105',
          isActive ? 'text-[#0a0b0a] stroke-[2.25]' : 'stroke-[1.75]',
        )}
      />
      {item.badge !== undefined && !isActive && (
        <span className="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-[#d2f84b]" />
      )}
    </Link>
  );

  return (
    <Tooltip
      content={
        <div className="flex flex-col gap-0.5">
          <span className="font-medium text-white">{item.title}</span>
          {groupTitle && (
            <span className="text-[10px] text-neutral-400 font-mono tracking-wide uppercase">
              {groupTitle}
            </span>
          )}
        </div>
      }
      side="right"
    >
      {content}
    </Tooltip>
  );
}
