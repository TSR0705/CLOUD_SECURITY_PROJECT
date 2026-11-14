'use client';

import React from 'react';
import type { ComponentType } from 'react';
import { cn } from '../../lib/utils';

export interface KpiCardProps {
  title: string;
  value: string | number;
  change: string;
  icon: ComponentType<{ className?: string }>;
  className?: string | undefined;
}

export function KpiCard({ title, value, change, icon: Icon, className }: KpiCardProps) {
  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl bg-[#d2f84b] p-5 text-black select-none',
        className,
      )}
    >
      {/* Top Header: Icon + Title */}
      <div className="flex items-center gap-2">
        <Icon className="h-5 w-5 text-black stroke-[2.25]" />
        <span className="text-xs font-semibold text-black tracking-tight">{title}</span>
      </div>

      {/* Bottom Row: Big Value + Trend Pill */}
      <div className="mt-4 flex items-baseline justify-between gap-2">
        <span className="text-3xl font-extrabold tracking-tight text-black">{value}</span>
        <span className="rounded-full bg-black px-2.5 py-0.5 text-[11px] font-bold text-white shadow-xs">
          {change}
        </span>
      </div>
    </div>
  );
}
