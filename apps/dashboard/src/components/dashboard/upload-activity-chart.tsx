'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { cn } from '../../lib/utils';
import type { SeriesPoint } from '../../lib/types/domain';

export interface UploadActivityChartProps {
  /** Uploads per calendar month (UTC), oldest first — from GET /api/v1/dashboard/overview. */
  months: SeriesPoint[];
  className?: string | undefined;
  onRefresh?: (() => void) | undefined;
}

export function UploadActivityChart({ months, className, onRefresh }: UploadActivityChartProps) {
  const max = Math.max(0, ...months.map((m) => m.value));
  const peakIndex = max > 0 ? months.findIndex((m) => m.value === max) : -1;
  // Badge on the peak month: change vs the month before it (only when that month had uploads).
  const prev = peakIndex > 0 ? months[peakIndex - 1]!.value : 0;
  const peakBadge =
    peakIndex < 0
      ? null
      : prev > 0
        ? `${max >= prev ? '+' : ''}${Math.round(((max - prev) / prev) * 100)}%`
        : max.toLocaleString();
  const total = months.reduce((a, m) => a + m.value, 0);

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white tracking-tight">Upload Activity</h3>
        <ChartMenu
          label="Upload Activity"
          onRefresh={onRefresh}
          columns={['Month (UTC)', 'Uploads']}
          rows={months.map((m) => [m.label, m.value])}
        />
      </div>

      {total === 0 ? (
        <div className="mt-8 flex h-36 items-center justify-center text-xs text-neutral-500">
          No uploads in the last 7 months
        </div>
      ) : (
        <div className="relative mt-8 flex h-36 items-end justify-between gap-2 px-1">
          {months.map((item, i) => {
            const isPeak = i === peakIndex;
            const height = max > 0 ? Math.max(item.value > 0 ? 6 : 2, (item.value / max) * 100) : 2;
            return (
              <div
                key={`${item.label}-${i}`}
                className="relative flex h-full flex-1 flex-col items-center justify-end"
              >
                {isPeak && peakBadge && (
                  <div
                    className="absolute -top-7 rounded-full bg-[#d2f84b] px-2.5 py-0.5 text-[10px] font-extrabold text-black whitespace-nowrap"
                    title={
                      prev > 0
                        ? `Peak month vs ${months[i - 1]!.label}`
                        : 'Uploads in the peak month'
                    }
                  >
                    {peakBadge}
                  </div>
                )}
                <div
                  style={{ height: `${height}%` }}
                  title={`${item.label}: ${item.value.toLocaleString()} upload(s)`}
                  className={cn(
                    'group relative w-full max-w-[34px] rounded-t-sm transition-all duration-300',
                    isPeak
                      ? 'bg-gradient-to-t from-transparent via-[#d2f84b]/18 to-[#d2f84b]/38'
                      : 'bg-gradient-to-t from-transparent via-[#d2f84b]/8 to-[#d2f84b]/20 hover:to-[#d2f84b]/30',
                  )}
                >
                  <div
                    className={cn(
                      'h-1 w-full rounded-t-sm transition-colors',
                      isPeak ? 'bg-[#f4f6e0]' : 'bg-[#f0f5cf]/90',
                    )}
                  />
                </div>
                <span className="mt-3 text-xs font-medium text-neutral-400">{item.label}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
