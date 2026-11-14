'use client';

import React from 'react';
import { MoreVertical } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface UploadActivityChartProps {
  className?: string | undefined;
}

export function UploadActivityChart({ className }: UploadActivityChartProps) {
  // 7 Month Bars accurately calibrated to the reference image
  const data = [
    { month: 'Jun', height: 46 },
    { month: 'Jul', height: 30 },
    { month: 'Aug', height: 66 },
    { month: 'Sep', height: 43 },
    { month: 'Oct', height: 100, isPeak: true },
    { month: 'Nov', height: 65 },
    { month: 'Dec', height: 45 },
  ];

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      {/* Header */}
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white tracking-tight">Upload Activity</h3>
        <button
          type="button"
          aria-label="Upload activity options"
          className="text-neutral-500 hover:text-white transition-colors"
        >
          <MoreVertical className="h-4 w-4" />
        </button>
      </div>

      {/* Bar Chart Area */}
      <div className="relative mt-8 flex h-36 items-end justify-between gap-2 px-1">
        {data.map((item) => (
          <div key={item.month} className="relative flex flex-1 flex-col items-center">
            {/* Peak Indicator Pill above October */}
            {item.isPeak && (
              <div className="absolute -top-7 rounded-full bg-[#d2f84b] px-2.5 py-0.5 text-[10px] font-extrabold text-black">
                +78%
              </div>
            )}

            {/* Column Bar */}
            <div
              style={{ height: `${item.height}%` }}
              className={cn(
                'group relative w-full max-w-[34px] rounded-t-sm transition-all duration-300',
                item.isPeak
                  ? 'bg-gradient-to-t from-transparent via-[#d2f84b]/18 to-[#d2f84b]/38'
                  : 'bg-gradient-to-t from-transparent via-[#d2f84b]/8 to-[#d2f84b]/20 hover:to-[#d2f84b]/30',
              )}
            >
              {/* Neon-Lime Solid Top Edge Cap */}
              <div
                className={cn(
                  'h-1 w-full rounded-t-sm transition-colors',
                  item.isPeak ? 'bg-[#f4f6e0]' : 'bg-[#f0f5cf]/90',
                )}
              />
            </div>

            {/* Month Label */}
            <span className="mt-3 text-xs font-medium text-neutral-400">{item.month}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
