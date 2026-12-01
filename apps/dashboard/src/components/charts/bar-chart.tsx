'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface BarChartItem {
  label: string;
  value: number;
  color?: string | undefined;
  percentage?: string | undefined;
}

export interface BarChartProps {
  data: BarChartItem[];
  peakIndex?: number | undefined;
  peakLabel?: string | undefined;
  height?: number | undefined;
  className?: string | undefined;
}

export function BarChart({ data, peakIndex, peakLabel, height = 140, className }: BarChartProps) {
  if (!data || data.length === 0) {
    return (
      <div
        className={cn(
          'flex items-center justify-center text-xs text-neutral-500 font-mono',
          className,
        )}
        style={{ height: `${height}px` }}
      >
        No chart data available
      </div>
    );
  }

  const maxValue = Math.max(...data.map((d) => d.value), 1);

  // Auto-detect peak index if not specified
  let effectivePeakIndex = peakIndex;
  if (effectivePeakIndex === undefined && peakLabel !== undefined) {
    let maxIdx = 0;
    for (let i = 1; i < data.length; i++) {
      if (data[i]!.value > data[maxIdx]!.value) {
        maxIdx = i;
      }
    }
    effectivePeakIndex = maxIdx;
  }

  return (
    <div
      className={cn(
        'relative flex items-end justify-between gap-2 px-1 select-none pt-8 pb-6',
        className,
      )}
      style={{ height: `${height}px` }}
    >
      {data.map((item, idx) => {
        const isPeak = effectivePeakIndex === idx;
        const pctHeight = Math.max(6, Math.min(100, Math.round((item.value / maxValue) * 100)));

        return (
          <div
            key={`${item.label}-${idx}`}
            className="flex-1 flex flex-col items-center h-full justify-end min-w-0"
          >
            {/* Bar Track Container */}
            <div className="relative w-full max-w-[34px] flex items-end justify-center h-full">
              {/* Peak Indicator Pill */}
              {isPeak && (
                <div className="absolute -top-7 left-1/2 -translate-x-1/2 rounded-full bg-[#d2f84b] px-2 py-0.5 text-[10px] font-extrabold text-black whitespace-nowrap z-10">
                  {peakLabel ?? item.percentage ?? `+${pctHeight}%`}
                </div>
              )}

              {/* Direct Percentage Label (when item.percentage provided and not isPeak) */}
              {!isPeak && item.percentage && (
                <span className="absolute -top-5 left-1/2 -translate-x-1/2 text-[10px] font-bold text-neutral-300 whitespace-nowrap">
                  {item.percentage}
                </span>
              )}

              {/* Column Bar with Top Cap */}
              <div
                className={cn(
                  'w-full rounded-t-sm flex flex-col justify-start transition-all duration-300',
                  !item.color &&
                    (isPeak
                      ? 'bg-gradient-to-t from-transparent via-[#d2f84b]/18 to-[#d2f84b]/38'
                      : 'bg-gradient-to-t from-transparent via-[#d2f84b]/8 to-[#d2f84b]/20 hover:to-[#d2f84b]/30'),
                )}
                style={{
                  height: `${pctHeight}%`,
                  backgroundColor: item.color ? `${item.color}33` : undefined,
                }}
              >
                {/* Top Edge Cap */}
                <div
                  className="h-1 w-full rounded-t-sm flex-shrink-0"
                  style={{
                    backgroundColor: item.color || '#f4f6e0',
                  }}
                />
              </div>
            </div>

            {/* Label Beneath Bar */}
            <span
              className="mt-2 block w-full truncate text-center text-[10px] font-medium text-neutral-400 sm:text-xs"
              title={item.label}
            >
              {item.label}
            </span>
          </div>
        );
      })}
    </div>
  );
}
