'use client';

import React from 'react';
import { MoreVertical } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface ProcessingOperationsChartProps {
  totalOperations?: number | undefined;
  className?: string | undefined;
}

export function ProcessingOperationsChart({
  totalOperations = 750,
  className,
}: ProcessingOperationsChartProps) {
  // 32 bars matching reference: 14 flat white bars, 18 ascending neon-lime bars
  const flatBarsCount = 14;
  const risingBarsCount = 18;

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      {/* Header */}
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white tracking-tight">Processing Operations</h3>
        <button
          type="button"
          aria-label="Processing operations options"
          className="text-neutral-500 hover:text-white transition-colors"
        >
          <MoreVertical className="h-4 w-4" />
        </button>
      </div>

      {/* Primary Value */}
      <div className="mt-1 text-3xl font-extrabold tracking-tight text-white">
        {totalOperations.toLocaleString()}
      </div>

      {/* High-Density Histogram Bar Strip */}
      <div className="relative mt-8 flex h-32 items-end justify-between gap-1 px-1">
        {/* Flat White Zone (35%) */}
        <div className="relative flex items-end gap-1">
          {/* 35% Label above transition */}
          <span className="absolute -top-6 right-0 text-xs font-bold text-neutral-300">35%</span>

          {Array.from({ length: flatBarsCount }).map((_, i) => (
            <div
              key={`flat-${i}`}
              className="w-1.5 rounded-xs bg-white/95"
              style={{ height: '14px' }}
            />
          ))}
        </div>

        {/* Rising Neon-Lime Zone (65%) */}
        <div className="relative flex flex-1 items-end gap-1">
          {/* 65% Label & Apex Dot above rightmost bar */}
          <div className="absolute -top-6 right-0 flex items-center gap-1.5">
            <span className="text-xs font-bold text-white">65%</span>
            <span className="h-2 w-2 rounded-full bg-[#d2f84b]" />
          </div>

          {Array.from({ length: risingBarsCount }).map((_, i) => {
            // Ascending parabolic curve from 18px to 96px
            const progress = (i + 1) / risingBarsCount;
            const barHeight = Math.round(18 + Math.pow(progress, 1.7) * 78);

            return (
              <div
                key={`rise-${i}`}
                className="w-1.5 rounded-xs bg-[#d2f84b] transition-colors"
                style={{ height: `${barHeight}px` }}
              />
            );
          })}
        </div>
      </div>
    </div>
  );
}
