'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { cn } from '../../lib/utils';
import type { SeriesPoint } from '../../lib/types/domain';

export interface ProcessingOperationsChartProps {
  /** Daily pipeline operations (finished scan jobs + decisions + promotions), oldest first. */
  series: SeriesPoint[];
  total: number;
  className?: string | undefined;
  onRefresh?: (() => void) | undefined;
}

/** The earliest 14 days are drawn white and the most recent days lime; the labels are each zone's real share. */
const EARLY_DAYS = 14;

export function ProcessingOperationsChart({
  series,
  total,
  className,
  onRefresh,
}: ProcessingOperationsChartProps) {
  const early = series.slice(0, Math.min(EARLY_DAYS, series.length));
  const recent = series.slice(early.length);
  const earlySum = early.reduce((a, p) => a + p.value, 0);
  const recentSum = recent.reduce((a, p) => a + p.value, 0);
  const sum = earlySum + recentSum;
  const earlyShare = sum > 0 ? Math.round((earlySum / sum) * 100) : 0;
  const recentShare = sum > 0 ? 100 - earlyShare : 0;
  const max = Math.max(1, ...series.map((p) => p.value));
  const h = (v: number) => Math.round(6 + (v / max) * 90);

  const bar = (p: SeriesPoint, i: number, color: string) => (
    <div
      key={`${p.label}-${i}`}
      className={cn('w-1.5 min-w-px shrink rounded-xs transition-colors', color)}
      style={{ height: `${p.value > 0 ? h(p.value) : 3}px` }}
      title={`${p.label}: ${p.value.toLocaleString()} operation(s)`}
    />
  );

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-white tracking-tight">Processing Operations</h2>
        <ChartMenu
          label="Processing Operations"
          onRefresh={onRefresh}
          columns={['Day (UTC)', 'Scans finished + decisions + promotions']}
          rows={series.map((p) => [p.label, p.value])}
        />
      </div>

      <div
        className="mt-1 text-3xl font-extrabold tracking-tight text-white"
        title="Scan jobs finished, security decisions and trusted-storage promotions over the last 32 days"
      >
        {total.toLocaleString()}
      </div>
      <div className="text-[11px] text-neutral-500">
        pipeline operations · last {series.length} days
      </div>

      <div className="relative mt-8 flex h-32 min-w-0 items-end justify-between gap-0.5 px-1 sm:gap-1">
        <div className="relative flex min-w-0 items-end gap-0.5 sm:gap-1">
          <span
            className="absolute -top-6 right-0 text-xs font-bold text-neutral-300"
            title={`Share of operations in the first ${early.length} days`}
          >
            {sum > 0 ? `${earlyShare}%` : '—'}
          </span>
          {early.map((p, i) => bar(p, i, 'bg-white/95'))}
        </div>
        <div className="relative flex min-w-0 flex-1 items-end justify-end gap-0.5 sm:gap-1">
          <div
            className="absolute -top-6 right-0 flex items-center gap-1.5"
            title={`Share of operations in the last ${recent.length} days`}
          >
            <span className="text-xs font-bold text-white">
              {sum > 0 ? `${recentShare}%` : '—'}
            </span>
            <span className="h-2 w-2 rounded-full bg-[#d2f84b]" />
          </div>
          {recent.map((p, i) => bar(p, i, 'bg-[#d2f84b]'))}
        </div>
      </div>
    </div>
  );
}
