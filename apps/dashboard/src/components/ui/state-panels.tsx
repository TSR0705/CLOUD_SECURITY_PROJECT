'use client';

import React from 'react';
import { AlertTriangle, Loader2, RotateCw } from 'lucide-react';
import { cn } from '../../lib/utils';
import { errorMessage } from '../../lib/api/client';

export function LoadingBlock({
  label = 'Loading live data…',
  className,
  height = 160,
}: {
  label?: string;
  className?: string;
  height?: number;
}) {
  return (
    <div
      className={cn(
        'flex min-h-[var(--loading-h)] items-center justify-center gap-2 rounded-2xl border border-[#242724] bg-[#141614] text-xs text-neutral-400',
        // A page-level placeholder stands in for KPI cards and charts that stack into a very tall
        // column on phones. Filling most of the screen there keeps the content below it out of view
        // until the data arrives, so nothing visible jumps (measured CLS on phones was 0.2-0.33).
        height >= 300 && 'max-sm:min-h-[85dvh]',
        className,
      )}
      style={{ '--loading-h': `${height}px` } as React.CSSProperties}
      role="status"
    >
      <Loader2 className="h-4 w-4 animate-spin text-[#d2f84b]" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBlock({
  error,
  onRetry,
  className,
}: {
  error: unknown;
  onRetry?: () => void;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center gap-3 rounded-2xl border border-red-900/50 bg-[#1a1111] p-6 text-center',
        className,
      )}
      role="alert"
    >
      <AlertTriangle className="h-5 w-5 text-red-400" />
      <div className="text-sm font-semibold text-white">Could not load data from the gateway</div>
      <div className="max-w-xl text-xs text-neutral-400">{errorMessage(error)}</div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-xl border border-[#2a2c2a] bg-[#191b19] px-3 py-1.5 text-xs text-neutral-200 hover:text-white cursor-pointer"
        >
          <RotateCw className="h-3.5 w-3.5" /> Retry
        </button>
      )}
    </div>
  );
}

export function EmptyRow({ colSpan, children }: { colSpan: number; children: React.ReactNode }) {
  return (
    <tr>
      <td colSpan={colSpan} className="py-10 text-center text-xs text-neutral-500">
        {children}
      </td>
    </tr>
  );
}
