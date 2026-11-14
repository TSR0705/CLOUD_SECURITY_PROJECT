'use client';

import React from 'react';
import { Layers, ShieldCheck, AlertTriangle, Ban } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { SummaryMetrics } from '../../lib/types/files';
import { CANONICAL_SUMMARY_METRICS } from '../../lib/data/fixtures';

export interface FileMetricsCardsProps {
  /** Summary telemetry metrics containing counts and percentage trends */
  metrics?: SummaryMetrics | null;
  /** Whether metrics are actively loading / refreshing */
  isLoading?: boolean;
  /** Optional custom container class name */
  className?: string;
}

export function FileMetricsCards({ metrics, isLoading = false, className }: FileMetricsCardsProps) {
  const currentMetrics = metrics || CANONICAL_SUMMARY_METRICS;

  const cards = [
    {
      id: 'total',
      label: 'Total Files',
      value: currentMetrics.totalFiles,
      change: currentMetrics.totalChange,
      icon: Layers,
    },
    {
      id: 'clean',
      label: 'Clean Files',
      value: currentMetrics.cleanFiles,
      change: currentMetrics.cleanChange,
      icon: ShieldCheck,
    },
    {
      id: 'quarantined',
      label: 'Quarantined',
      value: currentMetrics.quarantinedFiles,
      change: currentMetrics.quarantinedChange,
      icon: AlertTriangle,
    },
    {
      id: 'blocked',
      label: 'Blocked Files',
      value: currentMetrics.blockedFiles,
      change: currentMetrics.blockedChange,
      icon: Ban,
    },
  ];

  if (isLoading) {
    return (
      <div
        className={cn('grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4', className)}
        data-testid="file-metrics-skeleton"
      >
        {[1, 2, 3, 4].map((i) => (
          <div
            key={i}
            className="h-[108px] rounded-2xl bg-[#d2f84b]/20 border border-[#d2f84b]/30 p-5 animate-pulse"
          />
        ))}
      </div>
    );
  }

  return (
    <div
      className={cn('grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4', className)}
      data-testid="file-metrics-cards"
    >
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.id}
            data-testid={`metric-card-${card.id}`}
            className="rounded-2xl bg-[#d2f84b] text-[#0a0b0a] p-5 flex flex-col justify-between shadow-xs transition-transform duration-150 hover:scale-[1.01] select-none"
          >
            {/* Top row: Icon + Label */}
            <div className="flex items-center gap-2.5">
              <Icon className="h-5 w-5 text-[#0a0b0a] shrink-0 stroke-[2]" />
              <span className="text-sm font-semibold tracking-tight text-[#0a0b0a]">
                {card.label}
              </span>
            </div>

            {/* Bottom row: Large Number + Trend Pill */}
            <div className="flex items-baseline justify-between mt-4">
              <span className="text-3xl font-extrabold tracking-tight text-[#0a0b0a] tabular-nums">
                {card.value.toLocaleString()}
              </span>
              <span className="rounded-full bg-[#0a0b0a] text-[#d2f84b] text-xs font-bold font-mono px-2.5 py-0.5 tabular-nums">
                {card.change}
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
