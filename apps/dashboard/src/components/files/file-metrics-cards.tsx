'use client';

import React from 'react';
import { Layers, ShieldCheck, AlertTriangle, Ban } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { SummaryMetrics } from '../../lib/types/files';

export interface FileMetricsCardsProps {
  /** Summary telemetry metrics containing counts and percentage trends */
  metrics?: SummaryMetrics | null;
  /** Whether metrics are actively loading / refreshing */
  isLoading?: boolean;
  /** Optional custom container class name */
  className?: string;
}

const EMPTY: SummaryMetrics = {
  totalFiles: 0,
  cleanFiles: 0,
  quarantinedFiles: 0,
  blockedFiles: 0,
  totalChange: '—',
  cleanChange: '—',
  quarantinedChange: '—',
  blockedChange: '—',
};

export function FileMetricsCards({ metrics, isLoading = false, className }: FileMetricsCardsProps) {
  const currentMetrics = metrics ?? EMPTY;

  const cards = [
    {
      id: 'total',
      hint: 'All uploaded files that are not deleted (= Clean + Quarantined)',
      label: 'Total Files',
      value: currentMetrics.totalFiles,
      change: currentMetrics.totalChange,
      icon: Layers,
    },
    {
      id: 'clean',
      hint: 'Promoted to trusted storage after an ALLOW decision',
      label: 'Clean Files',
      value: currentMetrics.cleanFiles,
      change: currentMetrics.cleanChange,
      icon: ShieldCheck,
    },
    {
      id: 'quarantined',
      hint: 'Held in the quarantine zone and never promoted: scanning, in review, error or blocked',
      label: 'Quarantined',
      value: currentMetrics.quarantinedFiles,
      change: currentMetrics.quarantinedChange,
      icon: AlertTriangle,
    },
    {
      id: 'blocked',
      hint: 'Blocked by a security decision; kept in quarantine, so also counted in Quarantined',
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
            title={card.hint}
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
              <span
                className="rounded-full bg-[#0a0b0a] text-[#d2f84b] text-xs font-bold font-mono px-2.5 py-0.5 tabular-nums"
                title={currentMetrics.changeBasis ?? 'Change vs the previous period'}
              >
                {card.change}
              </span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
