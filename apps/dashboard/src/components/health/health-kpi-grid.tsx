'use client';

import React from 'react';
import { Layers, Activity, UploadCloud, Clock } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import { cn } from '../../lib/utils';
import type { HealthKpiMetrics } from '../../lib/types/domain';

export interface HealthKpiGridProps {
  metrics: HealthKpiMetrics;
  className?: string;
}

export function HealthKpiGrid({ metrics, className }: HealthKpiGridProps) {
  return (
    <div className={cn('grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4', className)}>
      <KpiCard
        title="System Uptime"
        value={metrics.uptimeLabel}
        change={metrics.uptimeChange}
        changeHint={
          metrics.uptimeSince
            ? `Share of health samples with every service healthy, last 7 days (sampling since ${metrics.uptimeSince.slice(0, 16).replace('T', ' ')} UTC)`
            : 'No health samples recorded yet'
        }
        icon={Layers}
      />
      <KpiCard
        title="Service Health"
        value={metrics.healthyServicesRatio}
        change={metrics.healthyServicesStatus}
        icon={Activity}
      />
      <KpiCard
        title="Processing Rate"
        value={`${metrics.processingRateLabel} /min`}
        change={metrics.processingRateChange}
        changeHint="Scans completed per minute over the last hour vs the hour before"
        icon={UploadCloud}
      />
      <KpiCard
        title="Avg. Scan Time"
        value={metrics.avgScanTimeLabel}
        change={metrics.avgScanTimeChange}
        changeHint={`Mean claim-to-finish time of ${metrics.scansLast24h} scan(s) in the last 24 h vs the 24 h before`}
        icon={Clock}
      />
    </div>
  );
}
