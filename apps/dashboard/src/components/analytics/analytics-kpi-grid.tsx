'use client';

import React from 'react';
import { BarChart3, Shield, AlertTriangle, CheckCircle2 } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import type { AnalyticsKpiMetrics } from '../../lib/types/domain';

export interface AnalyticsKpiGridProps {
  metrics: AnalyticsKpiMetrics;
}

export function AnalyticsKpiGrid({ metrics }: AnalyticsKpiGridProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <KpiCard
        title="Total Uploads"
        value={metrics.totalUploads.toLocaleString()}
        change={metrics.totalUploadsChange}
        icon={BarChart3}
      />
      <KpiCard
        title="Clean Files"
        value={metrics.cleanFiles.toLocaleString()}
        change={metrics.cleanFilesChange}
        icon={Shield}
      />
      <KpiCard
        title="Threats Detected"
        value={metrics.threatsDetected.toLocaleString()}
        change={metrics.threatsDetectedChange}
        icon={AlertTriangle}
      />
      <KpiCard
        title="Blocking Rate"
        value={`${metrics.blockingRate}%`}
        change={metrics.blockingRateChange}
        icon={CheckCircle2}
      />
    </div>
  );
}
