'use client';

import React from 'react';
import { Shield, AlertTriangle, Layers, Bug } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import type { ThreatKpiMetrics } from '../../lib/types/domain';

export interface ThreatMetricsCardsProps {
  metrics: ThreatKpiMetrics;
}

export function ThreatMetricsCards({ metrics }: ThreatMetricsCardsProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-5">
      <KpiCard
        title="Files Scanned"
        value={metrics.filesScanned.toLocaleString()}
        change={metrics.filesScannedChange}
        icon={Shield}
      />
      <KpiCard
        title="Threats Detected"
        value={metrics.threatsDetected.toLocaleString()}
        change={metrics.threatsDetectedChange}
        icon={AlertTriangle}
      />
      <KpiCard
        title="YARA Matches"
        value={metrics.yaraMatches.toLocaleString()}
        change={metrics.yaraMatchesChange}
        icon={Layers}
      />
      <KpiCard
        title="Malware Detected"
        value={metrics.malwareDetected.toLocaleString()}
        change={metrics.malwareDetectedChange}
        icon={Bug}
      />
    </div>
  );
}
