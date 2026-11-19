'use client';

import React from 'react';
import { Layers, HardDrive, ShieldCheck } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import type { StorageKpiMetrics } from '../../lib/types/domain';

export interface StorageKpiCardsProps {
  metrics: StorageKpiMetrics;
}

export function StorageKpiCards({ metrics }: StorageKpiCardsProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-5">
      <KpiCard
        title="Trusted Files"
        value={metrics.trustedFiles.toLocaleString()}
        change={metrics.trustedFilesChange}
        icon={Layers}
      />
      <KpiCard
        title="Storage Used"
        value={metrics.storageUsedLabel}
        change={`${metrics.storageUsedPercent}%`}
        changeHint="Share of the configured storage quota (Settings → Storage)"
        icon={HardDrive}
      />
      <KpiCard
        title="Total Versions"
        value={metrics.totalVersions.toLocaleString()}
        change={metrics.totalVersionsChange}
        icon={Layers}
      />
      <KpiCard
        title="Integrity Verified"
        value={metrics.integrityVerifiedCount.toLocaleString()}
        change={`${metrics.integrityVerifiedPercent}%`}
        changeHint={`${metrics.integrityCheckedCount} checked · ${metrics.integrityFailedCount} failed — share of trusted files whose latest check passed`}
        icon={ShieldCheck}
      />
    </div>
  );
}
