'use client';

import React from 'react';
import { Layers, Users, Shield, AlertTriangle } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import type { AuditKpiMetrics } from '../../lib/types/domain';

export interface AuditKpiGridProps {
  metrics: AuditKpiMetrics;
}

export function AuditKpiGrid({ metrics }: AuditKpiGridProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <KpiCard
        title="Total Events"
        value={metrics.totalEvents.toLocaleString()}
        change={metrics.totalEventsChange}
        icon={Layers}
      />
      <KpiCard
        title="User Activities"
        value={metrics.userActivities.toLocaleString()}
        change={metrics.userActivitiesChange}
        icon={Users}
      />
      <KpiCard
        title="Security Events"
        value={metrics.securityEvents.toLocaleString()}
        change={metrics.securityEventsChange}
        icon={Shield}
      />
      <KpiCard
        title="Failed Operations"
        value={metrics.failedOperations.toLocaleString()}
        change={metrics.failedOperationsChange}
        icon={AlertTriangle}
      />
    </div>
  );
}
