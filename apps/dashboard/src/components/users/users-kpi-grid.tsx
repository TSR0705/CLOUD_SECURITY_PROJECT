'use client';

import React from 'react';
import { Users, CheckCircle2, Crown, Lock } from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import type { UserKpiMetrics } from '../../lib/types/domain';

export interface UsersKpiGridProps {
  metrics: UserKpiMetrics;
}

export function UsersKpiGrid({ metrics }: UsersKpiGridProps) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <KpiCard
        title="Total Users"
        value={metrics.totalUsers.toLocaleString()}
        change={metrics.totalUsersChange}
        icon={Users}
      />
      <KpiCard
        title="Active Users"
        value={metrics.activeUsers.toLocaleString()}
        change={metrics.activeUsersChange}
        icon={CheckCircle2}
      />
      <KpiCard
        title="Administrators"
        value={metrics.administrators.toLocaleString()}
        change={metrics.administratorsChange}
        icon={Crown}
      />
      <KpiCard
        title="Locked Accounts"
        value={metrics.lockedAccounts.toLocaleString()}
        change={metrics.lockedAccountsChange}
        icon={Lock}
      />
    </div>
  );
}
