'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { SplineAreaChart } from '../charts/spline-area-chart';
import { DonutChart } from '../charts/donut-chart';
import { BarChart } from '../charts/bar-chart';
import type { PaginatedUsers } from '../../lib/types/domain';

export interface UsersChartsGridProps {
  data: PaginatedUsers;
  onRefresh?: () => void;
}

export function UsersChartsGrid({ data, onRefresh }: UsersChartsGridProps) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
      {/* Chart 1: User Activity */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-white">User Activity</span>
            <ChartMenu
              label="User Activity"
              onRefresh={onRefresh}
              columns={['Day', 'Distinct users signing in']}
              rows={data.activityTrend.data.map((p) => [p.label, p.value])}
            />
          </div>
          <div className="mt-1 text-2xl font-bold font-mono text-white">
            {data.activityTrend.heroValue}
          </div>
        </div>
        <div className="mt-4">
          <SplineAreaChart
            data={data.activityTrend.data}
            peakValue={data.activityTrend.peakValue}
            peakLabel={String(data.activityTrend.peakValue)}
            yTicks={data.activityTrend.yTicks}
            color="#d2f84b"
            height={140}
          />
        </div>
      </div>

      {/* Chart 2: Users by Role */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Users by Role</span>
          <ChartMenu
            label="Users by Role"
            onRefresh={onRefresh}
            columns={['Role', 'Users', 'Share (%)']}
            rows={data.rolesDistribution.segments.map((s) => [s.label, s.count, s.value])}
          />
        </div>
        <div className="mt-4 flex items-center justify-center">
          <DonutChart
            segments={data.rolesDistribution.segments}
            centerValue={data.rolesDistribution.centerValue}
            centerLabel={data.rolesDistribution.centerLabel}
            size={150}
          />
        </div>
      </div>

      {/* Chart 3: Account Status */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Account Status</span>
          <ChartMenu
            label="Account Status"
            onRefresh={onRefresh}
            columns={['Status', 'Users']}
            rows={data.statusDistribution.bars.map((b) => [b.label, b.value])}
          />
        </div>
        <div className="mt-4">
          <BarChart
            data={data.statusDistribution.bars.map((b) => ({
              label: b.label,
              value: b.value,
              percentage: String(b.value),
              color: b.color,
            }))}
            height={140}
          />
        </div>
      </div>
    </div>
  );
}
