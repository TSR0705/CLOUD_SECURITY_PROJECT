'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { SplineAreaChart } from '../charts/spline-area-chart';
import { DonutChart } from '../charts/donut-chart';
import { BarChart } from '../charts/bar-chart';
import type { AuditMetricsData } from '../../lib/types/domain';

export interface AuditChartsGridProps {
  metricsData: AuditMetricsData;
  onRefresh?: () => void;
}

export function AuditChartsGrid({ metricsData, onRefresh }: AuditChartsGridProps) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
      {/* Chart 1: Audit Activity Trend */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-white">Audit Activity Trend</span>
            <ChartMenu
              label="Audit Activity Trend"
              onRefresh={onRefresh}
              columns={['Day (UTC)', 'Events']}
              rows={metricsData.activityTrend.data.map((p) => [p.label, p.value])}
            />
          </div>
          <div className="mt-1 text-2xl font-bold font-mono text-white">
            {metricsData.activityTrend.heroValue}
          </div>
        </div>
        <div className="mt-4">
          <SplineAreaChart
            data={metricsData.activityTrend.data}
            peakValue={metricsData.activityTrend.peakValue}
            peakLabel={metricsData.activityTrend.peakLabel}
            yTicks={metricsData.activityTrend.yTicks}
            color="#d2f84b"
            height={140}
          />
        </div>
      </div>

      {/* Chart 2: Event Categories */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Event Categories</span>
          <ChartMenu
            label="Event Categories"
            onRefresh={onRefresh}
            columns={['Category', 'Events', 'Share (%)']}
            rows={metricsData.categoriesDistribution.segments.map((x) => [
              x.label,
              x.count,
              x.value,
            ])}
          />
        </div>
        <div className="mt-4 flex items-center justify-center">
          <DonutChart
            segments={metricsData.categoriesDistribution.segments}
            centerValue={metricsData.categoriesDistribution.centerValue}
            centerLabel={metricsData.categoriesDistribution.centerLabel}
            size={150}
          />
        </div>
      </div>

      {/* Chart 3: Event Severity */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Event Severity</span>
          <ChartMenu
            label="Event Severity"
            onRefresh={onRefresh}
            columns={['Severity', 'Events', 'Share']}
            rows={metricsData.severityDistribution.bars.map((b) => [
              b.label,
              b.value,
              b.percentage,
            ])}
          />
        </div>
        <div className="mt-4">
          <BarChart
            data={metricsData.severityDistribution.bars.map((b) => ({
              label: b.label,
              value: b.value,
              percentage: b.percentage,
              color: b.color,
            }))}
            height={140}
          />
        </div>
      </div>
    </div>
  );
}
