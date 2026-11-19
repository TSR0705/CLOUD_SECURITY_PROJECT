'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { SplineAreaChart } from '../charts/spline-area-chart';
import { DonutChart } from '../charts/donut-chart';
import { BarChart } from '../charts/bar-chart';
import type { AnalyticsSummaryData } from '../../lib/types/domain';

export interface AnalyticsChartsGridProps {
  summary: AnalyticsSummaryData;
  onRefresh?: () => void;
}

export function AnalyticsChartsGrid({ summary, onRefresh }: AnalyticsChartsGridProps) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
      {/* Chart 1: Upload Activity */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-white">Upload Activity</span>
            <ChartMenu
              label="Upload Activity"
              onRefresh={onRefresh}
              columns={['Period start', 'Uploads']}
              rows={summary.uploadActivity.data.map((p) => [p.label, p.value])}
            />
          </div>
          <div className="mt-1 text-2xl font-bold font-mono text-white">
            {summary.uploadActivity.heroValue}
          </div>
        </div>
        <div className="mt-4">
          <SplineAreaChart
            data={summary.uploadActivity.data}
            peakValue={summary.uploadActivity.peakValue}
            peakLabel={summary.uploadActivity.peakLabel}
            yTicks={summary.uploadActivity.yTicks}
            color="#d2f84b"
            height={140}
          />
        </div>
      </div>

      {/* Chart 2: Threats by Type */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Threats by Type</span>
          <ChartMenu
            label="Threats by Type"
            onRefresh={onRefresh}
            columns={['Category', 'Files', 'Share (%)']}
            rows={summary.threatsByType.segments.map((s) => [s.label, s.count, s.value])}
          />
        </div>
        <div className="mt-4 flex items-center justify-center">
          <DonutChart
            segments={summary.threatsByType.segments}
            centerValue={summary.threatsByType.totalThreats}
            centerLabel={summary.threatsByType.centerLabel}
            size={150}
          />
        </div>
      </div>

      {/* Chart 3: Risk Level Distribution */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-sm font-semibold text-white">Risk Level Distribution</span>
          <ChartMenu
            label="Risk Level Distribution"
            onRefresh={onRefresh}
            columns={['Risk level', 'Decisions', 'Share (%)']}
            rows={summary.riskDistribution.bars.map((b) => [b.label, b.count, b.percentage])}
          />
        </div>
        <div className="mt-4">
          <BarChart
            data={summary.riskDistribution.bars.map((b) => ({
              label: b.label,
              value: b.percentage,
              percentage: `${b.percentage}%`,
              color: b.color,
            }))}
            height={140}
          />
        </div>
      </div>
    </div>
  );
}
