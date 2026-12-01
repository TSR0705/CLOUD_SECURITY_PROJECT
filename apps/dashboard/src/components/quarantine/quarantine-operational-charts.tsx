'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { SplineAreaChart } from '../charts/spline-area-chart';
import { DonutChart } from '../charts/donut-chart';
import type { QuarantineOperationalMetrics } from '../../lib/types/domain';

export interface QuarantineOperationalChartsProps {
  metrics: QuarantineOperationalMetrics;
  onRefresh?: () => void;
}

const ACTION_COLORS = ['#d2f84b', '#bfe640', '#a3d838', '#6b7280'];

export function QuarantineOperationalCharts({
  metrics,
  onRefresh,
}: QuarantineOperationalChartsProps) {
  const actionBars = metrics.actionsBreakdown.bars.map((b, i) => ({
    ...b,
    color: ACTION_COLORS[i] ?? b.color,
  }));
  const maxAction = Math.max(1, ...actionBars.map((b) => b.value));
  const primary = [...metrics.riskDistribution.segments].sort((a, b) => b.count - a.count)[0];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 select-none">
      {/* 1. Quarantine Trend */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Quarantine Trend</h2>
            <ChartMenu
              label="Quarantine Trend"
              onRefresh={onRefresh}
              columns={['Day (UTC)', 'Files entering quarantine']}
              rows={metrics.trend.data.map((p) => [p.label, p.value])}
            />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-1">
            {metrics.trend.heroValue}
          </div>
        </div>

        <div className="py-2">
          <SplineAreaChart
            data={metrics.trend.data}
            peakValue={metrics.trend.peakValue}
            peakLabel={metrics.trend.peakLabel}
            yTicks={metrics.trend.yTicks}
            color="#d2f84b"
            height={145}
          />
        </div>

        <div className="pt-2 text-center text-xs text-neutral-400 border-t border-[#1e211e]">
          <span>{metrics.trend.caption}</span>
        </div>
      </div>

      {/* 2. Risk Distribution */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between pb-2">
          <h2 className="text-sm font-semibold text-white">Risk Distribution</h2>
          <ChartMenu
            label="Risk Distribution"
            onRefresh={onRefresh}
            columns={['Risk', 'Files', 'Share (%)']}
            rows={metrics.riskDistribution.segments.map((x) => [x.label, x.count, x.value])}
          />
        </div>

        <div className="py-2 flex items-center justify-center">
          <DonutChart
            segments={metrics.riskDistribution.segments}
            centerValue={metrics.riskDistribution.centerValue}
            centerLabel={metrics.riskDistribution.centerLabel}
            size={145}
          />
        </div>

        <div className="pt-2 border-t border-[#1e211e]">
          <div className="flex items-center justify-between text-xs text-neutral-400 px-2">
            <span>
              {primary && primary.count > 0
                ? `Primary: ${primary.label} (${primary.value}%)`
                : 'No quarantined files'}
            </span>
            <span>{metrics.riskDistribution.segments.length} risk tiers</span>
          </div>
        </div>
      </div>

      {/* 3. Quarantine Actions */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between pb-2">
          <h2 className="text-sm font-semibold text-white">Quarantine Actions</h2>
          <ChartMenu
            label="Quarantine Actions"
            onRefresh={onRefresh}
            columns={['Action', 'Count']}
            rows={metrics.actionsBreakdown.bars.map((b) => [b.label, b.value])}
          />
        </div>

        {/* 4 Vertical Rounded Bars with Values Above */}
        <div className="h-[145px] flex items-end justify-around gap-3 pt-6 pb-2 px-4">
          {actionBars.map((bar) => {
            const heightPercent = Math.round((bar.value / maxAction) * 100);
            return (
              <div key={bar.label} className="flex-1 flex flex-col items-center h-full justify-end">
                <span className="font-mono text-xs font-bold text-white mb-1.5">{bar.value}</span>
                <div className="w-full max-w-[42px] bg-[#1e211e] rounded-t-lg overflow-hidden h-[90px] flex items-end">
                  <div
                    className="w-full rounded-t-lg transition-all duration-500"
                    style={{
                      height: `${heightPercent}%`,
                      backgroundColor: bar.color,
                    }}
                  />
                </div>
                <span className="text-[11px] text-neutral-400 mt-2 truncate w-full text-center">
                  {bar.label}
                </span>
              </div>
            );
          })}
        </div>

        <div className="pt-2 text-center text-xs text-neutral-400 border-t border-[#1e211e]">
          <span>Resolution actions · {metrics.actionsBreakdown.period}</span>
        </div>
      </div>
    </div>
  );
}
