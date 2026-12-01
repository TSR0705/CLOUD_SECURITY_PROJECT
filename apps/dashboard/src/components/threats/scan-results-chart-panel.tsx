'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { BarChart } from '../charts/bar-chart';
import type { BarChartItem } from '../charts/bar-chart';

export interface ScanResultsChartPanelProps {
  data: BarChartItem[];
  peakIndex?: number;
  peakLabel?: string;
  onRefresh?: () => void;
}

export function ScanResultsChartPanel({
  data,
  peakIndex,
  peakLabel,
  onRefresh,
}: ScanResultsChartPanelProps) {
  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between select-none">
      {/* Header */}
      <div className="flex items-center justify-between pb-3">
        <div className="flex items-baseline">
          <h2 className="text-sm font-semibold text-white">Scan Results</h2>
          <span className="text-xs text-neutral-400 font-normal ml-1.5">(Last 7 Days)</span>
        </div>
        <ChartMenu
          label="Scan Results"
          onRefresh={onRefresh}
          columns={['Day (UTC)', 'Scans completed']}
          rows={data.map((d) => [d.label, d.value])}
        />
      </div>

      {/* Bar Chart Visual */}
      <div className="py-2">
        <BarChart data={data} peakIndex={peakIndex} peakLabel={peakLabel} height={145} />
      </div>
    </div>
  );
}
