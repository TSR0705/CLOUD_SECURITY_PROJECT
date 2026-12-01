'use client';

import React, { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { ChartMenu } from '../ui/chart-menu';
import { SemiCircleGauge } from '../charts/semi-circle-gauge';
import { BarChart } from '../charts/bar-chart';
import { DonutChart } from '../charts/donut-chart';
import type { StorageMetricsData } from '../../lib/types/domain';

export interface StorageChartsProps {
  data: StorageMetricsData;
  timeframe?: string;
  onTimeframeChange?: (timeframe: string) => void;
  onRefresh?: () => void;
}

export function StorageCharts({
  data,
  timeframe: controlledTimeframe,
  onTimeframeChange,
  onRefresh,
}: StorageChartsProps) {
  const [localTimeframe, setLocalTimeframe] = useState('Week');
  const [timeframeOpen, setTimeframeOpen] = useState(false);
  const currentTimeframe = controlledTimeframe ?? localTimeframe;

  const handleSelectTimeframe = (tf: string) => {
    setLocalTimeframe(tf);
    onTimeframeChange?.(tf);
    setTimeframeOpen(false);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 select-none">
      {/* Panel 1: Storage Usage Semicircle Gauge */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between pb-2">
          <h2 className="text-sm font-semibold text-white">Storage Usage</h2>
          <ChartMenu
            label="Storage Usage"
            onRefresh={onRefresh}
            columns={['Used (bytes)', 'Quota (bytes)', 'Used (%)']}
            rows={[
              [data.usageGauge.usedBytes, data.usageGauge.quotaBytes, data.usageGauge.usedPercent],
            ]}
          />
        </div>

        <div className="py-2 flex items-center justify-center">
          <SemiCircleGauge
            value={data.usageGauge.usedPercent}
            formattedValue={data.usageGauge.usedLabel}
            max={100}
            label={`of ${data.usageGauge.capacityLabel} quota`}
            pillText={data.usageGauge.pillText}
            color="#d2f84b"
            height={140}
          />
        </div>

        {/* Legend */}
        <div className="flex items-center justify-center gap-6 pt-2 border-t border-[#1e211e]">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#d2f84b]" />
            <span className="text-xs text-neutral-300 font-medium">
              Used Space {data.usageGauge.usedLabel}
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#4b5563]" />
            <span className="text-xs text-neutral-400 font-medium">
              Available {data.usageGauge.availableLabel}
            </span>
          </div>
        </div>
      </div>

      {/* Panel 2: Upload Trend Bar Chart */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between pb-2">
          <h2 className="text-sm font-semibold text-white">Upload Trend</h2>
          <div className="relative">
            <button
              type="button"
              onClick={() => setTimeframeOpen((v) => !v)}
              aria-label="Upload trend timeframe"
              className="flex items-center gap-1.5 rounded-lg border border-[#2b302b] bg-[#1c1f1c] px-2.5 py-1 text-xs text-white hover:border-[#383e38] transition-colors"
            >
              <span>{currentTimeframe}</span>
              <ChevronDown className="h-3 w-3 text-neutral-400" />
            </button>
            {timeframeOpen && (
              <div className="absolute right-0 top-full mt-1 z-20 w-28 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
                {['Week', 'Month'].map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    onClick={() => handleSelectTimeframe(tf)}
                    className={`w-full px-3 py-1.5 text-left text-xs ${
                      currentTimeframe === tf
                        ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]'
                        : 'text-neutral-300 hover:bg-[#1a1d1a]'
                    }`}
                  >
                    {tf}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="py-2">
          <BarChart
            data={data.uploadTrend.bars}
            peakIndex={data.uploadTrend.peakIndex}
            peakLabel={data.uploadTrend.peakLabel}
            height={145}
          />
        </div>

        <div className="pt-2 text-center text-xs text-neutral-400 border-t border-[#1e211e]">
          <span>Files promoted to trusted storage per day</span>
        </div>
      </div>

      {/* Panel 3: File Type Distribution Donut Chart */}
      <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between">
        <div className="flex items-center justify-between pb-2">
          <h2 className="text-sm font-semibold text-white">File Type Distribution</h2>
          <ChartMenu
            label="File Type Distribution"
            onRefresh={onRefresh}
            columns={['Type', 'Files', 'Share (%)']}
            rows={data.fileTypeDistribution.segments.map((s) => [s.label, s.count, s.value])}
          />
        </div>

        <div className="py-2 flex items-center justify-center">
          <DonutChart
            segments={data.fileTypeDistribution.segments}
            centerValue={data.fileTypeDistribution.totalFiles}
            centerLabel={data.fileTypeDistribution.centerLabel}
            size={145}
          />
        </div>

        <div className="pt-2 border-t border-[#1e211e]">
          <div className="flex items-center justify-between text-xs text-neutral-400 px-2">
            {(() => {
              const segs = data.fileTypeDistribution.segments.filter((s) => s.count > 0);
              const top = [...segs].sort((a, b) => b.count - a.count)[0];
              return (
                <>
                  <span>
                    {top ? `Primary format: ${top.label} (${top.value}%)` : 'No trusted files yet'}
                  </span>
                  <span>{segs.length} format group(s)</span>
                </>
              );
            })()}
          </div>
        </div>
      </div>
    </div>
  );
}
