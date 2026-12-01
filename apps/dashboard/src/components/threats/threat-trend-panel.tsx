'use client';

import React, { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { DualLineChart } from '../charts/dual-line-chart';

export interface ThreatTrendPanelProps {
  filesScanned: { label: string; value: number }[];
  threatsDetected: { label: string; value: number }[];
  peakLabel?: string;
  timeframe: string;
  onTimeframeChange: (timeframe: string) => void;
}

export function ThreatTrendPanel({
  filesScanned,
  threatsDetected,
  peakLabel,
  timeframe,
  onTimeframeChange,
}: ThreatTrendPanelProps) {
  const [dropdownOpen, setDropdownOpen] = useState(false);
  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between select-none">
      <div className="flex items-center justify-between pb-3">
        <h2 className="text-sm font-semibold text-white">Threat Trend</h2>
        <div className="relative">
          <button
            type="button"
            onClick={() => setDropdownOpen((v) => !v)}
            aria-label="Select timeframe"
            className="flex items-center gap-1.5 rounded-lg border border-[#2b302b] bg-[#1c1f1c] px-2.5 py-1 text-xs text-white hover:border-[#383e38] transition-colors cursor-pointer"
          >
            <span>{timeframe}</span>
            <ChevronDown className="h-3 w-3 text-neutral-400" />
          </button>
          {dropdownOpen && (
            <div className="absolute right-0 top-full mt-1 z-20 w-28 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
              {['Today', 'Week', 'Month'].map((tf) => (
                <button
                  key={tf}
                  type="button"
                  onClick={() => {
                    onTimeframeChange(tf);
                    setDropdownOpen(false);
                  }}
                  className={`w-full px-3 py-1.5 text-left text-xs cursor-pointer ${timeframe === tf ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]' : 'text-neutral-300 hover:bg-[#1a1d1a]'}`}
                >
                  {tf}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      <div
        className="py-2"
        title={
          peakLabel?.includes('%')
            ? `Threats ${peakLabel} vs the previous period`
            : peakLabel
              ? `${peakLabel} in this period (no earlier data to compare)`
              : undefined
        }
      >
        <DualLineChart primary={filesScanned} secondary={threatsDetected} pillLabel={peakLabel} />
      </div>

      <div className="flex items-center justify-center gap-6 pt-2 border-t border-[#1e211e]">
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-white" />
          <span className="text-xs text-neutral-300 font-medium">Files Scanned</span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[#d2f84b]" />
          <span className="text-xs text-neutral-300 font-medium">Threats Detected</span>
        </div>
      </div>
    </div>
  );
}
