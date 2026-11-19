'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { SpeedometerGauge } from '../charts/speedometer-gauge';

export interface DetectionRatePanelProps {
  ratePercent: number;
  ratioLabel?: string;
  floatingPill?: string;
  onRefresh?: () => void;
}

export function DetectionRatePanel({
  ratePercent,
  ratioLabel = '',
  floatingPill = '',
  onRefresh,
}: DetectionRatePanelProps) {
  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 flex flex-col justify-between select-none">
      {/* Header */}
      <div className="flex items-start justify-between pb-3">
        <div>
          <h3 className="text-sm font-semibold text-white">Detection Rate</h3>
          <p className="text-xs text-neutral-400 font-mono mt-0.5">{ratioLabel}</p>
        </div>
        <ChartMenu
          label="Detection Rate"
          onRefresh={onRefresh}
          columns={['Threats / scanned', 'Rate (%)']}
          rows={[[ratioLabel, ratePercent]]}
        />
      </div>

      {/* Speedometer Gauge Visual */}
      <div className="py-2 flex items-center justify-center">
        <SpeedometerGauge
          value={ratePercent}
          label=""
          floatingPill={floatingPill}
          max={100}
          color="#d2f84b"
        />
      </div>
    </div>
  );
}
