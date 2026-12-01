'use client';

import React from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { cn } from '../../lib/utils';

export interface ScanSuccessGaugeProps {
  rate: number;
  successCount: number;
  totalCount: number;
  className?: string | undefined;
  onRefresh?: (() => void) | undefined;
  /** Window the counts cover, e.g. "Last 30 Days". */
  periodLabel?: string | undefined;
}

export function ScanSuccessGauge({
  rate: rawRate,
  successCount,
  totalCount,
  className,
  onRefresh,
  periodLabel = 'Last 30 Days',
}: ScanSuccessGaugeProps) {
  const rate = Math.max(0, Math.min(100, rawRate));
  // Semicircle geometry calculations matching reference design
  const cx = 125;
  const cy = 135;
  const r = 90;
  const arcLength = Math.PI * r; // ~282.74
  const dashOffset = arcLength * (1 - rate / 100);

  // Needle angle: 180 deg (left) down to 0 deg (right)
  const angleDeg = 180 - 180 * (rate / 100); // ~12.06 degrees
  const angleRad = (angleDeg * Math.PI) / 180;
  const needleLength = 88;
  const needleX = cx + needleLength * Math.cos(-angleRad);
  const needleY = cy + needleLength * Math.sin(-angleRad);

  // Floating rate pill badge locked directly onto the needle shaft
  const badgeDist = needleLength * 0.58;
  const badgeX = cx + badgeDist * Math.cos(-angleRad);
  const badgeY = cy + badgeDist * Math.sin(-angleRad);

  return (
    <div
      className={cn(
        'flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      {/* Header */}
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-white tracking-tight">Scan Success Rate</h2>
        <ChartMenu
          label="Scan Success Rate"
          onRefresh={onRefresh}
          columns={['Succeeded scan jobs', 'Finished scan jobs', 'Success rate (%)', 'Window']}
          rows={[[successCount, totalCount, rate, periodLabel]]}
        />
      </div>

      {/* Metric Ratio */}
      <div className="mt-1 font-mono text-xs text-neutral-400">
        {successCount.toLocaleString()} / {totalCount.toLocaleString()}
        <span className="ml-1 text-neutral-500">scan jobs · {periodLabel.toLowerCase()}</span>
      </div>

      {/* SVG Semicircle Gauge with Locked Badge */}
      <div className="relative mt-4 flex items-center justify-center">
        <svg
          viewBox="0 0 250 150"
          className="w-full max-w-[260px] overflow-visible"
          aria-hidden="true"
        >
          {/* Background Arc Track */}
          <path
            d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
            fill="none"
            stroke="#262926"
            strokeWidth="8"
            strokeLinecap="round"
          />

          {/* Active White Progress Arc */}
          <path
            d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
            fill="none"
            stroke="#ffffff"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={arcLength}
            strokeDashoffset={dashOffset}
            className="transition-all duration-700 ease-out"
          />

          {/* Pivot Center Dot */}
          <circle cx={cx} cy={cy} r="4" fill="#ffffff" />

          {/* Needle Indicator Line */}
          <line
            x1={cx}
            y1={cy}
            x2={needleX}
            y2={needleY}
            stroke="#ffffff"
            strokeWidth="2.25"
            strokeLinecap="round"
          />

          {/* Floating Neon-Lime Rate Pill locked in SVG */}
          <g transform={`translate(${badgeX}, ${badgeY})`}>
            <rect x="-24" y="-10" width="48" height="20" rx="10" fill="#d2f84b" />
            <text
              x="0"
              y="3.5"
              textAnchor="middle"
              fill="#000000"
              fontSize="11"
              fontWeight="800"
              fontFamily="sans-serif"
            >
              {totalCount === 0 ? '—' : `${rate}%`}
            </text>
          </g>
        </svg>
      </div>
    </div>
  );
}
