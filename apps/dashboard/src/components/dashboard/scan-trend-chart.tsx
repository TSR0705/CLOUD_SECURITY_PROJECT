'use client';

import React, { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface ScanTrendChartProps {
  className?: string | undefined;
}

export function ScanTrendChart({ className }: ScanTrendChartProps) {
  const [timeframe, setTimeframe] = useState<'Day' | 'Week' | 'Month'>('Week');
  const [dropdownOpen, setDropdownOpen] = useState(false);

  // Peak coordinates for Threat apex and guideline
  const apexX = 195;
  const apexY = 30;

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      {/* Header with Interval Selector */}
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white tracking-tight">Scan Trend</h3>
        <div className="relative">
          <button
            type="button"
            onClick={() => setDropdownOpen((prev) => !prev)}
            className="flex items-center gap-1.5 rounded-lg border border-[#242724] bg-[#191b19] px-2.5 py-1 text-xs text-neutral-300 hover:text-white hover:border-[#333733] transition-colors cursor-pointer"
          >
            <span>{timeframe}</span>
            <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
          </button>

          {dropdownOpen && (
            <div className="absolute right-0 mt-1 w-24 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl z-20">
              {(['Day', 'Week', 'Month'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    setTimeframe(t);
                    setDropdownOpen(false);
                  }}
                  className={cn(
                    'w-full text-left px-2 py-1 text-xs rounded-md transition-colors',
                    timeframe === t
                      ? 'bg-[#d2f84b] text-black font-semibold'
                      : 'text-neutral-300 hover:bg-[#222522] hover:text-white',
                  )}
                >
                  {t}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* SVG Dual Spline Wave Chart */}
      <div className="relative mt-4 flex-1 flex flex-col justify-center">
        <svg viewBox="0 0 320 120" className="w-full h-32 overflow-visible" aria-hidden="true">
          {/* Dashed Horizontal Grid Line matching reference */}
          <line
            x1="10"
            y1="45"
            x2="310"
            y2="45"
            stroke="#262a26"
            strokeDasharray="4 4"
            strokeWidth="1"
          />

          {/* Vertical Drop Guideline from Apex to Baseline */}
          <line
            x1={apexX}
            y1={apexY}
            x2={apexX}
            y2="105"
            stroke="#383e38"
            strokeDasharray="3 3"
            strokeWidth="1"
          />

          {/* White Wave Curve (Scanned) */}
          <path
            d="M 10 82 C 45 78, 65 52, 90 52 C 120 52, 140 68, 165 68 C 190 68, 215 56, 245 56 C 275 56, 290 76, 310 80"
            fill="none"
            stroke="#ffffff"
            strokeWidth="2.25"
            strokeLinecap="round"
          />

          {/* Neon-Lime Spline Curve (Threats) */}
          <path
            d="M 10 92 C 55 92, 110 75, 150 50 C 175 35, 185 30, 195 30 C 205 30, 220 38, 245 55 C 275 75, 290 88, 310 90"
            fill="none"
            stroke="#d2f84b"
            strokeWidth="2.5"
            strokeLinecap="round"
          />

          {/* Peak Dot on Threat Apex */}
          <circle cx={apexX} cy={apexY} r="4.5" fill="#d2f84b" />

          {/* Floating Peak Pill Badge locked directly into SVG */}
          <g transform={`translate(${apexX}, 12)`}>
            <rect x="-20" y="-9" width="40" height="18" rx="9" fill="#d2f84b" />
            <text
              x="0"
              y="3.5"
              textAnchor="middle"
              fill="#000000"
              fontSize="10"
              fontWeight="800"
              fontFamily="sans-serif"
            >
              +35%
            </text>
          </g>
        </svg>

        {/* Legend matching reference image */}
        <div className="mt-3 flex items-center justify-center gap-6">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-white inline-block" />
            <span className="text-xs text-neutral-300 font-medium">Scanned</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-[#d2f84b] inline-block" />
            <span className="text-xs text-neutral-300 font-medium">Threats</span>
          </div>
        </div>
      </div>
    </div>
  );
}
