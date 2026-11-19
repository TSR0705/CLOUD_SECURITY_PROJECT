'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface DonutSegment {
  label: string;
  value: number;
  color: string;
  count?: number | undefined;
}

export interface DonutChartProps {
  segments: DonutSegment[];
  centerValue: string;
  centerLabel: string;
  size?: number | undefined;
  className?: string | undefined;
}

export function DonutChart({
  segments,
  centerValue,
  centerLabel,
  size = 160,
  className,
}: DonutChartProps) {
  const cx = 80;
  const cy = 80;
  const r = 54;
  const circumference = 2 * Math.PI * r; // ~339.292

  const total = segments && segments.length > 0 ? segments.reduce((acc, s) => acc + s.value, 0) : 0;

  let accumulatedLength = 0;
  const renderedSegments = (segments || []).map((seg) => {
    const fraction = total > 0 ? seg.value / total : 0;
    const arcLength = fraction * circumference;
    const gap = segments.length > 1 ? 1.5 : 0;
    const effectiveLength = Math.max(0, arcLength - gap);
    const strokeDasharray = `${effectiveLength} ${circumference - effectiveLength}`;
    const strokeDashoffset = -accumulatedLength;
    accumulatedLength += arcLength;

    return {
      ...seg,
      fraction,
      strokeDasharray,
      strokeDashoffset,
    };
  });

  return (
    <div className={cn('flex items-center justify-between gap-4 select-none', className)}>
      {/* SVG Donut Circle */}
      <div
        className="flex-shrink-0 flex items-center justify-center"
        style={{ width: `${size}px`, height: `${size}px` }}
      >
        <svg viewBox="0 0 160 160" className="w-full h-full overflow-visible" aria-hidden="true">
          {/* Background circle track */}
          <circle cx={cx} cy={cy} r={r} fill="none" stroke="#242724" strokeWidth="20" />

          {/* Active Colored Segments */}
          {total > 0 &&
            renderedSegments.map((seg, idx) => (
              <circle
                key={`${seg.label}-${idx}`}
                cx={cx}
                cy={cy}
                r={r}
                fill="none"
                stroke={seg.color}
                strokeWidth="20"
                strokeDasharray={seg.strokeDasharray}
                strokeDashoffset={seg.strokeDashoffset}
                transform={`rotate(-90 ${cx} ${cy})`}
                className="transition-all duration-500"
              />
            ))}

          {/* Center Cutout Circle */}
          <circle cx={cx} cy={cy} r={43} fill="#141614" />

          {/* Center Value */}
          <text
            x={cx}
            y={cy - 2}
            textAnchor="middle"
            fill="#ffffff"
            fontSize="18"
            fontWeight="800"
            fontFamily="var(--font-mono, monospace)"
          >
            {centerValue}
          </text>

          {/* Center Label */}
          <text
            x={cx}
            y={cy + 14}
            textAnchor="middle"
            fill="#909490"
            fontSize="11"
            fontWeight="500"
            fontFamily="sans-serif"
          >
            {centerLabel}
          </text>
        </svg>
      </div>

      {/* Legend Column */}
      <div className="flex flex-col gap-1.5 flex-1 min-w-0">
        {(segments || []).map((seg, idx) => {
          const pct = total > 0 ? (seg.value / total) * 100 : 0;
          return (
            <div
              key={`${seg.label}-${idx}`}
              className="flex items-center justify-between gap-2 text-xs"
            >
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className="h-2 w-2 rounded-full flex-shrink-0"
                  style={{ backgroundColor: seg.color }}
                />
                <span className="text-neutral-300 font-medium truncate">{seg.label}</span>
              </div>
              <span className="font-mono text-neutral-400 font-semibold flex-shrink-0 ml-auto">
                {pct.toFixed(1)}%
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
