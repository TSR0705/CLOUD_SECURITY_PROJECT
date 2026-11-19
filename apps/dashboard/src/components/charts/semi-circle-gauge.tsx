'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface SemiCircleGaugeProps {
  value: number;
  formattedValue?: string | undefined;
  max?: number | undefined;
  label: string;
  pillText?: string | undefined;
  height?: number | undefined;
  color?: string | undefined;
  className?: string | undefined;
}

export function SemiCircleGauge({
  value,
  formattedValue,
  max = 100,
  label,
  pillText,
  height = 140,
  color = '#d2f84b',
  className,
}: SemiCircleGaugeProps) {
  const cx = 120;
  const cy = 125;
  const r = 85;
  const arcLength = Math.PI * r; // ~267.035

  const fraction = max > 0 ? Math.min(1, Math.max(0, value / max)) : 0;
  const dashOffset = arcLength * (1 - fraction);
  const arcPath = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;

  return (
    <div
      className={cn('relative flex items-center justify-center select-none', className)}
      style={{ height: `${height}px` }}
    >
      <svg
        viewBox="0 0 240 140"
        className="w-full max-w-[260px] overflow-visible"
        aria-hidden="true"
      >
        {/* Background Arc Track */}
        <path d={arcPath} fill="none" stroke="#242724" strokeWidth="10" strokeLinecap="round" />

        {/* Active Progress Arc */}
        <path
          d={arcPath}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={arcLength}
          strokeDashoffset={dashOffset}
          className="transition-all duration-700 ease-out"
        />

        {/* Floating Pill Badge */}
        {pillText && (
          <g transform={`translate(${cx}, ${cy - 52})`}>
            <rect x="-32" y="-10" width="64" height="20" rx="10" fill={color} />
            <text
              x="0"
              y="3.5"
              textAnchor="middle"
              fill="#000000"
              fontSize="11"
              fontWeight="800"
              fontFamily="sans-serif"
            >
              {pillText}
            </text>
          </g>
        )}

        {/* Center Value */}
        <text
          x={cx}
          y={cy - 16}
          textAnchor="middle"
          fill="#ffffff"
          fontSize="22"
          fontWeight="800"
          fontFamily="var(--font-mono, monospace)"
        >
          {formattedValue ?? value.toLocaleString()}
        </text>

        {/* Center Subtext Label */}
        <text
          x={cx}
          y={cy + 4}
          textAnchor="middle"
          fill="#909490"
          fontSize="11"
          fontWeight="500"
          fontFamily="sans-serif"
        >
          {label}
        </text>
      </svg>
    </div>
  );
}
