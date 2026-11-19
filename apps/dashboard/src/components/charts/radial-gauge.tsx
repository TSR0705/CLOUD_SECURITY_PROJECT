'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface RadialGaugeProps {
  percentage: number;
  label: string;
  detail: string;
  color?: string | undefined;
  size?: number | undefined;
  className?: string | undefined;
}

export function RadialGauge({
  percentage,
  label,
  detail,
  color = '#d2f84b',
  size = 96,
  className,
}: RadialGaugeProps) {
  const cx = 50;
  const cy = 50;
  const r = 38;
  const circumference = 2 * Math.PI * r; // ~238.761

  const fraction = Math.min(100, Math.max(0, percentage)) / 100;
  const dashOffset = circumference * (1 - fraction);

  return (
    <div className={cn('flex flex-col items-center justify-center select-none', className)}>
      {/* SVG Circular Progress Meter */}
      <div
        className="flex items-center justify-center relative"
        style={{ width: `${size}px`, height: `${size}px` }}
      >
        <svg viewBox="0 0 100 100" className="w-full h-full overflow-visible" aria-hidden="true">
          {/* Background Ring */}
          <circle cx={cx} cy={cy} r={r} fill="none" stroke="#242724" strokeWidth="6" />

          {/* Active Progress Ring */}
          <circle
            cx={cx}
            cy={cy}
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="6"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            transform={`rotate(-90 ${cx} ${cy})`}
            className="transition-all duration-700 ease-out"
          />

          {/* Center Monospace Percentage */}
          <text
            x={cx}
            y={cy + 5}
            textAnchor="middle"
            fill="#ffffff"
            fontSize="16"
            fontWeight="800"
            fontFamily="var(--font-mono, monospace)"
          >
            {percentage}%
          </text>
        </svg>
      </div>

      {/* Metric Label & Detail Subtext */}
      <div className="text-xs font-semibold text-white tracking-tight text-center mt-2">
        {label}
      </div>
      <div className="text-[11px] font-mono text-neutral-400 text-center">{detail}</div>
    </div>
  );
}
