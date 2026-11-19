'use client';

import React from 'react';
import { cn } from '../../lib/utils';

export interface SpeedometerGaugeProps {
  value: number;
  label: string;
  floatingPill: string;
  max?: number | undefined;
  color?: string | undefined;
  className?: string | undefined;
}

export function SpeedometerGauge({
  value,
  label,
  floatingPill,
  max = 100,
  color = '#d2f84b',
  className,
}: SpeedometerGaugeProps) {
  const cx = 125;
  const cy = 135;
  const r = 90;
  const arcLength = Math.PI * r; // ~282.743

  const fraction = max > 0 ? Math.min(1, Math.max(0, value / max)) : 0;
  const dashOffset = arcLength * (1 - fraction);

  // Needle trigonometry: 180 deg (left, 0%) down to 0 deg (right, 100%)
  const angleDeg = 180 - 180 * fraction;
  const angleRad = (angleDeg * Math.PI) / 180;
  const needleLength = 88;
  const needleX = cx + needleLength * Math.cos(angleRad);
  const needleY = cy - needleLength * Math.sin(angleRad);

  // Floating rate pill badge locked to needle shaft
  const badgeDist = needleLength * 0.58;
  const badgeX = cx + badgeDist * Math.cos(angleRad);
  const badgeY = cy - badgeDist * Math.sin(angleRad);

  // 9 graduated ticks from 180 deg to 0 deg
  const tickAngles = [180, 157.5, 135, 112.5, 90, 67.5, 45, 22.5, 0];

  return (
    <div className={cn('flex flex-col items-center justify-between select-none', className)}>
      {/* SVG Speedometer Gauge */}
      <div className="relative w-full flex items-center justify-center">
        <svg
          viewBox="0 0 250 150"
          className="w-full max-w-[260px] overflow-visible"
          aria-hidden="true"
        >
          {/* Graduated Radial Ticks */}
          {tickAngles.map((deg) => {
            const rad = (deg * Math.PI) / 180;
            const xIn = cx + 96 * Math.cos(rad);
            const yIn = cy - 96 * Math.sin(rad);
            const xOut = cx + 102 * Math.cos(rad);
            const yOut = cy - 102 * Math.sin(rad);
            return (
              <line
                key={deg}
                x1={xIn}
                y1={yIn}
                x2={xOut}
                y2={yOut}
                stroke="#242724"
                strokeWidth="1.5"
              />
            );
          })}

          {/* Background Arc Track */}
          <path
            d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
            fill="none"
            stroke="#262926"
            strokeWidth="8"
            strokeLinecap="round"
          />

          {/* Active Progress Arc */}
          <path
            d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
            fill="none"
            stroke={color}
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

          {/* Floating Pill Badge Locked onto Needle */}
          <g transform={`translate(${badgeX}, ${badgeY})`}>
            <rect x="-24" y="-10" width="48" height="20" rx="10" fill={color} />
            <text
              x="0"
              y="3.5"
              textAnchor="middle"
              fill="#000000"
              fontSize="11"
              fontWeight="800"
              fontFamily="sans-serif"
            >
              {floatingPill}
            </text>
          </g>
        </svg>
      </div>

      {/* Label / Ratio Beneath Arc */}
      <div className="mt-1 font-mono text-xs text-neutral-400 text-center">{label}</div>
    </div>
  );
}
