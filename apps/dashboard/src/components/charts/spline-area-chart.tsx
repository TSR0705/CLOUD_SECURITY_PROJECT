'use client';

import React, { useId } from 'react';
import { cn } from '../../lib/utils';

export interface SplineAreaPoint {
  label: string;
  value: number;
}

export interface SplineAreaChartProps {
  data: SplineAreaPoint[];
  peakValue?: number | undefined;
  peakLabel?: string | undefined;
  height?: number | undefined;
  yTicks?: number[] | undefined;
  color?: string | undefined;
  secondaryData?: SplineAreaPoint[] | undefined;
  secondaryColor?: string | undefined;
  className?: string | undefined;
}

export function SplineAreaChart({
  data,
  peakValue,
  peakLabel,
  height = 140,
  yTicks,
  color = '#d2f84b',
  secondaryData,
  secondaryColor = '#ffffff',
  className,
}: SplineAreaChartProps) {
  const gradientId = useId();

  if (!data || data.length === 0) {
    return (
      <div
        className={cn(
          'flex items-center justify-center text-xs text-neutral-500 font-mono',
          className,
        )}
        style={{ height: `${height}px` }}
      >
        No chart data available
      </div>
    );
  }

  const viewBoxWidth = 320;
  const paddingX = 24;
  const paddingTop = 24;
  const paddingBottom = 24;
  const plotWidth = viewBoxWidth - paddingX * 2;
  const plotHeight = Math.max(20, height - paddingTop - paddingBottom);
  const baselineY = height - paddingBottom;

  // Compute maximum scale
  const allValues = [
    ...data.map((d) => d.value),
    ...(secondaryData ? secondaryData.map((d) => d.value) : []),
    ...(yTicks || []),
  ];
  const maxValue = Math.max(...allValues, 1);

  // Compute coordinates for primary data
  const n = data.length;
  const points = data.map((d, i) => {
    const x = n > 1 ? paddingX + (i / (n - 1)) * plotWidth : paddingX + plotWidth / 2;
    const y = baselineY - (d.value / maxValue) * plotHeight;
    return { x, y, value: d.value, label: d.label };
  });

  // Generate cubic bezier curve
  let linePath = '';
  let areaPath = '';
  if (points.length === 1) {
    const p = points[0]!;
    linePath = `M ${p.x - 20} ${p.y} L ${p.x + 20} ${p.y}`;
    areaPath = `M ${p.x - 20} ${baselineY} L ${p.x - 20} ${p.y} L ${p.x + 20} ${p.y} L ${p.x + 20} ${baselineY} Z`;
  } else if (points.length > 1) {
    linePath = `M ${points[0]!.x} ${points[0]!.y}`;
    for (let i = 1; i < points.length; i++) {
      const prev = points[i - 1]!;
      const curr = points[i]!;
      const dx = (curr.x - prev.x) / 2;
      linePath += ` C ${prev.x + dx} ${prev.y}, ${curr.x - dx} ${curr.y}, ${curr.x} ${curr.y}`;
    }
    areaPath = `${linePath} L ${points[points.length - 1]!.x} ${baselineY} L ${points[0]!.x} ${baselineY} Z`;
  }

  // Secondary curve if present
  let secondaryLinePath = '';
  if (secondaryData && secondaryData.length > 0) {
    const sN = secondaryData.length;
    const sPoints = secondaryData.map((d, i) => {
      const x = sN > 1 ? paddingX + (i / (sN - 1)) * plotWidth : paddingX + plotWidth / 2;
      const y = baselineY - (d.value / maxValue) * plotHeight;
      return { x, y };
    });
    if (sPoints.length === 1) {
      secondaryLinePath = `M ${sPoints[0]!.x - 20} ${sPoints[0]!.y} L ${sPoints[0]!.x + 20} ${sPoints[0]!.y}`;
    } else {
      secondaryLinePath = `M ${sPoints[0]!.x} ${sPoints[0]!.y}`;
      for (let i = 1; i < sPoints.length; i++) {
        const prev = sPoints[i - 1]!;
        const curr = sPoints[i]!;
        const dx = (curr.x - prev.x) / 2;
        secondaryLinePath += ` C ${prev.x + dx} ${prev.y}, ${curr.x - dx} ${curr.y}, ${curr.x} ${curr.y}`;
      }
    }
  }

  // Peak callout detection
  let peakPoint = points[0]!;
  if (peakValue !== undefined) {
    const found = points.find((p) => p.value === peakValue);
    if (found) peakPoint = found;
  } else {
    // Find point with highest value
    for (const p of points) {
      if (p.value > peakPoint.value) peakPoint = p;
    }
  }

  const showPeak = peakValue !== undefined || peakLabel !== undefined;
  const displayPeakLabel =
    peakLabel ?? (peakValue !== undefined ? String(peakValue) : String(peakPoint.value));

  return (
    <div className={cn('relative w-full overflow-visible select-none', className)}>
      <svg
        viewBox={`0 0 ${viewBoxWidth} ${height}`}
        className="w-full h-auto overflow-visible"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.28" />
            <stop offset="100%" stopColor={color} stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {/* Horizontal gridlines */}
        {yTicks &&
          yTicks.map((tick) => {
            const y = baselineY - (tick / maxValue) * plotHeight;
            return (
              <line
                key={tick}
                x1={paddingX}
                y1={y}
                x2={viewBoxWidth - paddingX}
                y2={y}
                stroke="#242724"
                strokeDasharray="4 4"
                strokeWidth="1"
              />
            );
          })}

        {/* Area fill */}
        {areaPath && <path d={areaPath} fill={`url(#${gradientId})`} />}

        {/* Secondary line curve */}
        {secondaryLinePath && (
          <path
            d={secondaryLinePath}
            fill="none"
            stroke={secondaryColor}
            strokeWidth="2"
            strokeLinecap="round"
          />
        )}

        {/* Primary line curve */}
        {linePath && (
          <path d={linePath} fill="none" stroke={color} strokeWidth="2.25" strokeLinecap="round" />
        )}

        {/* Peak indicator vertical drop line, apex dot, and pill badge */}
        {showPeak && (
          <>
            <line
              x1={peakPoint.x}
              y1={peakPoint.y}
              x2={peakPoint.x}
              y2={baselineY}
              stroke="#383e38"
              strokeDasharray="3 3"
              strokeWidth="1"
            />
            <circle cx={peakPoint.x} cy={peakPoint.y} r="4.5" fill={color} />
            <g transform={`translate(${peakPoint.x}, ${Math.max(10, peakPoint.y - 16)})`}>
              <rect x="-20" y="-9" width="40" height="18" rx="9" fill={color} />
              <text
                x="0"
                y="3.5"
                textAnchor="middle"
                fill="#000000"
                fontSize="10"
                fontWeight="800"
                fontFamily="sans-serif"
              >
                {displayPeakLabel}
              </text>
            </g>
          </>
        )}

        {/* X-axis labels */}
        {points.map((p, idx) => {
          // Thin the axis to at most ~8 labels, always keeping the most recent point.
          const step = Math.max(1, Math.ceil(points.length / 8));
          if ((points.length - 1 - idx) % step !== 0) return null;
          return (
            <text
              key={`${p.label}-${idx}`}
              x={p.x}
              y={height - 6}
              textAnchor="middle"
              fill="#909490"
              fontSize="10"
              fontFamily="sans-serif"
            >
              {p.label}
            </text>
          );
        })}
      </svg>
    </div>
  );
}
