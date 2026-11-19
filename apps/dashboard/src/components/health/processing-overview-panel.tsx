'use client';

import React, { useId } from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { cn } from '../../lib/utils';

export interface ProcessingOverviewPanelProps {
  bars: { label: string; value: number }[];
  peakValue: number;
  peakLabel: string;
  yTicks?: number[];
  className?: string;
  onRefresh?: () => void;
}

export function ProcessingOverviewPanel({
  bars,
  peakValue,
  peakLabel,
  yTicks = [1500, 1000, 500, 0],
  className,
  onRefresh,
}: ProcessingOverviewPanelProps) {
  const chartId = useId().replace(/:/g, '');

  const width = 500;
  const height = 200;
  const padLeft = 45;
  const padRight = 15;
  const padTop = 32;
  const padBottom = 35;

  const chartW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;

  const maxTick = Math.max(...yTicks, 1);
  const slotW = chartW / Math.max(1, bars.length);
  const barWidth = 26;

  // Find peak index
  let peakIdx = bars.findIndex((b) => b.value === peakValue);
  if (peakIdx === -1 && bars.length > 0) {
    peakIdx = bars.length - 1;
  }

  return (
    <Card
      className={cn(
        'border-[#242724] bg-[#141614] rounded-2xl p-5 flex flex-col justify-between',
        className,
      )}
    >
      <CardHeader className="p-0 pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm sm:text-base font-semibold text-white">
          Processing Overview
        </CardTitle>
        <ChartMenu
          label="Processing Overview"
          onRefresh={onRefresh}
          columns={['Day (UTC)', 'Scans completed']}
          rows={bars.map((b) => [b.label, b.value])}
        />
      </CardHeader>

      <CardContent className="p-0 pt-2">
        <div className="w-full relative aspect-[500/200] max-h-56">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full h-full overflow-visible"
            aria-label="7-Day Processing Throughput Overview"
          >
            <defs>
              <linearGradient id={`bar-grad-${chartId}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#d2f84b" stopOpacity="1" />
                <stop offset="100%" stopColor="#a3d620" stopOpacity="0.75" />
              </linearGradient>
            </defs>

            {/* Horizontal Gridlines & Y-Axis Labels */}
            {yTicks.map((tick) => {
              const y = padTop + chartH - (tick / maxTick) * chartH;
              return (
                <g key={tick} className="select-none">
                  <text
                    x={padLeft - 8}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="#6b7280"
                    fontSize="10"
                    fontFamily="var(--font-mono, monospace)"
                  >
                    {tick.toLocaleString()}
                  </text>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={width - padRight}
                    y2={y}
                    stroke="#242724"
                    strokeWidth="1"
                    strokeDasharray="4 4"
                  />
                </g>
              );
            })}

            {/* Vertical Bars */}
            {bars.map((bar, i) => {
              const x = padLeft + i * slotW + (slotW - barWidth) / 2;
              const barH = (Math.min(maxTick, Math.max(0, bar.value)) / maxTick) * chartH;
              const y = padTop + chartH - barH;
              const isPeak = i === peakIdx;

              return (
                <g key={bar.label}>
                  {/* Bar Column */}
                  <rect
                    x={x}
                    y={y}
                    width={barWidth}
                    height={barH}
                    rx="4"
                    ry="4"
                    fill={`url(#bar-grad-${chartId})`}
                    className="transition-all duration-300 hover:opacity-90"
                  />

                  {/* Top Cap */}
                  <rect
                    x={x}
                    y={y}
                    width={barWidth}
                    height="3"
                    rx="1.5"
                    fill="#ffffff"
                    opacity="0.8"
                  />

                  {/* Floating Peak Pill Badge */}
                  {isPeak && (
                    <g className="select-none">
                      <rect
                        x={x + barWidth / 2 - 24}
                        y={y - 20}
                        width="48"
                        height="16"
                        rx="8"
                        fill="#d2f84b"
                        className="shadow-sm"
                      />
                      <text
                        x={x + barWidth / 2}
                        y={y - 8}
                        textAnchor="middle"
                        fill="#0b0c0b"
                        fontSize="10"
                        fontWeight="800"
                        fontFamily="var(--font-mono, monospace)"
                      >
                        {peakLabel}
                      </text>
                    </g>
                  )}

                  {/* X-Axis Label */}
                  <text
                    x={x + barWidth / 2}
                    y={height - 10}
                    textAnchor="middle"
                    fill="#9ca3af"
                    fontSize="10"
                    fontFamily="var(--font-mono, monospace)"
                  >
                    {bar.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </CardContent>
    </Card>
  );
}
