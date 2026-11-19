'use client';

import React, { useId } from 'react';
import { ChartMenu } from '../ui/chart-menu';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { cn } from '../../lib/utils';
import type { SystemLoadTimePoint } from '../../lib/types/domain';

export interface SystemLoadChartPanelProps {
  data: SystemLoadTimePoint[];
  currentCpu: number;
  currentMemory: number;
  className?: string;
  onRefresh?: () => void;
}

export function SystemLoadChartPanel({
  data,
  currentCpu,
  currentMemory,
  className,
  onRefresh,
}: SystemLoadChartPanelProps) {
  const chartId = useId().replace(/:/g, '');

  const yTicks = [100, 80, 60, 40, 20, 0];

  // SVG coordinate system
  const width = 500;
  const height = 200;
  const padLeft = 45;
  const padRight = 15;
  const padTop = 25;
  const padBottom = 35;

  const chartW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;

  const pointsCount = data.length > 0 ? data.length : 6;
  const xStep = chartW / Math.max(1, pointsCount - 1);

  // Map values to coordinates
  const cpuCoords = data.map((d, i) => {
    const x = padLeft + i * xStep;
    const y = padTop + chartH - (Math.min(100, Math.max(0, d.cpuPercent)) / 100) * chartH;
    return { x, y };
  });

  const memCoords = data.map((d, i) => {
    const x = padLeft + i * xStep;
    const y = padTop + chartH - (Math.min(100, Math.max(0, d.memoryPercent)) / 100) * chartH;
    return { x, y };
  });

  // Catmull-Rom or cubic spline builder
  const buildSmoothPath = (pts: { x: number; y: number }[]): string => {
    if (pts.length === 0) return '';
    if (pts.length === 1) return `M ${pts[0]!.x} ${pts[0]!.y}`;

    let path = `M ${pts[0]!.x} ${pts[0]!.y}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[i === 0 ? i : i - 1]!;
      const p1 = pts[i]!;
      const p2 = pts[i + 1]!;
      const p3 = pts[i + 2 < pts.length ? i + 2 : i + 1]!;

      const cp1x = p1.x + (p2.x - p0.x) / 6;
      const cp1y = p1.y + (p2.y - p0.y) / 6;
      const cp2x = p2.x - (p3.x - p1.x) / 6;
      const cp2y = p2.y - (p3.y - p1.y) / 6;

      path += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
    }
    return path;
  };

  const cpuLinePath = buildSmoothPath(cpuCoords);
  const memLinePath = buildSmoothPath(memCoords);

  const baselineY = padTop + chartH;
  const cpuAreaPath =
    cpuCoords.length > 0
      ? `${cpuLinePath} L ${cpuCoords[cpuCoords.length - 1]!.x.toFixed(1)} ${baselineY} L ${cpuCoords[0]!.x.toFixed(1)} ${baselineY} Z`
      : '';
  const memAreaPath =
    memCoords.length > 0
      ? `${memLinePath} L ${memCoords[memCoords.length - 1]!.x.toFixed(1)} ${baselineY} L ${memCoords[0]!.x.toFixed(1)} ${baselineY} Z`
      : '';

  return (
    <Card
      className={cn(
        'border-[#242724] bg-[#141614] rounded-2xl p-5 flex flex-col justify-between',
        className,
      )}
    >
      <CardHeader className="p-0 pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm sm:text-base font-semibold text-white">
          System Load (CPU &amp; Memory)
        </CardTitle>
        <div className="flex items-center gap-4">
          {/* Dual Legend */}
          <div className="flex items-center gap-3 text-xs font-mono">
            <span className="flex items-center gap-1.5 text-[#d2f84b] font-bold">
              <span className="h-2 w-2 rounded-full bg-[#d2f84b]" />
              CPU {currentCpu}%
            </span>
            <span className="flex items-center gap-1.5 text-neutral-300 font-bold">
              <span className="h-2 w-2 rounded-full bg-white" />
              Memory {currentMemory}%
            </span>
          </div>

          <ChartMenu
            label="System Load"
            onRefresh={onRefresh}
            columns={['Time (UTC)', 'CPU (%)', 'Memory (%)']}
            rows={data.map((p) => [p.time, p.cpuPercent, p.memoryPercent])}
          />
        </div>
      </CardHeader>

      <CardContent className="p-0 pt-2">
        <div className="w-full relative aspect-[500/200] max-h-56">
          {data.length < 2 && (
            <p className="mb-1 text-[11px] text-neutral-500">
              Collecting samples — the API records CPU and memory once per sampling interval (last
              24 h shown).
            </p>
          )}
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full h-full overflow-visible"
            aria-label="System Load CPU and Memory chart"
          >
            <defs>
              <linearGradient id={`cpu-grad-${chartId}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#d2f84b" stopOpacity="0.25" />
                <stop offset="100%" stopColor="#d2f84b" stopOpacity="0.0" />
              </linearGradient>
              <linearGradient id={`mem-grad-${chartId}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.15" />
                <stop offset="100%" stopColor="#ffffff" stopOpacity="0.0" />
              </linearGradient>
            </defs>

            {/* Horizontal Gridlines & Y-Axis Labels */}
            {yTicks.map((tick) => {
              const y = padTop + chartH - (tick / 100) * chartH;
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
                    {tick}%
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

            {/* Area Fills */}
            {memAreaPath && <path d={memAreaPath} fill={`url(#mem-grad-${chartId})`} />}
            {cpuAreaPath && <path d={cpuAreaPath} fill={`url(#cpu-grad-${chartId})`} />}

            {/* Memory Line (White) */}
            {memLinePath && (
              <path
                d={memLinePath}
                fill="none"
                stroke="#ffffff"
                strokeWidth="2.0"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* CPU Line (Neon-Lime) */}
            {cpuLinePath && (
              <path
                d={cpuLinePath}
                fill="none"
                stroke="#d2f84b"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            )}

            {/* X-Axis Labels */}
            {data.map((d, i) => {
              const x = padLeft + i * xStep;
              return (
                <text
                  key={d.time}
                  x={x}
                  y={height - 10}
                  textAnchor="middle"
                  fill="#9ca3af"
                  fontSize="10"
                  fontFamily="var(--font-mono, monospace)"
                >
                  {d.time}
                </text>
              );
            })}
          </svg>
        </div>
      </CardContent>
    </Card>
  );
}
