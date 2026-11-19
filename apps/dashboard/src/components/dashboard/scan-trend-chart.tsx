'use client';

import React, { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { cn } from '../../lib/utils';
import { ChartMenu } from '../ui/chart-menu';
import type { OverviewData, SeriesPoint } from '../../lib/types/domain';

type Timeframe = 'Day' | 'Week' | 'Month';
const TF_LABEL: Record<Timeframe, string> = {
  Day: 'last 24 h, 3-hour buckets',
  Week: 'last 7 days',
  Month: 'last 30 days, 3-day buckets',
};

export interface ScanTrendChartProps {
  trend: OverviewData['scanTrend'];
  className?: string | undefined;
  onRefresh?: (() => void) | undefined;
}

/** Smooth path through points using a Catmull-Rom → cubic Bézier conversion. */
function smoothPath(pts: { x: number; y: number }[]): string {
  if (pts.length === 0) return '';
  if (pts.length === 1) return `M ${pts[0]!.x} ${pts[0]!.y}`;
  let d = `M ${pts[0]!.x} ${pts[0]!.y}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] ?? pts[i]!;
    const p1 = pts[i]!;
    const p2 = pts[i + 1]!;
    const p3 = pts[i + 2] ?? p2;
    const c1x = p1.x + (p2.x - p0.x) / 6;
    const c1y = p1.y + (p2.y - p0.y) / 6;
    const c2x = p2.x - (p3.x - p1.x) / 6;
    const c2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export function ScanTrendChart({ trend, className, onRefresh }: ScanTrendChartProps) {
  const [timeframe, setTimeframe] = useState<Timeframe>('Week');
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const series = trend[timeframe];
  const scanned: SeriesPoint[] = series.scanned;
  const threats: SeriesPoint[] = series.threats;

  const X0 = 10;
  const X1 = 310;
  const TOP = 30;
  const BASE = 100;
  const max = Math.max(1, ...scanned.map((p) => p.value), ...threats.map((p) => p.value));
  const toPts = (s: SeriesPoint[]) =>
    s.map((p, i) => ({
      x: s.length > 1 ? X0 + (i * (X1 - X0)) / (s.length - 1) : (X0 + X1) / 2,
      y: BASE - (p.value / max) * (BASE - TOP),
    }));
  const sPts = toPts(scanned);
  const tPts = toPts(threats);
  const peakThreat = Math.max(0, ...threats.map((p) => p.value));
  const apexIndex = peakThreat > 0 ? threats.findIndex((p) => p.value === peakThreat) : -1;
  const apex = apexIndex >= 0 ? tPts[apexIndex] : undefined;
  const totalScanned = scanned.reduce((a, p) => a + p.value, 0);
  const totalThreats = threats.reduce((a, p) => a + p.value, 0);
  const empty = totalScanned === 0 && totalThreats === 0;

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white tracking-tight">Scan Trend</h3>
        <div className="flex items-center gap-1">
          <div className="relative">
            <button
              type="button"
              onClick={() => setDropdownOpen((prev) => !prev)}
              aria-haspopup="listbox"
              aria-expanded={dropdownOpen}
              className="flex items-center gap-1.5 rounded-lg border border-[#242724] bg-[#191b19] px-2.5 py-1 text-xs text-neutral-300 hover:text-white hover:border-[#333733] transition-colors cursor-pointer"
            >
              <span>{timeframe}</span>
              <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
            </button>
            {dropdownOpen && (
              <div
                className="absolute right-0 mt-1 w-24 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl z-20"
                role="listbox"
              >
                {(['Day', 'Week', 'Month'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    role="option"
                    aria-selected={timeframe === t}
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
          <ChartMenu
            label={`Scan Trend (${timeframe})`}
            onRefresh={onRefresh}
            columns={['Bucket', 'Scans completed', 'Files with threat findings']}
            rows={scanned.map((p, i) => [p.label, p.value, threats[i]?.value ?? 0])}
          />
        </div>
      </div>

      <div className="relative mt-4 flex-1 flex flex-col justify-center">
        <svg
          viewBox="0 0 320 120"
          className="w-full h-32 overflow-visible"
          role="img"
          aria-label={`Scan trend, ${TF_LABEL[timeframe]}: ${totalScanned} scans, ${totalThreats} threats`}
        >
          <line
            x1="10"
            y1="45"
            x2="310"
            y2="45"
            stroke="#262a26"
            strokeDasharray="4 4"
            strokeWidth="1"
          />
          {empty ? (
            <text x="160" y="72" textAnchor="middle" fill="#737373" fontSize="10">
              No scans in this period
            </text>
          ) : (
            <>
              {apex && (
                <line
                  x1={apex.x}
                  y1={apex.y}
                  x2={apex.x}
                  y2="105"
                  stroke="#383e38"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                />
              )}
              <path
                d={smoothPath(sPts)}
                fill="none"
                stroke="#ffffff"
                strokeWidth="2.25"
                strokeLinecap="round"
              />
              <path
                d={smoothPath(tPts)}
                fill="none"
                stroke="#d2f84b"
                strokeWidth="2.5"
                strokeLinecap="round"
              />
              {sPts.map((p, i) => (
                <circle key={`s${i}`} cx={p.x} cy={p.y} r="6" fill="transparent">
                  <title>{`${scanned[i]!.label}: ${scanned[i]!.value} scan(s), ${threats[i]?.value ?? 0} threat(s)`}</title>
                </circle>
              ))}
              {apex && (
                <>
                  <circle cx={apex.x} cy={apex.y} r="4.5" fill="#d2f84b" />
                  <g
                    transform={`translate(${Math.min(Math.max(apex.x, 30), 290)}, ${Math.max(apex.y - 18, 2)})`}
                  >
                    <rect x="-22" y="-9" width="44" height="18" rx="9" fill="#d2f84b" />
                    <text
                      x="0"
                      y="3.5"
                      textAnchor="middle"
                      fill="#000000"
                      fontSize="10"
                      fontWeight="800"
                      fontFamily="sans-serif"
                    >
                      {peakThreat} {peakThreat === 1 ? 'hit' : 'hits'}
                    </text>
                  </g>
                </>
              )}
            </>
          )}
          <text x="10" y="117" fill="#737373" fontSize="8">
            {scanned[0]?.label ?? ''}
          </text>
          <text x="310" y="117" fill="#737373" fontSize="8" textAnchor="end">
            {scanned[scanned.length - 1]?.label ?? ''}
          </text>
        </svg>

        <div className="mt-3 flex items-center justify-center gap-6">
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-white inline-block" />
            <span className="text-xs text-neutral-300 font-medium">Scanned ({totalScanned})</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full bg-[#d2f84b] inline-block" />
            <span className="text-xs text-neutral-300 font-medium">Threats ({totalThreats})</span>
          </div>
        </div>
      </div>
    </div>
  );
}
