'use client';

/**
 * Two smooth lines (white = primary, lime = secondary) drawn from real series. The apex marker and
 * pill sit on the secondary series' maximum. Empty series render an explicit "no data" state.
 */
import React from 'react';

export interface DualLineChartProps {
  primary: { label: string; value: number }[];
  secondary: { label: string; value: number }[];
  pillLabel?: string | undefined;
  height?: number | undefined;
}

function path(points: { x: number; y: number }[]): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0]!.x} ${points[0]!.y}`;
  let d = `M ${points[0]!.x} ${points[0]!.y}`;
  for (let i = 1; i < points.length; i++) {
    const p0 = points[i - 1]!;
    const p1 = points[i]!;
    const cx = (p0.x + p1.x) / 2;
    d += ` C ${cx} ${p0.y}, ${cx} ${p1.y}, ${p1.x} ${p1.y}`;
  }
  return d;
}

export function DualLineChart({ primary, secondary, pillLabel, height = 120 }: DualLineChartProps) {
  const pillW = Math.max(40, (pillLabel?.length ?? 0) * 6 + 14);
  const n = Math.max(primary.length, secondary.length);
  const max = Math.max(1, ...primary.map((p) => p.value), ...secondary.map((p) => p.value));
  const X0 = 15;
  const X1 = 305;
  const Y0 = 25;
  const Y1 = 112;
  const xAt = (i: number) => (n <= 1 ? (X0 + X1) / 2 : X0 + ((X1 - X0) * i) / (n - 1));
  const yAt = (v: number) => Y1 - ((Y1 - Y0) * v) / max;
  const p1 = primary.map((p, i) => ({ x: xAt(i), y: yAt(p.value) }));
  const p2 = secondary.map((p, i) => ({ x: xAt(i), y: yAt(p.value) }));
  const allZero = primary.every((p) => p.value === 0) && secondary.every((p) => p.value === 0);
  let apex = 0;
  secondary.forEach((p, i) => {
    if (p.value > (secondary[apex]?.value ?? 0)) apex = i;
  });
  const apexPt = p2[apex];

  return (
    <div className="w-full">
      <svg
        viewBox="0 0 320 125"
        className="w-full h-auto overflow-visible"
        style={{ maxHeight: height + 20 }}
        aria-hidden="true"
      >
        {[25, 55, 85].map((y) => (
          <line
            key={y}
            x1="10"
            y1={y}
            x2="310"
            y2={y}
            stroke="#242724"
            strokeDasharray="4 4"
            strokeWidth="1"
          />
        ))}
        <line x1="10" y1="115" x2="310" y2="115" stroke="#242724" strokeWidth="1" />
        {allZero ? (
          <text
            x="160"
            y="72"
            textAnchor="middle"
            fill="#6b7280"
            fontSize="10"
            fontFamily="monospace"
          >
            No scans in this period
          </text>
        ) : (
          <>
            <path d={path(p1)} fill="none" stroke="#ffffff" strokeWidth="2" strokeLinecap="round" />
            <path
              d={path(p2)}
              fill="none"
              stroke="#d2f84b"
              strokeWidth="2.25"
              strokeLinecap="round"
            />
            {apexPt && (secondary[apex]?.value ?? 0) > 0 && (
              <>
                <line
                  x1={apexPt.x}
                  y1={apexPt.y}
                  x2={apexPt.x}
                  y2="115"
                  stroke="#d2f84b"
                  strokeDasharray="3 3"
                  strokeWidth="1.2"
                />
                <circle cx={apexPt.x} cy={apexPt.y} r="4.5" fill="#d2f84b" />
                <circle cx={apexPt.x} cy={apexPt.y} r="8" fill="#d2f84b" fillOpacity="0.25" />
                {pillLabel && (
                  <g
                    transform={`translate(${Math.min(320 - pillW / 2 - 2, Math.max(pillW / 2 + 2, apexPt.x))}, ${Math.max(10, apexPt.y - 14)})`}
                  >
                    <rect x={-pillW / 2} y="-8" width={pillW} height="16" rx="8" fill="#d2f84b" />
                    <text
                      x="0"
                      y="3.5"
                      textAnchor="middle"
                      fill="#000"
                      fontSize="10"
                      fontWeight="800"
                      fontFamily="sans-serif"
                    >
                      {pillLabel}
                    </text>
                  </g>
                )}
              </>
            )}
          </>
        )}
      </svg>
      <div className="mt-1 flex justify-between px-1 text-[10px] text-neutral-500 font-mono">
        <span>{primary[0]?.label ?? ''}</span>
        <span>{primary[primary.length - 1]?.label ?? ''}</span>
      </div>
    </div>
  );
}
