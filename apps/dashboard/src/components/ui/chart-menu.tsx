'use client';

/**
 * The "⋮" menu on chart panels: refresh the panel's query and export the data that is drawn.
 */
import React, { useEffect, useRef, useState } from 'react';
import { MoreVertical, RotateCw, Download } from 'lucide-react';

export function toCsv(columns: string[], rows: (string | number | null | undefined)[][]): string {
  const esc = (v: unknown) => {
    let s = v === null || v === undefined ? '' : String(v);
    if (/^[=+\-@]/.test(s)) s = `'${s}`;
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [columns, ...rows].map((r) => r.map(esc).join(',')).join('\n') + '\n';
}

export function saveText(name: string, text: string, type = 'text/csv;charset=utf-8') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface ChartMenuProps {
  label: string;
  onRefresh?: (() => void) | undefined;
  exportName?: string | undefined;
  columns?: string[] | undefined;
  rows?: (string | number | null | undefined)[][];
}

export function ChartMenu({ label, onRefresh, exportName, columns, rows }: ChartMenuProps) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', h);
    return () => document.removeEventListener('mousedown', h);
  }, []);
  return (
    <div className="relative" ref={ref}>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="text-neutral-400 hover:text-white transition-colors p-1 cursor-pointer"
        aria-label={`${label} menu`}
        aria-expanded={open}
      >
        <MoreVertical className="h-4 w-4" />
      </button>
      {open && (
        <div className="absolute right-0 z-30 mt-1 w-44 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl">
          {onRefresh && (
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onRefresh();
              }}
              className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs text-neutral-300 hover:bg-[#222522] hover:text-white cursor-pointer"
            >
              <RotateCw className="h-3.5 w-3.5" /> Refresh
            </button>
          )}
          {columns && rows && (
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                saveText(
                  `${exportName ?? label.toLowerCase().replace(/\s+/g, '-')}.csv`,
                  toCsv(columns, rows),
                );
              }}
              className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs text-neutral-300 hover:bg-[#222522] hover:text-white cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" /> Export data (CSV)
            </button>
          )}
        </div>
      )}
    </div>
  );
}
