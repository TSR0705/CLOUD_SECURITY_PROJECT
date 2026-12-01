'use client';

/**
 * Panel, table, badge and formatting pieces shared by the operator dashboard screens that are
 * built from the User Management table and the dark chart panels: the platform-owner console
 * (/admin) and the customer console (/console).
 */
import React, { useState } from 'react';

/** Panel surface used by the dashboard's chart and table cards. */
export const panel = 'rounded-2xl border border-[#242724] bg-[#141614] p-5';
export const panelTitle = 'text-sm font-semibold text-white';

/** Table classes from the User Management table. */
export const tbl = {
  /** Data tables keep a 30rem minimum and scroll inside an overflow-x-auto wrapper on narrower screens instead of squashing their columns. */
  table: 'w-full min-w-[30rem] text-left border-collapse',
  /** Two-column label/value tables that should wrap instead of scrolling. */
  tableFluid: 'w-full text-left border-collapse',
  headRow:
    'border-b border-[#242724] text-[11px] font-semibold text-neutral-400 uppercase tracking-wider',
  th: 'py-3 px-3',
  body: 'divide-y divide-[#1e221e] text-xs',
  row: 'hover:bg-[#191d19]/60 transition-colors',
  td: 'py-3.5 px-3',
  empty: 'py-12 text-center text-neutral-400 text-xs',
};

/** "Total: N" chip next to a table title. */
export function TotalChip({ n }: { n: number }) {
  return (
    <span className="rounded-full bg-[#1c1f1c] border border-[#2a2c2a] px-2.5 py-0.5 text-xs text-neutral-300 font-mono">
      Total: {n.toLocaleString()}
    </span>
  );
}

/** Search box from the User Management table. */
export function TableSearch({
  value,
  onChange,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <input
      type="text"
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      aria-label={placeholder}
      className="w-full bg-[#0e100e] border border-[#242724] rounded-xl pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors"
    />
  );
}

export const selectClass =
  'bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors cursor-pointer';

const BADGE = {
  green: 'bg-[#19331e] border border-[#24c875]/30 text-[#24c875]',
  amber: 'bg-[#332614] border border-[#e8b84c]/30 text-[#e8b84c]',
  red: 'bg-[#331616] border border-[#ef5555]/30 text-[#ef5555]',
  lime: 'bg-[#242b1a] border border-[#3e4a24] text-[#d2f84b]',
  grey: 'bg-neutral-800 text-neutral-400',
} as const;

const STATUS_COLOR: Record<string, keyof typeof BADGE> = {
  ACTIVE: 'green',
  PROMOTED: 'green',
  SUCCEEDED: 'green',
  SUSPENDED: 'red',
  BLOCKED: 'red',
  ERROR: 'red',
  FAILED: 'red',
  DEAD: 'red',
  LOCKED: 'red',
  IN_REVIEW: 'amber',
  QUARANTINED: 'amber',
  QUEUED: 'amber',
  RUNNING: 'amber',
  OWNER: 'lime',
  // Decision results, scan outcomes and API key states shown in the customer console.
  ALLOW: 'green',
  PASS: 'green',
  BLOCK: 'red',
  FAIL: 'red',
  REVOKED: 'red',
  QUARANTINE: 'amber',
  EXPIRED: 'amber',
  SCANNING: 'amber',
};

export const STATUS_HEX: Record<keyof typeof BADGE, string> = {
  green: '#24c875',
  amber: '#e8b84c',
  red: '#ef5555',
  lime: '#d2f84b',
  grey: '#737873',
};

export function statusColor(status: string): keyof typeof BADGE {
  return STATUS_COLOR[status.toUpperCase()] ?? 'grey';
}

/** Status badge in the User Management style. */
export function StatusPill({ status, label }: { status: string; label?: string }) {
  const text = label ?? status.replace(/_/g, ' ').toLowerCase();
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize ${BADGE[statusColor(status)]}`}
    >
      {text}
    </span>
  );
}

/** Initials tile from the User Management table. */
export function Initials({ text }: { text: string }) {
  const parts = text
    .replace(/@.*/, '')
    .split(/[\s._-]+/)
    .filter(Boolean);
  const initials = (parts.length > 1 ? parts[0]![0]! + parts[1]![0]! : text.slice(0, 2))
    .toUpperCase()
    .slice(0, 2);
  return (
    <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-[#222622] border border-[#333733] text-xs font-bold text-neutral-200 shrink-0">
      {initials}
    </div>
  );
}

/** Client-side paging for the TablePagination footer. */
export function usePage<T>(rows: T[], pageSize = 10) {
  const [page, setPage] = useState(1);
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(page, totalPages);
  return {
    page: current,
    setPage,
    totalPages,
    pageSize,
    rows: rows.slice((current - 1) * pageSize, current * pageSize),
  };
}

export const when = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString() : '—';

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}
