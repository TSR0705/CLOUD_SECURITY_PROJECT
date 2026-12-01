'use client';

import React, { useState } from 'react';
import { ChevronDown, ExternalLink } from 'lucide-react';
import { cn } from '../../lib/utils';

export type EventsTimeframe = 'Day' | 'Week' | 'Month';

export interface SecurityEvent {
  id: string;
  time: string;
  fileId: string;
  fileName: string;
  fileSize?: string | undefined;
  mimeType?: string | undefined;
  sha256?: string | undefined;
  decision: string; // ALLOW | BLOCK | QUARANTINE | ERROR | PENDING
  status: 'Clean' | 'Threat' | 'Review' | 'Pending' | 'Error';
  finding?: string | undefined;
}

export interface RecentSecurityEventsProps {
  events: SecurityEvent[];
  total: number;
  timeframe: EventsTimeframe;
  onTimeframeChange: (t: EventsTimeframe) => void;
  loading?: boolean | undefined;
  onSelectEvent?: ((event: SecurityEvent) => void) | undefined;
  className?: string | undefined;
}

const TF_TOTAL_LABEL: Record<EventsTimeframe, string> = {
  Day: 'Today',
  Week: 'Last 7 days',
  Month: 'Last 30 days',
};

const DECISION_STYLES: Record<string, string> = {
  ALLOW: 'border border-[#24c875]/40 bg-[#162718] text-[#24c875]',
  BLOCK: 'border border-[#ef5555]/40 bg-[#2b1414] text-[#ef5555]',
  QUARANTINE: 'border border-[#e8b84c]/40 bg-[#291f13] text-[#e8b84c]',
  ERROR: 'border border-[#ef5555]/40 bg-[#2b1414] text-[#ef5555]',
  PENDING: 'border border-neutral-600 bg-[#1b1d1b] text-neutral-300',
};
const STATUS_STYLES: Record<SecurityEvent['status'], string> = {
  Clean: 'border border-[#24c875]/35 bg-[#142316] text-[#24c875]',
  Threat: 'border border-[#ef5555]/35 bg-[#261313] text-[#ef5555]',
  Review: 'border border-[#e8b84c]/35 bg-[#241c12] text-[#e8b84c]',
  Pending: 'border border-neutral-600 bg-[#1b1d1b] text-neutral-300',
  Error: 'border border-[#ef5555]/35 bg-[#261313] text-[#ef5555]',
};

export function RecentSecurityEvents({
  events,
  total,
  timeframe,
  onTimeframeChange,
  loading,
  onSelectEvent,
  className,
}: RecentSecurityEventsProps) {
  const [dropdownOpen, setDropdownOpen] = useState(false);

  return (
    <div
      className={cn(
        'relative flex flex-col justify-between rounded-2xl border border-[#222522] bg-[#141514] p-5 select-none shadow-sm',
        className,
      )}
    >
      {/* Header */}
      <div className="flex items-center justify-between pb-4">
        <div className="flex items-baseline gap-2.5">
          <h2 className="text-sm font-semibold text-white">Recent Security Events</h2>
          <span className="text-xs text-neutral-400 font-normal">
            Total ({TF_TOTAL_LABEL[timeframe]}): {total.toLocaleString()}
          </span>
        </div>

        {/* Timeframe Dropdown */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setDropdownOpen((prev) => !prev)}
            className="flex items-center gap-1.5 rounded-lg border border-[#242724] bg-[#191b19] px-2.5 py-1 text-xs text-neutral-300 hover:text-white hover:border-[#333733] transition-colors cursor-pointer"
          >
            <span>{timeframe}</span>
            <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
          </button>

          {dropdownOpen && (
            <div className="absolute right-0 mt-1 w-24 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl z-20">
              {(['Day', 'Week', 'Month'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    onTimeframeChange(t);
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
      </div>

      {/* Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[32rem] text-left text-xs">
          <thead>
            <tr className="border-b border-[#222522] text-neutral-400 font-medium">
              <th className="pb-3 font-medium">Time</th>
              <th className="pb-3 font-medium">File ID</th>
              <th className="pb-3 font-medium">File Name</th>
              <th className="pb-3 font-medium text-center">Decision</th>
              <th className="pb-3 font-medium text-center">Status</th>
              <th className="pb-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e201e]">
            {events.length === 0 && (
              <tr>
                <td colSpan={6} className="py-8 text-center text-neutral-500">
                  {loading
                    ? 'Loading events…'
                    : `No uploads ${timeframe === 'Day' ? 'today' : `in the ${TF_TOTAL_LABEL[timeframe].toLowerCase()}`}`}
                </td>
              </tr>
            )}
            {events.map((evt) => {
              const decisionStyles = DECISION_STYLES[evt.decision] ?? DECISION_STYLES.PENDING;
              const statusStyles = STATUS_STYLES[evt.status];

              return (
                <tr key={evt.id} className="group hover:bg-[#191b19]/60 transition-colors">
                  <td className="py-3 font-mono text-neutral-300">{evt.time}</td>
                  <td className="py-3 font-mono text-neutral-400 font-medium">{evt.fileId}</td>
                  <td
                    className="py-3 text-neutral-200 font-medium max-w-[220px] truncate"
                    title={evt.finding ? `${evt.fileName} — ${evt.finding}` : evt.fileName}
                  >
                    {evt.fileName}
                  </td>
                  <td className="py-3 text-center">
                    <span
                      className={cn(
                        'inline-flex items-center justify-center rounded-full px-2.5 py-0.5 text-[10px] font-bold tracking-wide uppercase',
                        decisionStyles,
                      )}
                    >
                      {evt.decision}
                    </span>
                  </td>
                  <td className="py-3 text-center">
                    <span
                      className={cn(
                        'inline-flex items-center justify-center rounded-full px-2.5 py-0.5 text-[10px] font-semibold',
                        statusStyles,
                      )}
                    >
                      {evt.status}
                    </span>
                  </td>
                  <td className="py-3 text-right">
                    <button
                      type="button"
                      onClick={() => onSelectEvent?.(evt)}
                      className="inline-flex items-center gap-1 text-neutral-400 hover:text-white transition-colors font-medium text-xs cursor-pointer group-hover:text-white"
                    >
                      <span>View</span>
                      <ExternalLink className="h-3 w-3 opacity-0 group-hover:opacity-100 transition-opacity" />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
