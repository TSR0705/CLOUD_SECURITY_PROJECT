'use client';

import React, { useState } from 'react';
import { ChevronDown, ExternalLink } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface SecurityEvent {
  id: string;
  time: string;
  fileId: string;
  fileName: string;
  fileSize?: string | undefined;
  mimeType?: string | undefined;
  sha256?: string | undefined;
  decision: 'ALLOW' | 'BLOCK' | 'QUARANTINE';
  status: 'Clean' | 'Threat' | 'Review';
}

export interface RecentSecurityEventsProps {
  events?: SecurityEvent[] | undefined;
  onSelectEvent?: ((event: SecurityEvent) => void) | undefined;
  className?: string | undefined;
}

const DEFAULT_EVENTS: SecurityEvent[] = [
  {
    id: '1',
    time: '14:29 UTC',
    fileId: '#FL-2048',
    fileName: 'invoice.pdf',
    fileSize: '2.4 MB',
    mimeType: 'application/pdf',
    sha256: 'a3f9b2d8901e4f3a7c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a',
    decision: 'ALLOW',
    status: 'Clean',
  },
  {
    id: '2',
    time: '14:27 UTC',
    fileId: '#FL-2047',
    fileName: 'eicar.com',
    fileSize: '68 KB',
    mimeType: 'text/plain',
    sha256: 'b7d2e144ac901e4f3a7c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f',
    decision: 'BLOCK',
    status: 'Threat',
  },
  {
    id: '3',
    time: '14:21 UTC',
    fileId: '#FL-2046',
    fileName: 'report.zip',
    fileSize: '48.9 MB',
    mimeType: 'application/zip',
    sha256: 'c91f0d7e2b901e4f3a7c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f',
    decision: 'QUARANTINE',
    status: 'Review',
  },
  {
    id: '4',
    time: '14:18 UTC',
    fileId: '#FL-2045',
    fileName: 'contract.docx',
    fileSize: '1.2 MB',
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    sha256: 'f0a6e89bc1901e4f3a7c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f',
    decision: 'ALLOW',
    status: 'Clean',
  },
];

export function RecentSecurityEvents({
  events = DEFAULT_EVENTS,
  onSelectEvent,
  className,
}: RecentSecurityEventsProps) {
  const [timeframe, setTimeframe] = useState<'Day' | 'Week' | 'Month'>('Week');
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
          <h3 className="text-sm font-semibold text-white">Recent Security Events</h3>
          <span className="text-xs text-neutral-400 font-normal">Total (Today)</span>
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
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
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
            {events.map((evt) => {
              // Decision Pill Styling
              const decisionStyles = {
                ALLOW: 'border border-[#24c875]/40 bg-[#162718] text-[#24c875]',
                BLOCK: 'border border-[#ef5555]/40 bg-[#2b1414] text-[#ef5555]',
                QUARANTINE: 'border border-[#e8b84c]/40 bg-[#291f13] text-[#e8b84c]',
              }[evt.decision];

              // Status Pill Styling
              const statusStyles = {
                Clean: 'border border-[#24c875]/35 bg-[#142316] text-[#24c875]',
                Threat: 'border border-[#ef5555]/35 bg-[#261313] text-[#ef5555]',
                Review: 'border border-[#e8b84c]/35 bg-[#241c12] text-[#e8b84c]',
              }[evt.status];

              return (
                <tr key={evt.id} className="group hover:bg-[#191b19]/60 transition-colors">
                  <td className="py-3 font-mono text-neutral-300">{evt.time}</td>
                  <td className="py-3 font-mono text-neutral-400 font-medium">{evt.fileId}</td>
                  <td className="py-3 text-neutral-200 font-medium">{evt.fileName}</td>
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
