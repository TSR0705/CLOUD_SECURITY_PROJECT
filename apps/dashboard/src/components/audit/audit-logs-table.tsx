'use client';

import React from 'react';
import { Search, SlidersHorizontal, Eye } from 'lucide-react';
import { TablePagination } from '../ui/table-pagination';
import type { AuditLogEntry, AuditSeverity } from '../../lib/types/domain';

export interface AuditLogsTableProps {
  logs: AuditLogEntry[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  search: string;
  severity: string;
  category?: string;
  onCategoryChange?: (category: string) => void;
  onSearchChange: (search: string) => void;
  onSeverityChange: (severity: string) => void;
  onPageChange: (page: number) => void;
  onViewLog: (log: AuditLogEntry) => void;
}

export function AuditLogsTable({
  logs,
  total,
  page,
  pageSize,
  totalPages,
  search,
  severity,
  category = 'All',
  onCategoryChange,
  onSearchChange,
  onSeverityChange,
  onPageChange,
  onViewLog,
}: AuditLogsTableProps) {
  const [showCategory, setShowCategory] = React.useState(category !== 'All');
  const renderSeverityBadge = (sev: AuditSeverity) => {
    switch (sev) {
      case 'Info':
        return (
          <span className="inline-flex items-center rounded-full bg-[#19331e] border border-[#24c875]/30 text-[#24c875] px-2.5 py-0.5 text-[11px] font-medium">
            Info
          </span>
        );
      case 'Warning':
        return (
          <span className="inline-flex items-center rounded-full bg-[#332614] border border-[#e8b84c]/30 text-[#e8b84c] px-2.5 py-0.5 text-[11px] font-medium">
            Warning
          </span>
        );
      case 'Critical':
        return (
          <span className="inline-flex items-center rounded-full bg-[#331616] border border-[#ef5555]/30 text-[#ef5555] px-2.5 py-0.5 text-[11px] font-medium">
            Critical
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center rounded-full bg-neutral-800 text-neutral-400 px-2.5 py-0.5 text-[11px]">
            {sev}
          </span>
        );
    }
  };

  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5">
      {/* Header & Controls Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-4 border-b border-[#242724]">
        <div className="flex items-center gap-2.5">
          <h2 className="text-base font-semibold text-white">Audit Logs</h2>
          <span className="rounded-full bg-[#1c1f1c] border border-[#2a2c2a] px-2.5 py-0.5 text-xs text-neutral-300 font-mono">
            Total: {total.toLocaleString()}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Search Input */}
          <div className="relative min-w-[200px] sm:min-w-[260px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search by event, user or resource..."
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Filter Icon Button */}
          <button
            type="button"
            onClick={() => setShowCategory((v) => !v)}
            className={`p-2 border rounded-xl transition-colors cursor-pointer ${showCategory || category !== 'All' ? 'border-[#d2f84b]/60 text-[#d2f84b] bg-[#1a1f14]' : 'border-[#242724] bg-[#0e100e] text-neutral-400 hover:text-white'}`}
            aria-label="Filter by event category"
            aria-pressed={showCategory}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
          </button>
          {showCategory && onCategoryChange && (
            <select
              value={category}
              onChange={(e) => onCategoryChange(e.target.value)}
              aria-label="Filter audit logs by category"
              className="bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] cursor-pointer"
            >
              {[
                'All',
                'File Upload',
                'File Scan',
                'Quarantine',
                'File Release',
                'User/Login',
                'Others',
              ].map((c) => (
                <option key={c} value={c}>
                  {c === 'All' ? 'Category: All' : c}
                </option>
              ))}
            </select>
          )}

          {/* Severity Filter Select */}
          <div className="relative">
            <select
              value={severity}
              onChange={(e) => onSeverityChange(e.target.value)}
              aria-label="Filter audit logs by severity"
              className="bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors cursor-pointer"
            >
              <option value="Severity: All">Severity: All</option>
              <option value="Info">Info</option>
              <option value="Warning">Warning</option>
              <option value="Critical">Critical</option>
            </select>
          </div>
        </div>
      </div>

      {/* Audit Logs Data Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left border-collapse">
          <thead>
            <tr className="border-b border-[#242724] text-[11px] font-semibold text-neutral-400 uppercase tracking-wider">
              <th className="py-3 px-3">Time</th>
              <th className="py-3 px-3">User</th>
              <th className="py-3 px-3">Event</th>
              <th className="py-3 px-3">Resource</th>
              <th className="py-3 px-3">Details</th>
              <th className="py-3 px-3">Severity</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e221e] text-xs">
            {logs.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-12 text-center text-neutral-400 text-xs">
                  No audit records found matching your criteria.
                </td>
              </tr>
            ) : (
              logs.map((log) => (
                <tr key={log.id} className="hover:bg-[#191d19]/60 transition-colors group">
                  <td className="py-3.5 px-3 font-mono text-neutral-400 whitespace-nowrap">
                    {log.time}
                  </td>
                  <td className="py-3.5 px-3 font-mono text-neutral-200 font-medium">{log.user}</td>
                  <td className="py-3.5 px-3 text-white font-medium whitespace-nowrap">
                    {log.event}
                  </td>
                  <td className="py-3.5 px-3 font-mono text-neutral-400 whitespace-nowrap">
                    {log.resource}
                  </td>
                  <td
                    className="py-3.5 px-3 text-neutral-300 max-w-xs truncate"
                    title={log.details}
                  >
                    {log.details}
                  </td>
                  <td className="py-3.5 px-3 whitespace-nowrap">
                    {renderSeverityBadge(log.severity)}
                  </td>
                  <td className="py-3.5 px-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onViewLog(log)}
                      className="inline-flex items-center gap-1 text-xs text-neutral-400 hover:text-white transition-colors"
                      aria-label={`View audit event ${log.id}`}
                    >
                      <Eye className="h-3.5 w-3.5" />
                      <span>View</span>
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <TablePagination
        currentPage={page}
        totalPages={totalPages}
        totalEntries={total}
        pageSize={pageSize}
        entryLabel="logs"
        onPageChange={onPageChange}
      />
    </div>
  );
}
