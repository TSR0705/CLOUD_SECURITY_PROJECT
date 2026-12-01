'use client';

import React from 'react';
import { Search, FileText, ArrowDownToLine, Eye } from 'lucide-react';
import { TablePagination } from '../ui/table-pagination';
import type { ReportItem } from '../../lib/types/domain';

export interface ReportsTableProps {
  reports: ReportItem[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  search: string;
  type: string;
  onSearchChange: (search: string) => void;
  onTypeChange: (type: string) => void;
  onPageChange: (page: number) => void;
  onDownload: (report: ReportItem) => void;
  onView: (report: ReportItem) => void;
}

export function ReportsTable({
  reports,
  total,
  page,
  pageSize,
  totalPages,
  search,
  type,
  onSearchChange,
  onTypeChange,
  onPageChange,
  onDownload,
  onView,
}: ReportsTableProps) {
  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5">
      {/* Header & Controls Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-4 border-b border-[#242724]">
        <div className="flex items-center gap-2.5">
          <h2 className="text-base font-semibold text-white">Reports</h2>
          <span className="rounded-full bg-[#1c1f1c] border border-[#2a2c2a] px-2.5 py-0.5 text-xs text-neutral-300 font-mono">
            Total: {total.toLocaleString()}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Search Input */}
          <div className="relative min-w-[200px] sm:min-w-[240px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search by report name..."
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Type Filter Select */}
          <div className="relative">
            <select
              value={type}
              onChange={(e) => onTypeChange(e.target.value)}
              aria-label="Filter reports by type"
              className="bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors cursor-pointer"
            >
              <option value="All">Type: All</option>
              <option value="Activity">Activity</option>
              <option value="Security">Security</option>
              <option value="Quarantine">Quarantine</option>
              <option value="Storage">Storage</option>
              <option value="Audit">Audit</option>
            </select>
          </div>
        </div>
      </div>

      {/* Reports Data Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left border-collapse">
          <thead>
            <tr className="border-b border-[#242724] text-[11px] font-semibold text-neutral-400 uppercase tracking-wider">
              <th className="py-3 px-3">Report Name</th>
              <th className="py-3 px-3">Type</th>
              <th className="py-3 px-3">Period</th>
              <th className="py-3 px-3">Generated On</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e221e] text-xs">
            {reports.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-12 text-center text-neutral-400 text-xs">
                  No reports found matching your criteria.
                </td>
              </tr>
            ) : (
              reports.map((report) => (
                <tr key={report.id} className="hover:bg-[#191d19]/60 transition-colors group">
                  <td className="py-3.5 px-3">
                    <div className="flex items-center gap-2.5">
                      <FileText className="h-4 w-4 text-neutral-400 shrink-0 group-hover:text-white transition-colors" />
                      <span className="font-medium text-white">{report.name}</span>
                    </div>
                  </td>
                  <td className="py-3.5 px-3 text-neutral-300">{report.type}</td>
                  <td className="py-3.5 px-3 text-neutral-400">{report.period}</td>
                  <td className="py-3.5 px-3 font-mono text-neutral-400">{report.generatedOn}</td>
                  <td className="py-3.5 px-3">
                    <span className="inline-flex items-center rounded-full bg-[#19331e] border border-[#24c875]/30 text-[#24c875] px-2.5 py-0.5 text-[11px] font-medium">
                      {report.status}
                    </span>
                  </td>
                  <td className="py-3.5 px-3 text-right">
                    <div className="inline-flex items-center justify-end gap-3">
                      <button
                        type="button"
                        onClick={() => onDownload(report)}
                        className="inline-flex items-center gap-1 text-xs text-neutral-400 hover:text-white transition-colors"
                      >
                        <ArrowDownToLine className="h-3.5 w-3.5" />
                        <span>Download</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onView(report)}
                        className="inline-flex items-center gap-1 text-xs text-neutral-400 hover:text-white transition-colors"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        <span>View</span>
                      </button>
                    </div>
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
        entryLabel="reports"
        onPageChange={onPageChange}
      />
    </div>
  );
}
