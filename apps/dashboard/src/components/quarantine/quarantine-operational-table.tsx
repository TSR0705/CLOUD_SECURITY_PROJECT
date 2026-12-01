'use client';

import React, { useState } from 'react';
import { Search, Filter, ChevronDown, Check, Trash2, Search as AnalyzeIcon } from 'lucide-react';
import { TablePagination } from '../ui/table-pagination';
import type { QuarantineOperationalFile } from '../../lib/types/domain';

export interface QuarantineOperationalTableProps {
  files: QuarantineOperationalFile[];
  totalFiles?: number;
  selectedIds?: string[];
  onToggleSelect?: (id: string) => void;
  onSelectAll?: (checked: boolean) => void;
  onAnalyze?: (file: QuarantineOperationalFile) => void;
  onRelease?: (file: QuarantineOperationalFile) => void;
  onDelete?: (file: QuarantineOperationalFile) => void;
  canOperate?: boolean;
  canDelete?: boolean;
  searchQuery?: string;
  onSearchChange?: (q: string) => void;
  riskFilter?: string;
  statusFilter?: string | undefined;
  onStatusFilterChange?: ((status: string) => void) | undefined;
  onRiskFilterChange?: (r: string) => void;
  currentPage?: number;
  totalPages?: number;
  pageSize?: number;
  onPageChange?: (p: number) => void;
}

export function QuarantineOperationalTable({
  files,
  totalFiles = 0,
  canOperate = true,
  canDelete = false,
  selectedIds = [],
  onToggleSelect,
  onSelectAll,
  onAnalyze,
  onRelease,
  onDelete,
  searchQuery = '',
  onSearchChange,
  riskFilter = 'All',
  statusFilter = 'All',
  onStatusFilterChange,
  onRiskFilterChange,
  currentPage = 1,
  totalPages = 1,
  pageSize = 5,
  onPageChange = () => {},
}: QuarantineOperationalTableProps) {
  const [filterOpen, setFilterOpen] = useState(false);
  const [riskDropdownOpen, setRiskDropdownOpen] = useState(false);

  const allSelected = files.length > 0 && files.every((f) => selectedIds.includes(f.id));

  const getRiskBadge = (risk: string) => {
    if (risk === '—') return <span className="text-neutral-500">—</span>;
    switch (risk.toLowerCase()) {
      case 'high':
        return (
          <span className="inline-flex items-center rounded-md border border-[#ef5555]/30 bg-[#ef5555]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#f26b6b]">
            High
          </span>
        );
      case 'medium':
        return (
          <span className="inline-flex items-center rounded-md border border-[#e8b84c]/30 bg-[#e8b84c]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#e8b84c]">
            Medium
          </span>
        );
      case 'low':
      default:
        return (
          <span className="inline-flex items-center rounded-md border border-[#d2f84b]/30 bg-[#d2f84b]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#d2f84b]">
            Low
          </span>
        );
    }
  };

  const getStatusPill = (status: string) => {
    switch (status.toLowerCase()) {
      case 'under analysis':
        return (
          <span className="rounded-full border border-[#d2f84b]/40 bg-[#182613] px-3 py-0.5 text-xs text-[#d2f84b] font-medium">
            Under Analysis
          </span>
        );
      case 'blocked':
      case 'error':
        return (
          <span className="rounded-full border border-[#ef5555]/40 bg-[#281313] px-3 py-0.5 text-xs text-[#ef5555] font-medium">
            {status}
          </span>
        );
      case 'approved – promoting':
        return (
          <span className="rounded-full border border-[#24c875]/40 bg-[#13281c] px-3 py-0.5 text-xs text-[#24c875] font-medium">
            Approved – promoting
          </span>
        );
      case 'in review':
        return (
          <span className="rounded-full border border-neutral-600/40 bg-[#1e201e] px-3 py-0.5 text-xs text-neutral-300 font-medium">
            In Review
          </span>
        );
      case 'quarantined':
      default:
        return (
          <span className="rounded-full border border-[#e8b84c]/40 bg-[#282113] px-3 py-0.5 text-xs text-[#e8b84c] font-medium">
            Quarantined
          </span>
        );
    }
  };

  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 space-y-4 select-none">
      {/* Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2">
        <div className="flex items-center gap-3">
          <h2 className="text-base sm:text-lg font-bold text-white tracking-tight">
            Quarantined Files
          </h2>
          <span className="rounded-full border border-[#2b302b] bg-[#1a1d1a] px-2.5 py-0.5 font-mono text-xs text-neutral-300">
            Total: {totalFiles}
          </span>
        </div>

        {/* Right Controls */}
        <div className="flex items-center gap-2.5 flex-wrap sm:flex-nowrap">
          {/* Search */}
          <div className="relative flex-1 sm:w-72">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-neutral-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange?.(e.target.value)}
              placeholder="Search by file name, file ID or hash..."
              className="w-full rounded-xl border border-[#242724] bg-[#0b0c0b] pl-9 pr-3 py-2 text-xs text-white placeholder-neutral-500 outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Filter Popover Button */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setFilterOpen((v) => !v)}
              aria-label="Filter quarantined files by status"
              aria-expanded={filterOpen}
              title={statusFilter === 'All' ? 'Filter by status' : `Status: ${statusFilter}`}
              className={`rounded-xl border p-2 transition-colors ${
                statusFilter !== 'All'
                  ? 'border-[#d2f84b]/60 bg-[#d2f84b]/10 text-[#d2f84b]'
                  : 'border-[#242724] bg-[#141614] text-neutral-400 hover:text-white'
              }`}
            >
              <Filter className="h-4 w-4" />
            </button>
            {filterOpen && (
              <div className="absolute right-0 top-full mt-1 z-30 w-40 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
                <div className="px-3 py-1 text-[10px] uppercase tracking-wider text-neutral-500">
                  Status
                </div>
                {['All', 'Quarantined', 'In Review', 'Blocked', 'Error', 'Approved'].map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => {
                      onStatusFilterChange?.(st);
                      setFilterOpen(false);
                    }}
                    className={`w-full px-3 py-1.5 text-left text-xs ${
                      statusFilter === st
                        ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]'
                        : 'text-neutral-300 hover:bg-[#1a1d1a]'
                    }`}
                  >
                    {st === 'All' ? 'All Statuses' : st}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Risk Level Dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setRiskDropdownOpen((v) => !v)}
              aria-label="Filter by risk"
              className="flex items-center gap-1.5 rounded-xl border border-[#242724] bg-[#141614] px-3 py-2 text-xs text-neutral-300 hover:text-white hover:border-[#383e38] transition-colors"
            >
              <span>Risk: {riskFilter}</span>
              <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
            </button>
            {riskDropdownOpen && (
              <div className="absolute right-0 top-full mt-1 z-30 w-32 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
                {['All', 'High', 'Medium', 'Low'].map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => {
                      onRiskFilterChange?.(r);
                      setRiskDropdownOpen(false);
                    }}
                    className={`w-full px-3 py-1.5 text-left text-xs ${
                      riskFilter === r
                        ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]'
                        : 'text-neutral-300 hover:bg-[#1a1d1a]'
                    }`}
                  >
                    {r === 'All' ? 'All Risks' : r}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#242724] text-neutral-400 font-semibold uppercase tracking-wider text-[11px]">
              <th className="py-3 px-3 w-10">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={(e) => onSelectAll?.(e.target.checked)}
                  aria-label="Select all quarantined files"
                  className="rounded bg-[#0b0c0b] border-[#333733] accent-[#d2f84b]"
                />
              </th>
              <th className="py-3 px-3">Time</th>
              <th className="py-3 px-3">File ID</th>
              <th className="py-3 px-3">File Name</th>
              <th className="py-3 px-3">Threat Type</th>
              <th className="py-3 px-3">Risk Level</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e211e]">
            {files.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-neutral-500 font-mono">
                  No quarantined records found.
                </td>
              </tr>
            ) : (
              files.map((file) => {
                const isSelected = selectedIds.includes(file.id);
                return (
                  <tr
                    key={file.id}
                    className={`hover:bg-[#1a1d1a]/50 transition-colors ${
                      isSelected ? 'bg-[#182018]/40' : ''
                    }`}
                  >
                    <td className="py-3.5 px-3">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => onToggleSelect?.(file.id)}
                        aria-label={`Select ${file.fileName}`}
                        className="rounded bg-[#0b0c0b] border-[#333733] accent-[#d2f84b]"
                      />
                    </td>
                    <td className="py-3.5 px-3 font-mono text-neutral-400">{file.time}</td>
                    <td className="py-3.5 px-3 font-mono font-bold text-[#d2f84b]">
                      {file.fileId}
                    </td>
                    <td className="py-3.5 px-3 font-medium text-white">{file.fileName}</td>
                    <td className="py-3.5 px-3 text-neutral-400">{file.threatType}</td>
                    <td className="py-3.5 px-3">{getRiskBadge(file.riskLevel)}</td>
                    <td className="py-3.5 px-3">{getStatusPill(file.status)}</td>
                    <td className="py-3.5 px-3 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => onAnalyze?.(file)}
                          aria-label={`Analyze ${file.fileName}`}
                          className="flex items-center gap-1 rounded-lg border border-[#242724] bg-[#141614] hover:bg-[#1f221f] text-neutral-300 hover:text-white px-2.5 py-1 text-xs transition-colors"
                        >
                          <AnalyzeIcon className="h-3 w-3" />
                          <span>Analyze</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onRelease?.(file)}
                          disabled={!canOperate || !file.eligibleForRelease}
                          title={!canOperate ? 'Requires admin or analyst' : file.releaseReason}
                          aria-label={`Release ${file.fileName}`}
                          className="flex items-center gap-1 rounded-lg border border-[#242724] bg-[#141614] hover:bg-[#1f221f] text-neutral-300 hover:text-[#d2f84b] px-2.5 py-1 text-xs transition-colors disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer"
                        >
                          <Check className="h-3 w-3 text-[#d2f84b]" />
                          <span>Release</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => onDelete?.(file)}
                          disabled={!canDelete}
                          title={
                            canDelete
                              ? 'Soft-delete (audited)'
                              : 'Only administrators can delete files'
                          }
                          aria-label={`Delete ${file.fileName}`}
                          className="flex items-center gap-1 rounded-lg border border-[#242724] bg-[#141614] hover:bg-[#201515] text-neutral-300 hover:text-red-400 px-2.5 py-1 text-xs transition-colors disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer"
                        >
                          <Trash2 className="h-3 w-3 text-neutral-400 hover:text-red-400" />
                          <span>Delete</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <TablePagination
        currentPage={currentPage}
        totalPages={totalPages}
        totalEntries={totalFiles}
        pageSize={pageSize}
        entryLabel="files"
        onPageChange={onPageChange}
      />
    </div>
  );
}
