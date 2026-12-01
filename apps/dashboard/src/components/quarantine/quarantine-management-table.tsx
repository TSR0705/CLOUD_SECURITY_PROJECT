'use client';

import React from 'react';
import { Download, RotateCw, CheckCircle2 } from 'lucide-react';
import { TablePagination } from '../ui/table-pagination';
import type { QuarantineManagementFile } from '../../lib/types/domain';

export interface QuarantineManagementTableProps {
  files: QuarantineManagementFile[];
  totalFiles?: number;
  selectedIds?: string[];
  onToggleSelect?: (id: string) => void;
  onSelectAll?: (checked: boolean) => void;
  onViewClick?: (file: QuarantineManagementFile) => void;
  onExportClick?: () => void;
  currentPage?: number;
  totalPages?: number;
  pageSize?: number;
  onPageChange?: (p: number) => void;
}

export function QuarantineManagementTable({
  files,
  totalFiles = 0,
  selectedIds = [],
  onToggleSelect,
  onSelectAll,
  onViewClick,
  onExportClick,
  currentPage = 1,
  totalPages = 1,
  pageSize = 5,
  onPageChange = () => {},
}: QuarantineManagementTableProps) {
  const allSelected = files.length > 0 && files.every((f) => selectedIds.includes(f.id));

  const getRiskBadge = (risk: string) => {
    if (!risk || risk === '—') {
      return <span className="font-mono text-neutral-500">—</span>;
    }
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
      case 'blocked':
        return (
          <span className="rounded-full border border-[#ef5555]/40 bg-[#281313] px-3 py-0.5 text-xs text-[#ef5555] font-medium">
            Blocked
          </span>
        );
      case 'error':
        return (
          <span className="rounded-full border border-[#ef5555]/40 bg-[#281313] px-3 py-0.5 text-xs text-[#ef5555] font-medium">
            Error
          </span>
        );
      case 'approved':
        return (
          <span className="rounded-full border border-[#24c875]/40 bg-[#13281c] px-3 py-0.5 text-xs text-[#24c875] font-medium">
            Approved
          </span>
        );
      case 'awaiting review':
        return (
          <span className="rounded-full border border-[#e8b84c]/40 bg-[#282113] px-3 py-0.5 text-xs text-[#e8b84c] font-medium">
            Awaiting Review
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
      <div className="flex items-center justify-between pb-2">
        <div className="flex items-center gap-3">
          <h2 className="text-base sm:text-lg font-bold text-white tracking-tight">
            Quarantined Files
          </h2>
          <span className="rounded-full border border-[#2b302b] bg-[#1a1d1a] px-2.5 py-0.5 font-mono text-xs text-neutral-300">
            Total: {totalFiles}
          </span>
        </div>

        <button
          type="button"
          onClick={onExportClick}
          aria-label="Export quarantined files"
          className="flex items-center gap-2 rounded-xl border border-[#242724] bg-[#141614] hover:bg-[#1a1d1a] text-white px-3.5 py-1.5 text-xs font-semibold transition-colors"
        >
          <Download className="h-3.5 w-3.5 text-white" />
          <span>Export</span>
        </button>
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
                  aria-label="Select all management files"
                  className="rounded bg-[#0b0c0b] border-[#333733] accent-[#d2f84b]"
                />
              </th>
              <th className="py-3 px-3">Time</th>
              <th className="py-3 px-3">File ID</th>
              <th className="py-3 px-3">File Name</th>
              <th className="py-3 px-3">Size</th>
              <th className="py-3 px-3">Scan Status</th>
              <th className="py-3 px-3">Threat Finding</th>
              <th className="py-3 px-3">Risk Level</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e211e]">
            {files.length === 0 ? (
              <tr>
                <td colSpan={10} className="py-8 text-center text-neutral-500 font-mono">
                  No quarantined records matching criteria.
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
                    <td className="py-3.5 px-3 font-mono text-neutral-300">{file.size}</td>

                    {/* Scan Status: animated spinner or green check */}
                    <td className="py-3.5 px-3">
                      {file.scanStatus === 'Scanning...' ? (
                        <span className="inline-flex items-center gap-1.5 text-neutral-300">
                          <RotateCw className="h-3.5 w-3.5 animate-spin text-[#d2f84b]" />
                          <span>Scanning...</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-[#24c875]">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          <span>Completed</span>
                        </span>
                      )}
                    </td>

                    <td className="py-3.5 px-3 font-mono text-neutral-300">{file.threatFinding}</td>
                    <td className="py-3.5 px-3">{getRiskBadge(file.riskLevel)}</td>
                    <td className="py-3.5 px-3">{getStatusPill(file.status)}</td>
                    <td className="py-3.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onViewClick?.(file)}
                        aria-label={`View ${file.fileName}`}
                        className="text-neutral-300 hover:text-white underline text-xs cursor-pointer transition-colors"
                      >
                        View
                      </button>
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
