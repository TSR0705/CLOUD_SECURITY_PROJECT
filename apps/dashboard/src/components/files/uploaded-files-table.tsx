'use client';

import React, { useRef, useEffect } from 'react';
import { Download, FolderOpen } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { FileItem } from '../../lib/types/files';
import { FileTypeBadge } from '../ui/file-type-badge';
import { DecisionBadge, StatusBadge } from '../ui/status-badge';
import { TablePagination } from '../ui/table-pagination';

export interface UploadedFilesTableProps {
  /** Array of file records to display on current page */
  files: FileItem[];
  /** Total count of files matching current filters */
  totalFiles: number;
  /** Array of selected file IDs */
  selectedIds: string[];
  /** Toggle single row selection */
  onToggleSelect: (id: string) => void;
  /** Select or deselect all items on current page */
  onSelectAll: (checked: boolean) => void;
  /** Handler to open file details modal */
  onViewDetails: (file: FileItem) => void;
  /** Handler to trigger CSV export */
  onExport: () => void;
  /** Current page number (1-indexed) */
  currentPage: number;
  /** Total number of pages */
  totalPages: number;
  /** Page size limit */
  pageSize: number;
  /** Page change callback */
  onPageChange: (page: number) => void;
  /** Whether table data is actively loading */
  isLoading?: boolean;
  /** Optional container class name */
  className?: string;
}

export function UploadedFilesTable({
  files,
  totalFiles,
  selectedIds,
  onToggleSelect,
  onSelectAll,
  onViewDetails,
  onExport,
  currentPage,
  totalPages,
  pageSize,
  onPageChange,
  isLoading = false,
  className,
}: UploadedFilesTableProps) {
  const headerCheckboxRef = useRef<HTMLInputElement>(null);

  const currentPageFileIds = files.map((f) => f.id);
  const selectedOnCurrentPage = currentPageFileIds.filter((id) => selectedIds.includes(id));
  const isAllSelected = files.length > 0 && selectedOnCurrentPage.length === files.length;
  const isPartiallySelected =
    selectedOnCurrentPage.length > 0 && selectedOnCurrentPage.length < files.length;

  useEffect(() => {
    if (headerCheckboxRef.current) {
      headerCheckboxRef.current.indeterminate = isPartiallySelected;
    }
  }, [isPartiallySelected]);

  return (
    <div
      className={cn(
        'rounded-2xl border border-[#242724] bg-[#141614] overflow-hidden shadow-sm flex flex-col',
        className,
      )}
      data-testid="uploaded-files-table-card"
    >
      {/* Table Header Bar */}
      <div className="flex items-center justify-between p-4 sm:p-5 border-b border-[#242724]/70">
        <div className="flex items-center gap-3">
          <h2 className="text-base sm:text-lg font-bold tracking-tight text-white">
            Uploaded Files
          </h2>
          <span
            data-testid="total-files-badge"
            className="rounded-full border border-[#282c28] bg-[#1c1f1c] px-2.5 py-0.5 font-mono text-xs font-medium text-neutral-400"
          >
            Total: {totalFiles.toLocaleString()}
          </span>
        </div>

        {/* Right action: Export Button */}
        <button
          type="button"
          onClick={onExport}
          data-testid="export-csv-button"
          className="flex items-center gap-2 rounded-lg border border-[#242724] bg-[#1a1d1a] px-3.5 py-2 text-xs font-medium text-neutral-200 hover:bg-[#222622] hover:text-white transition-all active:scale-95 cursor-pointer select-none"
        >
          <Download className="h-3.5 w-3.5 text-neutral-400" />
          <span>Export{selectedIds.length > 0 ? ` (${selectedIds.length})` : ''}</span>
        </button>
      </div>

      {/* Table Scroll Surface */}
      <div className="overflow-x-auto min-h-[360px]">
        <table
          className="w-full min-w-[640px] border-collapse text-left text-xs"
          data-testid="uploaded-files-table"
        >
          <thead>
            <tr className="border-b border-[#242724] text-[11px] font-semibold text-neutral-400 tracking-wider bg-[#101210]/60">
              <th scope="col" className="w-12 py-3.5 pl-5 pr-2">
                <input
                  ref={headerCheckboxRef}
                  type="checkbox"
                  checked={isAllSelected}
                  onChange={(e) => onSelectAll(e.target.checked)}
                  aria-label="Select all files on current page"
                  data-testid="select-all-checkbox"
                  className="h-4 w-4 rounded border border-[#363b36] bg-[#0e100e] accent-[#d2f84b] cursor-pointer"
                />
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[200px]">
                File Name
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[100px]">
                File ID
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[80px]">
                Size
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[130px]">
                SHA-256 (Short)
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[90px]">
                Uploaded
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[110px]">
                Decision
              </th>
              <th scope="col" className="py-3.5 px-3 min-w-[110px]">
                Status
              </th>
              <th scope="col" className="py-3.5 pl-3 pr-5 min-w-[70px] text-right">
                Action
              </th>
            </tr>
          </thead>

          <tbody className="divide-y divide-[#1c1f1c]">
            {isLoading ? (
              // Skeleton loading state
              Array.from({ length: pageSize }).map((_, idx) => (
                <tr key={`skeleton-${idx}`} className="h-14 animate-pulse">
                  <td className="pl-5 pr-2">
                    <div className="h-4 w-4 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-4 w-36 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-4 w-16 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-4 w-12 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-4 w-24 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-4 w-16 bg-[#1f221f] rounded" />
                  </td>
                  <td className="px-3">
                    <div className="h-5 w-18 bg-[#1f221f] rounded-full" />
                  </td>
                  <td className="px-3">
                    <div className="h-5 w-20 bg-[#1f221f] rounded-full" />
                  </td>
                  <td className="pl-3 pr-5 text-right">
                    <div className="h-4 w-8 bg-[#1f221f] rounded ml-auto" />
                  </td>
                </tr>
              ))
            ) : files.length === 0 ? (
              // Empty State
              <tr data-testid="table-empty-state">
                <td colSpan={9} className="py-16 text-center text-neutral-400">
                  <div className="flex flex-col items-center justify-center space-y-2">
                    <FolderOpen className="h-10 w-10 text-neutral-500 mb-1" />
                    <p className="text-sm font-medium text-white">No files found</p>
                    <p className="text-xs text-neutral-500 max-w-sm">
                      No uploaded files match the selected search or filter criteria. Try adjusting
                      your filters or search terms.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              files.map((file) => {
                const isSelected = selectedIds.includes(file.id);
                return (
                  <tr
                    key={file.id}
                    data-testid={`file-row-${file.id}`}
                    className={cn(
                      'transition-colors hover:bg-[#181b18]/70 select-none group',
                      isSelected && 'bg-[#1b2216]/50',
                    )}
                  >
                    {/* Checkbox */}
                    <td className="py-3.5 pl-5 pr-2">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => onToggleSelect(file.id)}
                        aria-label={`Select file ${file.name}`}
                        data-testid={`checkbox-file-${file.id}`}
                        className="h-4 w-4 rounded border border-[#363b36] bg-[#0e100e] accent-[#d2f84b] cursor-pointer"
                      />
                    </td>

                    {/* File Name with Micro-Badge */}
                    <td className="py-3.5 px-3">
                      <div className="flex items-center gap-2.5">
                        <FileTypeBadge
                          type={file.fileType}
                          fileName={file.name}
                          size="sm"
                          className="shrink-0"
                        />
                        <button
                          type="button"
                          onClick={() => onViewDetails(file)}
                          className="truncate max-w-[220px] text-xs font-semibold text-white group-hover:text-[#d2f84b] transition-colors text-left cursor-pointer"
                          title={file.name}
                        >
                          {file.name}
                        </button>
                      </div>
                    </td>

                    {/* File ID */}
                    <td className="py-3.5 px-3 font-mono text-neutral-400 text-xs">
                      {file.fileId}
                    </td>

                    {/* Size */}
                    <td className="py-3.5 px-3 text-neutral-300 text-xs tabular-nums">
                      {file.formattedSize}
                    </td>

                    {/* SHA-256 (Short) */}
                    <td className="py-3.5 px-3 font-mono text-neutral-400 text-xs select-all">
                      {file.sha256Short}
                    </td>

                    {/* Uploaded */}
                    <td className="py-3.5 px-3 font-mono text-neutral-400 text-xs">
                      {file.formattedTime}
                    </td>

                    {/* Decision */}
                    <td className="py-3.5 px-3">
                      <DecisionBadge decision={file.decision} />
                    </td>

                    {/* Status */}
                    <td className="py-3.5 px-3">
                      <StatusBadge status={file.status} />
                    </td>

                    {/* Action */}
                    <td className="py-3.5 pl-3 pr-5 text-right">
                      <button
                        type="button"
                        onClick={() => onViewDetails(file)}
                        data-testid={`view-details-${file.id}`}
                        className="text-xs font-medium text-neutral-300 hover:text-[#d2f84b] underline underline-offset-4 cursor-pointer transition-colors"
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

      {/* Table Pagination Footer */}
      <div className="p-4 border-t border-[#242724]/70">
        <TablePagination
          currentPage={currentPage}
          totalPages={totalPages}
          totalEntries={totalFiles}
          pageSize={pageSize}
          entryLabel="files"
          onPageChange={onPageChange}
        />
      </div>
    </div>
  );
}

/**
 * Utility to export an array of FileItem objects as an RFC-4180 compliant CSV file.
 * Includes UTF-8 BOM for spreadsheet compatibility and escapes commas/quotes/newlines.
 */
export function exportFilesToCsv(files: FileItem[], filename?: string): void {
  if (!files || files.length === 0) return;
  if (typeof document === 'undefined') return;

  const headers = [
    'File ID',
    'File Name',
    'Type',
    'Size',
    'SHA-256',
    'Uploaded (UTC)',
    'Scan Result',
    'Decision',
    'Status',
    'Application',
  ];

  const escapeCsv = (val: string | number | undefined | null): string => {
    if (val === null || val === undefined) return '""';
    let str = String(val);
    // Defense against CSV Formula Injection (CWE-1236):
    // If the value begins with =, +, -, @, \t, or \r, prepend a single quote (')
    // so spreadsheet processors (Excel, Calc, Sheets) treat it strictly as plain text.
    if (/^[=+\-@\t\r]/.test(str)) {
      str = `'${str}`;
    }
    if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return `"${str}"`;
  };

  const rows = files.map((f) =>
    [
      escapeCsv(f.fileId),
      escapeCsv(f.name),
      escapeCsv(f.fileType.toUpperCase()),
      escapeCsv(f.formattedSize),
      escapeCsv(f.sha256),
      escapeCsv(f.uploadedAt),
      escapeCsv(f.scanResult.label),
      escapeCsv(f.decision),
      escapeCsv(f.status),
      escapeCsv(f.applicationName ?? ''),
    ].join(','),
  );

  const csvContent = '\uFEFF' + [headers.join(','), ...rows].join('\r\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download =
    filename || `secure-upload-gateway-files-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
