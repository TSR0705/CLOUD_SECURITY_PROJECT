'use client';

import React, { useState } from 'react';
import {
  Search,
  Filter,
  ChevronDown,
  Lock,
  CheckCircle2,
  MoreHorizontal,
  Download,
  ShieldCheck,
  X,
} from 'lucide-react';
import { FileTypeBadge } from '../ui/file-type-badge';
import { TablePagination } from '../ui/table-pagination';
import type { TrustedFileRecord } from '../../lib/types/domain';

export interface TrustedFilesTableProps {
  files: TrustedFileRecord[];
  totalFiles?: number | undefined;
  selectedIds?: string[] | undefined;
  onToggleSelect?: ((id: string) => void) | undefined;
  onSelectAll?: ((checked: boolean) => void) | undefined;
  onViewFile?: ((file: TrustedFileRecord) => void) | undefined;
  onVerifyFile?: ((file: TrustedFileRecord) => void) | undefined;
  onDownloadFile?: ((file: TrustedFileRecord) => void) | undefined;
  onDeleteFile?: ((file: TrustedFileRecord) => void) | undefined;
  onVerifySelected?: ((ids: string[]) => void) | undefined;
  onDownloadSelected?: ((ids: string[]) => void) | undefined;
  searchQuery?: string | undefined;
  onSearchChange?: ((q: string) => void) | undefined;
  fileTypeFilter?: string | undefined;
  onFileTypeChange?: ((t: string) => void) | undefined;
  timeframe?: string | undefined;
  onTimeframeChange?: ((t: string) => void) | undefined;
  currentPage?: number | undefined;
  totalPages?: number | undefined;
  pageSize?: number | undefined;
  onPageChange?: ((p: number) => void) | undefined;
}

export function TrustedFilesTable({
  files,
  totalFiles = 0,
  selectedIds = [],
  onToggleSelect,
  onSelectAll,
  onViewFile,
  onVerifyFile,
  onDownloadFile,
  onDeleteFile,
  onVerifySelected,
  onDownloadSelected,
  searchQuery = '',
  onSearchChange,
  fileTypeFilter = 'all',
  onFileTypeChange,
  timeframe = 'Week',
  onTimeframeChange,
  currentPage = 1,
  totalPages = 1,
  pageSize = 5,
  onPageChange = () => {},
}: TrustedFilesTableProps) {
  const [filterOpen, setFilterOpen] = useState(false);
  const [timeframeOpen, setTimeframeOpen] = useState(false);
  const [activeMenuId, setActiveMenuId] = useState<string | null>(null);

  const allSelected = files.length > 0 && files.every((f) => selectedIds.includes(f.id));

  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 space-y-4">
      {/* Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2">
        {/* Title + Count */}
        <div className="flex items-center gap-3">
          <h2 className="text-base sm:text-lg font-bold text-white tracking-tight">
            Trusted Files
          </h2>
          <span className="rounded-full border border-[#2b302b] bg-[#1c1f1c] px-2.5 py-0.5 font-mono text-xs text-neutral-300">
            Total: {totalFiles.toLocaleString()}
          </span>
        </div>

        {/* Right Controls: Search, Filter Popover, Timeframe */}
        <div className="flex items-center gap-2.5 flex-wrap sm:flex-nowrap">
          {/* Search Input */}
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
              aria-label="Filter files"
              className={`flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs transition-colors ${
                fileTypeFilter !== 'all'
                  ? 'border-[#d2f84b] bg-[#d2f84b]/10 text-[#d2f84b] font-bold'
                  : 'border-[#242724] bg-[#141614] text-neutral-300 hover:text-white hover:border-[#383e38]'
              }`}
            >
              <Filter className="h-3.5 w-3.5" />
              <span>Filter</span>
            </button>

            {filterOpen && (
              <div className="absolute right-0 top-full mt-2 z-30 w-56 rounded-xl border border-[#242724] bg-[#141614] p-3 shadow-xl space-y-3">
                <div>
                  <label className="text-[11px] font-semibold text-neutral-400 block mb-1">
                    File Type
                  </label>
                  <select
                    value={fileTypeFilter}
                    onChange={(e) => onFileTypeChange?.(e.target.value)}
                    className="w-full rounded-lg border border-[#242724] bg-[#0b0c0b] px-2.5 py-1.5 text-xs text-white outline-none focus:border-[#d2f84b]"
                  >
                    <option value="all">All Types</option>
                    <option value="pdf">PDF Documents</option>
                    <option value="doc">Word Documents (DOCX)</option>
                    <option value="xlsx">Excel Spreadsheets (XLSX)</option>
                    <option value="zip">ZIP Archives</option>
                    <option value="png">Images (PNG)</option>
                  </select>
                </div>
                <div className="pt-1 flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      onFileTypeChange?.('all');
                      setFilterOpen(false);
                    }}
                    className="text-[11px] text-neutral-400 hover:text-[#d2f84b]"
                  >
                    Reset Filter
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Timeframe Dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setTimeframeOpen((v) => !v)}
              aria-label="Timeframe selector"
              className="flex items-center gap-1.5 rounded-xl border border-[#242724] bg-[#141614] px-3 py-2 text-xs text-neutral-300 hover:text-white hover:border-[#383e38] transition-colors"
            >
              <span>{timeframe}</span>
              <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
            </button>
            {timeframeOpen && (
              <div className="absolute right-0 top-full mt-2 z-30 w-32 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
                {['Today', 'Week', 'Month', 'All Time'].map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    onClick={() => {
                      onTimeframeChange?.(tf);
                      setTimeframeOpen(false);
                    }}
                    className={`w-full px-3 py-1.5 text-left text-xs ${
                      timeframe === tf
                        ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]'
                        : 'text-neutral-300 hover:bg-[#1a1d1a]'
                    }`}
                  >
                    {tf}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Bulk Action Bar (when rows selected) */}
      {selectedIds.length > 0 && (
        <div className="flex items-center justify-between rounded-xl border border-[#d2f84b]/30 bg-[#d2f84b]/10 px-4 py-2 text-xs">
          <span className="font-semibold text-white">
            {selectedIds.length} {selectedIds.length === 1 ? 'file' : 'files'} selected
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onVerifySelected?.(selectedIds)}
              className="flex items-center gap-1 rounded-lg border border-[#242724] bg-[#141614] px-2.5 py-1 text-neutral-200 hover:text-white"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-[#24c875]" />
              <span>Verify Integrity</span>
            </button>
            <button
              type="button"
              onClick={() => onDownloadSelected?.(selectedIds)}
              className="flex items-center gap-1 rounded-lg border border-[#242724] bg-[#141614] px-2.5 py-1 text-neutral-200 hover:text-white"
            >
              <Download className="h-3.5 w-3.5 text-[#d2f84b]" />
              <span>Download</span>
            </button>
            <button
              type="button"
              onClick={() => onSelectAll?.(false)}
              className="p-1 text-neutral-400 hover:text-white"
              aria-label="Clear selection"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}

      {/* 9-Column Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#242724] text-neutral-400 font-semibold uppercase tracking-wider text-[11px]">
              <th className="py-3 px-3 w-10">
                <input
                  type="checkbox"
                  checked={allSelected}
                  onChange={(e) => onSelectAll?.(e.target.checked)}
                  aria-label="Select all trusted files"
                  className="rounded bg-[#0b0c0b] border-[#333733] accent-[#d2f84b]"
                />
              </th>
              <th className="py-3 px-3">File Name</th>
              <th className="py-3 px-3">File ID</th>
              <th className="py-3 px-3">Size</th>
              <th className="py-3 px-3">Versions</th>
              <th className="py-3 px-3">Encryption</th>
              <th className="py-3 px-3">Integrity (SHA-256)</th>
              <th className="py-3 px-3">Uploaded</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e211e]">
            {files.length === 0 ? (
              <tr>
                <td colSpan={9} className="py-8 text-center text-neutral-500 font-mono">
                  No approved files found matching criteria.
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
                    {/* 1. Checkbox */}
                    <td className="py-3.5 px-3">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => onToggleSelect?.(file.id)}
                        aria-label={`Select ${file.fileName}`}
                        className="rounded bg-[#0b0c0b] border-[#333733] accent-[#d2f84b]"
                      />
                    </td>

                    {/* 2. File Name with Badge */}
                    <td className="py-3.5 px-3">
                      <div className="flex items-center gap-2.5">
                        <FileTypeBadge fileName={file.fileName} type={file.fileType} size="sm" />
                        <span className="font-medium text-white">{file.fileName}</span>
                      </div>
                    </td>

                    {/* 3. File ID */}
                    <td className="py-3.5 px-3 font-mono font-bold text-[#d2f84b]">
                      {file.fileId}
                    </td>

                    {/* 4. Size */}
                    <td className="py-3.5 px-3 font-mono text-neutral-300">{file.formattedSize}</td>

                    {/* 5. Versions */}
                    <td className="py-3.5 px-3">
                      <span className="rounded-md border border-[#2b302b] bg-[#1c1f1c] px-2 py-0.5 font-mono text-[11px] text-neutral-300 font-semibold">
                        {file.versions}
                      </span>
                    </td>

                    {/* 6. Encryption */}
                    <td className="py-3.5 px-3">
                      <div className="flex items-center gap-1.5 text-neutral-200">
                        <Lock className="h-3.5 w-3.5 text-[#24c875]" />
                        <span className="font-mono text-xs">{file.encryption}</span>
                      </div>
                    </td>

                    {/* 7. Integrity (SHA-256) */}
                    <td className="py-3.5 px-3">
                      <div
                        className="flex items-center gap-1.5 font-mono text-xs text-neutral-300"
                        title={
                          file.integrityVerified === null
                            ? 'Not verified yet — use Verify'
                            : `${file.integrityVerified ? 'Verified' : 'FAILED'} ${file.integrityCheckedAt ?? ''}`
                        }
                      >
                        {file.integrityVerified === true ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-[#24c875] shrink-0" />
                        ) : file.integrityVerified === false ? (
                          <X className="h-3.5 w-3.5 text-[#ef5555] shrink-0" />
                        ) : (
                          <CheckCircle2 className="h-3.5 w-3.5 text-neutral-600 shrink-0" />
                        )}
                        <span>{file.sha256Short}</span>
                      </div>
                    </td>

                    {/* 8. Uploaded Time */}
                    <td className="py-3.5 px-3 font-mono text-neutral-400">{file.uploadedTime}</td>

                    {/* 9. Action */}
                    <td className="py-3.5 px-3 text-right">
                      <div className="relative inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onViewFile?.(file)}
                          aria-label={`View ${file.fileName}`}
                          className="text-neutral-400 hover:text-white underline text-xs cursor-pointer transition-colors"
                        >
                          View
                        </button>
                        <button
                          type="button"
                          onClick={() => setActiveMenuId(activeMenuId === file.id ? null : file.id)}
                          aria-label={`More options for ${file.fileName}`}
                          className="text-neutral-500 hover:text-white p-1 transition-colors"
                        >
                          <MoreHorizontal className="h-3.5 w-3.5" />
                        </button>

                        {activeMenuId === file.id && (
                          <div className="absolute right-0 top-full mt-1 z-30 w-36 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-xl text-left">
                            <button
                              type="button"
                              onClick={() => {
                                onVerifyFile?.(file);
                                setActiveMenuId(null);
                              }}
                              className="w-full px-3 py-1.5 text-xs text-neutral-300 hover:bg-[#1a1d1a] flex items-center gap-2"
                            >
                              <ShieldCheck className="h-3.5 w-3.5 text-[#24c875]" />
                              <span>Verify</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                onDownloadFile?.(file);
                                setActiveMenuId(null);
                              }}
                              className="w-full px-3 py-1.5 text-xs text-neutral-300 hover:bg-[#1a1d1a] flex items-center gap-2"
                            >
                              <Download className="h-3.5 w-3.5 text-[#d2f84b]" />
                              <span>Download</span>
                            </button>
                            {onDeleteFile && (
                              <button
                                type="button"
                                onClick={() => {
                                  onDeleteFile(file);
                                  setActiveMenuId(null);
                                }}
                                className="w-full px-3 py-1.5 text-xs text-[#ef5555] hover:bg-[#201515] flex items-center gap-2"
                              >
                                <X className="h-3.5 w-3.5" />
                                <span>Delete</span>
                              </button>
                            )}
                          </div>
                        )}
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
