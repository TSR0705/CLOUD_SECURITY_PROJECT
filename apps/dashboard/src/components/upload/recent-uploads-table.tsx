'use client';

import React, { useState, useRef, useEffect } from 'react';
import { Search, SlidersHorizontal, ChevronDown, Eye } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { FileItem } from '../../lib/types/files';
import { ScanResultBadge, DecisionBadge, StatusBadge } from '../ui/status-badge';
import { TablePagination } from '../ui/table-pagination';

export interface RecentUploadsTableProps {
  files: FileItem[];
  totalCount: number;
  currentPage: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onSearch?: ((term: string) => void) | undefined;
  searchTerm?: string | undefined;
  onTimeframeChange?: ((timeframe: string) => void) | undefined;
  timeframe?: string | undefined;
  onViewFile: (file: FileItem) => void;
  decisionFilter?: string | undefined;
  onDecisionFilterChange?: ((decision: string) => void) | undefined;
  isLoading?: boolean | undefined;
  className?: string | undefined;
}

const TIMEFRAME_OPTIONS = ['Today', 'Week', 'Month', 'All Time'] as const;

export function RecentUploadsTable({
  files,
  totalCount,
  currentPage,
  pageSize,
  onPageChange,
  onSearch,
  searchTerm: controlledSearchTerm,
  onTimeframeChange,
  timeframe: controlledTimeframe,
  onViewFile,
  decisionFilter = 'All',
  onDecisionFilterChange,
  isLoading = false,
  className,
}: RecentUploadsTableProps) {
  const [internalSearch, setInternalSearch] = useState('');
  const [internalTimeframe, setInternalTimeframe] = useState<string>('Week');
  const [isDropdownOpen, setIsDropdownOpen] = useState(false);
  const [isFilterOpen, setIsFilterOpen] = useState(false);
  const filterRef = useRef<HTMLDivElement>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);

  const activeSearch = controlledSearchTerm ?? internalSearch;
  const activeTimeframe = controlledTimeframe ?? internalTimeframe;

  // Handle outside click for timeframe dropdown
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
        setIsDropdownOpen(false);
      }
      if (filterRef.current && !filterRef.current.contains(event.target as Node)) {
        setIsFilterOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleSearchChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setInternalSearch(val);
    onSearch?.(val);
  };

  const handleSelectTimeframe = (tf: string) => {
    setInternalTimeframe(tf);
    onTimeframeChange?.(tf);
    setIsDropdownOpen(false);
  };

  // Rows are already filtered and paginated by the API.
  const displayedFiles = files;

  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));

  return (
    <div
      className={cn('rounded-2xl border border-[#242724] bg-[#141614] p-5 sm:p-6 mt-6', className)}
    >
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4">
        {/* Left: Title + Total Badge */}
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold text-white tracking-tight">Recent Uploads</h2>
          <span className="inline-flex items-center rounded-full bg-[#1c1f1c] border border-[#2e322e] px-2.5 py-0.5 text-xs font-medium text-neutral-300 select-none">
            Total: {totalCount.toLocaleString()}
          </span>
        </div>

        {/* Right Toolbar: Search + Filter button + Timeframe select */}
        <div className="flex items-center gap-2.5 flex-wrap">
          {/* Search Input */}
          <div className="relative w-full sm:w-64">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-400 pointer-events-none" />
            <input
              type="text"
              placeholder="Search by file name or ID..."
              value={activeSearch}
              onChange={handleSearchChange}
              className="w-full rounded-lg border border-[#2e322e] bg-[#181a18] pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-400 focus:outline-none focus:border-[#d2f84b]/60 transition-colors"
            />
          </div>

          {/* Decision filter */}
          <div className="relative" ref={filterRef}>
            <button
              type="button"
              aria-label="Filter by decision"
              aria-expanded={isFilterOpen}
              title={
                decisionFilter === 'All' ? 'Filter by decision' : `Decision: ${decisionFilter}`
              }
              onClick={() => setIsFilterOpen((v) => !v)}
              className={cn(
                'flex h-8 w-8 items-center justify-center rounded-lg border transition-colors cursor-pointer select-none',
                decisionFilter !== 'All'
                  ? 'border-[#d2f84b]/60 bg-[#d2f84b]/10 text-[#d2f84b]'
                  : 'border-[#2e322e] bg-[#181a18] text-neutral-400 hover:text-white hover:bg-[#202320]',
              )}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
            </button>
            {isFilterOpen && (
              <div
                role="listbox"
                className="absolute right-0 mt-1.5 w-36 rounded-lg border border-[#2e322e] bg-[#181a18] py-1 shadow-xl z-20"
              >
                {['All', 'ALLOW', 'BLOCK', 'QUARANTINE', 'ERROR', 'PENDING'].map((d) => (
                  <button
                    key={d}
                    type="button"
                    role="option"
                    aria-selected={decisionFilter === d}
                    onClick={() => {
                      onDecisionFilterChange?.(d);
                      setIsFilterOpen(false);
                    }}
                    className={cn(
                      'w-full px-3 py-1.5 text-left text-xs transition-colors cursor-pointer',
                      decisionFilter === d
                        ? 'bg-[#d2f84b]/15 text-[#d2f84b] font-medium'
                        : 'text-neutral-300 hover:bg-[#222622] hover:text-white',
                    )}
                  >
                    {d === 'All' ? 'All decisions' : d}
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Timeframe dropdown */}
          <div className="relative" ref={dropdownRef}>
            <button
              type="button"
              onClick={() => setIsDropdownOpen((prev) => !prev)}
              aria-haspopup="listbox"
              aria-expanded={isDropdownOpen}
              className="flex items-center gap-1.5 rounded-lg border border-[#2e322e] bg-[#181a18] px-3 py-1.5 text-xs font-medium text-neutral-200 hover:bg-[#202320] transition-colors cursor-pointer select-none"
            >
              <span>{activeTimeframe}</span>
              <ChevronDown
                className={cn(
                  'h-3.5 w-3.5 text-neutral-400 transition-transform duration-200',
                  isDropdownOpen && 'rotate-180',
                )}
              />
            </button>

            {isDropdownOpen && (
              <div
                role="listbox"
                className="absolute right-0 mt-1.5 w-32 rounded-lg border border-[#2e322e] bg-[#181a18] py-1 shadow-xl z-20"
              >
                {TIMEFRAME_OPTIONS.map((option) => (
                  <button
                    key={option}
                    type="button"
                    role="option"
                    aria-selected={activeTimeframe === option}
                    onClick={() => handleSelectTimeframe(option)}
                    className={cn(
                      'w-full px-3 py-1.5 text-left text-xs transition-colors cursor-pointer',
                      activeTimeframe === option
                        ? 'bg-[#d2f84b]/15 text-[#d2f84b] font-medium'
                        : 'text-neutral-300 hover:bg-[#222622] hover:text-white',
                    )}
                  >
                    {option}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 8-Column Table */}
      <div className="overflow-x-auto w-full">
        <table className="w-full text-left border-collapse min-w-[700px]">
          <thead className="border-b border-[#242724]">
            <tr>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                Time
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                File ID
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                File Name
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                Size
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                Scan Result
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                Decision
              </th>
              <th scope="col" className="py-3 px-4 text-xs font-medium text-neutral-400">
                Status
              </th>
              <th
                scope="col"
                className="py-3 px-4 text-xs font-medium text-neutral-400 text-right sm:text-left"
              >
                Action
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e201e]">
            {isLoading ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-xs text-neutral-400">
                  Loading uploads...
                </td>
              </tr>
            ) : displayedFiles.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-xs text-neutral-400">
                  No matching files found.
                </td>
              </tr>
            ) : (
              displayedFiles.map((file) => (
                <tr key={file.id} className="hover:bg-[#181b18]/60 transition-colors">
                  <td className="py-3.5 px-4 text-xs text-neutral-300 font-mono whitespace-nowrap">
                    {file.formattedTime}
                  </td>
                  <td className="py-3.5 px-4 text-xs text-neutral-300 font-mono whitespace-nowrap">
                    {file.fileId}
                  </td>
                  <td className="py-3.5 px-4 text-xs font-medium text-white whitespace-nowrap">
                    {file.name}
                  </td>
                  <td className="py-3.5 px-4 text-xs text-neutral-300 font-mono whitespace-nowrap">
                    {file.formattedSize}
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <ScanResultBadge
                      outcome={file.scanResult.outcome}
                      label={file.scanResult.label}
                    />
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <DecisionBadge decision={file.decision} />
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <StatusBadge status={file.status} />
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap text-right sm:text-left">
                    <button
                      type="button"
                      onClick={() => onViewFile(file)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-neutral-300 hover:text-white transition-colors cursor-pointer select-none"
                    >
                      <Eye className="h-3.5 w-3.5 text-neutral-400" />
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
        currentPage={currentPage}
        totalPages={totalPages}
        totalEntries={totalCount}
        pageSize={pageSize}
        entryLabel="uploads"
        onPageChange={onPageChange}
        className="border-t border-[#242724] mt-2 pt-4"
      />
    </div>
  );
}
