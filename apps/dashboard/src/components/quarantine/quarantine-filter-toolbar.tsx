'use client';

import React from 'react';
import { Search, Calendar, MoreHorizontal } from 'lucide-react';

export interface QuarantineFilterToolbarProps {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  scanStatus: string;
  onScanStatusChange: (s: string) => void;
  riskLevel: string;
  onRiskLevelChange: (r: string) => void;
  fileType: string;
  onFileTypeChange: (t: string) => void;
  dateRange?: string;
  onDateRangeChange?: (d: string) => void;
  onReset?: () => void;
  onExport?: (format: 'csv' | 'json') => void;
}

export function QuarantineFilterToolbar({
  searchQuery,
  onSearchChange,
  scanStatus,
  onScanStatusChange,
  riskLevel,
  onRiskLevelChange,
  fileType,
  onFileTypeChange,
  dateRange = 'Last 7 Days',
  onDateRangeChange,
  onReset,
  onExport,
}: QuarantineFilterToolbarProps) {
  const [menuOpen, setMenuOpen] = React.useState(false);
  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-4 select-none">
      <div className="flex flex-wrap items-center gap-3">
        {/* Search */}
        <div className="relative flex-1 min-w-[240px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-neutral-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search by file name, file ID or hash..."
            className="w-full rounded-xl border border-[#242724] bg-[#0b0c0b] pl-9 pr-3 py-2 text-xs sm:text-sm text-white placeholder-neutral-500 outline-none focus:border-[#d2f84b] transition-colors"
          />
        </div>

        {/* Scan Status Dropdown */}
        <select
          value={scanStatus}
          onChange={(e) => onScanStatusChange(e.target.value)}
          aria-label="Scan Status"
          className="rounded-xl border border-[#242724] bg-[#0b0c0b] px-3.5 py-2 text-xs sm:text-sm text-neutral-300 outline-none focus:border-[#d2f84b]"
        >
          <option value="All">Scan Status: All</option>
          <option value="Scanning">Scanning...</option>
          <option value="Completed">Completed</option>
          <option value="Failed">Failed</option>
          <option value="Not scanned">Not scanned</option>
        </select>

        {/* Risk Level Dropdown */}
        <select
          value={riskLevel}
          onChange={(e) => onRiskLevelChange(e.target.value)}
          aria-label="Risk Level"
          className="rounded-xl border border-[#242724] bg-[#0b0c0b] px-3.5 py-2 text-xs sm:text-sm text-neutral-300 outline-none focus:border-[#d2f84b]"
        >
          <option value="All">Risk Level: All</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        {/* File Type Dropdown */}
        <select
          value={fileType}
          onChange={(e) => onFileTypeChange(e.target.value)}
          aria-label="File Type"
          className="rounded-xl border border-[#242724] bg-[#0b0c0b] px-3.5 py-2 text-xs sm:text-sm text-neutral-300 outline-none focus:border-[#d2f84b]"
        >
          <option value="All">File Type: All</option>
          <option value="zip">Archives (ZIP/RAR/7Z)</option>
          <option value="exe">Executables</option>
          <option value="pdf">PDF</option>
          <option value="doc">Documents (DOC/DOCX/TXT)</option>
          <option value="xlsx">Spreadsheets</option>
          <option value="image">Images</option>
        </select>

        {/* Date Range Dropdown with Calendar Icon */}
        <div className="flex items-center gap-2 rounded-xl border border-[#242724] bg-[#0b0c0b] px-3.5 py-2 text-xs sm:text-sm text-neutral-300">
          <Calendar className="h-4 w-4 text-neutral-500 shrink-0" />
          <select
            value={dateRange}
            onChange={(e) => onDateRangeChange?.(e.target.value)}
            aria-label="Date Range"
            className="bg-transparent text-neutral-300 outline-none cursor-pointer"
          >
            <option value="Last 24 Hours">Date: Last 24 Hours</option>
            <option value="Last 7 Days">Date: Last 7 Days</option>
            <option value="Last 30 Days">Date: Last 30 Days</option>
            <option value="All Time">Date: All Time</option>
          </select>
        </div>

        {/* Options Button */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            aria-label="More toolbar options"
            aria-expanded={menuOpen}
            className="rounded-xl border border-[#242724] bg-[#0b0c0b] p-2 text-neutral-400 hover:text-white transition-colors cursor-pointer"
          >
            <MoreHorizontal className="h-4 w-4" />
          </button>
          {menuOpen && (
            <div className="absolute right-0 z-30 mt-1 w-44 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl">
              {onReset && (
                <button
                  type="button"
                  onClick={() => {
                    setMenuOpen(false);
                    onReset();
                  }}
                  className="w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-neutral-200 hover:bg-[#222522] cursor-pointer"
                >
                  Reset filters
                </button>
              )}
              {onExport && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      onExport('csv');
                    }}
                    className="w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-neutral-200 hover:bg-[#222522] cursor-pointer"
                  >
                    Export filtered (CSV)
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setMenuOpen(false);
                      onExport('json');
                    }}
                    className="w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-neutral-200 hover:bg-[#222522] cursor-pointer"
                  >
                    Export filtered (JSON)
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
