'use client';

import React, { useState, useRef, useEffect } from 'react';
import { Search, Calendar, MoreHorizontal, ChevronDown, X, RotateCcw } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface FilterDropdownOption {
  label: string;
  value: string;
}

interface DropdownSelectProps {
  labelPrefix: string;
  value: string;
  options: FilterDropdownOption[];
  onChange: (value: string) => void;
  icon?: React.ComponentType<{ className?: string }>;
  className?: string;
  testId?: string;
}

function DropdownSelect({
  labelPrefix,
  value,
  options,
  onChange,
  icon: Icon,
  className,
  testId,
}: DropdownSelectProps) {
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  // Close dropdown on click outside or escape key
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsOpen(false);
    };

    if (isOpen) {
      document.addEventListener('mousedown', handleClickOutside);
      document.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const currentOption =
    options.find((opt) => opt.value.toLowerCase() === value.toLowerCase()) || options[0];
  const displayLabel = `${labelPrefix}: ${currentOption?.label ?? value}`;

  return (
    <div
      ref={containerRef}
      className={cn('relative inline-block text-left', className)}
      data-testid={testId}
    >
      <button
        type="button"
        onClick={() => setIsOpen((prev) => !prev)}
        aria-expanded={isOpen}
        aria-haspopup="listbox"
        className={cn(
          'flex h-9 items-center gap-2 rounded-lg border border-[#242724] bg-[#0e100e] px-3 py-1.5 text-xs font-medium text-neutral-300 hover:border-[#383d38] hover:bg-[#151815] transition-colors focus:outline-none focus:border-[#d2f84b]/60 select-none cursor-pointer',
          isOpen && 'border-[#d2f84b]/60 bg-[#151815]',
        )}
      >
        {Icon && <Icon className="h-3.5 w-3.5 text-neutral-400 shrink-0" />}
        <span className="whitespace-nowrap">{displayLabel}</span>
        <ChevronDown
          className={cn(
            'h-3.5 w-3.5 text-neutral-500 transition-transform duration-150',
            isOpen && 'rotate-180',
          )}
        />
      </button>

      {isOpen && (
        <div
          role="listbox"
          className="absolute left-0 mt-1.5 w-44 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-2xl z-40 animate-in fade-in zoom-in-95 duration-100"
        >
          {options.map((opt) => {
            const isSelected = opt.value.toLowerCase() === value.toLowerCase();
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSelected}
                onClick={() => {
                  onChange(opt.value);
                  setIsOpen(false);
                }}
                className={cn(
                  'flex w-full items-center justify-between px-3 py-2 text-xs transition-colors cursor-pointer text-left',
                  isSelected
                    ? 'bg-[#1b2216] text-[#d2f84b] font-semibold'
                    : 'text-neutral-300 hover:bg-[#1a1d1a] hover:text-white',
                )}
              >
                <span>{opt.label}</span>
                {isSelected && <span className="h-1.5 w-1.5 rounded-full bg-[#d2f84b]" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

export interface FileFilterToolbarProps {
  /** Current search input string */
  search: string;
  /** Handler invoked on search input change */
  onSearchChange: (value: string) => void;
  /** Active status filter value ('All' | 'Promoted' | 'Blocked' | 'Quarantined') */
  status: string;
  /** Handler invoked on status filter change */
  onStatusChange: (status: string) => void;
  /** Active decision filter value ('All' | 'ALLOW' | 'BLOCK' | 'QUARANTINE') */
  decision: string;
  /** Handler invoked on decision filter change */
  onDecisionChange: (decision: string) => void;
  /** Active file type filter value ('All' | 'pdf' | 'com' | 'zip' | 'doc' | 'png' | 'xlsx' | 'exe') */
  fileType: string;
  /** Handler invoked on file type filter change */
  onFileTypeChange: (fileType: string) => void;
  /** Active date range filter value ('Last 7 Days' | 'Today' | 'Last 30 Days' | 'All Time') */
  dateRange: string;
  /** Handler invoked on date range filter change */
  onDateRangeChange: (dateRange: string) => void;
  /** Optional handler to reset all filters to default */
  onReset?: () => void;
  /** Optional container class name */
  className?: string;
}

export function FileFilterToolbar({
  search,
  onSearchChange,
  status,
  onStatusChange,
  decision,
  onDecisionChange,
  fileType,
  onFileTypeChange,
  dateRange,
  onDateRangeChange,
  onReset,
  className,
}: FileFilterToolbarProps) {
  const [isMoreMenuOpen, setIsMoreMenuOpen] = useState(false);
  const moreMenuRef = useRef<HTMLDivElement>(null);

  // Close more menu on outside click or escape
  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setIsMoreMenuOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsMoreMenuOpen(false);
    };

    if (isMoreMenuOpen) {
      document.addEventListener('mousedown', handleClickOutside);
      document.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isMoreMenuOpen]);

  const statusOptions: FilterDropdownOption[] = [
    { label: 'All', value: 'All' },
    { label: 'Promoted', value: 'Promoted' },
    { label: 'Blocked', value: 'Blocked' },
    { label: 'Quarantined', value: 'Quarantined' },
  ];

  const decisionOptions: FilterDropdownOption[] = [
    { label: 'All', value: 'All' },
    { label: 'ALLOW', value: 'ALLOW' },
    { label: 'BLOCK', value: 'BLOCK' },
    { label: 'QUARANTINE', value: 'QUARANTINE' },
    { label: 'ERROR', value: 'ERROR' },
    { label: 'PENDING', value: 'PENDING' },
  ];

  const fileTypeOptions: FilterDropdownOption[] = [
    { label: 'All', value: 'All' },
    { label: 'PDF', value: 'pdf' },
    { label: 'COM', value: 'com' },
    { label: 'ZIP', value: 'zip' },
    { label: 'DOC', value: 'doc' },
    { label: 'PNG', value: 'png' },
    { label: 'XLSX', value: 'xlsx' },
    { label: 'EXE', value: 'exe' },
    { label: 'Other', value: 'other' },
  ];

  const dateRangeOptions: FilterDropdownOption[] = [
    { label: 'Last 7 Days', value: 'Last 7 Days' },
    { label: 'Today', value: 'Today' },
    { label: 'Last 30 Days', value: 'Last 30 Days' },
    { label: 'Last 90 Days', value: 'Last 90 Days' },
    { label: 'All Time', value: 'All Time' },
  ];

  const isFiltered =
    Boolean(search.trim()) ||
    status !== 'All' ||
    decision !== 'All' ||
    fileType !== 'All' ||
    dateRange !== 'Last 7 Days';

  return (
    <div
      className={cn(
        'rounded-xl border border-[#242724] bg-[#141614] p-2.5 sm:p-3 flex flex-wrap items-center justify-between gap-3 shadow-xs',
        className,
      )}
      data-testid="file-filter-toolbar"
    >
      {/* Left controls cluster */}
      <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
        {/* Search input with icon */}
        <div className="relative flex-1 min-w-[260px] sm:min-w-[300px] max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-neutral-400 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search by file name, file ID or hash..."
            data-testid="file-search-input"
            className="h-9 w-full rounded-lg border border-[#242724] bg-[#0e100e] pl-9 pr-8 text-xs text-neutral-200 placeholder:text-neutral-500 focus:outline-none focus:border-[#d2f84b]/60 focus:ring-1 focus:ring-[#d2f84b]/40 transition-colors"
          />
          {search && (
            <button
              type="button"
              onClick={() => onSearchChange('')}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-neutral-500 hover:text-white transition-colors cursor-pointer"
              aria-label="Clear search"
              data-testid="clear-search-button"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Status Dropdown */}
        <DropdownSelect
          labelPrefix="Status"
          value={status}
          options={statusOptions}
          onChange={onStatusChange}
          testId="filter-status-dropdown"
        />

        {/* Decision Dropdown */}
        <DropdownSelect
          labelPrefix="Decision"
          value={decision}
          options={decisionOptions}
          onChange={onDecisionChange}
          testId="filter-decision-dropdown"
        />

        {/* File Type Dropdown */}
        <DropdownSelect
          labelPrefix="File Type"
          value={fileType}
          options={fileTypeOptions}
          onChange={onFileTypeChange}
          testId="filter-filetype-dropdown"
        />

        {/* Date Range Dropdown with Calendar Icon */}
        <DropdownSelect
          labelPrefix="Date"
          value={dateRange}
          options={dateRangeOptions}
          onChange={onDateRangeChange}
          icon={Calendar}
          testId="filter-daterange-dropdown"
        />

        {/* Reset button if filtered */}
        {isFiltered && onReset && (
          <button
            type="button"
            onClick={onReset}
            className="flex h-9 items-center gap-1.5 rounded-lg border border-[#303430] bg-[#1a1d1a] px-2.5 py-1 text-xs text-neutral-400 hover:text-white hover:border-[#404540] transition-colors cursor-pointer select-none"
            title="Reset all filters"
            data-testid="reset-filters-button"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Reset</span>
          </button>
        )}
      </div>

      {/* Right controls cluster: More options button */}
      <div ref={moreMenuRef} className="relative flex items-center gap-2 shrink-0">
        <button
          type="button"
          onClick={() => setIsMoreMenuOpen((prev) => !prev)}
          aria-label="More options"
          aria-expanded={isMoreMenuOpen}
          data-testid="more-options-button"
          className={cn(
            'flex h-9 w-9 items-center justify-center rounded-lg border border-[#242724] bg-[#0e100e] text-neutral-400 hover:text-white hover:bg-[#1a1d1a] transition-colors cursor-pointer',
            isMoreMenuOpen && 'border-[#d2f84b]/60 bg-[#1a1d1a] text-white',
          )}
        >
          <MoreHorizontal className="h-4 w-4" />
        </button>

        {isMoreMenuOpen && (
          <div className="absolute right-0 top-full mt-1.5 w-48 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-2xl z-40 animate-in fade-in zoom-in-95 duration-100">
            <button
              type="button"
              onClick={() => {
                onReset?.();
                setIsMoreMenuOpen(false);
              }}
              className="flex w-full items-center gap-2 px-3 py-2 text-xs text-neutral-300 hover:bg-[#1a1d1a] hover:text-white transition-colors cursor-pointer text-left"
            >
              <RotateCcw className="h-3.5 w-3.5 text-neutral-400" />
              <span>Reset all filters</span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
