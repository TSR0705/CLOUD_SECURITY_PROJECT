'use client';

import React from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface TablePaginationProps {
  currentPage: number;
  totalPages: number;
  totalEntries: number;
  pageSize: number;
  /** Label for item counter, e.g. "uploads", "files", "entries" */
  entryLabel?: string;
  onPageChange: (page: number) => void;
  className?: string;
}

export function TablePagination({
  currentPage,
  totalPages,
  totalEntries,
  pageSize,
  entryLabel = 'entries',
  onPageChange,
  className,
}: TablePaginationProps) {
  // Calculate range
  const startItem = totalEntries === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const endItem = Math.min(currentPage * pageSize, totalEntries);

  // Generate page numbers with ellipsis
  const getPageNumbers = (): (number | string)[] => {
    if (totalPages <= 7) {
      return Array.from({ length: totalPages }, (_, i) => i + 1);
    }

    if (currentPage <= 4) {
      return [1, 2, 3, 4, 5, '...', totalPages];
    }

    if (currentPage >= totalPages - 3) {
      return [1, '...', totalPages - 4, totalPages - 3, totalPages - 2, totalPages - 1, totalPages];
    }

    return [1, '...', currentPage - 1, currentPage, currentPage + 1, '...', totalPages];
  };

  // Phones get a shorter window (first, current, last) so the controls fit in 320 px.
  const getCompactPageNumbers = (): (number | string)[] => {
    if (totalPages <= 5) return Array.from({ length: totalPages }, (_, i) => i + 1);
    if (currentPage <= 2) return [1, 2, 3, '...', totalPages];
    if (currentPage >= totalPages - 1)
      return [1, '...', totalPages - 2, totalPages - 1, totalPages];
    return [1, '...', currentPage, '...', totalPages];
  };

  const renderPages = (list: (number | string)[], keyPrefix: string) =>
    list.map((p, idx) => {
      if (p === '...') {
        return (
          <span
            key={`${keyPrefix}-ellipsis-${idx}`}
            aria-hidden="true"
            className="flex h-8 w-6 items-center justify-center text-neutral-500 font-mono text-xs select-none"
          >
            ...
          </span>
        );
      }
      const pageNum = p as number;
      const isActive = pageNum === currentPage;
      return (
        <button
          key={`${keyPrefix}-${pageNum}`}
          type="button"
          onClick={() => onPageChange(pageNum)}
          aria-label={`Page ${pageNum}`}
          aria-current={isActive ? 'page' : undefined}
          className={cn(
            'flex h-8 min-w-8 items-center justify-center rounded-lg px-1.5 text-xs font-semibold transition-all select-none',
            isActive
              ? 'bg-[#d2f84b] text-[#0a0b0a] shadow-xs'
              : 'border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:bg-[#1c1f1c]',
          )}
        >
          {pageNum}
        </button>
      );
    });

  return (
    <div
      className={cn(
        'flex flex-col sm:flex-row items-center justify-between gap-4 pt-4 text-xs select-none',
        className,
      )}
    >
      {/* Left counter */}
      <span className="text-neutral-400 font-medium">
        Showing {startItem}–{endItem} of {totalEntries.toLocaleString()} {entryLabel}
      </span>

      {/* Right controls */}
      <nav aria-label="Pagination" className="flex max-w-full items-center gap-1.5">
        {/* Previous page */}
        <button
          type="button"
          onClick={() => onPageChange(currentPage - 1)}
          disabled={currentPage <= 1}
          aria-label="Previous page"
          className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:bg-[#1c1f1c] disabled:opacity-40 disabled:pointer-events-none transition-colors"
        >
          <ChevronLeft className="h-4 w-4" />
        </button>

        {/* Page pills: compact list on phones, full list from sm up */}
        <span className="flex items-center gap-1.5 sm:hidden">
          {renderPages(getCompactPageNumbers(), 'c')}
        </span>
        <span className="hidden items-center gap-1.5 sm:flex">
          {renderPages(getPageNumbers(), 'f')}
        </span>

        {/* Next page */}
        <button
          type="button"
          onClick={() => onPageChange(currentPage + 1)}
          disabled={currentPage >= totalPages}
          aria-label="Next page"
          className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#242724] bg-[#141614] text-neutral-400 hover:text-white hover:bg-[#1c1f1c] disabled:opacity-40 disabled:pointer-events-none transition-colors"
        >
          <ChevronRight className="h-4 w-4" />
        </button>
      </nav>
    </div>
  );
}
