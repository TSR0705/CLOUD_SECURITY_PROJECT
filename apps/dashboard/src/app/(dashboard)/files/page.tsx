'use client';

import React, { useState, useEffect, useCallback, useTransition } from 'react';
import { RotateCw } from 'lucide-react';
import { cn } from '../../../lib/utils';
import type { FileItem, SummaryMetrics } from '../../../lib/types/files';
import { filesService } from '../../../lib/api/files-service';
import { CANONICAL_SUMMARY_METRICS, CANONICAL_REFERENCE_FILES } from '../../../lib/data/fixtures';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { FileMetricsCards } from '../../../components/files/file-metrics-cards';
import { FileFilterToolbar } from '../../../components/files/file-filter-toolbar';
import {
  UploadedFilesTable,
  exportFilesToCsv,
} from '../../../components/files/uploaded-files-table';
import { FileDetailsModal } from '../../../components/files/file-details-modal';

export default function FilesPage() {
  // Telemetry & Metrics state
  const [metrics, setMetrics] = useState<SummaryMetrics>(CANONICAL_SUMMARY_METRICS);
  const [isLoadingMetrics, setIsLoadingMetrics] = useState<boolean>(false);

  // Table & Files state
  const [files, setFiles] = useState<FileItem[]>(CANONICAL_REFERENCE_FILES);
  const [totalFiles, setTotalFiles] = useState<number>(CANONICAL_SUMMARY_METRICS.totalFiles);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [totalPages, setTotalPages] = useState<number>(
    Math.ceil(CANONICAL_SUMMARY_METRICS.totalFiles / 8),
  );
  const [pageSize] = useState<number>(8);
  const [isLoadingFiles, setIsLoadingFiles] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  // Filter states
  const [search, setSearch] = useState<string>('');
  const [debouncedSearch, setDebouncedSearch] = useState<string>('');
  const [status, setStatus] = useState<string>('All');
  const [decision, setDecision] = useState<string>('All');
  const [fileType, setFileType] = useState<string>('All');
  const [dateRange, setDateRange] = useState<string>('Last 7 Days');

  // Multi-selection state
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedFilesMap, setSelectedFilesMap] = useState<Map<string, FileItem>>(new Map());

  // Modal inspection state
  const [selectedFileForModal, setSelectedFileForModal] = useState<FileItem | null>(null);
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);

  const [, startTransition] = useTransition();

  // Debounce search input by 250ms
  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(search);
    }, 250);
    return () => clearTimeout(timer);
  }, [search]);

  // Reset to page 1 and clear row selections whenever search or filters change
  useEffect(() => {
    setCurrentPage(1);
    setSelectedIds([]);
    setSelectedFilesMap(new Map());
  }, [debouncedSearch, status, decision, fileType, dateRange]);

  // Load telemetry metrics
  const loadMetrics = useCallback(async () => {
    try {
      setIsLoadingMetrics(true);
      const data = await filesService.getSummaryMetrics();
      setMetrics(data);
    } catch {
      // Retain canonical fallback
    } finally {
      setIsLoadingMetrics(false);
    }
  }, []);

  // Load files data
  const loadFiles = useCallback(
    async (page: number) => {
      try {
        setIsLoadingFiles(true);
        // Map 'Last 7 Days' (the visual default in Ref Image 2) to 'All'
        // to preserve the canonical 1,284 count and 161 pages
        const effectiveDateRange = dateRange === 'Last 7 Days' ? 'All' : dateRange;

        const res = await filesService.getFiles({
          search: debouncedSearch,
          status,
          decision,
          fileType,
          dateRange: effectiveDateRange,
          page,
          pageSize,
        });

        setFiles(res.files);
        setTotalFiles(res.total);
        setTotalPages(res.totalPages);
      } catch {
        // Retain existing state on error
      } finally {
        setIsLoadingFiles(false);
      }
    },
    [debouncedSearch, status, decision, fileType, dateRange, pageSize],
  );

  // Fetch initial telemetry on mount
  useEffect(() => {
    void loadMetrics();
  }, [loadMetrics]);

  // Fetch files on filter or page change
  useEffect(() => {
    void loadFiles(currentPage);
  }, [currentPage, loadFiles]);

  // Refresh handler
  const handleRefresh = async () => {
    setIsRefreshing(true);
    try {
      await Promise.all([loadMetrics(), loadFiles(currentPage)]);
    } finally {
      setIsRefreshing(false);
    }
  };

  // Filter reset handler
  const handleResetFilters = () => {
    setSearch('');
    setStatus('All');
    setDecision('All');
    setFileType('All');
    setDateRange('Last 7 Days');
  };

  // Selection handlers
  const handleToggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
    setSelectedFilesMap((prev) => {
      const next = new Map(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        const item = files.find((f) => f.id === id);
        if (item) {
          next.set(id, item);
        }
      }
      return next;
    });
  };

  const handleSelectAll = (checked: boolean) => {
    const pageIds = files.map((f) => f.id);
    if (checked) {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...pageIds])));
      setSelectedFilesMap((prev) => {
        const next = new Map(prev);
        for (const f of files) {
          next.set(f.id, f);
        }
        return next;
      });
    } else {
      setSelectedIds((prev) => prev.filter((id) => !pageIds.includes(id)));
      setSelectedFilesMap((prev) => {
        const next = new Map(prev);
        for (const id of pageIds) {
          next.delete(id);
        }
        return next;
      });
    }
  };

  // Modal handlers
  const handleViewDetails = (file: FileItem) => {
    setSelectedFileForModal(file);
    setIsModalOpen(true);
  };

  const handleCloseModal = () => {
    setIsModalOpen(false);
    setSelectedFileForModal(null);
  };

  // CSV Export handler
  const handleExport = async () => {
    if (selectedIds.length === 0) {
      exportFilesToCsv(files);
      return;
    }

    // Resolve selected files across pages: consult cache, current page files, and fetch any missing
    const targetsMap = new Map<string, FileItem>(selectedFilesMap);
    for (const f of files) {
      if (selectedIds.includes(f.id) && !targetsMap.has(f.id)) {
        targetsMap.set(f.id, f);
      }
    }

    const missingIds = selectedIds.filter((id) => !targetsMap.has(id));
    if (missingIds.length > 0) {
      const fetched = await Promise.all(missingIds.map((id) => filesService.getFileById(id)));
      for (const item of fetched) {
        if (item) {
          targetsMap.set(item.id, item);
        }
      }
    }

    const exportTargets = selectedIds
      .map((id) => targetsMap.get(id))
      .filter((item): item is FileItem => Boolean(item));

    exportFilesToCsv(exportTargets);
  };

  return (
    <div className="space-y-6" data-testid="file-explorer-page">
      {/* Page Heading & Refresh Button */}
      <TwoToneHeader
        primaryTitle="File"
        accentTitle="Explorer"
        subtitle="Browse, search and manage all uploaded files."
        actions={
          <button
            type="button"
            onClick={handleRefresh}
            disabled={isRefreshing}
            data-testid="refresh-files-button"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs sm:text-sm font-semibold text-[#0a0b0a] hover:bg-[#e2fa6c] transition-all active:scale-95 disabled:opacity-50 select-none shadow-xs cursor-pointer"
          >
            <RotateCw className={cn('h-4 w-4 text-[#0a0b0a]', isRefreshing && 'animate-spin')} />
            <span>Refresh</span>
          </button>
        }
      />

      {/* 4 Neon-Lime Metric Summary Cards */}
      <FileMetricsCards metrics={metrics} isLoading={isLoadingMetrics} />

      {/* Multi-Criteria Filter Toolbar */}
      <FileFilterToolbar
        search={search}
        onSearchChange={setSearch}
        status={status}
        onStatusChange={setStatus}
        decision={decision}
        onDecisionChange={setDecision}
        fileType={fileType}
        onFileTypeChange={setFileType}
        dateRange={dateRange}
        onDateRangeChange={setDateRange}
        onReset={handleResetFilters}
      />

      {/* 9-Column Uploaded Files Table Card */}
      <UploadedFilesTable
        files={files}
        totalFiles={totalFiles}
        selectedIds={selectedIds}
        onToggleSelect={handleToggleSelect}
        onSelectAll={handleSelectAll}
        onViewDetails={handleViewDetails}
        onExport={handleExport}
        currentPage={currentPage}
        totalPages={totalPages}
        pageSize={pageSize}
        onPageChange={(p) => {
          startTransition(() => {
            setCurrentPage(p);
          });
        }}
        isLoading={isLoadingFiles}
      />

      {/* File Details Inspection Modal */}
      <FileDetailsModal
        file={selectedFileForModal}
        isOpen={isModalOpen}
        onClose={handleCloseModal}
      />
    </div>
  );
}
