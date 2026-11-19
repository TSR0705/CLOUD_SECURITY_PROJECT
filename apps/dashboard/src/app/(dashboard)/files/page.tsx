'use client';

import React, { useEffect, useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { RotateCw } from 'lucide-react';
import { toast } from 'sonner';
import { cn } from '../../../lib/utils';
import type { FileItem } from '../../../lib/types/files';
import { filesService } from '../../../lib/api/files-service';
import { storageService } from '../../../lib/api/storage-service';
import { errorMessage } from '../../../lib/api/client';
import { usePointInTime } from '../../../lib/range/range-context';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { FileMetricsCards } from '../../../components/files/file-metrics-cards';
import { FileFilterToolbar } from '../../../components/files/file-filter-toolbar';
import {
  UploadedFilesTable,
  exportFilesToCsv,
} from '../../../components/files/uploaded-files-table';
import {
  FileInspectionModal,
  downloadTrustedAction,
} from '../../../components/inspection/file-inspection-modal';
import { ErrorBlock } from '../../../components/ui/state-panels';

const PAGE_SIZE = 8;

export default function FilesPage() {
  usePointInTime();
  const [currentPage, setCurrentPage] = useState(1);
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [status, setStatus] = useState('All');
  const [decision, setDecision] = useState('All');
  const [fileType, setFileType] = useState('All');
  const [dateRange, setDateRange] = useState('Last 7 Days');
  const [selected, setSelected] = useState<Map<string, FileItem>>(new Map());
  const [inspectId, setInspectId] = useState<string | null>(null);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search.trim()), 250);
    return () => clearTimeout(t);
  }, [search]);
  useEffect(() => {
    setCurrentPage(1);
    setSelected(new Map());
  }, [debouncedSearch, status, decision, fileType, dateRange]);

  const metrics = useQuery({
    queryKey: ['files', 'metrics'],
    queryFn: () => filesService.getSummaryMetrics(),
    refetchInterval: 30_000,
  });
  const files = useQuery({
    queryKey: [
      'files',
      'list',
      { currentPage, debouncedSearch, status, decision, fileType, dateRange },
    ],
    queryFn: () =>
      filesService.getFiles({
        page: currentPage,
        pageSize: PAGE_SIZE,
        search: debouncedSearch || undefined,
        status: status === 'All' ? undefined : status,
        decision: decision === 'All' ? undefined : decision,
        fileType: fileType === 'All' ? undefined : fileType,
        dateRange,
      }),
    placeholderData: keepPreviousData,
  });
  const rows = files.data?.files ?? [];
  const refreshing = metrics.isFetching || files.isFetching;

  const handleRefresh = async () => {
    const [m, f] = await Promise.all([metrics.refetch(), files.refetch()]);
    if (m.isError || f.isError) toast.error('Refresh failed');
  };

  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Map(prev);
      if (next.has(id)) next.delete(id);
      else {
        const item = rows.find((f) => f.id === id);
        if (item) next.set(id, item);
      }
      return next;
    });

  const selectAll = (checked: boolean) =>
    setSelected((prev) => {
      const next = new Map(prev);
      for (const f of rows) {
        if (checked) next.set(f.id, f);
        else next.delete(f.id);
      }
      return next;
    });

  const handleExport = async () => {
    try {
      if (selected.size > 0) {
        exportFilesToCsv([...selected.values()]);
        return;
      }
      // No selection: export every file matching the current filters (API pages of 100, up to 2,000 rows).
      const all: FileItem[] = [];
      for (let page = 1; page <= 20; page++) {
        const res = await filesService.getFiles({
          page,
          pageSize: 100,
          search: debouncedSearch || undefined,
          status: status === 'All' ? undefined : status,
          decision: decision === 'All' ? undefined : decision,
          fileType: fileType === 'All' ? undefined : fileType,
          dateRange,
        });
        all.push(...res.files);
        if (page >= res.totalPages) break;
      }
      if (all.length === 0) toast.message('Nothing to export for these filters');
      else exportFilesToCsv(all);
    } catch (err) {
      toast.error(`Export failed: ${errorMessage(err)}`);
    }
  };

  return (
    <div className="space-y-6" data-testid="file-explorer-page">
      <TwoToneHeader
        primaryTitle="File"
        accentTitle="Explorer"
        subtitle="Browse, search and manage all uploaded files."
        actions={
          <button
            type="button"
            onClick={() => void handleRefresh()}
            disabled={refreshing}
            data-testid="refresh-files-button"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs sm:text-sm font-semibold text-[#0a0b0a] hover:bg-[#e2fa6c] transition-all active:scale-95 disabled:opacity-50 select-none shadow-xs cursor-pointer"
          >
            <RotateCw className={cn('h-4 w-4 text-[#0a0b0a]', refreshing && 'animate-spin')} />
            <span>Refresh</span>
          </button>
        }
      />

      {metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : (
        <FileMetricsCards metrics={metrics.data ?? null} isLoading={metrics.isLoading} />
      )}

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
        onReset={() => {
          setSearch('');
          setStatus('All');
          setDecision('All');
          setFileType('All');
          setDateRange('Last 7 Days');
        }}
      />

      {files.isError && !files.data ? (
        <ErrorBlock error={files.error} onRetry={() => void files.refetch()} />
      ) : (
        <UploadedFilesTable
          files={rows}
          totalFiles={files.data?.total ?? 0}
          selectedIds={[...selected.keys()]}
          onToggleSelect={toggle}
          onSelectAll={selectAll}
          onViewDetails={(f) => setInspectId(f.id)}
          onExport={() => void handleExport()}
          currentPage={currentPage}
          totalPages={Math.max(1, files.data?.totalPages ?? 1)}
          pageSize={PAGE_SIZE}
          onPageChange={setCurrentPage}
          isLoading={files.isLoading}
        />
      )}

      <FileInspectionModal
        fileId={inspectId}
        onClose={() => setInspectId(null)}
        actions={[
          downloadTrustedAction(
            (id, name) => storageService.downloadFile(id, name),
            (m) => toast.error(`Download failed: ${m}`),
          ),
        ]}
      />
    </div>
  );
}
