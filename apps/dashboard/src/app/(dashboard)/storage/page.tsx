'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import {
  StorageHeader,
  StorageKpiCards,
  StorageCharts,
  TrustedFilesTable,
} from '../../../components/storage';
import { FileInspectionModal } from '../../../components/inspection/file-inspection-modal';
import { GatewayUploadModal } from '../../../components/upload/gateway-upload-modal';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { storageService } from '../../../lib/api/storage-service';
import { errorMessage } from '../../../lib/api/client';
import { useAuth } from '../../../lib/auth/context';
import { usePointInTime } from '../../../lib/range/range-context';
import type { TrustedFileRecord } from '../../../lib/types/domain';

export default function StoragePage() {
  usePointInTime();
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const qc = useQueryClient();
  const [currentPage, setCurrentPage] = useState(1);
  const [searchQuery, setSearchQuery] = useState('');
  const [fileTypeFilter, setFileTypeFilter] = useState('all');
  const [timeframe, setTimeframe] = useState('All Time');
  const [trend, setTrend] = useState('Week');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [isUploadOpen, setIsUploadOpen] = useState(false);
  const [inspectId, setInspectId] = useState<string | null>(null);

  const metrics = useQuery({
    queryKey: ['storage', 'metrics', trend],
    queryFn: () => storageService.getStorageMetrics(trend),
    refetchInterval: 30_000,
  });
  const files = useQuery({
    queryKey: [
      'storage',
      'files',
      { currentPage, searchQuery: searchQuery.trim(), fileTypeFilter, timeframe },
    ],
    queryFn: () =>
      storageService.getTrustedFiles({
        page: currentPage,
        pageSize: 5,
        search: searchQuery.trim() || undefined,
        fileType: fileTypeFilter === 'all' ? undefined : fileTypeFilter,
        timeframe: timeframe === 'All Time' ? undefined : timeframe,
      }),
    placeholderData: keepPreviousData,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['storage'] });

  const verify = async (f: TrustedFileRecord) => {
    try {
      const r = await storageService.verifyIntegrity(f.id);
      if (r.verified)
        toast.success(
          `${f.fileName}: integrity verified (ciphertext hash, AES-GCM tag, plaintext SHA-256)`,
        );
      else toast.error(`${f.fileName}: integrity check FAILED (${r.reason})`);
    } catch (err) {
      toast.error(errorMessage(err));
    }
    await refresh();
  };
  const download = async (f: TrustedFileRecord) => {
    try {
      await storageService.downloadFile(f.id, f.fileName);
    } catch (err) {
      toast.error(`Download failed: ${errorMessage(err)}`);
    }
  };
  const remove = async (f: TrustedFileRecord) => {
    if (
      !window.confirm(
        `Delete ${f.fileName}? The file record is soft-deleted and audited; the encrypted object version stays in versioned storage.`,
      )
    )
      return;
    try {
      await storageService.deleteFile(f.id);
      toast.success(`${f.fileName} deleted`);
      await refresh();
    } catch (err) {
      toast.error(errorMessage(err));
    }
  };
  const rows = files.data?.files ?? [];
  const byId = (ids: string[]) => rows.filter((r) => ids.includes(r.id));

  return (
    <div className="space-y-6 select-none" data-testid="trusted-storage-screen">
      <StorageHeader onUploadClick={() => setIsUploadOpen(true)} />

      {metrics.isLoading ? (
        <LoadingBlock height={330} />
      ) : metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : metrics.data ? (
        <>
          <StorageKpiCards metrics={metrics.data.metrics} />
          <StorageCharts
            data={metrics.data}
            timeframe={trend}
            onTimeframeChange={setTrend}
            onRefresh={() => void metrics.refetch()}
          />
        </>
      ) : null}

      {files.isError && !files.data ? (
        <ErrorBlock error={files.error} onRetry={() => void files.refetch()} />
      ) : (
        <TrustedFilesTable
          files={rows}
          totalFiles={files.data?.total ?? 0}
          selectedIds={selectedIds}
          onToggleSelect={(id) =>
            setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
          }
          onSelectAll={(checked) => setSelectedIds(checked ? rows.map((r) => r.id) : [])}
          onViewFile={(f) => setInspectId(f.id)}
          onVerifyFile={(f) => void verify(f)}
          onDownloadFile={(f) => void download(f)}
          onDeleteFile={isAdmin ? (f) => void remove(f) : undefined}
          onVerifySelected={async (ids) => {
            for (const f of byId(ids)) await verify(f);
          }}
          onDownloadSelected={async (ids) => {
            for (const f of byId(ids)) await download(f);
          }}
          searchQuery={searchQuery}
          onSearchChange={(q) => {
            setSearchQuery(q);
            setCurrentPage(1);
          }}
          fileTypeFilter={fileTypeFilter}
          onFileTypeChange={(t) => {
            setFileTypeFilter(t);
            setCurrentPage(1);
          }}
          timeframe={timeframe}
          onTimeframeChange={(t) => {
            setTimeframe(t);
            setCurrentPage(1);
          }}
          currentPage={files.data?.page ?? currentPage}
          totalPages={files.data?.totalPages ?? 1}
          pageSize={5}
          onPageChange={setCurrentPage}
        />
      )}

      <GatewayUploadModal
        open={isUploadOpen}
        onClose={() => setIsUploadOpen(false)}
        title="Upload to Storage"
        subtitle="Files reach trusted storage only after quarantine, scanning, an ALLOW decision and exact-artifact promotion."
      />
      <FileInspectionModal
        fileId={inspectId}
        onClose={() => setInspectId(null)}
        title="Trusted File"
        actions={[
          {
            label: 'Verify Integrity',
            onClick: async (d) => verify({ id: d.id, fileName: d.fileName } as TrustedFileRecord),
          },
          {
            label: 'Download',
            variant: 'primary',
            onClick: async (d) => download({ id: d.id, fileName: d.fileName } as TrustedFileRecord),
          },
        ]}
      />
    </div>
  );
}
