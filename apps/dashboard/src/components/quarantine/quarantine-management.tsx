'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import { RotateCw, Biohazard, Clock, AlertTriangle, Ban } from 'lucide-react';
import { TwoToneHeader } from '../ui/two-tone-header';
import { KpiCard } from '../dashboard/kpi-card';
import { QuarantineFilterToolbar } from './quarantine-filter-toolbar';
import { QuarantineManagementTable } from './quarantine-management-table';
import { QuarantineReleaseModal } from './quarantine-release-modal';
import { FileInspectionModal } from '../inspection/file-inspection-modal';
import { LoadingBlock, ErrorBlock } from '../ui/state-panels';
import { quarantineService } from '../../lib/api/quarantine-service';
import { errorMessage } from '../../lib/api/client';
import { useAuth } from '../../lib/auth/context';
import type { QuarantineFile } from '../../lib/types/domain';

export function QuarantineManagement() {
  const { user } = useAuth();
  const canOperate = user?.role === 'admin' || user?.role === 'analyst';
  const qc = useQueryClient();
  const [currentPage, setCurrentPage] = useState(1);
  const [searchQuery, setSearchQuery] = useState('');
  const [scanStatus, setScanStatus] = useState('All');
  const [riskLevel, setRiskLevel] = useState('All');
  const [fileType, setFileType] = useState('All');
  const [dateRange, setDateRange] = useState('All Time');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [inspectId, setInspectId] = useState<string | null>(null);
  const [review, setReview] = useState<{
    files: QuarantineFile[];
    action: 'ALLOW' | 'BLOCK';
  } | null>(null);

  const filters = {
    search: searchQuery.trim() || undefined,
    scanStatus,
    riskLevel,
    fileType,
    dateRange:
      dateRange === 'All Time' ? undefined : dateRange === 'Last 24 Hours' ? 'Today' : dateRange,
  };
  const metrics = useQuery({
    queryKey: ['quarantine', 'management'],
    queryFn: () => quarantineService.getManagementMetrics(),
    refetchInterval: 15_000,
  });
  const files = useQuery({
    queryKey: ['quarantine', 'files', 'management', { currentPage, ...filters }],
    queryFn: () => quarantineService.getFiles({ page: currentPage, pageSize: 5, ...filters }),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['quarantine'] });
  const rows = (files.data?.files ?? []).map((f) => ({ ...f, status: f.managementStatus }));

  const doExport = async (format: 'csv' | 'json') => {
    try {
      await quarantineService.export(format, filters);
    } catch (err) {
      toast.error(`Export failed: ${errorMessage(err)}`);
    }
  };

  return (
    <div className="space-y-6" data-testid="quarantine-management-screen">
      <TwoToneHeader
        primaryTitle="Quarantine"
        accentTitle="Management"
        subtitle="Review and manage isolated files"
        actions={
          <button
            type="button"
            onClick={() => void refresh()}
            aria-label="Refresh"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c] transition-colors shadow-xs cursor-pointer"
          >
            <RotateCw
              className={`h-4 w-4 text-black ${metrics.isFetching || files.isFetching ? 'animate-spin' : ''}`}
            />
            <span>Refresh</span>
          </button>
        }
      />

      {metrics.isLoading ? (
        <LoadingBlock height={110} />
      ) : metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : metrics.data ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-5">
          <KpiCard
            title="Quarantined Files"
            value={metrics.data.metrics.quarantinedFiles.toLocaleString()}
            change={metrics.data.metrics.quarantinedChange}
            icon={Biohazard}
            changeHint="Now vs 7 days ago"
          />
          <KpiCard
            title="Pending Scan"
            value={metrics.data.metrics.pendingScan.toLocaleString()}
            change={metrics.data.metrics.pendingScanChange}
            icon={Clock}
            changeHint="Now vs 7 days ago"
          />
          <KpiCard
            title="Awaiting Review"
            value={metrics.data.metrics.awaitingReview.toLocaleString()}
            change={metrics.data.metrics.awaitingReviewChange}
            icon={AlertTriangle}
            changeHint="Now vs 7 days ago"
          />
          <KpiCard
            title="Blocked (in Quarantine)"
            value={metrics.data.metrics.blockedInQuarantine.toLocaleString()}
            change={metrics.data.metrics.blockedChange}
            icon={Ban}
            changeHint="Now vs 7 days ago"
          />
        </div>
      ) : null}

      <QuarantineFilterToolbar
        searchQuery={searchQuery}
        onSearchChange={(q) => {
          setSearchQuery(q);
          setCurrentPage(1);
        }}
        scanStatus={scanStatus}
        onScanStatusChange={(s) => {
          setScanStatus(s);
          setCurrentPage(1);
        }}
        riskLevel={riskLevel}
        onRiskLevelChange={(r) => {
          setRiskLevel(r);
          setCurrentPage(1);
        }}
        fileType={fileType}
        onFileTypeChange={(t) => {
          setFileType(t);
          setCurrentPage(1);
        }}
        dateRange={dateRange}
        onDateRangeChange={(d) => {
          setDateRange(d);
          setCurrentPage(1);
        }}
        onReset={() => {
          setSearchQuery('');
          setScanStatus('All');
          setRiskLevel('All');
          setFileType('All');
          setDateRange('All Time');
          setCurrentPage(1);
        }}
        onExport={(f) => void doExport(f)}
      />

      {files.isError && !files.data ? (
        <ErrorBlock error={files.error} onRetry={() => void files.refetch()} />
      ) : (
        <QuarantineManagementTable
          files={rows}
          totalFiles={files.data?.total ?? 0}
          selectedIds={selectedIds}
          onToggleSelect={(id) =>
            setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
          }
          onSelectAll={(checked) => setSelectedIds(checked ? rows.map((r) => r.id) : [])}
          onViewClick={(f) => setInspectId(f.id)}
          onExportClick={() => void doExport('csv')}
          currentPage={files.data?.page ?? currentPage}
          totalPages={files.data?.totalPages ?? 1}
          pageSize={5}
          onPageChange={setCurrentPage}
        />
      )}

      <FileInspectionModal
        fileId={inspectId}
        onClose={() => setInspectId(null)}
        title="Quarantined File"
        actions={
          canOperate
            ? [
                {
                  label: 'Release (ALLOW)',
                  variant: 'primary',
                  onClick: () => {
                    const f = rows.find((r) => r.id === inspectId);
                    if (f) setReview({ files: [f], action: 'ALLOW' });
                  },
                  disabled: () =>
                    rows.find((r) => r.id === inspectId)?.eligibleForRelease
                      ? null
                      : (rows.find((r) => r.id === inspectId)?.releaseReason ?? 'Not eligible'),
                },
                {
                  label: 'Block',
                  variant: 'danger',
                  onClick: () => {
                    const f = rows.find((r) => r.id === inspectId);
                    if (f) setReview({ files: [f], action: 'BLOCK' });
                  },
                  disabled: (d) =>
                    !d.effectiveDecision
                      ? 'No decision yet'
                      : d.effectiveDecision.decision === 'BLOCK'
                        ? 'Already blocked'
                        : null,
                },
              ]
            : []
        }
      />
      <QuarantineReleaseModal
        open={!!review}
        files={review?.files ?? []}
        action={review?.action ?? 'ALLOW'}
        onClose={() => setReview(null)}
        onDone={() => {
          setSelectedIds([]);
          void refresh();
        }}
      />
    </div>
  );
}
