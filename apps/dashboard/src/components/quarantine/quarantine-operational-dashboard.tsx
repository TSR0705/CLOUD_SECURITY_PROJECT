'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import {
  RotateCw,
  ShieldCheck,
  Biohazard,
  AlertTriangle,
  Shield,
  CheckCircle2,
} from 'lucide-react';
import { KpiCard } from '../dashboard/kpi-card';
import { QuarantineOperationalCharts } from './quarantine-operational-charts';
import { QuarantineOperationalTable } from './quarantine-operational-table';
import { QuarantineReleaseModal } from './quarantine-release-modal';
import { FileInspectionModal } from '../inspection/file-inspection-modal';
import { LoadingBlock, ErrorBlock } from '../ui/state-panels';
import { quarantineService } from '../../lib/api/quarantine-service';
import { errorMessage } from '../../lib/api/client';
import { useAuth } from '../../lib/auth/context';
import type { QuarantineFile } from '../../lib/types/domain';

export function QuarantineOperationalDashboard() {
  const { user } = useAuth();
  const canOperate = user?.role === 'admin' || user?.role === 'analyst';
  const isAdmin = user?.role === 'admin';
  const qc = useQueryClient();
  const [currentPage, setCurrentPage] = useState(1);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState('All');
  const [statusFilter, setStatusFilter] = useState('All');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [review, setReview] = useState<QuarantineFile[] | null>(null);
  const [inspectId, setInspectId] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  const metrics = useQuery({
    queryKey: ['quarantine', 'operational'],
    queryFn: () => quarantineService.getOperationalMetrics(),
    refetchInterval: 15_000,
  });
  const files = useQuery({
    queryKey: [
      'quarantine',
      'files',
      'operational',
      { currentPage, searchQuery: searchQuery.trim(), riskFilter, statusFilter },
    ],
    queryFn: () =>
      quarantineService.getFiles({
        page: currentPage,
        pageSize: 5,
        search: searchQuery.trim() || undefined,
        riskLevel: riskFilter,
        status: statusFilter === 'All' ? undefined : statusFilter,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });
  const rows = files.data?.files ?? [];
  const refresh = () => qc.invalidateQueries({ queryKey: ['quarantine'] });

  const scanQuarantine = async () => {
    setScanning(true);
    try {
      const r = await quarantineService.rescanStalled();
      toast.success(
        r.queued > 0
          ? `Re-queued ${r.queued} file(s) whose scan failed or never ran`
          : 'No stalled files — every quarantined file has a scan queued, running or finished',
      );
      await refresh();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setScanning(false);
    }
  };
  const remove = async (f: QuarantineFile) => {
    if (
      !window.confirm(`Delete ${f.fileName}? The record is soft-deleted and the action is audited.`)
    )
      return;
    try {
      await quarantineService.deleteFile(f.id);
      toast.success(`${f.fileName} deleted`);
      await refresh();
    } catch (err) {
      toast.error(errorMessage(err));
    }
  };

  const m = metrics.data;
  return (
    <div className="space-y-6" data-testid="quarantine-operational-screen">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-1">
        <div>
          <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-white flex items-center">
            <span>Quaran</span>
            <span className="text-[#d2f84b]">tine</span>
          </h1>
          <p className="text-xs sm:text-sm text-neutral-400 mt-1">
            Isolated files, analysis results and release actions
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => void scanQuarantine()}
            disabled={!canOperate || scanning}
            title={
              canOperate ? 'Re-queue scans that failed or never ran' : 'Requires admin or analyst'
            }
            aria-label="Scan Quarantine"
            className="flex items-center gap-2 rounded-xl border border-[#242724] bg-[#141614] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1a1d1a] transition-colors shadow-xs disabled:opacity-50 cursor-pointer"
          >
            <RotateCw className={`h-4 w-4 ${scanning ? 'animate-spin' : ''}`} />
            <span>Scan Quarantine</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const sel = rows.filter((f) => selectedIds.includes(f.id));
              if (sel.length === 0) {
                toast.message('Select one or more files in the table first');
                return;
              }
              setReview(sel);
            }}
            disabled={!canOperate}
            aria-label="Release Selected"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c] transition-colors shadow-xs disabled:opacity-50 cursor-pointer"
          >
            <ShieldCheck className="h-4 w-4 text-black" />
            <span>Release Selected{selectedIds.length ? ` (${selectedIds.length})` : ''}</span>
          </button>
        </div>
      </div>

      {metrics.isLoading ? (
        <LoadingBlock height={330} />
      ) : metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : m ? (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 sm:gap-5">
            <KpiCard
              title="Quarantined Files"
              value={m.metrics.quarantinedFiles.toLocaleString()}
              change={m.metrics.quarantinedChange}
              icon={Biohazard}
              changeHint="New in the last 7 days vs the 7 days before"
            />
            <KpiCard
              title="High Risk"
              value={m.metrics.highRisk.toLocaleString()}
              change={m.metrics.highRiskChange}
              icon={AlertTriangle}
              changeHint="New in the last 7 days vs the 7 days before"
            />
            <KpiCard
              title="Under Analysis"
              value={m.metrics.underAnalysis.toLocaleString()}
              change={m.metrics.underAnalysisChange}
              icon={Shield}
              changeHint="New in the last 7 days vs the 7 days before"
            />
            <KpiCard
              title="Eligible for Release"
              value={m.metrics.eligibleForRelease.toLocaleString()}
              change={m.metrics.eligibleForReleaseChange}
              icon={CheckCircle2}
              changeHint="QUARANTINE or non-critical BLOCK decisions an analyst may release"
            />
          </div>
          <QuarantineOperationalCharts metrics={m} onRefresh={() => void metrics.refetch()} />
        </>
      ) : null}

      {files.isError && !files.data ? (
        <ErrorBlock error={files.error} onRetry={() => void files.refetch()} />
      ) : (
        <QuarantineOperationalTable
          files={rows}
          totalFiles={files.data?.total ?? 0}
          selectedIds={selectedIds}
          onToggleSelect={(id) =>
            setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
          }
          onSelectAll={(checked) => setSelectedIds(checked ? rows.map((f) => f.id) : [])}
          onAnalyze={(f) => setInspectId(f.id)}
          onRelease={(f) => setReview([f])}
          onDelete={(f) => void remove(f)}
          canOperate={canOperate}
          canDelete={isAdmin}
          searchQuery={searchQuery}
          onSearchChange={(q) => {
            setSearchQuery(q);
            setCurrentPage(1);
          }}
          riskFilter={riskFilter}
          statusFilter={statusFilter}
          onStatusFilterChange={(st) => {
            setStatusFilter(st);
            setCurrentPage(1);
          }}
          onRiskFilterChange={(r) => {
            setRiskFilter(r);
            setCurrentPage(1);
          }}
          currentPage={files.data?.page ?? currentPage}
          totalPages={files.data?.totalPages ?? 1}
          pageSize={5}
          onPageChange={setCurrentPage}
        />
      )}

      <FileInspectionModal
        fileId={inspectId}
        onClose={() => setInspectId(null)}
        title="Quarantine Analysis"
      />
      <QuarantineReleaseModal
        open={!!review}
        files={review ?? []}
        action="ALLOW"
        onClose={() => setReview(null)}
        onDone={() => {
          setSelectedIds([]);
          void refresh();
        }}
      />
    </div>
  );
}
