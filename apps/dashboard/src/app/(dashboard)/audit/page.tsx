'use client';

import React, { useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import { ArrowDownToLine, Loader2, ChevronDown } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { Button } from '../../../components/ui/button';
import {
  AuditKpiGrid,
  AuditChartsGrid,
  AuditLogsTable,
  AuditEventModal,
} from '../../../components/audit';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { auditService } from '../../../lib/api';
import { errorMessage } from '../../../lib/api/client';
import { useAuth } from '../../../lib/auth/context';
import { usePageRange, RANGE_LABEL } from '../../../lib/range/range-context';
import type { AuditLogEntry } from '../../../lib/types/domain';

export default function AuditPage() {
  const range = usePageRange('7d');
  const { user } = useAuth();
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('Severity: All');
  const [category, setCategory] = useState('All');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<AuditLogEntry | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);

  const filters = {
    search: search.trim() || undefined,
    severity: severity === 'Severity: All' ? undefined : severity,
    category: category === 'All' ? undefined : category,
    range,
  };
  const metrics = useQuery({
    queryKey: ['audit', 'metrics', range],
    queryFn: () => auditService.getAuditMetrics(range),
    refetchInterval: 30_000,
  });
  const logs = useQuery({
    queryKey: ['audit', 'logs', { page, ...filters }],
    queryFn: () => auditService.getAuditLogs({ page, pageSize: 5, ...filters }),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });

  const doExport = async (format: 'csv' | 'json') => {
    setExportOpen(false);
    setExporting(true);
    try {
      await auditService.exportLogs(format, filters);
      toast.success(
        `Audit log exported (${format.toUpperCase()}, current filters, ${RANGE_LABEL[range]})`,
      );
    } catch (err) {
      toast.error(`Export failed: ${errorMessage(err)}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="System"
        accentTitle="Audit Log"
        subtitle="Track system activities, user actions and security events"
        actions={
          <div className="relative">
            <Button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              disabled={exporting}
              className="bg-[#d2f84b] text-black hover:bg-[#e2fa6c] font-semibold rounded-xl px-4 py-2 flex items-center gap-2 cursor-pointer transition-colors"
            >
              {exporting ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ArrowDownToLine className="h-4 w-4" />
              )}
              <span>{exporting ? 'Exporting...' : 'Export Logs'}</span>
              <ChevronDown className="h-3.5 w-3.5" />
            </Button>
            {exportOpen && (
              <div className="absolute right-0 z-30 mt-1 w-40 rounded-xl border border-[#242724] bg-[#191b19] p-1 shadow-xl">
                {(['csv', 'json'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => void doExport(f)}
                    className="w-full rounded-lg px-2.5 py-1.5 text-left text-xs text-neutral-200 hover:bg-[#222522] cursor-pointer"
                  >
                    {f === 'csv' ? 'CSV (with hashes)' : 'JSON (with hashes)'}
                  </button>
                ))}
              </div>
            )}
          </div>
        }
      />

      {metrics.isLoading ? (
        <LoadingBlock height={330} />
      ) : metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : metrics.data ? (
        <>
          <AuditKpiGrid metrics={metrics.data.metrics} />
          <AuditChartsGrid metricsData={metrics.data} onRefresh={() => void metrics.refetch()} />
        </>
      ) : null}

      {logs.isError && !logs.data ? (
        <ErrorBlock error={logs.error} onRetry={() => void logs.refetch()} />
      ) : (
        <AuditLogsTable
          logs={logs.data?.logs ?? []}
          total={logs.data?.total ?? 0}
          page={logs.data?.page ?? page}
          pageSize={logs.data?.pageSize ?? 5}
          totalPages={logs.data?.totalPages ?? 1}
          search={search}
          severity={severity}
          category={category}
          onCategoryChange={(v) => {
            setCategory(v);
            setPage(1);
          }}
          onSearchChange={(val) => {
            setSearch(val);
            setPage(1);
          }}
          onSeverityChange={(val) => {
            setSeverity(val);
            setPage(1);
          }}
          onPageChange={(p) => setPage(p)}
          onViewLog={(log) => setSelected(log)}
        />
      )}

      <AuditEventModal
        log={selected}
        isOpen={Boolean(selected)}
        onClose={() => setSelected(null)}
        canVerify={user?.role === 'admin' || user?.role === 'auditor'}
      />
    </div>
  );
}
