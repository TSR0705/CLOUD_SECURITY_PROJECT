'use client';

import React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { toast } from 'sonner';
import { TwoToneHeader } from '../ui/two-tone-header';
import { HealthKpiGrid } from './health-kpi-grid';
import { SystemLoadChartPanel } from './system-load-chart-panel';
import { ServiceStatusPanel } from './service-status-panel';
import { ResourceUsagePanel } from './resource-usage-panel';
import { ProcessingOverviewPanel } from './processing-overview-panel';
import { RecentEventsTable } from './recent-events-table';
import { LoadingBlock, ErrorBlock } from '../ui/state-panels';
import { healthService } from '../../lib/api/health-service';
import { errorMessage } from '../../lib/api/client';
import { cn } from '../../lib/utils';

export function HealthView({ className }: { className?: string }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['health', 'telemetry'],
    queryFn: () => healthService.getHealthTelemetry(),
    refetchInterval: 30_000,
  });

  const refresh = async () => {
    try {
      await q.refetch({ throwOnError: true });
      await qc.invalidateQueries({ queryKey: ['health', 'events'] });
      toast.success('Live probe completed');
    } catch (err) {
      toast.error(`Health probe failed: ${errorMessage(err)}`);
    }
  };

  const t = q.data;
  return (
    <div className={cn('space-y-6', className)} data-testid="health-screen">
      <TwoToneHeader
        primaryTitle="System"
        accentTitle="Health & Monitoring"
        subtitle={`Monitor system performance, service status and infrastructure health${t ? ` · probed ${new Date(t.sampledAt).toISOString().slice(11, 19)} UTC on ${t.host}` : ''}`}
        actions={
          <button
            type="button"
            onClick={() => void refresh()}
            disabled={q.isFetching}
            aria-label="Refresh"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] hover:bg-[#e2fa6c] px-4 py-2 text-xs font-bold text-black transition-all cursor-pointer shadow-sm active:scale-95 disabled:opacity-50"
          >
            <RefreshCw className={cn('h-4 w-4 text-black', q.isFetching && 'animate-spin')} />
            <span>Refresh</span>
          </button>
        }
      />

      {q.isLoading ? (
        <LoadingBlock height={420} label="Probing services…" />
      ) : q.isError ? (
        <ErrorBlock error={q.error} onRetry={() => void q.refetch()} />
      ) : t ? (
        <>
          <HealthKpiGrid metrics={t.metrics} />
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <SystemLoadChartPanel
              data={t.systemLoad.data}
              currentCpu={t.systemLoad.currentCpu}
              currentMemory={t.systemLoad.currentMemory}
              onRefresh={() => void refresh()}
            />
            <ServiceStatusPanel services={t.services} onRefresh={() => void refresh()} />
            <ResourceUsagePanel usage={t.resourceUsage} onRefresh={() => void refresh()} />
            <ProcessingOverviewPanel
              bars={t.processingOverview.bars}
              peakValue={t.processingOverview.peakValue}
              peakLabel={t.processingOverview.peakLabel}
              yTicks={t.processingOverview.yTicks}
              onRefresh={() => void refresh()}
            />
          </div>
        </>
      ) : null}

      <RecentEventsTable />
    </div>
  );
}
