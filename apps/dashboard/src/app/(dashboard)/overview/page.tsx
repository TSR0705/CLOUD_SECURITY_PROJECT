'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { Upload, Layers, ShieldAlert } from 'lucide-react';
import { toast } from 'sonner';
import { KpiCard } from '../../../components/dashboard/kpi-card';
import { ScanSuccessGauge } from '../../../components/dashboard/scan-success-gauge';
import { UploadActivityChart } from '../../../components/dashboard/upload-activity-chart';
import { ScanTrendChart } from '../../../components/dashboard/scan-trend-chart';
import { ProcessingOperationsChart } from '../../../components/dashboard/processing-operations-chart';
import {
  RecentSecurityEvents,
  type EventsTimeframe,
  type SecurityEvent,
} from '../../../components/dashboard/recent-security-events';
import {
  FileInspectionModal,
  downloadTrustedAction,
} from '../../../components/inspection/file-inspection-modal';
import { GatewayUploadModal } from '../../../components/upload/gateway-upload-modal';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { dashboardService } from '../../../lib/api/dashboard-service';
import { filesService } from '../../../lib/api/files-service';
import { storageService } from '../../../lib/api/storage-service';
import { usePageRange, RANGE_LABEL } from '../../../lib/range/range-context';
import type { FileItem } from '../../../lib/types/files';

const EVENTS_RANGE: Record<EventsTimeframe, string> = {
  Day: 'Today',
  Week: 'Last 7 Days',
  Month: 'Last 30 Days',
};

function toEvent(f: FileItem): SecurityEvent {
  const d = f.decision;
  return {
    id: f.id,
    time: f.formattedTime,
    fileId: f.fileId,
    fileName: f.name,
    fileSize: f.formattedSize,
    mimeType: f.mimeType,
    sha256: f.sha256,
    decision: d,
    status:
      d === 'ALLOW'
        ? 'Clean'
        : d === 'BLOCK'
          ? 'Threat'
          : d === 'PENDING'
            ? 'Pending'
            : d === 'ERROR'
              ? 'Error'
              : 'Review',
    finding: f.scanResult.label,
  };
}

export default function OverviewPage() {
  const range = usePageRange('30d');
  const period = RANGE_LABEL[range].toLowerCase();
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [uploadModalOpen, setUploadModalOpen] = useState(false);
  const [eventsTf, setEventsTf] = useState<EventsTimeframe>('Week');

  const profile = useQuery({
    queryKey: ['dashboard', 'me'],
    queryFn: () => dashboardService.getProfile(),
    staleTime: 300_000,
  });
  const overview = useQuery({
    queryKey: ['dashboard', 'overview', range],
    queryFn: () => dashboardService.getOverview(range),
    refetchInterval: 30_000,
  });
  const events = useQuery({
    queryKey: ['dashboard', 'recent-events', eventsTf],
    queryFn: () =>
      filesService.getFiles({ page: 1, pageSize: 5, dateRange: EVENTS_RANGE[eventsTf] }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });

  const refreshAll = () => {
    void overview.refetch();
    void events.refetch();
  };

  const firstName = profile.data?.name?.split(' ')[0] ?? '';
  const o = overview.data;

  return (
    <div className="space-y-5">
      {/* Row 1: greeting | upload button + 3 KPI cards */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-4 flex flex-col justify-start pt-0.5">
          <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-white leading-tight">
            Hello{firstName ? ' ' : ''}
            <span className="text-[#d2f84b]">{firstName}</span>
          </h1>
          <p className="mt-1 text-xs sm:text-sm text-neutral-400 font-normal">
            Upload security at a glance
          </p>
        </div>

        <div className="lg:col-span-8 flex flex-col gap-3">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setUploadModalOpen(true)}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2.5 text-xs sm:text-sm font-bold text-black hover:bg-[#caef6e] transition-colors cursor-pointer"
            >
              <Upload className="h-4 w-4 stroke-[2.5]" />
              <span>Upload File</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <KpiCard
              title="Total Uploads"
              value={o ? o.kpis.totalUploads.toLocaleString() : '—'}
              change={o?.kpis.totalUploadsChange ?? '—'}
              changeHint={`Uploads in the ${period} vs the period before`}
              icon={Layers}
            />
            <KpiCard
              title="Threats Detected"
              value={o ? o.kpis.threatsDetected.toLocaleString() : '—'}
              change={o?.kpis.threatsDetectedChange ?? '—'}
              changeHint={`Files with a FAIL or SUSPICIOUS finding in the ${period} vs the period before`}
              icon={ShieldAlert}
            />
            <KpiCard
              title="Quarantined Files"
              value={o ? o.kpis.quarantinedFiles.toLocaleString() : '—'}
              change={o?.kpis.quarantinedFilesChange ?? '—'}
              changeHint={`Files held in quarantine right now (incl. blocked). Badge: held files that arrived in the ${period} vs the period before`}
              icon={Layers}
            />
          </div>
        </div>
      </div>

      {overview.isLoading ? (
        <LoadingBlock height={420} />
      ) : overview.isError ? (
        <ErrorBlock error={overview.error} onRetry={() => void overview.refetch()} />
      ) : o ? (
        <>
          {/* Row 2 */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            <div className="lg:col-span-4 flex">
              <ScanSuccessGauge
                rate={o.scanSuccess.rate}
                successCount={o.scanSuccess.successCount}
                totalCount={o.scanSuccess.totalCount}
                periodLabel={o.kpis.periodLabel}
                onRefresh={() => void overview.refetch()}
                className="w-full h-full"
              />
            </div>
            <div className="lg:col-span-4 flex">
              <UploadActivityChart
                months={o.uploadActivity.months}
                onRefresh={() => void overview.refetch()}
                className="w-full h-full"
              />
            </div>
            <div className="lg:col-span-4 flex">
              <ScanTrendChart
                trend={o.scanTrend}
                onRefresh={() => void overview.refetch()}
                className="w-full h-full"
              />
            </div>
          </div>

          {/* Row 3 */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
            <div className="lg:col-span-4 flex">
              <ProcessingOperationsChart
                series={o.processingOperations.series}
                total={o.processingOperations.total}
                onRefresh={() => void overview.refetch()}
                className="w-full h-full"
              />
            </div>
            <div className="lg:col-span-8 flex">
              {events.isError ? (
                <ErrorBlock error={events.error} onRetry={() => void events.refetch()} />
              ) : (
                <RecentSecurityEvents
                  events={(events.data?.files ?? []).map(toEvent)}
                  total={events.data?.total ?? 0}
                  timeframe={eventsTf}
                  onTimeframeChange={setEventsTf}
                  loading={events.isLoading}
                  onSelectEvent={(evt) => setSelectedId(evt.id)}
                  className="w-full h-full"
                />
              )}
            </div>
          </div>
        </>
      ) : null}

      <FileInspectionModal
        fileId={selectedId}
        onClose={() => setSelectedId(null)}
        title="Security Event"
        actions={[
          downloadTrustedAction(
            (id, name) => storageService.downloadFile(id, name),
            (m) => toast.error(`Download failed: ${m}`),
          ),
        ]}
      />

      <GatewayUploadModal
        open={uploadModalOpen}
        onClose={() => setUploadModalOpen(false)}
        onFinished={() => {
          refreshAll();
          void qc.invalidateQueries({ queryKey: ['dashboard', 'notifications'] });
        }}
      />
    </div>
  );
}
