'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { UploadDropzone } from '../../../components/upload/upload-dropzone';
import { UploadPipeline } from '../../../components/upload/upload-pipeline';
import { CurrentUploadCard } from '../../../components/upload/current-upload-card';
import { RecentUploadsTable } from '../../../components/upload/recent-uploads-table';
import {
  FileInspectionModal,
  downloadTrustedAction,
} from '../../../components/inspection/file-inspection-modal';
import { filesService } from '../../../lib/api/files-service';
import { dashboardService } from '../../../lib/api/dashboard-service';
import { settingsService } from '../../../lib/api/settings-service';
import { storageService } from '../../../lib/api/storage-service';
import { ApiError, errorMessage } from '../../../lib/api/client';
import {
  formatBytes,
  GATEWAY_MAX_FILE_SIZE_BYTES,
  extensionsForTypes,
} from '../../../lib/files/file-utils';
import { usePointInTime } from '../../../lib/range/range-context';
import { useAuth } from '../../../lib/auth/context';
import type {
  CurrentUploadProgress,
  PipelineStage,
  UploadProgress,
} from '../../../lib/types/files';

const TIMEFRAME_TO_RANGE: Record<string, string | undefined> = {
  Today: 'Today',
  Week: 'Last 7 Days',
  Month: 'Last 30 Days',
  'All Time': undefined,
};

export default function UploadPage() {
  usePointInTime();
  const qc = useQueryClient();
  const { user } = useAuth();
  const [currentUpload, setCurrentUpload] = useState<CurrentUploadProgress | null>(null);
  const [activeStage, setActiveStage] = useState<PipelineStage | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isCancelling, setIsCancelling] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [appId, setAppId] = useState<string>('');

  const [currentPage, setCurrentPage] = useState(1);
  const [searchTerm, setSearchTerm] = useState('');
  const [debounced, setDebounced] = useState('');
  const [timeframe, setTimeframe] = useState('Week');
  const [decision, setDecision] = useState('All');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const cancelAllRef = useRef(false);

  useEffect(() => {
    const t = setTimeout(() => setDebounced(searchTerm.trim()), 250);
    return () => clearTimeout(t);
  }, [searchTerm]);
  useEffect(() => () => abortRef.current?.abort(), []);

  const apps = useQuery({
    queryKey: ['applications'],
    queryFn: () => dashboardService.getApplications(),
  });
  useEffect(() => {
    if (!appId && apps.data?.defaultApplicationId) setAppId(apps.data.defaultApplicationId);
  }, [apps.data, appId]);
  const uploadApps = (apps.data?.applications ?? []).filter((a) => a.canUpload);

  const settings = useQuery({
    queryKey: ['settings', appId],
    queryFn: () => settingsService.getSettings(appId),
    enabled: Boolean(appId),
  });
  const limits = settings.data?.uploadLimits;
  const uploadsEnabled = settings.data?.configuration.allowFileUploads ?? true;

  const recent = useQuery({
    queryKey: ['files', 'recent', { currentPage, debounced, timeframe, decision }],
    queryFn: () =>
      filesService.getFiles({
        page: currentPage,
        pageSize: 5,
        search: debounced || undefined,
        dateRange: TIMEFRAME_TO_RANGE[timeframe],
        decision: decision === 'All' ? undefined : decision,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });

  const disabledReason =
    user?.role === 'auditor'
      ? 'Auditors have read-only access; uploads need the admin or analyst role.'
      : apps.isLoading
        ? 'Loading applications…'
        : uploadApps.length === 0
          ? 'No application can accept uploads (needs an active policy and an active upload API key — run the dashboard bootstrap).'
          : !uploadsEnabled
            ? 'Uploads are disabled in Settings → System Configuration.'
            : null;

  const handleFilesSelected = useCallback(
    async (files: File[]) => {
      if (files.length === 0) return;
      abortRef.current?.abort();
      cancelAllRef.current = false;
      setUploadError(null);
      setIsUploading(true);
      setIsCancelling(false);
      const failures: string[] = [];
      for (let i = 0; i < files.length; i++) {
        if (cancelAllRef.current) break;
        const file = files[i]!;
        const tag = files.length > 1 ? ` (${i + 1}/${files.length})` : '';
        const controller = new AbortController();
        abortRef.current = controller;
        setCurrentUpload({
          fileName: `${file.name}${tag}`,
          fileSizeBytes: file.size,
          formattedSize: formatBytes(file.size),
          progressPercent: 0,
          activeStage: 'upload',
          statusText: 'Preparing upload…',
        });
        setActiveStage('upload');
        try {
          const outcome = await filesService.upload(
            file,
            (p: UploadProgress) => {
              setCurrentUpload((prev) =>
                prev
                  ? {
                      ...prev,
                      progressPercent: p.percentage,
                      activeStage: p.stage,
                      statusText: p.statusText,
                    }
                  : prev,
              );
              setActiveStage(p.stage);
            },
            controller.signal,
            appId || undefined,
          );
          const d = outcome.file?.decision;
          if (outcome.file?.lifecycleStatus === 'PROMOTED')
            toast.success(`${file.name} promoted to trusted storage`);
          else if (d === 'BLOCK')
            toast.error(`${file.name} blocked — ${outcome.file?.scanResult.label ?? ''}`);
          else if (d === 'QUARANTINE') toast.warning(`${file.name} held for analyst review`);
          else if (d === 'ERROR')
            toast.error(`${file.name}: pipeline error, file stays in quarantine`);
        } catch (err) {
          if (err instanceof ApiError && err.status === 499) {
            toast.message(files.length - i > 1 ? 'Upload queue cancelled' : 'Upload cancelled');
            setCurrentUpload(null);
            setActiveStage(null);
            break;
          }
          failures.push(`${file.name}: ${errorMessage(err)}`);
          setCurrentUpload((prev) =>
            prev ? { ...prev, statusText: `Rejected — ${errorMessage(err)}` } : prev,
          );
        }
        await qc.invalidateQueries({ queryKey: ['files'] });
      }
      await qc.invalidateQueries({ queryKey: ['dashboard'] });
      if (failures.length) setUploadError(failures.join(' · '));
      setIsUploading(false);
      setIsCancelling(false);
      abortRef.current = null;
    },
    [appId, qc],
  );

  const handleCancel = useCallback(() => {
    if (abortRef.current) {
      setIsCancelling(true);
      cancelAllRef.current = true;
      abortRef.current.abort();
    } else {
      setCurrentUpload(null);
      setActiveStage(null);
    }
  }, []);

  const typeLabels = limits
    ? [
        ...limits.allowedFileTypes,
        ...limits.otherAllowedExtensions.map((e) => e.replace(/^\./, '').toUpperCase()),
      ]
    : [];

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Upload"
        accentTitle="Center"
        subtitle="Upload, scan and secure your files."
        actions={
          uploadApps.length > 1 ? (
            <label className="flex w-full min-w-0 items-center gap-2 text-xs text-neutral-400 sm:w-auto">
              <span className="shrink-0">Application</span>
              <select
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
                disabled={isUploading}
                className="min-w-0 flex-1 truncate rounded-lg border border-[#242724] bg-[#191b19] px-2.5 py-2 text-xs text-white outline-none focus:border-[#d2f84b] sm:max-w-[22rem] sm:flex-none"
              >
                {uploadApps.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} (policy v{a.policyVersion})
                  </option>
                ))}
              </select>
            </label>
          ) : undefined
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        <UploadDropzone
          onFilesSelected={(f) => void handleFilesSelected(f)}
          isUploading={isUploading}
          error={uploadError}
          onClearError={() => setUploadError(null)}
          maxSizeBytes={limits?.maxFileSizeBytes ?? GATEWAY_MAX_FILE_SIZE_BYTES}
          allowedExtensions={
            limits ? extensionsForTypes(limits.allowedFileTypes, limits.otherAllowedExtensions) : []
          }
          supportedLabel={settings.isLoading ? 'loading policy…' : typeLabels.join(', ')}
          disabledReason={disabledReason}
        />

        <div className="flex flex-col gap-5">
          <UploadPipeline
            currentStage={activeStage}
            progressPercent={currentUpload?.progressPercent}
          />
          <CurrentUploadCard
            fileName={currentUpload?.fileName}
            formattedSize={currentUpload?.formattedSize}
            statusText={currentUpload?.statusText}
            progressPercent={currentUpload?.progressPercent ?? 0}
            onCancel={handleCancel}
            isCancelling={isCancelling}
            isIdle={!currentUpload}
            isActive={isUploading}
            className="flex-1"
          />
        </div>
      </div>

      <RecentUploadsTable
        files={recent.data?.files ?? []}
        totalCount={recent.data?.total ?? 0}
        currentPage={currentPage}
        pageSize={5}
        onPageChange={setCurrentPage}
        onSearch={(term) => {
          setSearchTerm(term);
          setCurrentPage(1);
        }}
        searchTerm={searchTerm}
        onTimeframeChange={(tf) => {
          setTimeframe(tf);
          setCurrentPage(1);
        }}
        timeframe={timeframe}
        decisionFilter={decision}
        onDecisionFilterChange={(d) => {
          setDecision(d);
          setCurrentPage(1);
        }}
        onViewFile={(f) => setSelectedId(f.id)}
        isLoading={recent.isLoading || recent.isFetching}
      />
      {recent.isError && (
        <p className="text-xs text-[#ef5555]">
          Could not load uploads: {errorMessage(recent.error)}
        </p>
      )}

      <FileInspectionModal
        fileId={selectedId}
        onClose={() => setSelectedId(null)}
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
