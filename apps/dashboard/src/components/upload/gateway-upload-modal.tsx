'use client';

/**
 * Upload dialog shared by Overview, Trusted Storage and Threat Detection. It runs the real
 * gateway flow (session → streamed PUT into quarantine → scan → decision → promotion) and shows
 * each stage as reported by the API. Files never go straight to trusted storage.
 */
import React, { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { X, UploadCloud, Loader2, ShieldCheck, ShieldAlert, Shield } from 'lucide-react';
import { filesService } from '../../lib/api/files-service';
import { dashboardService } from '../../lib/api/dashboard-service';
import { errorMessage } from '../../lib/api/client';
import { useAuth } from '../../lib/auth/context';
import { formatBytes, GATEWAY_MAX_FILE_SIZE_BYTES } from '../../lib/files/file-utils';
import type { UploadProgress } from '../../lib/types/files';
import type { FileItem } from '../../lib/types/files';
import { useEscapeClose } from '../../lib/hooks/use-escape-close';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export function GatewayUploadModal({
  open,
  onClose,
  title = 'Upload File',
  subtitle = 'Every upload is quarantined, scanned and decided before it can become trusted.',
  onFinished,
}: {
  open: boolean;
  onClose: () => void;
  title?: string;
  subtitle?: string;
  onFinished?: (file: FileItem | null) => void;
}) {
  const qc = useQueryClient();
  const { user } = useAuth();
  const readOnly = user?.role === 'auditor';
  const apps = useQuery({
    queryKey: ['applications'],
    queryFn: () => dashboardService.getApplications(),
    enabled: open,
  });
  const [appId, setAppId] = useState<string>('');
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<UploadProgress | null>(null);
  const [result, setResult] = useState<FileItem | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (apps.data && !appId)
      setAppId(
        apps.data.defaultApplicationId ?? apps.data.applications.find((a) => a.canUpload)?.id ?? '',
      );
  }, [apps.data, appId]);

  useEffect(() => {
    if (!open) {
      abortRef.current?.abort();
      setFile(null);
      setProgress(null);
      setResult(null);
      setError(null);
      setRunning(false);
    }
  }, [open]);

  useEscapeClose(open, onClose, running);
  useDialogFocus(open);
  if (!open) return null;

  const start = async () => {
    if (!file) return;
    setError(null);
    setResult(null);
    setRunning(true);
    abortRef.current = new AbortController();
    try {
      const out = await filesService.upload(
        file,
        setProgress,
        abortRef.current.signal,
        appId || undefined,
      );
      setResult(out.file);
      onFinished?.(out.file);
      void qc.invalidateQueries();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(false);
    }
  };

  const uploadable = apps.data?.applications.filter((a) => a.canUpload) ?? [];
  const status = result?.lifecycleStatus;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={running ? undefined : onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-lg rounded-2xl border border-[#242724] bg-[#141614] p-6 text-white shadow-2xl">
        <div className="flex items-start justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#d2f84b]/30 bg-[#1f2618] text-[#d2f84b]">
              <UploadCloud className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold">{title}</h2>
              <p className="text-xs text-neutral-400">{subtitle}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 text-neutral-400 hover:text-white cursor-pointer"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-5 space-y-4 text-xs">
          {uploadable.length > 1 && (
            <label className="block">
              <span className="mb-1 block text-neutral-300">Application (tenant & policy)</span>
              <select
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
                disabled={running}
                className="w-full rounded-xl border border-[#242724] bg-[#0e100e] px-3 py-2 text-white focus:border-[#d2f84b] focus:outline-none"
              >
                {uploadable.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} (policy v{a.policyVersion})
                  </option>
                ))}
              </select>
            </label>
          )}
          {apps.data && uploadable.length === 0 && (
            <p className="rounded-xl border border-[#4a4224] bg-[#2b271a] px-3 py-2 text-[#e8b84c]">
              No application with an active policy and upload key exists. Run
              scripts/bootstrap-dashboard.mjs first.
            </p>
          )}

          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            disabled={running}
            className="flex w-full flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-[#333733] bg-[#0e100e] px-4 py-8 text-neutral-300 hover:border-[#d2f84b]/60 cursor-pointer disabled:opacity-60"
          >
            <UploadCloud className="h-6 w-6 text-[#d2f84b]" />
            <span>
              {file ? `${file.name} · ${formatBytes(file.size)}` : 'Choose a file to upload'}
            </span>
            <span className="text-[11px] text-neutral-500">
              Gateway limit {formatBytes(GATEWAY_MAX_FILE_SIZE_BYTES)}; the active policy may be
              stricter.
            </span>
          </button>
          <input
            ref={inputRef}
            type="file"
            className="hidden"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
              setProgress(null);
              setResult(null);
              setError(null);
            }}
          />

          {progress && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-[11px] text-neutral-400">
                <span>{progress.statusText}</span>
                <span className="font-mono">{progress.percentage}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-[#222522]">
                <div
                  className="h-full bg-[#d2f84b] transition-all"
                  style={{ width: `${progress.percentage}%` }}
                />
              </div>
            </div>
          )}

          {result && (
            <div
              className={`flex items-start gap-2 rounded-xl border px-3 py-2 ${
                status === 'PROMOTED'
                  ? 'border-[#24c875]/30 bg-[#19331e] text-[#24c875]'
                  : status === 'BLOCKED' || status === 'ERROR'
                    ? 'border-red-900/60 bg-[#1a1111] text-[#ef5555]'
                    : 'border-[#4a4224] bg-[#2b271a] text-[#e8b84c]'
              }`}
            >
              {status === 'PROMOTED' ? (
                <ShieldCheck className="h-4 w-4" />
              ) : status === 'BLOCKED' ? (
                <ShieldAlert className="h-4 w-4" />
              ) : (
                <Shield className="h-4 w-4" />
              )}
              <div>
                <div className="font-semibold">
                  {result.fileId} · {result.decision} · {status}
                </div>
                <div className="text-neutral-300">{result.scanResult.label}</div>
              </div>
            </div>
          )}
          {error && (
            <p
              role="alert"
              className="rounded-xl border border-red-900/60 bg-[#1a1111] px-3 py-2 text-red-300"
            >
              {error}
            </p>
          )}
        </div>

        <div className="mt-6 flex justify-end gap-3 border-t border-[#242724] pt-4">
          {running ? (
            <button
              type="button"
              onClick={() => abortRef.current?.abort()}
              className="rounded-xl border border-[#2a2c2a] px-3 py-1.5 text-xs text-neutral-200 cursor-pointer"
            >
              Cancel
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-[#2a2c2a] px-3 py-1.5 text-xs text-neutral-200 cursor-pointer"
            >
              Close
            </button>
          )}
          <button
            type="button"
            onClick={() => void start()}
            disabled={!file || running || uploadable.length === 0 || readOnly}
            title={
              readOnly
                ? 'Auditors have read-only access'
                : uploadable.length === 0
                  ? 'No application can accept uploads'
                  : undefined
            }
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#d2f84b] px-4 py-1.5 text-xs font-bold text-black hover:bg-[#e2fa6c] disabled:opacity-50 cursor-pointer"
          >
            {running && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {running ? 'Processing…' : 'Upload & Scan'}
          </button>
        </div>
      </div>
    </div>
  );
}
