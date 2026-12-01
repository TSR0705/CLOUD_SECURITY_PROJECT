'use client';

/**
 * "Run Scan": scan a new file (full gateway upload → quarantine → scan → decision) or re-queue a
 * scan for a file that has no decision yet or whose last scan failed. Files that were already
 * decided BLOCK/QUARANTINE cannot be re-scanned — only human review can change those outcomes.
 */
import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Radar, X, Loader2, UploadCloud, RotateCw } from 'lucide-react';
import { toast } from 'sonner';
import { threatsService } from '../../lib/api/threats-service';
import { errorMessage } from '../../lib/api/client';
import { GatewayUploadModal } from '../upload/gateway-upload-modal';
import { useEscapeClose } from '../../lib/hooks/use-escape-close';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface RunScanModalProps {
  open: boolean;
  onClose: () => void;
  canOperate: boolean;
}

export function RunScanModal({ open, onClose, canOperate }: RunScanModalProps) {
  const qc = useQueryClient();
  const [uploadOpen, setUploadOpen] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ['rescannable'],
    queryFn: () => threatsService.getRescannable(),
    enabled: open && canOperate,
  });

  if (uploadOpen) {
    return (
      <GatewayUploadModal
        open
        title="Scan a New File"
        subtitle="The file is uploaded into quarantine and scanned by ClamAV, YARA-X and the format checks."
        onClose={() => {
          setUploadOpen(false);
          onClose();
        }}
      />
    );
  }
  useEscapeClose(open && !uploadOpen, onClose, busyId !== null);
  useDialogFocus(open && !uploadOpen);
  if (!open) return null;

  const rescan = async (id: string) => {
    setBusyId(id);
    try {
      const r = await threatsService.rescan(id);
      toast.success(`Scan job queued (${r.scanJobId.slice(0, 8)})`);
      await qc.invalidateQueries();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Run scan"
    >
      <div className="w-full max-w-lg rounded-2xl border border-[#242724] bg-[#141614] p-6 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#d2f84b]/15 text-[#d2f84b] border border-[#d2f84b]/30">
              <Radar className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white">Run Scan</h2>
              <p className="text-xs text-neutral-400">
                ClamAV · YARA-X · archive and format checks (all engines always run)
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="text-neutral-500 hover:text-white cursor-pointer"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {!canOperate ? (
          <p className="text-xs text-neutral-400">Scanning requires the admin or analyst role.</p>
        ) : (
          <>
            <button
              type="button"
              onClick={() => setUploadOpen(true)}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2.5 text-xs font-bold text-black hover:bg-[#e2fa6c] cursor-pointer"
            >
              <UploadCloud className="h-4 w-4" /> Upload a new file to scan
            </button>

            <div>
              <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
                Re-scan a file without a decision or with a failed scan
              </div>
              {list.isLoading && <p className="text-xs text-neutral-400">Loading…</p>}
              {list.isError && <p className="text-xs text-red-300">{errorMessage(list.error)}</p>}
              {list.data && list.data.files.length === 0 && (
                <p className="rounded-xl border border-[#242724] bg-[#0e100e] px-3 py-2 text-xs text-neutral-500">
                  No eligible files. Decided files (ALLOW/BLOCK/QUARANTINE) are not re-scanned.
                </p>
              )}
              <ul className="max-h-64 space-y-1.5 overflow-y-auto">
                {list.data?.files.map((f) => (
                  <li
                    key={f.id}
                    className="flex items-center justify-between gap-3 rounded-xl border border-[#242724] bg-[#0e100e] px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-white">{f.fileName}</div>
                      <div className="font-mono text-[11px] text-neutral-500">
                        {f.fileId} · {f.status} · last scan {f.lastScan ?? 'none'} · {f.uploaded}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void rescan(f.id)}
                      disabled={busyId !== null}
                      className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[#2a2c2a] px-2.5 py-1 text-neutral-200 hover:text-white disabled:opacity-50 cursor-pointer"
                    >
                      {busyId === f.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <RotateCw className="h-3.5 w-3.5" />
                      )}
                      Re-scan
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
