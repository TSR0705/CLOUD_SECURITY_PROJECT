'use client';

/**
 * Human review dialog. Release = superseding ALLOW decision (then the promotion worker re-verifies
 * the exact version and promotes it); Block = superseding BLOCK. Both require a justification of
 * at least 10 characters and are recorded in the audit chain. The API refuses releases of ERROR
 * or critical BLOCK decisions; ineligible files are listed with the reason and skipped.
 */
import React, { useState } from 'react';
import { ShieldAlert, X, Loader2, AlertTriangle } from 'lucide-react';
import { quarantineService } from '../../lib/api/quarantine-service';
import { errorMessage } from '../../lib/api/client';
import { useAuth } from '../../lib/auth/context';
import type { QuarantineFile } from '../../lib/types/domain';
import { useEscapeClose } from '../../lib/hooks/use-escape-close';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface QuarantineReleaseModalProps {
  open: boolean;
  files: QuarantineFile[];
  action?: 'ALLOW' | 'BLOCK';
  onClose: () => void;
  onDone?: () => void;
}

export function QuarantineReleaseModal({
  open,
  files,
  action = 'ALLOW',
  onClose,
  onDone,
}: QuarantineReleaseModalProps) {
  const { hasRole } = useAuth();
  const [justification, setJustification] = useState('');
  const [certified, setCertified] = useState(false);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<
    { file: QuarantineFile; ok: boolean; message: string }[] | null
  >(null);

  useEscapeClose(open, onClose, busy);
  useDialogFocus(open && files.length > 0);
  if (!open || files.length === 0) return null;
  const isAuthorized = hasRole(['admin', 'analyst']);
  const eligible = files.filter(
    (f) => f.decisionId && (action === 'BLOCK' ? f.decision !== 'BLOCK' : f.eligibleForRelease),
  );
  const skipped = files.filter((f) => !eligible.includes(f));
  const verb = action === 'ALLOW' ? 'Release' : 'Block';

  const close = () => {
    setJustification('');
    setCertified(false);
    setResults(null);
    onClose();
  };

  const submit = async () => {
    setBusy(true);
    const out: { file: QuarantineFile; ok: boolean; message: string }[] = [];
    for (const f of eligible) {
      try {
        await quarantineService.review(f.decisionId!, action, justification.trim());
        out.push({
          file: f,
          ok: true,
          message: action === 'ALLOW' ? 'Approved — promotion queued' : 'Blocked',
        });
      } catch (err) {
        out.push({ file: f, ok: false, message: errorMessage(err) });
      }
    }
    setResults(out);
    setBusy(false);
    onDone?.();
  };

  if (!isAuthorized) {
    return (
      <div
        className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
        role="dialog"
        aria-modal="true"
      >
        <div className="w-full max-w-md space-y-4 rounded-2xl border border-[#ef5555]/40 bg-[#141614] p-6">
          <div className="flex items-center gap-3 text-[#ef5555]">
            <AlertTriangle className="h-5 w-5" />
            <h2 className="text-base font-bold text-white">Access Denied</h2>
          </div>
          <p className="text-xs text-neutral-300">
            Only administrators and analysts can review quarantined files.
          </p>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={close}
              className="rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-label={`${verb} quarantined files`}
    >
      <div className="w-full max-w-lg space-y-5 rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl">
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#d2f84b]/30 bg-[#d2f84b]/15 text-[#d2f84b]">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white">
                {verb} {files.length > 1 ? `${files.length} files` : 'Quarantined File'}
              </h2>
              <p className="text-xs text-neutral-400">
                Human review — creates a superseding, audited decision
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={close}
            aria-label="Close dialog"
            className="text-neutral-500 hover:text-white cursor-pointer"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <ul className="max-h-48 space-y-1.5 overflow-y-auto text-xs">
          {files.map((f) => {
            const r = results?.find((x) => x.file.id === f.id);
            const isSkipped = skipped.includes(f);
            return (
              <li key={f.id} className="rounded-xl border border-[#242724] bg-[#0b0c0b] px-3 py-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-semibold text-white">{f.fileName}</span>
                  <span className="font-mono text-[#d2f84b]">{f.fileId}</span>
                </div>
                <div
                  className={`mt-0.5 text-[11px] ${r ? (r.ok ? 'text-[#24c875]' : 'text-[#ef5555]') : isSkipped ? 'text-[#e8b84c]' : 'text-neutral-400'}`}
                >
                  {r
                    ? r.message
                    : isSkipped
                      ? `Skipped: ${action === 'ALLOW' ? f.releaseReason : 'already blocked or no decision'}`
                      : `${f.decision ?? 'no decision'} · ${f.threatFinding}`}
                </div>
              </li>
            );
          })}
        </ul>

        {!results && (
          <>
            <div>
              <label
                htmlFor="review-justification"
                className="mb-1.5 block text-xs font-semibold text-neutral-300"
              >
                Justification (min. 10 characters, recorded in the audit log)
              </label>
              <textarea
                id="review-justification"
                rows={3}
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="e.g. Verified false positive: internal test marker in a document template"
                className="w-full resize-none rounded-xl border border-[#242724] bg-[#0b0c0b] p-3 text-xs text-white placeholder-neutral-500 outline-none focus:border-[#d2f84b]"
              />
            </div>
            <label className="flex items-start gap-2 text-xs text-neutral-300">
              <input
                type="checkbox"
                checked={certified}
                onChange={(e) => setCertified(e.target.checked)}
                className="mt-0.5 accent-[#d2f84b]"
              />
              <span>I reviewed the findings and take responsibility for this decision.</span>
            </label>
          </>
        )}

        <div className="flex justify-end gap-3 border-t border-[#1e211e] pt-3">
          <button
            type="button"
            onClick={close}
            className="rounded-xl border border-[#242724] px-4 py-2 text-xs text-white cursor-pointer"
          >
            {results ? 'Close' : 'Cancel'}
          </button>
          {!results && (
            <button
              type="button"
              onClick={() => void submit()}
              disabled={
                busy || !certified || justification.trim().length < 10 || eligible.length === 0
              }
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black disabled:opacity-50 cursor-pointer"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {verb} {eligible.length} file{eligible.length === 1 ? '' : 's'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
