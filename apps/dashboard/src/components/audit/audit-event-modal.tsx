'use client';

/**
 * Inspection of one hash-chained audit event: its real event hash and predecessor hash, raw
 * details, and an on-demand verification of the whole chain (GET /api/v1/audit/verify, which
 * recomputes every hash and checks the latest signed checkpoint). Nothing here can edit an event.
 */
import React, { useEffect, useState } from 'react';
import { X, Copy, Check, ShieldCheck, ShieldAlert, Loader2, Link2 } from 'lucide-react';
import { auditService } from '../../lib/api/audit-service';
import { errorMessage } from '../../lib/api/client';
import type { AuditLogEntry, AuditVerifyResult } from '../../lib/types/domain';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface AuditEventModalProps {
  log: AuditLogEntry | null;
  isOpen: boolean;
  onClose: () => void;
  canVerify?: boolean;
}

const SEV: Record<string, string> = {
  Info: 'bg-[#19331e] border-[#24c875]/30 text-[#24c875]',
  Warning: 'bg-[#2b271a] border-[#4a4224] text-[#e8b84c]',
  Critical: 'bg-[#331616] border-[#ef5555]/30 text-[#ef5555]',
};

export function AuditEventModal({ log, isOpen, onClose, canVerify = true }: AuditEventModalProps) {
  const [copied, setCopied] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verify, setVerify] = useState<AuditVerifyResult | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);

  useEffect(() => {
    setVerify(null);
    setVerifyErr(null);
  }, [log?.id]);
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === 'Escape' && isOpen && onClose();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [isOpen, onClose]);

  useDialogFocus(isOpen && !!log);
  if (!isOpen || !log) return null;

  const copy = (k: string, v: string) => {
    void navigator.clipboard?.writeText(v);
    setCopied(k);
    setTimeout(() => setCopied(null), 1500);
  };
  const runVerify = async () => {
    setVerifying(true);
    setVerifyErr(null);
    try {
      setVerify(await auditService.verifyAuditChain());
    } catch (err) {
      setVerifyErr(errorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="audit-event-title"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-[#242724] bg-[#141614] p-6 text-white shadow-2xl">
        <div className="flex items-start justify-between border-b border-[#242724] pb-4">
          <div>
            <div className="flex items-center gap-2">
              <h2 id="audit-event-title" className="text-base font-semibold">
                {log.event}
              </h2>
              <span
                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${SEV[log.severity] ?? SEV.Info}`}
              >
                {log.severity}
              </span>
            </div>
            <p className="font-mono text-xs text-neutral-400">
              seq #{log.seq} · {log.action} · {log.category}
            </p>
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

        <div className="mt-5 grid grid-cols-2 gap-3 text-xs">
          <Cell label="Time (UTC)" value={log.timestamp.replace('T', ' ').slice(0, 23)} />
          <Cell label="Actor" value={`${log.user} (${log.actorType})`} />
          <Cell label="Resource" value={log.resource} />
          <Cell label="Details" value={log.details} />
        </div>

        <div className="mt-4 space-y-3 rounded-xl border border-[#242724] bg-[#0e100e] p-3 text-xs">
          <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
            <Link2 className="h-3.5 w-3.5" /> Hash chain link
          </div>
          {(
            [
              [
                'event',
                'Event hash = SHA-256(prev ‖ actor ‖ action ‖ time ‖ refs ‖ details)',
                log.eventHash,
              ],
              ['prev', 'Previous event hash', log.prevHash],
            ] as const
          ).map(([k, label, value]) => (
            <div key={k}>
              <div className="flex items-center justify-between text-[11px] text-neutral-400">
                <span>{label}</span>
                <button
                  type="button"
                  onClick={() => copy(k, value)}
                  className="text-neutral-400 hover:text-white cursor-pointer"
                  aria-label={`Copy ${label}`}
                >
                  {copied === k ? (
                    <Check className="h-3.5 w-3.5 text-[#24c875]" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
              <p className="mt-0.5 break-all font-mono text-[11px] text-[#d2f84b]">{value}</p>
            </div>
          ))}
        </div>

        <details className="mt-4 rounded-xl border border-[#242724] bg-[#0e100e] p-3 text-xs">
          <summary className="cursor-pointer text-neutral-300">Raw details (as hashed)</summary>
          <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-neutral-300">
            {JSON.stringify(log.rawDetails, null, 2)}
          </pre>
        </details>

        {canVerify && (
          <div className="mt-4 rounded-xl border border-[#242724] bg-[#0e100e] p-3 text-xs">
            <div className="flex items-center justify-between gap-3">
              <span className="text-neutral-300">
                Recompute the entire chain and check the latest signed checkpoint.
              </span>
              <button
                type="button"
                onClick={() => void runVerify()}
                disabled={verifying}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[#d2f84b] px-3 py-1.5 font-semibold text-black disabled:opacity-60 cursor-pointer"
              >
                {verifying && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Verify chain
              </button>
            </div>
            {verifyErr && <p className="mt-2 text-red-300">{verifyErr}</p>}
            {verify && (
              <div
                className={`mt-2 flex items-start gap-2 ${verify.valid ? 'text-[#24c875]' : 'text-[#ef5555]'}`}
              >
                {verify.valid ? (
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                ) : (
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                )}
                <div className="space-y-0.5">
                  <div className="font-semibold">
                    {verify.valid ? 'Chain VALID' : 'Chain INVALID'}
                  </div>
                  {!verify.valid && (
                    <div className="text-red-300">
                      {verify.failureCategory ? `${verify.failureCategory}: ` : ''}
                      {verify.error ?? 'verification failed'}
                      {verify.failedSeq ? ` (seq ${verify.failedSeq})` : ''}
                    </div>
                  )}
                  <pre className="whitespace-pre-wrap break-all font-mono text-[10px] text-neutral-400">
                    {JSON.stringify(
                      Object.fromEntries(
                        Object.entries(verify).filter(([key]) => !['valid', 'error'].includes(key)),
                      ),
                      null,
                      1,
                    )}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function Cell({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-[#242724] bg-[#0e100e] p-3 min-w-0">
      <span className="text-[11px] text-neutral-400">{label}</span>
      <p className="mt-1 break-words text-xs font-medium text-white">{value}</p>
    </div>
  );
}
