'use client';

/**
 * One policy version: rules summary, the exact stored document (canonical JSON, SHA-256 pinned),
 * and what changed against the previous version. Admins can re-issue an old version as a new
 * immutable version ("Restore").
 */
import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { X, Copy, Check, Loader2, History } from 'lucide-react';
import { policiesService } from '../../lib/api/policies-service';
import { errorMessage } from '../../lib/api/client';
import { cn } from '../../lib/utils';
import { useEscapeClose } from '../../lib/hooks/use-escape-close';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

const fmt = (v: unknown) =>
  v === null || v === undefined ? '—' : typeof v === 'object' ? JSON.stringify(v) : String(v);

export function PolicyVersionModal({
  policyId,
  onClose,
  canRestore,
  onRestore,
}: {
  policyId: string | null;
  onClose: () => void;
  canRestore: boolean;
  onRestore: (policyId: string, version: number) => Promise<void>;
}) {
  const [tab, setTab] = useState<'changes' | 'document'>('changes');
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ['policies', 'version', policyId],
    queryFn: () => policiesService.getVersion(policyId!),
    enabled: !!policyId,
  });
  useEscapeClose(!!policyId, onClose, busy);
  useDialogFocus(!!policyId);
  if (!policyId) return null;
  const d = q.data;

  const restore = async () => {
    if (!d) return;
    setBusy(true);
    setError(null);
    try {
      await onRestore(d.id, d.version);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Policy version"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 flex max-h-[90vh] w-full max-w-3xl flex-col rounded-2xl border border-[#242724] bg-[#141614] shadow-2xl">
        <div className="flex items-start justify-between border-b border-[#242724] p-5">
          <div>
            <h2 className="text-base font-bold text-white">
              {d ? `${d.summary.name} · v${d.version}` : 'Policy version'}
              {d?.isActive && (
                <span className="ml-2 rounded-full bg-[#d2f84b] px-2 py-0.5 text-[10px] font-bold text-black align-middle">
                  ACTIVE
                </span>
              )}
            </h2>
            {d && (
              <p className="mt-1 font-mono text-[11px] text-neutral-400 break-all">
                SHA-256 {d.sha256} ·{' '}
                {new Date(d.createdAt).toISOString().replace('T', ' ').slice(0, 19)} UTC ·{' '}
                {d.createdBy ?? 'unknown'}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1 text-neutral-400 hover:bg-[#1f221f] hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 text-xs">
          {q.isLoading ? (
            <div className="flex items-center gap-2 text-neutral-400">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading version…
            </div>
          ) : q.isError ? (
            <p className="text-[#ef5555]">{errorMessage(q.error)}</p>
          ) : d ? (
            <>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {[
                  ['Max file size', d.summary.maxFileSizeLabel],
                  ['On suspicious', d.summary.onSuspicious],
                  ['Archives', d.summary.archiveAllowed ? 'Allowed' : 'Rejected'],
                  [
                    'Quarantine retention',
                    d.summary.quarantineDays ? `${d.summary.quarantineDays} days` : '—',
                  ],
                  ['Uploads pinned', String(d.uploadSessions)],
                  ['Files under version', String(d.files)],
                  ['Required checks', String(d.summary.requiredChecks.length)],
                  ['Allowed extensions', String(d.summary.allowedExtensions.length)],
                ].map(([k, v]) => (
                  <div key={k} className="rounded-xl border border-[#242724] bg-[#191b19] p-2.5">
                    <div className="text-[10px] text-neutral-500">{k}</div>
                    <div className="font-semibold text-white">{v}</div>
                  </div>
                ))}
              </div>

              <div className="mt-4 flex gap-2">
                {(['changes', 'document'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setTab(t)}
                    className={cn(
                      'rounded-lg px-3 py-1.5 text-xs font-semibold',
                      tab === t
                        ? 'bg-[#d2f84b] text-black'
                        : 'border border-[#242724] text-neutral-300 hover:text-white',
                    )}
                  >
                    {t === 'changes'
                      ? `Changes vs ${d.previousVersion ? `v${d.previousVersion}` : 'previous'}`
                      : 'Stored document'}
                  </button>
                ))}
              </div>

              {tab === 'changes' ? (
                d.previousVersion === null ? (
                  <p className="mt-3 text-neutral-400">
                    This is the first version for the application.
                  </p>
                ) : d.changes.length === 0 ? (
                  <p className="mt-3 text-neutral-400">
                    Identical to v{d.previousVersion} (same canonical document).
                  </p>
                ) : (
                  <div className="mt-3 overflow-x-auto">
                    <table className="w-full text-left">
                      <thead>
                        <tr className="border-b border-[#242724] text-neutral-400">
                          <th className="py-2 pr-2 font-medium">Field</th>
                          <th className="py-2 pr-2 font-medium">v{d.previousVersion}</th>
                          <th className="py-2 font-medium">v{d.version}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1e201e]">
                        {d.changes.map((c) => (
                          <tr key={c.path} className="align-top">
                            <td className="py-2 pr-2 font-mono text-neutral-200">{c.path}</td>
                            <td className="py-2 pr-2 font-mono text-[#ef5555]/90 break-all">
                              {fmt(c.before)}
                            </td>
                            <td className="py-2 font-mono text-[#24c875] break-all">
                              {fmt(c.after)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : (
                <div className="relative mt-3">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(JSON.stringify(d.document, null, 2));
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }}
                    className="absolute right-2 top-2 flex items-center gap-1 rounded-md bg-[#191b19] px-2 py-1 text-[10px] text-neutral-300 hover:text-white"
                  >
                    {copied ? (
                      <Check className="h-3 w-3 text-[#24c875]" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                  <pre className="max-h-80 overflow-auto rounded-xl border border-[#222522] bg-[#0e100e] p-3 font-mono text-[11px] text-neutral-300">
                    {JSON.stringify(d.document, null, 2)}
                  </pre>
                </div>
              )}
              {error && <p className="mt-3 text-[#ef5555]">{error}</p>}
            </>
          ) : null}
        </div>

        <div className="flex items-center justify-between gap-2 border-t border-[#242724] p-4">
          <p className="text-[11px] text-neutral-500">
            Versions are immutable; restoring issues a new version with this document.
          </p>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-[#2e322e] px-3 py-1.5 text-xs text-neutral-300 hover:text-white"
            >
              Close
            </button>
            {d && !d.isActive && (
              <button
                type="button"
                onClick={() => void restore()}
                disabled={!canRestore || busy}
                title={
                  canRestore
                    ? `Issue a new version with the v${d.version} document`
                    : 'Only administrators can change policies'
                }
                className="flex items-center gap-1.5 rounded-lg bg-[#d2f84b] px-3 py-1.5 text-xs font-bold text-black hover:bg-[#e2fa6c] disabled:opacity-50"
              >
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <History className="h-3.5 w-3.5" />
                )}
                Restore v{d.version}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
