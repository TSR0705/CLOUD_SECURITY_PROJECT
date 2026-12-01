'use client';

/**
 * Forensic view of one file, read from GET /api/v1/dashboard/files/:id/inspection:
 * artifact identity, scan jobs, every finding (with its binding to the exact version),
 * the decision chain (including superseded decisions) and the trusted object, if any.
 * Optional actions (release / block / re-scan / download) are passed in by the screen.
 */
import React, { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { X, ShieldCheck, ShieldAlert, Copy, Check, Loader2 } from 'lucide-react';
import { threatsService } from '../../lib/api/threats-service';
import { errorMessage } from '../../lib/api/client';
import type { FileInspection } from '../../lib/types/domain';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface InspectionAction {
  label: string;
  onClick: (data: FileInspection) => void | Promise<void>;
  variant?: 'primary' | 'danger' | 'default';
  disabled?: (data: FileInspection) => string | null; // reason when disabled
}

export function FileInspectionModal({
  fileId,
  onClose,
  actions = [],
  title = 'File Analysis',
}: {
  fileId: string | null;
  onClose: () => void;
  actions?: InspectionAction[];
  title?: string;
}) {
  const q = useQuery({
    queryKey: ['inspection', fileId],
    queryFn: () => threatsService.inspect(fileId!),
    enabled: !!fileId,
    refetchInterval: (query) => {
      const d = query.state.data;
      return d && d.scanJobs[0] && ['QUEUED', 'RUNNING'].includes(d.scanJobs[0].status)
        ? 2000
        : false;
    },
  });
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onClose]);

  useDialogFocus(!!fileId);
  if (!fileId) return null;
  const d = q.data;
  const eff = d?.effectiveDecision;
  const good = eff?.decision === 'ALLOW';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl border border-[#242724] bg-[#141614] p-6 text-white shadow-2xl">
        <div className="flex items-start justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${good ? 'bg-[#19331e] border-[#24c875]/30 text-[#24c875]' : 'bg-[#331616] border-[#ef5555]/30 text-[#ef5555]'}`}
            >
              {good ? <ShieldCheck className="h-5 w-5" /> : <ShieldAlert className="h-5 w-5" />}
            </div>
            <div className="min-w-0">
              <h2 className="text-base font-semibold truncate">{d?.fileName ?? title}</h2>
              <p className="text-xs font-mono text-neutral-400">
                {d ? `${d.fileId} · ${d.status} · ${d.application.name}` : fileId}
              </p>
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

        {q.isLoading && (
          <p className="mt-6 flex items-center gap-2 text-xs text-neutral-400">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading analysis…
          </p>
        )}
        {q.isError && <p className="mt-6 text-xs text-red-300">{errorMessage(q.error)}</p>}

        {d && (
          <div className="mt-5 space-y-5 text-xs">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <Cell
                label="Decision"
                value={eff ? `${eff.decision} (${eff.riskLevel}, ${eff.riskScore}/100)` : 'Pending'}
              />
              <Cell label="Finding" value={d.overallFinding} />
              <Cell label="Size" value={`${d.sizeBytes.toLocaleString()} bytes`} />
              <Cell
                label="Policy version"
                value={d.policyVersion !== null ? `v${d.policyVersion}` : '—'}
              />
            </div>

            <Section title="Artifact identity (bound by every finding and decision)">
              <div className="space-y-1 font-mono text-[11px] text-neutral-300 break-all">
                <div>bucket: {d.identity.bucket}</div>
                <div>key: {d.identity.objectKey}</div>
                <div>version: {d.identity.storageVersionId}</div>
                <div className="flex items-center gap-2">
                  <span>sha256: {d.identity.sha256}</span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard?.writeText(d.identity.sha256);
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    }}
                    className="text-neutral-400 hover:text-white cursor-pointer"
                    aria-label="Copy SHA-256"
                  >
                    {copied ? (
                      <Check className="h-3.5 w-3.5 text-[#24c875]" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </button>
                </div>
              </div>
            </Section>

            <Section title={`Findings (${d.findings.length})`}>
              {d.findings.length === 0 ? (
                <p className="text-neutral-500">No findings yet.</p>
              ) : (
                <div className="overflow-x-auto" tabIndex={0}>
                  <table className="w-full text-left text-[11px]">
                    <thead>
                      <tr className="text-neutral-400 border-b border-[#242724]">
                        <th className="py-1.5 pr-2">Check</th>
                        <th className="pr-2">Engine</th>
                        <th className="pr-2">Outcome</th>
                        <th className="pr-2">Reason</th>
                        <th className="pr-2">Severity</th>
                        <th>Bound</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1e221e]">
                      {d.findings.map((f) => (
                        <tr key={f.checkId}>
                          <td className="py-1.5 pr-2 font-mono">{f.checkId}</td>
                          <td className="pr-2 text-neutral-300">
                            {f.engine}
                            {f.engineVersion ? ` ${f.engineVersion}` : ''}
                          </td>
                          <td
                            className={`pr-2 font-semibold ${f.outcome === 'PASS' ? 'text-[#24c875]' : f.outcome === 'FAIL' ? 'text-[#ef5555]' : 'text-[#e8b84c]'}`}
                          >
                            {f.outcome}
                          </td>
                          <td className="pr-2 font-mono text-neutral-300">{f.reasonCode ?? '—'}</td>
                          <td className="pr-2 text-neutral-300">{f.severity}</td>
                          <td
                            className={
                              f.boundToCurrentVersion ? 'text-[#24c875]' : 'text-[#ef5555]'
                            }
                          >
                            {f.boundToCurrentVersion ? 'yes' : 'NO'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>

            <Section title="Decision chain">
              {d.decisions.length === 0 ? (
                <p className="text-neutral-500">
                  No decision yet{d.scanJobs[0] ? ` (scan ${d.scanJobs[0].status})` : ''}.
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {d.decisions.map((x) => (
                    <li
                      key={x.id}
                      className={`rounded-lg border px-2.5 py-1.5 ${x.superseded ? 'border-[#242724] text-neutral-500' : 'border-[#d2f84b]/30 text-neutral-200'}`}
                    >
                      <span className="font-semibold">{x.decision}</span> · rule {x.rule ?? '—'} ·{' '}
                      {x.primaryReason} · risk {x.riskScore} · {x.decidedBy} ·{' '}
                      <span className="font-mono">
                        {new Date(x.decidedAt).toISOString().replace('T', ' ').slice(0, 19)} UTC
                      </span>
                      {x.superseded && ' · superseded'}
                    </li>
                  ))}
                </ul>
              )}
            </Section>

            <Section title="Scan jobs">
              <ul className="space-y-1 font-mono text-[11px] text-neutral-300">
                {d.scanJobs.map((j) => (
                  <li key={j.id}>
                    {j.status} · attempts {j.attempts} ·{' '}
                    {j.finishedAt
                      ? `finished ${j.finishedAt.replace('T', ' ').slice(0, 19)}`
                      : 'not finished'}
                    {j.lastError ? ` · ${j.lastError}` : ''}
                  </li>
                ))}
              </ul>
            </Section>

            {d.trustedObject && (
              <Section title="Trusted object">
                <p className="font-mono text-[11px] text-neutral-300 break-all">
                  {d.trustedObject.bucket} · version {d.trustedObject.storageVersionId} ·{' '}
                  {d.trustedObject.encryption} · promoted{' '}
                  {d.trustedObject.promotedAt.replace('T', ' ').slice(0, 19)} UTC
                </p>
              </Section>
            )}

            {actions.length > 0 && (
              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-[#242724] pt-4">
                {actions.map((a) => {
                  const reason = a.disabled?.(d) ?? null;
                  const cls =
                    a.variant === 'primary'
                      ? 'bg-[#d2f84b] text-black hover:bg-[#e2fa6c]'
                      : a.variant === 'danger'
                        ? 'border border-red-900/60 text-[#ef5555] hover:bg-[#201515]'
                        : 'border border-[#2a2c2a] text-neutral-200 hover:bg-[#1b1e1b]';
                  return (
                    <button
                      key={a.label}
                      type="button"
                      title={reason ?? undefined}
                      disabled={!!reason || busy !== null}
                      onClick={async () => {
                        setBusy(a.label);
                        try {
                          await a.onClick(d);
                          await q.refetch();
                        } finally {
                          setBusy(null);
                        }
                      }}
                      className={`rounded-xl px-3 py-1.5 text-xs font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${cls}`}
                    >
                      {busy === a.label ? 'Working…' : a.label}
                    </button>
                  );
                })}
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
      <p className="mt-1 text-xs font-semibold text-white break-words">{value}</p>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-[#242724] bg-[#0e100e] p-3">
      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
        {title}
      </div>
      {children}
    </div>
  );
}

/** "Download trusted copy" — enabled only when a clean (promoted) object exists for the file. */
export function downloadTrustedAction(
  download: (fileId: string, fileName: string) => Promise<void>,
  onError: (message: string) => void,
): InspectionAction {
  return {
    label: 'Download trusted copy',
    variant: 'primary',
    disabled: (d) =>
      d.trustedObject ? null : 'Only files promoted to trusted storage can be downloaded',
    onClick: async (d) => {
      try {
        await download(d.id, d.fileName);
      } catch (err) {
        onError(errorMessage(err));
      }
    },
  };
}
