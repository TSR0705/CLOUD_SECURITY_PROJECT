'use client';

import React, { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { toast } from 'sonner';
import {
  AlertTriangle,
  Database,
  FolderKanban,
  KeyRound,
  Loader2,
  ShieldCheck,
  ShieldOff,
  UploadCloud,
  X,
} from 'lucide-react';
import { TwoToneHeader } from '../../../../../components/ui/two-tone-header';
import { KpiCard } from '../../../../../components/dashboard/kpi-card';
import { Button } from '../../../../../components/ui/button';
import { LoadingBlock, ErrorBlock } from '../../../../../components/ui/state-panels';
import { apiClient, errorMessage } from '../../../../../lib/api/client';
import { usePointInTime } from '../../../../../lib/range/range-context';
import {
  AdminNav,
  AdminOnly,
  Initials,
  StatusPill,
  TotalChip,
  bytes,
  panel,
  tbl,
  useAdmin,
  when,
} from '../../admin-ui';
import { useDialogFocus } from '../../../../../lib/hooks/use-dialog-focus';

interface Detail {
  id: string;
  name: string;
  slug: string;
  status: string;
  plan: string;
  createdAt: string;
  suspendedAt: string | null;
  suspendedReason: string | null;
  limits: { projects: number; activeApiKeys: number; monthlyUploads: number; maxFileBytes: number };
  /** Present from the API version that added usage to this endpoint. */
  usage?: {
    projects: number;
    activeApiKeys: number;
    uploadsThisMonth: number;
    bytesThisMonth: number;
    filesByStatus: Record<string, number>;
  };
  members: Array<{
    userId: string;
    email: string;
    displayName: string | null;
    role: string;
    lastLoginAt: string | null;
    active: boolean;
  }>;
  projects: Array<{
    id: string;
    name: string;
    createdAt: string;
    activeKeys: number;
    files: number;
    policyVersion: number | null;
  }>;
  recentProblemFiles: Array<{ id: string; status: string; reason: string | null; at: string }>;
}

/** Confirmation dialog in the style of the Delete User dialog, with the required reason. */
function StatusDialog({
  open,
  suspend,
  orgName,
  onClose,
  onConfirm,
}: {
  open: boolean;
  suspend: boolean;
  orgName: string;
  onClose: () => void;
  onConfirm: (reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && open) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  useDialogFocus(open);
  if (!open) return null;
  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm(reason);
      setReason('');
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
      aria-labelledby="org-status-title"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-md rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white animate-in fade-in zoom-in-95 duration-150">
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-xl ${suspend ? 'bg-[#331616] border border-[#ef5555]/30 text-[#ef5555]' : 'bg-[#242b1a] border border-[#3e4a24] text-[#d2f84b]'}`}
            >
              {suspend ? (
                <AlertTriangle className="h-4 w-4" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
            </div>
            <div>
              <h2 id="org-status-title" className="text-base font-semibold text-white">
                {suspend ? 'Suspend Organization' : 'Reactivate Organization'}
              </h2>
              <p className="text-xs text-neutral-400">Recorded in the audit log</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white transition-colors p-1 rounded-lg"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="mt-4 text-xs text-neutral-300 space-y-3">
          <p>
            {suspend ? 'Suspend' : 'Reactivate'} <strong className="text-white">{orgName}</strong>?
          </p>
          <p className="text-neutral-400">
            {suspend
              ? 'All of its API keys and console changes stop working immediately. Stored files are kept.'
              : 'Its API keys and console access work again immediately.'}
          </p>
          <label className="block space-y-1.5">
            <span className="text-neutral-400">Reason{suspend ? ' (required)' : ''}</span>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-2 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors"
            />
          </label>
          {error && (
            <p
              role="alert"
              className="rounded-lg border border-red-900/60 bg-[#1a1111] px-2.5 py-1.5 text-red-300"
            >
              {error}
            </p>
          )}
        </div>
        <div className="mt-6 flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            disabled={busy}
            className="rounded-xl"
          >
            Cancel
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() => void confirm()}
            disabled={busy || (suspend && reason.trim().length < 3)}
            className={
              suspend
                ? 'rounded-xl font-semibold bg-[#ef5555] hover:bg-[#ff6b6b] text-white'
                : 'rounded-xl font-semibold bg-[#d2f84b] hover:bg-[#e2fa6c] text-black'
            }
          >
            {busy ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
                Saving...
              </>
            ) : suspend ? (
              'Suspend'
            ) : (
              'Reactivate'
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

function Content() {
  usePointInTime();
  const params = useParams<{ id: string }>();
  const q = useAdmin<Detail>(`/api/v1/admin/organizations/${params.id}`);
  const [dialog, setDialog] = useState(false);
  const data = q.data;
  const suspend = data?.status === 'active';

  const changeStatus = async (reason: string) => {
    await apiClient.post(`/api/v1/admin/organizations/${params.id}/status`, {
      status: suspend ? 'suspended' : 'active',
      reason,
      confirm: true,
    });
    toast.success(`Organization ${suspend ? 'suspended' : 'reactivated'}`);
    q.reload();
  };

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Organization"
        accentTitle={data?.name ?? ''}
        subtitle={
          data
            ? `${data.slug} · plan ${data.plan} · registered ${when(data.createdAt)} · opening this page is recorded in the audit log`
            : 'Loading…'
        }
        actions={
          data && (
            <Button
              type="button"
              onClick={() => setDialog(true)}
              className={
                suspend
                  ? 'rounded-xl border border-red-900/60 bg-transparent px-4 py-2 text-xs font-semibold text-[#ef5555] hover:bg-[#201515] flex items-center gap-2 cursor-pointer'
                  : 'bg-[#d2f84b] text-black hover:bg-[#e2fa6c] font-semibold rounded-xl px-4 py-2 flex items-center gap-2 cursor-pointer'
              }
            >
              {suspend ? <ShieldOff className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
              <span>{suspend ? 'Suspend' : 'Reactivate'}</span>
            </Button>
          )
        }
      />
      <AdminNav />

      {q.loading ? (
        <LoadingBlock height={420} />
      ) : q.error && !data ? (
        <ErrorBlock error={q.error} onRetry={q.reload} />
      ) : data ? (
        <>
          {data.suspendedReason && (
            <div className="rounded-2xl border border-red-900/50 bg-[#1a1111] px-5 py-3 text-xs text-red-300">
              Suspended {when(data.suspendedAt)}: {data.suspendedReason}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <KpiCard
              title="Projects"
              value={(data.usage?.projects ?? data.projects.length).toLocaleString()}
              change={`of ${data.limits.projects}`}
              changeHint="Project limit for this organization"
              icon={FolderKanban}
            />
            <KpiCard
              title="Active API Keys"
              value={
                data.usage
                  ? data.usage.activeApiKeys.toLocaleString()
                  : data.projects.reduce((a, p) => a + p.activeKeys, 0).toLocaleString()
              }
              change={`of ${data.limits.activeApiKeys}`}
              changeHint="Active API key limit for this organization"
              icon={KeyRound}
            />
            <KpiCard
              title="Uploads This Month"
              value={data.usage ? data.usage.uploadsThisMonth.toLocaleString() : '—'}
              change={`of ${data.limits.monthlyUploads.toLocaleString()}`}
              changeHint="Monthly upload limit; new upload sessions get HTTP 429 when it is reached"
              icon={UploadCloud}
            />
            <KpiCard
              title="Data This Month"
              value={data.usage ? bytes(data.usage.bytesThisMonth) : '—'}
              change={`max ${bytes(data.limits.maxFileBytes)}`}
              changeHint="Maximum size of one file"
              icon={Database}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className={panel}>
              <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
                <h2 className="text-base font-semibold text-white">Members</h2>
                <TotalChip n={data.members.length} />
              </div>
              <div className="overflow-x-auto" tabIndex={0}>
                <table className={tbl.table}>
                  <thead>
                    <tr className={tbl.headRow}>
                      <th className={tbl.th}>Email</th>
                      <th className={tbl.th}>Role</th>
                      <th className={tbl.th}>Last Login</th>
                    </tr>
                  </thead>
                  <tbody className={tbl.body}>
                    {data.members.map((m) => (
                      <tr key={m.userId} className={tbl.row}>
                        <td className={tbl.td}>
                          <div className="flex items-center gap-2.5">
                            <Initials text={m.displayName ?? m.email} />
                            <span className="text-neutral-300">{m.email}</span>
                          </div>
                        </td>
                        <td className={tbl.td}>
                          <StatusPill status={m.role} />
                        </td>
                        <td className={`${tbl.td} font-mono text-neutral-400`}>
                          {m.lastLoginAt ? when(m.lastLoginAt) : 'Never'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className={panel}>
              <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
                <h2 className="text-base font-semibold text-white">Projects</h2>
                <TotalChip n={data.projects.length} />
              </div>
              <div className="overflow-x-auto" tabIndex={0}>
                <table className={tbl.table}>
                  <thead>
                    <tr className={tbl.headRow}>
                      <th className={tbl.th}>Project</th>
                      <th className={`${tbl.th} text-right`}>Keys</th>
                      <th className={`${tbl.th} text-right`}>Files</th>
                      <th className={`${tbl.th} text-right`}>Policy</th>
                    </tr>
                  </thead>
                  <tbody className={tbl.body}>
                    {data.projects.length === 0 ? (
                      <tr>
                        <td colSpan={4} className={tbl.empty}>
                          No projects yet.
                        </td>
                      </tr>
                    ) : (
                      data.projects.map((p) => (
                        <tr key={p.id} className={tbl.row}>
                          <td className={`${tbl.td} font-medium text-white`}>{p.name}</td>
                          <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                            {p.activeKeys}
                          </td>
                          <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                            {p.files.toLocaleString()}
                          </td>
                          <td className={`${tbl.td} text-right font-mono text-neutral-400`}>
                            {p.policyVersion === null ? '—' : `v${p.policyVersion}`}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className={panel}>
            <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
              <h2 className="text-base font-semibold text-white">
                Blocked, Error and Review Files
              </h2>
              <TotalChip n={data.recentProblemFiles.length} />
            </div>
            <div className="overflow-x-auto" tabIndex={0}>
              <table className={tbl.table}>
                <thead>
                  <tr className={tbl.headRow}>
                    <th className={tbl.th}>Status</th>
                    <th className={tbl.th}>Reason</th>
                    <th className={tbl.th}>Uploaded</th>
                  </tr>
                </thead>
                <tbody className={tbl.body}>
                  {data.recentProblemFiles.length === 0 ? (
                    <tr>
                      <td colSpan={3} className={tbl.empty}>
                        No blocked, error or review files.
                      </td>
                    </tr>
                  ) : (
                    data.recentProblemFiles.map((f) => (
                      <tr key={f.id} className={tbl.row}>
                        <td className={tbl.td}>
                          <StatusPill status={f.status} />
                        </td>
                        <td className={`${tbl.td} font-mono text-neutral-300`}>
                          {f.reason ?? '—'}
                        </td>
                        <td className={`${tbl.td} font-mono text-neutral-400`}>{when(f.at)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <p className="mt-3 text-xs text-neutral-500">
              Metadata only; file contents are never shown in the owner console.
            </p>
          </div>

          <StatusDialog
            open={dialog}
            suspend={suspend}
            orgName={data.name}
            onClose={() => setDialog(false)}
            onConfirm={changeStatus}
          />
        </>
      ) : null}
    </div>
  );
}

export default function Page() {
  return (
    <AdminOnly>
      <Content />
    </AdminOnly>
  );
}
