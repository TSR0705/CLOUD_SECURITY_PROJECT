'use client';

import React, { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';
import { FileCheck2, Layers, History, Clock, Pencil, RotateCw, ShieldCheck } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { PolicyVersionModal, PolicyEditorModal } from '../../../components/policies';
import { policiesService } from '../../../lib/api/policies-service';
import { useAuth } from '../../../lib/auth/context';
import { usePointInTime } from '../../../lib/range/range-context';
import { cn } from '../../../lib/utils';

const utc = (iso: string | null) =>
  iso ? `${new Date(iso).toISOString().replace('T', ' ').slice(0, 16)} UTC` : '—';

export default function PoliciesPage() {
  usePointInTime();
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const qc = useQueryClient();
  const [appId, setAppId] = useState('');
  const [viewId, setViewId] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);

  const overview = useQuery({
    queryKey: ['policies', 'overview'],
    queryFn: () => policiesService.getOverview(),
  });
  useEffect(() => {
    const apps = overview.data?.applications ?? [];
    if (!appId && apps.length) setAppId((apps.find((a) => a.activePolicy) ?? apps[0])!.id);
  }, [overview.data, appId]);
  const versions = useQuery({
    queryKey: ['policies', 'versions', appId],
    queryFn: () => policiesService.getVersions(appId),
    enabled: !!appId,
  });
  const app = overview.data?.applications.find((a) => a.id === appId) ?? null;
  const active = app?.activePolicy ?? null;
  const activeDoc = useQuery({
    queryKey: ['policies', 'version', active?.id],
    queryFn: () => policiesService.getVersion(active!.id),
    enabled: editing && !!active,
  });

  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ['policies'] });
    await qc.invalidateQueries({ queryKey: ['settings'] });
  };

  const m = overview.data?.metrics;
  const cards = [
    {
      label: 'Applications',
      value: m ? `${m.withActivePolicy}/${m.applications}` : '—',
      hint: 'Applications with an active policy / all applications',
      icon: Layers,
    },
    {
      label: 'Policy Versions',
      value: m?.totalVersions ?? '—',
      hint: 'Immutable versions stored across all applications',
      icon: History,
    },
    {
      label: 'Changes (30 days)',
      value: m?.changesLast30Days ?? '—',
      hint: 'Versions created in the last 30 days',
      icon: FileCheck2,
    },
    {
      label: 'Last Change',
      value: m?.lastChange ? new Date(m.lastChange).toISOString().slice(0, 10) : '—',
      hint: utc(m?.lastChange ?? null),
      icon: Clock,
    },
  ];

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Security"
        accentTitle="Policies"
        subtitle="Versioned, hash-pinned upload policies — every upload session is bound to the exact version it was issued under"
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void refresh()}
              className="flex items-center gap-2 rounded-xl border border-[#242724] bg-[#191b19] px-3 py-2 text-xs font-semibold text-neutral-200 hover:text-white"
            >
              <RotateCw
                className={cn(
                  'h-4 w-4',
                  (overview.isFetching || versions.isFetching) && 'animate-spin',
                )}
              />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setEditing(true)}
              disabled={!isAdmin || !active}
              title={
                !isAdmin
                  ? 'Only administrators can change policies'
                  : !active
                    ? 'This application has no active policy'
                    : 'Edit the active policy as JSON'
              }
              className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c] disabled:opacity-50"
            >
              <Pencil className="h-4 w-4" />
              Edit Policy
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((c) => (
          <div key={c.label} className="rounded-2xl bg-[#d2f84b] p-5 text-black" title={c.hint}>
            <div className="flex items-center gap-2">
              <c.icon className="h-5 w-5 stroke-[2.25]" />
              <span className="text-xs font-semibold">{c.label}</span>
            </div>
            <div className="mt-4 text-3xl font-extrabold tracking-tight">{c.value}</div>
          </div>
        ))}
      </div>

      {overview.isLoading ? (
        <LoadingBlock height={280} />
      ) : overview.isError ? (
        <ErrorBlock error={overview.error} onRetry={() => void overview.refetch()} />
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          {/* Active policy */}
          <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">Active Policy</h2>
              <select
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
                aria-label="Application"
                className="max-w-[60%] rounded-lg border border-[#242724] bg-[#191b19] px-2 py-1 text-xs text-white outline-none focus:border-[#d2f84b]"
              >
                {(overview.data?.applications ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            {!active ? (
              <p className="mt-6 text-xs text-neutral-500">
                This application has no active policy, so it cannot accept uploads.
              </p>
            ) : (
              <div className="mt-4 space-y-3 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-[#d2f84b]" />
                  <span className="font-semibold text-white">{active.summary.name}</span>
                  <span className="rounded-full bg-[#d2f84b] px-2 py-0.5 text-[10px] font-bold text-black">
                    v{active.version}
                  </span>
                </div>
                {active.summary.description && (
                  <p className="text-neutral-400">{active.summary.description}</p>
                )}
                <dl className="grid grid-cols-2 gap-2">
                  {[
                    ['Max file size', active.summary.maxFileSizeLabel],
                    ['On suspicious', active.summary.onSuspicious],
                    [
                      'Archives',
                      active.summary.archiveAllowed
                        ? 'Allowed (bomb/traversal checks)'
                        : 'Rejected',
                    ],
                    [
                      'Retention',
                      active.summary.quarantineDays ? `${active.summary.quarantineDays} days` : '—',
                    ],
                  ].map(([k, v]) => (
                    <div key={k} className="rounded-xl border border-[#242724] bg-[#191b19] p-2.5">
                      <dt className="text-[10px] text-neutral-500">{k}</dt>
                      <dd className="font-semibold text-white">{v}</dd>
                    </div>
                  ))}
                </dl>
                <div>
                  <div className="mb-1 text-[10px] text-neutral-500">Allowed extensions</div>
                  <div className="flex flex-wrap gap-1">
                    {active.summary.allowedExtensions.map((e) => (
                      <span
                        key={e}
                        className="rounded-md border border-[#24c875]/30 bg-[#142316] px-1.5 py-0.5 font-mono text-[10px] text-[#24c875]"
                      >
                        {e}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="mb-1 text-[10px] text-neutral-500">Blocked extensions</div>
                  <div className="flex flex-wrap gap-1">
                    {active.summary.blockedExtensions.length === 0 ? (
                      <span className="text-neutral-500">—</span>
                    ) : (
                      active.summary.blockedExtensions.map((e) => (
                        <span
                          key={e}
                          className="rounded-md border border-[#ef5555]/30 bg-[#261313] px-1.5 py-0.5 font-mono text-[10px] text-[#ef5555]"
                        >
                          {e}
                        </span>
                      ))
                    )}
                  </div>
                </div>
                <div>
                  <div className="mb-1 text-[10px] text-neutral-500">
                    Required checks ({active.summary.requiredChecks.length})
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {active.summary.requiredChecks.map((c) => (
                      <span
                        key={c}
                        className="rounded-md border border-[#2e322e] bg-[#191b19] px-1.5 py-0.5 font-mono text-[10px] text-neutral-300"
                      >
                        {c}
                      </span>
                    ))}
                  </div>
                </div>
                <p className="break-all font-mono text-[10px] text-neutral-500">
                  SHA-256 {active.sha256}
                </p>
              </div>
            )}
          </div>

          {/* Version history */}
          <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 lg:col-span-2">
            <div className="flex items-baseline justify-between">
              <h2 className="text-sm font-semibold text-white">Version History</h2>
              <span className="text-xs text-neutral-400">
                {versions.data ? `${versions.data.versions.length} version(s)` : ''}
              </span>
            </div>
            {versions.isError ? (
              <ErrorBlock
                error={versions.error}
                onRetry={() => void versions.refetch()}
                className="mt-4"
              />
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#222522] text-neutral-400">
                      <th className="pb-3 font-medium">Version</th>
                      <th className="pb-3 font-medium">Created (UTC)</th>
                      <th className="pb-3 font-medium">By</th>
                      <th className="pb-3 font-medium">SHA-256</th>
                      <th className="pb-3 font-medium text-right">Uploads</th>
                      <th className="pb-3 font-medium text-right">Files</th>
                      <th className="pb-3 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1e201e]">
                    {versions.isLoading && (
                      <tr>
                        <td colSpan={7} className="py-8 text-center text-neutral-500">
                          Loading versions…
                        </td>
                      </tr>
                    )}
                    {(versions.data?.versions ?? []).map((v) => (
                      <tr key={v.id} className="hover:bg-[#191b19]/60">
                        <td className="py-3 font-semibold text-white">
                          v{v.version}
                          {v.isActive && (
                            <span className="ml-2 rounded-full bg-[#d2f84b] px-2 py-0.5 text-[10px] font-bold text-black">
                              ACTIVE
                            </span>
                          )}
                        </td>
                        <td className="py-3 font-mono text-neutral-300">{utc(v.createdAt)}</td>
                        <td className="py-3 text-neutral-300">{v.createdBy ?? '—'}</td>
                        <td
                          className="py-3 font-mono text-neutral-400"
                          title={v.sha256}
                        >{`${v.sha256.slice(0, 8)}…${v.sha256.slice(-4)}`}</td>
                        <td className="py-3 text-right font-mono text-neutral-300">
                          {v.uploadSessions}
                        </td>
                        <td className="py-3 text-right font-mono text-neutral-300">{v.files}</td>
                        <td className="py-3 text-right">
                          <button
                            type="button"
                            onClick={() => setViewId(v.id)}
                            className="text-xs font-medium text-neutral-300 hover:text-[#d2f84b]"
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      <PolicyVersionModal
        policyId={viewId}
        onClose={() => setViewId(null)}
        canRestore={isAdmin}
        onRestore={async (id, version) => {
          const r = await policiesService.restore(id);
          toast.success(`v${version} restored as v${r.version}`);
          await refresh();
        }}
      />
      <PolicyEditorModal
        open={editing && !!activeDoc.data}
        applicationName={app?.name ?? ''}
        baseVersion={active?.version ?? 0}
        document={activeDoc.data?.document ?? null}
        onClose={() => setEditing(false)}
        onSave={async (doc) => {
          const r = await policiesService.saveDocument(appId, doc);
          toast.success(`Policy v${r.version} is now active`);
          await refresh();
        }}
      />
    </div>
  );
}
