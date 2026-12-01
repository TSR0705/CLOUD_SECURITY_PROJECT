'use client';

import React from 'react';
import Link from 'next/link';
import { Building2, KeyRound, RefreshCw, UploadCloud, Users } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { KpiCard } from '../../../components/dashboard/kpi-card';
import { ChartMenu } from '../../../components/ui/chart-menu';
import { SplineAreaChart } from '../../../components/charts/spline-area-chart';
import { DonutChart } from '../../../components/charts/donut-chart';
import { BarChart } from '../../../components/charts/bar-chart';
import { ServiceStatusPanel } from '../../../components/health/service-status-panel';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { usePageRange, RANGE_LABEL } from '../../../lib/range/range-context';
import type { ServiceStatusItem } from '../../../lib/types/domain';
import { cn } from '../../../lib/utils';
import {
  AdminNav,
  AdminOnly,
  STATUS_HEX,
  StatusPill,
  TotalChip,
  bytes,
  panel,
  panelTitle,
  statusColor,
  tbl,
  useAdmin,
  when,
} from './admin-ui';

interface Overview {
  range: string;
  customers: { total: number; new: number; signedIn: number };
  organizations: { total: number; suspended: number; uploading: number };
  projects: number;
  activeApiKeys: number;
  uploads: {
    sessions: number;
    failedSessions: number;
    failureRate: number | null;
    bytes: number;
    byStatus: Record<string, number>;
  };
  daily: Array<{ day: string; registrations: number; uploads: number }>;
  replication: Record<string, number>;
  workers: Array<{
    service: string;
    instance: string;
    lastSeen: string;
    alive: boolean;
    aliveInstances?: number;
    instances?: number;
  }>;
  notes: string[];
}
interface Security {
  events: Record<string, number>;
  blockReasons: Array<{ reason: string; count: number }>;
  promotionFailures: Record<string, number>;
  scannerFailedJobs: number;
  organizationsWithMostBlockedFiles: Array<{ id: string; name: string; blocked: number }>;
  notes: string[];
}
interface Ops {
  queues: Array<{
    queue: string;
    status: string;
    count: number;
    oldestQueuedSeconds: number | null;
  }>;
  stuckJobs: Array<{
    queue: string;
    id: string;
    attempts: number;
    lockedBy: string;
    lockedAt: string;
  }>;
  failedReplication: Array<{
    id: string;
    status: string;
    attempts: number;
    error: string;
    at: string;
  }>;
  lastSuccess: { scan: string | null; promotion: string | null; replication: string | null };
  gcp: { status: string; realCloudVerified: boolean; reason: string };
}

const FILE_ORDER = ['PROMOTED', 'IN_REVIEW', 'QUARANTINED', 'BLOCKED', 'ERROR', 'DELETED'];
const WORKER_ICON: Record<string, ServiceStatusItem['icon']> = {
  scanner: 'scanner',
  decision: 'analyzer',
  promotion: 'quarantine',
  replication: 'database',
};

/** Counts table in the User Management table style. */
function CountTable({
  title,
  label,
  rows,
  empty,
  onRefresh,
}: {
  title: string;
  label: string;
  rows: Array<{ key: string; label: React.ReactNode; count: number }>;
  empty: string;
  onRefresh: () => void;
}) {
  return (
    <div className={panel}>
      <div className="flex items-center justify-between pb-3 border-b border-[#242724]">
        <span className={panelTitle}>{title}</span>
        <ChartMenu
          label={title}
          onRefresh={onRefresh}
          columns={[label, 'Count']}
          rows={rows.map((r) => [r.key, r.count])}
        />
      </div>
      <div className="overflow-x-auto" tabIndex={0}>
        <table className={tbl.tableFluid}>
          <thead>
            <tr className={tbl.headRow}>
              <th className={tbl.th}>{label}</th>
              <th className={`${tbl.th} text-right`}>Count</th>
            </tr>
          </thead>
          <tbody className={tbl.body}>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={2} className={tbl.empty}>
                  {empty}
                </td>
              </tr>
            ) : (
              rows.map((r) => (
                <tr key={r.key} className={tbl.row}>
                  <td className={`${tbl.td} font-mono text-neutral-300 [overflow-wrap:anywhere]`}>
                    {r.label}
                  </td>
                  <td className={`${tbl.td} text-right font-mono text-white`}>
                    {r.count.toLocaleString()}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Content() {
  const range = usePageRange('30d');
  const period = RANGE_LABEL[range].toLowerCase();
  const o = useAdmin<Overview>(`/api/v1/admin/overview?range=${range}`, { refreshMs: 30_000 });
  const s = useAdmin<Security>(`/api/v1/admin/security?range=${range}`, { refreshMs: 30_000 });
  const ops = useAdmin<Ops>('/api/v1/admin/operations', { refreshMs: 30_000 });
  const d = o.data;
  const sec = s.data;
  const busy = o.fetching || s.fetching || ops.fetching;
  const refreshAll = () => {
    o.reload();
    s.reload();
    ops.reload();
  };

  const fileSegments = d
    ? Object.entries(d.uploads.byStatus)
        .sort(([a], [b]) => (FILE_ORDER.indexOf(a) + 1 || 99) - (FILE_ORDER.indexOf(b) + 1 || 99))
        .map(([k, v]) => ({
          label: k.replace(/_/g, ' '),
          value: v,
          count: v,
          color: STATUS_HEX[statusColor(k)],
        }))
    : [];
  const filesTotal = fileSegments.reduce((a, x) => a + x.value, 0);
  const workers: ServiceStatusItem[] = (d?.workers ?? []).map((w) => ({
    id: w.service,
    name: w.service.charAt(0).toUpperCase() + w.service.slice(1),
    icon: WORKER_ICON[w.service] ?? 'api',
    status: w.alive ? 'Healthy' : 'Offline',
    detail: w.alive
      ? `${w.aliveInstances ?? 1} instance(s) reporting`
      : `last heartbeat ${when(w.lastSeen)}`,
  }));
  const replicationBars = d
    ? Object.entries(d.replication).map(([k, v]) => ({
        label: k,
        value: v,
        percentage: v.toLocaleString(),
        color: STATUS_HEX[statusColor(k)],
      }))
    : [];
  const daily = (field: 'registrations' | 'uploads') =>
    (d?.daily ?? []).map((x) => ({ label: x.day.slice(5), value: x[field] }));
  const peak = (field: 'registrations' | 'uploads') =>
    Math.max(0, ...(d?.daily ?? []).map((x) => x[field]));
  const total = (field: 'registrations' | 'uploads') =>
    (d?.daily ?? []).reduce((a, x) => a + x[field], 0);

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Platform"
        accentTitle="Owner Console"
        subtitle="Customers, usage, security and operations across the platform. Customer file contents and secrets are never shown here."
        actions={
          <button
            type="button"
            onClick={refreshAll}
            disabled={busy}
            aria-label="Refresh"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] hover:bg-[#e2fa6c] px-4 py-2 text-xs font-bold text-black transition-all cursor-pointer shadow-sm active:scale-95 disabled:opacity-50"
          >
            <RefreshCw className={cn('h-4 w-4 text-black', busy && 'animate-spin')} />
            <span>Refresh</span>
          </button>
        }
      />
      <AdminNav />

      {o.loading ? (
        <LoadingBlock height={420} />
      ) : o.error && !d ? (
        <ErrorBlock error={o.error} onRetry={o.reload} />
      ) : d ? (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <KpiCard
              title="Customer Accounts"
              value={d.customers.total.toLocaleString()}
              change={`+${d.customers.new}`}
              changeHint={`New accounts in the ${period}`}
              icon={Users}
            />
            <KpiCard
              title="Organizations"
              value={d.organizations.total.toLocaleString()}
              change={`${d.organizations.suspended} suspended`}
              changeHint={`${d.organizations.uploading} uploaded in the ${period}`}
              icon={Building2}
            />
            <KpiCard
              title="Customer Projects"
              value={d.projects.toLocaleString()}
              change={`${d.activeApiKeys} keys`}
              changeHint="Active (unrevoked, unexpired) API keys of customer projects"
              icon={KeyRound}
            />
            <KpiCard
              title="Upload Sessions"
              value={d.uploads.sessions.toLocaleString()}
              change={
                d.uploads.failureRate === null
                  ? '—'
                  : `${(d.uploads.failureRate * 100).toFixed(1)}% failed`
              }
              changeHint={`Sessions that failed or expired in the ${period} (${bytes(d.uploads.bytes)} received)`}
              icon={UploadCloud}
            />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-stretch">
            {(
              [
                ['New Registrations', 'registrations', 'Registrations'],
                ['Upload Sessions', 'uploads', 'Upload sessions'],
              ] as const
            ).map(([title, field, col]) => (
              <div key={field} className={`${panel} flex flex-col justify-between`}>
                <div>
                  <div className="flex items-center justify-between">
                    <span className={panelTitle}>{title}</span>
                    <ChartMenu
                      label={title}
                      onRefresh={o.reload}
                      columns={['Day (UTC)', col]}
                      rows={d.daily.map((x) => [x.day, x[field]])}
                    />
                  </div>
                  <div className="mt-1 text-2xl font-bold font-mono text-white">
                    {total(field).toLocaleString()}
                  </div>
                </div>
                <div className="mt-4">
                  <SplineAreaChart
                    data={daily(field)}
                    peakValue={peak(field)}
                    peakLabel={String(peak(field))}
                    color="#d2f84b"
                    height={140}
                  />
                </div>
              </div>
            ))}
            <div className={`${panel} flex flex-col justify-between`}>
              <div className="flex items-center justify-between">
                <span className={panelTitle}>Files by Status</span>
                <ChartMenu
                  label="Files by Status"
                  onRefresh={o.reload}
                  columns={['Status', 'Files']}
                  rows={fileSegments.map((x) => [x.label, x.value])}
                />
              </div>
              <div className="mt-4 flex items-center justify-center">
                {filesTotal === 0 ? (
                  <span className="py-12 text-xs text-neutral-500 font-mono">
                    No files in the {period}
                  </span>
                ) : (
                  <DonutChart
                    segments={fileSegments}
                    centerValue={filesTotal.toLocaleString()}
                    centerLabel="Files"
                    size={150}
                  />
                )}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {workers.length > 0 ? (
              <ServiceStatusPanel services={workers} onRefresh={o.reload} />
            ) : (
              <div className={panel}>
                <span className={panelTitle}>Service Status</span>
                <p className="py-12 text-center text-xs text-neutral-400">
                  No worker has reported a heartbeat yet.
                </p>
              </div>
            )}
            <div className={`${panel} flex flex-col justify-between`}>
              <div className="flex items-center justify-between">
                <span className={panelTitle}>Replication Jobs</span>
                <ChartMenu
                  label="Replication Jobs"
                  onRefresh={o.reload}
                  columns={['Status', 'Jobs']}
                  rows={replicationBars.map((b) => [b.label, b.value])}
                />
              </div>
              <div className="mt-4">
                {replicationBars.length === 0 ? (
                  <p className="py-12 text-center text-xs text-neutral-400">
                    Replication is not in use.
                  </p>
                ) : (
                  <BarChart data={replicationBars} height={140} />
                )}
              </div>
              {ops.data && (
                <p className="mt-2 text-xs text-neutral-400">
                  Google Cloud: {ops.data.gcp.status} — {ops.data.gcp.reason}.
                </p>
              )}
            </div>
          </div>
        </>
      ) : null}

      {sec && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <CountTable
            title="Security Events"
            label="Event"
            onRefresh={s.reload}
            empty={`No security events in the ${period}.`}
            rows={[
              ...Object.entries(sec.events).map(([k, v]) => ({ key: k, label: k, count: v })),
              {
                key: 'scan jobs failed',
                label: 'scan jobs failed',
                count: sec.scannerFailedJobs,
              },
              ...Object.entries(sec.promotionFailures).map(([k, v]) => ({
                key: `promotion ${k}`,
                label: `promotion ${k}`,
                count: v,
              })),
            ]
              .filter((r) => r.count > 0)
              .sort((a, b) => b.count - a.count)}
          />
          <CountTable
            title="Top Block Reasons"
            label="Reason"
            onRefresh={s.reload}
            empty={`No blocked files in the ${period}.`}
            rows={sec.blockReasons.map((r) => ({ key: r.reason, label: r.reason, count: r.count }))}
          />
          <CountTable
            title="Most Blocked Files"
            label="Organization"
            onRefresh={s.reload}
            empty={`No customer organization had a blocked file in the ${period}.`}
            rows={sec.organizationsWithMostBlockedFiles.map((x) => ({
              key: x.name,
              count: x.blocked,
              label: (
                <Link
                  href={`/admin/organizations/${x.id}`}
                  className="font-sans text-white hover:text-[#d2f84b] transition-colors"
                >
                  {x.name}
                </Link>
              ),
            }))}
          />
        </div>
      )}

      {ops.data && (
        <div className={panel}>
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-4 border-b border-[#242724]">
            <div className="flex items-center gap-2.5">
              <h2 className="text-base font-semibold text-white">Job Queues</h2>
              <TotalChip n={ops.data.queues.reduce((a, q) => a + q.count, 0)} />
            </div>
            <div className="text-xs text-neutral-400 font-mono">
              Stuck &gt; 15 min: {ops.data.stuckJobs.length} · Last scan{' '}
              {when(ops.data.lastSuccess.scan)} · Last promotion{' '}
              {when(ops.data.lastSuccess.promotion)}
            </div>
          </div>
          <div className="overflow-x-auto" tabIndex={0}>
            <table className={tbl.table}>
              <thead>
                <tr className={tbl.headRow}>
                  <th className={tbl.th}>Queue</th>
                  <th className={tbl.th}>Status</th>
                  <th className={`${tbl.th} text-right`}>Jobs</th>
                  <th className={`${tbl.th} text-right`}>Oldest Queued</th>
                </tr>
              </thead>
              <tbody className={tbl.body}>
                {ops.data.queues.length === 0 ? (
                  <tr>
                    <td colSpan={4} className={tbl.empty}>
                      No jobs.
                    </td>
                  </tr>
                ) : (
                  ops.data.queues.map((q) => (
                    <tr key={`${q.queue}-${q.status}`} className={tbl.row}>
                      <td className={`${tbl.td} font-medium text-white capitalize`}>{q.queue}</td>
                      <td className={tbl.td}>
                        <StatusPill status={q.status} />
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {q.count.toLocaleString()}
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-400`}>
                        {q.oldestQueuedSeconds === null ? '—' : `${q.oldestQueuedSeconds}s`}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {d && d.notes.length > 0 && (
        <div className="text-xs text-neutral-500 space-y-1">
          {d.notes.map((n) => (
            <p key={n}>{n}</p>
          ))}
        </div>
      )}
    </div>
  );
}

export default function AdminOverviewPage() {
  return (
    <AdminOnly>
      <Content />
    </AdminOnly>
  );
}
