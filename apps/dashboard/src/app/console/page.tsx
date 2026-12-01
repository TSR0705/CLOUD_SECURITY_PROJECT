'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  CheckCircle2,
  Circle,
  Database,
  FolderKanban,
  KeyRound,
  Plus,
  RefreshCw,
  UploadCloud,
} from 'lucide-react';
import { can, formatBytes, useConsole, when } from '../../lib/console/context';
import { TwoToneHeader } from '../../components/ui/two-tone-header';
import { KpiCard } from '../../components/dashboard/kpi-card';
import { DonutChart } from '../../components/charts/donut-chart';
import { LoadingBlock } from '../../components/ui/state-panels';
import {
  STATUS_HEX,
  TotalChip,
  panel,
  panelTitle,
  statusColor,
  tbl,
} from '../../components/ui/data-kit';
import {
  Btn,
  Field,
  Notice,
  Panel,
  RequireCustomer,
  inputClass,
} from '../../components/console/ui';

interface Project {
  id: string;
  name: string;
  active: boolean;
  createdAt: string;
  activeKeys: number;
  files: number;
  lastUploadAt: string | null;
}
interface Usage {
  plan: string;
  planNote: string;
  usage: {
    projects: { used: number; limit: number };
    activeApiKeys: { used: number; limit: number };
    uploadsThisMonth: { used: number; limit: number };
    bytesThisMonth: number;
    maxFileBytes: number;
  };
  filesByStatus: Record<string, number>;
}
interface Onboarding {
  steps: Array<{ id: string; title: string; done: boolean }>;
  complete: boolean;
  next: string | null;
}
interface Activity {
  events: Array<{ seq: number; at: string; action: string; projectId: string | null }>;
}

const FILE_ORDER = ['PROMOTED', 'IN_REVIEW', 'BLOCKED', 'QUARANTINED', 'SCANNING', 'ERROR'];

function Overview() {
  const { org, api } = useConsole();
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [onboarding, setOnboarding] = useState<Onboarding | null>(null);
  const [activity, setActivity] = useState<Activity | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [preset, setPreset] = useState('documents');
  const [creating, setCreating] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    if (!org) return;
    try {
      const [p, u, o, a] = await Promise.all([
        api<{ projects: Project[] }>(`/organizations/${org.id}/projects`),
        api<Usage>(`/organizations/${org.id}/usage`),
        api<Onboarding>(`/organizations/${org.id}/onboarding`),
        api<Activity>(`/organizations/${org.id}/activity`),
      ]);
      setProjects(p.projects);
      setUsage(u);
      setOnboarding(o);
      setActivity(a);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [api, org]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!org) return <Notice>You are not a member of any organization.</Notice>;

  const u = usage?.usage;
  const segments = usage
    ? Object.entries(usage.filesByStatus)
        .sort(([a], [b]) => (FILE_ORDER.indexOf(a) + 1 || 99) - (FILE_ORDER.indexOf(b) + 1 || 99))
        .map(([k, v]) => ({
          label: k.replace(/_/g, ' '),
          value: v,
          count: v,
          color: STATUS_HEX[statusColor(k)],
        }))
    : [];
  const filesTotal = segments.reduce((a, s) => a + s.value, 0);

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Developer"
        accentTitle="Console"
        subtitle={`${org.name} · your role: ${org.role} · plan: developer beta (free)`}
        actions={
          <Btn
            variant="accent"
            disabled={refreshing}
            onClick={async () => {
              setRefreshing(true);
              await load();
              setRefreshing(false);
            }}
          >
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </Btn>
        }
      />
      {error && <Notice tone="error">{error}</Notice>}

      {u ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <KpiCard
            title="Projects"
            value={u.projects.used.toLocaleString()}
            change={`of ${u.projects.limit}`}
            changeHint="Project limit of the developer beta"
            icon={FolderKanban}
          />
          <KpiCard
            title="Active API Keys"
            value={u.activeApiKeys.used.toLocaleString()}
            change={`of ${u.activeApiKeys.limit}`}
            changeHint="Active API key limit of the developer beta"
            icon={KeyRound}
          />
          <KpiCard
            title="Uploads This Month"
            value={u.uploadsThisMonth.used.toLocaleString()}
            change={`of ${u.uploadsThisMonth.limit.toLocaleString()}`}
            changeHint="Above the monthly limit, new upload sessions are refused with HTTP 429; nothing already stored is removed"
            icon={UploadCloud}
          />
          <KpiCard
            title="Data This Month"
            value={formatBytes(u.bytesThisMonth)}
            change={`max ${formatBytes(u.maxFileBytes)}`}
            changeHint="Maximum size of one file"
            icon={Database}
          />
        </div>
      ) : (
        <LoadingBlock height={120} />
      )}

      {onboarding && !onboarding.complete && (
        <Panel
          title="Get Started"
          description="Six steps from sign-up to your first security decision. You can leave and continue any time."
        >
          <ol className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {onboarding.steps.map((s) => (
              <li
                key={s.id}
                className={`flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-xs ${
                  s.id === onboarding.next
                    ? 'border-[#3e4a24] bg-[#242b1a] text-[#d2f84b] font-semibold'
                    : 'border-[#242724] bg-[#0e100e] text-neutral-300'
                }`}
              >
                {s.done ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-[#24c875]" />
                ) : (
                  <Circle className="h-4 w-4 shrink-0 text-neutral-500" />
                )}
                <span>{s.title}</span>
              </li>
            ))}
          </ol>
          {onboarding.next && onboarding.next !== 'project' && projects?.[0] && (
            <p className="mt-3 text-xs text-neutral-400">
              Next: open{' '}
              <Link
                className="text-[#d2f84b] hover:underline"
                href={`/console/projects/${projects[0].id}`}
              >
                {projects[0].name}
              </Link>{' '}
              to continue.
            </p>
          )}
        </Panel>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className={`${panel} lg:col-span-2`}>
          <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
            <h2 className="text-base font-semibold text-white">Projects</h2>
            <TotalChip n={projects?.length ?? 0} />
          </div>
          <p className="mt-3 text-xs text-neutral-400">
            A project is one application that sends uploads to SUG. Each has its own upload policy
            and API keys.
          </p>
          <div className="overflow-x-auto" tabIndex={0}>
            <table className={tbl.table}>
              <thead>
                <tr className={tbl.headRow}>
                  <th className={tbl.th}>Name</th>
                  <th className={`${tbl.th} text-right`}>Active Keys</th>
                  <th className={`${tbl.th} text-right`}>Files</th>
                  <th className={tbl.th}>Last Upload</th>
                </tr>
              </thead>
              <tbody className={tbl.body}>
                {projects === null ? (
                  <tr>
                    <td colSpan={4} className={tbl.empty}>
                      Loading…
                    </td>
                  </tr>
                ) : projects.length === 0 ? (
                  <tr>
                    <td colSpan={4} className={tbl.empty}>
                      No projects yet.
                    </td>
                  </tr>
                ) : (
                  projects.map((p) => (
                    <tr key={p.id} className={tbl.row}>
                      <td className={tbl.td}>
                        <Link
                          className="font-medium text-[#d2f84b] hover:underline"
                          href={`/console/projects/${p.id}`}
                        >
                          {p.name}
                        </Link>
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {p.activeKeys}
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {p.files.toLocaleString()}
                      </td>
                      <td className={`${tbl.td} font-mono text-neutral-400`}>
                        {when(p.lastUploadAt)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {can(org.role, 'admin') && org.status === 'active' && (
            <form
              className="mt-4 flex flex-wrap items-end gap-3 border-t border-[#242724] pt-4"
              onSubmit={async (e) => {
                e.preventDefault();
                setCreating(true);
                try {
                  await api('/organizations/' + org.id + '/projects', {
                    method: 'POST',
                    body: { name, preset },
                  });
                  setName('');
                  await load();
                } catch (err) {
                  setError((err as Error).message);
                } finally {
                  setCreating(false);
                }
              }}
            >
              <div className="min-w-[200px] flex-1">
                <Field label="New project name">
                  <input
                    className={inputClass}
                    required
                    minLength={2}
                    maxLength={40}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </Field>
              </div>
              <div className="min-w-[240px]">
                <Field label="Upload policy">
                  <select
                    className={`${inputClass} cursor-pointer`}
                    value={preset}
                    onChange={(e) => setPreset(e.target.value)}
                  >
                    <option value="documents">Documents (PDF, TXT, CSV, DOCX, XLSX · 25 MB)</option>
                    <option value="images-only">Images only (JPG, PNG, WEBP, GIF · 10 MB)</option>
                    <option value="archives-strict">Archives, strict (ZIP, TAR, GZ)</option>
                  </select>
                </Field>
              </div>
              <Btn variant="accent" type="submit" disabled={creating}>
                <Plus className="h-4 w-4" />
                <span>{creating ? 'Creating…' : 'Create Project'}</span>
              </Btn>
            </form>
          )}
        </div>

        <div className={`${panel} flex flex-col`}>
          <span className={panelTitle}>Files by Status</span>
          <div className="mt-4 flex flex-1 items-center justify-center">
            {filesTotal === 0 ? (
              <span className="py-12 text-xs text-neutral-500 font-mono">
                No files uploaded yet
              </span>
            ) : (
              <DonutChart
                segments={segments}
                centerValue={filesTotal.toLocaleString()}
                centerLabel="Files"
                size={150}
              />
            )}
          </div>
        </div>
      </div>

      <div className={panel}>
        <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
          <h2 className="text-base font-semibold text-white">Recent Activity</h2>
          <TotalChip n={activity?.events.length ?? 0} />
          <span className="ml-auto text-xs text-neutral-500">
            From the tamper-evident audit log
          </span>
        </div>
        <div
          className="max-h-72 overflow-auto"
          tabIndex={0}
          role="region"
          aria-label="Recent activity"
        >
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Action</th>
                <th className={tbl.th}>When</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {!activity || activity.events.length === 0 ? (
                <tr>
                  <td colSpan={2} className={tbl.empty}>
                    No activity yet.
                  </td>
                </tr>
              ) : (
                activity.events.map((e) => (
                  <tr key={e.seq} className={tbl.row}>
                    <td className={`${tbl.td} font-mono text-neutral-200`}>{e.action}</td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>{when(e.at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default function ConsoleHome() {
  return (
    <RequireCustomer>
      <Overview />
    </RequireCustomer>
  );
}
