'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { CheckCircle2, Circle } from 'lucide-react';
import { can, formatBytes, useConsole, when } from '../../lib/console/context';
import {
  Btn,
  Field,
  Notice,
  Panel,
  RequireCustomer,
  UsageBar,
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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">{org.name}</h1>
        <p className="text-sm text-[var(--color-text-secondary)]">
          Your role: {org.role} · Plan: developer beta (free)
        </p>
      </div>
      {error && <Notice tone="error">{error}</Notice>}

      {onboarding && !onboarding.complete && (
        <Panel
          title="Get started"
          description="Six steps from sign-up to your first security decision. You can leave and continue any time."
        >
          <ol className="grid gap-2 sm:grid-cols-2">
            {onboarding.steps.map((s) => (
              <li key={s.id} className="flex items-center gap-2 text-sm">
                {s.done ? (
                  <CheckCircle2 className="h-4 w-4 text-[#24c875]" />
                ) : (
                  <Circle className="h-4 w-4 text-[var(--color-text-tertiary)]" />
                )}
                <span className={s.id === onboarding.next ? 'font-semibold' : ''}>{s.title}</span>
              </li>
            ))}
          </ol>
          {onboarding.next && onboarding.next !== 'project' && projects?.[0] && (
            <p className="mt-3 text-sm">
              Next: open{' '}
              <Link
                className="text-[var(--color-accent)]"
                href={`/console/projects/${projects[0].id}`}
              >
                {projects[0].name}
              </Link>{' '}
              to continue.
            </p>
          )}
        </Panel>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <Panel
          title="Projects"
          className="lg:col-span-2"
          description="A project is one application that sends uploads to SUG. Each has its own upload policy and API keys."
        >
          {projects === null ? (
            <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>
          ) : projects.length === 0 ? (
            <p className="text-sm text-[var(--color-text-secondary)]">No projects yet.</p>
          ) : (
            <table className="w-full text-sm">
              <thead className="text-left text-[var(--color-text-secondary)]">
                <tr>
                  <th className="py-2">Name</th>
                  <th>Active keys</th>
                  <th>Files</th>
                  <th>Last upload</th>
                </tr>
              </thead>
              <tbody>
                {projects.map((p) => (
                  <tr key={p.id} className="border-t border-[var(--color-border)]">
                    <td className="py-2">
                      <Link
                        className="text-[var(--color-accent)]"
                        href={`/console/projects/${p.id}`}
                      >
                        {p.name}
                      </Link>
                    </td>
                    <td>{p.activeKeys}</td>
                    <td>{p.files}</td>
                    <td>{when(p.lastUploadAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {can(org.role, 'admin') && org.status === 'active' && (
            <form
              className="mt-4 flex flex-wrap items-end gap-3 border-t border-[var(--color-border)] pt-4"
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
              <Field label="Upload policy">
                <select
                  className={inputClass}
                  value={preset}
                  onChange={(e) => setPreset(e.target.value)}
                >
                  <option value="documents">Documents (PDF, TXT, CSV, DOCX, XLSX · 25 MB)</option>
                  <option value="images-only">Images only (JPG, PNG, WEBP, GIF · 10 MB)</option>
                  <option value="archives-strict">Archives, strict (ZIP, TAR, GZ)</option>
                </select>
              </Field>
              <Btn variant="accent" type="submit" disabled={creating}>
                {creating ? 'Creating…' : 'Create project'}
              </Btn>
            </form>
          )}
        </Panel>

        <Panel title="Usage this month" description={usage?.planNote}>
          {usage ? (
            <div className="space-y-4">
              <UsageBar
                label="Uploads"
                used={usage.usage.uploadsThisMonth.used}
                limit={usage.usage.uploadsThisMonth.limit}
              />
              <UsageBar
                label="Projects"
                used={usage.usage.projects.used}
                limit={usage.usage.projects.limit}
              />
              <UsageBar
                label="Active API keys"
                used={usage.usage.activeApiKeys.used}
                limit={usage.usage.activeApiKeys.limit}
              />
              <p className="text-sm text-[var(--color-text-secondary)]">
                Data received this month: {formatBytes(usage.usage.bytesThisMonth)} · Max file size{' '}
                {formatBytes(usage.usage.maxFileBytes)}
              </p>
              <p className="text-xs text-[var(--color-text-tertiary)]">
                Above a limit, new upload sessions are refused (HTTP 429 for the monthly quota);
                nothing already stored is removed.
              </p>
            </div>
          ) : (
            <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>
          )}
        </Panel>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="Files by status">
          {usage && Object.keys(usage.filesByStatus).length > 0 ? (
            <ul className="space-y-1 text-sm">
              {Object.entries(usage.filesByStatus).map(([k, v]) => (
                <li key={k} className="flex justify-between">
                  <span>{k.replace(/_/g, ' ')}</span>
                  <span>{v}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-[var(--color-text-secondary)]">No files uploaded yet.</p>
          )}
        </Panel>
        <Panel title="Recent activity" description="From the tamper-evident audit log.">
          {activity && activity.events.length > 0 ? (
            <ul className="max-h-64 space-y-1 overflow-auto text-sm">
              {activity.events.map((e) => (
                <li key={e.seq} className="flex justify-between gap-3">
                  <span className="font-mono text-xs">{e.action}</span>
                  <span className="text-[var(--color-text-secondary)]">{when(e.at)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-[var(--color-text-secondary)]">No activity yet.</p>
          )}
        </Panel>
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
