'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import {
  can,
  formatBytes,
  useConsole,
  when,
  type ConsoleOrg,
} from '../../../../lib/console/context';
import {
  Btn,
  Field,
  Notice,
  Panel,
  Pill,
  RequireCustomer,
  inputClass,
} from '../../../../components/console/ui';
import { QuickStart } from '../../docs/quickstart';

interface Project {
  id: string;
  name: string;
  organizationId: string;
  yourRole: ConsoleOrg['role'];
  createdAt: string;
  policy: { version: number; document: Record<string, unknown> } | null;
}
interface Key {
  id: string;
  prefix: string;
  scopes: string[];
  createdBy: string | null;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  status: string;
}
interface FileRow {
  id: string;
  filename: string;
  status: string;
  uploadedAt: string;
  sizeBytes: number | null;
  decision: { result: string; reason: string } | null;
}

const TABS = ['Quick start', 'API keys', 'Upload policy', 'Files'] as const;

function Keys({ project }: { project: Project }) {
  const { api } = useConsole();
  const [keys, setKeys] = useState<Key[] | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scopes, setScopes] = useState<string[]>(['upload', 'read']);
  const [expires, setExpires] = useState('');
  const writable = can(project.yourRole, 'developer');

  const load = useCallback(async () => {
    try {
      setKeys((await api<{ keys: Key[] }>(`/projects/${project.id}/keys`)).keys);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [api, project.id]);
  useEffect(() => {
    void load();
  }, [load]);

  async function act(fn: () => Promise<unknown>) {
    setError(null);
    try {
      await fn();
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="space-y-4">
      {error && <Notice tone="error">{error}</Notice>}
      {shown && (
        <Panel title="Your new API key">
          <Notice tone="warning">
            Copy it now. SUG stores only a keyed hash, so this key cannot be shown again.
          </Notice>
          <code
            className="mt-3 block break-all rounded-sm bg-[var(--color-bg)] p-3 font-mono text-sm"
            data-testid="new-api-key"
          >
            {shown}
          </code>
          <div className="mt-3 flex gap-2">
            <Btn onClick={() => void navigator.clipboard?.writeText(shown)}>Copy</Btn>
            <Btn variant="ghost" onClick={() => setShown(null)}>
              I have stored it
            </Btn>
          </div>
        </Panel>
      )}
      {writable && (
        <Panel
          title="Create an API key"
          description="Server-side use only. Never put an API key in browser or mobile code."
        >
          <form
            className="flex flex-wrap items-end gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              void act(async () => {
                const r = await api<{ apiKey: string }>(`/projects/${project.id}/keys`, {
                  method: 'POST',
                  body: { scopes, ...(expires ? { expiresInDays: Number(expires) } : {}) },
                });
                setShown(r.apiKey);
              });
            }}
          >
            <fieldset className="flex gap-4 text-sm">
              {['upload', 'read', 'files:delete'].map((s) => (
                <label key={s} className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={scopes.includes(s)}
                    onChange={(e) =>
                      setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))
                    }
                  />
                  {s}
                </label>
              ))}
            </fieldset>
            <Field label="Expires after (days, optional)">
              <input
                className={inputClass}
                type="number"
                min={1}
                max={365}
                value={expires}
                onChange={(e) => setExpires(e.target.value)}
              />
            </Field>
            <Btn variant="accent" type="submit" disabled={scopes.length === 0}>
              Create key
            </Btn>
          </form>
        </Panel>
      )}
      <Panel title="Keys">
        {keys === null ? (
          <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>
        ) : keys.length === 0 ? (
          <p className="text-sm text-[var(--color-text-secondary)]">No keys yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="text-left text-[var(--color-text-secondary)]">
                <tr>
                  <th className="py-2">Key</th>
                  <th>Scopes</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id} className="border-t border-[var(--color-border)]">
                    <td className="py-2 font-mono text-xs">{k.prefix}</td>
                    <td>{k.scopes.join(', ')}</td>
                    <td>
                      <Pill value={k.status} />
                    </td>
                    <td>
                      {when(k.createdAt)}
                      <div className="text-xs text-[var(--color-text-secondary)]">
                        {k.createdBy}
                      </div>
                    </td>
                    <td>{when(k.lastUsedAt)}</td>
                    <td className="space-x-2 text-right">
                      {writable && k.status === 'active' && (
                        <>
                          <Btn
                            onClick={() =>
                              void act(async () => {
                                if (
                                  !window.confirm(
                                    'Rotate this key? The current key stops working immediately.',
                                  )
                                )
                                  return;
                                const r = await api<{ apiKey: string }>(`/keys/${k.id}/rotate`, {
                                  method: 'POST',
                                  body: {},
                                });
                                setShown(r.apiKey);
                              })
                            }
                          >
                            Rotate
                          </Btn>
                          <Btn
                            variant="danger"
                            onClick={() =>
                              void act(async () => {
                                if (
                                  !window.confirm(
                                    'Revoke this key? Requests using it will be refused.',
                                  )
                                )
                                  return;
                                await api(`/keys/${k.id}/revoke`, { method: 'POST' });
                              })
                            }
                          >
                            Revoke
                          </Btn>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

function Policy({ project, reload }: { project: Project; reload: () => Promise<void> }) {
  const { api } = useConsole();
  const [versions, setVersions] = useState<
    Array<{ version: number; active: boolean; sha256: string; createdAt: string }>
  >([]);
  const [preset, setPreset] = useState('documents');
  const [maxMb, setMaxMb] = useState('');
  const [msg, setMsg] = useState<{ tone: 'error' | 'success'; text: string } | null>(null);
  const doc = project.policy?.document ?? {};

  const load = useCallback(async () => {
    setVersions(
      (await api<{ versions: typeof versions }>(`/projects/${project.id}/policy`)).versions,
    );
  }, [api, project.id]);
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <Panel
        title={`Active policy (version ${project.policy?.version ?? '—'})`}
        description="Checked before any byte is accepted, then enforced again by the scanner."
      >
        <dl className="space-y-2 text-sm">
          <div>
            <dt className="text-[var(--color-text-secondary)]">Maximum file size</dt>
            <dd>{formatBytes(Number(doc.maxFileSize))}</dd>
          </div>
          <div>
            <dt className="text-[var(--color-text-secondary)]">Allowed extensions</dt>
            <dd>{(doc.allowedExtensions as string[] | undefined)?.join(' ') ?? '—'}</dd>
          </div>
          <div>
            <dt className="text-[var(--color-text-secondary)]">Allowed MIME types</dt>
            <dd className="break-all">
              {(doc.allowedMimeTypes as string[] | undefined)?.join(', ') ?? '—'}
            </dd>
          </div>
        </dl>
      </Panel>
      <Panel
        title="Change policy"
        description="Creates a new immutable version; uploads already in progress keep the version they started with."
      >
        {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
        {can(project.yourRole, 'admin') ? (
          <form
            className="mt-3 space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              setMsg(null);
              try {
                await api(`/projects/${project.id}/policy`, {
                  method: 'PUT',
                  body: {
                    preset,
                    ...(maxMb ? { maxFileSize: Math.round(Number(maxMb) * 1024 * 1024) } : {}),
                  },
                });
                setMsg({ tone: 'success', text: 'Policy updated.' });
                await reload();
                await load();
              } catch (err) {
                setMsg({ tone: 'error', text: (err as Error).message });
              }
            }}
          >
            <Field label="Preset">
              <select
                className={inputClass}
                value={preset}
                onChange={(e) => setPreset(e.target.value)}
              >
                <option value="documents">Documents</option>
                <option value="images-only">Images only</option>
                <option value="archives-strict">Archives, strict</option>
              </select>
            </Field>
            <Field
              label="Maximum file size in MB (optional)"
              hint="Cannot exceed your organization's 25 MB beta limit."
            >
              <input
                className={inputClass}
                type="number"
                min={0.001}
                step="any"
                value={maxMb}
                onChange={(e) => setMaxMb(e.target.value)}
              />
            </Field>
            <Btn variant="accent" type="submit">
              Save new version
            </Btn>
          </form>
        ) : (
          <p className="text-sm text-[var(--color-text-secondary)]">
            Only organization admins and owners can change policies.
          </p>
        )}
        <h3 className="mt-6 text-sm font-semibold">History</h3>
        <ul className="mt-2 space-y-1 text-sm">
          {versions.map((v) => (
            <li key={v.version} className="flex justify-between">
              <span>
                v{v.version} {v.active && <Pill value="active" />}
              </span>
              <span className="font-mono text-xs text-[var(--color-text-secondary)]">
                {v.sha256.slice(0, 12)}…
              </span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}

function Files({ project }: { project: Project }) {
  const { api } = useConsole();
  const [rows, setRows] = useState<FileRow[] | null>(null);
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);

  useEffect(() => {
    const qs = new URLSearchParams({ limit: '25', offset: String(offset) });
    if (status) qs.set('status', status);
    if (search) qs.set('search', search);
    void api<{ files: FileRow[]; hasMore: boolean }>(`/projects/${project.id}/files?${qs}`).then(
      (r) => {
        setRows(r.files);
        setHasMore(r.hasMore);
      },
    );
  }, [api, project.id, status, search, offset]);

  return (
    <Panel
      title="Files"
      description="Everything uploaded through this project's API keys, newest first."
    >
      <div className="mb-3 flex flex-wrap gap-3">
        <input
          className={`${inputClass} max-w-xs`}
          placeholder="Search file name"
          value={search}
          onChange={(e) => {
            setOffset(0);
            setSearch(e.target.value);
          }}
        />
        <select
          className={`${inputClass} max-w-[200px]`}
          value={status}
          onChange={(e) => {
            setOffset(0);
            setStatus(e.target.value);
          }}
          aria-label="Status filter"
        >
          <option value="">All statuses</option>
          {['PROMOTED', 'BLOCKED', 'IN_REVIEW', 'QUARANTINED', 'SCANNING', 'ERROR'].map((s) => (
            <option key={s} value={s}>
              {s.replace('_', ' ')}
            </option>
          ))}
        </select>
      </div>
      {rows === null ? (
        <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>
      ) : rows.length === 0 ? (
        <p className="text-sm text-[var(--color-text-secondary)]">No files match.</p>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-left text-[var(--color-text-secondary)]">
            <tr>
              <th className="py-2">File</th>
              <th>Status</th>
              <th>Decision</th>
              <th>Size</th>
              <th>Uploaded</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className="border-t border-[var(--color-border)]">
                <td className="py-2">
                  <Link className="text-[var(--color-accent)]" href={`/console/files/${f.id}`}>
                    {f.filename}
                  </Link>
                </td>
                <td>
                  <Pill value={f.status} />
                </td>
                <td className="text-xs">
                  {f.decision ? `${f.decision.result} · ${f.decision.reason}` : '—'}
                </td>
                <td>{formatBytes(f.sizeBytes)}</td>
                <td>{when(f.uploadedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="mt-3 flex gap-2">
        <Btn disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 25))}>
          Previous
        </Btn>
        <Btn disabled={!hasMore} onClick={() => setOffset(offset + 25)}>
          Next
        </Btn>
      </div>
    </Panel>
  );
}

function ProjectPage() {
  const { api } = useConsole();
  const params = useParams<{ id: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<(typeof TABS)[number]>('Quick start');
  const reload = useCallback(async () => {
    try {
      setProject(await api<Project>(`/projects/${params.id}`));
    } catch (err) {
      setError((err as Error).message);
    }
  }, [api, params.id]);
  useEffect(() => {
    void reload();
  }, [reload]);

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!project) return <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>;
  return (
    <div className="space-y-6">
      <div>
        <Link href="/console" className="text-sm text-[var(--color-text-secondary)]">
          ← Overview
        </Link>
        <h1 className="mt-1 text-2xl font-semibold">{project.name}</h1>
        <p className="text-xs text-[var(--color-text-secondary)]">Project ID {project.id}</p>
      </div>
      <div role="tablist" className="flex flex-wrap gap-1 border-b border-[var(--color-border)]">
        {TABS.map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => setTab(t)}
            className={`px-4 py-2 text-sm ${tab === t ? 'border-b-2 border-[var(--color-accent)] text-[var(--color-text-primary)]' : 'text-[var(--color-text-secondary)]'}`}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === 'Quick start' && <QuickStart projectName={project.name} />}
      {tab === 'API keys' && <Keys project={project} />}
      {tab === 'Upload policy' && <Policy project={project} reload={reload} />}
      {tab === 'Files' && <Files project={project} />}
    </div>
  );
}

export default function Page() {
  return (
    <RequireCustomer>
      <ProjectPage />
    </RequireCustomer>
  );
}
