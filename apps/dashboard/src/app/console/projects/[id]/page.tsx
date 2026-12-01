'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { ArrowLeft, Copy, KeyRound, Search } from 'lucide-react';
import {
  can,
  formatBytes,
  useConsole,
  when,
  type ConsoleOrg,
} from '../../../../lib/console/context';
import { TwoToneHeader } from '../../../../components/ui/two-tone-header';
import { LoadingBlock } from '../../../../components/ui/state-panels';
import {
  TableSearch,
  TotalChip,
  panel,
  selectClass,
  tbl,
} from '../../../../components/ui/data-kit';
import {
  Btn,
  ConfirmDialog,
  Field,
  Notice,
  Panel,
  Pill,
  RequireCustomer,
  TabBar,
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
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scopes, setScopes] = useState<string[]>(['upload', 'read']);
  const [expires, setExpires] = useState('');
  const [confirm, setConfirm] = useState<{ key: Key; action: 'rotate' | 'revoke' } | null>(null);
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

  const showKey = (k: string) => {
    setCopied(false);
    setShown(k);
  };

  return (
    <div className="space-y-5">
      {error && <Notice tone="error">{error}</Notice>}
      {shown && (
        <Panel title="Your New API Key">
          <Notice tone="warning">
            Copy it now. SUG stores only a keyed hash, so this key cannot be shown again.
          </Notice>
          <code
            className="mt-3 block break-all rounded-xl border border-[#242724] bg-[#0e100e] p-3 font-mono text-xs text-[#d2f84b]"
            data-testid="new-api-key"
          >
            {shown}
          </code>
          <div className="mt-3 flex gap-2">
            <Btn
              variant="accent"
              onClick={() => {
                void navigator.clipboard?.writeText(shown);
                setCopied(true);
              }}
            >
              <Copy className="h-4 w-4" />
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </Btn>
            <Btn onClick={() => setShown(null)}>I have stored it</Btn>
          </div>
        </Panel>
      )}
      {writable && (
        <Panel
          title="Create an API Key"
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
                showKey(r.apiKey);
              });
            }}
          >
            <fieldset>
              <legend className="mb-1 block text-xs font-medium text-neutral-300">Scopes</legend>
              <div className="flex gap-4 py-2 text-xs text-neutral-300">
                {['upload', 'read', 'files:delete'].map((s) => (
                  <label key={s} className="flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      className="rounded border-[#333] bg-[#0e100e] accent-[#d2f84b] cursor-pointer h-3.5 w-3.5"
                      checked={scopes.includes(s)}
                      onChange={(e) =>
                        setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))
                      }
                    />
                    <span className="font-mono">{s}</span>
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="w-48">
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
            </div>
            <Btn variant="accent" type="submit" disabled={scopes.length === 0}>
              <KeyRound className="h-4 w-4" />
              <span>Create Key</span>
            </Btn>
          </form>
        </Panel>
      )}
      <div className={panel}>
        <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
          <h2 className="text-base font-semibold text-white">Keys</h2>
          <TotalChip n={keys?.length ?? 0} />
        </div>
        <div className="overflow-x-auto" tabIndex={0}>
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Key</th>
                <th className={tbl.th}>Scopes</th>
                <th className={tbl.th}>Status</th>
                <th className={tbl.th}>Created</th>
                <th className={tbl.th}>Expires</th>
                <th className={tbl.th}>Last Used</th>
                <th className={`${tbl.th} text-right`}>Action</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {keys === null ? (
                <tr>
                  <td colSpan={7} className={tbl.empty}>
                    Loading…
                  </td>
                </tr>
              ) : keys.length === 0 ? (
                <tr>
                  <td colSpan={7} className={tbl.empty}>
                    No keys yet.
                  </td>
                </tr>
              ) : (
                keys.map((k) => (
                  <tr key={k.id} className={tbl.row}>
                    <td className={`${tbl.td} font-mono text-neutral-200`}>{k.prefix}</td>
                    <td className={`${tbl.td} font-mono text-neutral-300`}>
                      {k.scopes.join(', ')}
                    </td>
                    <td className={tbl.td}>
                      <Pill value={k.status} />
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>
                      {when(k.createdAt)}
                      {k.createdBy && (
                        <div className="text-[11px] text-neutral-500">{k.createdBy}</div>
                      )}
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>
                      {k.expiresAt ? when(k.expiresAt) : 'Never'}
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>
                      {k.lastUsedAt ? when(k.lastUsedAt) : 'Never'}
                    </td>
                    <td className={`${tbl.td} text-right`}>
                      {writable && k.status === 'active' && (
                        <div className="flex justify-end gap-2">
                          <Btn onClick={() => setConfirm({ key: k, action: 'rotate' })}>Rotate</Btn>
                          <Btn
                            variant="danger"
                            onClick={() => setConfirm({ key: k, action: 'revoke' })}
                          >
                            Revoke
                          </Btn>
                        </div>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
      <ConfirmDialog
        open={confirm !== null}
        danger={confirm?.action === 'revoke'}
        title={confirm?.action === 'revoke' ? 'Revoke API Key' : 'Rotate API Key'}
        subtitle="Recorded in the audit log"
        confirmLabel={confirm?.action === 'revoke' ? 'Revoke' : 'Rotate'}
        onClose={() => setConfirm(null)}
        onConfirm={async () => {
          if (!confirm) return;
          const k = confirm.key;
          if (confirm.action === 'rotate') {
            const r = await api<{ apiKey: string }>(`/keys/${k.id}/rotate`, {
              method: 'POST',
              body: {},
            });
            showKey(r.apiKey);
          } else {
            await api(`/keys/${k.id}/revoke`, { method: 'POST' });
          }
          await load();
        }}
      >
        <p>
          {confirm?.action === 'revoke' ? 'Revoke' : 'Rotate'} key{' '}
          <code className="text-[#d2f84b] font-mono">{confirm?.key.prefix}</code>?
        </p>
        <p className="text-neutral-400">
          {confirm?.action === 'revoke'
            ? 'Requests using it are refused from now on. This cannot be undone.'
            : 'A new key is issued and shown once. The current key stops working immediately.'}
        </p>
      </ConfirmDialog>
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

  const row = 'flex flex-col gap-1 border-b border-[#1e221e] py-3 last:border-b-0';
  const dt = 'text-[11px] font-semibold uppercase tracking-wider text-neutral-400';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
      <Panel
        title={`Active Policy · v${project.policy?.version ?? '—'}`}
        description="Checked before any byte is accepted, then enforced again by the scanner."
      >
        <dl className="text-xs">
          <div className={row}>
            <dt className={dt}>Maximum file size</dt>
            <dd className="font-mono text-white">{formatBytes(Number(doc.maxFileSize))}</dd>
          </div>
          <div className={row}>
            <dt className={dt}>Allowed extensions</dt>
            <dd className="font-mono text-white">
              {(doc.allowedExtensions as string[] | undefined)?.join(' ') ?? '—'}
            </dd>
          </div>
          <div className={row}>
            <dt className={dt}>Allowed MIME types</dt>
            <dd className="break-all font-mono text-neutral-300">
              {(doc.allowedMimeTypes as string[] | undefined)?.join(', ') ?? '—'}
            </dd>
          </div>
        </dl>
      </Panel>
      <Panel
        title="Change Policy"
        description="Creates a new immutable version; uploads already in progress keep the version they started with."
      >
        {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
        {can(project.yourRole, 'admin') ? (
          <form
            className="mt-3 space-y-4"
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
                className={`${inputClass} cursor-pointer`}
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
              Save New Version
            </Btn>
          </form>
        ) : (
          <p className="text-xs text-neutral-400">
            Only organization admins and owners can change policies.
          </p>
        )}
        <div className="mt-6 flex items-center gap-2.5">
          <h2 className="text-sm font-semibold text-white">History</h2>
          <TotalChip n={versions.length} />
        </div>
        <div className="mt-2 overflow-x-auto">
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Version</th>
                <th className={tbl.th}>SHA-256</th>
                <th className={tbl.th}>Created</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {versions.map((v) => (
                <tr key={v.version} className={tbl.row}>
                  <td className={tbl.td}>
                    <span className="mr-2 font-mono text-white">v{v.version}</span>
                    {v.active && <Pill value="active" />}
                  </td>
                  <td className={`${tbl.td} font-mono text-neutral-400`}>
                    {v.sha256.slice(0, 12)}…
                  </td>
                  <td className={`${tbl.td} font-mono text-neutral-400`}>{when(v.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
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
    <div className={panel}>
      <div className="flex flex-col gap-4 pb-4 border-b border-[#242724] md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-2.5">
          <h2 className="text-base font-semibold text-white">Files</h2>
          <TotalChip n={offset + (rows?.length ?? 0)} />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative w-full md:w-64">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-500" />
            <TableSearch
              value={search}
              onChange={(v) => {
                setOffset(0);
                setSearch(v);
              }}
              placeholder="Search file name"
            />
          </div>
          <select
            className={selectClass}
            value={status}
            onChange={(e) => {
              setOffset(0);
              setStatus(e.target.value);
            }}
            aria-label="Status filter"
          >
            <option value="">All Statuses</option>
            {['PROMOTED', 'BLOCKED', 'IN_REVIEW', 'QUARANTINED', 'SCANNING', 'ERROR'].map((s) => (
              <option key={s} value={s}>
                {s.replace('_', ' ')}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="mt-3 text-xs text-neutral-400">
        Everything uploaded through this project&apos;s API keys, newest first.
      </p>
      <div className="overflow-x-auto" tabIndex={0}>
        <table className={tbl.table}>
          <thead>
            <tr className={tbl.headRow}>
              <th className={tbl.th}>File</th>
              <th className={tbl.th}>Status</th>
              <th className={tbl.th}>Decision</th>
              <th className={`${tbl.th} text-right`}>Size</th>
              <th className={tbl.th}>Uploaded</th>
            </tr>
          </thead>
          <tbody className={tbl.body}>
            {rows === null ? (
              <tr>
                <td colSpan={5} className={tbl.empty}>
                  Loading…
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td colSpan={5} className={tbl.empty}>
                  No files match.
                </td>
              </tr>
            ) : (
              rows.map((f) => (
                <tr key={f.id} className={tbl.row}>
                  <td className={tbl.td}>
                    <Link
                      className="font-medium text-[#d2f84b] hover:underline"
                      href={`/console/files/${f.id}`}
                    >
                      {f.filename}
                    </Link>
                  </td>
                  <td className={tbl.td}>
                    <Pill value={f.status} />
                  </td>
                  <td className={`${tbl.td} font-mono text-neutral-300`}>
                    {f.decision ? `${f.decision.result} · ${f.decision.reason}` : '—'}
                  </td>
                  <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                    {formatBytes(f.sizeBytes)}
                  </td>
                  <td className={`${tbl.td} font-mono text-neutral-400`}>{when(f.uploadedAt)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div className="mt-4 flex items-center justify-between text-xs">
        <span className="text-neutral-400">
          {rows && rows.length > 0
            ? `Showing ${offset + 1}–${offset + rows.length}`
            : 'Showing 0 files'}
        </span>
        <div className="flex gap-2">
          <Btn disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 25))}>
            Previous
          </Btn>
          <Btn disabled={!hasMore} onClick={() => setOffset(offset + 25)}>
            Next
          </Btn>
        </div>
      </div>
    </div>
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
  if (!project) return <LoadingBlock height={320} />;
  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Project"
        accentTitle={project.name}
        subtitle={`Project ID ${project.id} · policy v${project.policy?.version ?? '—'} · your role: ${project.yourRole}`}
        actions={
          <Link
            href="/console"
            className="inline-flex items-center gap-2 rounded-xl border border-[#242724] bg-[#141614] px-4 py-2 text-xs text-neutral-300 hover:text-white hover:border-[#383e38] transition-all"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>Overview</span>
          </Link>
        }
      />
      <TabBar tabs={TABS} active={tab} onChange={setTab} />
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
