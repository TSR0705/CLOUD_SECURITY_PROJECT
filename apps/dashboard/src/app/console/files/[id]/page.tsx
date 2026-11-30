'use client';

import React, { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { formatBytes, useConsole, when } from '../../../../lib/console/context';
import { Btn, Notice, Panel, Pill, RequireCustomer } from '../../../../components/console/ui';

interface FileDetail {
  id: string;
  filename: string;
  status: string;
  uploadedAt: string;
  sizeBytes: number | null;
  declaredMime: string | null;
  decision: {
    result: string;
    reason: string;
    severity: string;
    riskScore: number | null;
    decidedAt: string;
  } | null;
  artifact: {
    bucket: string | null;
    key: string | null;
    versionId: string | null;
    sha256: string | null;
    sizeBytes: number | null;
  };
  findings: Array<{
    check: string;
    engine: string;
    outcome: string;
    reason: string | null;
    severity: string;
  }>;
  storage: Array<{
    zone: string;
    provider: string;
    versionId: string;
    sizeBytes: number;
    encryption: string | null;
    storedAt: string;
  }>;
}

const EXPLAIN: Record<string, string> = {
  PROMOTED:
    'Approved. The exact scanned bytes were re-verified, encrypted and moved to trusted storage.',
  BLOCKED:
    'Blocked. A check found a problem, so the file stays in quarantine and can never be downloaded.',
  IN_REVIEW: 'Held for human review. It is not available until an operator decides.',
  ERROR: 'A check could not finish, so SUG failed closed: the file is not available.',
  QUARANTINED: 'Received and waiting to be scanned.',
  SCANNING: 'Being scanned now.',
};

function Detail() {
  const { api } = useConsole();
  const router = useRouter();
  const params = useParams<{ id: string }>();
  const [f, setF] = useState<FileDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api<FileDetail>(`/files/${params.id}`).then(setF, (e: Error) => setError(e.message));
  }, [api, params.id]);
  if (error) return <Notice tone="error">{error}</Notice>;
  if (!f) return <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>;
  return (
    <div className="space-y-6">
      <Btn variant="ghost" onClick={() => router.back()}>
        ← Back
      </Btn>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold">{f.filename}</h1>
        <Pill value={f.status} />
      </div>
      <Notice
        tone={
          f.status === 'PROMOTED'
            ? 'success'
            : f.status === 'BLOCKED' || f.status === 'ERROR'
              ? 'error'
              : 'info'
        }
      >
        {EXPLAIN[f.status] ?? f.status}
      </Notice>
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel title="Security decision">
          {f.decision ? (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="text-[var(--color-text-secondary)]">Result</dt>
              <dd>
                <Pill value={f.decision.result} />
              </dd>
              <dt className="text-[var(--color-text-secondary)]">Reason</dt>
              <dd className="font-mono text-xs">{f.decision.reason}</dd>
              <dt className="text-[var(--color-text-secondary)]">Severity</dt>
              <dd>{f.decision.severity}</dd>
              <dt className="text-[var(--color-text-secondary)]">Risk score</dt>
              <dd>{f.decision.riskScore ?? '—'}</dd>
              <dt className="text-[var(--color-text-secondary)]">Decided</dt>
              <dd>{when(f.decision.decidedAt)}</dd>
            </dl>
          ) : (
            <p className="text-sm text-[var(--color-text-secondary)]">No decision yet.</p>
          )}
        </Panel>
        <Panel
          title="Artifact identity"
          description="The decision is bound to exactly these values."
        >
          <dl className="space-y-1 text-sm">
            <dt className="text-[var(--color-text-secondary)]">Size</dt>
            <dd>{formatBytes(f.artifact.sizeBytes)}</dd>
            <dt className="text-[var(--color-text-secondary)]">SHA-256</dt>
            <dd className="break-all font-mono text-xs">{f.artifact.sha256 ?? '—'}</dd>
            <dt className="text-[var(--color-text-secondary)]">Storage version</dt>
            <dd className="break-all font-mono text-xs">{f.artifact.versionId ?? '—'}</dd>
            <dt className="text-[var(--color-text-secondary)]">Uploaded</dt>
            <dd>{when(f.uploadedAt)}</dd>
          </dl>
        </Panel>
      </div>
      <Panel title={`Checks (${f.findings.length})`}>
        {f.findings.length === 0 ? (
          <p className="text-sm text-[var(--color-text-secondary)]">No findings recorded yet.</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-[var(--color-text-secondary)]">
              <tr>
                <th className="py-2">Check</th>
                <th>Engine</th>
                <th>Outcome</th>
                <th>Reason</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              {f.findings.map((x) => (
                <tr key={x.check} className="border-t border-[var(--color-border)]">
                  <td className="py-2 font-mono text-xs">{x.check}</td>
                  <td>{x.engine}</td>
                  <td>
                    <Pill
                      value={
                        x.outcome === 'PASS' ? 'ALLOW' : x.outcome === 'FAIL' ? 'BLOCK' : x.outcome
                      }
                    />
                  </td>
                  <td className="font-mono text-xs">{x.reason ?? '—'}</td>
                  <td>{x.severity}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      <Panel title="Trusted storage">
        {f.storage.length === 0 ? (
          <p className="text-sm text-[var(--color-text-secondary)]">Not in trusted storage.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {f.storage.map((s) => (
              <li key={`${s.zone}-${s.provider}`}>
                {s.zone} · {s.provider.toUpperCase()} · {s.encryption ?? 'unencrypted'} ·{' '}
                {formatBytes(s.sizeBytes)} · {when(s.storedAt)}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

export default function Page() {
  return (
    <RequireCustomer>
      <Detail />
    </RequireCustomer>
  );
}
