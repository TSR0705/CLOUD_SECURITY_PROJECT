'use client';

import React, { useEffect, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { ArrowLeft } from 'lucide-react';
import { formatBytes, useConsole, when } from '../../../../lib/console/context';
import { TwoToneHeader } from '../../../../components/ui/two-tone-header';
import { LoadingBlock } from '../../../../components/ui/state-panels';
import { TotalChip, panel, tbl } from '../../../../components/ui/data-kit';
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

const row = 'flex flex-col gap-1 border-b border-[#1e221e] py-3 last:border-b-0';
const dt = 'text-[11px] font-semibold uppercase tracking-wider text-neutral-400';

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
  if (!f) return <LoadingBlock height={320} />;
  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="File"
        accentTitle={f.filename}
        subtitle={`Uploaded ${when(f.uploadedAt)} · ${formatBytes(f.sizeBytes)}${f.declaredMime ? ` · declared ${f.declaredMime}` : ''}`}
        actions={
          <>
            <Pill value={f.status} />
            <Btn onClick={() => router.back()}>
              <ArrowLeft className="h-4 w-4" />
              <span>Back</span>
            </Btn>
          </>
        }
      />
      <Notice
        tone={
          f.status === 'PROMOTED'
            ? 'success'
            : f.status === 'BLOCKED' || f.status === 'ERROR'
              ? 'error'
              : f.status === 'IN_REVIEW'
                ? 'warning'
                : 'info'
        }
      >
        {EXPLAIN[f.status] ?? f.status}
      </Notice>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Panel title="Security Decision">
          {f.decision ? (
            <dl className="text-xs">
              <div className={row}>
                <dt className={dt}>Result</dt>
                <dd>
                  <Pill value={f.decision.result} />
                </dd>
              </div>
              <div className={row}>
                <dt className={dt}>Reason</dt>
                <dd className="font-mono text-white">{f.decision.reason}</dd>
              </div>
              <div className={row}>
                <dt className={dt}>Severity</dt>
                <dd className="text-neutral-300">{f.decision.severity}</dd>
              </div>
              <div className={row}>
                <dt className={dt}>Risk score</dt>
                <dd className="font-mono text-neutral-300">{f.decision.riskScore ?? '—'}</dd>
              </div>
              <div className={row}>
                <dt className={dt}>Decided</dt>
                <dd className="font-mono text-neutral-400">{when(f.decision.decidedAt)}</dd>
              </div>
            </dl>
          ) : (
            <p className="py-8 text-center text-xs text-neutral-400">No decision yet.</p>
          )}
        </Panel>
        <Panel
          title="Artifact Identity"
          description="The decision is bound to exactly these values."
        >
          <dl className="text-xs">
            <div className={row}>
              <dt className={dt}>Size</dt>
              <dd className="font-mono text-white">{formatBytes(f.artifact.sizeBytes)}</dd>
            </div>
            <div className={row}>
              <dt className={dt}>SHA-256</dt>
              <dd className="break-all font-mono text-neutral-300">{f.artifact.sha256 ?? '—'}</dd>
            </div>
            <div className={row}>
              <dt className={dt}>Storage version</dt>
              <dd className="break-all font-mono text-neutral-300">
                {f.artifact.versionId ?? '—'}
              </dd>
            </div>
            <div className={row}>
              <dt className={dt}>Uploaded</dt>
              <dd className="font-mono text-neutral-400">{when(f.uploadedAt)}</dd>
            </div>
          </dl>
        </Panel>
      </div>

      <div className={panel}>
        <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
          <h2 className="text-base font-semibold text-white">Checks</h2>
          <TotalChip n={f.findings.length} />
        </div>
        <div className="overflow-x-auto" tabIndex={0}>
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Check</th>
                <th className={tbl.th}>Engine</th>
                <th className={tbl.th}>Outcome</th>
                <th className={tbl.th}>Reason</th>
                <th className={tbl.th}>Severity</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {f.findings.length === 0 ? (
                <tr>
                  <td colSpan={5} className={tbl.empty}>
                    No findings recorded yet.
                  </td>
                </tr>
              ) : (
                f.findings.map((x) => (
                  <tr key={x.check} className={tbl.row}>
                    <td className={`${tbl.td} font-mono text-neutral-200`}>{x.check}</td>
                    <td className={`${tbl.td} text-neutral-300`}>{x.engine}</td>
                    <td className={tbl.td}>
                      <Pill
                        value={
                          x.outcome === 'PASS'
                            ? 'ALLOW'
                            : x.outcome === 'FAIL'
                              ? 'BLOCK'
                              : x.outcome
                        }
                      />
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-300`}>{x.reason ?? '—'}</td>
                    <td className={`${tbl.td} text-neutral-400`}>{x.severity}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className={panel}>
        <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
          <h2 className="text-base font-semibold text-white">Trusted Storage</h2>
          <TotalChip n={f.storage.length} />
        </div>
        <div className="overflow-x-auto" tabIndex={0}>
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Zone</th>
                <th className={tbl.th}>Provider</th>
                <th className={tbl.th}>Encryption</th>
                <th className={`${tbl.th} text-right`}>Size</th>
                <th className={tbl.th}>Stored</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {f.storage.length === 0 ? (
                <tr>
                  <td colSpan={5} className={tbl.empty}>
                    Not in trusted storage.
                  </td>
                </tr>
              ) : (
                f.storage.map((s) => (
                  <tr key={`${s.zone}-${s.provider}`} className={tbl.row}>
                    <td className={`${tbl.td} text-white`}>{s.zone}</td>
                    <td className={`${tbl.td} font-mono text-neutral-300`}>
                      {s.provider.toUpperCase()}
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-300`}>
                      {s.encryption ?? 'unencrypted'}
                    </td>
                    <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                      {formatBytes(s.sizeBytes)}
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>{when(s.storedAt)}</td>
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

export default function Page() {
  return (
    <RequireCustomer>
      <Detail />
    </RequireCustomer>
  );
}
