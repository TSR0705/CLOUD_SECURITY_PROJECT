/**
 * Quarantine (dashboard screens 6 and 7). Files whose bytes are still only in the quarantine
 * bucket: not yet promoted, not deleted.
 *   GET  /api/v1/quarantine/operational/metrics
 *   GET  /api/v1/quarantine/management/metrics
 *   GET  /api/v1/quarantine/files?search=&riskLevel=&status=&scanStatus=&fileType=&dateRange=&page=&pageSize=
 *   GET  /api/v1/quarantine/export?format=csv|json&(same filters)
 *   POST /api/v1/quarantine/rescan-stalled   re-queues files whose last scan died or errored
 *
 * Release and block go through POST /api/v1/security-decisions/:id/review (human review with a
 * justification, superseding decision, audit event); deletion through DELETE /api/v1/files/:id.
 * `releasable` mirrors the review invariants so the UI can disable actions it would reject.
 */

import type { FastifyInstance } from 'fastify';
import { toCsv } from './analytics.js';
import { findingsByVersion } from './threats.js';
import {
  COLORS,
  EFFECTIVE_DECISIONS_CTE,
  LATEST_SCAN_CTE,
  type Db,
  audit,
  describeFinding,
  fillDays,
  formatBytes,
  formatNumber,
  guards,
  niceTicks,
  pageParams,
  pct,
  pctChange,
  searchTerm,
  shortId,
  totalPages,
  utcTime,
  utcDateTime,
} from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
}

const CRITICAL_BLOCK_REASONS = [
  'RESULT_IDENTITY_MISMATCH',
  'MALWARE_DETECTED',
  'ARCHIVE_BOMB_DETECTED',
  'OVERLAPPING_ENTRIES',
  'UNSAFE_PATH',
  'ZIP_SLIP_DETECTED',
  'EMBEDDED_EXECUTABLE_DETECTED',
  'POLYGLOT_DETECTED',
];

const Q_STATUSES = `('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR')`;

const BASE = `WITH ${EFFECTIVE_DECISIONS_CTE}, ${LATEST_SCAN_CTE}
  SELECT f.id AS file_id, f.display_filename, f.status::text AS file_status, f.created_at, f.application_id,
         fv.id AS file_version_id, fv.size_bytes, ls.status::text AS scan_status,
         eff.id AS decision_id, eff.decision::text AS decision, eff.risk_score, eff.primary_reason, eff.severity::text AS decision_severity,
         CASE WHEN eff.id IS NULL THEN NULL
              WHEN eff.decision IN ('BLOCK','ERROR') OR eff.risk_score >= 75 THEN 'High'
              WHEN eff.risk_score >= 25 THEN 'Medium' ELSE 'Low' END AS risk,
         CASE WHEN ls.status IN ('QUEUED','RUNNING') THEN 'Scanning'
              WHEN ls.status IN ('FAILED','DEAD') THEN 'Failed'
              WHEN ls.status IS NULL THEN 'Not scanned' ELSE 'Completed' END AS scan_state
    FROM files f
    JOIN file_versions fv ON fv.id = f.current_version_id
    LEFT JOIN ls ON ls.file_version_id = fv.id
    LEFT JOIN eff ON eff.file_version_id = fv.id
   WHERE f.deleted_at IS NULL AND f.status IN ${Q_STATUSES}`;

interface QRow {
  file_id: string;
  display_filename: string;
  file_status: string;
  created_at: Date;
  application_id: string;
  file_version_id: string;
  size_bytes: string;
  scan_status: string | null;
  decision_id: string | null;
  decision: string | null;
  risk_score: number | null;
  primary_reason: string | null;
  decision_severity: string | null;
  risk: 'High' | 'Medium' | 'Low' | null;
  scan_state: string;
}

function statusLabel(r: QRow): { operational: string; management: string } {
  if (r.scan_state === 'Scanning')
    return { operational: 'Under Analysis', management: 'Quarantined' };
  switch (r.file_status) {
    case 'IN_REVIEW':
      return { operational: 'In Review', management: 'Awaiting Review' };
    case 'BLOCKED':
      return { operational: 'Blocked', management: 'Blocked' };
    case 'ERROR':
      return { operational: 'Error', management: 'Error' };
    case 'SCANNED':
    case 'PROMOTING':
      return { operational: 'Approved – promoting', management: 'Approved' };
    default:
      return {
        operational: r.decision ? 'Quarantined' : 'Under Analysis',
        management: 'Quarantined',
      };
  }
}

function releasable(r: QRow): { ok: boolean; reason: string } {
  if (!r.decision_id) return { ok: false, reason: 'No decision yet — wait for the scan to finish' };
  if (r.decision === 'ALLOW')
    return { ok: false, reason: 'Already approved; promotion is in progress' };
  if (r.decision === 'ERROR')
    return { ok: false, reason: 'ERROR decisions cannot be released (fail closed)' };
  if (
    r.decision === 'BLOCK' &&
    (r.decision_severity === 'CRITICAL' || CRITICAL_BLOCK_REASONS.includes(r.primary_reason ?? ''))
  ) {
    return { ok: false, reason: `Critical threat (${r.primary_reason}) cannot be released` };
  }
  return { ok: true, reason: 'Eligible for human review release' };
}

function filterSql(q: Record<string, unknown>) {
  const term = searchTerm(q);
  const risk =
    typeof q.riskLevel === 'string' && ['High', 'Medium', 'Low'].includes(q.riskLevel)
      ? q.riskLevel
      : null;
  const statusMap: Record<string, string[]> = {
    Quarantined: ['QUARANTINED', 'SCANNING'],
    'Under Analysis': ['QUARANTINED', 'SCANNING'],
    'In Review': ['IN_REVIEW'],
    'Awaiting Review': ['IN_REVIEW'],
    Blocked: ['BLOCKED'],
    Error: ['ERROR'],
    Approved: ['SCANNED', 'PROMOTING'],
  };
  const statuses = typeof q.status === 'string' ? (statusMap[q.status] ?? null) : null;
  const scanState =
    typeof q.scanStatus === 'string' &&
    ['Scanning', 'Completed', 'Failed', 'Not scanned'].includes(q.scanStatus)
      ? q.scanStatus
      : null;
  const ft = typeof q.fileType === 'string' ? q.fileType.toLowerCase() : '';
  const exts: Record<string, string[]> = {
    pdf: ['pdf'],
    doc: ['doc', 'docx', 'odt', 'rtf', 'txt'],
    docx: ['doc', 'docx'],
    xlsx: ['xls', 'xlsx', 'csv'],
    zip: ['zip', 'rar', '7z', 'tar', 'gz', 'tgz'],
    exe: ['exe', 'com', 'dll', 'msi', 'bat', 'cmd', 'ps1', 'scr'],
    image: ['png', 'jpg', 'jpeg', 'gif', 'webp'],
  };
  const extList = exts[ft] ?? null;
  const days: Record<string, number> = {
    Today: 1,
    'Last 24 Hours': 1,
    'Last 7 Days': 7,
    'Last 30 Days': 30,
    'Last 90 Days': 90,
  };
  const dr = typeof q.dateRange === 'string' ? (days[q.dateRange] ?? null) : null;
  const where = `WHERE ($1::text IS NULL OR t.display_filename ILIKE $1
                        OR upper(right(replace(t.file_id::text, '-', ''), 8)) ILIKE upper(replace(replace(replace($1, '#FL-', ''), 'FL-', ''), '#', '')))
                   AND ($2::text IS NULL OR t.risk = $2)
                   AND ($3::text[] IS NULL OR t.file_status = ANY($3))
                   AND ($4::text IS NULL OR t.scan_state = $4)
                   AND ($5::text[] IS NULL OR lower(substring(t.display_filename from '\\.([^.]+)$')) = ANY($5))
                   AND ($6::int IS NULL OR t.created_at >= now() - ($6::int * interval '1 day'))`;
  return { where, params: [term, risk, statuses, scanState, extList, dr] as unknown[] };
}

async function listRows(db: Db, q: Record<string, unknown>, limit: number, offset: number) {
  const { where, params } = filterSql(q);
  const total = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM (${BASE}) t ${where}`,
    params,
  );
  const rows = await db.query<QRow>(
    `SELECT * FROM (${BASE}) t ${where} ORDER BY t.created_at DESC LIMIT $7 OFFSET $8`,
    [...params, limit, offset],
  );
  const findings = await findingsByVersion(
    db,
    rows.rows.map((r) => r.file_version_id),
  );
  const items = rows.rows.map((r) => {
    const f = findings.get(r.file_version_id) ?? [];
    const st = statusLabel(r);
    const rel = releasable(r);
    const finding =
      r.scan_state === 'Scanning' ? '—' : describeFinding(f, r.decision, r.primary_reason);
    return {
      id: r.file_id,
      fileId: `#${shortId('FL', r.file_id)}`,
      time: utcTime(r.created_at),
      timestamp: r.created_at.toISOString(),
      uploaded: utcDateTime(r.created_at),
      fileName: r.display_filename,
      size: formatBytes(Number(r.size_bytes)),
      sizeBytes: Number(r.size_bytes),
      scanStatus: r.scan_state === 'Scanning' ? 'Scanning...' : r.scan_state,
      threatType: finding,
      threatFinding: finding,
      riskLevel: r.risk ?? '—',
      status: st.operational,
      managementStatus: st.management,
      fileStatus: r.file_status,
      decision: r.decision,
      decisionId: r.decision_id,
      riskScore: r.risk_score,
      eligibleForRelease: rel.ok,
      releaseReason: rel.reason,
    };
  });
  return { items, total: Number(total.rows[0]?.n ?? 0) };
}

export async function quarantineRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/quarantine/operational/metrics', { preHandler: g.read }, async () => {
    const all = await db.query<QRow>(`SELECT * FROM (${BASE}) t`);
    const rows = all.rows;
    const isHigh = (r: QRow) => r.risk === 'High';
    const isAnalysis = (r: QRow) =>
      r.scan_state === 'Scanning' || (!r.decision_id && r.scan_state !== 'Failed');
    const isEligible = (r: QRow) => releasable(r).ok;
    const recent = (r: QRow, from: number, to: number) => {
      const t = r.created_at.getTime();
      return t >= Date.now() - from * 86_400_000 && t < Date.now() - to * 86_400_000;
    };
    const cmp = (pred: (r: QRow) => boolean) =>
      pctChange(
        rows.filter((r) => pred(r) && recent(r, 7, 0)).length,
        rows.filter((r) => pred(r) && recent(r, 14, 7)).length,
      );

    // Every upload enters quarantine first; the trend is quarantine intake per day.
    const daily = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM files WHERE current_version_id IS NOT NULL AND created_at >= now() - interval '7 days' GROUP BY 1`,
    );
    const series = fillDays(daily.rows, 7);
    const peak = series.reduce((m, p) => Math.max(m, p.value), 0);

    const total = rows.length;
    const high = rows.filter(isHigh).length;
    const med = rows.filter((r) => r.risk === 'Medium').length;
    const low = rows.filter((r) => r.risk === 'Low').length;
    const unknown = rows.filter((r) => r.risk === null).length;

    const actions = await db.query<{ blocked: string; deleted: string; released: string }>(
      `SELECT count(*) FILTER (WHERE (action = 'decision.created' AND details->>'decision' = 'BLOCK')
                                OR (action = 'decision.reviewed' AND details->>'newDecision' = 'BLOCK')) AS blocked,
              count(*) FILTER (WHERE action = 'FILE_DELETED') AS deleted,
              count(*) FILTER (WHERE action = 'decision.reviewed' AND details->>'newDecision' = 'ALLOW') AS released
         FROM audit_events WHERE occurred_at >= now() - interval '30 days'`,
    );
    const ac = actions.rows[0]!;
    return {
      metrics: {
        quarantinedFiles: total,
        highRisk: high,
        underAnalysis: rows.filter(isAnalysis).length,
        eligibleForRelease: rows.filter(isEligible).length,
        quarantinedChange: cmp(() => true),
        highRiskChange: cmp(isHigh),
        underAnalysisChange: cmp(isAnalysis),
        eligibleForReleaseChange: cmp(isEligible),
      },
      trend: {
        heroValue: formatNumber(total),
        peakValue: peak,
        peakLabel: formatNumber(peak),
        data: series,
        yTicks: niceTicks(peak),
        caption: 'Files entering quarantine per day',
      },
      riskDistribution: {
        centerValue: formatNumber(total),
        centerLabel: 'Files',
        segments: [
          { label: 'High Risk', count: high, value: pct(high, total), color: COLORS.red },
          { label: 'Medium Risk', count: med, value: pct(med, total), color: COLORS.amber },
          { label: 'Low Risk', count: low, value: pct(low, total), color: COLORS.lime },
          { label: 'Unknown', count: unknown, value: pct(unknown, total), color: COLORS.muted },
        ],
      },
      actionsBreakdown: {
        period: 'Last 30 Days',
        bars: [
          { label: 'Blocked', value: Number(ac.blocked), color: COLORS.lime },
          { label: 'Deleted', value: Number(ac.deleted), color: COLORS.lime },
          { label: 'Released', value: Number(ac.released), color: COLORS.lime },
          {
            label: 'In Review',
            value: rows.filter((r) => r.file_status === 'IN_REVIEW').length,
            color: COLORS.muted,
          },
        ],
      },
    };
  });

  app.get('/api/v1/quarantine/management/metrics', { preHandler: g.read }, async () => {
    const res = await db.query<{
      total: string;
      pending: string;
      review: string;
      blocked: string;
      total_prev: string;
      pending_prev: string;
      review_prev: string;
      blocked_prev: string;
    }>(
      `SELECT count(*) AS total,
              count(*) FILTER (WHERE scan_state IN ('Scanning', 'Not scanned')) AS pending,
              count(*) FILTER (WHERE file_status = 'IN_REVIEW') AS review,
              count(*) FILTER (WHERE file_status = 'BLOCKED') AS blocked,
              count(*) FILTER (WHERE created_at < now() - interval '7 days') AS total_prev,
              count(*) FILTER (WHERE scan_state IN ('Scanning', 'Not scanned') AND created_at < now() - interval '7 days') AS pending_prev,
              count(*) FILTER (WHERE file_status = 'IN_REVIEW' AND created_at < now() - interval '7 days') AS review_prev,
              count(*) FILTER (WHERE file_status = 'BLOCKED' AND created_at < now() - interval '7 days') AS blocked_prev
         FROM (${BASE}) t`,
    );
    const r = res.rows[0]!;
    const n = (x: string) => Number(x);
    return {
      metrics: {
        quarantinedFiles: n(r.total),
        pendingScan: n(r.pending),
        awaitingReview: n(r.review),
        blockedInQuarantine: n(r.blocked),
        quarantinedChange: pctChange(n(r.total), n(r.total_prev)),
        pendingScanChange: pctChange(n(r.pending), n(r.pending_prev)),
        awaitingReviewChange: pctChange(n(r.review), n(r.review_prev)),
        blockedChange: pctChange(n(r.blocked), n(r.blocked_prev)),
      },
    };
  });

  app.get('/api/v1/quarantine/files', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const { items, total } = await listRows(db, q, pageSize, offset);
    return { files: items, total, page, pageSize, totalPages: totalPages(total, pageSize) };
  });

  app.get('/api/v1/quarantine/export', { preHandler: g.read }, async (request, reply) => {
    const q = request.query as Record<string, unknown>;
    const format = String(q.format ?? 'csv').toLowerCase();
    const { items } = await listRows(db, q, 5000, 0);
    await audit(db, request.user!.id, 'quarantine.exported', {}, { format, rows: items.length });
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === 'json') {
      reply.header('Content-Disposition', `attachment; filename="sug-quarantine-${stamp}.json"`);
      return reply
        .type('application/json')
        .send({ exportedAt: new Date().toISOString(), count: items.length, files: items });
    }
    const csv = toCsv(
      [
        'File ID',
        'Uploaded (UTC)',
        'File name',
        'Size (bytes)',
        'Scan status',
        'Threat finding',
        'Risk level',
        'Risk score',
        'Status',
        'Decision',
      ],
      items.map((i) => [
        i.fileId,
        i.timestamp,
        i.fileName,
        i.sizeBytes,
        i.scanStatus,
        i.threatFinding,
        i.riskLevel,
        i.riskScore,
        i.managementStatus,
        i.decision,
      ]),
    );
    reply.header('Content-Disposition', `attachment; filename="sug-quarantine-${stamp}.csv"`);
    return reply.type('text/csv; charset=utf-8').send(csv);
  });

  app.post('/api/v1/quarantine/rescan-stalled', { preHandler: g.operate }, async (request) => {
    const res = await db.query<{
      file_id: string;
      file_version_id: string;
      application_id: string;
    }>(
      `WITH ${LATEST_SCAN_CTE}
       SELECT f.id AS file_id, f.current_version_id AS file_version_id, f.application_id
         FROM files f LEFT JOIN ls ON ls.file_version_id = f.current_version_id
        WHERE f.deleted_at IS NULL AND f.status IN ('QUARANTINED', 'ERROR')
          AND (ls.id IS NULL OR ls.status IN ('FAILED', 'DEAD'))
        LIMIT 100`,
    );
    let queued = 0;
    for (const r of res.rows) {
      try {
        await db.query(`INSERT INTO scan_jobs (file_version_id, status) VALUES ($1, 'QUEUED')`, [
          r.file_version_id,
        ]);
        await db.query(
          `UPDATE files SET status = 'QUARANTINED' WHERE id = $1 AND status = 'ERROR'`,
          [r.file_id],
        );
        queued++;
      } catch (err) {
        if ((err as { code?: string }).code !== '23505') throw err;
      }
    }
    await audit(
      db,
      request.user!.id,
      'scan.requeued',
      {},
      { scope: 'quarantine-stalled', candidates: res.rows.length, queued },
    );
    return { candidates: res.rows.length, queued };
  });
}
