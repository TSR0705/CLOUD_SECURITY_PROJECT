/**
 * Analytics & Reports (dashboard screen 1).
 *   GET  /api/v1/analytics/summary?range=7d|30d|90d
 *   GET  /api/v1/reports?search=&type=&page=&pageSize=
 *   POST /api/v1/reports/generate            { type, period }
 *   GET  /api/v1/reports/:id                 (metadata + snapshot content)
 *   GET  /api/v1/reports/:id/download?format=csv|json
 */

import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import {
  COLORS,
  EFFECTIVE_DECISIONS_CTE,
  RANGE_LABEL,
  type Db,
  type RangeKey,
  audit,
  bucketSeries,
  fillDays,
  formatNumber,
  guards,
  niceTicks,
  pageParams,
  parseRange,
  pct,
  pctChange,
  problem,
  searchTerm,
  totalPages,
  utcDateTime,
  UUID_RE,
  windowFor,
} from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
}

const THREAT_CATEGORY_SQL = `
  CASE
    WHEN sr.check_id = 'scanner.clamav' AND sr.outcome = 'FAIL' AND (sr.evidence->>'signature') ~* 'ransom' THEN 'Ransomware'
    WHEN sr.check_id = 'scanner.clamav' AND sr.outcome = 'FAIL' AND (sr.evidence->>'signature') ~* 'trojan' THEN 'Trojan'
    WHEN sr.check_id = 'scanner.clamav' AND sr.outcome = 'FAIL' THEN 'Malware'
    WHEN sr.outcome = 'SUSPICIOUS' OR sr.check_id = 'scanner.yara' THEN 'Suspicious'
    ELSE 'Others'
  END`;

const THREAT_CATEGORY_ORDER = ['Malware', 'Suspicious', 'Trojan', 'Ransomware', 'Others'] as const;
const THREAT_COLORS: Record<string, string> = {
  Malware: COLORS.lime,
  Suspicious: COLORS.lime2,
  Trojan: COLORS.olive,
  Ransomware: COLORS.grey,
  Others: COLORS.dark,
};

export async function computeAnalyticsSummary(db: Db, range: RangeKey) {
  const w = windowFor(range);

  const kpi = await db.query<{
    total: string;
    prev_total: string;
    clean: string;
    prev_clean: string;
    blocked: string;
    prev_blocked: string;
  }>(
    `SELECT
       count(*) FILTER (WHERE f.created_at >= $1)                                         AS total,
       count(*) FILTER (WHERE f.created_at <  $1)                                         AS prev_total,
       count(*) FILTER (WHERE f.created_at >= $1 AND f.status = 'PROMOTED')               AS clean,
       count(*) FILTER (WHERE f.created_at <  $1 AND f.status = 'PROMOTED')               AS prev_clean,
       count(*) FILTER (WHERE f.created_at >= $1 AND f.status = 'BLOCKED')                AS blocked,
       count(*) FILTER (WHERE f.created_at <  $1 AND f.status = 'BLOCKED')                AS prev_blocked
       FROM files f
      WHERE f.created_at >= $2 AND f.current_version_id IS NOT NULL`,
    [w.start, w.prevStart],
  );
  const threats = await db.query<{ cur: string; prev: string }>(
    // Same definition as Overview and Threat Detection: file versions with a FAIL or
    // SUSPICIOUS finding recorded in the window.
    `SELECT count(DISTINCT file_version_id) FILTER (WHERE created_at >= $1) AS cur,
            count(DISTINCT file_version_id) FILTER (WHERE created_at <  $1) AS prev
       FROM scan_results
      WHERE created_at >= $2 AND outcome IN ('FAIL', 'SUSPICIOUS')`,
    [w.start, w.prevStart],
  );

  const k = kpi.rows[0]!;
  const total = Number(k.total);
  const prevTotal = Number(k.prev_total);
  const clean = Number(k.clean);
  const prevClean = Number(k.prev_clean);
  const blocked = Number(k.blocked);
  const prevBlocked = Number(k.prev_blocked);
  const thr = Number(threats.rows[0]?.cur ?? 0);
  const prevThr = Number(threats.rows[0]?.prev ?? 0);
  const blockingRate = pct(blocked, total);
  const prevBlockingRate = pct(prevBlocked, prevTotal);
  const rateDelta =
    prevTotal === 0
      ? total === 0
        ? '0.0%'
        : '—'
      : `${blockingRate - prevBlockingRate >= 0 ? '+' : ''}${(blockingRate - prevBlockingRate).toFixed(1)}%`;

  // Upload activity series
  const daily = await db.query<{ day: string; n: string }>(
    `SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
       FROM files WHERE current_version_id IS NOT NULL AND created_at >= $1 GROUP BY 1`,
    [w.start],
  );
  const series = bucketSeries(fillDays(daily.rows, w.days), 30);
  const peak = series.reduce((m, p) => Math.max(m, p.value), 0);

  // Threats by type (one category per threatening finding's file version)
  const byType = await db.query<{ category: string; n: string }>(
    // One category per file (its most severe one), so the segments add up to Threats Detected.
    `SELECT category, count(*) AS n FROM (
       SELECT DISTINCT ON (file_version_id) file_version_id, category FROM (
         SELECT sr.file_version_id, ${THREAT_CATEGORY_SQL} AS category
           FROM scan_results sr
          WHERE sr.created_at >= $1 AND sr.outcome IN ('FAIL', 'SUSPICIOUS')
       ) c
       ORDER BY file_version_id,
                CASE category WHEN 'Ransomware' THEN 1 WHEN 'Trojan' THEN 2 WHEN 'Malware' THEN 3
                              WHEN 'Others' THEN 4 ELSE 5 END
     ) t GROUP BY category`,
    [w.start],
  );
  const counts = new Map(byType.rows.map((r) => [r.category, Number(r.n)]));
  const threatTotal = [...counts.values()].reduce((a, b) => a + b, 0);
  const segments = THREAT_CATEGORY_ORDER.map((label) => ({
    label,
    count: counts.get(label) ?? 0,
    value: pct(counts.get(label) ?? 0, threatTotal),
    color: THREAT_COLORS[label]!,
  }));

  // Risk distribution of decisions made in the window
  const risk = await db.query<{ low: string; medium: string; high: string }>(
    `WITH ${EFFECTIVE_DECISIONS_CTE}
     SELECT count(*) FILTER (WHERE decision NOT IN ('BLOCK','ERROR') AND risk_score < 25)  AS low,
            count(*) FILTER (WHERE decision NOT IN ('BLOCK','ERROR') AND risk_score >= 25 AND risk_score < 75) AS medium,
            count(*) FILTER (WHERE decision IN ('BLOCK','ERROR') OR risk_score >= 75) AS high
       FROM eff WHERE created_at >= $1`,
    [w.start],
  );
  const r = risk.rows[0]!;
  const low = Number(r.low);
  const med = Number(r.medium);
  const high = Number(r.high);
  const decided = low + med + high;

  return {
    range,
    rangeLabel: RANGE_LABEL[range],
    generatedAt: new Date().toISOString(),
    metrics: {
      totalUploads: total,
      cleanFiles: clean,
      threatsDetected: thr,
      blockingRate,
      totalUploadsChange: pctChange(total, prevTotal),
      cleanFilesChange: pctChange(clean, prevClean),
      threatsDetectedChange: pctChange(thr, prevThr),
      blockingRateChange: rateDelta,
    },
    uploadActivity: {
      heroValue: formatNumber(total),
      peakValue: peak,
      peakLabel: formatNumber(peak),
      data: series,
      yTicks: niceTicks(peak),
    },
    threatsByType: {
      totalThreats: formatNumber(threatTotal),
      centerLabel: 'Threats',
      segments,
    },
    riskDistribution: {
      decided,
      bars: [
        { label: 'Low' as const, percentage: pct(low, decided), count: low, color: COLORS.lime },
        {
          label: 'Medium' as const,
          percentage: pct(med, decided),
          count: med,
          color: COLORS.amber,
        },
        { label: 'High' as const, percentage: pct(high, decided), count: high, color: COLORS.red },
      ],
    },
  };
}

// ------------------------------------------------------------------ reports

const REPORT_TYPES = ['Activity', 'Security', 'Quarantine', 'Storage', 'Audit'] as const;
type ReportType = (typeof REPORT_TYPES)[number];
const REPORT_NAMES: Record<ReportType, string> = {
  Activity: 'Upload Activity Report',
  Security: 'Threat Detection Report',
  Quarantine: 'Quarantine Summary',
  Storage: 'Trusted Storage Report',
  Audit: 'System Audit Log',
};
const PERIODS: Record<string, RangeKey> = {
  'Last 24 Hours': '24h',
  'Last 7 Days': '7d',
  'Last 30 Days': '30d',
  'Last 90 Days': '90d',
};

interface ReportContent {
  summary: Record<string, string | number>;
  columns: string[];
  rows: (string | number | null)[][];
}

async function buildReportContent(
  db: Db,
  type: ReportType,
  range: RangeKey,
): Promise<ReportContent> {
  const w = windowFor(range);
  if (type === 'Activity') {
    const s = await computeAnalyticsSummary(db, range);
    const rows = await db.query<{
      day: string;
      uploads: string;
      allowed: string;
      blocked: string;
      review: string;
    }>(
      `WITH ${EFFECTIVE_DECISIONS_CTE}
       SELECT to_char(date_trunc('day', f.created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
              count(*) AS uploads,
              count(*) FILTER (WHERE eff.decision = 'ALLOW') AS allowed,
              count(*) FILTER (WHERE eff.decision = 'BLOCK') AS blocked,
              count(*) FILTER (WHERE eff.decision = 'QUARANTINE') AS review
         FROM files f LEFT JOIN eff ON eff.file_version_id = f.current_version_id
        WHERE f.created_at >= $1 GROUP BY 1 ORDER BY 1`,
      [w.start],
    );
    return {
      summary: {
        'Total uploads': s.metrics.totalUploads,
        'Clean files': s.metrics.cleanFiles,
        'Threats detected': s.metrics.threatsDetected,
        'Blocking rate (%)': s.metrics.blockingRate,
      },
      columns: ['Day (UTC)', 'Uploads', 'Allowed', 'Blocked', 'In review'],
      rows: rows.rows.map((r) => [
        r.day,
        Number(r.uploads),
        Number(r.allowed),
        Number(r.blocked),
        Number(r.review),
      ]),
    };
  }
  if (type === 'Security') {
    const rows = await db.query<{
      created_at: Date;
      display_filename: string;
      decision: string;
      primary_reason: string;
      risk_score: number;
      rule: string | null;
      sha: Buffer;
    }>(
      `WITH ${EFFECTIVE_DECISIONS_CTE}
       SELECT eff.created_at, f.display_filename, eff.decision, eff.primary_reason, eff.risk_score,
              eff.record->>'rule' AS rule, eff.bound_sha256 AS sha
         FROM eff JOIN file_versions fv ON fv.id = eff.file_version_id JOIN files f ON f.id = fv.file_id
        WHERE eff.created_at >= $1 ORDER BY eff.created_at DESC LIMIT 1000`,
      [w.start],
    );
    const byDecision = new Map<string, number>();
    for (const r of rows.rows) byDecision.set(r.decision, (byDecision.get(r.decision) ?? 0) + 1);
    return {
      summary: Object.fromEntries(
        ['ALLOW', 'BLOCK', 'QUARANTINE', 'ERROR'].map((d) => [
          `${d} decisions`,
          byDecision.get(d) ?? 0,
        ]),
      ),
      columns: [
        'Decided at (UTC)',
        'File',
        'Decision',
        'Rule',
        'Primary reason',
        'Risk',
        'SHA-256',
      ],
      rows: rows.rows.map((r) => [
        r.created_at.toISOString(),
        r.display_filename,
        r.decision,
        r.rule,
        r.primary_reason,
        r.risk_score,
        r.sha.toString('hex'),
      ]),
    };
  }
  if (type === 'Quarantine') {
    const rows = await db.query<{
      created_at: Date;
      display_filename: string;
      status: string;
      decision: string | null;
      reason: string | null;
    }>(
      `WITH ${EFFECTIVE_DECISIONS_CTE}
       SELECT f.created_at, f.display_filename, f.status::text, eff.decision::text, eff.primary_reason AS reason
         FROM files f LEFT JOIN eff ON eff.file_version_id = f.current_version_id
        WHERE f.status IN ('QUARANTINED','SCANNING','SCANNED','IN_REVIEW','BLOCKED','ERROR')
          AND f.deleted_at IS NULL AND f.created_at >= $1
        ORDER BY f.created_at DESC LIMIT 1000`,
      [w.start],
    );
    const byStatus = new Map<string, number>();
    for (const r of rows.rows) byStatus.set(r.status, (byStatus.get(r.status) ?? 0) + 1);
    return {
      summary: Object.fromEntries([...byStatus.entries()].map(([k, v]) => [`Status ${k}`, v])),
      columns: ['Uploaded (UTC)', 'File', 'Status', 'Decision', 'Reason'],
      rows: rows.rows.map((r) => [
        r.created_at.toISOString(),
        r.display_filename,
        r.status,
        r.decision,
        r.reason,
      ]),
    };
  }
  if (type === 'Storage') {
    const rows = await db.query<{
      created_at: Date;
      display_filename: string;
      size_bytes: string;
      sha: Buffer | null;
      enc_alg: string | null;
      storage_version_id: string;
    }>(
      `SELECT co.created_at, f.display_filename, co.size_bytes, co.sha256_plain AS sha, co.enc_alg, co.storage_version_id
         FROM cloud_objects co JOIN file_versions fv ON fv.id = co.file_version_id JOIN files f ON f.id = fv.file_id
        WHERE co.zone = 'clean' AND f.deleted_at IS NULL AND co.created_at >= $1
        ORDER BY co.created_at DESC LIMIT 1000`,
      [w.start],
    );
    const bytes = rows.rows.reduce((a, r) => a + Number(r.size_bytes), 0);
    return {
      summary: { 'Objects promoted': rows.rows.length, 'Bytes stored (ciphertext)': bytes },
      columns: [
        'Promoted (UTC)',
        'File',
        'Stored bytes',
        'Encryption',
        'Plaintext SHA-256',
        'Storage version',
      ],
      rows: rows.rows.map((r) => [
        r.created_at.toISOString(),
        r.display_filename,
        Number(r.size_bytes),
        r.enc_alg,
        r.sha ? r.sha.toString('hex') : null,
        r.storage_version_id,
      ]),
    };
  }
  // Audit
  const rows = await db.query<{
    seq: string;
    occurred_at: Date;
    actor_type: string;
    actor_id: string;
    action: string;
    event_hash: Buffer;
  }>(
    `SELECT seq, occurred_at, actor_type, actor_id, action, event_hash
       FROM audit_events WHERE occurred_at >= $1 ORDER BY seq DESC LIMIT 5000`,
    [w.start],
  );
  const byAction = new Map<string, number>();
  for (const r of rows.rows) byAction.set(r.action, (byAction.get(r.action) ?? 0) + 1);
  return {
    summary: { 'Events in period': rows.rows.length, 'Distinct actions': byAction.size },
    columns: ['Seq', 'Occurred (UTC)', 'Actor type', 'Actor', 'Action', 'Event hash'],
    rows: rows.rows.map((r) => [
      Number(r.seq),
      r.occurred_at.toISOString(),
      r.actor_type,
      r.actor_id,
      r.action,
      r.event_hash.toString('hex'),
    ]),
  };
}

function csvEscape(v: unknown): string {
  if (v === null || v === undefined) return '';
  let s = String(v);
  // Neutralise spreadsheet formula injection.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCsv(columns: string[], rows: unknown[][]): string {
  return (
    [columns.map(csvEscape).join(','), ...rows.map((r) => r.map(csvEscape).join(','))].join(
      '\r\n',
    ) + '\r\n'
  );
}

interface ReportRow {
  id: string;
  name: string;
  report_type: string;
  period: string;
  status: string;
  created_at: Date;
  content?: ReportContent;
  content_sha256?: Buffer | null;
  created_by_email?: string | null;
}

function reportItem(r: ReportRow) {
  return {
    id: r.id,
    name: r.name,
    type: r.report_type,
    period: r.period,
    generatedOn: utcDateTime(r.created_at, true),
    generatedAt: r.created_at.toISOString(),
    status: r.status,
    createdBy: r.created_by_email ?? null,
    downloadUrl: `/api/v1/reports/${r.id}/download`,
    viewUrl: `/api/v1/reports/${r.id}`,
  };
}

export async function analyticsRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/analytics/summary', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    return computeAnalyticsSummary(db, parseRange(q.range, '30d'));
  });

  app.get('/api/v1/reports', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const term = searchTerm(q);
    const type =
      typeof q.type === 'string' && (REPORT_TYPES as readonly string[]).includes(q.type)
        ? q.type
        : null;
    const where = `WHERE ($1::text IS NULL OR r.name ILIKE $1) AND ($2::text IS NULL OR r.report_type = $2)`;
    const total = await db.query<{ n: string }>(`SELECT count(*) AS n FROM reports r ${where}`, [
      term,
      type,
    ]);
    const rows = await db.query<ReportRow>(
      `SELECT r.id, r.name, r.report_type, r.period, r.status, r.created_at, u.email AS created_by_email
         FROM reports r LEFT JOIN users u ON u.id = r.created_by
         ${where} ORDER BY r.created_at DESC LIMIT $3 OFFSET $4`,
      [term, type, pageSize, offset],
    );
    const n = Number(total.rows[0]?.n ?? 0);
    return {
      reports: rows.rows.map(reportItem),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });

  app.post('/api/v1/reports/generate', { preHandler: g.read }, async (request, reply) => {
    const body = (request.body ?? {}) as { type?: unknown; period?: unknown };
    const type = body.type as ReportType;
    const period = String(body.period ?? '');
    if (!(REPORT_TYPES as readonly string[]).includes(String(type))) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        `type must be one of ${REPORT_TYPES.join(', ')}`,
      );
    }
    const range = PERIODS[period];
    if (!range) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        `period must be one of ${Object.keys(PERIODS).join(', ')}`,
      );
    }
    const w = windowFor(range);
    const content = await buildReportContent(db, type, range);
    const json = JSON.stringify(content);
    const sha = crypto.createHash('sha256').update(json).digest();
    const ins = await db.query<ReportRow>(
      `INSERT INTO reports (name, report_type, period, period_start, period_end, status, content, content_sha256, created_by)
       VALUES ($1, $2, $3, $4, $5, 'Completed', $6::jsonb, $7, $8)
       RETURNING id, name, report_type, period, status, created_at`,
      [REPORT_NAMES[type], type, period, w.start, w.end, json, sha, request.user!.id],
    );
    const row = ins.rows[0]!;
    await audit(
      db,
      request.user!.id,
      'report.generated',
      {},
      {
        reportId: row.id,
        type,
        period,
        contentSha256: sha.toString('hex'),
        rows: content.rows.length,
      },
    );
    return reply.status(201).send(reportItem({ ...row, created_by_email: request.user!.email }));
  });

  app.get('/api/v1/reports/:id', { preHandler: g.read }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid report id');
    const res = await db.query<ReportRow>(
      `SELECT r.*, u.email AS created_by_email FROM reports r LEFT JOIN users u ON u.id = r.created_by WHERE r.id = $1`,
      [id],
    );
    const r = res.rows[0];
    if (!r) return problem(request, reply, 404, 'Not Found', 'Report not found');
    return {
      ...reportItem(r),
      contentSha256: r.content_sha256 ? r.content_sha256.toString('hex') : null,
      content: {
        summary: r.content!.summary,
        columns: r.content!.columns,
        rows: r.content!.rows.slice(0, 50),
        totalRows: r.content!.rows.length,
      },
    };
  });

  app.get('/api/v1/reports/:id/download', { preHandler: g.read }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const format = String((request.query as Record<string, unknown>).format ?? 'csv').toLowerCase();
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid report id');
    const res = await db.query<ReportRow>(`SELECT * FROM reports WHERE id = $1`, [id]);
    const r = res.rows[0];
    if (!r) return problem(request, reply, 404, 'Not Found', 'Report not found');
    const base = `${r.name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${r.created_at.toISOString().slice(0, 10)}`;
    await audit(db, request.user!.id, 'report.downloaded', {}, { reportId: r.id, format });
    if (format === 'json') {
      reply.header('Content-Disposition', `attachment; filename="${base}.json"`);
      return reply.type('application/json').send({
        report: reportItem(r),
        contentSha256: r.content_sha256?.toString('hex') ?? null,
        content: r.content,
      });
    }
    const c = r.content!;
    const head = [
      ['Report', r.name],
      ['Type', r.report_type],
      ['Period', r.period],
      ['Generated (UTC)', r.created_at.toISOString()],
      ['Content SHA-256', r.content_sha256?.toString('hex') ?? ''],
      ...Object.entries(c.summary).map(([k, v]) => [k, v]),
    ];
    const csv = toCsv(['Field', 'Value'], head) + '\r\n' + toCsv(c.columns, c.rows);
    reply.header('Content-Disposition', `attachment; filename="${base}.csv"`);
    return reply.type('text/csv; charset=utf-8').send(csv);
  });
}

export { RANGE_LABEL, formatNumber };
