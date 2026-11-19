/**
 * System Audit Log (dashboard screen 5). Reads the hash-chained audit_events table.
 *   GET /api/v1/audit/metrics?range=24h|7d|30d|90d
 *   GET /api/v1/audit/logs?search=&severity=&category=&range=&page=&pageSize=
 *   GET /api/v1/audit/logs/:seq
 *   GET /api/v1/audit/export?format=csv|json&search=&severity=&range=
 * Chain verification and checkpoints stay in routes/audit.ts (GET /api/v1/audit/verify,
 * POST /api/v1/audit/checkpoints). Nothing here can write or alter audit events.
 */

import type { FastifyInstance } from 'fastify';
import { toCsv } from './analytics.js';
import {
  COLORS,
  type Db,
  fillDays,
  formatBytes,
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
  windowFor,
} from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
}

export const CATEGORY_SQL = `CASE
    WHEN ae.action LIKE 'upload_session.%' THEN 'File Upload'
    WHEN ae.action LIKE 'scan.%' THEN 'File Scan'
    WHEN ae.action = 'decision.created' AND ae.details->>'decision' IN ('BLOCK','QUARANTINE','ERROR') THEN 'Quarantine'
    WHEN ae.action IN ('FILE_PROMOTED', 'quarantine.released')
      OR (ae.action = 'decision.reviewed' AND ae.details->>'newDecision' = 'ALLOW') THEN 'File Release'
    WHEN ae.action LIKE 'user.%' THEN 'User/Login'
    ELSE 'Others' END`;

export const SEVERITY_SQL = `CASE
    WHEN ae.action IN ('PROMOTION_REJECTED', 'user.token_replay_detected', 'user.locked_out')
      OR (ae.action = 'decision.created' AND ae.details->>'decision' = 'BLOCK')
      OR (ae.action = 'decision.reviewed' AND ae.details->>'newDecision' = 'BLOCK')
      OR (ae.action LIKE 'storage.integrity%' AND (ae.details->>'ok' = 'false' OR COALESCE((ae.details->>'failed')::int, 0) > 0))
      THEN 'Critical'
    WHEN ae.action IN ('user.login_failure', 'upload_session.claim_failed', 'upload_session.aborted', 'upload_session.expired',
                       'api_key.auth_failure', 'api_key.revoked', 'FILE_DELETED', 'user.deleted', 'user.updated',
                       'decision.reviewed', 'settings.updated', 'settings.reset', 'scan.requeued', 'quarantine.released',
                       'policy.version_created')
      OR (ae.action = 'decision.created' AND ae.details->>'decision' IN ('QUARANTINE', 'ERROR'))
      THEN 'Warning'
    ELSE 'Info' END`;

const FAILED_ACTIONS = [
  'user.login_failure',
  'upload_session.claim_failed',
  'upload_session.aborted',
  'upload_session.expired',
  'api_key.auth_failure',
  'PROMOTION_REJECTED',
  'user.token_replay_detected',
];

const EVENT_LABELS: Record<string, string> = {
  'upload_session.created': 'Upload Session',
  'upload_session.authorized': 'Upload Authorized',
  'upload_session.claimed': 'Upload Claimed',
  'upload_session.completed': 'File Upload',
  'upload_session.claim_failed': 'Upload Rejected',
  'upload_session.aborted': 'Upload Aborted',
  'upload_session.expired': 'Upload Expired',
  'scan.completed': 'File Scan',
  'scan.requeued': 'Scan Re-queued',
  'decision.created': 'Security Decision',
  'decision.reviewed': 'Human Review',
  FILE_PROMOTED: 'File Release',
  PROMOTION_REJECTED: 'Promotion Rejected',
  FILE_DOWNLOADED: 'File Download',
  FILE_DELETED: 'File Deleted',
  'user.login_success': 'User Login',
  'user.login_failure': 'Login Failed',
  'user.locked_out': 'Account Locked',
  'user.logout': 'User Logout',
  'user.token_refreshed': 'Session Refreshed',
  'user.token_replay_detected': 'Token Replay',
  'user.created': 'User Created',
  'user.updated': 'User Updated',
  'user.deleted': 'User Deleted',
  'policy.created': 'Policy Created',
  'policy.version_created': 'Policy Updated',
  'settings.updated': 'Settings Updated',
  'settings.reset': 'Settings Reset',
  'api_key.created': 'API Key Created',
  'api_key.revoked': 'API Key Revoked',
  'api_key.auth_success': 'API Key Auth',
  'api_key.auth_failure': 'API Key Auth Failed',
  'application.created': 'Application Created',
  'audit.checkpoint_created': 'Audit Checkpoint',
  'report.generated': 'Report Generated',
  'report.downloaded': 'Report Downloaded',
  'storage.integrity_verified': 'Integrity Check',
  'storage.integrity_sweep': 'Integrity Sweep',
  'quarantine.released': 'Quarantine Release',
};

export function eventLabel(action: string): string {
  return (
    EVENT_LABELS[action] ??
    action
      .replace(/[._]+/g, ' ')
      .toLowerCase()
      .replace(/\b\w/g, (c) => c.toUpperCase())
  );
}

export function describeDetails(action: string, d: Record<string, unknown>): string {
  const s = (k: string) => (d[k] === undefined || d[k] === null ? '' : String(d[k]));
  switch (action) {
    case 'upload_session.completed':
      return d.size_bytes || d.sizeBytes
        ? `File uploaded (${formatBytes(Number(d.size_bytes ?? d.sizeBytes))})`
        : 'File uploaded to quarantine';
    case 'scan.completed':
      return `Scan completed – ${(d.outcomes as string[] | undefined)?.join(', ') || 'no findings'}`;
    case 'decision.created':
      return `Decision ${s('decision')} (rule ${s('rule')}, ${s('primaryReason')}, risk ${s('riskScore')})`;
    case 'decision.reviewed':
      return `${s('priorDecision')} → ${s('newDecision')} by ${s('reviewer')}`;
    case 'FILE_PROMOTED':
      return 'Encrypted and promoted to trusted storage';
    case 'PROMOTION_REJECTED':
      return `Promotion rejected (${s('reason') || s('outcome') || 'verification failed'})`;
    case 'user.login_success':
      return d.client_ip ? `Successful login (IP: ${s('client_ip')})` : 'Successful login';
    case 'user.login_failure':
      return `Login failed (${s('reason') || 'invalid credentials'})`;
    case 'user.created':
    case 'user.updated':
    case 'user.deleted':
      return (
        [s('email'), s('username'), s('role'), s('status')].filter(Boolean).join(' · ') ||
        eventLabel(action)
      );
    case 'settings.updated':
      return `Changed: ${((d.changed as string[]) ?? []).join(', ')}`;
    case 'storage.integrity_verified':
      return d.ok ? 'Integrity verified (SHA-256 + AEAD)' : `Integrity FAILED (${s('reason')})`;
    case 'report.generated':
      return `${s('type')} report, ${s('period')}`;
    default: {
      const keys = Object.keys(d).slice(0, 3);
      return keys.length
        ? keys
            .map((k) => `${k}: ${typeof d[k] === 'object' ? JSON.stringify(d[k]) : String(d[k])}`)
            .join(', ')
            .slice(0, 140)
        : '—';
    }
  }
}

interface LogRow {
  seq: string;
  id: string;
  occurred_at: Date;
  actor_type: string;
  actor_id: string;
  action: string;
  details: Record<string, unknown>;
  prev_hash: Buffer;
  event_hash: Buffer;
  file_name: string | null;
  user_name: string | null;
  app_name: string | null;
  category: string;
  severity: string;
}

const LOG_SELECT = `
  SELECT ae.seq, ae.id, ae.occurred_at, ae.actor_type, ae.actor_id, ae.action, ae.details, ae.prev_hash, ae.event_hash,
         f.display_filename AS file_name,
         COALESCE(u.username::text, split_part(u.email::text, '@', 1)) AS user_name,
         a.name AS app_name,
         ${CATEGORY_SQL} AS category,
         ${SEVERITY_SQL} AS severity
    FROM audit_events ae
    LEFT JOIN files f ON f.id = ae.file_id
    LEFT JOIN users u ON ae.actor_type = 'user' AND u.id::text = ae.actor_id
    LEFT JOIN applications a ON a.id = ae.application_id`;

function actorName(r: LogRow): string {
  if (r.actor_type === 'user') return r.user_name ?? r.actor_id.slice(0, 8);
  if (r.actor_type === 'api_key') return `api-key:${r.actor_id.slice(0, 8)}`;
  const svc = r.actor_id.split('-')[0] ?? r.actor_id;
  return svc === 'api_gateway' || svc === 'unknown' ? 'system' : svc;
}

function present(r: LogRow) {
  const d = r.details ?? {};
  return {
    id: String(r.seq),
    seq: Number(r.seq),
    time: utcDateTime(r.occurred_at),
    timestamp: r.occurred_at.toISOString(),
    user: actorName(r),
    actorType: r.actor_type,
    event: eventLabel(r.action),
    action: r.action,
    category: r.category,
    resource: r.file_name ?? (typeof d.email === 'string' ? d.email : null) ?? r.app_name ?? '—',
    details: describeDetails(r.action, d),
    severity: r.severity,
    eventHash: r.event_hash.toString('hex'),
    prevHash: r.prev_hash.toString('hex'),
    rawDetails: d,
  };
}

function filters(q: Record<string, unknown>) {
  const term = searchTerm(q);
  const sev =
    typeof q.severity === 'string' && ['Info', 'Warning', 'Critical'].includes(q.severity)
      ? q.severity
      : null;
  const cat = typeof q.category === 'string' && q.category !== 'All' ? q.category : null;
  const range = parseRange(q.range, '30d');
  const w = windowFor(range);
  const where = `WHERE ae.occurred_at >= $1
      AND ($2::text IS NULL OR ae.action ILIKE $2 OR ae.actor_id ILIKE $2 OR f.display_filename ILIKE $2
           OR u.email::text ILIKE $2 OR u.username::text ILIKE $2 OR ae.details::text ILIKE $2)
      AND ($3::text IS NULL OR ${SEVERITY_SQL} = $3)
      AND ($4::text IS NULL OR ${CATEGORY_SQL} = $4)`;
  return { where, params: [w.start, term, sev, cat] as unknown[] };
}

export async function auditLogRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/audit/metrics', { preHandler: g.audit }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const w = windowFor(parseRange(q.range, '7d'));
    const agg = await db.query<{
      total: string;
      total_prev: string;
      users: string;
      users_prev: string;
      security: string;
      security_prev: string;
      failed: string;
      failed_prev: string;
    }>(
      `SELECT count(*) FILTER (WHERE ae.occurred_at >= $1) AS total,
              count(*) FILTER (WHERE ae.occurred_at <  $1) AS total_prev,
              count(*) FILTER (WHERE ae.occurred_at >= $1 AND ae.actor_type = 'user') AS users,
              count(*) FILTER (WHERE ae.occurred_at <  $1 AND ae.actor_type = 'user') AS users_prev,
              count(*) FILTER (WHERE ae.occurred_at >= $1 AND ${SEVERITY_SQL} <> 'Info') AS security,
              count(*) FILTER (WHERE ae.occurred_at <  $1 AND ${SEVERITY_SQL} <> 'Info') AS security_prev,
              count(*) FILTER (WHERE ae.occurred_at >= $1 AND ae.action = ANY($3)) AS failed,
              count(*) FILTER (WHERE ae.occurred_at <  $1 AND ae.action = ANY($3)) AS failed_prev
         FROM audit_events ae WHERE ae.occurred_at >= $2`,
      [w.start, w.prevStart, FAILED_ACTIONS],
    );
    const a = agg.rows[0]!;
    const n = (x: string) => Number(x);
    const daily = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', occurred_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM audit_events WHERE occurred_at >= $1 GROUP BY 1`,
      [w.start],
    );
    const series = fillDays(daily.rows, Math.min(Math.max(w.days, 7), 30));
    const peak = series.reduce((m, p) => Math.max(m, p.value), 0);
    const cats = await db.query<{ category: string; n: string }>(
      `SELECT ${CATEGORY_SQL} AS category, count(*) AS n FROM audit_events ae WHERE ae.occurred_at >= $1 GROUP BY 1`,
      [w.start],
    );
    const sev = await db.query<{ severity: string; n: string }>(
      `SELECT ${SEVERITY_SQL} AS severity, count(*) AS n FROM audit_events ae WHERE ae.occurred_at >= $1 GROUP BY 1`,
      [w.start],
    );
    const total = n(a.total);
    const catMap = new Map(cats.rows.map((r) => [r.category, Number(r.n)]));
    const sevMap = new Map(sev.rows.map((r) => [r.severity, Number(r.n)]));
    const catOrder: [string, string][] = [
      ['File Upload', COLORS.lime],
      ['File Scan', COLORS.lime2],
      ['Quarantine', COLORS.olive2],
      ['File Release', COLORS.moss],
      ['User/Login', COLORS.light],
      ['Others', COLORS.slate],
    ];
    const head = await db.query<{ seq: string; event_hash: Buffer }>(
      `SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`,
    );
    const cp = await db.query<{ last_seq: string; created_at: Date }>(
      `SELECT last_seq, created_at FROM audit_checkpoints ORDER BY last_seq DESC LIMIT 1`,
    );

    return {
      range: w.key,
      metrics: {
        totalEvents: total,
        userActivities: n(a.users),
        securityEvents: n(a.security),
        failedOperations: n(a.failed),
        totalEventsChange: pctChange(total, n(a.total_prev)),
        userActivitiesChange: pctChange(n(a.users), n(a.users_prev)),
        securityEventsChange: pctChange(n(a.security), n(a.security_prev)),
        failedOperationsChange: pctChange(n(a.failed), n(a.failed_prev)),
      },
      activityTrend: {
        heroValue: formatNumber(total),
        peakValue: peak,
        peakLabel: formatNumber(peak),
        data: series,
        yTicks: niceTicks(peak),
      },
      categoriesDistribution: {
        centerValue: formatNumber(total),
        centerLabel: 'Events',
        segments: catOrder.map(([label, color]) => ({
          label,
          count: catMap.get(label) ?? 0,
          value: pct(catMap.get(label) ?? 0, total),
          color,
        })),
      },
      severityDistribution: {
        bars: (
          [
            ['Info', COLORS.lime],
            ['Warning', COLORS.amber],
            ['Critical', COLORS.red],
          ] as const
        ).map(([label, color]) => ({
          label,
          value: sevMap.get(label) ?? 0,
          percentage: `${pct(sevMap.get(label) ?? 0, total)}%`,
          color,
        })),
      },
      chain: {
        headSeq: head.rows[0] ? Number(head.rows[0].seq) : 0,
        headHash: head.rows[0] ? head.rows[0].event_hash.toString('hex') : null,
        lastCheckpointSeq: cp.rows[0] ? Number(cp.rows[0].last_seq) : null,
        lastCheckpointAt: cp.rows[0] ? cp.rows[0].created_at.toISOString() : null,
      },
    };
  });

  app.get('/api/v1/audit/logs', { preHandler: g.audit }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const { where, params } = filters(q);
    const total = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM audit_events ae
         LEFT JOIN files f ON f.id = ae.file_id
         LEFT JOIN users u ON ae.actor_type = 'user' AND u.id::text = ae.actor_id ${where}`,
      params,
    );
    const rows = await db.query<LogRow>(
      `${LOG_SELECT} ${where} ORDER BY ae.seq DESC LIMIT $5 OFFSET $6`,
      [...params, pageSize, offset],
    );
    const n = Number(total.rows[0]?.n ?? 0);
    return {
      logs: rows.rows.map(present),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });

  app.get('/api/v1/audit/logs/:seq', { preHandler: g.audit }, async (request, reply) => {
    const { seq } = request.params as { seq: string };
    if (!/^\d{1,18}$/.test(seq))
      return problem(request, reply, 400, 'Validation Error', 'Invalid sequence number');
    const rows = await db.query<LogRow>(`${LOG_SELECT} WHERE ae.seq = $1`, [seq]);
    if (!rows.rows[0]) return problem(request, reply, 404, 'Not Found', 'Audit event not found');
    return present(rows.rows[0]);
  });

  app.get('/api/v1/audit/export', { preHandler: g.audit }, async (request, reply) => {
    const q = request.query as Record<string, unknown>;
    const format = String(q.format ?? 'csv').toLowerCase();
    const { where, params } = filters(q);
    const rows = await db.query<LogRow>(
      `${LOG_SELECT} ${where} ORDER BY ae.seq ASC LIMIT 10000`,
      params,
    );
    const items = rows.rows.map(present);
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    await db.query(`SELECT audit_append('user', $1, 'audit.exported', '{}'::jsonb, $2::jsonb)`, [
      request.user!.id,
      JSON.stringify({ format, rows: items.length }),
    ]);
    if (format === 'json') {
      reply.header('Content-Disposition', `attachment; filename="sug-audit-${stamp}.json"`);
      return reply
        .type('application/json')
        .send({ exportedAt: new Date().toISOString(), count: items.length, events: items });
    }
    const csv = toCsv(
      [
        'Seq',
        'Occurred (UTC)',
        'Actor type',
        'User',
        'Action',
        'Event',
        'Category',
        'Severity',
        'Resource',
        'Details',
        'Prev hash',
        'Event hash',
      ],
      items.map((i) => [
        i.seq,
        i.timestamp,
        i.actorType,
        i.user,
        i.action,
        i.event,
        i.category,
        i.severity,
        i.resource,
        i.details,
        i.prevHash,
        i.eventHash,
      ]),
    );
    reply.header('Content-Disposition', `attachment; filename="sug-audit-${stamp}.csv"`);
    return reply.type('text/csv; charset=utf-8').send(csv);
  });
}
