/**
 * Overview, Upload Center and File Explorer data (dashboard screens built before P31).
 *   GET  /api/v1/dashboard/overview
 *   GET  /api/v1/dashboard/applications
 *   GET  /api/v1/dashboard/files?search=&status=&decision=&fileType=&dateRange=&page=&pageSize=
 *   GET  /api/v1/dashboard/files/metrics
 *   GET  /api/v1/dashboard/files/:id            (row shape used by the tables)
 *   GET  /api/v1/dashboard/files/:id/inspection (identity, scan jobs, findings, decision chain)
 *   POST /api/v1/dashboard/uploads              { applicationId?, filename, declaredSize, declaredMime }
 *        → issues a normal single-use upload session for the selected application; the browser
 *          then streams the bytes with PUT /api/v1/upload/:sessionId using the upload token, so a
 *          dashboard upload follows exactly the same quarantine → scan → decision → promotion path.
 */

import type { FastifyInstance } from 'fastify';
import type { UploadSessionService } from '../upload/session-service.js';
import { findingsByVersion, fileInspection } from './threats.js';
import {
  EFFECTIVE_DECISIONS_CTE,
  RANGE_LABEL,
  parseRange,
  windowFor,
  LATEST_SCAN_CTE,
  type Db,
  audit,
  bucketSeries,
  describeFinding,
  extOf,
  fillDays,
  formatBytes,
  formatNumber,
  guards,
  hex,
  pageParams,
  pct,
  pctChange,
  problem,
  riskLevel,
  searchTerm,
  shortId,
  shortSha,
  totalPages,
  utcTime,
  UUID_RE,
} from './common.js';
import { getSettingValue } from './settings.js';
import { SEVERITY_SQL, eventLabel, describeDetails } from './audit-log.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
  jwtPrivateKeyPem: string;
  uploadSessionService: UploadSessionService;
}

const FILE_SELECT = `WITH ${EFFECTIVE_DECISIONS_CTE}, ${LATEST_SCAN_CTE}
  SELECT f.id, f.display_filename, f.status::text AS status, f.created_at, f.application_id, a.name AS app_name,
         fv.id AS file_version_id, fv.size_bytes, fv.sha256_ingest, fv.storage_version_id,
         us.declared_mime, ls.status::text AS scan_status,
         eff.id AS decision_id, eff.decision::text AS decision, eff.risk_score, eff.primary_reason, eff.severity::text AS dec_severity,
         co.storage_version_id AS clean_version_id
    FROM files f
    JOIN applications a ON a.id = f.application_id
    JOIN file_versions fv ON fv.id = f.current_version_id
    JOIN upload_sessions us ON us.id = f.upload_session_id
    LEFT JOIN ls ON ls.file_version_id = fv.id
    LEFT JOIN eff ON eff.file_version_id = fv.id
    LEFT JOIN cloud_objects co ON co.file_version_id = fv.id AND co.zone = 'clean'`;

interface FileRow {
  id: string;
  display_filename: string;
  status: string;
  created_at: Date;
  application_id: string;
  app_name: string;
  file_version_id: string;
  size_bytes: string;
  sha256_ingest: Buffer;
  storage_version_id: string;
  declared_mime: string;
  scan_status: string | null;
  decision_id: string | null;
  decision: string | null;
  risk_score: number | null;
  primary_reason: string | null;
  dec_severity: string | null;
  clean_version_id: string | null;
}

function typeCategory(name: string): string {
  const e = extOf(name);
  if (e === 'pdf') return 'pdf';
  if (e === 'com') return 'com';
  if (e === 'exe' || e === 'dll' || e === 'msi') return 'exe';
  if (['zip', 'rar', '7z', 'tar', 'gz', 'tgz'].includes(e)) return 'zip';
  if (['doc', 'docx', 'odt', 'rtf', 'txt'].includes(e)) return 'doc';
  if (['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(e)) return 'png';
  if (['xls', 'xlsx', 'csv'].includes(e)) return 'xlsx';
  return 'other';
}

function lifecycle(status: string): 'Promoted' | 'Blocked' | 'Quarantined' | 'Deleted' {
  if (status === 'PROMOTED') return 'Promoted';
  if (status === 'BLOCKED') return 'Blocked';
  if (status === 'DELETED') return 'Deleted';
  return 'Quarantined';
}

export function presentFile(r: FileRow, findings: Parameters<typeof describeFinding>[0]) {
  const sha = hex(r.sha256_ingest);
  const scanning = r.scan_status === 'QUEUED' || r.scan_status === 'RUNNING';
  const bad = findings.filter((f) => f.outcome === 'FAIL' || f.outcome === 'SUSPICIOUS');
  const label = scanning ? 'Scanning…' : describeFinding(findings, r.decision, r.primary_reason);
  const outcome =
    scanning || !r.decision
      ? r.scan_status === 'DEAD' || r.scan_status === 'FAILED'
        ? 'Error'
        : 'Pending'
      : r.decision === 'ERROR'
        ? 'Error'
        : bad.some((f) => f.check_id === 'scanner.clamav' && f.outcome === 'FAIL')
          ? 'Malware'
          : bad.length > 0 || r.decision === 'QUARANTINE'
            ? 'Suspicious'
            : r.decision === 'BLOCK'
              ? 'Malware'
              : 'Clean';
  const engines = findings
    .filter((f) => ['scanner.clamav', 'scanner.yara', 'scanner.archive'].includes(f.check_id))
    .map((f) => `${f.check_id.replace('scanner.', '')}: ${f.outcome}`)
    .join(', ');
  return {
    id: r.id,
    fileId: `#${shortId('FL', r.id)}`,
    name: r.display_filename,
    fileType: typeCategory(r.display_filename),
    sizeBytes: Number(r.size_bytes),
    formattedSize: formatBytes(Number(r.size_bytes)),
    sha256: sha,
    sha256Short: shortSha(sha),
    uploadedAt: r.created_at.toISOString(),
    formattedTime: utcTime(r.created_at),
    scanResult: {
      outcome,
      label,
      engineDetails: engines || undefined,
      severity: r.dec_severity ?? undefined,
    },
    decision: (r.decision ?? 'PENDING') as string,
    status: lifecycle(r.status),
    lifecycleStatus: r.status,
    scanStatus: r.scan_status,
    mimeType: r.declared_mime,
    applicationId: r.application_id,
    applicationName: r.app_name,
    fileVersionId: r.file_version_id,
    storageVersionId: r.storage_version_id,
    cleanStorageVersionId: r.clean_version_id ?? undefined,
    storageZone: r.clean_version_id ? 'clean' : 'quarantine',
    riskScore: r.risk_score ?? undefined,
    riskLevel: r.decision ? riskLevel(r.risk_score, r.decision) : null,
    decisionId: r.decision_id,
  };
}

async function hydrate(db: Db, rows: FileRow[]) {
  const findings = await findingsByVersion(
    db,
    rows.map((r) => r.file_version_id),
  );
  return rows.map((r) => presentFile(r, findings.get(r.file_version_id) ?? []));
}

const DATE_RANGES: Record<string, number> = {
  Today: 1,
  'Last 7 Days': 7,
  'Last 30 Days': 30,
  'Last 90 Days': 90,
};

export async function dashboardFilesRoutes(app: FastifyInstance, opts: Opts) {
  const { db, uploadSessionService } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/dashboard/me', { preHandler: g.read }, async (request) => {
    const r = await db.query<{
      id: string;
      email: string;
      role: string;
      display_name: string | null;
      username: string | null;
      last_login_at: Date | null;
    }>(`SELECT id, email, role, display_name, username, last_login_at FROM users WHERE id = $1`, [
      request.user!.id,
    ]);
    const u = r.rows[0];
    const local = (u?.email ?? request.user!.email).split('@')[0] ?? '';
    const name =
      u?.display_name ??
      local
        .split(/[._-]+/)
        .filter(Boolean)
        .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
        .join(' ');
    return {
      id: request.user!.id,
      email: request.user!.email,
      role: request.user!.role,
      name,
      username: u?.username ?? local,
      lastLoginAt: u?.last_login_at?.toISOString() ?? null,
    };
  });

  /** Header bell: critical/warning audit events and unresolved system events of the last 24 h. */
  app.get('/api/v1/dashboard/notifications', { preHandler: g.read }, async () => {
    const audit = await db.query<{
      seq: string;
      occurred_at: Date;
      action: string;
      details: Record<string, unknown>;
      file_name: string | null;
      severity: string;
    }>(
      `SELECT ae.seq, ae.occurred_at, ae.action, ae.details, f.display_filename AS file_name, ${SEVERITY_SQL} AS severity
         FROM audit_events ae LEFT JOIN files f ON f.id = ae.file_id
        WHERE ae.occurred_at >= now() - interval '24 hours' AND ${SEVERITY_SQL} <> 'Info'
        ORDER BY ae.seq DESC LIMIT 8`,
    );
    const sys = await db.query<{
      id: string;
      occurred_at: Date;
      component: string;
      event: string;
      details: string;
      severity: string;
    }>(
      `SELECT id, occurred_at, component, event, details, severity FROM system_events
        WHERE status = 'Monitoring' OR (occurred_at >= now() - interval '24 hours' AND severity <> 'Info')
        ORDER BY occurred_at DESC LIMIT 4`,
    );
    const items = [
      ...sys.rows.map((e) => ({
        id: `sys-${e.id}`,
        title: `${e.component}: ${e.event}`,
        detail: e.details,
        severity: e.severity,
        at: e.occurred_at.toISOString(),
        href: '/health',
      })),
      ...audit.rows.map((e) => ({
        id: `audit-${e.seq}`,
        title: eventLabel(e.action),
        detail: e.file_name
          ? `${e.file_name} — ${describeDetails(e.action, e.details ?? {})}`
          : describeDetails(e.action, e.details ?? {}),
        severity: e.severity,
        at: e.occurred_at.toISOString(),
        href: e.action.startsWith('decision') ? '/quarantine' : '/audit',
      })),
    ]
      .sort((a, b) => b.at.localeCompare(a.at))
      .slice(0, 10);
    return { items, count: items.length };
  });

  app.get('/api/v1/dashboard/applications', { preHandler: g.read }, async () => {
    const apps = await db.query<{
      id: string;
      name: string;
      is_active: boolean;
      version: number | null;
      keys: string;
    }>(
      `SELECT a.id, a.name, a.is_active, sp.version,
              (SELECT count(*) FROM api_keys k WHERE k.application_id = a.id AND k.revoked_at IS NULL
                 AND (k.expires_at IS NULL OR k.expires_at > now()) AND 'upload' = ANY(k.scopes)) AS keys
         FROM applications a LEFT JOIN security_policies sp ON sp.id = a.active_policy_id
        ORDER BY a.created_at ASC`,
    );
    const preferred = (await getSettingValue(db, 'settings.application_id')) as string | null;
    return {
      applications: apps.rows.map((a) => ({
        id: a.id,
        name: a.name,
        isActive: a.is_active,
        policyVersion: a.version,
        canUpload: a.is_active && a.version !== null && Number(a.keys) > 0,
      })),
      defaultApplicationId:
        apps.rows.find((a) => a.id === preferred)?.id ??
        apps.rows.find((a) => a.is_active && a.version !== null && Number(a.keys) > 0)?.id ??
        null,
    };
  });

  app.get('/api/v1/dashboard/files/metrics', { preHandler: g.read }, async () => {
    const r = await db.query<Record<string, string>>(
      `SELECT count(*) FILTER (WHERE status <> 'DELETED') AS total,
              count(*) FILTER (WHERE status = 'PROMOTED') AS clean,
              count(*) FILTER (WHERE status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR')) AS quarantined,
              count(*) FILTER (WHERE status = 'BLOCKED') AS blocked,
              count(*) FILTER (WHERE status <> 'DELETED' AND created_at >= now() - interval '7 days') AS total_7,
              count(*) FILTER (WHERE status <> 'DELETED' AND created_at >= now() - interval '14 days' AND created_at < now() - interval '7 days') AS total_p,
              count(*) FILTER (WHERE status = 'PROMOTED' AND created_at >= now() - interval '7 days') AS clean_7,
              count(*) FILTER (WHERE status = 'PROMOTED' AND created_at >= now() - interval '14 days' AND created_at < now() - interval '7 days') AS clean_p,
              count(*) FILTER (WHERE status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR') AND created_at >= now() - interval '7 days') AS q_7,
              count(*) FILTER (WHERE status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR') AND created_at >= now() - interval '14 days' AND created_at < now() - interval '7 days') AS q_p,
              count(*) FILTER (WHERE status = 'BLOCKED' AND created_at >= now() - interval '7 days') AS b_7,
              count(*) FILTER (WHERE status = 'BLOCKED' AND created_at >= now() - interval '14 days' AND created_at < now() - interval '7 days') AS b_p
         FROM files WHERE deleted_at IS NULL AND current_version_id IS NOT NULL`,
    );
    const x = r.rows[0]!;
    const n = (k: string) => Number(x[k] ?? 0);
    return {
      totalFiles: n('total'),
      cleanFiles: n('clean'),
      quarantinedFiles: n('quarantined'),
      blockedFiles: n('blocked'),
      totalChange: pctChange(n('total_7'), n('total_p')),
      cleanChange: pctChange(n('clean_7'), n('clean_p')),
      quarantinedChange: pctChange(n('q_7'), n('q_p')),
      blockedChange: pctChange(n('b_7'), n('b_p')),
      changeBasis: 'New files in the last 7 days vs the previous 7 days',
    };
  });

  app.get('/api/v1/dashboard/files', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const term = searchTerm(q);
    const statusMap: Record<string, string[]> = {
      Promoted: ['PROMOTED'],
      Blocked: ['BLOCKED'],
      // Same definition as every "Quarantined" figure in the console: held in the quarantine
      // zone (never promoted), including files blocked by a decision. "Blocked" is a subset.
      Quarantined: [
        'QUARANTINED',
        'SCANNING',
        'SCANNED',
        'PROMOTING',
        'IN_REVIEW',
        'BLOCKED',
        'ERROR',
      ],
    };
    const statuses = typeof q.status === 'string' ? (statusMap[q.status] ?? null) : null;
    const decision =
      typeof q.decision === 'string' &&
      ['ALLOW', 'BLOCK', 'QUARANTINE', 'ERROR', 'PENDING'].includes(q.decision)
        ? q.decision
        : null;
    const ft =
      typeof q.fileType === 'string' && q.fileType !== 'All' ? q.fileType.toLowerCase() : null;
    const days = typeof q.dateRange === 'string' ? (DATE_RANGES[q.dateRange] ?? null) : null;
    const where = `WHERE t.status <> 'DELETED'
        AND ($1::text IS NULL OR t.display_filename ILIKE $1 OR encode(t.sha256_ingest, 'hex') ILIKE $1
             OR upper(right(replace(t.id::text, '-', ''), 8)) ILIKE upper(replace(replace(replace($1, '#FL-', ''), 'FL-', ''), '#', '')))
        AND ($2::text[] IS NULL OR t.status = ANY($2))
        AND ($3::text IS NULL OR ($3 = 'PENDING' AND t.decision IS NULL) OR t.decision = $3)
        AND ($4::int IS NULL OR t.created_at >= now() - ($4::int * interval '1 day'))`;
    const params = [term, statuses, decision, days];
    // File-type filtering is computed in SQL from the extension (same buckets as the UI).
    const typeSql = ft
      ? `AND (CASE
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) = 'pdf' THEN 'pdf'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) = 'com' THEN 'com'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) IN ('exe','dll','msi') THEN 'exe'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) IN ('zip','rar','7z','tar','gz','tgz') THEN 'zip'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) IN ('doc','docx','odt','rtf','txt') THEN 'doc'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) IN ('png','jpg','jpeg','gif','webp') THEN 'png'
            WHEN lower(substring(t.display_filename from '\\.([^.]+)$')) IN ('xls','xlsx','csv') THEN 'xlsx'
            ELSE 'other' END) = $5`
      : `AND $5::text IS NULL`;
    const total = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM (${FILE_SELECT}) t ${where} ${typeSql}`,
      [...params, ft],
    );
    const rows = await db.query<FileRow>(
      `SELECT * FROM (${FILE_SELECT}) t ${where} ${typeSql} ORDER BY t.created_at DESC LIMIT $6 OFFSET $7`,
      [...params, ft, pageSize, offset],
    );
    const n = Number(total.rows[0]?.n ?? 0);
    return {
      files: await hydrate(db, rows.rows),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });

  app.get('/api/v1/dashboard/files/:id', { preHandler: g.read }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid file id');
    const rows = await db.query<FileRow>(`SELECT * FROM (${FILE_SELECT}) t WHERE t.id = $1`, [id]);
    if (!rows.rows[0]) return problem(request, reply, 404, 'Not Found', 'File not found');
    return (await hydrate(db, rows.rows))[0];
  });

  app.get(
    '/api/v1/dashboard/files/:id/inspection',
    { preHandler: g.read },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      if (!UUID_RE.test(id))
        return problem(request, reply, 400, 'Validation Error', 'Invalid file id');
      return fileInspection(db, id, reply, request);
    },
  );

  app.post('/api/v1/dashboard/uploads', { preHandler: g.operate }, async (request, reply) => {
    const b = (request.body ?? {}) as Record<string, unknown>;
    const filename = typeof b.filename === 'string' ? b.filename : '';
    const declaredSize = Number(b.declaredSize);
    const declaredMime =
      typeof b.declaredMime === 'string' && b.declaredMime
        ? b.declaredMime
        : 'application/octet-stream';
    if (!filename || filename.length > 255)
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'filename is required (max 255 characters)',
      );
    if (!Number.isInteger(declaredSize) || declaredSize <= 0)
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'declaredSize must be a positive integer',
      );
    if (declaredMime.length > 127)
      return problem(request, reply, 400, 'Validation Error', 'declaredMime is too long');

    const appId =
      typeof b.applicationId === 'string' && UUID_RE.test(b.applicationId)
        ? b.applicationId
        : ((await getSettingValue(db, 'settings.application_id')) as string | null);
    const keyRes = await db.query<{
      application_id: string;
      api_key_id: string;
      key_prefix: string;
      scopes: string[];
      app_active: boolean;
    }>(
      `SELECT a.id AS application_id, k.id AS api_key_id, k.key_prefix, k.scopes, a.is_active AS app_active
         FROM applications a
         JOIN api_keys k ON k.application_id = a.id
        WHERE ($1::uuid IS NULL OR a.id = $1) AND a.is_active AND a.active_policy_id IS NOT NULL
          AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()) AND 'upload' = ANY(k.scopes)
        ORDER BY (a.id = $1) DESC NULLS LAST, a.created_at ASC, k.created_at DESC
        LIMIT 1`,
      [appId],
    );
    const key = keyRes.rows[0];
    if (!key) {
      return problem(
        request,
        reply,
        409,
        'Conflict',
        'No active application with an upload API key and an active policy is available. Run the bootstrap script or create one first.',
      );
    }
    try {
      const session = await uploadSessionService.createSession({
        app: {
          applicationId: key.application_id,
          apiKeyId: key.api_key_id,
          keyPrefix: key.key_prefix,
          scopes: key.scopes,
        },
        filename,
        declaredSize,
        declaredMime,
        declaredSha256:
          typeof b.declaredSha256 === 'string' && /^[0-9a-f]{64}$/i.test(b.declaredSha256)
            ? b.declaredSha256
            : undefined,
        clientRef: `dashboard-user:${request.user!.id}`,
        clientIp: request.ip,
        requestId: request.id,
        jwtPrivateKeyPem: opts.jwtPrivateKeyPem,
      });
      await audit(
        db,
        request.user!.id,
        'upload_session.requested_by_user',
        { application_id: key.application_id },
        {
          sessionId: session.sessionId,
          filename,
          declaredSize,
          declaredMime,
        },
      );
      return reply.status(201).send({ ...session, applicationId: key.application_id });
    } catch (err) {
      const status =
        typeof (err as { statusCode?: unknown }).statusCode === 'number'
          ? (err as { statusCode: number }).statusCode
          : 500;
      if (status >= 500 && status !== 503) throw err;
      return problem(
        request,
        reply,
        status,
        status === 503 ? 'Service Unavailable' : 'Upload Rejected',
        (err as Error).message,
      );
    }
  });

  app.get('/api/v1/dashboard/overview', { preHandler: g.read }, async (request) => {
    // KPI cards and the scan-success gauge follow the header range (default 30 days); the
    // change badges compare with the window of the same length right before it.
    const w = windowFor(parseRange((request.query as Record<string, unknown>).range, '30d'));
    const k = await db.query<Record<string, string>>(
      `SELECT
         (SELECT count(*) FROM files WHERE current_version_id IS NOT NULL AND created_at >= $1) AS uploads,
         (SELECT count(*) FROM files WHERE current_version_id IS NOT NULL AND created_at >= $2 AND created_at < $1) AS uploads_p,
         (SELECT count(DISTINCT file_version_id) FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $1) AS threats,
         (SELECT count(DISTINCT file_version_id) FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $2 AND created_at < $1) AS threats_p,
         (SELECT count(*) FROM files WHERE deleted_at IS NULL AND current_version_id IS NOT NULL AND status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR')) AS quarantined,
         (SELECT count(*) FROM files WHERE deleted_at IS NULL AND current_version_id IS NOT NULL AND status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR') AND created_at >= $1) AS quarantined_in,
         (SELECT count(*) FROM files WHERE deleted_at IS NULL AND current_version_id IS NOT NULL AND status IN ('QUARANTINED','SCANNING','SCANNED','PROMOTING','IN_REVIEW','BLOCKED','ERROR') AND created_at >= $2 AND created_at < $1) AS quarantined_p,
         (SELECT count(*) FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= $1) AS scans_ok,
         (SELECT count(*) FROM scan_jobs WHERE status IN ('SUCCEEDED','DEAD','FAILED') AND COALESCE(finished_at, created_at) >= $1) AS scans_done`,
      [w.start, w.prevStart],
    );
    const x = k.rows[0]!;
    const n = (key: string) => Number(x[key] ?? 0);

    const monthly = await db.query<{ m: string; n: string }>(
      `SELECT to_char(date_trunc('month', created_at AT TIME ZONE 'UTC'), 'YYYY-MM') AS m, count(*) AS n
         FROM files WHERE current_version_id IS NOT NULL AND created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') - interval '6 months' GROUP BY 1`,
    );
    const MONTHS = [
      'Jan',
      'Feb',
      'Mar',
      'Apr',
      'May',
      'Jun',
      'Jul',
      'Aug',
      'Sep',
      'Oct',
      'Nov',
      'Dec',
    ];
    const now = new Date();
    const months = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
      const key = d.toISOString().slice(0, 7);
      months.push({
        label: MONTHS[d.getUTCMonth()]!,
        value: Number(monthly.rows.find((r) => r.m === key)?.n ?? 0),
      });
    }

    const trendFor = async (days: number, points: number) => {
      const s = await db.query<{ day: string; n: string }>(
        `SELECT to_char(date_trunc('day', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
           FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= now() - ($1::int * interval '1 day') GROUP BY 1`,
        [days],
      );
      const t = await db.query<{ day: string; n: string }>(
        `SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(DISTINCT file_version_id) AS n
           FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= now() - ($1::int * interval '1 day') GROUP BY 1`,
        [days],
      );
      return {
        scanned: bucketSeries(fillDays(s.rows, days), points),
        threats: bucketSeries(fillDays(t.rows, days), points),
      };
    };
    const hourly = async () => {
      const s = await db.query<{ h: number; n: string }>(
        `SELECT extract(hour FROM finished_at AT TIME ZONE 'UTC')::int AS h, count(*) AS n FROM scan_jobs
          WHERE status = 'SUCCEEDED' AND finished_at >= now() - interval '24 hours' GROUP BY 1`,
      );
      const t = await db.query<{ h: number; n: string }>(
        `SELECT extract(hour FROM created_at AT TIME ZONE 'UTC')::int AS h, count(DISTINCT file_version_id) AS n FROM scan_results
          WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= now() - interval '24 hours' GROUP BY 1`,
      );
      const hours = Array.from(
        { length: 8 },
        (_, i) => (now.getUTCHours() - (7 - i) * 3 + 24) % 24,
      );
      const sumBlock = (rows: { h: number; n: string }[], end: number) =>
        rows
          .filter((r) => [end, (end + 23) % 24, (end + 22) % 24].includes(r.h))
          .reduce((a, r) => a + Number(r.n), 0);
      return {
        scanned: hours.map((h) => ({
          label: `${String(h).padStart(2, '0')}:00`,
          value: sumBlock(s.rows, h),
        })),
        threats: hours.map((h) => ({
          label: `${String(h).padStart(2, '0')}:00`,
          value: sumBlock(t.rows, h),
        })),
      };
    };

    // Pipeline operations per day: finished scans + decisions + promotions (clean objects written).
    const ops = await db.query<{ day: string; n: string }>(
      `SELECT day, sum(n) AS n FROM (
           SELECT to_char(date_trunc('day', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
             FROM scan_jobs WHERE finished_at >= now() - interval '32 days' GROUP BY 1
           UNION ALL
           SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD'), count(*)
             FROM security_decisions WHERE created_at >= now() - interval '32 days' GROUP BY 1
           UNION ALL
           SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD'), count(*)
             FROM cloud_objects WHERE zone = 'clean' AND created_at >= now() - interval '32 days' GROUP BY 1) u GROUP BY day`,
    );
    const opsSeries = fillDays(ops.rows, 32);

    const recent = await db.query<FileRow>(
      `SELECT * FROM (${FILE_SELECT}) t WHERE t.status <> 'DELETED' ORDER BY t.created_at DESC LIMIT 8`,
    );
    const recentFiles = await hydrate(db, recent.rows);

    return {
      kpis: {
        totalUploads: n('uploads'),
        totalUploadsChange: pctChange(n('uploads'), n('uploads_p')),
        threatsDetected: n('threats'),
        threatsDetectedChange: pctChange(n('threats'), n('threats_p')),
        quarantinedFiles: n('quarantined'),
        quarantinedFilesChange: pctChange(n('quarantined_in'), n('quarantined_p')),
        periodLabel: RANGE_LABEL[w.key],
      },
      scanSuccess: {
        rate: pct(n('scans_ok'), n('scans_done')),
        successCount: n('scans_ok'),
        totalCount: n('scans_done'),
      },
      uploadActivity: { months, total: months.reduce((a, m) => a + m.value, 0) },
      scanTrend: {
        Day: await hourly(),
        Week: await trendFor(7, 7),
        Month: await trendFor(30, 10),
      },
      processingOperations: {
        total: opsSeries.reduce((a, p) => a + p.value, 0),
        totalLabel: formatNumber(opsSeries.reduce((a, p) => a + p.value, 0)),
        series: opsSeries,
      },
      recentEvents: recentFiles.map((f) => ({
        id: f.id,
        time: f.formattedTime,
        fileId: f.fileId,
        fileName: f.name,
        fileSize: f.formattedSize,
        mimeType: f.mimeType,
        sha256: f.sha256,
        decision: f.decision,
        status:
          f.decision === 'ALLOW'
            ? 'Clean'
            : f.decision === 'BLOCK'
              ? 'Threat'
              : f.decision === 'PENDING'
                ? 'Pending'
                : f.decision === 'ERROR'
                  ? 'Error'
                  : 'Review',
        finding: f.scanResult.label,
      })),
    };
  });
}
