/**
 * Threat Detection (dashboard screen 3).
 *   GET  /api/v1/threats/metrics?timeframe=Today|Week|Month
 *   GET  /api/v1/scans?search=&riskLevel=&decision=&timeframe=&page=&pageSize=
 *   GET  /api/v1/scans/rescannable       (files eligible for a re-scan)
 *   POST /api/v1/scans/rescan            { fileId }  — re-queues a scan job
 *
 * Re-scans are only allowed for files that have no decision yet or whose decision is ERROR.
 * BLOCK / QUARANTINE outcomes can only change through human review, never by re-scanning.
 */

import type { FastifyInstance } from 'fastify';
import {
  EFFECTIVE_DECISIONS_CTE,
  LATEST_SCAN_CTE,
  type Db,
  type RangeKey,
  audit,
  bucketSeries,
  describeFinding,
  fillDays,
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
  totalPages,
  utcTime,
  utcDateTime,
  UUID_RE,
  windowFor,
} from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
}

const TIMEFRAMES: Record<string, RangeKey> = { Today: '24h', Week: '7d', Month: '30d' };

function chip(engine: 'ClamAV' | 'YARA-X' | 'Archive', outcome: string | undefined) {
  if (!outcome) return { engine, status: 'none' as const, label: engine };
  const status =
    outcome === 'PASS'
      ? 'pass'
      : outcome === 'FAIL'
        ? 'fail'
        : outcome === 'SKIPPED'
          ? 'none'
          : 'warn';
  return { engine, status: status as 'pass' | 'fail' | 'warn' | 'none', label: engine, outcome };
}

export interface FindingRow {
  check_id: string;
  engine: string;
  engine_version: string | null;
  signature_version: string | null;
  outcome: string;
  reason_code: string | null;
  severity: string;
  confidence: string;
  evidence: unknown;
  duration_ms: number | null;
  created_at: Date;
  scanned_sha256: Buffer;
  scanned_storage_version_id: string;
  scanned_size: string;
}

export async function findingsByVersion(
  db: Db,
  versionIds: string[],
): Promise<Map<string, FindingRow[]>> {
  const map = new Map<string, FindingRow[]>();
  if (versionIds.length === 0) return map;
  const res = await db.query<FindingRow & { file_version_id: string }>(
    `SELECT DISTINCT ON (sr.file_version_id, sr.check_id) sr.*
       FROM scan_results sr
      WHERE sr.file_version_id = ANY($1::uuid[])
      ORDER BY sr.file_version_id, sr.check_id, sr.created_at DESC`,
    [versionIds],
  );
  for (const r of res.rows) {
    const list = map.get(r.file_version_id) ?? [];
    list.push(r);
    map.set(r.file_version_id, list);
  }
  return map;
}

export async function threatsRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/threats/metrics', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const tf = typeof q.timeframe === 'string' && TIMEFRAMES[q.timeframe] ? q.timeframe : 'Week';
    const w = windowFor(TIMEFRAMES[tf]!);

    const k = await db.query<{
      scanned: string;
      scanned_prev: string;
      threats: string;
      threats_prev: string;
      yara: string;
      yara_prev: string;
      malware: string;
      malware_prev: string;
    }>(
      `SELECT
         (SELECT count(DISTINCT file_version_id) FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= $1) AS scanned,
         (SELECT count(DISTINCT file_version_id) FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= $2 AND finished_at < $1) AS scanned_prev,
         (SELECT count(DISTINCT file_version_id) FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $1) AS threats,
         (SELECT count(DISTINCT file_version_id) FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $2 AND created_at < $1) AS threats_prev,
         (SELECT count(*) FROM scan_results WHERE check_id = 'scanner.yara' AND outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $1) AS yara,
         (SELECT count(*) FROM scan_results WHERE check_id = 'scanner.yara' AND outcome IN ('FAIL','SUSPICIOUS') AND created_at >= $2 AND created_at < $1) AS yara_prev,
         (SELECT count(*) FROM scan_results WHERE check_id = 'scanner.clamav' AND outcome = 'FAIL' AND created_at >= $1) AS malware,
         (SELECT count(*) FROM scan_results WHERE check_id = 'scanner.clamav' AND outcome = 'FAIL' AND created_at >= $2 AND created_at < $1) AS malware_prev`,
      [w.start, w.prevStart],
    );
    const m = k.rows[0]!;
    const n = (x: string) => Number(x);

    const scansDaily = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= now() - interval '7 days' GROUP BY 1`,
    );
    const bars = fillDays(scansDaily.rows, 7);
    let peakIndex = 0;
    bars.forEach((b, i) => {
      if (b.value > bars[peakIndex]!.value) peakIndex = i;
    });
    const peakPrev = peakIndex > 0 ? bars[peakIndex - 1]!.value : 0;
    const peakLabel =
      bars[peakIndex]!.value === 0
        ? '0'
        : peakPrev > 0
          ? pctChange(bars[peakIndex]!.value, peakPrev)
          : formatNumber(bars[peakIndex]!.value);

    const trendDays = Math.max(7, w.days);
    const tScanned = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= now() - ($1::int * interval '1 day') GROUP BY 1`,
      [trendDays],
    );
    const tThreats = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(DISTINCT file_version_id) AS n
         FROM scan_results WHERE outcome IN ('FAIL','SUSPICIOUS') AND created_at >= now() - ($1::int * interval '1 day') GROUP BY 1`,
      [trendDays],
    );
    const scanned = n(m.scanned);
    const threats = n(m.threats);

    return {
      timeframe: tf,
      metrics: {
        filesScanned: scanned,
        threatsDetected: threats,
        yaraMatches: n(m.yara),
        malwareDetected: n(m.malware),
        filesScannedChange: pctChange(scanned, n(m.scanned_prev)),
        threatsDetectedChange: pctChange(threats, n(m.threats_prev)),
        yaraMatchesChange: pctChange(n(m.yara), n(m.yara_prev)),
        malwareDetectedChange: pctChange(n(m.malware), n(m.malware_prev)),
      },
      detectionRate: {
        ratePercent: pct(threats, scanned, 2),
        ratioLabel: `${formatNumber(threats)} / ${formatNumber(scanned)}`,
        floatingPill: `${pct(threats, scanned, 2).toFixed(2)}%`,
      },
      sevenDayResults: { bars, peakIndex, peakLabel },
      threatTrend: {
        timeframe: tf,
        filesScanned: bucketSeries(fillDays(tScanned.rows, trendDays), 10),
        threatsDetected: bucketSeries(fillDays(tThreats.rows, trendDays), 10),
        // Change vs the previous window when there is one; otherwise the plain count of threats.
        peakLabel:
          n(m.threats_prev) > 0
            ? pctChange(threats, n(m.threats_prev))
            : `${formatNumber(threats)} ${threats === 1 ? 'threat' : 'threats'}`,
      },
    };
  });

  app.get('/api/v1/scans', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const term = searchTerm(q);
    const allTime = q.timeframe === 'All Time' || q.timeframe === undefined;
    const tf =
      typeof q.timeframe === 'string' && TIMEFRAMES[q.timeframe] ? TIMEFRAMES[q.timeframe]! : '90d';
    const w = allTime ? { ...windowFor('90d'), start: new Date(0) } : windowFor(tf);
    const decision =
      typeof q.decision === 'string' &&
      ['ALLOW', 'BLOCK', 'QUARANTINE', 'ERROR', 'PENDING'].includes(q.decision.toUpperCase())
        ? q.decision.toUpperCase()
        : null;
    const risk =
      typeof q.riskLevel === 'string' && ['Low', 'Medium', 'High'].includes(q.riskLevel)
        ? q.riskLevel
        : null;
    const riskSql = `CASE WHEN eff.decision IN ('BLOCK','ERROR') OR eff.risk_score >= 75 THEN 'High'
                          WHEN eff.risk_score >= 25 THEN 'Medium' ELSE 'Low' END`;

    const base = `WITH ${EFFECTIVE_DECISIONS_CTE}, ${LATEST_SCAN_CTE}
      SELECT f.id AS file_id, f.display_filename, f.status::text AS file_status, fv.id AS file_version_id,
             fv.sha256_ingest, ls.status::text AS scan_status, COALESCE(ls.finished_at, ls.created_at) AS scan_time,
             eff.decision::text AS decision, eff.risk_score, eff.primary_reason
        FROM files f
        JOIN file_versions fv ON fv.id = f.current_version_id
        JOIN ls ON ls.file_version_id = fv.id
        LEFT JOIN eff ON eff.file_version_id = fv.id
       WHERE f.deleted_at IS NULL
         AND COALESCE(ls.finished_at, ls.created_at) >= $1
         AND ($2::text IS NULL OR f.display_filename ILIKE $2 OR encode(fv.sha256_ingest, 'hex') ILIKE $2
              OR upper(right(replace(f.id::text, '-', ''), 8)) ILIKE upper(replace(replace($2, '#FL-', ''), 'FL-', '')))
         AND ($3::text IS NULL OR ($3 = 'PENDING' AND eff.decision IS NULL) OR eff.decision::text = $3)
         AND ($4::text IS NULL OR (eff.decision IS NOT NULL AND ${riskSql} = $4))`;
    const params = [w.start, term, decision, risk];
    const total = await db.query<{ n: string }>(`SELECT count(*) AS n FROM (${base}) t`, params);
    const rows = await db.query<{
      file_id: string;
      display_filename: string;
      file_status: string;
      file_version_id: string;
      sha256_ingest: Buffer;
      scan_status: string;
      scan_time: Date;
      decision: string | null;
      risk_score: number | null;
      primary_reason: string | null;
    }>(`${base} ORDER BY scan_time DESC LIMIT $5 OFFSET $6`, [...params, pageSize, offset]);
    const findings = await findingsByVersion(
      db,
      rows.rows.map((r) => r.file_version_id),
    );
    const n = Number(total.rows[0]?.n ?? 0);

    return {
      results: rows.rows.map((r) => {
        const f = findings.get(r.file_version_id) ?? [];
        const by = (id: string) => f.find((x) => x.check_id === id)?.outcome;
        const scanning = r.scan_status === 'QUEUED' || r.scan_status === 'RUNNING';
        return {
          id: r.file_id,
          fileId: `#${shortId('FL', r.file_id)}`,
          time: utcTime(r.scan_time),
          timestamp: new Date(r.scan_time).toISOString(),
          fileName: r.display_filename,
          scannerResults: [
            chip('ClamAV', by('scanner.clamav')),
            chip('YARA-X', by('scanner.yara')),
            chip(
              'Archive',
              by('scanner.archive.entries') === 'FAIL' || by('scanner.ooxml.entries') === 'FAIL'
                ? 'FAIL'
                : by('scanner.archive'),
            ),
          ],
          overallFinding: scanning ? 'Scanning…' : describeFinding(f, r.decision, r.primary_reason),
          riskLevel: r.decision ? riskLevel(r.risk_score, r.decision) : null,
          decision: r.decision ?? 'PENDING',
          scanStatus: r.scan_status,
          sha256: hex(r.sha256_ingest),
        };
      }),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });

  app.get('/api/v1/scans/rescannable', { preHandler: g.operate }, async () => {
    const res = await db.query<{
      id: string;
      display_filename: string;
      status: string;
      created_at: Date;
      scan_status: string | null;
    }>(
      `WITH ${LATEST_SCAN_CTE}
       SELECT f.id, f.display_filename, f.status::text, f.created_at, ls.status::text AS scan_status
         FROM files f JOIN ls ON ls.file_version_id = f.current_version_id
        WHERE f.deleted_at IS NULL AND f.status IN ('QUARANTINED', 'ERROR')
          AND ls.status NOT IN ('QUEUED', 'RUNNING')
        ORDER BY f.created_at DESC LIMIT 50`,
    );
    return {
      files: res.rows.map((r) => ({
        id: r.id,
        fileId: `#${shortId('FL', r.id)}`,
        fileName: r.display_filename,
        status: r.status,
        lastScan: r.scan_status,
        uploaded: utcDateTime(r.created_at),
      })),
    };
  });

  app.post('/api/v1/scans/rescan', { preHandler: g.operate }, async (request, reply) => {
    const b = (request.body ?? {}) as { fileId?: unknown };
    const fileId = String(b.fileId ?? '');
    if (!UUID_RE.test(fileId))
      return problem(request, reply, 400, 'Validation Error', 'fileId must be a file UUID');
    const res = await db.query<{
      status: string;
      current_version_id: string;
      application_id: string;
      scan_status: string | null;
    }>(
      `WITH ${LATEST_SCAN_CTE}
       SELECT f.status::text, f.current_version_id, f.application_id, ls.status::text AS scan_status
         FROM files f LEFT JOIN ls ON ls.file_version_id = f.current_version_id
        WHERE f.id = $1 AND f.deleted_at IS NULL`,
      [fileId],
    );
    const row = res.rows[0];
    if (!row) return problem(request, reply, 404, 'Not Found', 'File not found');
    if (!['QUARANTINED', 'ERROR'].includes(row.status)) {
      return problem(
        request,
        reply,
        409,
        'Conflict',
        `A ${row.status} file cannot be re-scanned; BLOCK and QUARANTINE outcomes change only through human review`,
      );
    }
    if (row.scan_status === 'QUEUED' || row.scan_status === 'RUNNING') {
      return problem(
        request,
        reply,
        409,
        'Conflict',
        'A scan is already queued or running for this file',
      );
    }
    try {
      const ins = await db.query<{ id: string }>(
        `INSERT INTO scan_jobs (file_version_id, status) VALUES ($1, 'QUEUED') RETURNING id`,
        [row.current_version_id],
      );
      await audit(
        db,
        request.user!.id,
        'scan.requeued',
        {
          application_id: row.application_id,
          file_id: fileId,
          file_version_id: row.current_version_id,
        },
        {
          scanJobId: ins.rows[0]!.id,
          previousStatus: row.status,
          previousScan: row.scan_status,
        },
      );
      if (row.status === 'ERROR') {
        await db.query(
          `UPDATE files SET status = 'QUARANTINED' WHERE id = $1 AND status = 'ERROR'`,
          [fileId],
        );
      }
      return reply.status(202).send({ scanJobId: ins.rows[0]!.id, status: 'QUEUED', fileId });
    } catch (err) {
      if ((err as { code?: string }).code === '23505') {
        return problem(
          request,
          reply,
          409,
          'Conflict',
          'A scan is already queued or running for this file',
        );
      }
      throw err;
    }
  });
}

/** Full forensic view of a file: identity, scan jobs, findings, decision chain. Shared by screens. */
export async function fileInspection(
  db: Db,
  fileId: string,
  reply: import('fastify').FastifyReply,
  request: import('fastify').FastifyRequest,
) {
  const fr = await db.query<{
    id: string;
    display_filename: string;
    status: string;
    created_at: Date;
    application_id: string;
    app_name: string;
    file_version_id: string;
    bucket: string;
    object_key: string;
    storage_version_id: string;
    sha256_ingest: Buffer;
    size_bytes: string;
    declared_mime: string;
    policy_version: number | null;
  }>(
    `SELECT f.id, f.display_filename, f.status::text, f.created_at, f.application_id, a.name AS app_name,
            fv.id AS file_version_id, fv.bucket, fv.object_key, fv.storage_version_id, fv.sha256_ingest, fv.size_bytes,
            us.declared_mime, sp.version AS policy_version
       FROM files f
       JOIN applications a ON a.id = f.application_id
       JOIN file_versions fv ON fv.id = f.current_version_id
       JOIN upload_sessions us ON us.id = f.upload_session_id
       LEFT JOIN security_policies sp ON sp.id = us.policy_id
      WHERE f.id = $1`,
    [fileId],
  );
  const f = fr.rows[0];
  if (!f) return problem(request, reply, 404, 'Not Found', 'File not found');
  const findings = await db.query<FindingRow>(
    `SELECT DISTINCT ON (check_id) * FROM scan_results WHERE file_version_id = $1 ORDER BY check_id, created_at DESC`,
    [f.file_version_id],
  );
  const jobs = await db.query<{
    id: string;
    status: string;
    attempts: number;
    created_at: Date;
    finished_at: Date | null;
    last_error: string | null;
  }>(
    `SELECT id, status::text, attempts, created_at, finished_at, last_error FROM scan_jobs WHERE file_version_id = $1 ORDER BY created_at DESC`,
    [f.file_version_id],
  );
  const decisions = await db.query<{
    id: string;
    decision: string;
    primary_reason: string;
    risk_score: number;
    severity: string;
    decided_by: string;
    created_at: Date;
    supersedes_id: string | null;
    rule: string | null;
    superseded: boolean;
  }>(
    `SELECT sd.id, sd.decision::text, sd.primary_reason, sd.risk_score, sd.severity::text, sd.decided_by, sd.created_at,
            sd.supersedes_id, sd.record->>'rule' AS rule,
            EXISTS (SELECT 1 FROM security_decisions s2 WHERE s2.supersedes_id = sd.id) AS superseded
       FROM security_decisions sd WHERE sd.file_version_id = $1 ORDER BY sd.created_at DESC`,
    [f.file_version_id],
  );
  const clean = await db.query<{
    storage_version_id: string;
    enc_alg: string | null;
    created_at: Date;
    bucket: string;
  }>(
    `SELECT storage_version_id, enc_alg, created_at, bucket FROM cloud_objects WHERE file_version_id = $1 AND zone = 'clean'`,
    [f.file_version_id],
  );
  const effective = decisions.rows.find((d) => !d.superseded) ?? null;
  return {
    id: f.id,
    fileId: `#${shortId('FL', f.id)}`,
    fileName: f.display_filename,
    status: f.status,
    application: { id: f.application_id, name: f.app_name },
    uploadedAt: f.created_at.toISOString(),
    declaredMime: f.declared_mime,
    sizeBytes: Number(f.size_bytes),
    policyVersion: f.policy_version,
    identity: {
      bucket: f.bucket,
      objectKey: f.object_key,
      storageVersionId: f.storage_version_id,
      sha256: hex(f.sha256_ingest),
      sizeBytes: Number(f.size_bytes),
    },
    scanJobs: jobs.rows.map((j) => ({
      id: j.id,
      status: j.status,
      attempts: j.attempts,
      createdAt: j.created_at.toISOString(),
      finishedAt: j.finished_at?.toISOString() ?? null,
      lastError: j.last_error,
    })),
    findings: findings.rows.map((r) => ({
      checkId: r.check_id,
      engine: r.engine,
      engineVersion: r.engine_version,
      signatureVersion: r.signature_version,
      outcome: r.outcome,
      reasonCode: r.reason_code,
      severity: r.severity,
      confidence: r.confidence,
      evidence: r.evidence,
      durationMs: r.duration_ms,
      scannedAt: r.created_at.toISOString(),
      boundToCurrentVersion:
        r.scanned_storage_version_id === f.storage_version_id &&
        hex(r.scanned_sha256) === hex(f.sha256_ingest),
    })),
    decisions: decisions.rows.map((d) => ({
      id: d.id,
      decision: d.decision,
      rule: d.rule,
      primaryReason: d.primary_reason,
      riskScore: d.risk_score,
      severity: d.severity,
      decidedBy: d.decided_by,
      decidedAt: d.created_at.toISOString(),
      supersedesId: d.supersedes_id,
      superseded: d.superseded,
    })),
    effectiveDecision: effective
      ? {
          id: effective.id,
          decision: effective.decision,
          riskScore: effective.risk_score,
          primaryReason: effective.primary_reason,
          riskLevel: riskLevel(effective.risk_score, effective.decision),
        }
      : null,
    overallFinding: describeFinding(
      findings.rows,
      effective?.decision ?? null,
      effective?.primary_reason ?? null,
    ),
    trustedObject: clean.rows[0]
      ? {
          bucket: clean.rows[0].bucket,
          storageVersionId: clean.rows[0].storage_version_id,
          encryption: clean.rows[0].enc_alg,
          promotedAt: clean.rows[0].created_at.toISOString(),
        }
      : null,
  };
}
