/**
 * Trusted Storage (dashboard screen 4) — only objects that went through exact-artifact promotion.
 *   GET  /api/v1/storage/metrics
 *   GET  /api/v1/storage/files?search=&fileType=&page=&pageSize=
 *   POST /api/v1/storage/files/:id/verify   re-fetches the clean object by version, checks the
 *                                           ciphertext SHA-256, decrypts with AAD binding and
 *                                           checks the plaintext SHA-256; result is recorded.
 *   POST /api/v1/storage/verify-all         same check for every trusted object (max 200)
 *
 * Nothing here writes to the clean bucket: new trusted objects only appear through
 * quarantine → scan → decision → promotion.
 */

import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { StorageProvider } from '@sug/storage';
import { decryptBuffer, type KeyProvider } from '@sug/crypto';
import {
  COLORS,
  type Db,
  audit,
  extOf,
  fileCategory,
  fillDays,
  bucketSeries,
  formatBytes,
  formatNumber,
  guards,
  hex,
  pageParams,
  pct,
  pctChange,
  problem,
  searchTerm,
  shortId,
  shortSha,
  totalPages,
  utcTime,
  utcDateTime,
  UUID_RE,
} from './common.js';
import { getSettingValue } from './settings.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
  storageProvider: StorageProvider;
  keyProvider: KeyProvider;
}

interface CleanRow {
  file_id: string;
  application_id: string;
  display_filename: string;
  file_version_id: string;
  version_no: number;
  quarantine_version_id: string;
  plain_size: string;
  sha256_ingest: Buffer;
  cloud_object_id: string;
  bucket: string;
  object_key: string;
  clean_version_id: string;
  stored_size: string;
  sha256_plain: Buffer | null;
  sha256_cipher: Buffer | null;
  kek_id: string | null;
  enc_alg: string | null;
  promoted_at: Date;
  last_check_ok: boolean | null;
  last_check_at: Date | null;
  version_count: string;
}

const CLEAN_SELECT = `
  SELECT f.id AS file_id, f.application_id, f.display_filename, fv.id AS file_version_id, fv.version_no,
         fv.storage_version_id AS quarantine_version_id, fv.size_bytes AS plain_size, fv.sha256_ingest,
         co.id AS cloud_object_id, co.bucket, co.object_key, co.storage_version_id AS clean_version_id,
         co.size_bytes AS stored_size, co.sha256_plain, co.sha256_cipher, co.kek_id, co.enc_alg,
         co.created_at AS promoted_at,
         ic.ok AS last_check_ok, ic.verified_at AS last_check_at,
         (SELECT count(*) FROM file_versions v2 WHERE v2.file_id = f.id) AS version_count
    FROM cloud_objects co
    JOIN file_versions fv ON fv.id = co.file_version_id
    JOIN files f ON f.id = fv.file_id
    LEFT JOIN LATERAL (
      SELECT ok, verified_at FROM integrity_checks i WHERE i.cloud_object_id = co.id ORDER BY verified_at DESC LIMIT 1
    ) ic ON true
   WHERE co.zone = 'clean' AND f.deleted_at IS NULL AND f.status = 'PROMOTED'`;

const TYPE_FILTER: Record<string, string[]> = {
  pdf: ['pdf'],
  doc: ['doc', 'docx', 'odt', 'rtf', 'txt'],
  xlsx: ['xls', 'xlsx', 'csv', 'ods'],
  zip: ['zip', 'rar', '7z', 'tar', 'gz', 'tgz'],
  png: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'],
};

function present(r: CleanRow) {
  const sha = hex(r.sha256_plain ?? r.sha256_ingest);
  return {
    id: r.file_id,
    fileId: `#${shortId('FL', r.file_id)}`,
    fileName: r.display_filename,
    fileType: fileCategory(r.display_filename),
    extension: extOf(r.display_filename),
    sizeBytes: Number(r.plain_size),
    formattedSize: formatBytes(Number(r.plain_size)),
    storedBytes: Number(r.stored_size),
    versions: `v${r.version_no}`,
    versionCount: Number(r.version_count),
    encryption: r.enc_alg ?? 'unknown',
    sha256: sha,
    sha256Short: shortSha(sha),
    integrityVerified: r.last_check_ok,
    integrityCheckedAt: r.last_check_at ? r.last_check_at.toISOString() : null,
    uploadedTime: utcTime(r.promoted_at),
    promotedAt: utcDateTime(r.promoted_at),
    cleanStorageVersionId: r.clean_version_id,
    quarantineStorageVersionId: r.quarantine_version_id,
  };
}

export async function verifyCleanObject(
  db: Db,
  storageProvider: StorageProvider,
  keyProvider: KeyProvider,
  r: CleanRow,
  userId: string | null,
): Promise<{ ok: boolean; reason: string }> {
  let ok = false;
  let reason = '';
  try {
    const got = await storageProvider.getByVersion({
      bucket: r.bucket,
      key: r.object_key,
      versionId: r.clean_version_id,
    });
    const chunks: Buffer[] = [];
    for await (const c of got.body) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const cipher = Buffer.concat(chunks);
    const cipherSha = crypto.createHash('sha256').update(cipher).digest('hex');
    if (r.sha256_cipher && cipherSha !== hex(r.sha256_cipher)) {
      reason = 'CIPHERTEXT_HASH_MISMATCH';
    } else {
      const plainSha = hex(r.sha256_plain ?? r.sha256_ingest);
      const plain = await decryptBuffer(cipher, {
        keyProvider,
        aad: {
          appId: r.application_id,
          fileId: r.file_id,
          storageVersionId: r.quarantine_version_id,
          sha256Plaintext: plainSha,
        },
        keyReference: r.kek_id ?? undefined,
      });
      const got2 = crypto.createHash('sha256').update(plain).digest('hex');
      plain.fill(0);
      if (got2 !== plainSha) reason = 'PLAINTEXT_HASH_MISMATCH';
      else if (plain.length !== 0 && Number(r.plain_size) !== plain.length)
        reason = 'SIZE_MISMATCH';
      else {
        ok = true;
        reason = 'VERIFIED';
      }
    }
  } catch (err) {
    const msg = (err as Error).message ?? '';
    reason = /auth|tag|decrypt/i.test(msg) ? 'DECRYPTION_AUTH_FAILED' : 'STORAGE_READ_FAILED';
  }
  await db.query(
    `INSERT INTO integrity_checks (cloud_object_id, ok, reason, verified_by) VALUES ($1, $2, $3, $4)`,
    [r.cloud_object_id, ok, reason, userId],
  );
  return { ok, reason };
}

export async function storageRoutes(app: FastifyInstance, opts: Opts) {
  const { db, storageProvider, keyProvider } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/storage/metrics', { preHandler: g.read }, async (request) => {
    const trendQ = (request.query as Record<string, unknown>).trend;
    const trendDays = trendQ === 'Month' ? 30 : 7;
    const agg = await db.query<{
      files: string;
      files_prev: string;
      stored: string;
      versions: string;
      versions_prev: string;
      verified: string;
      failed: string;
      checked: string;
    }>(
      `WITH c AS (${CLEAN_SELECT})
       SELECT count(*) AS files,
              count(*) FILTER (WHERE promoted_at < now() - interval '7 days') AS files_prev,
              COALESCE(sum(stored_size), 0) AS stored,
              COALESCE(sum(version_count), 0) AS versions,
              COALESCE(sum(version_count) FILTER (WHERE promoted_at < now() - interval '7 days'), 0) AS versions_prev,
              count(*) FILTER (WHERE last_check_ok IS TRUE) AS verified,
              count(*) FILTER (WHERE last_check_ok IS FALSE) AS failed,
              count(*) FILTER (WHERE last_check_ok IS NOT NULL) AS checked
         FROM c`,
    );
    const a = agg.rows[0]!;
    const files = Number(a.files);
    const stored = Number(a.stored);
    const quota = Number((await getSettingValue(db, 'storage.quota_bytes')) as number);
    const usedPct = pct(stored, quota, 1);

    const daily = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', co.created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM cloud_objects co WHERE co.zone = 'clean' AND co.created_at >= now() - ($1::int * interval '1 day') GROUP BY 1`,
      [trendDays],
    );
    const bars = bucketSeries(fillDays(daily.rows, trendDays), 10);
    let peakIndex = 0;
    bars.forEach((b, i) => {
      if (b.value > bars[peakIndex]!.value) peakIndex = i;
    });
    const prevBar = peakIndex > 0 ? bars[peakIndex - 1]!.value : 0;

    const types = await db.query<{ display_filename: string }>(
      `WITH c AS (${CLEAN_SELECT}) SELECT display_filename FROM c`,
    );
    const buckets = { PDF: 0, DOCX: 0, XLSX: 0, ZIP: 0, Others: 0 };
    for (const t of types.rows) {
      const c = fileCategory(t.display_filename);
      if (c === 'pdf') buckets.PDF++;
      else if (c === 'doc') buckets.DOCX++;
      else if (c === 'xlsx') buckets.XLSX++;
      else if (c === 'zip') buckets.ZIP++;
      else buckets.Others++;
    }
    const typeColors = [COLORS.lime, COLORS.lime2, COLORS.olive, COLORS.moss, COLORS.slate];
    const GB = 1024 ** 3;

    return {
      metrics: {
        trustedFiles: files,
        storageUsedBytes: stored,
        storageUsedGb: Number((stored / GB).toFixed(3)),
        storageUsedLabel: formatBytes(stored),
        storageUsedPercent: usedPct,
        totalVersions: Number(a.versions),
        integrityVerifiedCount: Number(a.verified),
        integrityFailedCount: Number(a.failed),
        integrityCheckedCount: Number(a.checked),
        integrityVerifiedPercent: pct(Number(a.verified), files, 0),
        trustedFilesChange: pctChange(files, Number(a.files_prev)),
        totalVersionsChange: pctChange(Number(a.versions), Number(a.versions_prev)),
      },
      usageGauge: {
        usedBytes: stored,
        quotaBytes: quota,
        usedGb: Number((stored / GB).toFixed(3)),
        capacityGb: Number((quota / GB).toFixed(2)),
        usedLabel: formatBytes(stored),
        capacityLabel: formatBytes(quota),
        availableLabel: formatBytes(Math.max(0, quota - stored)),
        usedPercent: usedPct,
        pillText: `${usedPct}% Used`,
        availableGb: Number((Math.max(0, quota - stored) / GB).toFixed(3)),
      },
      uploadTrend: {
        bars,
        peakIndex,
        peakLabel:
          bars[peakIndex]!.value === 0
            ? '0'
            : prevBar > 0
              ? pctChange(bars[peakIndex]!.value, prevBar)
              : formatNumber(bars[peakIndex]!.value),
      },
      fileTypeDistribution: {
        totalFiles: formatNumber(files),
        centerLabel: 'Files',
        segments: Object.entries(buckets).map(([label, count], i) => ({
          label,
          count,
          value: pct(count, files),
          color: typeColors[i]!,
        })),
      },
    };
  });

  app.get('/api/v1/storage/files', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const term = searchTerm(q);
    const ft = typeof q.fileType === 'string' ? q.fileType.toLowerCase() : '';
    const tfDays: Record<string, number> = { Today: 1, Week: 7, Month: 30 };
    const days = typeof q.timeframe === 'string' ? (tfDays[q.timeframe] ?? null) : null;
    const exts = TYPE_FILTER[ft] ?? null;
    const others = ft === 'other' || ft === 'others';
    const allKnown = Object.values(TYPE_FILTER).flat();
    const where = `WHERE ($1::text IS NULL OR c.display_filename ILIKE $1 OR encode(c.sha256_ingest, 'hex') ILIKE $1
                          OR upper(right(replace(c.file_id::text, '-', ''), 8)) ILIKE upper(replace(replace($1, '#FL-', ''), 'FL-', '')))
                     AND ($2::text[] IS NULL OR lower(substring(c.display_filename from '\\.([^.]+)$')) = ANY($2))
                     AND (NOT $3::boolean OR lower(COALESCE(substring(c.display_filename from '\\.([^.]+)$'), '')) <> ALL($4))
                     AND ($7::int IS NULL OR c.promoted_at >= now() - ($7::int * interval '1 day'))`;
    const params = [term, exts, others, allKnown];
    const total = await db.query<{ n: string }>(
      `WITH c AS (${CLEAN_SELECT}) SELECT count(*) AS n FROM c ${where.replace('$7::int', '$5::int').replace('($7::int', '($5::int')}`,
      [...params, days],
    );
    const rows = await db.query<CleanRow>(
      `WITH c AS (${CLEAN_SELECT}) SELECT * FROM c ${where} ORDER BY promoted_at DESC LIMIT $5 OFFSET $6`,
      [...params, pageSize, offset, days],
    );
    const n = Number(total.rows[0]?.n ?? 0);
    return {
      files: rows.rows.map(present),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });

  app.post('/api/v1/storage/files/:id/verify', { preHandler: g.read }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid file id');
    const res = await db.query<CleanRow>(
      `WITH c AS (${CLEAN_SELECT}) SELECT * FROM c WHERE c.file_id = $1`,
      [id],
    );
    const row = res.rows[0];
    if (!row)
      return problem(request, reply, 404, 'Not Found', 'Trusted object not found for this file');
    const result = await verifyCleanObject(db, storageProvider, keyProvider, row, request.user!.id);
    await audit(
      db,
      request.user!.id,
      'storage.integrity_verified',
      {
        application_id: row.application_id,
        file_id: row.file_id,
        file_version_id: row.file_version_id,
      },
      {
        ok: result.ok,
        reason: result.reason,
        cleanStorageVersionId: row.clean_version_id,
      },
    );
    return {
      fileId: id,
      verified: result.ok,
      matched: result.ok,
      reason: result.reason,
      sha256: hex(row.sha256_plain ?? row.sha256_ingest),
      checkedAt: new Date().toISOString(),
    };
  });

  app.post('/api/v1/storage/verify-all', { preHandler: g.operate }, async (request) => {
    const res = await db.query<CleanRow>(
      `WITH c AS (${CLEAN_SELECT}) SELECT * FROM c ORDER BY promoted_at DESC LIMIT 200`,
    );
    let ok = 0;
    const failures: { fileId: string; fileName: string; reason: string }[] = [];
    for (const row of res.rows) {
      const r = await verifyCleanObject(db, storageProvider, keyProvider, row, request.user!.id);
      if (r.ok) ok++;
      else failures.push({ fileId: row.file_id, fileName: row.display_filename, reason: r.reason });
    }
    await audit(
      db,
      request.user!.id,
      'storage.integrity_sweep',
      {},
      { checked: res.rows.length, ok, failed: failures.length },
    );
    return { checked: res.rows.length, verified: ok, failed: failures.length, failures };
  });
}
