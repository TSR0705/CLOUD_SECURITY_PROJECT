/**
 * Cross-cloud consistency check (P27/P28 groundwork), READ-ONLY on every system it touches.
 *
 * For every promoted object it compares three independent views of the same ciphertext:
 *   1. the database record   (cloud_objects clean row: version id, size, SHA-256 of ciphertext)
 *   2. AWS S3 clean bucket   (exact VersionId, read with the read-only sug-auditor AWS role)
 *   3. GCS replica bucket    (exact generation, read with sug-replica-audit via WIF from sug-auditor)
 * and reports each object as CONSISTENT, MISSING_REPLICA, PENDING, or a specific mismatch.
 *
 * Runs as the sug_auditor database role (SELECT only). Prints one line per object and a JSON
 * summary; exit code 1 if any object is inconsistent (missing/pending replicas alone are not
 * failures, they are reported).
 */
import crypto from 'node:crypto';
import path from 'node:path';
import pg from 'pg';
import { S3Client } from '@aws-sdk/client-s3';
import { Storage } from '@google-cloud/storage';
import { fromIni } from '@aws-sdk/credential-provider-ini';
import { GcsProvider, S3Provider, type StorageProvider } from '@sug/storage';
import { createAwsFederatedAuthClient } from './gcp-auth.js';

function env(n: string): string {
  const v = process.env[n];
  if (!v) throw new Error(`${n} is not set`);
  return v;
}

async function sha256Of(
  p: StorageProvider,
  bucket: string,
  key: string,
  versionId: string,
): Promise<{ sha: string; size: number }> {
  const got = await p.getByVersion({ bucket, key, versionId });
  const h = crypto.createHash('sha256');
  let size = 0;
  for await (const c of got.body) {
    const b = Buffer.from(c as Buffer);
    h.update(b);
    size += b.length;
  }
  return { sha: h.digest('hex'), size };
}

async function main(): Promise<void> {
  const awsDir = env('SUG_AWS_SECRETS_DIR');
  const region = env('AWS_REGION');
  const auditorCreds = fromIni({
    profile: 'sug-auditor',
    filepath: path.join(awsDir, 'auditor.credentials'),
    configFilepath: path.join(awsDir, 'config'),
  });
  // S3Provider accepts a pre-built client: give it one that assumes the read-only auditor role.
  const s3Auditor = new S3Provider({
    s3Client: new S3Client({ region, credentials: auditorCreds }),
  });
  const gcsAuditor = new GcsProvider({
    storage: new Storage({
      authClient: createAwsFederatedAuthClient({
        projectNumber: env('GCP_PROJECT_NUMBER'),
        poolId: env('GCP_WIF_POOL_ID'),
        providerId: env('GCP_WIF_PROVIDER_ID'),
        serviceAccountEmail: env('GCP_AUDITOR_SERVICE_ACCOUNT'),
        awsRegion: region,
        awsCredentials: auditorCreds,
      }),
    }),
  });

  const pool = new pg.Pool({ connectionString: env('AUDITOR_DATABASE_URL'), max: 2 });
  const { rows } = await pool.query<{
    file_version_id: string;
    c_bucket: string;
    c_key: string;
    c_ver: string;
    c_size: string;
    c_sha: Buffer | null;
    r_bucket: string | null;
    r_key: string | null;
    r_ver: string | null;
    r_size: string | null;
    r_sha: Buffer | null;
    job_status: string | null;
    job_error: string | null;
  }>(
    `SELECT c.file_version_id,
            c.bucket AS c_bucket, c.object_key AS c_key, c.storage_version_id AS c_ver,
            c.size_bytes AS c_size, c.sha256_cipher AS c_sha,
            r.bucket AS r_bucket, r.object_key AS r_key, r.storage_version_id AS r_ver,
            r.size_bytes AS r_size, r.sha256_cipher AS r_sha,
            j.status AS job_status, j.last_error AS job_error
       FROM cloud_objects c
       LEFT JOIN cloud_objects r
              ON r.file_version_id = c.file_version_id AND r.zone = 'replica' AND r.provider = 'gcp'
       LEFT JOIN replication_jobs j
              ON j.source_cloud_object_id = c.id AND j.target_provider = 'gcp'
      WHERE c.zone = 'clean' AND c.provider = 'aws'
      ORDER BY c.created_at`,
  );

  const tally: Record<string, number> = {};
  let inconsistent = 0;
  for (const row of rows) {
    const recorded = row.c_sha?.toString('hex') ?? '';
    let status: string;
    let detail = '';
    try {
      const s3v = await sha256Of(s3Auditor, row.c_bucket, row.c_key, row.c_ver);
      if (s3v.sha !== recorded || s3v.size !== Number(row.c_size)) {
        status = 'S3_MISMATCH';
      } else if (!row.r_ver) {
        status =
          row.job_status && ['QUEUED', 'RUNNING'].includes(row.job_status)
            ? 'PENDING'
            : 'MISSING_REPLICA';
        detail = row.job_status
          ? `job ${row.job_status}${row.job_error ? `: ${row.job_error.slice(0, 80)}` : ''}`
          : 'no replication job';
      } else {
        const g = await sha256Of(gcsAuditor, row.r_bucket!, row.r_key!, row.r_ver);
        const recRep = row.r_sha?.toString('hex') ?? '';
        status =
          g.sha === recorded && recRep === recorded && g.size === Number(row.c_size)
            ? 'CONSISTENT'
            : 'REPLICA_MISMATCH';
        detail = `s3 ${row.c_ver.slice(0, 12)} | gcs gen ${row.r_ver}`;
      }
    } catch (e) {
      status = 'READ_ERROR';
      detail = (e as Error).message.slice(0, 160);
    }
    if (['S3_MISMATCH', 'REPLICA_MISMATCH', 'READ_ERROR'].includes(status)) inconsistent++;
    tally[status] = (tally[status] ?? 0) + 1;
    console.log(`${status.padEnd(16)} ${row.c_key}  ${detail}`);
  }
  await pool.end();
  console.log(JSON.stringify({ objects: rows.length, ...tally, inconsistent }));
  process.exitCode = inconsistent === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`verification aborted: ${(e as Error).message}`);
  process.exitCode = 1;
});
