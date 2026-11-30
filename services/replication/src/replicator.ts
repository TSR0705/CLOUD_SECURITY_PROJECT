/**
 * Cross-cloud replication of trusted ciphertext: AWS S3 clean zone -> GCS replica zone (P27).
 *
 * Invariants
 * 1. Source is read by EXACT S3 VersionId (never "latest").
 * 2. The bytes are streamed straight into GCS with the source's recorded SHA-256 and size as
 *    preconditions: if either differs the upload is aborted before completion and no replica
 *    object exists (fail closed). The job is marked FAILED (not retried) and a security audit
 *    event is written.
 * 3. GCS write is create-only (ifGenerationMatch=0); the replica identity is the generation GCS
 *    returns, with the size and CRC32C GCS computed server-side (checked by the client library).
 *    Success is recorded only after these checks - never on an HTTP status alone.
 * 4. Only ciphertext (SUG1 envelopes) is replicated; this worker never sees the KEK.
 * 5. The cloud_objects replica row, the job completion and the audit event commit atomically.
 *
 * The replicator's GCP identity may create objects but not read, list, overwrite or delete them.
 * When a retried job finds the replica name already taken (a previous attempt succeeded but its
 * response was lost) the worker cannot read it back, so it marks the job FAILED with
 * REPLICA_EXISTS_UNVERIFIED for the read-only replica verifier to confirm - it never assumes.
 */
import crypto from 'node:crypto';
import type pg from 'pg';
import {
  AlreadyExists,
  InvalidRequest,
  VersionMissing,
  NotFound,
  type StorageProvider,
} from '@sug/storage';

export interface ReplicationLogger {
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
}

export interface ClaimedReplicationJob {
  id: string;
  attempts: number;
  maxAttempts: number;
  targetProvider: 'gcp' | 'aws' | 'minio';
  targetBucket: string;
  sourceCloudObjectId: string;
  fileVersionId: string;
  sourceProvider: string;
  sourceBucket: string;
  sourceKey: string;
  sourceVersionId: string;
  sizeBytes: number;
  sha256Cipher: Buffer | null;
  sha256Plain: Buffer | null;
  kekId: string | null;
  encAlg: string | null;
  sourceZone: string;
}

export type ReplicationOutcome =
  | 'REPLICATED'
  | 'RETRY'
  | 'SOURCE_VERSION_MISSING'
  | 'SOURCE_INTEGRITY_FAILED'
  | 'REPLICA_EXISTS_UNVERIFIED'
  | 'NOT_CIPHERTEXT'
  | 'GAVE_UP';

export interface ReplicationServiceOptions {
  pool: pg.Pool;
  source: StorageProvider;
  target: StorageProvider;
  workerId?: string | undefined;
  leaseTimeoutMs?: number | undefined;
  logger?: ReplicationLogger | undefined;
  now?: () => Date;
}

const RETRY_BASE_MS = 5_000;
const RETRY_CAP_MS = 15 * 60_000;

export function replicationBackoffMs(attempts: number): number {
  return Math.min(RETRY_CAP_MS, RETRY_BASE_MS * 2 ** Math.max(0, attempts - 1));
}

export class ReplicationService {
  readonly workerId: string;
  private readonly pool: pg.Pool;
  private readonly source: StorageProvider;
  private readonly target: StorageProvider;
  private readonly leaseTimeoutMs: number;
  private readonly logger: ReplicationLogger | undefined;
  private readonly now: (() => Date) | undefined;

  constructor(o: ReplicationServiceOptions) {
    this.pool = o.pool;
    this.source = o.source;
    this.target = o.target;
    this.workerId =
      o.workerId ?? `replicator-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    this.leaseTimeoutMs = o.leaseTimeoutMs ?? 10 * 60_000;
    this.logger = o.logger;
    this.now = o.now;
  }

  /** Claims one due job (or one whose lease expired) with FOR UPDATE SKIP LOCKED. */
  async claim(): Promise<ClaimedReplicationJob | null> {
    // Database time by default: a JS clock (millisecond precision) can be a fraction behind a
    // job's run_after (microseconds) and would skip a job that is already due.
    const now = this.now ? this.now() : null;
    const { rows } = await this.pool.query<Record<string, unknown>>(
      `WITH next_job AS (
         SELECT rj.id
         FROM replication_jobs rj
         WHERE rj.attempts < rj.max_attempts
           AND ((rj.status = 'QUEUED' AND rj.run_after <= COALESCE($1::timestamptz, now()))
             OR (rj.status = 'RUNNING'
                 AND rj.locked_at < COALESCE($1::timestamptz, now()) - ($3 || ' milliseconds')::interval))
         ORDER BY rj.run_after, rj.created_at
         LIMIT 1
         FOR UPDATE SKIP LOCKED
       )
       UPDATE replication_jobs rj
          SET status = 'RUNNING', locked_by = $2, locked_at = COALESCE($1::timestamptz, now()), attempts = rj.attempts + 1
         FROM next_job, cloud_objects co
        WHERE rj.id = next_job.id AND co.id = rj.source_cloud_object_id
       RETURNING rj.id, rj.attempts, rj.max_attempts, rj.target_provider, rj.target_bucket,
                 rj.source_cloud_object_id, co.file_version_id, co.provider AS source_provider,
                 co.bucket AS source_bucket, co.object_key AS source_key,
                 co.storage_version_id AS source_version_id, co.size_bytes, co.sha256_cipher,
                 co.sha256_plain, co.kek_id, co.enc_alg, co.zone`,
      [now, this.workerId, String(this.leaseTimeoutMs)],
    );
    const r = rows[0];
    if (!r) return null;
    return {
      id: String(r.id),
      attempts: Number(r.attempts),
      maxAttempts: Number(r.max_attempts),
      targetProvider: r.target_provider as ClaimedReplicationJob['targetProvider'],
      targetBucket: String(r.target_bucket),
      sourceCloudObjectId: String(r.source_cloud_object_id),
      fileVersionId: String(r.file_version_id),
      sourceProvider: String(r.source_provider),
      sourceBucket: String(r.source_bucket),
      sourceKey: String(r.source_key),
      sourceVersionId: String(r.source_version_id),
      sizeBytes: Number(r.size_bytes),
      sha256Cipher: (r.sha256_cipher as Buffer | null) ?? null,
      sha256Plain: (r.sha256_plain as Buffer | null) ?? null,
      kekId: (r.kek_id as string | null) ?? null,
      encAlg: (r.enc_alg as string | null) ?? null,
      sourceZone: String(r.zone),
    };
  }

  /**
   * A worker that dies while RUNNING its final attempt leaves a job that claim() can never pick
   * up again. Marks such jobs DEAD (lease expired, attempts exhausted) and audits each one, so
   * no replication silently stalls. Returns the number of jobs reaped.
   */
  async reapExhausted(): Promise<number> {
    const now = this.now ? this.now() : null;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const { rows } = await client.query<{
        id: string;
        file_version_id: string;
        attempts: number;
      }>(
        `UPDATE replication_jobs rj
            SET status = 'DEAD', finished_at = COALESCE($1::timestamptz, now()),
                last_error = 'LEASE_EXPIRED_AFTER_MAX_ATTEMPTS: worker stopped during the final attempt',
                locked_by = NULL, locked_at = NULL
           FROM cloud_objects co
          WHERE co.id = rj.source_cloud_object_id
            AND rj.status = 'RUNNING'
            AND rj.attempts >= rj.max_attempts
            AND rj.locked_at < COALESCE($1::timestamptz, now()) - ($2 || ' milliseconds')::interval
         RETURNING rj.id, co.file_version_id, rj.attempts`,
        [now, String(this.leaseTimeoutMs)],
      );
      for (const r of rows) {
        await client.query(
          `SELECT audit_append('service', $1, 'REPLICATION_FAILED', $2::jsonb, $3::jsonb)`,
          [
            this.workerId,
            JSON.stringify({ file_version_id: r.file_version_id }),
            JSON.stringify({
              replication_job_id: r.id,
              outcome: 'GAVE_UP',
              reason: 'LEASE_EXPIRED_AFTER_MAX_ATTEMPTS',
              attempts: r.attempts,
            }),
          ],
        );
      }
      await client.query('COMMIT');
      if (rows.length)
        this.logger?.warn('reaped replication jobs stuck after their final attempt', {
          count: rows.length,
        });
      return rows.length;
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
  }

  /** Claims and processes at most one job. Returns null when the queue is empty. */
  async runOnce(): Promise<ReplicationOutcome | null> {
    const job = await this.claim();
    if (!job) return null;
    return this.process(job);
  }

  async process(job: ClaimedReplicationJob): Promise<ReplicationOutcome> {
    const refs = { file_version_id: job.fileVersionId };
    const base = {
      replication_job_id: job.id,
      source: {
        provider: job.sourceProvider,
        bucket: job.sourceBucket,
        key: job.sourceKey,
        version_id: job.sourceVersionId,
      },
      target: { provider: job.targetProvider, bucket: job.targetBucket },
      attempt: job.attempts,
    };

    // Only trusted ciphertext with a recorded SHA-256 may leave the primary cloud.
    if (
      job.sourceZone !== 'clean' ||
      job.encAlg !== 'AES-256-GCM' ||
      !job.sha256Cipher ||
      job.sha256Cipher.length !== 32
    ) {
      await this.finishFailed(
        job,
        'NOT_CIPHERTEXT',
        'source is not a clean AES-256-GCM object with a recorded ciphertext SHA-256',
        refs,
        base,
        true,
      );
      return 'NOT_CIPHERTEXT';
    }
    const expectedSha = job.sha256Cipher.toString('hex');

    let put: Awaited<ReturnType<StorageProvider['putIfAbsent']>>;
    try {
      const src = await this.source.getByVersion({
        bucket: job.sourceBucket,
        key: job.sourceKey,
        versionId: job.sourceVersionId,
      });
      if (src.contentLength !== undefined && src.contentLength !== job.sizeBytes) {
        src.body.destroy();
        throw new InvalidRequest('source size differs from the recorded size');
      }
      put = await this.target.putIfAbsent({
        bucket: job.targetBucket,
        key: job.sourceKey,
        body: src.body,
        contentLength: job.sizeBytes,
        checksumSha256: expectedSha,
        contentType: 'application/octet-stream',
        metadata: {
          'sug-source-provider': job.sourceProvider,
          'sug-source-bucket': job.sourceBucket,
          'sug-source-version-id': job.sourceVersionId,
          'sug-sha256-cipher': expectedSha,
          'sug-enc-alg': 'AES-256-GCM',
        },
      });
    } catch (err) {
      return this.handleError(job, err, refs, base);
    }

    // Defence in depth: the provider already enforced these before completing the upload.
    if (put.sha256 !== expectedSha || put.size !== job.sizeBytes || !put.versionId) {
      await this.finishFailed(
        job,
        'SOURCE_INTEGRITY_FAILED',
        'replica identity does not match the source record',
        refs,
        base,
        true,
      );
      return 'SOURCE_INTEGRITY_FAILED';
    }

    const details = {
      ...base,
      replica: {
        bucket: job.targetBucket,
        key: job.sourceKey,
        generation: put.versionId,
        size_bytes: put.size,
        sha256_cipher: put.sha256,
      },
    };
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO cloud_objects (file_version_id, zone, provider, bucket, object_key,
                                    storage_version_id, etag, size_bytes, sha256_plain,
                                    sha256_cipher, kek_id, enc_alg)
         VALUES ($1, 'replica', $2, $3, $4, $5, $6, $7, $8, $9, $10, 'AES-256-GCM')`,
        [
          job.fileVersionId,
          job.targetProvider,
          job.targetBucket,
          job.sourceKey,
          put.versionId,
          put.etag ?? null,
          put.size,
          job.sha256Plain,
          job.sha256Cipher,
          job.kekId,
        ],
      );
      await client.query(
        `UPDATE replication_jobs
            SET status = 'SUCCEEDED', verified_at = now(), finished_at = now(),
                last_error = NULL, locked_by = NULL, locked_at = NULL
          WHERE id = $1 AND locked_by = $2`,
        [job.id, this.workerId],
      );
      await client.query(
        `SELECT audit_append('service', $1, 'FILE_REPLICATED', $2::jsonb, $3::jsonb)`,
        [this.workerId, JSON.stringify(refs), JSON.stringify(details)],
      );
      await client.query('COMMIT');
    } catch (txErr) {
      await client.query('ROLLBACK').catch(() => undefined);
      client.release();
      // The replica object exists but was not recorded. A retry would hit AlreadyExists, so flag
      // it for the verifier instead of pretending either way.
      await this.finishFailed(
        job,
        'REPLICA_EXISTS_UNVERIFIED',
        `replica written (generation ${put.versionId}) but recording failed: ${(txErr as Error).message}`,
        refs,
        details,
        true,
      );
      return 'REPLICA_EXISTS_UNVERIFIED';
    }
    client.release();
    this.logger?.info('replicated', {
      jobId: job.id,
      key: job.sourceKey,
      generation: put.versionId,
    });
    return 'REPLICATED';
  }

  private async handleError(
    job: ClaimedReplicationJob,
    err: unknown,
    refs: Record<string, unknown>,
    base: Record<string, unknown>,
  ): Promise<ReplicationOutcome> {
    const msg = err instanceof Error ? err.message : String(err);
    if (err instanceof VersionMissing || err instanceof NotFound) {
      await this.finishFailed(job, 'SOURCE_VERSION_MISSING', msg, refs, base, true);
      return 'SOURCE_VERSION_MISSING';
    }
    if (err instanceof InvalidRequest) {
      // Size or SHA-256 of the source bytes differs from what promotion recorded: tampering or
      // corruption of trusted storage. Never retried; raised as a security event.
      await this.finishFailed(job, 'SOURCE_INTEGRITY_FAILED', msg, refs, base, true);
      return 'SOURCE_INTEGRITY_FAILED';
    }
    if (err instanceof AlreadyExists) {
      await this.finishFailed(job, 'REPLICA_EXISTS_UNVERIFIED', msg, refs, base, true);
      return 'REPLICA_EXISTS_UNVERIFIED';
    }
    // Transient: network, 5xx, throttling, expired/refreshing credentials, permission changes.
    // Everything else is treated as transient - network errors, 5xx, throttling
    // (StorageUnavailable), expired or not-yet-propagated credentials (PermissionDenied) - and
    // retried with exponential backoff until max_attempts, then the job is DEAD.
    if (job.attempts < job.maxAttempts) {
      const delay = replicationBackoffMs(job.attempts);
      await this.pool.query(
        `UPDATE replication_jobs
            SET status = 'QUEUED', run_after = now() + ($3 || ' milliseconds')::interval,
                last_error = $4, locked_by = NULL, locked_at = NULL
          WHERE id = $1 AND locked_by = $2`,
        [job.id, this.workerId, String(delay), msg.slice(0, 500)],
      );
      this.logger?.warn('replication attempt failed; will retry', {
        jobId: job.id,
        attempt: job.attempts,
        delayMs: delay,
        error: msg,
      });
      return 'RETRY';
    }
    await this.finishFailed(job, 'GAVE_UP', msg, refs, base, false);
    return 'GAVE_UP';
  }

  private async finishFailed(
    job: ClaimedReplicationJob,
    outcome: ReplicationOutcome,
    message: string,
    refs: Record<string, unknown>,
    details: Record<string, unknown>,
    securityRelevant: boolean,
  ): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `UPDATE replication_jobs
            SET status = $3, last_error = $4, finished_at = now(), locked_by = NULL, locked_at = NULL
          WHERE id = $1 AND locked_by = $2`,
        [
          job.id,
          this.workerId,
          outcome === 'GAVE_UP' ? 'DEAD' : 'FAILED',
          `${outcome}: ${message}`.slice(0, 500),
        ],
      );
      await client.query(`SELECT audit_append('service', $1, $2, $3::jsonb, $4::jsonb)`, [
        this.workerId,
        securityRelevant ? 'REPLICATION_INTEGRITY_FAILED' : 'REPLICATION_FAILED',
        JSON.stringify(refs),
        JSON.stringify({ ...details, outcome, error: message.slice(0, 500) }),
      ]);
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      client.release();
    }
    this.logger?.error('replication failed', { jobId: job.id, outcome, error: message });
  }
}
