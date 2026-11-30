/**
 * P27 replication worker against a real PostgreSQL schema, running as the least-privileged
 * sug_replicator database role.
 *
 * Storage: the S3 source is an in-memory StorageProvider (so the "source" can be tampered with
 * deterministically) and the GCS target is GcsProvider talking to the in-process JSON-API stub,
 * or to fake-gcs-server when GCS_ENDPOINT is set. Real-cloud replication is verified separately
 * by scripts/gcp-p27-verify.ps1 and is NOT claimed by this test.
 */
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type pg from 'pg';
import {
  GcsProvider,
  StorageUnavailable,
  VersionMissing,
  type StorageProvider,
  type GetObjectParams,
} from '@sug/storage';
import { ReplicationService } from '../../../services/replication/src/replicator.js';
import { createPool, createBaseFixtures } from '../db/helpers.js';
import { startGcsJsonStub, type GcsJsonStub } from '../../fixtures/gcs-json-stub.js';

class MemorySource implements StorageProvider {
  readonly objects = new Map<string, Buffer>();
  put(bucket: string, key: string, version: string, body: Buffer): void {
    this.objects.set(`${bucket}|${key}|${version}`, body);
  }
  async putIfAbsent(): Promise<never> {
    throw new Error('source is read-only in this test');
  }
  async getByVersion(p: GetObjectParams) {
    const b = this.objects.get(`${p.bucket}|${p.key}|${p.versionId}`);
    if (!b) throw new VersionMissing(p.bucket, p.key, p.versionId);
    return {
      bucket: p.bucket,
      key: p.key,
      versionId: p.versionId,
      body: Readable.from([b]),
      contentLength: b.length,
    };
  }
  async head(): Promise<never> {
    throw new Error('not used');
  }
}

const SRC_BUCKET = 'sug-clean-test';
const REPLICA_BUCKET = process.env.GCS_REPLICA_BUCKET || 'sug-replica-local';

describe('P27 replication worker (sug_replicator role)', () => {
  let admin: pg.Pool;
  let replicatorPool: pg.Pool;
  let stub: GcsJsonStub | undefined;
  let target: GcsProvider;
  const source = new MemorySource();

  beforeAll(async () => {
    admin = createPool();
    replicatorPool = createPool('sug_replicator', 'sug_replicator_dev_password', 4);
    if (process.env.GCS_ENDPOINT) {
      target = new GcsProvider({
        apiEndpoint: process.env.GCS_ENDPOINT,
        projectId: 'sug-local-project',
      });
    } else {
      stub = await startGcsJsonStub();
      target = new GcsProvider({ apiEndpoint: stub.endpoint, projectId: 'sug-test' });
    }
  });
  afterAll(async () => {
    await replicatorPool.end();
    await admin.end();
    await stub?.close();
  });

  /** A promoted (clean, encrypted) object plus a queued replication job. */
  async function seed(opts: { encAlg?: string | null; zone?: 'clean' | 'quarantine' } = {}) {
    const fx = await createBaseFixtures(admin);
    // Make it a genuinely promoted file (ALLOW decision bound to the exact version, file
    // PROMOTED) so the seeded rows satisfy the canonical invariants (invariants.sql) that other
    // suites verify against the same database.
    const fv = (
      await admin.query<{
        bucket: string;
        object_key: string;
        storage_version_id: string;
        size_bytes: string;
        sha256_ingest: Buffer;
      }>(
        `SELECT bucket, object_key, storage_version_id, size_bytes, sha256_ingest FROM file_versions WHERE id = $1`,
        [fx.fileVersionId],
      )
    ).rows[0]!;
    await admin.query(
      `INSERT INTO security_decisions (
         file_version_id, policy_id, decision, primary_reason, severity, confidence, risk_score,
         policy_result, scanner_result, integrity_result, authorization_result, bound_bucket,
         bound_key, bound_storage_version_id, bound_sha256, bound_size, record, engine_version, decided_by)
       VALUES ($1, $2, 'ALLOW', 'EVAL_PASSED', 'INFO', 'CONFIRMED', 0, 'PASS', 'CLEAN', 'MATCH',
               'AUTHORIZED', $3, $4, $5, $6, $7, '{}', '1.0.0', 'p27-test')`,
      [
        fx.fileVersionId,
        fx.policyId,
        fv.bucket,
        fv.object_key,
        fv.storage_version_id,
        fv.sha256_ingest,
        fv.size_bytes,
      ],
    );
    await admin.query(`UPDATE files SET status = 'PROMOTED' WHERE id = $1`, [fx.fileId]);
    const ciphertext = Buffer.concat([Buffer.from('SUG1'), crypto.randomBytes(200)]);
    const sha = crypto.createHash('sha256').update(ciphertext).digest();
    const key = `objects/${fx.appId}/${fx.fileId}/${crypto.randomUUID()}.sug1`;
    const version = `v-${crypto.randomUUID()}`;
    const co = await admin.query<{ id: string }>(
      `INSERT INTO cloud_objects (file_version_id, zone, provider, bucket, object_key, storage_version_id,
                                  size_bytes, sha256_plain, sha256_cipher, kek_id, enc_alg)
       VALUES ($1, $2, 'aws', $3, $4, $5, $6, $7, $8, 'local:default', $9) RETURNING id`,
      [
        fx.fileVersionId,
        opts.zone ?? 'clean',
        SRC_BUCKET,
        key,
        version,
        ciphertext.length,
        fv.sha256_ingest,
        sha,
        opts.encAlg === undefined ? 'AES-256-GCM' : opts.encAlg,
      ],
    );
    const job = await admin.query<{ id: string }>(
      `INSERT INTO replication_jobs (source_cloud_object_id, target_provider, target_bucket)
       VALUES ($1, 'gcp', $2) RETURNING id`,
      [co.rows[0]!.id, REPLICA_BUCKET],
    );
    source.put(SRC_BUCKET, key, version, ciphertext);
    return {
      fx,
      ciphertext,
      sha,
      key,
      version,
      jobId: job.rows[0]!.id,
      cloudObjectId: co.rows[0]!.id,
    };
  }

  const jobRow = async (id: string) =>
    (
      await admin.query(
        `SELECT status, attempts, last_error, verified_at, run_after > now() AS deferred
                          FROM replication_jobs WHERE id = $1`,
        [id],
      )
    ).rows[0];
  const audit = async (fileVersionId: string) =>
    (
      await admin.query<{ action: string }>(
        `SELECT action FROM audit_events WHERE file_version_id = $1 ORDER BY seq`,
        [fileVersionId],
      )
    ).rows.map((r) => r.action);

  /** Processes exactly the given job, leaving other queued jobs alone. */
  async function runJob(svc: ReplicationService, jobId: string) {
    await admin.query(
      `UPDATE replication_jobs SET run_after = now() + interval '1 day' WHERE id <> $1 AND status = 'QUEUED'`,
      [jobId],
    );
    try {
      const claimed = await svc.claim();
      expect(claimed?.id).toBe(jobId);
      return await svc.process(claimed!);
    } finally {
      await admin.query(
        `UPDATE replication_jobs SET run_after = now() WHERE id <> $1 AND status = 'QUEUED' AND run_after > now() + interval '23 hours'`,
        [jobId],
      );
    }
  }

  it('R1: replicates ciphertext by exact version, records the GCS generation and audits it', async () => {
    const s = await seed();
    const svc = new ReplicationService({ pool: replicatorPool, source, target });
    expect(await runJob(svc, s.jobId)).toBe('REPLICATED');

    const j = await jobRow(s.jobId);
    expect(j.status).toBe('SUCCEEDED');
    expect(j.verified_at).not.toBeNull();
    const rep = await admin.query(
      `SELECT provider, bucket, object_key, storage_version_id, size_bytes, sha256_cipher, enc_alg
         FROM cloud_objects WHERE file_version_id = $1 AND zone = 'replica'`,
      [s.fx.fileVersionId],
    );
    expect(rep.rows).toHaveLength(1);
    const r = rep.rows[0];
    expect(r.provider).toBe('gcp');
    expect(r.bucket).toBe(REPLICA_BUCKET);
    expect(r.object_key).toBe(s.key);
    expect(r.storage_version_id).toMatch(/^[1-9][0-9]*$/);
    expect(Number(r.size_bytes)).toBe(s.ciphertext.length);
    expect(Buffer.compare(r.sha256_cipher, s.sha)).toBe(0);
    expect(r.enc_alg).toBe('AES-256-GCM');
    const got = await target.getByVersion({
      bucket: REPLICA_BUCKET,
      key: s.key,
      versionId: r.storage_version_id,
    });
    const chunks: Buffer[] = [];
    for await (const c of got.body) chunks.push(Buffer.from(c as Buffer));
    expect(Buffer.concat(chunks)).toEqual(s.ciphertext);
    expect(await audit(s.fx.fileVersionId)).toContain('FILE_REPLICATED');
  });

  it('R2: tampered source bytes are detected; NO replica is written and a security event is raised', async () => {
    const s = await seed();
    source.put(
      SRC_BUCKET,
      s.key,
      s.version,
      Buffer.concat([s.ciphertext.subarray(0, -1), Buffer.from([0x00])]),
    );
    const svc = new ReplicationService({ pool: replicatorPool, source, target });
    expect(await runJob(svc, s.jobId)).toBe('SOURCE_INTEGRITY_FAILED');
    expect((await jobRow(s.jobId)).status).toBe('FAILED');
    await expect(target.head({ bucket: REPLICA_BUCKET, key: s.key })).rejects.toThrow();
    const rep = await admin.query(
      `SELECT 1 FROM cloud_objects WHERE file_version_id = $1 AND zone = 'replica'`,
      [s.fx.fileVersionId],
    );
    expect(rep.rowCount).toBe(0);
    expect(await audit(s.fx.fileVersionId)).toContain('REPLICATION_INTEGRITY_FAILED');
  });

  it('R3: a missing source version fails closed with SOURCE_VERSION_MISSING (no fallback to latest)', async () => {
    const s = await seed();
    source.objects.delete(`${SRC_BUCKET}|${s.key}|${s.version}`);
    source.put(SRC_BUCKET, s.key, 'some-other-version', s.ciphertext);
    const svc = new ReplicationService({ pool: replicatorPool, source, target });
    expect(await runJob(svc, s.jobId)).toBe('SOURCE_VERSION_MISSING');
    expect((await jobRow(s.jobId)).status).toBe('FAILED');
  });

  it('R4: a transient target failure is retried later with backoff, then succeeds', async () => {
    const s = await seed();
    let failNext = true;
    const flaky: StorageProvider = {
      putIfAbsent: async (p) => {
        if (failNext) {
          failNext = false;
          throw new StorageUnavailable('simulated GCS outage');
        }
        return target.putIfAbsent(p);
      },
      getByVersion: (p) => target.getByVersion(p),
      head: (p) => target.head(p),
    };
    const svc = new ReplicationService({ pool: replicatorPool, source, target: flaky });
    expect(await runJob(svc, s.jobId)).toBe('RETRY');
    const j = await jobRow(s.jobId);
    expect(j.status).toBe('QUEUED');
    expect(j.attempts).toBe(1);
    expect(j.deferred).toBe(true);
    expect(j.last_error).toContain('simulated GCS outage');
    await admin.query(`UPDATE replication_jobs SET run_after = now() WHERE id = $1`, [s.jobId]);
    expect(await runJob(svc, s.jobId)).toBe('REPLICATED');
    expect((await jobRow(s.jobId)).attempts).toBe(2);
  });

  it('R5: two workers racing for one job - exactly one claims it', async () => {
    const s = await seed();
    await admin.query(
      `UPDATE replication_jobs SET run_after = now() + interval '1 day' WHERE id <> $1 AND status = 'QUEUED'`,
      [s.jobId],
    );
    try {
      const a = new ReplicationService({ pool: replicatorPool, source, target, workerId: 'rep-a' });
      const b = new ReplicationService({ pool: replicatorPool, source, target, workerId: 'rep-b' });
      const [ca, cb] = await Promise.all([a.claim(), b.claim()]);
      expect([ca, cb].filter(Boolean)).toHaveLength(1);
      const winner = ca ? a : b;
      expect(await winner.process((ca ?? cb)!)).toBe('REPLICATED');
    } finally {
      await admin.query(
        `UPDATE replication_jobs SET run_after = now() WHERE status = 'QUEUED' AND run_after > now() + interval '23 hours'`,
      );
    }
  });

  it('R6: a replica name that already exists is flagged REPLICA_EXISTS_UNVERIFIED, never assumed good', async () => {
    const s = await seed();
    await target.putIfAbsent({ bucket: REPLICA_BUCKET, key: s.key, body: Buffer.from('squatter') });
    const svc = new ReplicationService({ pool: replicatorPool, source, target });
    expect(await runJob(svc, s.jobId)).toBe('REPLICA_EXISTS_UNVERIFIED');
    expect((await jobRow(s.jobId)).status).toBe('FAILED');
    const rep = await admin.query(
      `SELECT 1 FROM cloud_objects WHERE file_version_id = $1 AND zone = 'replica'`,
      [s.fx.fileVersionId],
    );
    expect(rep.rowCount).toBe(0);
  });

  it('R7: only clean AES-256-GCM ciphertext may be replicated', async () => {
    const s = await seed({ encAlg: null });
    const svc = new ReplicationService({ pool: replicatorPool, source, target });
    expect(await runJob(svc, s.jobId)).toBe('NOT_CIPHERTEXT');
    await expect(target.head({ bucket: REPLICA_BUCKET, key: s.key })).rejects.toThrow();
  });

  it('R8: sug_replicator cannot record a clean object (RLS) and cannot read file metadata', async () => {
    const s = await seed();
    await expect(
      replicatorPool.query(
        `INSERT INTO cloud_objects (file_version_id, zone, provider, bucket, object_key, storage_version_id, size_bytes)
         VALUES ($1, 'clean', 'gcp', 'x', 'y', '1', 1)`,
        [s.fx.fileVersionId],
      ),
    ).rejects.toThrow();
    await expect(
      replicatorPool.query('SELECT display_filename FROM files LIMIT 1'),
    ).rejects.toThrow(/permission denied/);
  });

  it('R9: sug_promoter can queue a replication job idempotently (used inside the promotion transaction)', async () => {
    const s = await seed();
    const promoter = createPool('sug_promoter', 'sug_promoter_dev_password', 1);
    try {
      const r = await promoter.query(
        `INSERT INTO replication_jobs (source_cloud_object_id, target_provider, target_bucket)
         VALUES ($1, 'gcp', $2) ON CONFLICT DO NOTHING`,
        [s.cloudObjectId, REPLICA_BUCKET],
      );
      expect(r.rowCount).toBe(0);
    } finally {
      await promoter.end();
    }
  });

  it('R10: a job stuck RUNNING after its final attempt is reaped to DEAD and audited, never left hanging', async () => {
    const s = await seed();
    await admin.query(
      `UPDATE replication_jobs
          SET status = 'RUNNING', attempts = max_attempts, locked_by = 'crashed-worker',
              locked_at = now() - interval '1 hour'
        WHERE id = $1`,
      [s.jobId],
    );
    const svc = new ReplicationService({
      pool: replicatorPool,
      source,
      target,
      leaseTimeoutMs: 60_000,
    });
    expect(await svc.reapExhausted()).toBeGreaterThanOrEqual(1);
    const j = await jobRow(s.jobId);
    expect(j.status).toBe('DEAD');
    expect(j.last_error).toContain('LEASE_EXPIRED_AFTER_MAX_ATTEMPTS');
    expect(await audit(s.fx.fileVersionId)).toContain('REPLICATION_FAILED');
  });
});
