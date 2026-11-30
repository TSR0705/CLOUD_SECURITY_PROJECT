/**
 * @sug/test/integration/api/p31-dashboard
 * Track 5 (P31–P34) dashboard API against a real PostgreSQL schema, connected as the
 * least-privilege sug_api role — so every query and grant used by the operator console is
 * exercised exactly as in production:
 *   - JWT + role guards (admin / analyst / auditor)
 *   - overview, file list, inspection, policies, audit-log and settings read models
 *   - user administration through the audited SECURITY DEFINER functions (no direct writes)
 *   - the "uploads disabled" switch refusing new upload sessions (503)
 *   - the audit log read model and chain verifier for the auditor role
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import pg from 'pg';
import { createApp } from '../../../services/api/src/app.js';
import { createDashboardToken } from '../../../services/api/src/auth/jwt.js';
import { loadConfig } from '@sug/shared/config';
import { createPool, createBaseFixtures, getDbUrl, type FixtureContext } from '../db/helpers.js';

describe('Integration — Track 5 dashboard API (P31–P34) as sug_api', () => {
  let app: FastifyInstance;
  let adminPool: pg.Pool;
  let apiPool: pg.Pool;
  let fx: FixtureContext;
  let adminJwt: string;
  let auditorJwt: string;
  let auditorId: string;
  const auth = (jwt: string) => ({ authorization: `Bearer ${jwt}` });

  beforeAll(async () => {
    const secretsDir =
      process.env.SECRETS_DIR ??
      (fs.existsSync(path.resolve(process.cwd(), 'secrets'))
        ? path.resolve(process.cwd(), 'secrets')
        : '/run/secrets');
    const config = loadConfig({ secretsDir });
    adminPool = createPool('sug_admin', 'sug_dev_password');
    apiPool = new pg.Pool({
      connectionString: getDbUrl('sug_api', 'sug_api_dev_password'),
      max: 5,
    });

    fx = await createBaseFixtures(adminPool);
    const aud = await adminPool.query<{ id: string }>(
      `INSERT INTO users (email, password_hash, role) VALUES ($1, 'argon2id$placeholder', 'auditor') RETURNING id`,
      [`auditor_${crypto.randomUUID()}@gateway.internal`],
    );
    auditorId = aud.rows[0]!.id;

    adminJwt = await createDashboardToken(
      { id: fx.userId, email: 'admin@p31.test', role: 'admin' },
      config.secrets.jwtPrivateKey,
    );
    auditorJwt = await createDashboardToken(
      { id: auditorId, email: 'auditor@p31.test', role: 'auditor' },
      config.secrets.jwtPrivateKey,
    );

    app = await createApp({
      config,
      logger: false,
      authDb: apiPool,
      dashboardRateLimitMax: 10_000,
    });
    await app.ready();
  });

  afterAll(async () => {
    // Leave uploads enabled for other suites sharing the database.
    await adminPool
      ?.query(`DELETE FROM system_settings WHERE key = 'uploads.enabled'`)
      .catch(() => {});
    if (app) await app.close();
    await apiPool?.end();
    await adminPool?.end();
  });

  it('rejects dashboard reads without a JWT (401)', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/dashboard/overview' });
    expect(res.statusCode).toBe(401);
  });

  it('serves the overview read model', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/api/v1/dashboard/overview',
      headers: auth(adminJwt),
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(typeof body.kpis.totalUploads).toBe('number');
    expect(body.uploadActivity.months).toHaveLength(7);
    expect(Object.keys(body.scanTrend).sort()).toEqual(['Day', 'Month', 'Week']);
    expect(body.processingOperations.series).toHaveLength(32);
  });

  it('shows the same numbers for the same thing on every screen', async () => {
    const get = async (url: string) => {
      const r = await app.inject({ method: 'GET', url, headers: auth(adminJwt) });
      expect(r.statusCode).toBe(200);
      return r.json();
    };
    const files = await get('/api/v1/dashboard/files/metrics');
    const overview = await get('/api/v1/dashboard/overview?range=30d');
    const qOps = (await get('/api/v1/quarantine/operational/metrics')).metrics;
    const qMgmt = (await get('/api/v1/quarantine/management/metrics')).metrics;
    const storage = (await get('/api/v1/storage/metrics?trend=Week')).metrics;
    const analytics = await get('/api/v1/analytics/summary?range=30d');

    expect(files.totalFiles).toBe(files.cleanFiles + files.quarantinedFiles);
    expect(files.blockedFiles).toBeLessThanOrEqual(files.quarantinedFiles);
    expect(overview.kpis.quarantinedFiles).toBe(files.quarantinedFiles);
    expect(qOps.quarantinedFiles).toBe(files.quarantinedFiles);
    expect(qMgmt.quarantinedFiles).toBe(files.quarantinedFiles);
    expect(qMgmt.blockedInQuarantine).toBe(files.blockedFiles);
    expect(storage.trustedFiles).toBe(files.cleanFiles);
    expect(analytics.metrics.threatsDetected).toBe(overview.kpis.threatsDetected);
    const segSum = analytics.threatsByType.segments.reduce(
      (a: number, x: { count: number }) => a + x.count,
      0,
    );
    expect(segSum).toBe(analytics.metrics.threatsDetected);
    const quarantinedRows = await get('/api/v1/dashboard/files?pageSize=1&status=Quarantined');
    expect(quarantinedRows.total).toBe(files.quarantinedFiles);
  });

  it('lists the fixture file and returns its forensic inspection', async () => {
    const list = await app.inject({
      method: 'GET',
      url: `/api/v1/dashboard/files?search=${encodeURIComponent(fx.fileId.slice(-8))}&pageSize=10`,
      headers: auth(adminJwt),
    });
    expect(list.statusCode).toBe(200);
    const row = list.json().files.find((f: { id: string }) => f.id === fx.fileId);
    expect(row).toBeDefined();
    expect(row.fileId).toBe(`#FL-${fx.fileId.replace(/-/g, '').slice(-8).toUpperCase()}`);
    expect(row.decision).toBe('PENDING');

    const insp = await app.inject({
      method: 'GET',
      url: `/api/v1/dashboard/files/${fx.fileId}/inspection`,
      headers: auth(adminJwt),
    });
    expect(insp.statusCode).toBe(200);
    expect(insp.json().identity.storageVersionId).toMatch(/^v-/);
  });

  it('exposes the policy version history', async () => {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/dashboard/policies/applications/${fx.appId}`,
      headers: auth(auditorJwt),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().versions[0].isActive).toBe(true);
    expect(res.json().versions[0].sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('keeps user administration admin-only', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/users',
      headers: auth(auditorJwt),
      payload: {
        email: 'x@y.test',
        username: 'xyz',
        name: 'X',
        role: 'Analyst',
        password: ['Test', 'Pass', '2026'].join('-'),
      },
    });
    expect(res.statusCode).toBe(403);
  });

  it('creates, updates and soft-deletes a user through the audited functions', async () => {
    const tag = crypto.randomUUID().slice(0, 8);
    const created = await app.inject({
      method: 'POST',
      url: '/api/v1/users',
      headers: auth(adminJwt),
      payload: {
        email: `analyst.${tag}@p31.test`,
        username: `analyst.${tag}`,
        name: 'Analyst P31',
        role: 'Analyst',
        password: ['Test', 'Pass', '2026'].join('-'),
      },
    });
    expect(created.statusCode).toBe(201);
    const id = created.json().id as string;

    const locked = await app.inject({
      method: 'PUT',
      url: `/api/v1/users/${id}`,
      headers: auth(adminJwt),
      payload: { role: 'Auditor', status: 'Locked' },
    });
    expect(locked.statusCode).toBe(200);
    expect(locked.json().role).toBe('Auditor');
    expect(locked.json().status).toBe('Locked');

    const selfDemote = await app.inject({
      method: 'PUT',
      url: `/api/v1/users/${fx.userId}`,
      headers: auth(adminJwt),
      payload: { role: 'Analyst' },
    });
    expect(selfDemote.statusCode).toBe(400);

    const del = await app.inject({
      method: 'DELETE',
      url: `/api/v1/users/${id}`,
      headers: auth(adminJwt),
    });
    expect(del.statusCode).toBe(204);

    const events = await adminPool.query<{ action: string }>(
      `SELECT action FROM audit_events WHERE details->>'userId' = $1 ORDER BY seq`,
      [id],
    );
    expect(events.rows.map((r) => r.action)).toEqual([
      'user.created',
      'user.updated',
      'user.deleted',
    ]);
  });

  it('keeps developer-console customer accounts out of staff user administration', async () => {
    const tag = crypto.randomUUID().slice(0, 8);
    const email = `customer.${tag}@p31.test`;
    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/console/register',
      payload: {
        email,
        password: ['Customer', 'Pass', '2026x'].join('-'),
        displayName: 'Customer P31',
        organizationName: `Org ${tag}`,
      },
    });
    expect(reg.statusCode).toBe(201);
    const row = await adminPool.query<{ id: string; role: string }>(
      `SELECT id, role FROM users WHERE email = $1`,
      [email],
    );
    expect(row.rows[0]!.role).toBe('customer');
    const customerId = row.rows[0]!.id;

    const list = await app.inject({
      method: 'GET',
      url: `/api/v1/users?search=${encodeURIComponent(email)}`,
      headers: auth(adminJwt),
    });
    expect(list.statusCode).toBe(200);
    expect(list.json().total).toBe(0);
    expect(list.json().users).toEqual([]);

    const all = await app.inject({
      method: 'GET',
      url: '/api/v1/users?pageSize=100',
      headers: auth(adminJwt),
    });
    const staffCount = await adminPool.query<{ n: string }>(
      `SELECT count(*) AS n FROM users WHERE deleted_at IS NULL AND role <> 'customer'`,
    );
    expect(all.json().total).toBe(Number(staffCount.rows[0]!.n));
    expect(all.json().metrics.totalUsers).toBe(Number(staffCount.rows[0]!.n));

    const edit = await app.inject({
      method: 'PUT',
      url: `/api/v1/users/${customerId}`,
      headers: auth(adminJwt),
      payload: { role: 'Admin' },
    });
    expect(edit.statusCode).toBe(404);

    const del = await app.inject({
      method: 'DELETE',
      url: `/api/v1/users/${customerId}`,
      headers: auth(adminJwt),
    });
    expect(del.statusCode).toBe(404);

    const after = await adminPool.query<{ role: string; deleted_at: Date | null }>(
      `SELECT role, deleted_at FROM users WHERE id = $1`,
      [customerId],
    );
    expect(after.rows[0]).toEqual({ role: 'customer', deleted_at: null });
  });

  it('refuses the same change when the DB role is used directly (no write grants)', async () => {
    await expect(
      apiPool.query(`UPDATE users SET role = 'admin' WHERE id = $1`, [auditorId]),
    ).rejects.toThrow(/permission denied/);
    await expect(
      apiPool.query(
        `SELECT dashboard_user_update($1, $2, NULL, NULL, 'admin'::user_role, NULL, NULL, false)`,
        [auditorId, auditorId],
      ),
    ).rejects.toThrow(/not an active administrator/);
  });

  it('refuses new upload sessions while uploads are disabled in settings', async () => {
    const off = await app.inject({
      method: 'PUT',
      url: '/api/v1/settings',
      headers: auth(adminJwt),
      payload: { configuration: { allowFileUploads: false } },
    });
    expect(off.statusCode).toBe(200);
    // The session service caches the switch for 5 s.
    await new Promise((r) => setTimeout(r, 5_200));
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/dashboard/uploads',
      headers: auth(adminJwt),
      payload: {
        applicationId: fx.appId,
        filename: 'a.pdf',
        declaredSize: 10,
        declaredMime: 'application/pdf',
      },
    });
    expect(res.statusCode).toBe(503);
    const on = await app.inject({
      method: 'PUT',
      url: '/api/v1/settings',
      headers: auth(adminJwt),
      payload: { configuration: { allowFileUploads: true } },
    });
    expect(on.statusCode).toBe(200);
  }, 15_000);

  it('serves the audit log read model and the chain verifier to auditors', async () => {
    const logs = await app.inject({
      method: 'GET',
      url: '/api/v1/audit/logs?range=24h',
      headers: auth(auditorJwt),
    });
    expect(logs.statusCode).toBe(200);
    expect(logs.json().total).toBeGreaterThan(0);
    const verify = await app.inject({
      method: 'GET',
      url: '/api/v1/audit/verify',
      headers: auth(auditorJwt),
    });
    expect(verify.statusCode).toBe(200);
    // The shared test database also holds chains that other suites tamper with on purpose,
    // so only the verifier's availability to the auditor role is asserted here.
    expect(typeof verify.json().valid).toBe('boolean');
    expect(['VALID', 'INVALID']).toContain(verify.json().status);
  });
});
