/**
 * P40 — customer console, tenant isolation and platform-owner console, end to end through the
 * real Fastify app running as the least-privileged `sug_api` database role.
 *
 * Two independent customers (A, B) and one staff administrator. Every cross-tenant check is a
 * DIRECT API call with B's own valid token against A's identifiers.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import pg from 'pg';
import { createApp } from '../../../services/api/src/app.js';
import { createDashboardToken } from '../../../services/api/src/auth/jwt.js';
import { hashPassword } from '../../../services/api/src/auth/password.js';
import { loadConfig } from '@sug/shared/config';
import { createPool, createBaseFixtures, getDbUrl } from '../db/helpers.js';

const PASSWORD = ['Test', 'Password', '42'].join('-');

describe('P40 customer console, tenant isolation and owner console (as sug_api)', () => {
  let app: FastifyInstance;
  let adminPool: pg.Pool;
  let apiPool: pg.Pool;
  let staffAdminJwt: string;
  let staffAuditorJwt: string;
  const run = crypto.randomUUID().slice(0, 8);
  const A = { email: `alice.${run}@a-corp.test`, token: '', orgId: '', projectId: '', userId: '' };
  const B = { email: `bob.${run}@b-corp.test`, token: '', orgId: '', projectId: '', userId: '' };
  const bearer = (t: string) => ({ authorization: `Bearer ${t}` });

  async function call(method: string, url: string, token?: string, payload?: unknown) {
    return app.inject({
      method: method as 'GET',
      url,
      ...(token ? { headers: bearer(token) } : {}),
      ...(payload !== undefined ? { payload: payload as object } : {}),
    });
  }

  async function register(who: typeof A, org: string) {
    const res = await call('POST', '/api/v1/console/register', undefined, {
      email: who.email,
      password: PASSWORD,
      displayName: org.split(' ')[0],
      organizationName: org,
    });
    expect(res.statusCode).toBe(201);
    const b = res.json();
    who.token = b.accessToken;
    who.orgId = b.organizationId;
    who.userId = b.user.id;
    expect(res.headers['set-cookie']).toContain('sug_console_refresh=');
  }

  async function uploadSession(apiKey: string, size = 100) {
    return app.inject({
      method: 'POST',
      url: '/api/v1/upload/session',
      headers: { authorization: `Bearer ${apiKey}` },
      payload: { filename: 'report.pdf', declaredSize: size, declaredMime: 'application/pdf' },
    });
  }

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
    const fx = await createBaseFixtures(adminPool);
    staffAdminJwt = await createDashboardToken(
      { id: fx.userId, email: 'owner@p40.test', role: 'admin' },
      config.secrets.jwtPrivateKey,
    );
    const aud = await adminPool.query<{ id: string }>(
      `INSERT INTO users (email, password_hash, role) VALUES ($1, 'argon2id$placeholder', 'auditor') RETURNING id`,
      [`auditor_${run}@gateway.internal`],
    );
    staffAuditorJwt = await createDashboardToken(
      { id: aud.rows[0]!.id, email: 'auditor@p40.test', role: 'auditor' },
      config.secrets.jwtPrivateKey,
    );
    app = await createApp({
      config,
      logger: false,
      authDb: apiPool,
      dashboardRateLimitMax: 10_000,
    });
    await app.ready();
    await register(A, `Alpha Corp ${run}`);
    await register(B, `Beta Labs ${run}`);
  });

  afterAll(async () => {
    if (app) await app.close();
    await apiPool?.end();
    await adminPool?.end();
  });

  // ---------------------------------------------------------------- registration and sign-in
  it('C1: rejects a duplicate e-mail and weak passwords', async () => {
    const dup = await call('POST', '/api/v1/console/register', undefined, {
      email: A.email.toUpperCase(),
      password: PASSWORD,
      displayName: 'X',
      organizationName: 'Dup Org',
    });
    expect(dup.statusCode).toBe(409);
    const weak = await call('POST', '/api/v1/console/register', undefined, {
      email: `weak.${run}@x.test`,
      password: 'short',
      displayName: 'X',
      organizationName: 'Weak Org',
    });
    expect(weak.statusCode).toBe(400);
  });

  it('C2: customers sign in on the console only; wrong password is a generic 401', async () => {
    const ok = await call('POST', '/api/v1/console/login', undefined, {
      email: A.email,
      password: PASSWORD,
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().user.email).toBe(A.email);
    const bad = await call('POST', '/api/v1/console/login', undefined, {
      email: A.email,
      password: 'Wrong-Password-99',
    });
    expect(bad.statusCode).toBe(401);
    const staffSurface = await call('POST', '/api/v1/auth/login', undefined, {
      email: A.email,
      password: PASSWORD,
    });
    expect(staffSurface.statusCode).toBe(401);
  });

  it('C3: staff accounts cannot sign in to the customer console', async () => {
    const email = `staff_${run}@gateway.internal`;
    await adminPool.query(
      `INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'analyst')`,
      [email, await hashPassword(PASSWORD)],
    );
    const res = await call('POST', '/api/v1/console/login', undefined, {
      email,
      password: PASSWORD,
    });
    expect(res.statusCode).toBe(401);
  });

  it('C4: customer and staff tokens are not interchangeable', async () => {
    expect((await call('GET', '/api/v1/dashboard/overview', A.token)).statusCode).toBe(401);
    expect((await call('GET', '/api/v1/admin/overview', A.token)).statusCode).toBe(401);
    expect((await call('GET', '/api/v1/console/me', staffAdminJwt)).statusCode).toBe(401);
    expect((await call('GET', '/api/v1/console/me')).statusCode).toBe(401);
    const me = await call('GET', '/api/v1/console/me', A.token);
    expect(me.statusCode).toBe(200);
    expect(me.json().organizations).toEqual([
      expect.objectContaining({
        id: A.orgId,
        role: 'owner',
        status: 'active',
        plan: 'developer-beta',
      }),
    ]);
  });

  // ---------------------------------------------------------------- onboarding path
  it('C5: owner creates a project with a policy preset, then an API key that works once shown', async () => {
    const onboardingBefore = (
      await call('GET', `/api/v1/console/organizations/${A.orgId}/onboarding`, A.token)
    ).json();
    expect(onboardingBefore.next).toBe('project');

    const p = await call('POST', `/api/v1/console/organizations/${A.orgId}/projects`, A.token, {
      name: 'Invoices',
      preset: 'documents',
    });
    expect(p.statusCode).toBe(201);
    A.projectId = p.json().id;
    const proj = (await call('GET', `/api/v1/console/projects/${A.projectId}`, A.token)).json();
    expect(proj.policy.version).toBe(1);
    expect(proj.policy.document.allowedExtensions).toContain('.pdf');

    const k = await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, A.token, {
      scopes: ['upload', 'read'],
    });
    expect(k.statusCode).toBe(201);
    expect(k.headers['cache-control']).toBe('no-store');
    const raw = k.json().apiKey as string;
    expect(raw).toMatch(/^sug_[0-9a-f]{8}_[0-9a-f]{64}$/);
    const listed = JSON.stringify(
      (await call('GET', `/api/v1/console/projects/${A.projectId}/keys`, A.token)).json(),
    );
    expect(listed).not.toContain(raw.split('_')[2]!); // the secret is never shown again
    expect(listed).not.toMatch(/hmac/i);

    const s = await uploadSession(raw);
    expect(s.statusCode).toBe(201);
    const onboardingAfter = (
      await call('GET', `/api/v1/console/organizations/${A.orgId}/onboarding`, A.token)
    ).json();
    expect(onboardingAfter.steps.find((x: { id: string }) => x.id === 'api_key').done).toBe(true);
  });

  it('C6: rotation revokes the old key and returns a working new one; revocation stops a key', async () => {
    const k = (
      await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, A.token, {})
    ).json();
    const rot = await call('POST', `/api/v1/console/keys/${k.id}/rotate`, A.token, {});
    expect(rot.statusCode).toBe(201);
    expect((await uploadSession(k.apiKey)).statusCode).toBe(401);
    const fresh = rot.json().apiKey as string;
    expect((await uploadSession(fresh)).statusCode).toBe(201);
    expect(
      (await call('POST', `/api/v1/console/keys/${rot.json().id}/revoke`, A.token)).statusCode,
    ).toBe(204);
    expect((await uploadSession(fresh)).statusCode).toBe(401);
    expect(
      (await call('POST', `/api/v1/console/keys/${rot.json().id}/rotate`, A.token)).statusCode,
    ).toBe(409);
  });

  // ---------------------------------------------------------------- tenant isolation
  it('T1: customer B cannot read anything of customer A (direct API calls)', async () => {
    const keyId = (
      await call('GET', `/api/v1/console/projects/${A.projectId}/keys`, A.token)
    ).json().keys[0].id;
    const reads = [
      `/api/v1/console/organizations/${A.orgId}`,
      `/api/v1/console/organizations/${A.orgId}/members`,
      `/api/v1/console/organizations/${A.orgId}/projects`,
      `/api/v1/console/organizations/${A.orgId}/usage`,
      `/api/v1/console/organizations/${A.orgId}/onboarding`,
      `/api/v1/console/organizations/${A.orgId}/activity`,
      `/api/v1/console/projects/${A.projectId}`,
      `/api/v1/console/projects/${A.projectId}/policy`,
      `/api/v1/console/projects/${A.projectId}/keys`,
      `/api/v1/console/projects/${A.projectId}/files`,
    ];
    for (const url of reads) {
      const res = await call('GET', url, B.token);
      expect(res.statusCode, url).toBe(404);
    }
    const fileId = (await adminPool.query(`SELECT id FROM files LIMIT 1`)).rows[0]?.id;
    if (fileId)
      expect((await call('GET', `/api/v1/console/files/${fileId}`, B.token)).statusCode).toBe(404);
    expect((await call('POST', `/api/v1/console/keys/${keyId}/rotate`, B.token)).statusCode).toBe(
      404,
    );
  });

  it('T2: customer B cannot change anything of customer A', async () => {
    const keyId = (
      await call('GET', `/api/v1/console/projects/${A.projectId}/keys`, A.token)
    ).json().keys[0].id;
    const writes: Array<[string, string, unknown, number[]]> = [
      ['POST', `/api/v1/console/organizations/${A.orgId}/projects`, { name: 'Hijack' }, [403]],
      [
        'POST',
        `/api/v1/console/organizations/${A.orgId}/members`,
        { email: B.email, role: 'owner' },
        [403],
      ],
      ['PUT', `/api/v1/console/projects/${A.projectId}/policy`, { preset: 'images-only' }, [404]],
      ['POST', `/api/v1/console/projects/${A.projectId}/keys`, {}, [404]],
      ['POST', `/api/v1/console/keys/${keyId}/revoke`, undefined, [403]],
      ['DELETE', `/api/v1/console/organizations/${A.orgId}/members/${A.userId}`, undefined, [403]],
    ];
    for (const [m, url, payload, expected] of writes) {
      const res = await call(m, url, B.token, payload);
      expect(expected, `${m} ${url} -> ${res.statusCode}`).toContain(res.statusCode);
    }
    const stillActive = (
      await call('GET', `/api/v1/console/projects/${A.projectId}/keys`, A.token)
    ).json().keys[0];
    expect(stillActive.id).toBe(keyId);
  });

  it('T3: membership grants exactly the role given — developer, then viewer, then removal', async () => {
    expect(
      (
        await call('POST', `/api/v1/console/organizations/${A.orgId}/members`, A.token, {
          email: B.email,
          role: 'developer',
        })
      ).statusCode,
    ).toBe(201);
    expect((await call('GET', `/api/v1/console/projects/${A.projectId}`, B.token)).statusCode).toBe(
      200,
    );
    expect(
      (await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, B.token, {})).statusCode,
    ).toBe(201);
    expect(
      (
        await call('POST', `/api/v1/console/organizations/${A.orgId}/projects`, B.token, {
          name: 'Nope',
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await call('PUT', `/api/v1/console/projects/${A.projectId}/policy`, B.token, {
          preset: 'images-only',
        })
      ).statusCode,
    ).toBe(403);

    expect(
      (
        await call('PUT', `/api/v1/console/organizations/${A.orgId}/members/${B.userId}`, A.token, {
          role: 'viewer',
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, B.token, {})).statusCode,
    ).toBe(403);

    expect(
      (
        await call(
          'DELETE',
          `/api/v1/console/organizations/${A.orgId}/members/${B.userId}`,
          B.token,
        )
      ).statusCode,
    ).toBe(204);
    expect((await call('GET', `/api/v1/console/projects/${A.projectId}`, B.token)).statusCode).toBe(
      404,
    );
    // The last owner cannot leave.
    expect(
      (
        await call(
          'DELETE',
          `/api/v1/console/organizations/${A.orgId}/members/${A.userId}`,
          A.token,
        )
      ).statusCode,
    ).toBe(409);
  });

  it('T4: the database refuses customer/staff role crossing and direct customer inserts', async () => {
    await expect(
      adminPool.query(`UPDATE users SET role = 'admin' WHERE id = $1`, [A.userId]),
    ).rejects.toThrow(/customer and staff/);
    await expect(
      adminPool.query(
        `INSERT INTO users (email, password_hash, role) VALUES ($1, '$argon2id$x', 'customer')`,
        [`sneaky.${run}@x.test`],
      ),
    ).rejects.toThrow(/self-service registration/);
    await expect(
      apiPool.query(
        `INSERT INTO organizations (name, slug, created_by) VALUES ('x', 'xyz-${run}', $1)`,
        [A.userId],
      ),
    ).rejects.toThrow(/permission denied/);
  });

  // ---------------------------------------------------------------- limits
  it('L1: the developer-beta project limit is enforced in the database', async () => {
    const res2 = await call('POST', `/api/v1/console/organizations/${B.orgId}/projects`, B.token, {
      name: 'One',
    });
    expect(res2.statusCode).toBe(201);
    B.projectId = res2.json().id;
    await call('POST', `/api/v1/console/organizations/${B.orgId}/projects`, B.token, {
      name: 'Two',
    });
    await call('POST', `/api/v1/console/organizations/${B.orgId}/projects`, B.token, {
      name: 'Three',
    });
    const over = await call('POST', `/api/v1/console/organizations/${B.orgId}/projects`, B.token, {
      name: 'Four',
    });
    expect(over.statusCode).toBe(403);
    expect(over.json().code).toBe('LIMIT_REACHED');
    const usage = (
      await call('GET', `/api/v1/console/organizations/${B.orgId}/usage`, B.token)
    ).json();
    expect(usage.usage.projects).toEqual({ used: 3, limit: 3 });
  });

  it('L2: the monthly upload quota and the organisation file-size limit stop new upload sessions', async () => {
    const key = (
      await call('POST', `/api/v1/console/projects/${B.projectId}/keys`, B.token, {})
    ).json().apiKey;
    await adminPool.query(`UPDATE organizations SET max_monthly_uploads = 1 WHERE id = $1`, [
      B.orgId,
    ]);
    expect((await uploadSession(key)).statusCode).toBe(201);
    const over = await uploadSession(key);
    expect(over.statusCode).toBe(429);
    await adminPool.query(
      `UPDATE organizations SET max_monthly_uploads = 1000, max_file_bytes = 50 WHERE id = $1`,
      [B.orgId],
    );
    expect((await uploadSession(key, 100)).statusCode).toBe(400);
    await adminPool.query(`UPDATE organizations SET max_file_bytes = 26214400 WHERE id = $1`, [
      B.orgId,
    ]);
  });

  // ---------------------------------------------------------------- owner console
  it('O1: only staff administrators open the owner console', async () => {
    expect((await call('GET', '/api/v1/admin/overview', staffAuditorJwt)).statusCode).toBe(403);
    const res = await call('GET', '/api/v1/admin/overview', staffAdminJwt);
    expect(res.statusCode).toBe(200);
    const o = res.json();
    expect(o.customers.total).toBeGreaterThanOrEqual(2);
    expect(o.organizations.total).toBeGreaterThanOrEqual(2);
    expect(o.daily.length).toBeGreaterThan(25);
  });

  it('O2: the owner lists organisations and customers and opening one is audited', async () => {
    const list = (
      await call(
        'GET',
        `/api/v1/admin/organizations?search=${encodeURIComponent(run)}`,
        staffAdminJwt,
      )
    ).json();
    expect(list.organizations.map((x: { id: string }) => x.id).sort()).toEqual(
      [A.orgId, B.orgId].sort(),
    );
    const customers = (
      await call('GET', `/api/v1/admin/customers?search=${run}`, staffAdminJwt)
    ).json();
    expect(customers.customers.map((c: { email: string }) => c.email).sort()).toEqual(
      [A.email, B.email].sort(),
    );
    expect(JSON.stringify(customers)).not.toMatch(/argon2|password/i);
    const detail = await call('GET', `/api/v1/admin/organizations/${A.orgId}`, staffAdminJwt);
    expect(detail.statusCode).toBe(200);
    expect(detail.json().projects[0].name).toBe('Invoices');
    // The owner sees the same usage-against-limits figures as the customer's own console.
    const own = (
      await call('GET', `/api/v1/console/organizations/${A.orgId}/usage`, A.token)
    ).json();
    expect(detail.json().usage).toMatchObject({
      projects: own.usage.projects.used,
      activeApiKeys: own.usage.activeApiKeys.used,
      uploadsThisMonth: own.usage.uploadsThisMonth.used,
    });
    const audit = await adminPool.query(
      `SELECT 1 FROM audit_events WHERE action = 'admin.organization_viewed' AND details->>'organizationId' = $1`,
      [A.orgId],
    );
    expect(audit.rowCount).toBeGreaterThanOrEqual(1);
    for (const u of ['/api/v1/admin/security', '/api/v1/admin/operations']) {
      expect((await call('GET', u, staffAdminJwt)).statusCode).toBe(200);
    }
    expect(
      (await call('GET', '/api/v1/admin/operations', staffAdminJwt)).json().gcp.realCloudVerified,
    ).toBe(false);
  });

  it('O3: suspending an organisation stops its API keys and console writes; reactivation restores them', async () => {
    const key = (
      await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, A.token, {})
    ).json().apiKey;
    expect(
      (
        await call('POST', `/api/v1/admin/organizations/${A.orgId}/status`, staffAdminJwt, {
          status: 'suspended',
          reason: 'abuse test',
        })
      ).statusCode,
    ).toBe(400);
    const s = await call('POST', `/api/v1/admin/organizations/${A.orgId}/status`, staffAdminJwt, {
      status: 'suspended',
      reason: 'abuse investigation (test)',
      confirm: true,
    });
    expect(s.statusCode).toBe(200);
    expect((await uploadSession(key)).statusCode).toBe(401);
    expect(
      (await call('POST', `/api/v1/console/projects/${A.projectId}/keys`, A.token, {})).statusCode,
    ).toBe(403);
    expect(
      (await call('GET', `/api/v1/console/organizations/${A.orgId}`, A.token)).json().status,
    ).toBe('suspended');
    await call('POST', `/api/v1/admin/organizations/${A.orgId}/status`, staffAdminJwt, {
      status: 'active',
      confirm: true,
    });
    expect((await uploadSession(key)).statusCode).toBe(201);
  });
});
