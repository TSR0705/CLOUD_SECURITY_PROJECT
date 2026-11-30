/**
 * Platform owner console API (P40). Staff administrators only (`requireRole('admin')` on the
 * operator-dashboard token). Shows aggregate and per-tenant OPERATIONAL metadata — never file
 * contents, API key material or password hashes. Viewing one customer's details and changing an
 * organisation's status are written to the audit chain.
 *
 *   GET  /api/v1/admin/overview?range=30d
 *   GET  /api/v1/admin/organizations?search=&status=
 *   GET  /api/v1/admin/organizations/:id
 *   POST /api/v1/admin/organizations/:id/status      { status: active|suspended, reason }
 *   GET  /api/v1/admin/customers?search=
 *   GET  /api/v1/admin/security?range=7d
 *   GET  /api/v1/admin/operations
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { guards, parseRange, windowFor, type Db } from './common.js';
import { createProblemDetails, ErrorTypes } from '../errors/problem.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const iso = (v: unknown) => (v == null ? null : v instanceof Date ? v.toISOString() : String(v));
const num = (v: unknown) => (v == null ? 0 : Number(v));

function fail(request: FastifyRequest, reply: FastifyReply, status: number, detail: string) {
  const type =
    status === 404
      ? ErrorTypes.NOT_FOUND
      : status === 403
        ? ErrorTypes.FORBIDDEN
        : ErrorTypes.VALIDATION;
  const title = status === 404 ? 'Not Found' : status === 403 ? 'Forbidden' : 'Bad Request';
  return reply
    .status(status)
    .type('application/problem+json; charset=utf-8')
    .send(createProblemDetails(request, status, title, detail, type));
}

export async function adminRoutes(app: FastifyInstance, o: { db: Db; jwtPublicKeyPem: string }) {
  const { db } = o;
  const g = guards(o.jwtPublicKeyPem);

  app.get('/api/v1/admin/overview', { preHandler: g.admin }, async (request) => {
    const w = windowFor(parseRange((request.query as Record<string, unknown>)?.range, '30d'));
    const t = await db.query<Record<string, unknown>>(
      `SELECT
         (SELECT count(*) FROM users WHERE role::text = 'customer' AND deleted_at IS NULL) AS customers,
         (SELECT count(*) FROM users WHERE role::text = 'customer' AND created_at >= $1) AS new_customers,
         (SELECT count(*) FROM users WHERE role::text = 'customer' AND last_login_at >= $1) AS active_customers,
         (SELECT count(*) FROM organizations) AS organizations,
         (SELECT count(*) FROM organizations WHERE status = 'suspended') AS suspended,
         (SELECT count(DISTINCT a.organization_id) FROM upload_sessions us JOIN applications a ON a.id = us.application_id
           WHERE a.organization_id IS NOT NULL AND us.created_at >= $1) AS uploading_orgs,
         (SELECT count(*) FROM applications WHERE organization_id IS NOT NULL) AS projects,
         (SELECT count(*) FROM api_keys k JOIN applications a ON a.id = k.application_id
           WHERE a.organization_id IS NOT NULL AND k.revoked_at IS NULL
             AND (k.expires_at IS NULL OR k.expires_at > now())) AS active_keys,
         (SELECT count(*) FROM upload_sessions WHERE created_at >= $1) AS upload_sessions,
         (SELECT count(*) FROM upload_sessions WHERE created_at >= $1 AND status IN ('FAILED', 'EXPIRED')) AS failed_sessions,
         (SELECT COALESCE(sum(fv.size_bytes), 0) FROM file_versions fv WHERE fv.created_at >= $1) AS bytes`,
      [w.start],
    );
    const status = await db.query<{ status: string; n: string }>(
      `SELECT status::text AS status, count(*) AS n FROM files WHERE created_at >= $1 GROUP BY status`,
      [w.start],
    );
    const daily = await db.query<{ day: Date; registrations: string; uploads: string }>(
      `SELECT d::date AS day,
              (SELECT count(*) FROM users u WHERE u.role::text = 'customer' AND u.created_at::date = d::date) AS registrations,
              (SELECT count(*) FROM upload_sessions us WHERE us.created_at::date = d::date) AS uploads
         FROM generate_series($1::timestamptz::date, now()::date, interval '1 day') d ORDER BY d`,
      [w.start],
    );
    const replication = await db.query<{ status: string; n: string }>(
      `SELECT status::text AS status, count(*) AS n FROM replication_jobs GROUP BY status`,
    );
    const workers = await db.query<Record<string, unknown>>(
      // One row per service: its most recent instance, plus how many instances are alive. Every
      // restart registers a new instance, so listing all rows buried the live ones under stale ones.
      `SELECT DISTINCT ON (service) service, instance_id, last_seen,
              (now() - last_seen) < interval '90 seconds' AS alive,
              count(*) FILTER (WHERE (now() - last_seen) < interval '90 seconds')
                OVER (PARTITION BY service) AS alive_instances,
              count(*) OVER (PARTITION BY service) AS instances
         FROM service_heartbeats ORDER BY service, last_seen DESC`,
    );
    const r = t.rows[0]!;
    const files = Object.fromEntries(status.rows.map((x) => [x.status, num(x.n)]));
    const sessions = num(r.upload_sessions);
    return {
      range: w.key,
      customers: {
        total: num(r.customers),
        new: num(r.new_customers),
        signedIn: num(r.active_customers),
      },
      organizations: {
        total: num(r.organizations),
        suspended: num(r.suspended),
        uploading: num(r.uploading_orgs),
      },
      projects: num(r.projects),
      activeApiKeys: num(r.active_keys),
      uploads: {
        sessions,
        failedSessions: num(r.failed_sessions),
        failureRate: sessions === 0 ? null : num(r.failed_sessions) / sessions,
        bytes: num(r.bytes),
        byStatus: files,
      },
      daily: daily.rows.map((d) => ({
        day: iso(d.day)?.slice(0, 10),
        registrations: num(d.registrations),
        uploads: num(d.uploads),
      })),
      replication: Object.fromEntries(replication.rows.map((x) => [x.status, num(x.n)])),
      workers: workers.rows.map((x) => ({
        service: x.service,
        instance: x.instance_id,
        lastSeen: iso(x.last_seen),
        alive: x.alive,
        aliveInstances: num(x.alive_instances),
        instances: num(x.instances),
      })),
      notes: [
        '"signedIn" counts customers whose last sign-in falls in the range; per-day sign-in history is not recorded.',
        'API request volume is not persisted yet, so it is not shown.',
      ],
    };
  });

  app.get('/api/v1/admin/organizations', { preHandler: g.admin }, async (request) => {
    const q = (request.query ?? {}) as Record<string, unknown>;
    const search =
      typeof q.search === 'string' && q.search.trim() ? q.search.trim().slice(0, 80) : null;
    const status = q.status === 'active' || q.status === 'suspended' ? q.status : null;
    const r = await db.query<Record<string, unknown>>(
      `SELECT o.id, o.name, o.slug, o.status, o.plan, o.created_at,
              (SELECT u.email FROM organization_members m JOIN users u ON u.id = m.user_id
                WHERE m.organization_id = o.id AND m.role = 'owner' ORDER BY m.created_at LIMIT 1) AS owner_email,
              (SELECT count(*) FROM organization_members m WHERE m.organization_id = o.id) AS members,
              (SELECT count(*) FROM applications a WHERE a.organization_id = o.id) AS projects,
              (SELECT count(*) FROM upload_sessions us JOIN applications a ON a.id = us.application_id
                WHERE a.organization_id = o.id AND us.created_at >= now() - interval '30 days') AS uploads_30d,
              (SELECT count(*) FROM files f JOIN applications a ON a.id = f.application_id
                WHERE a.organization_id = o.id AND f.status IN ('BLOCKED', 'ERROR')
                  AND f.created_at >= now() - interval '30 days') AS blocked_or_error_30d,
              (SELECT max(us.created_at) FROM upload_sessions us JOIN applications a ON a.id = us.application_id
                WHERE a.organization_id = o.id) AS last_upload
         FROM organizations o
        WHERE ($1::text IS NULL OR o.name ILIKE '%' || $1 || '%' OR o.slug::text ILIKE '%' || $1 || '%')
          AND ($2::text IS NULL OR o.status = $2)
        ORDER BY o.created_at DESC LIMIT 200`,
      [search, status],
    );
    return {
      organizations: r.rows.map((x) => ({
        id: x.id,
        name: x.name,
        slug: x.slug,
        status: x.status,
        plan: x.plan,
        createdAt: iso(x.created_at),
        owner: x.owner_email,
        members: num(x.members),
        projects: num(x.projects),
        uploads30d: num(x.uploads_30d),
        blockedOrError30d: num(x.blocked_or_error_30d),
        lastUploadAt: iso(x.last_upload),
      })),
    };
  });

  app.get('/api/v1/admin/organizations/:id', { preHandler: g.admin }, async (request, reply) => {
    const id = String((request.params as Record<string, unknown>).id);
    if (!UUID.test(id)) return fail(request, reply, 404, 'Organization not found');
    const org = await db.query<Record<string, unknown>>(
      `SELECT * FROM organizations WHERE id = $1`,
      [id],
    );
    const row = org.rows[0];
    if (!row) return fail(request, reply, 404, 'Organization not found');
    const members = await db.query<Record<string, unknown>>(
      `SELECT u.id, u.email, u.display_name, m.role, u.last_login_at, u.is_active
         FROM organization_members m JOIN users u ON u.id = m.user_id WHERE m.organization_id = $1 ORDER BY m.created_at`,
      [id],
    );
    const projects = await db.query<Record<string, unknown>>(
      `SELECT a.id, a.display_name, a.created_at,
              (SELECT count(*) FROM api_keys k WHERE k.application_id = a.id AND k.revoked_at IS NULL) AS keys,
              (SELECT count(*) FROM files f WHERE f.application_id = a.id) AS files,
              (SELECT sp.version FROM security_policies sp WHERE sp.id = a.active_policy_id) AS policy_version
         FROM applications a WHERE a.organization_id = $1 ORDER BY a.created_at`,
      [id],
    );
    const failures = await db.query<Record<string, unknown>>(
      `SELECT f.id, f.status, f.created_at, d.primary_reason
         FROM files f JOIN applications a ON a.id = f.application_id
         LEFT JOIN LATERAL (SELECT primary_reason FROM security_decisions sd WHERE sd.file_version_id = f.current_version_id
                            ORDER BY sd.created_at DESC LIMIT 1) d ON true
        WHERE a.organization_id = $1 AND f.status IN ('BLOCKED', 'ERROR', 'IN_REVIEW')
        ORDER BY f.created_at DESC LIMIT 20`,
      [id],
    );
    // Usage against the limits, with the same definitions as the customer console and the
    // upload-session quota check (calendar month, database time).
    const usage = await db.query<Record<string, unknown>>(
      `SELECT (SELECT count(*) FROM applications a WHERE a.organization_id = $1 AND a.is_active) AS projects,
              (SELECT count(*) FROM api_keys k JOIN applications a ON a.id = k.application_id
                WHERE a.organization_id = $1 AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > now())) AS active_keys,
              (SELECT count(*) FROM upload_sessions us JOIN applications a ON a.id = us.application_id
                WHERE a.organization_id = $1 AND us.created_at >= date_trunc('month', now())) AS uploads_month,
              (SELECT COALESCE(sum(fv.size_bytes), 0) FROM files f JOIN applications a ON a.id = f.application_id
                 JOIN file_versions fv ON fv.id = f.current_version_id
                WHERE a.organization_id = $1 AND f.created_at >= date_trunc('month', now())) AS bytes_month`,
      [id],
    );
    const byStatus = await db.query<{ status: string; n: string }>(
      `SELECT f.status::text AS status, count(*) AS n FROM files f JOIN applications a ON a.id = f.application_id
        WHERE a.organization_id = $1 GROUP BY f.status`,
      [id],
    );
    const u = usage.rows[0]!;
    // Looking into a tenant is itself an audited action.
    await db.query(
      `SELECT audit_append('user', $1, 'admin.organization_viewed', '{}'::jsonb, $2::jsonb)`,
      [request.user!.id, JSON.stringify({ organizationId: id })],
    );
    return {
      id: row.id,
      name: row.name,
      slug: row.slug,
      status: row.status,
      plan: row.plan,
      createdAt: iso(row.created_at),
      suspendedAt: iso(row.suspended_at),
      suspendedReason: row.suspended_reason,
      limits: {
        projects: num(row.max_projects),
        activeApiKeys: num(row.max_active_api_keys),
        monthlyUploads: num(row.max_monthly_uploads),
        maxFileBytes: num(row.max_file_bytes),
      },
      usage: {
        projects: num(u.projects),
        activeApiKeys: num(u.active_keys),
        uploadsThisMonth: num(u.uploads_month),
        bytesThisMonth: num(u.bytes_month),
        filesByStatus: Object.fromEntries(byStatus.rows.map((x) => [x.status, num(x.n)])),
      },
      members: members.rows.map((m) => ({
        userId: m.id,
        email: m.email,
        displayName: m.display_name,
        role: m.role,
        lastLoginAt: iso(m.last_login_at),
        active: m.is_active,
      })),
      projects: projects.rows.map((p) => ({
        id: p.id,
        name: p.display_name,
        createdAt: iso(p.created_at),
        activeKeys: num(p.keys),
        files: num(p.files),
        policyVersion: p.policy_version == null ? null : num(p.policy_version),
      })),
      recentProblemFiles: failures.rows.map((f) => ({
        id: f.id,
        status: f.status,
        reason: f.primary_reason ?? null,
        at: iso(f.created_at),
      })),
    };
  });

  app.post(
    '/api/v1/admin/organizations/:id/status',
    { preHandler: g.admin },
    async (request, reply) => {
      const id = String((request.params as Record<string, unknown>).id);
      const b = (request.body ?? {}) as Record<string, unknown>;
      if (!UUID.test(id)) return fail(request, reply, 404, 'Organization not found');
      if (b.status !== 'active' && b.status !== 'suspended')
        return fail(request, reply, 400, 'status must be active or suspended');
      if (b.confirm !== true)
        return fail(request, reply, 400, 'Set confirm: true to change an organization status');
      try {
        await db.query(`SELECT admin_org_set_status($1, $2, $3, $4)`, [
          request.user!.id,
          id,
          b.status,
          typeof b.reason === 'string' ? b.reason : null,
        ]);
        return { id, status: b.status };
      } catch (err) {
        const e = err as { code?: string; message?: string };
        if (e.code === 'P0002') return fail(request, reply, 404, 'Organization not found');
        if (e.code === '22023') return fail(request, reply, 400, e.message ?? 'invalid request');
        if (e.code === '42501') return fail(request, reply, 403, 'Administrator role required');
        throw err;
      }
    },
  );

  app.get('/api/v1/admin/customers', { preHandler: g.admin }, async (request) => {
    const q = (request.query ?? {}) as Record<string, unknown>;
    const search =
      typeof q.search === 'string' && q.search.trim() ? q.search.trim().slice(0, 80) : null;
    const r = await db.query<Record<string, unknown>>(
      `SELECT u.id, u.email, u.display_name, u.created_at, u.last_login_at, u.is_active, u.locked_until,
              (SELECT count(*) FROM organization_members m WHERE m.user_id = u.id) AS orgs,
              (SELECT string_agg(o.name || ' (' || m.role || ')', ', ' ORDER BY o.name)
                 FROM organization_members m JOIN organizations o ON o.id = m.organization_id WHERE m.user_id = u.id) AS memberships
         FROM users u
        WHERE u.role::text = 'customer' AND u.deleted_at IS NULL
          AND ($1::text IS NULL OR u.email::text ILIKE '%' || $1 || '%' OR u.display_name ILIKE '%' || $1 || '%')
        ORDER BY u.created_at DESC LIMIT 200`,
      [search],
    );
    return {
      customers: r.rows.map((u) => ({
        id: u.id,
        email: u.email,
        displayName: u.display_name,
        registeredAt: iso(u.created_at),
        lastLoginAt: iso(u.last_login_at),
        active: u.is_active,
        locked: u.locked_until
          ? new Date(String(iso(u.locked_until))).getTime() > Date.now()
          : false,
        organizations: num(u.orgs),
        memberships: u.memberships ?? '',
      })),
    };
  });

  app.get('/api/v1/admin/security', { preHandler: g.admin }, async (request) => {
    const w = windowFor(parseRange((request.query as Record<string, unknown>)?.range, '7d'));
    const ev = await db.query<{ action: string; n: string }>(
      `SELECT action, count(*) AS n FROM audit_events
        WHERE occurred_at >= $1 AND action IN ('user.login_failure', 'user.locked_out', 'api_key.auth_failure',
              'REPLICATION_INTEGRITY_FAILED', 'REPLICATION_FAILED', 'admin.organization_status_changed')
        GROUP BY action`,
      [w.start],
    );
    const reasons = await db.query<{ reason: string; n: string }>(
      `SELECT primary_reason AS reason, count(*) AS n FROM security_decisions
        WHERE created_at >= $1 AND decision IN ('BLOCK', 'ERROR', 'QUARANTINE') GROUP BY primary_reason ORDER BY n DESC LIMIT 15`,
      [w.start],
    );
    const promotion = await db.query<{ outcome: string; n: string }>(
      `SELECT COALESCE(outcome, status::text) AS outcome, count(*) AS n FROM promotion_jobs
        WHERE created_at >= $1 AND (status IN ('FAILED', 'DEAD') OR outcome IN ('HASH_MISMATCH', 'STORAGE_FAILED', 'AUDIT_FAILED'))
        GROUP BY 1`,
      [w.start],
    );
    const scanner = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM scan_jobs WHERE created_at >= $1 AND status IN ('FAILED', 'DEAD')`,
      [w.start],
    );
    const topBlockedOrgs = await db.query<Record<string, unknown>>(
      `SELECT o.id, o.name, count(*) AS blocked FROM files f JOIN applications a ON a.id = f.application_id
         JOIN organizations o ON o.id = a.organization_id
        WHERE f.status = 'BLOCKED' AND f.created_at >= $1 GROUP BY o.id, o.name ORDER BY blocked DESC LIMIT 10`,
      [w.start],
    );
    return {
      range: w.key,
      events: Object.fromEntries(ev.rows.map((x) => [x.action, num(x.n)])),
      blockReasons: reasons.rows.map((x) => ({ reason: x.reason, count: num(x.n) })),
      promotionFailures: Object.fromEntries(promotion.rows.map((x) => [x.outcome, num(x.n)])),
      scannerFailedJobs: num(scanner.rows[0]?.n),
      organizationsWithMostBlockedFiles: topBlockedOrgs.rows.map((x) => ({
        id: x.id,
        name: x.name,
        blocked: num(x.blocked),
      })),
      notes: ['Rate-limit rejections are not persisted yet, so they are not counted here.'],
    };
  });

  app.get('/api/v1/admin/operations', { preHandler: g.admin }, async () => {
    const queues = await db.query<Record<string, unknown>>(
      `SELECT 'scan' AS queue, status::text AS status, count(*) AS n,
              CASE WHEN status = 'QUEUED' THEN EXTRACT(EPOCH FROM (now() - min(created_at))) END AS oldest_queued_s
         FROM scan_jobs GROUP BY status
       UNION ALL
       SELECT 'promotion', status::text, count(*), CASE WHEN status = 'QUEUED' THEN EXTRACT(EPOCH FROM (now() - min(created_at))) END
         FROM promotion_jobs GROUP BY status
       UNION ALL
       SELECT 'replication', status::text, count(*), CASE WHEN status = 'QUEUED' THEN EXTRACT(EPOCH FROM (now() - min(created_at))) END
         FROM replication_jobs GROUP BY status`,
    );
    const stuck = await db.query<Record<string, unknown>>(
      `SELECT 'scan' AS queue, id, attempts, locked_by, locked_at FROM scan_jobs
        WHERE status = 'RUNNING' AND locked_at < now() - interval '15 minutes'
       UNION ALL
       SELECT 'promotion', id, attempts, locked_by, locked_at FROM promotion_jobs
        WHERE status = 'RUNNING' AND locked_at < now() - interval '15 minutes'
       UNION ALL
       SELECT 'replication', id, attempts, locked_by, locked_at FROM replication_jobs
        WHERE status = 'RUNNING' AND locked_at < now() - interval '15 minutes'
       LIMIT 50`,
    );
    const failedReplication = await db.query<Record<string, unknown>>(
      `SELECT id, status, attempts, left(last_error, 160) AS last_error, finished_at FROM replication_jobs
        WHERE status IN ('FAILED', 'DEAD') ORDER BY finished_at DESC NULLS LAST LIMIT 20`,
    );
    const last = await db.query<Record<string, unknown>>(
      `SELECT (SELECT max(finished_at) FROM scan_jobs WHERE status = 'SUCCEEDED') AS last_scan,
              (SELECT max(finished_at) FROM promotion_jobs WHERE status = 'SUCCEEDED') AS last_promotion,
              (SELECT max(finished_at) FROM replication_jobs WHERE status = 'SUCCEEDED') AS last_replication`,
    );
    const l = last.rows[0] ?? {};
    return {
      queues: queues.rows.map((q) => ({
        queue: q.queue,
        status: q.status,
        count: num(q.n),
        oldestQueuedSeconds: q.oldest_queued_s == null ? null : Math.round(num(q.oldest_queued_s)),
      })),
      stuckJobs: stuck.rows.map((s) => ({
        queue: s.queue,
        id: s.id,
        attempts: num(s.attempts),
        lockedBy: s.locked_by,
        lockedAt: iso(s.locked_at),
      })),
      failedReplication: failedReplication.rows.map((f) => ({
        id: f.id,
        status: f.status,
        attempts: num(f.attempts),
        error: f.last_error,
        at: iso(f.finished_at),
      })),
      lastSuccess: {
        scan: iso(l.last_scan),
        promotion: iso(l.last_promotion),
        replication: iso(l.last_replication),
      },
      gcp: {
        status: 'implemented; verified on the fake-gcs-server emulator only',
        realCloudVerified: false,
        reason: 'Google Cloud billing is not active for the authorised project',
      },
    };
  });
}
