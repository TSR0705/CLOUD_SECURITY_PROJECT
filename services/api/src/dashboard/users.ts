/**
 * User Management (dashboard screen 2). Admin-only writes; admin/auditor reads.
 *   GET    /api/v1/users?search=&role=&status=&page=&pageSize=
 *   POST   /api/v1/users                 { name, username, email, role, password }
 *   PUT    /api/v1/users/:id             { name?, username?, email?, role?, status?, password? }
 *   DELETE /api/v1/users/:id             (soft delete: deactivates, revokes sessions)
 *
 * Roles are the gateway's real RBAC roles (admin, analyst, auditor — migration 001/P7).
 * Status is derived from the account row:
 *   Locked  = deactivated by an admin or temporarily locked after failed logins
 *   Pending = active but has never signed in
 *   Active  = active and has signed in at least once
 */

import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hashPassword } from '../auth/password.js';
import {
  COLORS,
  type Db,
  dayKeys,
  formatNumber,
  guards,
  niceTicks,
  pageParams,
  pct,
  pctChange,
  problem,
  searchTerm,
  totalPages,
  utcDateTime,
  UUID_RE,
} from './common.js';
import { createAuthenticateUserHook, requireRole } from '../auth/rbac.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
}

type DbRole = 'admin' | 'analyst' | 'auditor';
const ROLE_LABEL: Record<DbRole, string> = {
  admin: 'Admin',
  analyst: 'Analyst',
  auditor: 'Auditor',
};
/**
 * Customer accounts (role 'customer', migration 017) share the users table but belong to the developer
 * console, not to the operator dashboard. Every staff User Management query excludes them, so they are
 * neither listed, counted, edited nor deleted here.
 */
const STAFF_ONLY = `u.role <> 'customer'`;

const ROLE_FROM_LABEL: Record<string, DbRole> = {
  admin: 'admin',
  analyst: 'analyst',
  auditor: 'auditor',
};

interface UserRow {
  id: string;
  email: string;
  role: DbRole;
  is_active: boolean;
  locked_until: Date | null;
  failed_logins: number;
  created_at: Date;
  last_login_at: Date | null;
  display_name: string | null;
  username: string | null;
}

const STATUS_SQL = `CASE
    WHEN NOT u.is_active OR (u.locked_until IS NOT NULL AND u.locked_until > now()) THEN 'Locked'
    WHEN u.last_login_at IS NULL THEN 'Pending'
    ELSE 'Active' END`;

function initials(name: string): string {
  const parts = name
    .replace(/[._-]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const a = parts[0]?.[0] ?? '?';
  const b = parts.length > 1 ? parts[parts.length - 1]![0] : (parts[0]?.[1] ?? '');
  return `${a}${b}`.toUpperCase();
}

function present(u: UserRow) {
  const local = u.email.split('@')[0] ?? u.email;
  const name =
    u.display_name ??
    local
      .split(/[._-]+/)
      .filter(Boolean)
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join(' ');
  const locked = !u.is_active || (u.locked_until !== null && new Date(u.locked_until) > new Date());
  const status = locked ? 'Locked' : u.last_login_at ? 'Active' : 'Pending';
  return {
    id: u.id,
    initials: initials(name),
    name,
    username: u.username ?? local.toLowerCase(),
    email: u.email,
    role: ROLE_LABEL[u.role],
    status,
    lastLogin: u.last_login_at ? utcDateTime(u.last_login_at) : 'Never',
    createdAt: u.created_at.toISOString(),
    deactivated: !u.is_active,
    lockedUntil:
      u.locked_until && new Date(u.locked_until) > new Date() ? u.locked_until.toISOString() : null,
  };
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,38}[a-z0-9]$/;

export function validatePassword(pw: unknown): string | null {
  if (typeof pw !== 'string') return 'Password is required';
  if (pw.length < 12) return 'Password must be at least 12 characters';
  if (pw.length > 128) return 'Password must not exceed 128 characters';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw)) {
    return 'Password must contain upper-case, lower-case and numeric characters';
  }
  return null;
}

/** Maps the user-administration functions' SQLSTATEs to RFC 7807 responses. */
function dbProblem(request: FastifyRequest, reply: FastifyReply, err: unknown) {
  const e = err as { code?: string; message?: string; constraint?: string };
  switch (e.code) {
    case '42501':
      return problem(request, reply, 403, 'Forbidden', e.message ?? 'Not permitted');
    case 'P0002':
      return problem(request, reply, 404, 'Not Found', 'User not found');
    case '22023':
      return problem(request, reply, 400, 'Validation Error', e.message ?? 'Invalid change');
    case '23514':
      return problem(
        request,
        reply,
        409,
        'Conflict',
        'At least one active administrator must remain',
      );
    case '23505':
      return problem(request, reply, 409, 'Conflict', 'Email or username is already in use');
    default:
      throw err;
  }
}

export async function usersRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);
  const authenticate = createAuthenticateUserHook(opts.jwtPublicKeyPem);
  const readGuard = [authenticate, requireRole('admin', 'auditor')];

  app.get('/api/v1/users', { preHandler: readGuard }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const term = searchTerm(q);
    const roleQ =
      typeof q.role === 'string' ? (ROLE_FROM_LABEL[q.role.toLowerCase()] ?? null) : null;
    const statusQ =
      typeof q.status === 'string' && ['Active', 'Pending', 'Locked'].includes(q.status)
        ? q.status
        : null;
    const where = `WHERE u.deleted_at IS NULL
        AND ${STAFF_ONLY}
        AND ($1::text IS NULL OR u.email ILIKE $1 OR u.username ILIKE $1 OR u.display_name ILIKE $1)
        AND ($2::user_role IS NULL OR u.role = $2)
        AND ($3::text IS NULL OR ${STATUS_SQL} = $3)`;
    const params = [term, roleQ, statusQ];
    const totalRes = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM users u ${where}`,
      params,
    );
    const rows = await db.query<UserRow>(
      `SELECT u.id, u.email, u.role, u.is_active, u.locked_until, u.failed_logins, u.created_at,
              u.last_login_at, u.display_name, u.username
         FROM users u ${where}
        ORDER BY u.last_login_at DESC NULLS LAST, u.created_at DESC
        LIMIT $4 OFFSET $5`,
      [...params, pageSize, offset],
    );
    const total = Number(totalRes.rows[0]?.n ?? 0);

    // KPI & charts are computed over all (non-deleted) accounts, independent of filters.
    const agg = await db.query<{
      total: string;
      total_prev: string;
      active: string;
      pending: string;
      locked: string;
      admins: string;
      admins_prev: string;
      analysts: string;
      auditors: string;
    }>(
      `SELECT count(*) AS total,
              count(*) FILTER (WHERE u.created_at < now() - interval '30 days') AS total_prev,
              count(*) FILTER (WHERE ${STATUS_SQL} = 'Active') AS active,
              count(*) FILTER (WHERE ${STATUS_SQL} = 'Pending') AS pending,
              count(*) FILTER (WHERE ${STATUS_SQL} = 'Locked') AS locked,
              count(*) FILTER (WHERE u.role = 'admin') AS admins,
              count(*) FILTER (WHERE u.role = 'admin' AND u.created_at < now() - interval '30 days') AS admins_prev,
              count(*) FILTER (WHERE u.role = 'analyst') AS analysts,
              count(*) FILTER (WHERE u.role = 'auditor') AS auditors
         FROM users u WHERE u.deleted_at IS NULL AND ${STAFF_ONLY}`,
    );
    const a = agg.rows[0]!;
    const n = (k: keyof typeof a) => Number(a[k]);

    // Distinct users signing in per day over the last 7 days (from the audit chain).
    const logins = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', occurred_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
              count(DISTINCT actor_id) AS n
         FROM audit_events
        WHERE action = 'user.login_success' AND actor_type = 'user'
          AND occurred_at >= date_trunc('day', now() AT TIME ZONE 'UTC') - interval '6 days'
        GROUP BY 1`,
    );
    const weekActive = await db.query<{ cur: string; prev: string }>(
      `SELECT count(DISTINCT actor_id) FILTER (WHERE occurred_at >= now() - interval '7 days') AS cur,
              count(DISTINCT actor_id) FILTER (WHERE occurred_at <  now() - interval '7 days') AS prev
         FROM audit_events
        WHERE action = 'user.login_success' AND actor_type = 'user' AND occurred_at >= now() - interval '14 days'`,
    );
    const map = new Map(logins.rows.map((r) => [r.day, Number(r.n)]));
    const WEEKDAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const trend = dayKeys(7).map((d) => ({
      label: WEEKDAY[new Date(`${d.key}T00:00:00Z`).getUTCDay()]!,
      value: map.get(d.key) ?? 0,
    }));
    const peak = trend.reduce((m, p) => Math.max(m, p.value), 0);
    const totalUsers = n('total');

    return {
      users: rows.rows.map(present),
      total,
      page,
      pageSize,
      totalPages: totalPages(total, pageSize),
      metrics: {
        totalUsers,
        activeUsers: n('active'),
        administrators: n('admins'),
        lockedAccounts: n('locked'),
        pendingUsers: n('pending'),
        totalUsersChange: pctChange(totalUsers, n('total_prev')),
        activeUsersChange: pctChange(
          Number(weekActive.rows[0]?.cur ?? 0),
          Number(weekActive.rows[0]?.prev ?? 0),
        ),
        administratorsChange: pctChange(n('admins'), n('admins_prev')),
        lockedAccountsChange: '—',
      },
      activityTrend: {
        heroValue: formatNumber(Number(weekActive.rows[0]?.cur ?? 0)),
        peakValue: peak,
        data: trend,
        yTicks: niceTicks(peak),
        caption: 'Distinct users signing in per day (UTC)',
      },
      rolesDistribution: {
        centerValue: formatNumber(totalUsers),
        centerLabel: 'Users',
        segments: [
          {
            label: 'Admin',
            count: n('admins'),
            value: pct(n('admins'), totalUsers),
            color: COLORS.green,
          },
          {
            label: 'Analyst',
            count: n('analysts'),
            value: pct(n('analysts'), totalUsers),
            color: COLORS.lime,
          },
          {
            label: 'Auditor',
            count: n('auditors'),
            value: pct(n('auditors'), totalUsers),
            color: COLORS.amber,
          },
        ],
      },
      statusDistribution: {
        bars: [
          { label: 'Active', value: n('active'), color: COLORS.lime },
          { label: 'Pending', value: n('pending'), color: COLORS.amber },
          { label: 'Locked', value: n('locked'), color: COLORS.red },
        ],
      },
    };
  });

  app.post('/api/v1/users', { preHandler: g.admin }, async (request, reply) => {
    const b = (request.body ?? {}) as Record<string, unknown>;
    const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
    const username = typeof b.username === 'string' ? b.username.trim().toLowerCase() : '';
    const name = typeof b.name === 'string' ? b.name.trim() : '';
    const role = typeof b.role === 'string' ? ROLE_FROM_LABEL[b.role.toLowerCase()] : undefined;
    if (!EMAIL_RE.test(email) || email.length > 254)
      return problem(request, reply, 400, 'Validation Error', 'A valid email is required');
    if (!USERNAME_RE.test(username)) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'Username must be 3–40 characters: lower-case letters, digits, dot, dash or underscore',
      );
    }
    if (name.length < 1 || name.length > 80)
      return problem(request, reply, 400, 'Validation Error', 'Name must be 1–80 characters');
    if (!role)
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'Role must be Admin, Analyst or Auditor',
      );
    const pwErr = validatePassword(b.password);
    if (pwErr) return problem(request, reply, 400, 'Validation Error', pwErr);

    const dup = await db.query(
      `SELECT 1 FROM users WHERE email = $1 OR (username IS NOT NULL AND username = $2) LIMIT 1`,
      [email, username],
    );
    if ((dup.rows?.length ?? 0) > 0)
      return problem(request, reply, 409, 'Conflict', 'Email or username is already in use');

    const hash = await hashPassword(String(b.password));
    let newId: string;
    try {
      const ins = await db.query<{ id: string }>(
        `SELECT dashboard_user_create($1, $2, $3, $4::user_role, $5, $6) AS id`,
        [request.user!.id, email, hash, role, name, username],
      );
      newId = ins.rows[0]!.id;
    } catch (err) {
      return dbProblem(request, reply, err);
    }
    const row = (
      await db.query<UserRow>(
        `SELECT id, email, role, is_active, locked_until, failed_logins, created_at, last_login_at, display_name, username
           FROM users WHERE id = $1`,
        [newId],
      )
    ).rows[0]!;
    return reply.status(201).send(present(row));
  });

  app.put('/api/v1/users/:id', { preHandler: g.admin }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid user id');
    const b = (request.body ?? {}) as Record<string, unknown>;
    const cur = await db.query<UserRow>(
      `SELECT id, email, role, is_active, locked_until, failed_logins, created_at, last_login_at, display_name, username
         FROM users u WHERE u.id = $1 AND u.deleted_at IS NULL AND ${STAFF_ONLY}`,
      [id],
    );
    const user = cur.rows[0];
    if (!user) return problem(request, reply, 404, 'Not Found', 'User not found');
    const isSelf = id === request.user!.id;

    const changes: Record<string, unknown> = {};
    if (b.name !== undefined) {
      const name = String(b.name).trim();
      if (name.length < 1 || name.length > 80)
        return problem(request, reply, 400, 'Validation Error', 'Name must be 1–80 characters');
      changes.display_name = name;
    }
    if (b.username !== undefined) {
      const un = String(b.username).trim().toLowerCase();
      if (!USERNAME_RE.test(un))
        return problem(request, reply, 400, 'Validation Error', 'Invalid username');
      const dup = await db.query(`SELECT 1 FROM users WHERE username = $1 AND id <> $2`, [un, id]);
      if ((dup.rows?.length ?? 0) > 0)
        return problem(request, reply, 409, 'Conflict', 'Username is already in use');
      changes.username = un;
    }
    if (
      b.email !== undefined &&
      String(b.email).trim().toLowerCase() !== user.email.toLowerCase()
    ) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'Email is the sign-in identity and cannot be changed; create a new account instead',
      );
    }
    if (b.role !== undefined) {
      const role = ROLE_FROM_LABEL[String(b.role).toLowerCase()];
      if (!role)
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'Role must be Admin, Analyst or Auditor',
        );
      if (isSelf && role !== 'admin')
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'You cannot remove your own admin role',
        );
      changes.role = role;
    }
    let unlock = false;
    if (b.status !== undefined) {
      const st = String(b.status);
      if (st === 'Locked') {
        if (isSelf)
          return problem(
            request,
            reply,
            400,
            'Validation Error',
            'You cannot lock your own account',
          );
        changes.is_active = false;
      } else if (st === 'Active' || st === 'Pending') {
        changes.is_active = true;
        unlock = true;
      } else {
        return problem(request, reply, 400, 'Validation Error', 'Status must be Active or Locked');
      }
    }
    if (b.password !== undefined && b.password !== '') {
      const pwErr = validatePassword(b.password);
      if (pwErr) return problem(request, reply, 400, 'Validation Error', pwErr);
      changes.password_hash = await hashPassword(String(b.password));
    }

    // Self-protection, "at least one active admin", session revocation and the audit event
    // are enforced inside dashboard_user_update (SECURITY DEFINER, single transaction).
    try {
      await db.query(`SELECT dashboard_user_update($1, $2, $3, $4, $5::user_role, $6, $7, $8)`, [
        request.user!.id,
        id,
        (changes.display_name as string | undefined) ?? null,
        (changes.username as string | undefined) ?? null,
        (changes.role as string | undefined) ?? null,
        (changes.is_active as boolean | undefined) ?? null,
        (changes.password_hash as string | undefined) ?? null,
        unlock,
      ]);
    } catch (err) {
      return dbProblem(request, reply, err);
    }
    const after = await db.query<UserRow>(
      `SELECT id, email, role, is_active, locked_until, failed_logins, created_at, last_login_at, display_name, username
         FROM users WHERE id = $1`,
      [id],
    );
    return present(after.rows[0]!);
  });

  app.delete('/api/v1/users/:id', { preHandler: g.admin }, async (request, reply) => {
    const { id } = request.params as { id: string };
    if (!UUID_RE.test(id))
      return problem(request, reply, 400, 'Validation Error', 'Invalid user id');
    if (id === request.user!.id)
      return problem(request, reply, 400, 'Validation Error', 'You cannot delete your own account');
    const staff = await db.query(
      `SELECT 1 FROM users u WHERE u.id = $1 AND u.deleted_at IS NULL AND ${STAFF_ONLY}`,
      [id],
    );
    if (staff.rowCount === 0) return problem(request, reply, 404, 'Not Found', 'User not found');
    try {
      await db.query(`SELECT dashboard_user_delete($1, $2)`, [request.user!.id, id]);
    } catch (err) {
      return dbProblem(request, reply, err);
    }
    return reply.status(204).send();
  });
}
