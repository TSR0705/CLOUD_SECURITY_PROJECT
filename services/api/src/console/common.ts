/**
 * Shared helpers for the customer console API (P40).
 *
 * Tenant rule: every console query that reads tenant data joins `organization_members` on the
 * authenticated user, so a resource outside the caller's organisations is indistinguishable from
 * one that does not exist (404). Every write goes through a SECURITY DEFINER function that checks
 * membership and role again inside the database.
 */
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { ApiKeyDatabase } from '../auth/types.js';
import { createProblemDetails, ErrorTypes } from '../errors/problem.js';

export type Db = ApiKeyDatabase;

export const ORG_ROLES = ['owner', 'admin', 'developer', 'viewer'] as const;
export type OrgRole = (typeof ORG_ROLES)[number];
const RANK: Record<OrgRole, number> = { owner: 4, admin: 3, developer: 2, viewer: 1 };

export function atLeast(role: string | null | undefined, min: OrgRole): boolean {
  return !!role && role in RANK && RANK[role as OrgRole] >= RANK[min];
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const isUuid = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);

export function problem(
  request: FastifyRequest,
  reply: FastifyReply,
  status: number,
  detail: string,
  extra?: Record<string, unknown>,
) {
  const title =
    status === 400
      ? 'Bad Request'
      : status === 401
        ? 'Unauthorized'
        : status === 403
          ? 'Forbidden'
          : status === 404
            ? 'Not Found'
            : status === 409
              ? 'Conflict'
              : 'Error';
  const type =
    status === 400
      ? ErrorTypes.VALIDATION
      : status === 401
        ? ErrorTypes.UNAUTHORIZED
        : status === 403
          ? ErrorTypes.FORBIDDEN
          : status === 404
            ? ErrorTypes.NOT_FOUND
            : ErrorTypes.INTERNAL;
  return reply
    .status(status)
    .type('application/problem+json; charset=utf-8')
    .send(createProblemDetails(request, status, title, detail, type, extra));
}

/** Maps SQLSTATEs raised by the console_* functions to HTTP responses. */
export function dbProblem(request: FastifyRequest, reply: FastifyReply, err: unknown) {
  const e = err as { code?: string; message?: string };
  const msg = typeof e.message === 'string' ? e.message : 'request failed';
  switch (e.code) {
    case '42501':
      return problem(
        request,
        reply,
        403,
        'You do not have permission for this action in this organization',
      );
    case 'P0002':
      return problem(request, reply, 404, msg);
    case '23505':
      return problem(request, reply, 409, 'That name or e-mail is already in use');
    case '23514':
      return problem(request, reply, 409, msg);
    case '53400':
      return problem(request, reply, 403, msg, { code: 'LIMIT_REACHED' });
    case '22023':
    case '23502':
    case '22P02':
      return problem(request, reply, 400, msg);
    default:
      throw err;
  }
}

export function slugify(name: string): string {
  const base = name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 24)
    .replace(/-+$/g, '');
  return base.length >= 3 ? base : `org-${base || 'x'}`.slice(0, 24);
}

export function cleanName(v: unknown, min: number, max: number): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().replace(/\s+/g, ' ');
  return s.length >= min && s.length <= max && !/[\u0000-\u001f<>]/.test(s) ? s : null;
}

export function validateCustomerPassword(pw: unknown, email: string): string | null {
  if (typeof pw !== 'string') return 'Password is required';
  if (pw.length < 12) return 'Password must be at least 12 characters';
  if (pw.length > 128) return 'Password must not exceed 128 characters';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw)) {
    return 'Password must contain upper-case, lower-case and numeric characters';
  }
  if (pw.toLowerCase().includes(email.split('@')[0]!.toLowerCase())) {
    return 'Password must not contain your e-mail name';
  }
  return null;
}

export const EMAIL =
  /^[^\s@<>()[\]\\,;:"]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

/** The caller's role in an organisation, or null when not a member / org suspended. */
export async function orgRole(db: Db, userId: string, orgId: string): Promise<string | null> {
  if (!isUuid(orgId)) return null;
  const r = await db.query<{ role: string }>(
    `SELECT m.role FROM organization_members m JOIN organizations o ON o.id = m.organization_id
      WHERE m.user_id = $1 AND m.organization_id = $2`,
    [userId, orgId],
  );
  return r.rows[0]?.role ?? null;
}

/** Project (application) visible to the caller, with the caller's role in its organisation. */
export async function projectAccess(
  db: Db,
  userId: string,
  projectId: string,
): Promise<{ orgId: string; role: string; orgStatus: string } | null> {
  if (!isUuid(projectId)) return null;
  const r = await db.query<{ organization_id: string; role: string; status: string }>(
    `SELECT a.organization_id, m.role, o.status
       FROM applications a
       JOIN organization_members m ON m.organization_id = a.organization_id AND m.user_id = $1
       JOIN organizations o ON o.id = a.organization_id
      WHERE a.id = $2`,
    [userId, projectId],
  );
  const row = r.rows[0];
  return row ? { orgId: row.organization_id, role: row.role, orgStatus: row.status } : null;
}

export const iso = (v: unknown): string | null =>
  v === null || v === undefined ? null : v instanceof Date ? v.toISOString() : String(v);
