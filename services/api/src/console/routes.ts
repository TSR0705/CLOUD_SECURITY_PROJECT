/**
 * Customer console API (P40) — self-service accounts, organisations, members, projects,
 * upload policies, API keys, files, usage, onboarding and activity.
 *
 *   POST /api/v1/console/register | login | refresh | logout      GET /api/v1/console/me
 *   POST /api/v1/console/organizations                             GET  .../organizations/:orgId
 *   GET|POST .../organizations/:orgId/members    PUT|DELETE .../organizations/:orgId/members/:userId
 *   GET|POST .../organizations/:orgId/projects   GET .../organizations/:orgId/{usage,onboarding,activity}
 *   GET .../projects/:projectId   GET|PUT .../projects/:projectId/policy
 *   GET|POST .../projects/:projectId/keys   POST .../keys/:keyId/{revoke,rotate}
 *   GET .../projects/:projectId/files       GET .../files/:fileId
 *
 * Roles inside an organisation: viewer (read) < developer (+ API keys) < admin (+ projects,
 * policies, members) < owner (+ owners). See ADR 0011.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  getPresetByName,
  parsePolicyDocument,
  toCanonicalJson,
  computePolicyHash,
  CANONICAL_PRESETS,
} from '@sug/policy-engine';
import { hashPassword } from '../auth/password.js';
import { generateRawKey, computeKeyHmac } from '../auth/keys.js';
import { ACCESS_TOKEN_EXPIRATION_SECONDS } from '../auth/jwt.js';
import type { UserService } from '../auth/user-service.js';
import { createConsoleAuthHook, createConsoleToken } from './auth.js';
import {
  type Db,
  ORG_ROLES,
  cleanName,
  dbProblem,
  EMAIL,
  iso,
  isUuid,
  orgRole,
  problem,
  projectAccess,
  slugify,
  validateCustomerPassword,
} from './common.js';

export interface ConsoleRouteOptions {
  db: Db;
  userService: UserService;
  jwtPrivateKeyPem: string;
  jwtPublicKeyPem: string;
  apiKeyPepper: string;
  cookieSecure: boolean;
}

export const CONSOLE_REFRESH_COOKIE = 'sug_console_refresh';
const SCOPES = ['upload', 'read', 'files:delete'] as const;

type Body = Record<string, unknown>;
const body = (r: FastifyRequest): Body =>
  r.body && typeof r.body === 'object' ? (r.body as Body) : {};
const param = (r: FastifyRequest, k: string): string =>
  String((r.params as Record<string, unknown>)[k] ?? '');

function policyFrom(input: Body): {
  doc: ReturnType<typeof parsePolicyDocument>;
  preset: string | null;
} {
  if (typeof input.preset === 'string') {
    const base = getPresetByName(input.preset);
    const doc = { ...base } as Record<string, unknown>;
    if (input.maxFileSize !== undefined) doc.maxFileSize = Number(input.maxFileSize);
    return { doc: parsePolicyDocument(doc), preset: input.preset };
  }
  if (input.document && typeof input.document === 'object') {
    return { doc: parsePolicyDocument(input.document), preset: null };
  }
  return { doc: parsePolicyDocument({ ...getPresetByName('documents') }), preset: 'documents' };
}

export async function consoleRoutes(app: FastifyInstance, o: ConsoleRouteOptions): Promise<void> {
  const { db } = o;
  const auth = createConsoleAuthHook(o.jwtPublicKeyPem);
  const authed = { preHandler: [auth] };
  const strict = { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } };
  const cookieOpts = {
    path: '/api/v1/console',
    httpOnly: true,
    secure: o.cookieSecure,
    sameSite: 'strict' as const,
  };
  const uid = (r: FastifyRequest) => r.consoleUser!.id;

  async function issue(reply: FastifyReply, user: { id: string; email: string }) {
    const accessToken = await createConsoleToken(user, o.jwtPrivateKeyPem);
    const { rawToken, expiresAt } = await o.userService.createRefreshToken(user.id);
    reply.setCookie(CONSOLE_REFRESH_COOKIE, rawToken, { ...cookieOpts, expires: expiresAt });
    return { accessToken, tokenType: 'Bearer', expiresIn: ACCESS_TOKEN_EXPIRATION_SECONDS, user };
  }

  // ------------------------------------------------------------------ account
  app.post('/api/v1/console/register', strict, async (request, reply) => {
    const b = body(request);
    const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
    if (!EMAIL.test(email) || email.length > 254)
      return problem(request, reply, 400, 'A valid e-mail address is required');
    const pwErr = validateCustomerPassword(b.password, email);
    if (pwErr) return problem(request, reply, 400, pwErr);
    const displayName = cleanName(b.displayName, 1, 80);
    if (!displayName)
      return problem(request, reply, 400, 'Your name is required (1-80 characters)');
    const orgName = cleanName(b.organizationName, 2, 80);
    if (!orgName)
      return problem(request, reply, 400, 'An organization name is required (2-80 characters)');
    const hash = await hashPassword(String(b.password));
    for (let attempt = 0; attempt < 3; attempt++) {
      const slug =
        attempt === 0
          ? slugify(orgName)
          : `${slugify(orgName).slice(0, 20)}-${Math.random().toString(36).slice(2, 6)}`;
      try {
        const r = await db.query<{ user_id: string; organization_id: string }>(
          `SELECT * FROM console_register($1, $2, $3, $4, $5)`,
          [email, hash, displayName, orgName, slug],
        );
        const row = r.rows[0]!;
        const tokens = await issue(reply, { id: row.user_id, email });
        return reply.status(201).send({ ...tokens, organizationId: row.organization_id });
      } catch (err) {
        const e = err as { code?: string; constraint?: string; message?: string };
        // Retry only an organisation slug collision; a duplicate e-mail is reported as such.
        if (e.code === '23505' && /slug/.test(`${e.constraint ?? ''} ${e.message ?? ''}`)) continue;
        if (e.code === '23505')
          return problem(request, reply, 409, 'An account with this e-mail already exists');
        return dbProblem(request, reply, err);
      }
    }
    return problem(
      request,
      reply,
      409,
      'Could not allocate an organization address; try another name',
    );
  });

  app.post('/api/v1/console/login', strict, async (request, reply) => {
    const b = body(request);
    const result = await o.userService.authenticate(
      String(b.email ?? ''),
      String(b.password ?? ''),
      request.ip,
      request.id,
      'customer',
    );
    if (!result.success || !result.user) {
      return problem(
        request,
        reply,
        401,
        result.locked
          ? 'Account temporarily locked after repeated failures; try again later'
          : 'Invalid e-mail or password',
      );
    }
    return reply.send(await issue(reply, { id: result.user.id, email: result.user.email }));
  });

  app.post('/api/v1/console/refresh', strict, async (request, reply) => {
    const raw = request.cookies?.[CONSOLE_REFRESH_COOKIE];
    if (!raw) return problem(request, reply, 401, 'Missing session');
    const rotated = await o.userService.rotateRefreshToken(raw, request.id, 'customer');
    if (!rotated.success || !rotated.user || !rotated.newRawToken) {
      reply.clearCookie(CONSOLE_REFRESH_COOKIE, { path: cookieOpts.path });
      return problem(request, reply, 401, 'Session expired; sign in again');
    }
    reply.setCookie(CONSOLE_REFRESH_COOKIE, rotated.newRawToken, {
      ...cookieOpts,
      expires: new Date(Date.now() + 7 * 86_400_000), // same lifetime the rotation stores
    });
    const user = { id: rotated.user.id, email: rotated.user.email };
    return reply.send({
      accessToken: await createConsoleToken(user, o.jwtPrivateKeyPem),
      tokenType: 'Bearer',
      expiresIn: ACCESS_TOKEN_EXPIRATION_SECONDS,
      user,
    });
  });

  app.post('/api/v1/console/logout', async (request, reply) => {
    const raw = request.cookies?.[CONSOLE_REFRESH_COOKIE];
    if (raw) await o.userService.revokeRefreshToken(raw, request.id);
    reply.clearCookie(CONSOLE_REFRESH_COOKIE, { path: cookieOpts.path });
    return reply.status(204).send();
  });

  app.get('/api/v1/console/me', authed, async (request) => {
    const u = await db.query<{
      id: string;
      email: string;
      display_name: string | null;
      created_at: Date;
    }>(`SELECT id, email, display_name, created_at FROM users WHERE id = $1`, [uid(request)]);
    const orgs = await db.query<Record<string, unknown>>(
      `SELECT o.id, o.name, o.slug, o.status, o.plan, m.role
         FROM organization_members m JOIN organizations o ON o.id = m.organization_id
        WHERE m.user_id = $1 ORDER BY o.created_at`,
      [uid(request)],
    );
    const me = u.rows[0]!;
    return {
      user: {
        id: me.id,
        email: me.email,
        displayName: me.display_name,
        createdAt: iso(me.created_at),
      },
      organizations: orgs.rows,
    };
  });

  // ------------------------------------------------------------------ organisations
  app.post('/api/v1/console/organizations', authed, async (request, reply) => {
    const name = cleanName(body(request).name, 2, 80);
    if (!name)
      return problem(request, reply, 400, 'An organization name is required (2-80 characters)');
    try {
      const r = await db.query<{ id: string }>(`SELECT console_org_create($1, $2, $3) AS id`, [
        uid(request),
        name,
        `${slugify(name).slice(0, 20)}-${Math.random().toString(36).slice(2, 6)}`,
      ]);
      return reply.status(201).send({ id: r.rows[0]!.id, name });
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  app.get('/api/v1/console/organizations/:orgId', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    const role = await orgRole(db, uid(request), orgId);
    if (!role) return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT id, name, slug, status, plan, max_projects, max_active_api_keys, max_monthly_uploads,
              max_file_bytes, created_at, suspended_reason FROM organizations WHERE id = $1`,
      [orgId],
    );
    const org = r.rows[0]!;
    return {
      id: org.id,
      name: org.name,
      slug: org.slug,
      status: org.status,
      plan: org.plan,
      createdAt: iso(org.created_at),
      suspendedReason: org.suspended_reason,
      yourRole: role,
      limits: {
        projects: Number(org.max_projects),
        activeApiKeys: Number(org.max_active_api_keys),
        monthlyUploads: Number(org.max_monthly_uploads),
        maxFileBytes: Number(org.max_file_bytes),
      },
    };
  });

  // ------------------------------------------------------------------ members
  app.get('/api/v1/console/organizations/:orgId/members', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    if (!(await orgRole(db, uid(request), orgId)))
      return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT u.id, u.email, u.display_name, m.role, m.created_at
         FROM organization_members m JOIN users u ON u.id = m.user_id
        WHERE m.organization_id = $1 ORDER BY m.created_at`,
      [orgId],
    );
    return {
      members: r.rows.map((m) => ({
        userId: m.id,
        email: m.email,
        displayName: m.display_name,
        role: m.role,
        addedAt: iso(m.created_at),
      })),
    };
  });

  app.post('/api/v1/console/organizations/:orgId/members', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    const b = body(request);
    if (!isUuid(orgId)) return problem(request, reply, 404, 'Organization not found');
    const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
    const role = String(b.role ?? 'developer');
    if (!EMAIL.test(email))
      return problem(request, reply, 400, 'A valid e-mail address is required');
    if (!(ORG_ROLES as readonly string[]).includes(role))
      return problem(request, reply, 400, 'Unknown role');
    try {
      const r = await db.query<{ id: string }>(`SELECT console_member_add($1, $2, $3, $4) AS id`, [
        uid(request),
        orgId,
        email,
        role,
      ]);
      return reply.status(201).send({ userId: r.rows[0]!.id, role });
    } catch (err) {
      if ((err as { code?: string }).code === '23505') {
        return problem(request, reply, 409, 'That person is already a member');
      }
      return dbProblem(request, reply, err);
    }
  });

  app.put(
    '/api/v1/console/organizations/:orgId/members/:userId',
    authed,
    async (request, reply) => {
      const orgId = param(request, 'orgId');
      const target = param(request, 'userId');
      const role = String(body(request).role ?? '');
      if (!isUuid(orgId) || !isUuid(target))
        return problem(request, reply, 404, 'Member not found');
      if (!(ORG_ROLES as readonly string[]).includes(role))
        return problem(request, reply, 400, 'Unknown role');
      try {
        await db.query(`SELECT console_member_set_role($1, $2, $3, $4)`, [
          uid(request),
          orgId,
          target,
          role,
        ]);
        return { userId: target, role };
      } catch (err) {
        return dbProblem(request, reply, err);
      }
    },
  );

  app.delete(
    '/api/v1/console/organizations/:orgId/members/:userId',
    authed,
    async (request, reply) => {
      const orgId = param(request, 'orgId');
      const target = param(request, 'userId');
      if (!isUuid(orgId) || !isUuid(target))
        return problem(request, reply, 404, 'Member not found');
      try {
        await db.query(`SELECT console_member_remove($1, $2, $3)`, [uid(request), orgId, target]);
        return reply.status(204).send();
      } catch (err) {
        return dbProblem(request, reply, err);
      }
    },
  );

  // ------------------------------------------------------------------ projects
  app.get('/api/v1/console/organizations/:orgId/projects', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    if (!(await orgRole(db, uid(request), orgId)))
      return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT a.id, a.display_name, a.is_active, a.created_at,
              (SELECT count(*) FROM api_keys k WHERE k.application_id = a.id AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > now()))::int AS active_keys,
              (SELECT count(*) FROM files f WHERE f.application_id = a.id)::int AS files,
              (SELECT max(us.created_at) FROM upload_sessions us WHERE us.application_id = a.id) AS last_upload
         FROM applications a WHERE a.organization_id = $1 ORDER BY a.created_at`,
      [orgId],
    );
    return {
      projects: r.rows.map((p) => ({
        id: p.id,
        name: p.display_name,
        active: p.is_active,
        createdAt: iso(p.created_at),
        activeKeys: p.active_keys,
        files: p.files,
        lastUploadAt: iso(p.last_upload),
      })),
    };
  });

  app.post('/api/v1/console/organizations/:orgId/projects', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    const b = body(request);
    if (!isUuid(orgId)) return problem(request, reply, 404, 'Organization not found');
    const name = cleanName(b.name, 2, 40);
    if (!name) return problem(request, reply, 400, 'A project name is required (2-40 characters)');
    let policy;
    try {
      policy = policyFrom(b);
    } catch (err) {
      return problem(
        request,
        reply,
        400,
        `Invalid upload policy: ${(err as Error).message.slice(0, 300)}`,
      );
    }
    const canonical = toCanonicalJson(policy.doc);
    try {
      const r = await db.query<{ id: string }>(
        `SELECT console_project_create($1, $2, $3, $4::jsonb, $5) AS id`,
        [uid(request), orgId, name, canonical, computePolicyHash(canonical)],
      );
      return reply.status(201).send({ id: r.rows[0]!.id, name, policyPreset: policy.preset });
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  app.get('/api/v1/console/projects/:projectId', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    const access = await projectAccess(db, uid(request), projectId);
    if (!access) return problem(request, reply, 404, 'Project not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT a.id, a.display_name, a.is_active, a.created_at, a.organization_id,
              sp.version AS policy_version, sp.document AS policy
         FROM applications a LEFT JOIN security_policies sp ON sp.id = a.active_policy_id
        WHERE a.id = $1`,
      [projectId],
    );
    const p = r.rows[0]!;
    return {
      id: p.id,
      name: p.display_name,
      organizationId: p.organization_id,
      active: p.is_active,
      createdAt: iso(p.created_at),
      yourRole: access.role,
      policy: p.policy ? { version: p.policy_version, document: p.policy } : null,
    };
  });

  app.get('/api/v1/console/policy-presets', authed, async () => ({
    presets: Object.entries(CANONICAL_PRESETS).map(([name, doc]) => ({
      name,
      maxFileSize: doc.maxFileSize,
      allowedExtensions: doc.allowedExtensions,
      allowedMimeTypes: doc.allowedMimeTypes,
    })),
  }));

  app.get('/api/v1/console/projects/:projectId/policy', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    if (!(await projectAccess(db, uid(request), projectId)))
      return problem(request, reply, 404, 'Project not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT sp.id, sp.version, sp.document, encode(sp.document_sha256, 'hex') AS sha256, sp.created_at,
              (sp.id = a.active_policy_id) AS active
         FROM security_policies sp JOIN applications a ON a.id = sp.application_id
        WHERE sp.application_id = $1 ORDER BY sp.version DESC LIMIT 20`,
      [projectId],
    );
    return {
      versions: r.rows.map((v) => ({
        id: v.id,
        version: v.version,
        active: v.active,
        sha256: v.sha256,
        createdAt: iso(v.created_at),
        document: v.document,
      })),
    };
  });

  app.put('/api/v1/console/projects/:projectId/policy', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    if (!(await projectAccess(db, uid(request), projectId)))
      return problem(request, reply, 404, 'Project not found');
    let policy;
    try {
      policy = policyFrom(body(request));
    } catch (err) {
      return problem(
        request,
        reply,
        400,
        `Invalid upload policy: ${(err as Error).message.slice(0, 300)}`,
      );
    }
    const canonical = toCanonicalJson(policy.doc);
    try {
      const r = await db.query<{ id: string }>(
        `SELECT console_policy_set($1, $2, $3::jsonb, $4) AS id`,
        [uid(request), projectId, canonical, computePolicyHash(canonical)],
      );
      return { policyId: r.rows[0]!.id, preset: policy.preset };
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  // ------------------------------------------------------------------ API keys
  app.get('/api/v1/console/projects/:projectId/keys', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    if (!(await projectAccess(db, uid(request), projectId)))
      return problem(request, reply, 404, 'Project not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT k.id, k.key_prefix, k.scopes, k.created_at, k.expires_at, k.revoked_at, k.last_used_at, u.email
         FROM api_keys k LEFT JOIN users u ON u.id = k.created_by
        WHERE k.application_id = $1 ORDER BY k.created_at DESC`,
      [projectId],
    );
    const now = Date.now();
    return {
      keys: r.rows.map((k) => ({
        id: k.id,
        prefix: `sug_${String(k.key_prefix)}_…`,
        scopes: k.scopes,
        createdBy: k.email ?? null,
        createdAt: iso(k.created_at),
        expiresAt: iso(k.expires_at),
        revokedAt: iso(k.revoked_at),
        lastUsedAt: iso(k.last_used_at),
        status: k.revoked_at
          ? 'revoked'
          : k.expires_at && new Date(String(iso(k.expires_at))).getTime() < now
            ? 'expired'
            : 'active',
      })),
    };
  });

  function keyInput(b: Body): { scopes: string[]; expiresAt: Date | null } | string {
    const scopes = Array.isArray(b.scopes) ? b.scopes.map(String) : ['upload', 'read'];
    if (scopes.length === 0 || !scopes.every((s) => (SCOPES as readonly string[]).includes(s))) {
      return 'scopes must be a non-empty subset of upload, read, files:delete';
    }
    let expiresAt: Date | null = null;
    if (b.expiresInDays !== undefined && b.expiresInDays !== null) {
      const days = Number(b.expiresInDays);
      if (!Number.isInteger(days) || days < 1 || days > 365) return 'expiresInDays must be 1-365';
      expiresAt = new Date(Date.now() + days * 86_400_000);
    }
    return { scopes: [...new Set(scopes)], expiresAt };
  }

  app.post('/api/v1/console/projects/:projectId/keys', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    if (!(await projectAccess(db, uid(request), projectId)))
      return problem(request, reply, 404, 'Project not found');
    const input = keyInput(body(request));
    if (typeof input === 'string') return problem(request, reply, 400, input);
    const raw = generateRawKey();
    try {
      const r = await db.query<{ id: string }>(
        `SELECT console_api_key_create($1, $2, $3, $4, $5::text[], $6) AS id`,
        [
          uid(request),
          projectId,
          raw.keyPrefix,
          computeKeyHmac(raw.secret, o.apiKeyPepper),
          input.scopes,
          input.expiresAt,
        ],
      );
      reply.header('Cache-Control', 'no-store');
      return reply.status(201).send({
        id: r.rows[0]!.id,
        apiKey: raw.rawKey,
        prefix: `sug_${raw.keyPrefix}_…`,
        scopes: input.scopes,
        expiresAt: iso(input.expiresAt),
        notice: 'Store this key now. SUG keeps only a keyed hash and cannot show it again.',
      });
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  app.post('/api/v1/console/keys/:keyId/revoke', authed, async (request, reply) => {
    const keyId = param(request, 'keyId');
    if (!isUuid(keyId)) return problem(request, reply, 404, 'API key not found');
    try {
      await db.query(`SELECT console_api_key_revoke($1, $2)`, [uid(request), keyId]);
      return reply.status(204).send();
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  app.post('/api/v1/console/keys/:keyId/rotate', authed, async (request, reply) => {
    const keyId = param(request, 'keyId');
    if (!isUuid(keyId)) return problem(request, reply, 404, 'API key not found');
    const old = await db.query<{
      application_id: string;
      scopes: string[];
      revoked_at: Date | null;
    }>(
      `SELECT k.application_id, k.scopes, k.revoked_at FROM api_keys k
         JOIN applications a ON a.id = k.application_id
         JOIN organization_members m ON m.organization_id = a.organization_id AND m.user_id = $1
        WHERE k.id = $2`,
      [uid(request), keyId],
    );
    const row = old.rows[0];
    if (!row) return problem(request, reply, 404, 'API key not found');
    if (row.revoked_at)
      return problem(request, reply, 409, 'This key is already revoked; create a new key instead');
    const input = keyInput(
      body(request).scopes ? body(request) : { ...body(request), scopes: row.scopes },
    );
    if (typeof input === 'string') return problem(request, reply, 400, input);
    const raw = generateRawKey();
    try {
      // One statement = one transaction: the old key is revoked and the new one created together.
      const r = await db.query<{ id: string }>(
        `WITH revoked AS (SELECT console_api_key_revoke($1, $2) AS done)
         SELECT console_api_key_create($1, $3, $4, $5, $6::text[], $7) AS id FROM revoked`,
        [
          uid(request),
          keyId,
          row.application_id,
          raw.keyPrefix,
          computeKeyHmac(raw.secret, o.apiKeyPepper),
          input.scopes,
          input.expiresAt,
        ],
      );
      reply.header('Cache-Control', 'no-store');
      return reply.status(201).send({
        id: r.rows[0]!.id,
        replaces: keyId,
        apiKey: raw.rawKey,
        prefix: `sug_${raw.keyPrefix}_…`,
        scopes: input.scopes,
        expiresAt: iso(input.expiresAt),
        notice: 'The previous key no longer works. Store this key now; it cannot be shown again.',
      });
    } catch (err) {
      return dbProblem(request, reply, err);
    }
  });

  // ------------------------------------------------------------------ files
  const FILE_SELECT = `
    SELECT f.id, f.display_filename, f.status, f.created_at, f.application_id,
           fv.size_bytes, encode(fv.sha256_ingest, 'hex') AS sha256, fv.bucket, fv.object_key,
           fv.storage_version_id, us.declared_mime,
           d.decision, d.primary_reason, d.severity, d.risk_score, d.created_at AS decided_at
      FROM files f
      JOIN applications a ON a.id = f.application_id
      JOIN organization_members m ON m.organization_id = a.organization_id AND m.user_id = $1
      LEFT JOIN file_versions fv ON fv.id = f.current_version_id
      LEFT JOIN upload_sessions us ON us.id = f.upload_session_id
      LEFT JOIN LATERAL (
        SELECT decision, primary_reason, severity, risk_score, created_at FROM security_decisions sd
         WHERE sd.file_version_id = f.current_version_id ORDER BY sd.created_at DESC LIMIT 1) d ON true`;

  const fileOut = (f: Record<string, unknown>) => ({
    id: f.id,
    filename: f.display_filename,
    status: f.status,
    uploadedAt: iso(f.created_at),
    sizeBytes: f.size_bytes === null || f.size_bytes === undefined ? null : Number(f.size_bytes),
    sha256: f.sha256 ?? null,
    declaredMime: f.declared_mime ?? null,
    decision: f.decision
      ? {
          result: f.decision,
          reason: f.primary_reason,
          severity: f.severity,
          riskScore: f.risk_score === null ? null : Number(f.risk_score),
          decidedAt: iso(f.decided_at),
        }
      : null,
  });

  app.get('/api/v1/console/projects/:projectId/files', authed, async (request, reply) => {
    const projectId = param(request, 'projectId');
    if (!(await projectAccess(db, uid(request), projectId)))
      return problem(request, reply, 404, 'Project not found');
    const q = (request.query ?? {}) as Record<string, unknown>;
    const limit = Math.min(Math.max(Number(q.limit) || 25, 1), 100);
    const offset = Math.max(Number(q.offset) || 0, 0);
    const status =
      typeof q.status === 'string' && /^[A-Z_]{3,20}$/.test(q.status) ? q.status : null;
    const search = typeof q.search === 'string' ? q.search.slice(0, 100) : null;
    const r = await db.query<Record<string, unknown>>(
      `${FILE_SELECT}
       WHERE f.application_id = $2
         AND ($3::text IS NULL OR f.status::text = $3)
         AND ($4::text IS NULL OR f.display_filename ILIKE '%' || $4 || '%')
       ORDER BY f.created_at DESC LIMIT $5 OFFSET $6`,
      [uid(request), projectId, status, search, limit + 1, offset],
    );
    return {
      files: r.rows.slice(0, limit).map(fileOut),
      hasMore: r.rows.length > limit,
      limit,
      offset,
    };
  });

  app.get('/api/v1/console/files/:fileId', authed, async (request, reply) => {
    const fileId = param(request, 'fileId');
    if (!isUuid(fileId)) return problem(request, reply, 404, 'File not found');
    const r = await db.query<Record<string, unknown>>(`${FILE_SELECT} WHERE f.id = $2`, [
      uid(request),
      fileId,
    ]);
    const f = r.rows[0];
    if (!f) return problem(request, reply, 404, 'File not found');
    const findings = await db.query<Record<string, unknown>>(
      `SELECT sr.check_id, sr.engine, sr.outcome, sr.reason_code, sr.severity
         FROM scan_results sr JOIN files fl ON fl.current_version_id = sr.file_version_id
        WHERE fl.id = $1 ORDER BY sr.check_id`,
      [fileId],
    );
    const trusted = await db.query<Record<string, unknown>>(
      `SELECT co.zone, co.provider, co.storage_version_id, co.size_bytes, co.enc_alg, co.created_at
         FROM cloud_objects co JOIN files fl ON fl.current_version_id = co.file_version_id
        WHERE fl.id = $1 AND co.zone IN ('clean', 'replica') ORDER BY co.created_at`,
      [fileId],
    );
    return {
      ...fileOut(f),
      artifact: {
        bucket: f.bucket ?? null,
        key: f.object_key ?? null,
        versionId: f.storage_version_id ?? null,
        sha256: f.sha256 ?? null,
        sizeBytes:
          f.size_bytes === null || f.size_bytes === undefined ? null : Number(f.size_bytes),
      },
      findings: findings.rows.map((x) => ({
        check: x.check_id,
        engine: x.engine,
        outcome: x.outcome,
        reason: x.reason_code,
        severity: x.severity,
      })),
      storage: trusted.rows.map((c) => ({
        zone: c.zone,
        provider: c.provider,
        versionId: c.storage_version_id,
        sizeBytes: Number(c.size_bytes),
        encryption: c.enc_alg,
        storedAt: iso(c.created_at),
      })),
    };
  });

  // ------------------------------------------------------------------ usage, onboarding, activity
  app.get('/api/v1/console/organizations/:orgId/usage', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    if (!(await orgRole(db, uid(request), orgId)))
      return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT o.max_projects, o.max_active_api_keys, o.max_monthly_uploads, o.max_file_bytes, o.plan,
              (SELECT count(*) FROM applications a WHERE a.organization_id = o.id AND a.is_active)::int AS projects,
              (SELECT count(*) FROM api_keys k JOIN applications a ON a.id = k.application_id
                WHERE a.organization_id = o.id AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > now()))::int AS active_keys,
              (SELECT count(*) FROM upload_sessions us JOIN applications a ON a.id = us.application_id
                WHERE a.organization_id = o.id AND us.created_at >= date_trunc('month', now()))::int AS uploads_month,
              (SELECT COALESCE(sum(fv.size_bytes), 0) FROM files f JOIN applications a ON a.id = f.application_id
                 JOIN file_versions fv ON fv.id = f.current_version_id
                WHERE a.organization_id = o.id AND f.created_at >= date_trunc('month', now()))::bigint AS bytes_month
         FROM organizations o WHERE o.id = $1`,
      [orgId],
    );
    const s = await db.query<{ status: string; n: number }>(
      `SELECT f.status::text AS status, count(*)::int AS n FROM files f JOIN applications a ON a.id = f.application_id
        WHERE a.organization_id = $1 GROUP BY f.status`,
      [orgId],
    );
    const u = r.rows[0]!;
    const month = new Date();
    return {
      plan: u.plan,
      planNote:
        'Developer beta: free, with the limits below. Paid plans and billing are not available yet.',
      period: {
        start: new Date(Date.UTC(month.getUTCFullYear(), month.getUTCMonth(), 1)).toISOString(),
      },
      usage: {
        projects: { used: u.projects, limit: Number(u.max_projects) },
        activeApiKeys: { used: u.active_keys, limit: Number(u.max_active_api_keys) },
        uploadsThisMonth: { used: u.uploads_month, limit: Number(u.max_monthly_uploads) },
        bytesThisMonth: Number(u.bytes_month),
        maxFileBytes: Number(u.max_file_bytes),
      },
      filesByStatus: Object.fromEntries(s.rows.map((x) => [x.status, x.n])),
    };
  });

  app.get('/api/v1/console/organizations/:orgId/onboarding', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    if (!(await orgRole(db, uid(request), orgId)))
      return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, boolean>>(
      `SELECT EXISTS (SELECT 1 FROM applications WHERE organization_id = $1) AS project,
              EXISTS (SELECT 1 FROM applications a JOIN security_policies sp ON sp.application_id = a.id
                       WHERE a.organization_id = $1) AS policy,
              EXISTS (SELECT 1 FROM api_keys k JOIN applications a ON a.id = k.application_id
                       WHERE a.organization_id = $1) AS api_key,
              EXISTS (SELECT 1 FROM files f JOIN applications a ON a.id = f.application_id
                       WHERE a.organization_id = $1) AS first_upload,
              EXISTS (SELECT 1 FROM files f JOIN applications a ON a.id = f.application_id
                       JOIN security_decisions sd ON sd.file_version_id = f.current_version_id
                       WHERE a.organization_id = $1) AS first_result`,
      [orgId],
    );
    const s = r.rows[0]!;
    const steps = [
      { id: 'account', title: 'Create your account and organization', done: true },
      { id: 'project', title: 'Create a project', done: s.project },
      { id: 'policy', title: 'Choose an upload policy', done: s.policy },
      { id: 'api_key', title: 'Create an API key', done: s.api_key },
      { id: 'first_upload', title: 'Upload a test file', done: s.first_upload },
      { id: 'first_result', title: 'See the security decision', done: s.first_result },
    ];
    return {
      steps,
      complete: steps.every((x) => x.done),
      next: steps.find((x) => !x.done)?.id ?? null,
    };
  });

  app.get('/api/v1/console/organizations/:orgId/activity', authed, async (request, reply) => {
    const orgId = param(request, 'orgId');
    if (!(await orgRole(db, uid(request), orgId)))
      return problem(request, reply, 404, 'Organization not found');
    const r = await db.query<Record<string, unknown>>(
      `SELECT e.seq, e.occurred_at, e.actor_type, e.action, e.application_id, e.file_id
         FROM audit_events e
        WHERE e.application_id IN (SELECT id FROM applications WHERE organization_id = $1)
           OR (e.action LIKE 'console.%' AND e.details->>'organizationId' = $1::text)
        ORDER BY e.seq DESC LIMIT 50`,
      [orgId],
    );
    return {
      events: r.rows.map((e) => ({
        seq: Number(e.seq),
        at: iso(e.occurred_at),
        actorType: e.actor_type,
        action: e.action,
        projectId: e.application_id,
        fileId: e.file_id,
      })),
    };
  });
}
