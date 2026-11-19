/**
 * Security Policies console (Track 5, P34).
 *
 *   GET  /api/v1/dashboard/policies                          applications + active policy summary
 *   GET  /api/v1/dashboard/policies/applications/:appId      version history of one application
 *   GET  /api/v1/dashboard/policies/:id                      full document + diff vs previous version
 *   PUT  /api/v1/dashboard/policies/applications/:appId      admin: new version from a full document
 *   POST /api/v1/dashboard/policies/:id/restore              admin: re-issue an old document as a new version
 *
 * Every change goes through PolicyService.updatePolicy: the document is validated by the zod
 * schema of @sug/policy-engine, canonicalised, SHA-256 hashed, stored as a NEW immutable version,
 * made active, and audited (policy.version_created). Old versions are never modified, and upload
 * sessions keep the exact version/hash they were issued under.
 */

import type { FastifyInstance } from 'fastify';
import { parsePolicyDocument, toCanonicalJson, computePolicyHashHex } from '@sug/policy-engine';
import type { PolicyService } from '../policy/policy-service.js';
import { type Db, audit, formatBytes, guards, hex, problem, UUID_RE } from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
  policyService: PolicyService;
}

type Doc = Record<string, unknown>;

export function summarize(doc: Doc) {
  const arr = (k: string) => (Array.isArray(doc[k]) ? (doc[k] as string[]) : []);
  const retention = (doc.retention ?? {}) as { quarantineDays?: number };
  const maxFileSize = Number(doc.maxFileSize ?? 0);
  return {
    name: String(doc.name ?? ''),
    description: typeof doc.description === 'string' ? doc.description : null,
    maxFileSize,
    maxFileSizeLabel: formatBytes(maxFileSize),
    allowedExtensions: arr('allowedExtensions'),
    allowedMimeTypes: arr('allowedMimeTypes'),
    blockedExtensions: arr('blockedExtensions'),
    requiredChecks: arr('requiredChecks'),
    onSuspicious: String(doc.onSuspicious ?? 'QUARANTINE'),
    archiveAllowed: Boolean(doc.archiveAllowed),
    scanRequired: doc.scanRequired !== false,
    quarantineDays: retention.quarantineDays ?? null,
  };
}

/** Top-level (and one level of nested object) differences between two documents. */
export function diffDocs(prev: Doc | null, next: Doc) {
  if (!prev) return [];
  const out: { path: string; before: unknown; after: unknown }[] = [];
  const keys = new Set([...Object.keys(prev), ...Object.keys(next)]);
  for (const k of [...keys].sort()) {
    const a = prev[k];
    const b = next[k];
    if (JSON.stringify(a) === JSON.stringify(b)) continue;
    const isObj = (v: unknown) => v !== null && typeof v === 'object' && !Array.isArray(v);
    if (isObj(a) && isObj(b)) {
      const sub = new Set([...Object.keys(a as Doc), ...Object.keys(b as Doc)]);
      for (const s of [...sub].sort()) {
        const x = (a as Doc)[s];
        const y = (b as Doc)[s];
        if (JSON.stringify(x) !== JSON.stringify(y))
          out.push({ path: `${k}.${s}`, before: x ?? null, after: y ?? null });
      }
    } else {
      out.push({ path: k, before: a ?? null, after: b ?? null });
    }
  }
  return out;
}

interface VersionRow {
  id: string;
  application_id: string;
  version: number;
  document: Doc;
  document_sha256: Buffer;
  created_at: Date;
  created_by_email: string | null;
  is_active: boolean;
  sessions: string;
  files: string;
}

const VERSION_SELECT = `
  SELECT sp.id, sp.application_id, sp.version, sp.document, sp.document_sha256, sp.created_at,
         u.email AS created_by_email, (a.active_policy_id = sp.id) AS is_active,
         (SELECT count(*) FROM upload_sessions us WHERE us.policy_id = sp.id) AS sessions,
         (SELECT count(*) FROM files f JOIN upload_sessions us ON us.id = f.upload_session_id WHERE us.policy_id = sp.id) AS files
    FROM security_policies sp
    JOIN applications a ON a.id = sp.application_id
    LEFT JOIN users u ON u.id = sp.created_by`;

function presentVersion(r: VersionRow) {
  return {
    id: r.id,
    applicationId: r.application_id,
    version: r.version,
    sha256: hex(r.document_sha256),
    createdAt: r.created_at.toISOString(),
    createdBy: r.created_by_email,
    isActive: r.is_active,
    uploadSessions: Number(r.sessions),
    files: Number(r.files),
    summary: summarize(r.document),
  };
}

function validationProblem(err: unknown): string {
  const issues = (err as { issues?: { path?: (string | number)[]; message: string }[] }).issues;
  if (issues?.length)
    return issues
      .map((i) => (i.path?.length ? `${i.path.join('.')}: ${i.message}` : i.message))
      .join('; ');
  return (err as Error).message;
}

export async function policiesRoutes(app: FastifyInstance, opts: Opts) {
  const { db, policyService } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/dashboard/policies', { preHandler: g.read }, async () => {
    const apps = await db.query<{
      id: string;
      name: string;
      is_active: boolean;
      active_policy_id: string | null;
      versions: string;
      last_change: Date | null;
    }>(
      `SELECT a.id, a.name, a.is_active, a.active_policy_id,
              (SELECT count(*) FROM security_policies sp WHERE sp.application_id = a.id) AS versions,
              (SELECT max(created_at) FROM security_policies sp WHERE sp.application_id = a.id) AS last_change
         FROM applications a ORDER BY a.created_at ASC`,
    );
    const active = await db.query<VersionRow>(`${VERSION_SELECT} WHERE a.active_policy_id = sp.id`);
    const byApp = new Map(active.rows.map((r) => [r.application_id, presentVersion(r)]));
    const totals = await db.query<{ versions: string; changes_30d: string }>(
      `SELECT count(*) AS versions, count(*) FILTER (WHERE created_at >= now() - interval '30 days') AS changes_30d FROM security_policies`,
    );
    const applications = apps.rows.map((a) => ({
      id: a.id,
      name: a.name,
      isActive: a.is_active,
      versions: Number(a.versions),
      lastChange: a.last_change?.toISOString() ?? null,
      activePolicy: byApp.get(a.id) ?? null,
    }));
    const lastChange =
      applications
        .map((a) => a.lastChange)
        .filter((x): x is string => !!x)
        .sort()
        .pop() ?? null;
    return {
      metrics: {
        applications: applications.length,
        withActivePolicy: applications.filter((a) => a.activePolicy).length,
        totalVersions: Number(totals.rows[0]?.versions ?? 0),
        changesLast30Days: Number(totals.rows[0]?.changes_30d ?? 0),
        lastChange,
      },
      applications,
    };
  });

  app.get<{ Params: { appId: string } }>(
    '/api/v1/dashboard/policies/applications/:appId',
    { preHandler: g.read },
    async (request, reply) => {
      const { appId } = request.params;
      if (!UUID_RE.test(appId))
        return problem(request, reply, 400, 'Validation Error', 'Invalid application id');
      const a = await db.query<{ name: string }>(`SELECT name FROM applications WHERE id = $1`, [
        appId,
      ]);
      if (!a.rows[0]) return problem(request, reply, 404, 'Not Found', 'Application not found');
      const rows = await db.query<VersionRow>(
        `${VERSION_SELECT} WHERE sp.application_id = $1 ORDER BY sp.version DESC`,
        [appId],
      );
      return {
        applicationId: appId,
        applicationName: a.rows[0].name,
        versions: rows.rows.map(presentVersion),
      };
    },
  );

  app.get<{ Params: { id: string } }>(
    '/api/v1/dashboard/policies/:id',
    { preHandler: g.read },
    async (request, reply) => {
      const { id } = request.params;
      if (!UUID_RE.test(id))
        return problem(request, reply, 400, 'Validation Error', 'Invalid policy id');
      const r = await db.query<VersionRow>(`${VERSION_SELECT} WHERE sp.id = $1`, [id]);
      const row = r.rows[0];
      if (!row) return problem(request, reply, 404, 'Not Found', 'Policy version not found');
      const prev = await db.query<{ document: Doc; version: number }>(
        `SELECT document, version FROM security_policies WHERE application_id = $1 AND version < $2 ORDER BY version DESC LIMIT 1`,
        [row.application_id, row.version],
      );
      return {
        ...presentVersion(row),
        document: row.document,
        previousVersion: prev.rows[0]?.version ?? null,
        changes: diffDocs(prev.rows[0]?.document ?? null, row.document),
      };
    },
  );

  const issueNewVersion = async (
    appId: string,
    document: unknown,
    userId: string,
    reason: Record<string, unknown>,
  ) => {
    const current = await policyService.getActivePolicy(appId);
    if (!current) return { error: 'The application has no active policy to version' as const };
    // Validate first (throws zod issues), then refuse a no-op version.
    if (
      computePolicyHashHex(toCanonicalJson(parsePolicyDocument(document))) ===
      current.documentSha256
    ) {
      return {
        error: `The document is identical to the active version v${current.version}` as const,
      };
    }
    const updated = await policyService.updatePolicy(current.id, { document, updatedBy: userId });
    if (!updated) return { error: 'Active policy not found' as const };
    await audit(
      db,
      userId,
      'policy.changed_from_dashboard',
      { application_id: appId, policy_id: updated.id },
      { version: updated.version, previous_version: current.version, ...reason },
    );
    return { updated, previous: current.version };
  };

  app.put<{ Params: { appId: string }; Body: { document?: unknown } }>(
    '/api/v1/dashboard/policies/applications/:appId',
    { preHandler: g.admin },
    async (request, reply) => {
      const { appId } = request.params;
      if (!UUID_RE.test(appId))
        return problem(request, reply, 400, 'Validation Error', 'Invalid application id');
      const doc = request.body?.document;
      if (!doc || typeof doc !== 'object' || Array.isArray(doc))
        return problem(request, reply, 400, 'Validation Error', 'document must be a JSON object');
      try {
        const res = await issueNewVersion(appId, doc, request.user!.id, { source: 'editor' });
        if ('error' in res) return problem(request, reply, 409, 'Conflict', res.error!);
        return {
          id: res.updated.id,
          version: res.updated.version,
          previousVersion: res.previous,
          sha256: res.updated.documentSha256,
        };
      } catch (err) {
        return problem(request, reply, 400, 'Policy Validation Error', validationProblem(err));
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    '/api/v1/dashboard/policies/:id/restore',
    { preHandler: g.admin },
    async (request, reply) => {
      const { id } = request.params;
      if (!UUID_RE.test(id))
        return problem(request, reply, 400, 'Validation Error', 'Invalid policy id');
      const r = await db.query<{
        application_id: string;
        version: number;
        document: Doc;
        is_active: boolean;
      }>(
        `SELECT sp.application_id, sp.version, sp.document, (a.active_policy_id = sp.id) AS is_active
         FROM security_policies sp JOIN applications a ON a.id = sp.application_id WHERE sp.id = $1`,
        [id],
      );
      const row = r.rows[0];
      if (!row) return problem(request, reply, 404, 'Not Found', 'Policy version not found');
      if (row.is_active)
        return problem(
          request,
          reply,
          409,
          'Conflict',
          `Version ${row.version} is already the active policy`,
        );
      try {
        const res = await issueNewVersion(row.application_id, row.document, request.user!.id, {
          source: 'restore',
          restored_version: row.version,
        });
        if ('error' in res) return problem(request, reply, 409, 'Conflict', res.error!);
        return {
          id: res.updated.id,
          version: res.updated.version,
          previousVersion: res.previous,
          restoredFrom: row.version,
          sha256: res.updated.documentSha256,
        };
      } catch (err) {
        return problem(request, reply, 400, 'Policy Validation Error', validationProblem(err));
      }
    },
  );
}
