/**
 * Settings & Configuration (dashboard screen 8).
 *   GET  /api/v1/settings?applicationId=
 *   PUT  /api/v1/settings            (admin) partial update, validated server-side
 *   POST /api/v1/settings/reset      (admin) restores defaults
 *
 * Two kinds of settings, each stored where it is actually enforced:
 *   - Policy settings (max file size, allowed types, scan depth, action on suspicious findings,
 *     quarantine retention) live in the application's versioned security policy. Saving creates
 *     a new immutable policy version through PolicyService (hash-pinned, audited) — new upload
 *     sessions pin it, existing ones keep the version they were created with.
 *   - System settings (upload kill switch, storage quota, scan-log retention target) live in
 *     system_settings (migration 015).
 * Features that do not exist in this build (e-mail notifications, webhook delivery, LDAP) are
 * reported as not available instead of being shown as working.
 */

import fs from 'node:fs';
import type { FastifyInstance } from 'fastify';
import type { PolicyService } from '../policy/policy-service.js';
import { MAX_POLICY_FILE_SIZE_BYTES } from '@sug/policy-engine';
import { type Db, audit, formatBytes, guards, problem, utcDateTime, UUID_RE } from './common.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
  policyService: PolicyService;
  nodeEnv: string;
}

export const SETTING_DEFAULTS: Record<string, unknown> = {
  'uploads.enabled': true,
  'storage.quota_bytes': 10 * 1024 ** 3,
  'retention.scan_logs_days': 90,
  'settings.application_id': null,
};

export async function getSettingValue(db: Db, key: string): Promise<unknown> {
  const res = await db.query<{ value: unknown }>(
    `SELECT value FROM system_settings WHERE key = $1`,
    [key],
  );
  return res.rows[0] ? res.rows[0].value : SETTING_DEFAULTS[key];
}

async function setSetting(db: Db, key: string, value: unknown, userId: string) {
  await db.query(
    `INSERT INTO system_settings (key, value, updated_by, updated_at) VALUES ($1, $2::jsonb, $3, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()`,
    [key, JSON.stringify(value), userId],
  );
}

/** File types the settings screen can allow, with the MIME types the precheck requires. */
export const FILE_TYPE_CATALOG: Record<
  string,
  { ext: string[]; mime: string[]; archive?: boolean }
> = {
  PDF: { ext: ['.pdf'], mime: ['application/pdf'] },
  DOCX: {
    ext: ['.docx'],
    mime: ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  },
  XLSX: {
    ext: ['.xlsx'],
    mime: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  },
  PPTX: {
    ext: ['.pptx'],
    mime: ['application/vnd.openxmlformats-officedocument.presentationml.presentation'],
  },
  TXT: { ext: ['.txt'], mime: ['text/plain'] },
  CSV: { ext: ['.csv'], mime: ['text/csv'] },
  JSON: { ext: ['.json'], mime: ['application/json'] },
  PNG: { ext: ['.png'], mime: ['image/png'] },
  JPG: { ext: ['.jpg', '.jpeg'], mime: ['image/jpeg'] },
  GIF: { ext: ['.gif'], mime: ['image/gif'] },
  WEBP: { ext: ['.webp'], mime: ['image/webp'] },
  ZIP: { ext: ['.zip'], mime: ['application/zip', 'application/x-zip-compressed'], archive: true },
};

const SIZE_OPTIONS = [1, 5, 10, 25, 50].map((mb) => mb * 1024 * 1024);

const SCAN_MODES = {
  'Malware Only': ['clamav.instream'],
  'Standard Scan': ['clamav.instream', 'yara.rules', 'polyglot.basic'],
  'Comprehensive (Recommended)': [
    'clamav.instream',
    'yara.rules',
    'polyglot.basic',
    'archive.bomb',
    'archive.traversal',
    'archive.integrity',
    'pdf.active_content',
    'pdf.encrypted',
    'pdf.embedded',
    'office.macros',
    'image.format',
  ],
} as const;
type ScanMode = keyof typeof SCAN_MODES;
const VALIDATOR_CHECKS = [
  'filename.safe',
  'extension.allowed',
  'magic.detect',
  'type.consistency',
  'size.limit',
];

function scanModeOf(checks: string[]): ScanMode {
  const set = new Set(checks);
  if (['archive.bomb', 'pdf.active_content', 'office.macros'].some((c) => set.has(c)))
    return 'Comprehensive (Recommended)';
  if (set.has('yara.rules')) return 'Standard Scan';
  return 'Malware Only';
}

function apiVersion(): string {
  try {
    const pkg = JSON.parse(
      fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
    ) as { version?: string };
    return `v${pkg.version ?? '0.0.0'}`;
  } catch {
    return 'unknown';
  }
}

async function resolveApplication(db: Db, requested: unknown) {
  const apps = await db.query<{
    id: string;
    name: string;
    active_policy_id: string | null;
    is_active: boolean;
  }>(`SELECT id, name, active_policy_id, is_active FROM applications ORDER BY created_at ASC`);
  const stored = (await getSettingValue(db, 'settings.application_id')) as string | null;
  const pick =
    (typeof requested === 'string' && apps.rows.find((a) => a.id === requested)) ||
    (stored && apps.rows.find((a) => a.id === stored)) ||
    apps.rows.find((a) => a.is_active && a.active_policy_id) ||
    null;
  return { apps: apps.rows, app: pick };
}

export async function buildSettings(
  db: Db,
  policyService: PolicyService,
  nodeEnv: string,
  requestedApp?: unknown,
) {
  const { apps, app } = await resolveApplication(db, requestedApp);
  const policy = app ? await policyService.getActivePolicy(app.id) : null;
  const doc = (policy?.document ?? null) as Record<string, unknown> | null;

  const uploadsEnabled = (await getSettingValue(db, 'uploads.enabled')) !== false;
  const quota = Number(await getSettingValue(db, 'storage.quota_bytes'));
  const scanLogDays = Number(await getSettingValue(db, 'retention.scan_logs_days'));

  const deployed = await db
    .query<{ run_on: Date }>(`SELECT min(run_on) AS run_on FROM pgmigrations`)
    .catch(() => ({ rows: [] as { run_on: Date }[] }));
  const lastSetting = await db.query<{ at: Date | null }>(
    `SELECT max(updated_at) AS at FROM system_settings`,
  );
  const updatedCandidates = [
    lastSetting.rows[0]?.at,
    policy ? new Date(policy.createdAt) : null,
  ].filter(Boolean) as Date[];
  const lastUpdated = updatedCandidates.length
    ? new Date(Math.max(...updatedCandidates.map((d) => d.getTime())))
    : null;

  const activeKeys = await db.query<{ n: string }>(
    `SELECT count(*) AS n FROM api_keys WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`,
  );

  const allowedExt = new Set(
    ((doc?.allowedExtensions as string[]) ?? []).map((e) => e.toLowerCase()),
  );
  const allowedTypes = Object.entries(FILE_TYPE_CATALOG)
    .filter(([, v]) => v.ext.some((e) => allowedExt.has(e)))
    .map(([k]) => k);
  const unknownExt = [...allowedExt].filter(
    (e) => !Object.values(FILE_TYPE_CATALOG).some((v) => v.ext.includes(e)),
  );
  const maxSize = Number(doc?.maxFileSize ?? 0);
  const checks = ((doc?.requiredChecks as string[]) ?? []).map(String);
  const retention =
    (doc?.retention as { quarantineDays?: number } | undefined)?.quarantineDays ?? null;

  return {
    systemInfo: {
      name: 'Secure Upload Gateway',
      tagline: 'Multi-layer upload security gateway',
      version: apiVersion(),
      environment: nodeEnv.charAt(0).toUpperCase() + nodeEnv.slice(1),
      deployedOn: deployed.rows[0]?.run_on
        ? utcDateTime(deployed.rows[0].run_on, true).split(',').slice(0, 2).join(',')
        : '—',
      lastUpdated: lastUpdated ? utcDateTime(lastUpdated, true) : '—',
      policyScope: app
        ? {
            applicationId: app.id,
            applicationName: app.name,
            policyId: policy?.id ?? null,
            policyVersion: policy?.version ?? null,
            policySha256: policy?.documentSha256 ?? null,
          }
        : null,
    },
    applications: apps.map((a) => ({
      id: a.id,
      name: a.name,
      hasPolicy: Boolean(a.active_policy_id),
      isActive: a.is_active,
    })),
    configuration: {
      allowFileUploads: uploadsEnabled,
      quarantineSuspiciousFiles: doc ? doc.onSuspicious !== 'BLOCK' : true,
      requireFileScan: true,
      enableEmailNotifications: false,
    },
    capabilities: {
      requireFileScanLocked: true,
      requireFileScanReason:
        'Scanning is mandatory: the decision engine fails closed (rule R2) when required checks are missing.',
      emailNotificationsAvailable: false,
      emailNotificationsReason: 'No e-mail delivery service is implemented in this build.',
      policyEditable: Boolean(policy),
    },
    uploadLimits: {
      maxFileSizeBytes: maxSize,
      maxFileSizeLabel: maxSize ? formatBytes(maxSize) : '—',
      maxFileSizeOptions: SIZE_OPTIONS.map((b) => ({ bytes: b, label: formatBytes(b) })),
      gatewayCeilingBytes: MAX_POLICY_FILE_SIZE_BYTES,
      allowedFileTypes: allowedTypes,
      otherAllowedExtensions: unknownExt,
      fileTypeCatalog: Object.keys(FILE_TYPE_CATALOG),
    },
    scanningPolicy: {
      scanMode: scanModeOf(checks),
      scanModeOptions: Object.keys(SCAN_MODES),
      actionOnThreat: doc?.onSuspicious === 'BLOCK' ? 'Block Immediately' : 'Quarantine',
      actionOnThreatOptions: ['Quarantine', 'Block Immediately'],
      malwareAction: 'Block (always — rule R3)',
      requiredChecks: checks,
    },
    integrations: [
      {
        id: 'rest-api',
        name: 'REST API',
        description: 'Programmatic access to upload and scan files',
        status: Number(activeKeys.rows[0]?.n ?? 0) > 0 ? 'Connected' : 'Not Configured',
        detail: `${activeKeys.rows[0]?.n ?? 0} active API key(s)`,
      },
      {
        id: 'webhook',
        name: 'Webhook',
        description: 'Send scan results to external systems',
        status: 'Not Configured',
        detail: 'Webhook delivery is not implemented in this build',
      },
      {
        id: 'ldap',
        name: 'Directory (LDAP/AD)',
        description: 'Sync users and roles from enterprise directory',
        status: 'Not Configured',
        detail: 'Directory sync is not implemented in this build',
      },
    ],
    retention: {
      retainScanLogsDays: scanLogDays,
      retainQuarantinedFilesDays: retention,
      scanLogOptions: [30, 60, 90, 180, 365],
      quarantineOptions: [1, 7, 14, 30, 60, 90],
      note: 'Retention values are recorded in settings and in the active policy. Automatic purging is not scheduled in this build; the audit log is never purged because it is hash-chained.',
    },
    storage: {
      quotaBytes: quota,
      quotaLabel: formatBytes(quota),
      quotaOptions: [1, 5, 10, 50, 100, 500].map((gb) => ({
        bytes: gb * 1024 ** 3,
        label: `${gb} GB`,
      })),
    },
  };
}

export async function settingsRoutes(app: FastifyInstance, opts: Opts) {
  const { db, policyService, nodeEnv } = opts;
  const g = guards(opts.jwtPublicKeyPem);

  app.get('/api/v1/settings', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    return buildSettings(db, policyService, nodeEnv, q.applicationId);
  });

  app.put('/api/v1/settings', { preHandler: g.admin }, async (request, reply) => {
    const b = (request.body ?? {}) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    const userId = request.user!.id;
    const changed: string[] = [];

    if (b.applicationId !== undefined) {
      if (typeof b.applicationId !== 'string' || !UUID_RE.test(b.applicationId)) {
        return problem(request, reply, 400, 'Validation Error', 'applicationId must be a UUID');
      }
    }
    const { app: target } = await resolveApplication(db, b.applicationId);

    // ---- validate everything first so that nothing is half-applied
    const conf = b.configuration ?? {};
    if (conf.requireFileScan === false) {
      return problem(request, reply, 400, 'Validation Error', 'File scanning cannot be disabled');
    }
    if (conf.enableEmailNotifications === true) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'E-mail notifications are not available in this build',
      );
    }
    const limits = b.uploadLimits ?? {};
    const scanning = b.scanningPolicy ?? {};
    const retention = b.retention ?? {};
    const storage = b.storage ?? {};

    if (limits.maxFileSizeBytes !== undefined) {
      const v = Number(limits.maxFileSizeBytes);
      if (!Number.isInteger(v) || v <= 0 || v > MAX_POLICY_FILE_SIZE_BYTES) {
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          `Max file size must be between 1 byte and ${formatBytes(MAX_POLICY_FILE_SIZE_BYTES)}`,
        );
      }
    }
    if (limits.allowedFileTypes !== undefined) {
      if (!Array.isArray(limits.allowedFileTypes) || limits.allowedFileTypes.length === 0) {
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'At least one file type must be allowed',
        );
      }
      for (const t of limits.allowedFileTypes) {
        if (!FILE_TYPE_CATALOG[String(t).toUpperCase()]) {
          return problem(
            request,
            reply,
            400,
            'Validation Error',
            `Unsupported file type '${String(t)}'`,
          );
        }
      }
    }
    if (scanning.scanMode !== undefined && !(scanning.scanMode in SCAN_MODES)) {
      return problem(request, reply, 400, 'Validation Error', 'Unknown scan mode');
    }
    if (
      scanning.actionOnThreat !== undefined &&
      !['Quarantine', 'Block Immediately'].includes(scanning.actionOnThreat)
    ) {
      return problem(
        request,
        reply,
        400,
        'Validation Error',
        'Action must be Quarantine or Block Immediately',
      );
    }
    if (retention.retainScanLogsDays !== undefined) {
      const v = Number(retention.retainScanLogsDays);
      if (!Number.isInteger(v) || v < 7 || v > 3650)
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'Scan log retention must be 7–3650 days',
        );
    }
    if (retention.retainQuarantinedFilesDays !== undefined) {
      const v = Number(retention.retainQuarantinedFilesDays);
      if (!Number.isInteger(v) || v < 1 || v > 365)
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'Quarantine retention must be 1–365 days',
        );
    }
    if (storage.quotaBytes !== undefined) {
      const v = Number(storage.quotaBytes);
      if (!Number.isFinite(v) || v < 1024 ** 3 || v > 100 * 1024 ** 4)
        return problem(
          request,
          reply,
          400,
          'Validation Error',
          'Storage quota must be between 1 GB and 100 TB',
        );
    }

    // ---- policy-backed settings → new immutable policy version
    const policyTouched =
      conf.quarantineSuspiciousFiles !== undefined ||
      limits.maxFileSizeBytes !== undefined ||
      limits.allowedFileTypes !== undefined ||
      scanning.scanMode !== undefined ||
      scanning.actionOnThreat !== undefined ||
      retention.retainQuarantinedFilesDays !== undefined;

    let newPolicy: { id: string; version: number } | null = null;
    if (policyTouched) {
      if (!target)
        return problem(
          request,
          reply,
          409,
          'Conflict',
          'No application with an active policy exists yet',
        );
      const current = await policyService.getActivePolicy(target.id);
      if (!current)
        return problem(
          request,
          reply,
          409,
          'Conflict',
          'The selected application has no active policy',
        );
      const doc = JSON.parse(JSON.stringify(current.document)) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
      const before = JSON.stringify(doc);

      if (conf.quarantineSuspiciousFiles !== undefined)
        doc.onSuspicious = conf.quarantineSuspiciousFiles ? 'QUARANTINE' : 'BLOCK';
      if (scanning.actionOnThreat !== undefined)
        doc.onSuspicious = scanning.actionOnThreat === 'Quarantine' ? 'QUARANTINE' : 'BLOCK';
      if (limits.maxFileSizeBytes !== undefined) {
        doc.maxFileSize = Number(limits.maxFileSizeBytes);
        // The policy schema requires archive.maxCompressedSize <= maxFileSize.
        if (
          doc.archive &&
          typeof doc.archive === 'object' &&
          Number(doc.archive.maxCompressedSize) > doc.maxFileSize
        ) {
          doc.archive = { ...doc.archive, maxCompressedSize: doc.maxFileSize };
        }
      }
      if (limits.allowedFileTypes !== undefined) {
        const types = (limits.allowedFileTypes as string[]).map(
          (t) => FILE_TYPE_CATALOG[t.toUpperCase()]!,
        );
        const ext = [...new Set(types.flatMap((t) => t.ext))];
        const mime = [...new Set(types.flatMap((t) => t.mime))];
        doc.allowedExtensions = ext;
        doc.allowedMimeTypes = mime;
        doc.blockedExtensions = ((doc.blockedExtensions as string[]) ?? []).filter(
          (e) => !ext.includes(e),
        );
        doc.blockedMimeTypes = ((doc.blockedMimeTypes as string[]) ?? []).filter(
          (m) => !mime.includes(m),
        );
        doc.archiveAllowed = types.some((t) => t.archive);
        // Presets that forbid archives carry placeholder limits (1 entry, ratio 1, depth 1).
        // When archives become allowed, replace those with the engine's default budget so a
        // normal ZIP is inspected instead of rejected for having more than one entry.
        if (doc.archiveAllowed && doc.archive && typeof doc.archive === 'object') {
          const a = doc.archive;
          doc.archive = {
            ...a,
            maxEntries: Number(a.maxEntries) > 1 ? a.maxEntries : 1000,
            maxDepth: Number(a.maxDepth) > 1 ? a.maxDepth : 3,
            maxRatio: Number(a.maxRatio) > 1 ? a.maxRatio : 100,
            maxExtractionMs: Math.max(Number(a.maxExtractionMs) || 0, 10_000),
            maxMemoryBytes: Math.max(Number(a.maxMemoryBytes) || 0, 256 * 1024 * 1024),
            maxUncompressedSize: Math.max(Number(a.maxUncompressedSize) || 0, 100 * 1024 * 1024),
          };
        }
      }
      if (scanning.scanMode !== undefined) {
        doc.requiredChecks = [...VALIDATOR_CHECKS, ...SCAN_MODES[scanning.scanMode as ScanMode]];
      }
      if (retention.retainQuarantinedFilesDays !== undefined) {
        doc.retention = {
          ...(doc.retention ?? {}),
          quarantineDays: Number(retention.retainQuarantinedFilesDays),
        };
      }
      if (JSON.stringify(doc) !== before) {
        try {
          const updated = await policyService.updatePolicy(current.id, {
            document: doc,
            updatedBy: userId,
            requestId: undefined,
          });
          if (!updated) return problem(request, reply, 404, 'Not Found', 'Active policy not found');
          newPolicy = { id: updated.id, version: updated.version };
          changed.push('policy');
        } catch (err) {
          const issues = (err as { issues?: { message: string }[] }).issues;
          return problem(
            request,
            reply,
            400,
            'Policy Validation Error',
            issues?.map((i) => i.message).join('; ') || (err as Error).message,
          );
        }
      }
    }

    // ---- system settings
    if (b.applicationId !== undefined && target) {
      await setSetting(db, 'settings.application_id', target.id, userId);
      changed.push('settings.application_id');
    }
    if (conf.allowFileUploads !== undefined) {
      await setSetting(db, 'uploads.enabled', Boolean(conf.allowFileUploads), userId);
      changed.push('uploads.enabled');
    }
    if (retention.retainScanLogsDays !== undefined) {
      await setSetting(
        db,
        'retention.scan_logs_days',
        Number(retention.retainScanLogsDays),
        userId,
      );
      changed.push('retention.scan_logs_days');
    }
    if (storage.quotaBytes !== undefined) {
      await setSetting(db, 'storage.quota_bytes', Number(storage.quotaBytes), userId);
      changed.push('storage.quota_bytes');
    }

    if (changed.length > 0) {
      await audit(db, userId, 'settings.updated', target ? { application_id: target.id } : {}, {
        changed,
        ...(newPolicy ? { policyId: newPolicy.id, policyVersion: newPolicy.version } : {}),
      });
    }
    const settings = await buildSettings(db, policyService, nodeEnv, target?.id);
    return {
      success: true,
      message:
        changed.length === 0
          ? 'No changes to save'
          : newPolicy
            ? `Saved — policy version ${newPolicy.version} is now active`
            : 'Settings saved',
      updatedAt: new Date().toISOString(),
      changed,
      settings,
    };
  });

  app.post('/api/v1/settings/reset', { preHandler: g.admin }, async (request) => {
    const userId = request.user!.id;
    await db.query(`DELETE FROM system_settings WHERE key = ANY($1::text[])`, [
      ['uploads.enabled', 'storage.quota_bytes', 'retention.scan_logs_days'],
    ]);
    await audit(
      db,
      userId,
      'settings.reset',
      {},
      { keys: ['uploads.enabled', 'storage.quota_bytes', 'retention.scan_logs_days'] },
    );
    return {
      success: true,
      message:
        'System settings restored to defaults. Policy settings are versioned and were left unchanged.',
      updatedAt: new Date().toISOString(),
      settings: await buildSettings(db, policyService, nodeEnv),
    };
  });
}
