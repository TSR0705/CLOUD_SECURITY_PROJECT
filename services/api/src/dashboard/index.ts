/**
 * Operator dashboard API (Track 5, P31–P34). All routes require a dashboard user JWT and are
 * role-guarded (admin / analyst / auditor). See each module for the endpoints it exposes.
 */

import type { FastifyInstance } from 'fastify';
import type { StorageProvider } from '@sug/storage';
import type { KeyProvider } from '@sug/crypto';
import type { PolicyService } from '../policy/policy-service.js';
import type { UploadSessionService } from '../upload/session-service.js';
import type { ReadinessDatabase, ReadinessStorage } from '../health/types.js';
import type { Db } from './common.js';
import { analyticsRoutes } from './analytics.js';
import { usersRoutes } from './users.js';
import { threatsRoutes } from './threats.js';
import { storageRoutes } from './storage.js';
import { auditLogRoutes } from './audit-log.js';
import { quarantineRoutes } from './quarantine.js';
import { settingsRoutes } from './settings.js';
import { healthTelemetryRoutes } from './health.js';
import { dashboardFilesRoutes } from './files.js';
import { policiesRoutes } from './policies.js';
import { adminRoutes } from './admin.js';
import { consoleRoutes } from '../console/routes.js';
import { UserService } from '../auth/user-service.js';

export interface DashboardRouteOptions {
  db: Db;
  jwtPublicKeyPem: string;
  jwtPrivateKeyPem: string;
  storageProvider: StorageProvider;
  keyProvider: KeyProvider;
  policyService: PolicyService;
  uploadSessionService: UploadSessionService;
  readinessDb: ReadinessDatabase;
  readinessStorage: ReadinessStorage;
  nodeEnv: string;
  clamavHost: string;
  clamavPort: number;
  telemetryIntervalMs?: number | undefined;
  startTelemetrySampler?: boolean | undefined;
  /** Customer console (P40). Needs the API-key pepper to issue project API keys. */
  apiKeyPepper?: string | undefined;
  cookieSecure?: boolean | undefined;
}

export async function dashboardRoutes(
  app: FastifyInstance,
  o: DashboardRouteOptions,
): Promise<void> {
  const base = { db: o.db, jwtPublicKeyPem: o.jwtPublicKeyPem };
  await analyticsRoutes(app, base);
  await usersRoutes(app, base);
  await threatsRoutes(app, base);
  await storageRoutes(app, {
    ...base,
    storageProvider: o.storageProvider,
    keyProvider: o.keyProvider,
  });
  await auditLogRoutes(app, base);
  await quarantineRoutes(app, base);
  await settingsRoutes(app, { ...base, policyService: o.policyService, nodeEnv: o.nodeEnv });
  await policiesRoutes(app, { ...base, policyService: o.policyService });
  await healthTelemetryRoutes(app, {
    ...base,
    readinessDb: o.readinessDb,
    readinessStorage: o.readinessStorage,
    clamavHost: o.clamavHost,
    clamavPort: o.clamavPort,
    ...(o.telemetryIntervalMs !== undefined ? { intervalMs: o.telemetryIntervalMs } : {}),
    startSampler: o.startTelemetrySampler ?? false,
  });
  await dashboardFilesRoutes(app, {
    ...base,
    jwtPrivateKeyPem: o.jwtPrivateKeyPem,
    uploadSessionService: o.uploadSessionService,
  });
  // P40: platform-owner console (staff admins) and the self-service customer console.
  await adminRoutes(app, base);
  if (o.apiKeyPepper) {
    await consoleRoutes(app, {
      db: o.db,
      userService: new UserService({ db: o.db }),
      jwtPrivateKeyPem: o.jwtPrivateKeyPem,
      jwtPublicKeyPem: o.jwtPublicKeyPem,
      apiKeyPepper: o.apiKeyPepper,
      cookieSecure: o.cookieSecure ?? o.nodeEnv === 'production',
    });
  }
}
