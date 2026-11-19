#!/usr/bin/env node
/**
 * First-run bootstrap for the operator dashboard (Track 5, P31).
 *
 * Creates — only if missing — :
 *   1. an admin dashboard user (email + password supplied by YOU, never defaulted)
 *   2. a "dashboard-console" application with the documents policy preset as its active policy
 *   3. an upload-scoped API key for that application, so dashboard uploads can open normal
 *      single-use upload sessions (the raw key is NOT printed; the dashboard never needs it)
 *
 * Usage (after `pnpm db:migrate` and `pnpm exec tsc -b`):
 *   SUG_ADMIN_EMAIL=you@example.com SUG_ADMIN_PASSWORD='…' node scripts/bootstrap-dashboard.mjs
 *   (PowerShell:  $env:SUG_ADMIN_EMAIL='you@example.com'; $env:SUG_ADMIN_PASSWORD='…'; node scripts/bootstrap-dashboard.mjs)
 *
 * Connects with DATABASE_URL, or as sug_admin using the repo's config (POSTGRES_* / secrets/).
 * Re-running is safe: existing rows are reused, and the password of an existing user is
 * only changed when SUG_ADMIN_RESET_PASSWORD=1 is set.
 */

import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import pg from 'pg';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const load = (p) => import(pathToFileURL(path.join(ROOT, p)).href);

const { loadConfig } = await load('packages/shared/dist/config.js');
const { hashPassword } = await load('services/api/dist/auth/password.js');
const { ApiKeyService } = await load('services/api/dist/auth/service.js');
const { PolicyService } = await load('services/api/dist/policy/policy-service.js');
const { createDocumentsPreset } = await load('packages/policy-engine/dist/index.js');
const { validatePassword } = await load('services/api/dist/dashboard/users.js');

const email = (process.env.SUG_ADMIN_EMAIL ?? '').trim().toLowerCase();
const password = process.env.SUG_ADMIN_PASSWORD ?? '';
const name = (process.env.SUG_ADMIN_NAME ?? 'Administrator').trim();
const appName = (process.env.SUG_CONSOLE_APP_NAME ?? 'dashboard-console').trim();

if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
  console.error('Set SUG_ADMIN_EMAIL to the admin e-mail address.');
  process.exit(2);
}
const pwErr = validatePassword(password);
if (pwErr) {
  console.error(`SUG_ADMIN_PASSWORD rejected: ${pwErr}.`);
  process.exit(2);
}

const config = loadConfig();
const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL ?? config.database.url,
  max: 2,
});

try {
  // 1. admin user
  let user = (await pool.query('SELECT id, email, role FROM users WHERE email = $1', [email]))
    .rows[0];
  if (!user) {
    const username = email
      .split('@')[0]
      .replace(/[^a-z0-9._-]/g, '')
      .slice(0, 40)
      .padEnd(3, '0');
    user = (
      await pool.query(
        `INSERT INTO users (email, password_hash, role, is_active, display_name, username)
         VALUES ($1, $2, 'admin', true, $3, $4) RETURNING id, email, role`,
        [email, await hashPassword(password), name, username],
      )
    ).rows[0];
    await pool.query(
      `SELECT audit_append('service', 'bootstrap', 'user.created', '{}'::jsonb, $1::jsonb)`,
      [JSON.stringify({ userId: user.id, email, role: 'admin', via: 'bootstrap-dashboard' })],
    );
    console.log(`✔ admin user created: ${email}`);
  } else {
    if (user.role !== 'admin') {
      console.error(
        `User ${email} exists with role '${user.role}', not admin. Refusing to change it.`,
      );
      process.exit(3);
    }
    if (process.env.SUG_ADMIN_RESET_PASSWORD === '1') {
      await pool.query(
        `UPDATE users SET password_hash = $1, is_active = true, failed_logins = 0, locked_until = NULL, deleted_at = NULL WHERE id = $2`,
        [await hashPassword(password), user.id],
      );
      console.log(`✔ admin user exists: ${email} (password reset)`);
    } else {
      console.log(`✔ admin user exists: ${email} (password unchanged)`);
    }
  }

  // 2. console application + policy
  const keys = new ApiKeyService({ db: pool, pepper: config.secrets.pepper });
  const policies = new PolicyService({ db: pool });
  let app = (
    await pool.query('SELECT id, name, active_policy_id FROM applications WHERE name = $1', [
      appName,
    ])
  ).rows[0];
  if (!app) {
    app = await keys.createApplication({ name: appName, ownerUserId: user.id });
    console.log(`✔ application created: ${appName}`);
  } else {
    console.log(`✔ application exists: ${appName}`);
  }
  if (!app.active_policy_id) {
    const p = await policies.createPolicy({
      applicationId: app.id,
      document: { ...createDocumentsPreset(), name: 'dashboard-documents' },
      setActive: true,
      createdBy: user.id,
    });
    console.log(`✔ active policy created: version ${p.version}`);
  }

  // 3. upload API key (raw secret intentionally discarded)
  const k = (
    await pool.query(
      `SELECT id FROM api_keys WHERE application_id = $1 AND revoked_at IS NULL AND 'upload' = ANY(scopes)
         AND (expires_at IS NULL OR expires_at > now()) LIMIT 1`,
      [app.id],
    )
  ).rows[0];
  if (!k) {
    const created = await keys.createApiKey({
      applicationId: app.id,
      createdBy: user.id,
      scopes: ['upload', 'read'],
    });
    console.log(
      `✔ upload API key created (prefix ${created.keyPrefix ?? created.key_prefix ?? 'hidden'}; secret not displayed)`,
    );
  } else {
    console.log('✔ upload API key exists');
  }

  await pool.query(
    `INSERT INTO system_settings (key, value, updated_by) VALUES ('settings.application_id', $1::jsonb, $2)
     ON CONFLICT (key) DO NOTHING`,
    [JSON.stringify(app.id), user.id],
  );
  console.log(
    '\nBootstrap complete. Sign in to the dashboard with the admin e-mail and password you supplied.',
  );
} catch (err) {
  console.error('Bootstrap failed:', err.message);
  process.exitCode = 1;
} finally {
  await pool.end();
}
