#!/usr/bin/env node
/**
 * Secure Upload Gateway - local preflight check.
 *
 * Read-only: checks that the tools, secrets and build outputs needed for local development are
 * present. It never prints secret values, never changes files and never contacts the network.
 *
 * Usage: node scripts/preflight.mjs
 * Exit code: 0 when every required check passes, 1 otherwise (warnings do not fail).
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const results = [];
const add = (level, name, detail) => results.push({ level, name, detail });

function run(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      cwd: root,
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 15_000,
      shell: process.platform === 'win32',
    })
      .toString()
      .trim();
  } catch {
    return null;
  }
}

// 1. Node.js
const major = Number(process.versions.node.split('.')[0]);
if (major >= 24) add('ok', 'Node.js', `v${process.versions.node}`);
else if (major >= 22)
  add('warn', 'Node.js', `v${process.versions.node}; the project targets Node 24 (CI uses 24)`);
else add('fail', 'Node.js', `v${process.versions.node}; Node 24 is required`);

// 2. pnpm (through Corepack), matching packageManager
const wanted = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')).packageManager;
const pnpmVersion = run('corepack', ['pnpm', '--version']) ?? run('pnpm', ['--version']);
if (!pnpmVersion) add('fail', 'pnpm', 'not found; run `corepack enable`');
else if (wanted && !wanted.endsWith(`@${pnpmVersion}`))
  add('warn', 'pnpm', `${pnpmVersion}; package.json asks for ${wanted}`);
else add('ok', 'pnpm', pnpmVersion);

// 3. Dependencies installed
if (existsSync(path.join(root, 'node_modules', '.pnpm')))
  add('ok', 'Dependencies', 'node_modules present');
else add('fail', 'Dependencies', 'run `corepack pnpm install --frozen-lockfile`');

// 4. Docker (needed for the local stack and integration tests, not for unit tests)
const docker = run('docker', ['version', '--format', '{{.Server.Version}}']);
if (docker) add('ok', 'Docker', `engine ${docker}`);
else
  add('warn', 'Docker', 'engine not reachable; needed for the local stack and integration tests');

// 5. Environment file
if (existsSync(path.join(root, '.env'))) add('ok', '.env', 'present');
else add('warn', '.env', 'missing; copy .env.example to .env');

// 6. Development secrets (presence and non-empty only; values are never read into output)
const secretsDir = path.join(root, 'secrets');
const required = [
  'kek',
  'pepper',
  'db_password',
  'jwt_private_key.pem',
  'jwt_public_key.pem',
  'checkpoint_private_key.pem',
  'checkpoint_public_key.pem',
];
const missing = required.filter((f) => {
  const p = path.join(secretsDir, f);
  return !existsSync(p) || statSync(p).size === 0;
});
if (missing.length === 0) add('ok', 'Secrets', `${required.length} files in ./secrets`);
else
  add(
    'fail',
    'Secrets',
    `missing or empty: ${missing.join(', ')}; run \`bash scripts/gen-secrets.sh\``,
  );

// 7. Build output used by the archive worker (unit tests fail closed without it)
const worker = path.join(root, 'packages', 'security-engine', 'dist', 'archive', 'worker.js');
if (existsSync(worker)) add('ok', 'Build', 'packages built (archive worker present)');
else add('fail', 'Build', 'run `corepack pnpm build` before running tests');

// 8. Secrets must not be tracked by git
const tracked = run('git', ['ls-files', '--', 'secrets', '.env']);
if (tracked === null) add('warn', 'Git', 'git not available; could not check tracked files');
else if (tracked) add('fail', 'Git', `secret files are tracked: ${tracked.split('\n').join(', ')}`);
else add('ok', 'Git', 'secrets/ and .env are not tracked');

const mark = { ok: 'PASS', warn: 'WARN', fail: 'FAIL' };
console.log('Secure Upload Gateway - preflight\n');
for (const r of results)
  console.log(`  ${mark[r.level].padEnd(5)} ${r.name.padEnd(13)} ${r.detail}`);
const failed = results.filter((r) => r.level === 'fail').length;
console.log(failed ? `\n${failed} check(s) failed.` : '\nReady for local development.');
process.exit(failed ? 1 : 0);
