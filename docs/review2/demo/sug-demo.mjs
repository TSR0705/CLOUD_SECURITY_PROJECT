#!/usr/bin/env node
/**
 * Secure Upload Gateway (SUG) — Review 2 live demonstration harness
 * -----------------------------------------------------------------
 * Location: docs/review2/demo/sug-demo.mjs   (presentation helper — NOT production code)
 *
 * Drives the REAL gateway code (Fastify API, ScannerWorker, ClamAV, YARA-X, decision engine,
 * PromotionService, AES-256-GCM crypto, audit chain) against the local Docker Compose stack,
 * exactly the way tests/integration/lifecycle.test.ts and chaos.ts do, but step by step with
 * readable output so it can be shown live.
 *
 * Honest labelling (printed on screen as well):
 *   - Tenant / API-key / policy provisioning is done directly in PostgreSQL by this harness
 *     (P23 has no onboarding API or dashboard), the same way the integration tests do it.
 *   - The decision engine and the promotion service are invoked by this harness: in P23 they
 *     are libraries with no standing worker process (see Limitations slide).
 *
 * Usage (from the project root, stack running, `corepack pnpm exec tsc -b` done):
 *   node docs/review2/demo/sug-demo.mjs all          # Demo 0 → 1 → 2 → 3 with pauses
 *   node docs/review2/demo/sug-demo.mjs clean        # only Demo 1
 *   node docs/review2/demo/sug-demo.mjs eicar        # only Demo 2
 *   node docs/review2/demo/sug-demo.mjs all --no-pause
 *
 * Environment (defaults match the repo's local setup):
 *   POSTGRES_PORT=5433  S3_ENDPOINT=http://127.0.0.1:4566  CLAMAV_HOST=127.0.0.1  DEMO_PORT=3000
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..', '..');
process.chdir(ROOT);
const dist = (p) => pathToFileURL(path.join(ROOT, p)).href;

const { default: pg } = await import('pg');
const {
  S3Client,
  HeadBucketCommand,
  CreateBucketCommand,
  PutBucketVersioningCommand,
  GetObjectCommand,
  HeadObjectCommand,
} = await import('@aws-sdk/client-s3');
const { loadConfig } = await import(dist('packages/shared/dist/config.js'));
const { createS3Provider } = await import(dist('packages/storage/dist/index.js'));
const { LocalKeyProvider, DEFAULT_LOCAL_KEY_REFERENCE } = await import(
  dist('packages/crypto/dist/index.js')
);
const { createApp } = await import(dist('services/api/dist/app.js'));
const { ApiKeyService } = await import(dist('services/api/dist/auth/service.js'));
const { createDocumentsPreset } = await import(dist('packages/policy-engine/dist/index.js'));
const { ClamAvScanner, YaraScanner } = await import(dist('packages/scanner/dist/index.js'));
const { ScannerWorker } = await import(dist('services/scanner/dist/worker.js'));
const { decide, persistDecision } = await import(dist('packages/decision-engine/dist/index.js'));
const { PromotionService } = await import(dist('services/promotion/dist/promoter.js'));

// ------------------------------------------------------------------ presentation helpers
const C = {
  r: '\x1b[0m',
  b: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  grn: '\x1b[32m',
  yel: '\x1b[33m',
  blu: '\x1b[34m',
  mag: '\x1b[35m',
  cyn: '\x1b[36m',
  gry: '\x1b[90m',
};
const args = process.argv.slice(2);
const MODE = (args.find((a) => !a.startsWith('--')) || 'all').toLowerCase();
const NO_PAUSE = args.includes('--no-pause');
const line = (ch = '─') => console.log(C.gry + ch.repeat(96) + C.r);
const banner = (t) => {
  console.log();
  line('═');
  console.log(`${C.b}${C.cyn}  ${t}${C.r}`);
  line('═');
};
const step = (n, t) => console.log(`\n${C.b}${C.blu}▶ ${n}  ${t}${C.r}`);
const say = (t) => console.log(`${C.mag}  🗣  ${t}${C.r}`);
const note = (t) => console.log(`${C.yel}  ⚑  ${t}${C.r}`);
const ok = (t) => console.log(`${C.grn}  ✔  ${t}${C.r}`);
const bad = (t) => console.log(`${C.red}  ✘  ${t}${C.r}`);
const kv = (k, v) => console.log(`     ${C.gry}${k.padEnd(26)}${C.r} ${v}`);
const json = (o) =>
  console.log(
    JSON.stringify(o, null, 2)
      .split('\n')
      .map((l) => '     ' + C.dim + l + C.r)
      .join('\n'),
  );
const mask = (s) =>
  typeof s === 'string' && s.length > 16
    ? `${s.slice(0, 10)}…${s.slice(-4)} (${s.length} chars, masked)`
    : s;
async function pause(msg = 'Press Enter to continue…') {
  if (NO_PAUSE || !process.stdin.isTTY) return;
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  await new Promise((res) =>
    rl.question(`${C.gry}  ⏎ ${msg}${C.r}`, () => {
      rl.close();
      res();
    }),
  );
}
function scrub(obj) {
  // never print secrets: mask tokens / keys in API responses
  return JSON.parse(
    JSON.stringify(obj, (k, v) =>
      /token|apiKey|secret|password/i.test(k) && typeof v === 'string' ? mask(v) : v,
    ),
  );
}

// ------------------------------------------------------------------ raw HTTP (shows real responses)
let BASE = '';
async function http(method, p, { auth, body, raw, contentType, show = true, omit = [] } = {}) {
  const headers = { Accept: 'application/json, application/problem+json' };
  if (auth) headers.Authorization = `Bearer ${auth}`;
  let payload;
  if (raw !== undefined) {
    payload = raw;
    headers['Content-Type'] = contentType || 'application/octet-stream';
    headers['Content-Length'] = String(raw.byteLength);
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(BASE + p, { method, headers, body: payload });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('json')
    ? await res.json().catch(() => null)
    : Buffer.from(await res.arrayBuffer());
  if (show) {
    const col = res.status < 300 ? C.grn : res.status < 500 ? C.yel : C.red;
    console.log(`     ${C.b}${method} ${p}${C.r}  →  ${col}${C.b}HTTP ${res.status}${C.r}`);
    if (data && !Buffer.isBuffer(data)) {
      const d = scrub(data);
      for (const k of omit) if (k in d) d[k] = '(omitted for brevity)';
      json(d);
    } else if (Buffer.isBuffer(data)) kv('body', `${data.length} bytes (binary)`);
  }
  return { status: res.status, data, headers: res.headers };
}

// ------------------------------------------------------------------ environment
const S3_ENDPOINT = process.env.S3_ENDPOINT || 'http://127.0.0.1:4566';
const QUARANTINE_BUCKET = 'sug-quarantine-local';
const CLEAN_BUCKET = 'sug-clean-local';
const pgPort = process.env.POSTGRES_PORT || (process.env.CI ? '5432' : '5433');
const DATABASE_URL =
  process.env.DATABASE_URL || `postgres://sug_admin:sug_dev_password@127.0.0.1:${pgPort}/sug`;
process.env.DATABASE_URL = DATABASE_URL;

const secretsDir = process.env.SECRETS_DIR ?? path.resolve(ROOT, 'secrets');
const config = loadConfig({ secretsDir });
config.database.url = DATABASE_URL;
const db = new pg.Pool({ connectionString: DATABASE_URL, max: 10 });
const s3raw = new S3Client({
  endpoint: S3_ENDPOINT,
  region: 'us-east-1',
  credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
  forcePathStyle: true,
});
const storage = createS3Provider({
  endpoint: S3_ENDPOINT,
  region: 'us-east-1',
  credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
  forcePathStyle: true,
});
const kekRaw = String(config.secrets.kek).trim();
const kek = /^[0-9a-fA-F]{64}$/.test(kekRaw)
  ? Buffer.from(kekRaw, 'hex')
  : Buffer.from(kekRaw, 'base64');
const keyProvider = new LocalKeyProvider({
  keys: { [DEFAULT_LOCAL_KEY_REFERENCE]: kek },
  defaultKeyReference: DEFAULT_LOCAL_KEY_REFERENCE,
});

let app,
  tenantA,
  tenantB,
  scanner,
  promoter,
  yaraOn = true;

// ------------------------------------------------------------------ DEMO 0: health + setup
async function demo0() {
  banner('DEMO 0 — Local stack health and demo setup');
  step('0.1', 'Dependency health (PostgreSQL, S3 emulator, ClamAV, YARA-X)');
  const v = await db.query('SELECT version()');
  ok(`PostgreSQL reachable  — ${v.rows[0].version.split(',')[0]}`);
  const mig = await db.query('SELECT count(*)::int AS n, max(name) AS last FROM pgmigrations');
  kv('migrations applied', `${mig.rows[0].n}  (latest: ${mig.rows[0].last})`);
  for (const bucket of [QUARANTINE_BUCKET, CLEAN_BUCKET]) {
    try {
      await s3raw.send(new HeadBucketCommand({ Bucket: bucket }));
    } catch {
      await s3raw.send(new CreateBucketCommand({ Bucket: bucket }));
    }
    await s3raw.send(
      new PutBucketVersioningCommand({
        Bucket: bucket,
        VersioningConfiguration: { Status: 'Enabled' },
      }),
    );
  }
  ok(`S3 emulator reachable — buckets ${QUARANTINE_BUCKET}, ${CLEAN_BUCKET} (versioning Enabled)`);
  const clam = new ClamAvScanner({
    host: process.env.CLAMAV_HOST || '127.0.0.1',
    port: Number(process.env.CLAMAV_PORT || 3310),
    timeoutMs: 15_000,
  });
  if (await clam.ping()) ok(`ClamAV clamd reachable — ${await clam.version()}`);
  else bad('ClamAV not reachable on port 3310 — start the compose stack first');
  const yara = new YaraScanner();
  yaraOn = await yara.ping().catch(() => false);
  if (yaraOn) ok('YARA-X CLI (yr) available on this machine');
  else
    note(
      'YARA-X CLI `yr` not found on PATH — YARA check disabled for this in-process run (the sug-scanner container has it)',
    );

  step('0.2', 'Start the real Fastify API (services/api createApp) on localhost');
  app = await createApp({
    config,
    authDb: db,
    storageProvider: storage,
    keyProvider,
    logger: false,
  });
  const port = Number(process.env.DEMO_PORT || 3000);
  try {
    await app.listen({ port, host: '127.0.0.1' });
  } catch {
    await app.listen({ port: 0, host: '127.0.0.1' });
  }
  const a = app.server.address();
  BASE = `http://127.0.0.1:${a.port}`;
  ok(`API listening at ${BASE}`);
  await http('GET', '/healthz');
  await http('GET', '/readyz');

  step('0.3', 'Provision two demo tenants (A and B) with API keys and a documents policy');
  note(
    'Done directly in PostgreSQL by this harness — P23 has no onboarding API/UI (same as lifecycle.test.ts).',
  );
  tenantA = await provisionTenant('A');
  tenantB = await provisionTenant('B');
  kv('Tenant A application_id', tenantA.appId);
  kv('Tenant A API key', mask(tenantA.key));
  kv('Tenant B application_id', tenantB.appId);
  kv(
    'Policy (documents preset)',
    `allowed extensions: ${tenantA.policyDoc.allowedExtensions.join(', ')}`,
  );
  kv(
    '',
    `max size: ${tenantA.policyDoc.maxFileSize} bytes · archives allowed: ${tenantA.policyDoc.archiveAllowed} · scan required: ${tenantA.policyDoc.scanRequired}`,
  );

  scanner = new ScannerWorker({
    db,
    storageProvider: storage,
    clamavScanner: clam,
    enableClamAv: true,
    yaraScanner: yara,
    enableYara: yaraOn,
    enableArchive: true,
    enableFormatChecks: true,
    workerId: 'demo-scanner',
  });
  promoter = new PromotionService({
    db,
    storageProvider: storage,
    cleanBucket: CLEAN_BUCKET,
    keyProvider,
    workerId: 'demo-promoter',
  });
  const stale = await db.query(
    `SELECT count(*)::int AS n FROM scan_jobs WHERE status IN ('QUEUED','RUNNING')`,
  );
  if (stale.rows[0].n > 0) {
    await db.query(
      `UPDATE scan_jobs SET status = 'SUCCEEDED', finished_at = now() WHERE status IN ('QUEUED','RUNNING')`,
    );
    note(
      `Drained ${stale.rows[0].n} stale queued scan job(s) left by earlier test runs (same as lifecycle.test.ts / chaos.test.ts).`,
    );
  }
  say(
    "Everything that follows uses the gateway's real code paths against real PostgreSQL, S3 storage and ClamAV.",
  );
}

async function provisionTenant(tag) {
  const u = await db.query(
    `INSERT INTO users (email, password_hash, role) VALUES ($1, 'argon2id$demo-not-a-login', 'admin') RETURNING id`,
    [`review2_demo_${tag.toLowerCase()}_${crypto.randomUUID().slice(0, 8)}@demo.local`],
  );
  const a = await db.query(
    `INSERT INTO applications (name, owner_user_id) VALUES ($1, $2) RETURNING id`,
    [`review2-demo-tenant-${tag}-${crypto.randomUUID().slice(0, 6)}`, u.rows[0].id],
  );
  const keys = new ApiKeyService({ db, pepper: config.secrets.pepper });
  const k = await keys.createApiKey({
    applicationId: a.rows[0].id,
    createdBy: u.rows[0].id,
    scopes: ['upload', 'read'],
  });
  const policyDoc = createDocumentsPreset();
  const sha = crypto.createHash('sha256').update(JSON.stringify(policyDoc)).digest();
  const p = await db.query(
    `INSERT INTO security_policies (application_id, version, document, document_sha256, created_by) VALUES ($1, 1, $2, $3, $4) RETURNING id`,
    [a.rows[0].id, JSON.stringify(policyDoc), sha, u.rows[0].id],
  );
  await db.query(`UPDATE applications SET active_policy_id = $1 WHERE id = $2`, [
    p.rows[0].id,
    a.rows[0].id,
  ]);
  return { appId: a.rows[0].id, key: k.rawKey, policyId: p.rows[0].id, policyDoc };
}

// ------------------------------------------------------------------ shared pipeline steps
async function uploadThroughApi(tenant, filename, mime, bytes) {
  step('a', `Create a single-use upload session for "${filename}"`);
  const s = await http('POST', '/api/v1/upload/session', {
    auth: tenant.key,
    body: { filename, declaredMime: mime, declaredSize: bytes.length },
  });
  if (s.status >= 300) throw new Error('session creation failed');
  const sessionId = s.data.sessionId,
    token = s.data.uploadToken;
  say(
    "The session is pinned to the tenant's active policy; the upload token is single-use and short-lived (EdDSA).",
  );
  await pause();

  step(
    'b',
    'Stream the raw bytes (PUT) — the gateway hashes them itself while writing to quarantine',
  );
  const u = await http('PUT', `/api/v1/upload/${sessionId}`, {
    auth: token,
    raw: bytes,
    contentType: mime,
  });
  if (u.status >= 300) throw new Error('upload failed');
  const localSha = crypto.createHash('sha256').update(bytes).digest('hex');
  kv('SHA-256 computed by client', localSha);
  kv('SHA-256 computed by server', u.data.sha256 ?? '(see response)');
  (u.data.sha256 === localSha ? ok : bad)('server-side hash matches the bytes we sent');
  say(
    '“The upload endpoint does not decide that the file is safe. It accepts the bytes into quarantine, and the security pipeline decides whether those bytes can become trusted.”',
  );

  step('c', 'Status right after upload');
  await http('GET', `/api/v1/upload/${sessionId}/status`, { auth: tenant.key });
  const f = await db.query(`SELECT status FROM files WHERE id = $1`, [u.data.fileId]);
  kv('files.status (DB)', f.rows[0]?.status);
  await pause();
  return { ...u.data, sessionId };
}

async function runScan(up) {
  step(
    'd',
    'Scanner worker claims the job from the PostgreSQL queue and scans the EXACT stored version',
  );
  note(
    'ScannerWorker is the same class the sug-scanner container runs; here it is executed in-process for a deterministic demo.',
  );
  let byUs = false;
  for (let i = 0; i < 60; i++) {
    const j = await db.query(`SELECT status, attempts FROM scan_jobs WHERE id = $1`, [
      up.scanJobId,
    ]);
    if (['SUCCEEDED', 'FAILED', 'DEAD'].includes(j.rows[0]?.status)) {
      kv(
        'scan job',
        `${j.rows[0].status} after ${j.rows[0].attempts} attempt(s) — processed by ${byUs ? 'the in-process ScannerWorker' : 'another worker (e.g. the sug-scanner container)'}`,
      );
      break;
    }
    const r = await scanner.runOnce();
    if (r.job?.id === up.scanJobId) byUs = true;
    if (!r.job) await new Promise((res) => setTimeout(res, 500));
  }
  const scan = await http('GET', `/api/v1/scans/${up.scanJobId}`, {
    auth: (up.tenant || tenantA).key,
    show: false,
  });
  console.log(
    `     ${C.b}GET /api/v1/scans/${up.scanJobId}${C.r}  →  HTTP ${scan.status}   scanStatus=${scan.data?.scanStatus ?? scan.data?.status}`,
  );
  const rows = await db.query(
    `SELECT check_id, engine, engine_version, outcome, reason_code, severity, scanned_storage_version_id, encode(scanned_sha256,'hex') AS sha, scanned_size
       FROM scan_results WHERE file_version_id = $1 ORDER BY check_id`,
    [up.fileVersionId],
  );
  console.log(
    `     ${C.gry}${'check_id'.padEnd(28)}${'engine'.padEnd(24)}${'outcome'.padEnd(10)}${'reason_code'.padEnd(22)}severity${C.r}`,
  );
  for (const r of rows.rows) {
    const col = r.outcome === 'PASS' ? C.grn : r.outcome === 'FAIL' ? C.red : C.yel;
    console.log(
      `     ${r.check_id.padEnd(28)}${String(r.engine).padEnd(24)}${col}${r.outcome.padEnd(10)}${C.r}${String(r.reason_code ?? '-').padEnd(22)}${r.severity}`,
    );
  }
  const clamRow = (
    await db.query(
      `SELECT engine_version, evidence FROM scan_results WHERE file_version_id = $1 AND check_id = 'scanner.clamav'`,
      [up.fileVersionId],
    )
  ).rows[0];
  if (clamRow)
    kv(
      'ClamAV engine / evidence',
      `${clamRow.engine_version ?? ''}  ${JSON.stringify(clamRow.evidence).slice(0, 110)}`,
    );
  if (rows.rows[0])
    kv(
      'every finding is bound to',
      `version ${rows.rows[0].scanned_storage_version_id} · sha256 ${rows.rows[0].sha.slice(0, 16)}… · ${rows.rows[0].scanned_size} bytes`,
    );
  return rows.rows;
}

async function runDecision(up, findings) {
  step('e', 'Deterministic decision engine (rules R1–R7) evaluates the findings');
  note(
    'Invoked by this harness: in P23 the decision engine is a library with no standing worker (same as lifecycle.test.ts).',
  );
  const fv = (
    await db.query(
      `SELECT fv.*, f.id AS file_id, f.application_id, us.policy_id, sp.document AS policy_doc
       FROM file_versions fv JOIN files f ON f.id = fv.file_id
       JOIN upload_sessions us ON us.id = f.upload_session_id JOIN security_policies sp ON sp.id = us.policy_id
      WHERE fv.id = $1`,
      [up.fileVersionId],
    )
  ).rows[0];
  const sha = fv.sha256_ingest.toString('hex');
  const required = yaraOn ? ['scanner.clamav', 'scanner.yara'] : ['scanner.clamav'];
  kv('required checks (this run)', required.join(', '));
  const policyInput = {
    id: fv.policy_id,
    name: 'documents',
    version: 1,
    sha256: sha,
    requiredChecks: required,
    riskThreshold: fv.policy_doc.riskThreshold ?? 60,
    manualReviewThreshold: fv.policy_doc.manualReviewThreshold ?? 20,
    disagreementAction: fv.policy_doc.disagreementAction ?? 'QUARANTINE',
    allowedMimes: fv.policy_doc.allowedMimeTypes ?? fv.policy_doc.allowedMimes,
    allowedExtensions: fv.policy_doc.allowedExtensions,
  };
  const identity = {
    bucket: fv.bucket,
    objectKey: fv.object_key,
    storageVersionId: fv.storage_version_id,
    sha256: sha,
    sizeBytes: Number(fv.size_bytes),
  };
  const fin = (
    await db.query(`SELECT * FROM scan_results WHERE file_version_id = $1 ORDER BY created_at`, [
      up.fileVersionId,
    ])
  ).rows.map((r) => ({
    checkId: r.check_id,
    engine: r.engine,
    engineVersion: r.engine_version ?? undefined,
    signatureVersion: r.signature_version ?? undefined,
    outcome: r.outcome,
    reasonCode: r.reason_code ?? undefined,
    severity: r.severity,
    confidence: r.confidence,
    evidence: r.evidence,
    scannedStorageVersionId: r.scanned_storage_version_id,
    scannedSha256: r.scanned_sha256.toString('hex'),
    scannedSizeBytes: Number(r.scanned_size),
  }));
  const result = decide(policyInput, identity, fin);
  const persisted = await persistDecision(db, result, {
    fileVersionId: up.fileVersionId,
    policyId: fv.policy_id,
    scanJobId: up.scanJobId,
  });
  const next =
    result.decision === 'ALLOW'
      ? 'SCANNED'
      : result.decision === 'BLOCK'
        ? 'BLOCKED'
        : result.decision === 'QUARANTINE'
          ? 'IN_REVIEW'
          : 'ERROR';
  await db.query('UPDATE files SET status = $1 WHERE id = $2', [next, fv.file_id]);
  await db.query(
    `SELECT audit_append('service', 'decision-engine', 'decision.created', $1::jsonb, $2::jsonb)`,
    [
      JSON.stringify({
        application_id: fv.application_id,
        file_id: fv.file_id,
        file_version_id: up.fileVersionId,
        decision_id: persisted.id,
      }),
      JSON.stringify({
        decision: result.decision,
        primaryReason: result.primaryReason,
        riskScore: result.riskScore,
      }),
    ],
  );
  const col =
    result.decision === 'ALLOW'
      ? C.grn
      : result.decision === 'BLOCK' || result.decision === 'ERROR'
        ? C.red
        : C.yel;
  console.log(
    `     ${C.b}DECISION: ${col}${result.decision}${C.r}   rule ${result.rule} · reason ${result.primaryReason} · risk ${result.riskScore}/100`,
  );
  for (const t of result.record?.ruleTrace ?? []) console.log(`       ${C.gry}${t}${C.r}`);
  step('f', 'The persisted decision as returned by the API');
  await http('GET', `/api/v1/security-decisions/${persisted.id}`, {
    auth: (up.tenant || tenantA).key,
    omit: ['record'],
  });
  return { ...persisted, decision: result.decision, fv };
}

// Enqueue a promotion job for ONE decision, using exactly the eligibility rules of
// enqueueEligiblePromotionJobs() in packages/shared/src/jobs.ts (ALLOW, not superseded,
// no existing job, no clean object yet) — scoped to this decision so older test data is untouched.
async function enqueuePromotionFor(decisionId) {
  const r = await db.query(
    `INSERT INTO promotion_jobs (decision_id, status)
     SELECT sd.id, 'QUEUED' FROM security_decisions sd
      WHERE sd.id = $1
        AND sd.decision = 'ALLOW'
        AND NOT EXISTS (SELECT 1 FROM security_decisions s2 WHERE s2.supersedes_id = sd.id)
        AND NOT EXISTS (SELECT 1 FROM promotion_jobs pj WHERE pj.decision_id = sd.id)
        AND NOT EXISTS (SELECT 1 FROM cloud_objects co WHERE co.file_version_id = sd.file_version_id AND co.zone = 'clean')
     ON CONFLICT (decision_id) DO NOTHING
     RETURNING id`,
    [decisionId],
  );
  return r.rowCount ?? r.rows.length;
}

async function claimPromotion(decisionId) {
  const r = await db.query(
    `UPDATE promotion_jobs SET status='RUNNING', locked_by='demo-promoter', locked_at=now(), attempts=promotion_jobs.attempts+1
       FROM security_decisions sd, file_versions fv, files f
      WHERE promotion_jobs.decision_id = $1 AND sd.id = promotion_jobs.decision_id AND fv.id = sd.file_version_id AND f.id = fv.file_id
        AND promotion_jobs.status = 'QUEUED'
      RETURNING promotion_jobs.id, promotion_jobs.decision_id, sd.file_version_id, fv.file_id, f.application_id, promotion_jobs.attempts,
                promotion_jobs.run_after, promotion_jobs.locked_by, promotion_jobs.locked_at, sd.decision, sd.bound_bucket, sd.bound_key,
                sd.bound_storage_version_id, sd.bound_sha256, sd.bound_size, f.display_filename`,
    [decisionId],
  );
  if (!r.rows[0]) return null;
  const x = r.rows[0];
  return {
    id: x.id,
    decisionId: x.decision_id,
    fileVersionId: x.file_version_id,
    fileId: x.file_id,
    applicationId: x.application_id,
    status: 'RUNNING',
    attempts: x.attempts,
    runAfter: x.run_after,
    lockedBy: x.locked_by,
    lockedAt: x.locked_at,
    decision: x.decision,
    boundBucket: x.bound_bucket,
    boundKey: x.bound_key,
    boundStorageVersionId: x.bound_storage_version_id,
    boundSha256: x.bound_sha256.toString('hex'),
    boundSize: Number(x.bound_size),
    displayFilename: x.display_filename,
  };
}

// ------------------------------------------------------------------ DEMO 1
async function demo1() {
  banner('DEMO 1 — A legitimate PDF travels quarantine → scan → decision → verified promotion');
  const pdf = Buffer.from(
    '%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\nxref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000056 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n111\n%%EOF',
  );
  const up = await uploadThroughApi(tenantA, 'review2-policy-document.pdf', 'application/pdf', pdf);
  up.tenant = tenantA;
  await runScan(up);
  await pause();
  const d = await runDecision(up);
  await pause();

  step(
    'g',
    'Promotion: the ALLOW decision becomes a promotion job; the promotion service re-verifies and publishes',
  );
  const n = await enqueuePromotionFor(d.id);
  kv(
    'promotion job enqueued',
    `${n} (eligibility rules of enqueueEligiblePromotionJobs, for this decision)`,
  );
  const job = await claimPromotion(d.id);
  if (!job) {
    bad(`no claimable promotion job for decision ${d.id} (decision = ${d.decision})`);
    return up;
  }
  kv('bound version_id', job.boundStorageVersionId);
  kv('bound SHA-256', job.boundSha256);
  kv('bound size', `${job.boundSize} bytes`);
  const res = await promoter.promote(job);
  (res.success ? ok : bad)(`promotion outcome: ${res.outcome}`);
  if (res.success) {
    kv('clean object', `s3://${res.cleanBucket}/${res.cleanObjectKey}`);
    kv('clean version_id', res.cleanStorageVersionId);
    kv('ciphertext SHA-256', res.sha256Ciphertext);
    kv('envelope length', `${res.envelopeLength} bytes (plaintext was ${pdf.length})`);
  }
  await pause();

  step('h', 'Trusted-storage record and the encrypted object');
  const co = await db.query(
    `SELECT zone, bucket, object_key, storage_version_id, size_bytes, enc_alg, kek_id, encode(sha256_plain,'hex') p, encode(sha256_cipher,'hex') c
                               FROM cloud_objects WHERE file_version_id = $1`,
    [up.fileVersionId],
  );
  for (const r of co.rows) {
    kv(`cloud_objects (${r.zone})`, `${r.bucket}/${r.object_key}`);
    kv('  enc_alg / kek_id', `${r.enc_alg} / ${r.kek_id}`);
    kv('  sha256_plain', r.p);
    kv('  sha256_cipher', r.c);
  }
  if (res.success) {
    const obj = await s3raw.send(
      new GetObjectCommand({ Bucket: res.cleanBucket, Key: res.cleanObjectKey }),
    );
    const buf = Buffer.from(await obj.Body.transformToByteArray());
    kv(
      'first 8 bytes (hex)',
      buf.subarray(0, 8).toString('hex') +
        `  → magic "${buf.subarray(0, 4).toString('latin1')}" v${buf[4]}`,
    );
    (buf.includes(Buffer.from('%PDF')) ? bad : ok)(
      'stored object does not contain the plaintext PDF bytes (it is ciphertext)',
    );
  }
  const fs1 = await db.query(`SELECT status FROM files WHERE id = $1`, [up.fileId]);
  kv('files.status (DB)', fs1.rows[0].status);
  await http('GET', `/api/v1/upload/${up.sessionId}/status`, { auth: tenantA.key });
  await pause();

  step('i', 'Owner downloads: decrypt + verify-before-release; another tenant is refused');
  const dl = await http('GET', `/api/v1/files/${up.fileId}`, { auth: tenantA.key });
  if (Buffer.isBuffer(dl.data)) {
    const h = crypto.createHash('sha256').update(dl.data).digest('hex');
    (h === up.sha256 ? ok : bad)(
      `downloaded bytes hash to ${h.slice(0, 16)}… — identical to the approved artifact`,
    );
  }
  await http('GET', `/api/v1/files/${up.fileId}`, { auth: tenantB.key });
  say(
    'Tenant B uses a valid key of its own, but the file belongs to Tenant A — the gateway refuses.',
  );
  return up;
}

// ------------------------------------------------------------------ DEMO 2
async function demo2() {
  banner('DEMO 2 — EICAR antivirus test file is detected, BLOCKED and never promoted');
  note(
    'EICAR is the harmless industry-standard antivirus test string. It is assembled at runtime (never stored in Git).',
  );
  const eicar = Buffer.from(
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}' + '$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$' + 'H+H*',
  );
  const up = await uploadThroughApi(tenantA, 'eicar-test.txt', 'text/plain', eicar);
  up.tenant = tenantA;
  const findings = await runScan(up);
  const clam = findings.find((f) => f.check_id === 'scanner.clamav');
  (clam?.outcome === 'FAIL' ? ok : bad)(`ClamAV finding: ${clam?.outcome} / ${clam?.reason_code}`);
  await pause();
  const d = await runDecision(up);
  await pause();

  step('g', 'Enforcement: is anything promoted?');
  const n = await enqueuePromotionFor(d.id);
  (n === 0 ? ok : bad)(
    `eligibility query for this BLOCK decision returned ${n} job(s) — a non-ALLOW decision is never enqueued`,
  );
  const pj = await db.query(`SELECT count(*)::int n FROM promotion_jobs WHERE decision_id = $1`, [
    d.id,
  ]);
  const co = await db.query(
    `SELECT count(*)::int n FROM cloud_objects WHERE file_version_id = $1 AND zone = 'clean'`,
    [up.fileVersionId],
  );
  const fsx = await db.query(`SELECT status FROM files WHERE id = $1`, [up.fileId]);
  (pj.rows[0].n === 0 ? ok : bad)(`promotion jobs for this BLOCK decision: ${pj.rows[0].n}`);
  (co.rows[0].n === 0 ? ok : bad)(`clean-storage objects for this file: ${co.rows[0].n}`);
  kv('files.status (DB)', fsx.rows[0].status);
  await http('GET', `/api/v1/files/${up.fileId}`, { auth: tenantA.key });
  say(
    'A scanner finding alone proves nothing; the gateway ENFORCES it: no promotion job, no clean object, download refused.',
  );
  return up;
}

// ------------------------------------------------------------------ DEMO 3 (read-only)
async function demo3(up) {
  banner('DEMO 3 — Exact-artifact identity (read-only inspection)');
  if (!up) {
    note('Run Demo 1 first in the same session (mode "all").');
    return;
  }
  step('3.1', 'The identity tuple recorded at upload, at scan time, and in the decision');
  const fv = (
    await db.query(
      `SELECT bucket, object_key, storage_version_id, encode(sha256_ingest,'hex') sha, size_bytes FROM file_versions WHERE id = $1`,
      [up.fileVersionId],
    )
  ).rows[0];
  const sr = (
    await db.query(
      `SELECT DISTINCT scanned_storage_version_id v, encode(scanned_sha256,'hex') sha, scanned_size s FROM scan_results WHERE file_version_id = $1`,
      [up.fileVersionId],
    )
  ).rows;
  const sd = (
    await db.query(
      `SELECT decision, bound_bucket, bound_key, bound_storage_version_id v, encode(bound_sha256,'hex') sha, bound_size s FROM security_decisions WHERE file_version_id = $1 ORDER BY created_at DESC LIMIT 1`,
      [up.fileVersionId],
    )
  ).rows[0];
  kv('bucket', `${fv.bucket}   (decision: ${sd.bound_bucket})`);
  kv('object key', fv.object_key);
  kv('decision bound key', sd.bound_key);
  console.log(
    `     ${C.gry}${'recorded by'.padEnd(18)}${'version_id'.padEnd(40)}${'size'.padEnd(8)}sha256${C.r}`,
  );
  console.log(
    `     ${'upload (ingest)'.padEnd(18)}${String(fv.storage_version_id).padEnd(40)}${String(fv.size_bytes).padEnd(8)}${fv.sha}`,
  );
  for (const r of sr)
    console.log(
      `     ${'scanner findings'.padEnd(18)}${String(r.v).padEnd(40)}${String(r.s).padEnd(8)}${r.sha}`,
    );
  console.log(
    `     ${'decision'.padEnd(18)}${String(sd.v).padEnd(40)}${String(sd.s).padEnd(8)}${sd.sha}`,
  );
  const same =
    sr.every(
      (r) =>
        r.v === fv.storage_version_id && r.sha === fv.sha && Number(r.s) === Number(fv.size_bytes),
    ) &&
    sd.v === fv.storage_version_id &&
    sd.sha === fv.sha &&
    Number(sd.s) === Number(fv.size_bytes);
  (same ? ok : bad)('upload, scan and decision all refer to the same (version_id, SHA-256, size)');

  step(
    '3.2',
    'Independent re-verification: fetch that exact version again and re-hash (read-only)',
  );
  const g = await storage.getByVersion({
    bucket: fv.bucket,
    key: fv.object_key,
    versionId: fv.storage_version_id,
  });
  const chunks = [];
  for await (const c of g.body) chunks.push(Buffer.from(c));
  const h = crypto.createHash('sha256').update(Buffer.concat(chunks)).digest('hex');
  (h === sd.sha ? ok : bad)(
    `re-computed ${h.slice(0, 24)}… ${h === sd.sha ? '==' : '!='} decision ${sd.sha.slice(0, 24)}…`,
  );
  say(
    'This comparison is exactly what the promotion service performs before encrypting. The substitution cases are proven by the P20 tests (next step in the runbook).',
  );
}

// ------------------------------------------------------------------ main
try {
  await demo0();
  await pause('Press Enter to start Demo 1…');
  let up1;
  if (MODE === 'all' || MODE === 'clean') {
    up1 = await demo1();
    await pause('Press Enter for the next demo…');
  }
  if (MODE === 'all' || MODE === 'eicar') {
    await demo2();
    await pause('Press Enter for the next demo…');
  }
  if (MODE === 'all' || MODE === 'identity') await demo3(up1);
  banner(
    'Demo harness finished — continue with the runbook (P20 TOCTOU tests, chaos suite, invariants).',
  );
} catch (err) {
  bad(`Demo stopped: ${err?.message || err}`);
  process.exitCode = 1;
} finally {
  if (app) await app.close().catch(() => {});
  await db.end().catch(() => {});
}
