/**
 * REAL-CLOUD verification of the P26 identity design (run by scripts/gcp-p26-verify.ps1).
 *
 * Every check uses the actual AWS roles (assumed from the per-service bootstrap credentials in
 * secrets/aws) and the actual Workload Identity Federation setup - no emulator, no mocks. It writes
 * only small random objects under sug-verify/ in the replica bucket (retained, then aged out by the
 * lifecycle rule) and never deletes anything.
 *
 *   W1  sug-replicator (AWS) -> sug-replicator (GCP) can CREATE an object; GCS returns a generation
 *   W2  the same identity cannot create the same name again (write-once, HTTP 412)
 *   W3  the same identity cannot READ objects (create-only)
 *   W4  sug-auditor (AWS) -> sug-replica-audit (GCP) reads that exact generation; SHA-256 matches
 *   W5  the auditor cannot WRITE
 *   W6  the auditor gets VersionMissing for a wrong generation (no fallback to the live object)
 *   W7  sug-api (AWS) is refused by the pool's attribute condition (no token at all)
 *   W8  sug-replicator (AWS) cannot impersonate the auditor service account
 *
 * Output: one line per check, PASS/FAIL, and a JSON summary on the last line. Exit code 1 on any FAIL.
 */
import crypto from 'node:crypto';
import path from 'node:path';
import { Storage } from '@google-cloud/storage';
import { fromIni } from '@aws-sdk/credential-provider-ini';
import { AlreadyExists, GcsProvider, PermissionDenied, VersionMissing } from '@sug/storage';
import { createAwsFederatedAuthClient } from './gcp-auth.js';

type Result = { id: string; ok: boolean; detail: string };

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is not set`);
  return v;
}

function providerFor(awsService: string, serviceAccountEmail: string): GcsProvider {
  const awsDir = env('SUG_AWS_SECRETS_DIR');
  const authClient = createAwsFederatedAuthClient({
    projectNumber: env('GCP_PROJECT_NUMBER'),
    poolId: env('GCP_WIF_POOL_ID'),
    providerId: env('GCP_WIF_PROVIDER_ID'),
    serviceAccountEmail,
    awsRegion: env('AWS_REGION'),
    awsCredentials: fromIni({
      profile: `sug-${awsService}`,
      filepath: path.join(awsDir, `${awsService}.credentials`),
      configFilepath: path.join(awsDir, 'config'),
    }),
  });
  return new GcsProvider({ storage: new Storage({ authClient }) });
}

async function readAll(r: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of r) chunks.push(Buffer.from(c as Buffer));
  return Buffer.concat(chunks);
}

function describe(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  return `${err.name}: ${err.message}`.replace(/ya29\.[\w.-]+/g, '<token>').slice(0, 240);
}

async function main(): Promise<void> {
  const bucket = env('GCS_REPLICA_BUCKET');
  const replicatorSa = env('GCP_SERVICE_ACCOUNT');
  const auditorSa = env('GCP_AUDITOR_SERVICE_ACCOUNT');
  const results: Result[] = [];
  const record = (id: string, ok: boolean, detail: string): void => {
    results.push({ id, ok, detail });
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${id}  ${detail}`);
  };

  const writer = providerFor('replicator', replicatorSa);
  const auditor = providerFor('auditor', auditorSa);
  const key = `sug-verify/${new Date().toISOString().slice(0, 10)}/${crypto.randomUUID()}.bin`;
  const body = Buffer.concat([Buffer.from('SUG1'), crypto.randomBytes(256)]);
  const sha = crypto.createHash('sha256').update(body).digest('hex');
  let generation = '';

  try {
    const put = await writer.putIfAbsent({
      bucket,
      key,
      body,
      checksumSha256: sha,
      contentLength: body.length,
    });
    generation = put.versionId;
    record(
      'W1',
      /^[1-9][0-9]*$/.test(generation) && put.sha256 === sha,
      `created gs://${bucket}/${key} generation ${generation}`,
    );
  } catch (e) {
    record('W1', false, describe(e));
  }

  try {
    await writer.putIfAbsent({ bucket, key, body: Buffer.from('overwrite attempt') });
    record('W2', false, 'second create on the same name SUCCEEDED - write-once is broken');
  } catch (e) {
    record('W2', e instanceof AlreadyExists, describe(e));
  }

  try {
    await writer.head({ bucket, key });
    record('W3', false, 'replicator could READ object metadata - it must be create-only');
  } catch (e) {
    record('W3', e instanceof PermissionDenied, describe(e));
  }

  if (generation) {
    try {
      const got = await auditor.getByVersion({ bucket, key, versionId: generation });
      const bytes = await readAll(got.body);
      const ok =
        crypto.createHash('sha256').update(bytes).digest('hex') === sha &&
        got.versionId === generation;
      record(
        'W4',
        ok,
        `auditor read generation ${generation}, ${bytes.length} bytes, SHA-256 ${ok ? 'matches' : 'DIFFERS'}`,
      );
    } catch (e) {
      record('W4', false, describe(e));
    }
  } else {
    record('W4', false, 'skipped: W1 produced no generation');
  }

  try {
    await auditor.putIfAbsent({ bucket, key: `${key}.auditor-write`, body: Buffer.from('x') });
    record('W5', false, 'auditor could WRITE - it must be read-only');
  } catch (e) {
    record('W5', e instanceof PermissionDenied, describe(e));
  }

  if (generation) {
    try {
      await auditor.getByVersion({ bucket, key, versionId: (BigInt(generation) + 1n).toString() });
      record('W6', false, 'a wrong generation returned data');
    } catch (e) {
      record('W6', e instanceof VersionMissing, describe(e));
    }
  }

  try {
    const outsider = providerFor('api', replicatorSa);
    await outsider.putIfAbsent({ bucket, key: `${key}.outsider`, body: Buffer.from('x') });
    record('W7', false, 'sug-api obtained write access - the attribute condition is not enforced');
  } catch (e) {
    // Expected: Google STS rejects the token exchange (attribute condition) - PermissionDenied
    // or an auth error from google-auth-library, never a successful write.
    const d = describe(e);
    record(
      'W7',
      /attribute condition|rejected|PERMISSION_DENIED|unauthorized|403|denied/i.test(d),
      d,
    );
  }

  try {
    const crossed = providerFor('replicator', auditorSa);
    await crossed.head({ bucket, key });
    record('W8', false, 'sug-replicator impersonated the auditor service account');
  } catch (e) {
    const d = describe(e);
    record('W8', /getAccessToken|PERMISSION_DENIED|403|denied/i.test(d), d);
  }

  const failed = results.filter((r) => !r.ok).length;
  console.log(JSON.stringify({ checks: results.length, failed, key, generation }));
  process.exitCode = failed === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`verification aborted: ${describe(e)}`);
  process.exitCode = 1;
});
