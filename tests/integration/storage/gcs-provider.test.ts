/**
 * GcsProvider contract against a REAL GCS JSON API implementation.
 *
 * Emulator (default): fake-gcs-server from the Docker Compose stack, GCS_ENDPOINT
 *   (default http://localhost:4443). Results are labelled EMULATOR - they are not evidence of
 *   Google Cloud behaviour.
 * Real Google Cloud (opt-in): set SUG_GCS_REAL_BUCKET=<bucket> and authenticate with Application
 *   Default Credentials (for example the Workload Identity Federation credential configuration in
 *   GOOGLE_APPLICATION_CREDENTIALS) or a short-lived SUG_GCS_ACCESS_TOKEN. Only random keys under sug-contract/ are written; nothing is
 *   read from or deleted in other prefixes.
 */
import { beforeAll, describe } from 'vitest';
import { Storage } from '@google-cloud/storage';
import { OAuth2Client } from 'google-auth-library';
import { GcsProvider } from '@sug/storage';
import { gcsProviderContract } from '../../fixtures/gcs-provider-contract.js';

const realBucket = process.env.SUG_GCS_REAL_BUCKET;
const endpoint = process.env.GCS_ENDPOINT || 'http://localhost:4443';
const emulatorBucket = process.env.GCS_REPLICA_BUCKET || 'sug-replica-local';

async function ensureEmulatorBucket(): Promise<void> {
  const res = await fetch(`${endpoint}/storage/v1/b/${emulatorBucket}`);
  if (res.status === 404) {
    const created = await fetch(`${endpoint}/storage/v1/b?project=sug-local-project`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: emulatorBucket, versioning: { enabled: true } }),
    });
    if (!created.ok) throw new Error(`cannot create emulator bucket: HTTP ${created.status}`);
  }
}

describe.skipIf(Boolean(realBucket))('GcsProvider - EMULATOR (fake-gcs-server)', () => {
  let provider: GcsProvider;
  beforeAll(async () => {
    await ensureEmulatorBucket();
    provider = new GcsProvider({ apiEndpoint: endpoint, projectId: 'sug-local-project' });
  });
  gcsProviderContract(() => ({ provider, bucket: emulatorBucket, prefix: 'sug-contract' }));
});

describe.skipIf(!realBucket)('GcsProvider - REAL Google Cloud Storage', () => {
  // SUG_GCS_ACCESS_TOKEN: a short-lived token from `gcloud auth print-access-token`, set only in
  // the test process by scripts/gcp-p26-verify.ps1. Otherwise Application Default Credentials.
  const token = process.env.SUG_GCS_ACCESS_TOKEN;
  const authClient = token ? new OAuth2Client() : undefined;
  authClient?.setCredentials({ access_token: token });
  const provider = new GcsProvider(authClient ? { storage: new Storage({ authClient }) } : {});
  gcsProviderContract(() => ({ provider, bucket: realBucket!, prefix: 'sug-contract' }));
});
