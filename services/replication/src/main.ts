/**
 * @sug/service-replication/main - runnable replication worker (P27).
 *
 * Environment
 *   REPLICATOR_DATABASE_URL | REPLICATOR_DB_USER/REPLICATOR_DB_PASSWORD  (role sug_replicator)
 *   S3 source: the usual S3_* settings; on real AWS SUG_AWS_CREDENTIAL_SOURCE=profile and
 *     AWS_PROFILE=sug-replicator (role with read-only GetObjectVersion on the clean bucket).
 *   GCS target, one of:
 *     - emulator:  GCS_ENDPOINT=http://localhost:4443 (fake-gcs-server, no auth)
 *     - real GCP:  GCP_PROJECT_NUMBER, GCP_SERVICE_ACCOUNT, GCP_WIF_POOL_ID, GCP_WIF_PROVIDER_ID
 *                  (Workload Identity Federation from the AWS role; no Google key file)
 *   REPLICATION_POLL_INTERVAL_MS (default 2000)
 */
import pg from 'pg';
import { Storage } from '@google-cloud/storage';
import { loadConfig, getServiceStorageCredentials } from '@sug/shared/config';
import { startHeartbeat } from '@sug/shared';
import { createS3Provider, resolveS3ConnectionOptions, GcsProvider } from '@sug/storage';
import { ReplicationService, type ReplicationLogger } from './replicator.js';
import { createAwsFederatedAuthClient, wifConfigFromEnv } from './gcp-auth.js';

function logger(): ReplicationLogger {
  const line = (level: string, message: string, meta?: Record<string, unknown>) =>
    console.log(
      JSON.stringify({
        level,
        service: 'replication',
        message,
        ...(meta ?? {}),
        time: new Date().toISOString(),
      }),
    );
  return {
    info: (m, x) => line('info', m, x),
    warn: (m, x) => line('warn', m, x),
    error: (m, x) => line('error', m, x),
  };
}

export function createTargetProvider(env: Record<string, string | undefined> = process.env): {
  provider: GcsProvider;
  mode: 'emulator' | 'workload-identity-federation';
} {
  if (env.GCS_ENDPOINT) {
    if (env.NODE_ENV === 'production')
      throw new Error('GCS_ENDPOINT (emulator) is not allowed in production');
    return {
      provider: new GcsProvider({
        apiEndpoint: env.GCS_ENDPOINT,
        projectId: env.GCS_PROJECT_ID ?? 'sug-local-project',
      }),
      mode: 'emulator',
    };
  }
  const authClient = createAwsFederatedAuthClient(wifConfigFromEnv(env));
  return {
    provider: new GcsProvider({ storage: new Storage({ authClient }) }),
    mode: 'workload-identity-federation',
  };
}

export async function startReplicationWorker(): Promise<{ stop: () => Promise<void> }> {
  const config = loadConfig();
  const targetBucket = process.env.GCS_REPLICA_BUCKET ?? config.storage.gcs.replicaBucket;
  if (!targetBucket) throw new Error('GCS_REPLICA_BUCKET is required');
  const user = process.env.REPLICATOR_DB_USER ?? 'sug_replicator';
  const pass = process.env.REPLICATOR_DB_PASSWORD ?? 'sug_replicator_dev_password';
  const pool = new pg.Pool({
    connectionString:
      process.env.REPLICATOR_DATABASE_URL ??
      `postgres://${user}:${encodeURIComponent(pass)}@${config.database.host}:${config.database.port}/${config.database.name}`,
    max: 3,
  });
  const creds = getServiceStorageCredentials(config, 'replicator');
  const source = createS3Provider(
    resolveS3ConnectionOptions({
      endpoint: config.storage.s3.endpoint,
      region: config.storage.s3.region,
      accessKeyId: creds.accessKeyId,
      secretAccessKey: creds.secretAccessKey ?? '',
    }),
  );
  const { provider: target, mode } = createTargetProvider();
  const log = logger();
  const service = new ReplicationService({ pool, source, target, logger: log });
  const pollMs = parseInt(process.env.REPLICATION_POLL_INTERVAL_MS ?? '2000', 10);
  let processed = 0;
  let stopped = false;
  let timer: NodeJS.Timeout | undefined;

  const tick = async (): Promise<void> => {
    if (stopped) return;
    try {
      await service.reapExhausted();
      // Drain the queue, then sleep.
      for (let r = await service.runOnce(); r !== null && !stopped; r = await service.runOnce())
        processed++;
    } catch (err) {
      log.error('replication loop error', { error: (err as Error).message });
    }
    if (!stopped) timer = setTimeout(() => void tick(), pollMs);
  };
  log.info('replication worker started', { targetBucket, mode, workerId: service.workerId });
  void tick();
  const hb = startHeartbeat(pool, 'replication', service.workerId, {
    details: () => ({ running: !stopped, processed, mode, targetBucket }),
  });
  return {
    stop: async () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      hb.stop();
      await pool.end();
    },
  };
}

const isMain = process.argv[1] && /[\\/]main\.(js|ts)$/.test(process.argv[1]);
if (isMain) {
  startReplicationWorker()
    .then((h) => {
      const shutdown = () => void h.stop().then(() => process.exit(0));
      process.once('SIGTERM', shutdown);
      process.once('SIGINT', shutdown);
    })
    .catch((err) => {
      console.error('[sug-replication] fatal startup error:', (err as Error).message);
      process.exit(1);
    });
}
