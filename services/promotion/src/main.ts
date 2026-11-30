/**
 * @sug/service-promotion/main
 * Runnable entry point for the standing pipeline workers (Track 5):
 *   - DecisionWorker: finished scan → deterministic decision (R1–R7)
 *   - PromotionWorker: ALLOW decision → exact-artifact promotion into the clean bucket
 * Both run as the sug_promoter database role and publish liveness heartbeats.
 *
 * Usage: node services/promotion/dist/main.js
 */

import pg from 'pg';
import { loadConfig, getServiceStorageCredentials } from '@sug/shared/config';
import { startHeartbeat } from '@sug/shared';
import { createS3Provider, resolveS3ConnectionOptions } from '@sug/storage';
import { LocalKeyProvider } from '@sug/crypto';
import { DecisionWorker } from './decision-worker.js';
import { PromotionWorker } from './worker.js';
import type { PromotionLogger } from './types.js';

function makeLogger(name: string): PromotionLogger {
  const line = (level: string, message: string, meta?: Record<string, unknown>) =>
    console.log(
      JSON.stringify({
        level,
        service: name,
        message,
        ...(meta ?? {}),
        time: new Date().toISOString(),
      }),
    );
  return {
    info: (m, meta) => line('info', m, meta),
    warn: (m, meta) => line('warn', m, meta),
    error: (m, meta) => line('error', m, meta),
  };
}

export async function startPipelineWorkers(): Promise<{ stop: () => Promise<void> }> {
  const config = loadConfig();
  const dbUser = process.env.PROMOTER_DB_USER ?? 'sug_promoter';
  const dbPass = process.env.PROMOTER_DB_PASSWORD ?? 'sug_promoter_dev_password';
  const dbUrl =
    process.env.PROMOTER_DATABASE_URL ??
    `postgres://${dbUser}:${encodeURIComponent(dbPass)}@${config.database.host}:${config.database.port}/${config.database.name}`;
  const pool = new pg.Pool({ connectionString: dbUrl, max: 5 });

  const creds = getServiceStorageCredentials(config, 'promoter');
  const storageProvider = createS3Provider(
    resolveS3ConnectionOptions({
      endpoint: config.storage.s3.endpoint,
      region: config.storage.s3.region,
      accessKeyId: creds.accessKeyId,
      secretAccessKey: creds.secretAccessKey ?? '',
    }),
  );
  const keyProvider = new LocalKeyProvider({
    keys: { 'local:default': config.secrets.kek },
    defaultKeyReference: 'local:default',
  });

  // P27: queue a GCS replica of every promoted ciphertext when a replica bucket is configured.
  const replicaBucket = process.env.SUG_REPLICATION_GCS_BUCKET?.trim();
  const replicationTargets = replicaBucket
    ? [{ provider: 'gcp' as const, bucket: replicaBucket }]
    : [];

  const pollIntervalMs = parseInt(process.env.PIPELINE_POLL_INTERVAL_MS ?? '1000', 10);
  const decisionWorker = new DecisionWorker({
    db: pool,
    pollIntervalMs,
    logger: makeLogger('decision'),
  });
  const promotionWorker = new PromotionWorker({
    db: pool,
    storageProvider,
    keyProvider,
    cleanBucket: config.storage.s3.cleanBucket,
    replicationTargets,
    pollIntervalMs,
    logger: makeLogger('promotion'),
  });

  decisionWorker.start();
  promotionWorker.start();

  const hbDecision = startHeartbeat(pool, 'decision', decisionWorker.workerId, {
    details: () => ({
      running: decisionWorker.isRunning(),
      decisions: decisionWorker.decisionsMade,
    }),
  });
  const hbPromotion = startHeartbeat(pool, 'promotion', promotionWorker.getWorkerId(), {
    details: () => ({ running: true }),
  });

  return {
    stop: async () => {
      hbDecision.stop();
      hbPromotion.stop();
      decisionWorker.stop();
      promotionWorker.stop();
      await pool.end();
    },
  };
}

const isMain = process.argv[1] && /[\\/]main\.(js|ts)$/.test(process.argv[1]);
if (isMain) {
  startPipelineWorkers()
    .then((h) => {
      console.log('[sug-pipeline] decision + promotion workers started');
      const shutdown = () => void h.stop().then(() => process.exit(0));
      process.once('SIGTERM', shutdown);
      process.once('SIGINT', shutdown);
    })
    .catch((err) => {
      console.error('[sug-pipeline] fatal startup error:', (err as Error).message);
      process.exit(1);
    });
}
