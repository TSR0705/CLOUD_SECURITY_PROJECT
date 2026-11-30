/**
 * @sug/shared/heartbeat
 * Liveness heartbeats written by background workers into service_heartbeats (migration 015).
 * The API health telemetry reads these rows to report whether each worker is actually running.
 */

import type { DatabaseExecutor } from './jobs.js';

export type HeartbeatService = 'scanner' | 'decision' | 'promotion' | 'replication';

export interface HeartbeatHandle {
  stop(): void;
  beat(): Promise<void>;
}

export interface HeartbeatOptions {
  intervalMs?: number;
  details?: () => Record<string, unknown>;
  onError?: (err: Error) => void;
}

/**
 * Upserts a heartbeat row immediately and then every `intervalMs` (default 10 s).
 * Failures are reported through `onError` and never stop the worker.
 */
export function startHeartbeat(
  db: DatabaseExecutor,
  service: HeartbeatService,
  instanceId: string,
  options: HeartbeatOptions = {},
): HeartbeatHandle {
  const intervalMs = options.intervalMs ?? 10_000;
  let timer: NodeJS.Timeout | null = null;

  const beat = async (): Promise<void> => {
    try {
      await db.query(
        `INSERT INTO service_heartbeats (service, instance_id, last_seen, started_at, details)
         VALUES ($1, $2, now(), now(), $3::jsonb)
         ON CONFLICT (service, instance_id)
         DO UPDATE SET last_seen = now(), details = EXCLUDED.details`,
        [service, instanceId.slice(0, 128), JSON.stringify(options.details?.() ?? {})],
      );
    } catch (err) {
      options.onError?.(err as Error);
    }
  };

  void beat();
  timer = setInterval(() => void beat(), intervalMs);
  timer.unref?.();

  return {
    beat,
    stop() {
      if (timer) clearInterval(timer);
      timer = null;
    },
  };
}
