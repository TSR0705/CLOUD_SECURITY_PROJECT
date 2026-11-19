/**
 * System Health & Monitoring (dashboard screen 9).
 *   GET /api/v1/health/telemetry
 *   GET /api/v1/health/events?page=&pageSize=
 *
 * A sampler inside the API process probes every dependency once a minute (configurable with
 * SUG_TELEMETRY_INTERVAL_MS) and stores the result in health_samples; state changes are
 * recorded in system_events. Uptime is the share of samples in which every service was
 * healthy — with no samples yet, it is reported as unavailable rather than 100 %.
 * CPU and memory are those of the host/container running the API.
 */

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import type { FastifyInstance } from 'fastify';
import type { ReadinessDatabase, ReadinessStorage } from '../health/types.js';
import {
  type Db,
  fillDays,
  formatBytes,
  formatNumber,
  guards,
  niceTicks,
  pageParams,
  pctChange,
  totalPages,
  utcDateTime,
} from './common.js';
import { getSettingValue } from './settings.js';

interface Opts {
  db: Db;
  jwtPublicKeyPem: string;
  readinessDb: ReadinessDatabase;
  readinessStorage: ReadinessStorage;
  clamavHost: string;
  clamavPort: number;
  intervalMs?: number;
  startSampler?: boolean;
}

type ServiceState = 'Healthy' | 'Degraded' | 'Offline';
interface ServiceCheck {
  id: string;
  name: string;
  icon: 'api' | 'scanner' | 'quarantine' | 'analyzer' | 'database';
  status: ServiceState;
  detail: string;
}

const HEARTBEAT_STALE_SECONDS = 45;

export function clamdCommand(
  host: string,
  port: number,
  command: string,
  timeoutMs = 2000,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port });
    let data = '';
    const done = (err?: Error) => {
      sock.destroy();
      if (err) reject(err);
      else resolve(data.replace(/\0/g, '').trim());
    };
    sock.setTimeout(timeoutMs, () => done(new Error('timeout')));
    sock.on('connect', () => sock.write(`z${command}\0`));
    sock.on('data', (c) => {
      data += c.toString('utf8');
    });
    sock.on('end', () => done());
    sock.on('error', (e) => done(e));
  });
}

let lastCpu: { idle: number; total: number } | null = null;
function cpuPercent(): number {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const c of cpus) {
    idle += c.times.idle;
    total += c.times.user + c.times.nice + c.times.sys + c.times.idle + c.times.irq;
  }
  const prev = lastCpu;
  lastCpu = { idle, total };
  if (!prev || total === prev.total) {
    const load = os.loadavg()[0] ?? 0;
    return Math.min(100, Math.max(0, (load / Math.max(1, cpus.length)) * 100));
  }
  return Math.min(100, Math.max(0, (1 - (idle - prev.idle) / (total - prev.total)) * 100));
}

function memoryInfo(): { percent: number; totalBytes: number } {
  const total = os.totalmem();
  let available = os.freemem();
  try {
    const m = /MemAvailable:\s+(\d+) kB/.exec(fs.readFileSync('/proc/meminfo', 'utf8'));
    if (m) available = Number(m[1]) * 1024;
  } catch {
    /* non-Linux host */
  }
  return {
    percent: Math.min(100, Math.max(0, ((total - available) / total) * 100)),
    totalBytes: total,
  };
}

export async function checkServices(
  o: Opts,
): Promise<{ services: ServiceCheck[]; clamVersion: string | null }> {
  const { db } = o;
  const services: ServiceCheck[] = [];
  services.push({
    id: 'api',
    name: 'Upload API',
    icon: 'api',
    status: 'Healthy',
    detail: `Responding (pid ${process.pid})`,
  });

  const t0 = Date.now();
  let dbOk = false;
  try {
    await o.readinessDb.checkReachability();
    dbOk = true;
  } catch {
    dbOk = false;
  }
  services.push({
    id: 'database',
    name: 'Database (PostgreSQL)',
    icon: 'database',
    status: dbOk ? 'Healthy' : 'Offline',
    detail: dbOk ? `SELECT 1 in ${Date.now() - t0} ms` : 'Unreachable',
  });

  let s3Ok = false;
  try {
    await o.readinessStorage.checkReachability();
    s3Ok = true;
  } catch {
    s3Ok = false;
  }
  services.push({
    id: 'quarantine',
    name: 'Quarantine Storage (S3)',
    icon: 'quarantine',
    status: s3Ok ? 'Healthy' : 'Offline',
    detail: s3Ok ? 'Quarantine bucket reachable' : 'Bucket unreachable',
  });

  let clamOk = false;
  let clamVersion: string | null = null;
  try {
    clamOk = (await clamdCommand(o.clamavHost, o.clamavPort, 'PING')) === 'PONG';
    if (clamOk)
      clamVersion = await clamdCommand(o.clamavHost, o.clamavPort, 'VERSION').catch(() => null);
  } catch {
    clamOk = false;
  }

  let beats: { service: string; age: number; details: Record<string, unknown> }[] = [];
  if (dbOk) {
    try {
      const hb = await db.query<{ service: string; age: string; details: Record<string, unknown> }>(
        `SELECT DISTINCT ON (service) service, extract(epoch FROM now() - last_seen) AS age, details
           FROM service_heartbeats ORDER BY service, last_seen DESC`,
      );
      beats = hb.rows.map((r) => ({ service: r.service, age: Number(r.age), details: r.details }));
    } catch {
      beats = [];
    }
  }
  const alive = (svc: string) => {
    const b = beats.find((x) => x.service === svc);
    return b ? b.age <= HEARTBEAT_STALE_SECONDS : false;
  };
  const scannerAlive = alive('scanner');
  services.push({
    id: 'scanner',
    name: 'Malware Scanner',
    icon: 'scanner',
    status: clamOk && scannerAlive ? 'Healthy' : clamOk || scannerAlive ? 'Degraded' : 'Offline',
    detail: `ClamAV ${clamOk ? 'reachable' : 'unreachable'} · scanner worker ${scannerAlive ? 'alive' : 'no heartbeat'}`,
  });
  const decisionAlive = alive('decision');
  const promotionAlive = alive('promotion');
  services.push({
    id: 'pipeline',
    name: 'Decision & Promotion',
    icon: 'analyzer',
    status:
      decisionAlive && promotionAlive
        ? 'Healthy'
        : decisionAlive || promotionAlive
          ? 'Degraded'
          : 'Offline',
    detail: `decision worker ${decisionAlive ? 'alive' : 'no heartbeat'} · promotion worker ${promotionAlive ? 'alive' : 'no heartbeat'}`,
  });
  return { services, clamVersion };
}

async function sampleOnce(o: Opts): Promise<void> {
  const { db } = o;
  const { services, clamVersion } = await checkServices(o);
  const cpu = cpuPercent();
  const mem = memoryInfo();
  const allHealthy = services.every((s) => s.status === 'Healthy');
  const prev = await db.query<{ services: ServiceCheck[] }>(
    `SELECT services FROM health_samples ORDER BY sampled_at DESC LIMIT 1`,
  );
  await db.query(
    `INSERT INTO health_samples (cpu_percent, memory_percent, services, all_healthy) VALUES ($1, $2, $3::jsonb, $4)`,
    [cpu, mem.percent, JSON.stringify(services), allHealthy],
  );
  const before = new Map((prev.rows[0]?.services ?? []).map((s) => [s.id, s.status]));
  for (const s of services) {
    const was = before.get(s.id);
    if (was === undefined) {
      await db.query(
        `INSERT INTO system_events (component, event, details, severity, status) VALUES ($1, $2, $3, $4, $5)`,
        [
          s.name,
          s.status === 'Healthy' ? 'Service check passed' : 'Service check failed',
          s.detail,
          s.status === 'Healthy' ? 'Info' : s.status === 'Degraded' ? 'Warning' : 'Critical',
          s.status === 'Healthy' ? 'Resolved' : 'Monitoring',
        ],
      );
    } else if (was !== s.status) {
      const recovered = s.status === 'Healthy';
      await db.query(
        `INSERT INTO system_events (component, event, details, severity, status) VALUES ($1, $2, $3, $4, $5)`,
        [
          s.name,
          recovered
            ? 'Service restored'
            : s.status === 'Degraded'
              ? 'Service degraded'
              : 'Service offline',
          `${was} → ${s.status}: ${s.detail}`,
          recovered ? 'Info' : s.status === 'Degraded' ? 'Warning' : 'Critical',
          recovered ? 'Resolved' : 'Monitoring',
        ],
      );
      if (recovered) {
        await db.query(
          `UPDATE system_events SET status = 'Resolved' WHERE component = $1 AND status = 'Monitoring'`,
          [s.name],
        );
      }
    }
  }
  if (clamVersion) {
    const last = await db.query<{ details: string }>(
      `SELECT details FROM system_events WHERE component = 'Malware Scanner' AND event = 'Signature database version' ORDER BY occurred_at DESC LIMIT 1`,
    );
    if (last.rows[0]?.details !== clamVersion) {
      await db.query(
        `INSERT INTO system_events (component, event, details, severity, status) VALUES ('Malware Scanner', 'Signature database version', $1, 'Info', 'Resolved')`,
        [clamVersion],
      );
    }
  }
  if (mem.percent > 90 || cpu > 90) {
    await db.query(
      `INSERT INTO system_events (component, event, details, severity, status)
       SELECT 'Upload API', 'High resource usage', $1, 'Warning', 'Monitoring'
        WHERE NOT EXISTS (SELECT 1 FROM system_events WHERE event = 'High resource usage' AND occurred_at > now() - interval '15 minutes')`,
      [`CPU ${cpu.toFixed(0)}% · memory ${mem.percent.toFixed(0)}%`],
    );
  }
  await db.query(`DELETE FROM health_samples WHERE sampled_at < now() - interval '14 days'`);
}

export async function healthTelemetryRoutes(app: FastifyInstance, opts: Opts) {
  const { db } = opts;
  const g = guards(opts.jwtPublicKeyPem);
  cpuPercent(); // prime the CPU delta

  if (opts.startSampler) {
    const interval = opts.intervalMs ?? 60_000;
    let timer: NodeJS.Timeout | null = null;
    const tick = async () => {
      try {
        await sampleOnce(opts);
      } catch (err) {
        app.log.warn({ err: (err as Error).message }, 'health telemetry sample failed');
      }
    };
    app.addHook('onReady', async () => {
      setTimeout(() => void tick(), 2000).unref();
      timer = setInterval(() => void tick(), interval);
      timer.unref();
    });
    app.addHook('onClose', async () => {
      if (timer) clearInterval(timer);
    });
  }

  app.get('/api/v1/health/telemetry', { preHandler: g.read }, async () => {
    const { services } = await checkServices(opts);
    const cpu = cpuPercent();
    const mem = memoryInfo();
    const healthy = services.filter((s) => s.status === 'Healthy').length;

    // Time-weighted uptime: each sample vouches for at most 1.5 sampling intervals after it.
    // Periods with no samples at all (API or host down) therefore count as downtime instead of
    // silently disappearing from the ratio.
    const intervalSec = Math.max(1, Math.round((opts.intervalMs ?? 60_000) / 1000));
    const up = await db.query<{
      cur_ok: string | null;
      cur_span: string | null;
      prev_ok: string | null;
      prev_span: string | null;
      first: Date | null;
    }>(
      `WITH s AS (
         SELECT sampled_at, all_healthy,
                LEAST(EXTRACT(EPOCH FROM (COALESCE(LEAD(sampled_at) OVER (ORDER BY sampled_at), now()) - sampled_at)), $1 * 1.5) AS covered
           FROM health_samples WHERE sampled_at >= now() - interval '14 days')
       SELECT sum(covered) FILTER (WHERE all_healthy AND sampled_at >= now() - interval '7 days') AS cur_ok,
              EXTRACT(EPOCH FROM now() - GREATEST(min(sampled_at) FILTER (WHERE sampled_at >= now() - interval '7 days'), now() - interval '7 days')) AS cur_span,
              sum(covered) FILTER (WHERE all_healthy AND sampled_at < now() - interval '7 days') AS prev_ok,
              EXTRACT(EPOCH FROM (now() - interval '7 days') - min(sampled_at)) AS prev_span,
              min(sampled_at) AS first
         FROM s`,
      [intervalSec],
    );
    const u = up.rows[0]!;
    const curSpan = Number(u.cur_span ?? 0);
    const prevSpan = Number(u.prev_span ?? 0);
    const uptime = curSpan > 0 ? Math.min(100, (Number(u.cur_ok ?? 0) / curSpan) * 100) : null;
    const prevUptime =
      prevSpan > 0 ? Math.min(100, (Number(u.prev_ok ?? 0) / prevSpan) * 100) : null;

    const rate = await db.query<{ cur: string; prev: string }>(
      `SELECT count(*) FILTER (WHERE finished_at >= now() - interval '1 hour') AS cur,
              count(*) FILTER (WHERE finished_at <  now() - interval '1 hour') AS prev
         FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= now() - interval '2 hours'`,
    );
    // Scan duration as measured by the scanner worker (scan.completed audit event, wall-clock ms).
    const scanTime = await db.query<{ cur: string | null; prev: string | null; n: string }>(
      `SELECT avg((details->>'durationMs')::numeric / 1000) FILTER (WHERE occurred_at >= now() - interval '24 hours') AS cur,
              avg((details->>'durationMs')::numeric / 1000) FILTER (WHERE occurred_at <  now() - interval '24 hours') AS prev,
              count(*) FILTER (WHERE occurred_at >= now() - interval '24 hours') AS n
         FROM audit_events
        WHERE action = 'scan.completed' AND details ? 'durationMs' AND occurred_at >= now() - interval '48 hours'`,
    );
    const curRate = Number(rate.rows[0]?.cur ?? 0) / 60;
    const prevRate = Number(rate.rows[0]?.prev ?? 0) / 60;
    const avgScan =
      scanTime.rows[0]?.cur !== null && scanTime.rows[0]?.cur !== undefined
        ? Number(scanTime.rows[0].cur)
        : null;
    const prevScan =
      scanTime.rows[0]?.prev !== null && scanTime.rows[0]?.prev !== undefined
        ? Number(scanTime.rows[0].prev)
        : null;

    const load = await db.query<{ t: Date; cpu: number; mem: number }>(
      `SELECT date_trunc('hour', sampled_at) + floor(extract(minute FROM sampled_at) / 30) * interval '30 minutes' AS t,
              avg(cpu_percent) AS cpu, avg(memory_percent) AS mem
         FROM health_samples WHERE sampled_at >= now() - interval '24 hours' GROUP BY 1 ORDER BY 1`,
    );

    const proc = await db.query<{ day: string; n: string }>(
      `SELECT to_char(date_trunc('day', finished_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day, count(*) AS n
         FROM scan_jobs WHERE status = 'SUCCEEDED' AND finished_at >= now() - interval '7 days' GROUP BY 1`,
    );
    const bars = fillDays(proc.rows, 7);
    const peak = bars.reduce((m, b) => Math.max(m, b.value), 0);

    const stored = await db.query<{ bytes: string }>(
      `SELECT COALESCE(sum(size_bytes), 0) AS bytes FROM (
         SELECT fv.size_bytes FROM file_versions fv JOIN files f ON f.id = fv.file_id WHERE f.deleted_at IS NULL
         UNION ALL SELECT co.size_bytes FROM cloud_objects co WHERE co.zone = 'clean') s`,
    );
    const quota = Number(await getSettingValue(db, 'storage.quota_bytes'));
    const storedBytes = Number(stored.rows[0]?.bytes ?? 0);

    const events = await db.query<{
      id: string;
      occurred_at: Date;
      component: string;
      event: string;
      details: string;
      severity: string;
      status: string;
    }>(`SELECT * FROM system_events ORDER BY occurred_at DESC LIMIT 5`);

    return {
      sampledAt: new Date().toISOString(),
      host: os.hostname(),
      metrics: {
        uptimePercent: uptime === null ? null : Number(uptime.toFixed(2)),
        uptimeLabel: uptime === null ? 'No samples yet' : `${uptime.toFixed(2)}%`,
        uptimeChange:
          uptime === null || prevUptime === null
            ? '—'
            : `${uptime - prevUptime >= 0 ? '+' : ''}${(uptime - prevUptime).toFixed(2)}%`,
        uptimeSince: u.first ? new Date(u.first).toISOString() : null,
        healthyServicesRatio: `${healthy} / ${services.length}`,
        healthyServicesStatus:
          healthy === services.length ? 'All Healthy' : `${services.length - healthy} Unhealthy`,
        processingRatePerMin: Number(curRate.toFixed(2)),
        processingRateLabel: curRate >= 10 ? formatNumber(curRate) : curRate.toFixed(2),
        processingRateChange: pctChange(curRate, prevRate),
        avgScanTimeSeconds: avgScan === null ? null : Number(avgScan.toFixed(2)),
        avgScanTimeLabel:
          avgScan === null
            ? 'No scans'
            : avgScan < 1
              ? `${Math.round(avgScan * 1000)} ms`
              : `${avgScan.toFixed(1)} s`,
        avgScanTimeChange:
          avgScan === null || prevScan === null ? '—' : pctChange(avgScan, prevScan),
        scansLast24h: Number(scanTime.rows[0]?.n ?? 0),
      },
      systemLoad: {
        data: load.rows.map((r) => ({
          time: `${String(new Date(r.t).getUTCHours()).padStart(2, '0')}:${String(new Date(r.t).getUTCMinutes()).padStart(2, '0')}`,
          cpuPercent: Number(Number(r.cpu).toFixed(1)),
          memoryPercent: Number(Number(r.mem).toFixed(1)),
        })),
        currentCpu: Number(cpu.toFixed(0)),
        currentMemory: Number(mem.percent.toFixed(0)),
      },
      services: services.map((s) => ({
        id: s.id,
        name: s.name,
        icon: s.icon,
        status: s.status,
        detail: s.detail,
      })),
      resourceUsage: {
        cpu: {
          percentage: Number(cpu.toFixed(0)),
          label: 'CPU',
          detail: `${os.cpus().length} vCPU`,
        },
        memory: {
          percentage: Number(mem.percent.toFixed(0)),
          label: 'Memory',
          detail: formatBytes(mem.totalBytes),
        },
        storage: {
          percentage: Number(Math.min(100, (storedBytes / quota) * 100).toFixed(1)),
          label: 'Storage',
          detail: `${formatBytes(storedBytes)} / ${formatBytes(quota)}`,
        },
      },
      processingOverview: {
        bars,
        peakValue: peak,
        peakLabel: formatNumber(peak),
        yTicks: niceTicks(peak, 7),
      },
      recentEvents: events.rows.map((e) => ({
        id: e.id,
        time: utcDateTime(e.occurred_at),
        component: e.component,
        event: e.event,
        details: e.details,
        severity: e.severity,
        status: e.status,
      })),
    };
  });

  app.get('/api/v1/health/events', { preHandler: g.read }, async (request) => {
    const q = request.query as Record<string, unknown>;
    const { page, pageSize, offset } = pageParams(q, 5);
    const sev =
      typeof q.severity === 'string' && ['Info', 'Warning', 'Critical'].includes(q.severity)
        ? q.severity
        : null;
    const term =
      typeof q.search === 'string' && q.search.trim() ? `%${q.search.trim().slice(0, 100)}%` : null;
    const where = `WHERE ($1::text IS NULL OR severity = $1) AND ($2::text IS NULL OR component ILIKE $2 OR event ILIKE $2 OR details ILIKE $2)`;
    const total = await db.query<{ n: string }>(
      `SELECT count(*) AS n FROM system_events ${where}`,
      [sev, term],
    );
    const rows = await db.query<{
      id: string;
      occurred_at: Date;
      component: string;
      event: string;
      details: string;
      severity: string;
      status: string;
    }>(`SELECT * FROM system_events ${where} ORDER BY occurred_at DESC LIMIT $3 OFFSET $4`, [
      sev,
      term,
      pageSize,
      offset,
    ]);
    const n = Number(total.rows[0]?.n ?? 0);
    return {
      events: rows.rows.map((e) => ({
        id: e.id,
        time: utcDateTime(e.occurred_at),
        component: e.component,
        event: e.event,
        details: e.details,
        severity: e.severity,
        status: e.status,
      })),
      total: n,
      page,
      pageSize,
      totalPages: totalPages(n, pageSize),
    };
  });
}
