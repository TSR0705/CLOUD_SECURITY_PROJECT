/**
 * Shared helpers for the operator dashboard API (Track 5, P31–P34).
 *
 * Every number these endpoints return is computed from PostgreSQL / object storage at request
 * time. When a value has no data behind it the helpers return an explicit "no data" form
 * (for example a change badge of "—") instead of inventing one.
 */

import type { FastifyReply, FastifyRequest, preHandlerHookHandler } from 'fastify';
import type { ApiKeyDatabase } from '../auth/types.js';
import { createAuthenticateUserHook, requireRole } from '../auth/rbac.js';
import { createProblemDetails, ErrorTypes } from '../errors/problem.js';
import type { UserRole } from '../auth/user-types.js';

export type Db = ApiKeyDatabase;

export const COLORS = {
  lime: '#d2f84b',
  lime2: '#98b532',
  olive: '#617420',
  olive2: '#5b7b25',
  moss: '#44543b',
  grey: '#4a4e4a',
  dark: '#2a2c2a',
  slate: '#4b5563',
  muted: '#6b7280',
  light: '#9ca3af',
  amber: '#e8b84c',
  red: '#ef5555',
  green: '#24c875',
} as const;

export const ALL_ROLES: UserRole[] = ['admin', 'analyst', 'auditor'];

export function guards(publicKeyPem: string) {
  const authenticate = createAuthenticateUserHook(publicKeyPem);
  return {
    read: [authenticate, requireRole(...ALL_ROLES)] as preHandlerHookHandler[],
    operate: [authenticate, requireRole('admin', 'analyst')] as preHandlerHookHandler[],
    admin: [authenticate, requireRole('admin')] as preHandlerHookHandler[],
    audit: [authenticate, requireRole('admin', 'auditor', 'analyst')] as preHandlerHookHandler[],
  };
}

// ---------------------------------------------------------------- time ranges

export type RangeKey = '24h' | '7d' | '30d' | '90d';
export const RANGE_DAYS: Record<RangeKey, number> = { '24h': 1, '7d': 7, '30d': 30, '90d': 90 };
export const RANGE_LABEL: Record<RangeKey, string> = {
  '24h': 'Last 24 Hours',
  '7d': 'Last 7 Days',
  '30d': 'Last 30 Days',
  '90d': 'Last 90 Days',
};

export function parseRange(value: unknown, fallback: RangeKey): RangeKey {
  if (typeof value === 'string' && value in RANGE_DAYS) return value as RangeKey;
  return fallback;
}

export interface Window {
  key: RangeKey;
  days: number;
  start: Date;
  end: Date;
  prevStart: Date;
}

export function windowFor(key: RangeKey, now: Date = new Date()): Window {
  const days = RANGE_DAYS[key];
  const end = now;
  const start = new Date(end.getTime() - days * 86_400_000);
  const prevStart = new Date(start.getTime() - days * 86_400_000);
  return { key, days, start, end, prevStart };
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function dayLabel(d: Date): string {
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

/** UTC day keys (YYYY-MM-DD) covering the last `days` days including today. */
export function dayKeys(days: number, now: Date = new Date()): { key: string; label: string }[] {
  const out: { key: string; label: string }[] = [];
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(today - i * 86_400_000);
    out.push({ key: d.toISOString().slice(0, 10), label: dayLabel(d) });
  }
  return out;
}

/** Fills a day series from rows of {day: 'YYYY-MM-DD', n}. */
export function fillDays(
  rows: { day: string | Date; n: string | number }[],
  days: number,
  now: Date = new Date(),
): { label: string; value: number }[] {
  const map = new Map<string, number>();
  for (const r of rows) {
    const k = r.day instanceof Date ? r.day.toISOString().slice(0, 10) : String(r.day).slice(0, 10);
    map.set(k, Number(r.n));
  }
  return dayKeys(days, now).map((d) => ({ label: d.label, value: map.get(d.key) ?? 0 }));
}

/** Down-samples a long daily series to at most `max` labelled buckets (sums). */
export function bucketSeries(
  series: { label: string; value: number }[],
  max: number,
): { label: string; value: number }[] {
  if (series.length <= max) return series;
  const size = Math.ceil(series.length / max);
  const out: { label: string; value: number }[] = [];
  for (let i = 0; i < series.length; i += size) {
    const chunk = series.slice(i, i + size);
    out.push({ label: chunk[0]!.label, value: chunk.reduce((a, b) => a + b.value, 0) });
  }
  return out;
}

// ---------------------------------------------------------------- formatting

/** "+12.4%" / "-3.0%" / "0.0%"; "—" when there is no previous-period data to compare with. */
export function pctChange(current: number, previous: number): string {
  if (previous === 0) return current === 0 ? '0.0%' : '—';
  const pct = ((current - previous) / previous) * 100;
  const sign = pct > 0 ? '+' : '';
  return `${sign}${pct.toFixed(1)}%`;
}

export function pct(part: number, whole: number, digits = 1): number {
  if (!whole) return 0;
  return Number(((part / whole) * 100).toFixed(digits));
}

export function niceTicks(max: number, count = 5): number[] {
  const top = Math.max(1, max);
  const rawStep = top / (count - 1);
  const mag = 10 ** Math.floor(Math.log10(rawStep));
  const norm = rawStep / mag;
  const step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10) * mag;
  const ticks: number[] = [];
  for (let i = 0; i < count; i++) ticks.push(Number((i * step).toFixed(6)));
  if (ticks[ticks.length - 1]! < top) ticks.push(Number((count * step).toFixed(6)));
  return ticks;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = bytes;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function formatNumber(n: number): string {
  return Math.round(n).toLocaleString('en-US');
}

export function utcTime(d: Date | string | null | undefined): string {
  if (!d) return '—';
  const x = new Date(d);
  return `${String(x.getUTCHours()).padStart(2, '0')}:${String(x.getUTCMinutes()).padStart(2, '0')} UTC`;
}

export function utcDateTime(d: Date | string | null | undefined, withYear = false): string {
  if (!d) return '—';
  const x = new Date(d);
  const base = `${dayLabel(x)}${withYear ? `, ${x.getUTCFullYear()}` : ''}`;
  return `${base}, ${utcTime(x)}`;
}

/** Short, stable public identifier derived from the record UUID, e.g. "#FL-1A2B3C4D". */
export function shortId(prefix: string, uuid: string): string {
  return `${prefix}-${uuid.replace(/-/g, '').slice(-8).toUpperCase()}`;
}

export function hex(buf: Buffer | null | undefined): string {
  return buf ? buf.toString('hex') : '';
}

export function shortSha(h: string): string {
  return h.length >= 12 ? `${h.slice(0, 6)}...${h.slice(-4)}` : h;
}

export function extOf(name: string): string {
  const i = name.lastIndexOf('.');
  return i > 0 ? name.slice(i + 1).toLowerCase() : '';
}

export function fileCategory(name: string): 'pdf' | 'doc' | 'png' | 'xlsx' | 'zip' | 'other' {
  const e = extOf(name);
  if (e === 'pdf') return 'pdf';
  if (['doc', 'docx', 'odt', 'rtf', 'txt'].includes(e)) return 'doc';
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg'].includes(e)) return 'png';
  if (['xls', 'xlsx', 'csv', 'ods'].includes(e)) return 'xlsx';
  if (['zip', 'rar', '7z', 'tar', 'gz', 'tgz'].includes(e)) return 'zip';
  return 'other';
}

// ---------------------------------------------------------------- risk

export type RiskLevel = 'Low' | 'Medium' | 'High';

/** Risk bands over the decision engine's 0–100 risk score. */
export function riskLevel(score: number | null | undefined, decision?: string | null): RiskLevel {
  if (decision === 'BLOCK' || decision === 'ERROR') return 'High';
  const s = Number(score ?? 0);
  if (s >= 75) return 'High';
  if (s >= 25) return 'Medium';
  return 'Low';
}

/**
 * Human-readable finding derived from the scan results of the file's current version.
 * `findings` are rows of {check_id, outcome, reason_code, evidence}.
 */
const REASON_LABELS: Record<string, string> = {
  ARCHIVE_BOMB_DETECTED: 'Zip bomb',
  COMPRESSION_RATIO_EXCEEDED: 'Zip bomb (compression ratio)',
  UNCOMPRESSED_SIZE_EXCEEDED: 'Zip bomb (expanded size)',
  OVERLAPPING_ENTRIES: 'Zip bomb (overlapping entries)',
  ZIP_SLIP_DETECTED: 'Zip Slip (path traversal)',
  UNSAFE_PATH: 'Unsafe archive path',
  NESTED_ARCHIVE_DEPTH_EXCEEDED: 'Nested archive depth',
  ENTRY_COUNT_EXCEEDED: 'Too many archive entries',
  ENCRYPTED_ARCHIVE_FORBIDDEN: 'Encrypted archive',
  ARCHIVE_FORBIDDEN: 'Archives not allowed by policy',
  CORRUPT_ARCHIVE: 'Corrupt archive',
  OOXML_MACRO_DETECTED: 'Office macro detected',
  ACTIVE_CONTENT_DETECTED: 'Active content detected',
  PDF_MALFORMED: 'Malformed PDF',
  POLYGLOT_DETECTED: 'Polyglot file',
  EMBEDDED_EXECUTABLE_DETECTED: 'Disguised / embedded executable',
  MAGIC_EXTENSION_MISMATCH: 'File type mismatch',
  MAGIC_MIME_MISMATCH: 'File type mismatch',
  MIME_EXTENSION_MISMATCH: 'File type mismatch',
  SYMLINK_FORBIDDEN: 'Symlink inside archive',
  DUPLICATE_ENTRY_NAMES: 'Duplicate archive entries',
  OOXML_EXTERNAL_RELATIONSHIP: 'External link in Office file (remote template)',
};

/** Name of the YARA rule that matched: its `label` meta when present, else the rule id. */
function yaraRuleName(evidence: unknown): string | null {
  const ev = evidence as {
    primaryRule?: unknown;
    matches?: { identifier?: unknown; meta?: { label?: unknown } }[];
  } | null;
  const first = Array.isArray(ev?.matches) ? ev.matches[0] : undefined;
  if (typeof first?.meta?.label === 'string') return first.meta.label;
  if (typeof ev?.primaryRule === 'string') return ev.primaryRule.replace(/_/g, ' ');
  return null;
}

export function describeFinding(
  findings: { check_id: string; outcome: string; reason_code: string | null; evidence: unknown }[],
  decision: string | null,
  primaryReason: string | null,
): string {
  const bad = findings.filter((f) => f.outcome === 'FAIL' || f.outcome === 'SUSPICIOUS');
  const clam = bad.find((f) => f.check_id === 'scanner.clamav' && f.outcome === 'FAIL');
  if (clam) {
    const sig = signatureName(clam.evidence);
    if (sig && /eicar/i.test(sig)) return 'Malware (EICAR)';
    return sig ? `Malware (${sig})` : 'Malware';
  }
  // Confirmed failures outrank suspicious findings; YARA and archive findings name the rule/attack.
  const ordered = [
    ...bad.filter((f) => f.outcome === 'FAIL'),
    ...bad.filter((f) => f.outcome !== 'FAIL'),
  ];
  const top = ordered[0];
  if (top) {
    if (top.check_id === 'scanner.yara') {
      const rule = yaraRuleName(top.evidence);
      return rule ? `YARA: ${rule}` : 'YARA Match';
    }
    if (top.check_id === 'scanner.archive.entries') return 'Executable inside archive';
    if (top.check_id === 'scanner.ooxml.entries') return 'Executable inside document';
    const label = REASON_LABELS[top.reason_code ?? ''];
    if (label) return label;
    if (top.check_id === 'scanner.archive') return 'Suspicious Archive';
    return humanizeReason(top.reason_code ?? 'Suspicious content');
  }
  if (decision === 'ERROR') return `Scan error (${humanizeReason(primaryReason ?? 'unknown')})`;
  if (decision === 'BLOCK') return humanizeReason(primaryReason ?? 'Blocked');
  if (decision === 'QUARANTINE') return humanizeReason(primaryReason ?? 'Needs review');
  if (decision === 'ALLOW') return 'Clean';
  return '—';
}

export function signatureName(evidence: unknown): string | null {
  if (!evidence || typeof evidence !== 'object') return null;
  const e = evidence as Record<string, unknown>;
  for (const k of ['signature', 'signatureName', 'virus', 'malwareName', 'name']) {
    if (typeof e[k] === 'string' && e[k]) return String(e[k]);
  }
  return null;
}

export function humanizeReason(code: string): string {
  return code
    .toLowerCase()
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((w, i) => (i === 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w))
    .join(' ');
}

// ---------------------------------------------------------------- pagination & errors

export function pageParams(q: Record<string, unknown>, defSize = 5, maxSize = 100) {
  const page = Math.max(1, Math.min(100_000, parseInt(String(q.page ?? '1'), 10) || 1));
  const pageSize = Math.max(
    1,
    Math.min(maxSize, parseInt(String(q.pageSize ?? defSize), 10) || defSize),
  );
  return { page, pageSize, offset: (page - 1) * pageSize };
}

export function totalPages(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(total / pageSize));
}

export function searchTerm(q: Record<string, unknown>): string | null {
  const s = typeof q.search === 'string' ? q.search.trim() : '';
  return s ? `%${s.replace(/[\\%_]/g, (m) => `\\${m}`).slice(0, 120)}%` : null;
}

export function problem(
  request: FastifyRequest,
  reply: FastifyReply,
  status: number,
  title: string,
  detail: string,
) {
  const type =
    status === 404
      ? ErrorTypes.NOT_FOUND
      : status === 403
        ? ErrorTypes.FORBIDDEN
        : status === 409
          ? 'urn:sug:error:conflict'
          : status >= 500
            ? 'urn:sug:error:internal'
            : ErrorTypes.VALIDATION;
  return reply.status(status).send(createProblemDetails(request, status, title, detail, type));
}

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** SQL for the effective (latest, not superseded) decision of each file version. */
export const EFFECTIVE_DECISIONS_CTE = `
  eff AS (
    SELECT DISTINCT ON (sd.file_version_id) sd.*
      FROM security_decisions sd
     WHERE NOT EXISTS (SELECT 1 FROM security_decisions s2 WHERE s2.supersedes_id = sd.id)
     ORDER BY sd.file_version_id, sd.created_at DESC
  )`;

/** SQL for the latest scan job of each file version. */
export const LATEST_SCAN_CTE = `
  ls AS (
    SELECT DISTINCT ON (sj.file_version_id) sj.*
      FROM scan_jobs sj
     ORDER BY sj.file_version_id, sj.created_at DESC
  )`;

export async function audit(
  db: Db,
  userId: string,
  action: string,
  refs: Record<string, unknown>,
  details: Record<string, unknown>,
): Promise<void> {
  await db.query(`SELECT audit_append('user', $1, $2, $3::jsonb, $4::jsonb)`, [
    userId,
    action,
    JSON.stringify(refs),
    JSON.stringify(details),
  ]);
}
