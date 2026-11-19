/**
 * @sug/service-promotion/decision-worker
 *
 * Standing decision worker (Track 5). Until P23 the deterministic decision engine was only a
 * library driven by tests and the demo harness. This worker closes the loop so an upload moves
 * quarantine → scan → decision → promotion without manual intervention:
 *
 *   1. Finds the latest finished scan job (SUCCEEDED or DEAD) of a file version that has no
 *      decision bound to that job yet.
 *   2. Loads the findings of exactly that job and the policy pinned to the upload session.
 *   3. Calls decide() (rules R1–R7) and persists the result with persistDecision().
 *   4. Moves files.status (ALLOW → SCANNED, BLOCK → BLOCKED, QUARANTINE → IN_REVIEW,
 *      ERROR → ERROR) and appends a hash-chained `decision.created` audit event.
 *
 * Runs as the sug_promoter database role (INSERT security_decisions, UPDATE files(status)).
 * The promotion worker then enqueues and promotes ALLOW decisions as before.
 */

import crypto from 'node:crypto';
import {
  decide,
  persistDecision,
  type DecisionPolicyInput,
  type FindingInput,
} from '@sug/decision-engine';
import type { DatabaseExecutor } from '@sug/shared';
import type { PromotionLogger } from './types.js';

/** Policy checks that are produced for every file by the scanner pipeline. */
const ALWAYS_PRODUCED_FAMILIES: Readonly<Record<string, string>> = {
  'clamav.instream': 'scanner.clamav',
  'scanner.clamav': 'scanner.clamav',
  'yara.rules': 'scanner.yara',
  'scanner.yara': 'scanner.yara',
  'polyglot.basic': 'scanner.polyglot',
  'scanner.polyglot': 'scanner.polyglot',
};

/**
 * The policy's requiredChecks also list ingest validators (filename/extension/magic/type/size)
 * that are enforced by the upload precheck rather than emitted as scan findings, and
 * format-specific checks that only produce findings for matching file types. Only the checks
 * the scanner emits for every file are required for completeness (rule R2); every finding
 * that IS produced — including format checks — is still evaluated by rules R3–R6.
 */
export function effectiveRequiredChecks(policyChecks: unknown): string[] {
  const list = Array.isArray(policyChecks) ? (policyChecks as unknown[]) : [];
  const out = new Set<string>();
  for (const c of list) {
    if (typeof c !== 'string') continue;
    const fam = ALWAYS_PRODUCED_FAMILIES[c.trim().toLowerCase()];
    if (fam) out.add(fam);
  }
  // Malware scanning is mandatory regardless of how the policy was written.
  out.add('scanner.clamav');
  return [...out].sort();
}

export function nextFileStatus(decision: string): 'SCANNED' | 'BLOCKED' | 'IN_REVIEW' | 'ERROR' {
  switch (decision) {
    case 'ALLOW':
      return 'SCANNED';
    case 'BLOCK':
      return 'BLOCKED';
    case 'QUARANTINE':
      return 'IN_REVIEW';
    default:
      return 'ERROR';
  }
}

interface PendingRow {
  scan_job_id: string;
  scan_job_status: string;
  file_version_id: string;
  file_id: string;
  application_id: string;
  bucket: string;
  object_key: string;
  storage_version_id: string;
  sha256_ingest: Buffer;
  size_bytes: string;
  policy_id: string;
  policy_version: number;
  policy_sha256: Buffer;
  policy_document: Record<string, unknown>;
}

interface ScanResultRow {
  check_id: string;
  engine: string;
  engine_version: string | null;
  signature_version: string | null;
  outcome: FindingInput['outcome'];
  reason_code: string | null;
  severity: NonNullable<FindingInput['severity']>;
  confidence: NonNullable<FindingInput['confidence']>;
  evidence: Record<string, unknown> | null;
  scanned_storage_version_id: string;
  scanned_sha256: Buffer;
  scanned_size: string;
  duration_ms: number | null;
}

export interface DecisionWorkerOptions {
  readonly db: DatabaseExecutor & { connect?: () => Promise<PoolClientLike> };
  readonly pollIntervalMs?: number | undefined;
  readonly batchSize?: number | undefined;
  readonly workerId?: string | undefined;
  readonly logger?: PromotionLogger | undefined;
}

interface PoolClientLike extends DatabaseExecutor {
  release(): void;
}

export interface DecisionOutcome {
  fileId: string;
  fileVersionId: string;
  decisionId: string;
  decision: string;
  rule: string;
  primaryReason: string;
  riskScore: number;
}

export class DecisionWorker {
  private readonly db: DecisionWorkerOptions['db'];
  private readonly pollIntervalMs: number;
  private readonly batchSize: number;
  private readonly logger: PromotionLogger | undefined;
  readonly workerId: string;
  private running = false;
  private timer: NodeJS.Timeout | null = null;
  private decided = 0;

  constructor(options: DecisionWorkerOptions) {
    this.db = options.db;
    this.pollIntervalMs = options.pollIntervalMs ?? 1000;
    this.batchSize = options.batchSize ?? 10;
    this.logger = options.logger;
    this.workerId =
      options.workerId ?? `decision-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  }

  get decisionsMade(): number {
    return this.decided;
  }

  isRunning(): boolean {
    return this.running;
  }

  /** Finds scan jobs that finished but have not been decided yet. */
  private async findPending(): Promise<PendingRow[]> {
    const res = await this.db.query<PendingRow>(
      `SELECT sj.id AS scan_job_id, sj.status AS scan_job_status,
              fv.id AS file_version_id, f.id AS file_id, f.application_id,
              fv.bucket, fv.object_key, fv.storage_version_id, fv.sha256_ingest, fv.size_bytes,
              sp.id AS policy_id, sp.version AS policy_version, sp.document_sha256 AS policy_sha256,
              sp.document AS policy_document
         FROM scan_jobs sj
         JOIN file_versions fv ON fv.id = sj.file_version_id
         JOIN files f ON f.id = fv.file_id
         JOIN upload_sessions us ON us.id = f.upload_session_id
         JOIN security_policies sp ON sp.id = us.policy_id
        WHERE sj.status IN ('SUCCEEDED', 'DEAD')
          AND f.status NOT IN ('DELETED', 'PROMOTED', 'PROMOTING')
          AND f.deleted_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM security_decisions sd WHERE sd.scan_job_id = sj.id)
          AND NOT EXISTS (
                SELECT 1 FROM scan_jobs newer
                 WHERE newer.file_version_id = sj.file_version_id
                   AND newer.created_at > sj.created_at)
        ORDER BY COALESCE(sj.finished_at, sj.created_at) ASC
        LIMIT $1`,
      [this.batchSize],
    );
    return res.rows;
  }

  /** Decides one pending scan job. Returns null if another worker decided it first. */
  async decideOne(row: PendingRow): Promise<DecisionOutcome | null> {
    const client = this.db.connect ? await this.db.connect() : null;
    const exec: DatabaseExecutor = client ?? this.db;
    try {
      if (client) await exec.query('BEGIN');
      const lock = await exec.query<{ ok: boolean }>(
        `SELECT pg_try_advisory_xact_lock(hashtextextended($1, 7426002)) AS ok`,
        [row.scan_job_id],
      );
      if (client && !lock.rows[0]?.ok) {
        await exec.query('ROLLBACK');
        return null;
      }
      const already = await exec.query(
        `SELECT 1 FROM security_decisions WHERE scan_job_id = $1 LIMIT 1`,
        [row.scan_job_id],
      );
      if ((already.rows?.length ?? 0) > 0) {
        if (client) await exec.query('ROLLBACK');
        return null;
      }

      const findingsRes = await exec.query<ScanResultRow>(
        `SELECT check_id, engine, engine_version, signature_version, outcome, reason_code,
                severity, confidence, evidence, scanned_storage_version_id, scanned_sha256,
                scanned_size, duration_ms
           FROM scan_results WHERE scan_job_id = $1 ORDER BY created_at, check_id`,
        [row.scan_job_id],
      );

      const doc = row.policy_document ?? {};
      const policy: DecisionPolicyInput = {
        id: row.policy_id,
        name: typeof doc.name === 'string' ? doc.name : 'policy',
        version: row.policy_version,
        sha256: row.policy_sha256.toString('hex'),
        requiredChecks: effectiveRequiredChecks(doc.requiredChecks),
        scanRequired: doc.scanRequired !== false,
        cdrRequired: doc.cdrRequired === true,
        onSuspicious: doc.onSuspicious === 'BLOCK' ? 'BLOCK' : 'QUARANTINE',
        manualReviewThreshold:
          typeof doc.manualReviewThreshold === 'number' ? doc.manualReviewThreshold : 50,
        archiveAllowed: doc.archiveAllowed === true,
      };
      const identity = {
        bucket: row.bucket,
        objectKey: row.object_key,
        storageVersionId: row.storage_version_id,
        sha256: row.sha256_ingest.toString('hex'),
        sizeBytes: Number(row.size_bytes),
      };
      const findings: FindingInput[] = findingsRes.rows.map((r) => ({
        checkId: r.check_id,
        engine: r.engine,
        engineVersion: r.engine_version,
        signatureVersion: r.signature_version,
        outcome: r.outcome,
        reasonCode: r.reason_code,
        severity: r.severity,
        confidence: r.confidence,
        evidence: r.evidence,
        scannedStorageVersionId: r.scanned_storage_version_id,
        scannedSha256: r.scanned_sha256.toString('hex'),
        scannedSizeBytes: Number(r.scanned_size),
        durationMs: r.duration_ms,
      }));

      const result = decide(policy, identity, findings);
      const persisted = await persistDecision(exec, result, {
        fileVersionId: row.file_version_id,
        policyId: row.policy_id,
        scanJobId: row.scan_job_id,
      });
      const status = nextFileStatus(result.decision);
      await exec.query(`UPDATE files SET status = $1 WHERE id = $2`, [status, row.file_id]);
      await exec.query(
        `SELECT audit_append('service', $1, 'decision.created', $2::jsonb, $3::jsonb)`,
        [
          this.workerId,
          JSON.stringify({
            application_id: row.application_id,
            file_id: row.file_id,
            file_version_id: row.file_version_id,
            decision_id: persisted.id,
          }),
          JSON.stringify({
            decision: result.decision,
            rule: result.rule,
            primaryReason: result.primaryReason,
            riskScore: result.riskScore,
            scanJobStatus: row.scan_job_status,
          }),
        ],
      );
      if (client) await exec.query('COMMIT');
      this.decided += 1;
      const outcome: DecisionOutcome = {
        fileId: row.file_id,
        fileVersionId: row.file_version_id,
        decisionId: String(persisted.id),
        decision: result.decision,
        rule: result.rule,
        primaryReason: result.primaryReason,
        riskScore: result.riskScore,
      };
      this.logger?.info('Decision recorded', { ...outcome });
      return outcome;
    } catch (err) {
      if (client) {
        try {
          await exec.query('ROLLBACK');
        } catch {
          /* connection already broken */
        }
      }
      throw err;
    } finally {
      client?.release();
    }
  }

  async runOnce(): Promise<DecisionOutcome[]> {
    const pending = await this.findPending();
    const out: DecisionOutcome[] = [];
    for (const row of pending) {
      try {
        const r = await this.decideOne(row);
        if (r) out.push(r);
      } catch (err) {
        this.logger?.error('Decision failed', {
          scanJobId: row.scan_job_id,
          error: (err as Error).message,
        });
      }
    }
    return out;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const loop = async () => {
      if (!this.running) return;
      try {
        await this.runOnce();
      } catch (err) {
        this.logger?.error('Decision loop iteration failed', { error: (err as Error).message });
      } finally {
        if (this.running) this.timer = setTimeout(loop, this.pollIntervalMs);
      }
    };
    this.timer = setTimeout(loop, 10);
    this.logger?.info('DecisionWorker started', { workerId: this.workerId });
  }

  stop(): void {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
}
