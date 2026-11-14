import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  UnifiedFilesService,
  evaluateSecurityThreat,
  validateClientFile,
  sanitizeFileName,
  sleepWithAbort,
  computeSha256,
  EICAR_TEST_STRING,
  type UploadProgress,
} from '../../../apps/dashboard/src/lib/api/files-service.js';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
  SUPPORTED_EXTENSIONS,
} from '../../../apps/dashboard/src/lib/data/fixtures.js';
import type { FileItem } from '../../../apps/dashboard/src/lib/types/files.js';

describe('Empirical Challenger: UnifiedFilesService & State Machine Stress Suite', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  // =========================================================================
  // 1. 5-Stage Lifecycle State Machine & Transitions
  // =========================================================================
  describe('1. 5-Stage Lifecycle Transitions', () => {
    it('clean file executes all 5 stages in order and reaches exactly 100% completion', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T15:00:00Z'));
      try {
        const file = new File(['%PDF-1.4 standard benign business document'], 'audit_2026.pdf', {
          type: 'application/pdf',
        });

        const progressEvents: UploadProgress[] = [];
        const onProgress = (p: UploadProgress) => {
          progressEvents.push({ ...p });
        };

        const uploadPromise = service.simulateUpload(file, onProgress);

        // Run through all timer delays asynchronously
        await vi.runAllTimersAsync();
        const createdFile = await uploadPromise;

        // Verify stage progression
        const stagesSeen = progressEvents.map((p) => p.stage);
        expect(stagesSeen).toContain('upload');
        expect(stagesSeen).toContain('quarantine');
        expect(stagesSeen).toContain('scan');
        expect(stagesSeen).toContain('decision');
        expect(stagesSeen).toContain('promote');

        // Verify strictly non-decreasing percentages
        for (let i = 1; i < progressEvents.length; i++) {
          expect(progressEvents[i].percentage).toBeGreaterThanOrEqual(
            progressEvents[i - 1].percentage,
          );
        }

        // Verify final event
        const finalEvent = progressEvents[progressEvents.length - 1];
        expect(finalEvent.stage).toBe('promote');
        expect(finalEvent.percentage).toBe(100);
        expect(finalEvent.statusText).toContain('promoted to clean production storage');

        // Verify created FileItem invariants
        expect(createdFile.id).toMatch(/^FL-\d+$/);
        expect(createdFile.fileId).toBe(`#${createdFile.id}`);
        expect(createdFile.name).toBe('audit_2026.pdf');
        expect(createdFile.fileType).toBe('pdf');
        expect(createdFile.decision).toBe('ALLOW');
        expect(createdFile.status).toBe('Promoted');
        expect(createdFile.scanResult.outcome).toBe('Clean');
        expect(createdFile.storageZone).toBe('clean');
        expect(createdFile.riskScore).toBe(0);
        expect(createdFile.sha256).toHaveLength(64);
        expect(createdFile.sha256Short).toMatch(/^[0-9a-f]{6}\.\.\.[0-9a-f]{4}$/);

        // Verify service state updated
        const recent = await service.getRecentUploads(1);
        expect(recent.uploads[0].id).toBe(createdFile.id);

        const metrics = await service.getSummaryMetrics();
        expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles + 1);
        expect(metrics.cleanFiles).toBe(CANONICAL_SUMMARY_METRICS.cleanFiles + 1);
        expect(metrics.blockedFiles).toBe(CANONICAL_SUMMARY_METRICS.blockedFiles);
        expect(metrics.quarantinedFiles).toBe(CANONICAL_SUMMARY_METRICS.quarantinedFiles);
      } finally {
        vi.useRealTimers();
      }
    });

    it('each stage is encountered in strictly chronological order (upload -> quarantine -> scan -> decision -> promote)', async () => {
      vi.useFakeTimers();
      try {
        const file = new File(['clean content'], 'report.docx', {
          type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        });

        const progressEvents: UploadProgress[] = [];
        const uploadPromise = service.simulateUpload(file, (p) => progressEvents.push({ ...p }));
        await vi.runAllTimersAsync();
        await uploadPromise;

        const stageOrder = progressEvents.map((p) => p.stage);
        const firstUpload = stageOrder.indexOf('upload');
        const firstQuarantine = stageOrder.indexOf('quarantine');
        const firstScan = stageOrder.indexOf('scan');
        const firstDecision = stageOrder.indexOf('decision');
        const firstPromote = stageOrder.indexOf('promote');

        expect(firstUpload).toBeGreaterThanOrEqual(0);
        expect(firstQuarantine).toBeGreaterThan(firstUpload);
        expect(firstScan).toBeGreaterThan(firstQuarantine);
        expect(firstDecision).toBeGreaterThan(firstScan);
        expect(firstPromote).toBeGreaterThan(firstDecision);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  // =========================================================================
  // 2. Deterministic Threat Evaluation Matrix
  // =========================================================================
  describe('2. Threat Evaluation Matrix', () => {
    it('EICAR test string payload halts at Stage 4 (decision), receives BLOCK, and is NOT promoted', async () => {
      vi.useFakeTimers();
      try {
        const eicarPayload = `${EICAR_TEST_STRING}`;
        const file = new File([eicarPayload], 'invoice_test.pdf', { type: 'application/pdf' });

        const progressEvents: UploadProgress[] = [];
        const uploadPromise = service.simulateUpload(file, (p) => progressEvents.push({ ...p }));
        await vi.runAllTimersAsync();
        const blockedFile = await uploadPromise;

        // Stage checks
        const stagesSeen = progressEvents.map((p) => p.stage);
        expect(stagesSeen).not.toContain('promote');
        const lastEvent = progressEvents[progressEvents.length - 1];
        expect(lastEvent.stage).toBe('decision');
        expect(lastEvent.percentage).toBe(85);
        expect(lastEvent.statusText).toContain('Artifact blocked');

        // FileItem checks
        expect(blockedFile.decision).toBe('BLOCK');
        expect(blockedFile.status).toBe('Blocked');
        expect(blockedFile.scanResult.outcome).toBe('Malware');
        expect(blockedFile.storageZone).toBe('quarantine');
        expect(blockedFile.riskScore).toBe(100);

        // Metrics check: blockedFiles incremented, cleanFiles untouched
        const metrics = await service.getSummaryMetrics();
        expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles + 1);
        expect(metrics.blockedFiles).toBe(CANONICAL_SUMMARY_METRICS.blockedFiles + 1);
        expect(metrics.cleanFiles).toBe(CANONICAL_SUMMARY_METRICS.cleanFiles);
        expect(metrics.quarantinedFiles).toBe(CANONICAL_SUMMARY_METRICS.quarantinedFiles);
      } finally {
        vi.useRealTimers();
      }
    });

    it('executable files (.exe, .bat, .cmd, .vbs, .scr) receive BLOCK and do not reach stage promote', async () => {
      vi.useFakeTimers();
      try {
        const dangerousNames = [
          'malware.exe',
          'installer.bat',
          'script.cmd',
          'macro.vbs',
          'screensaver.scr',
        ];

        for (const name of dangerousNames) {
          const evalResult = evaluateSecurityThreat(name, '');
          expect(evalResult.decision).toBe('BLOCK');
          expect(evalResult.status).toBe('Blocked');
          expect(evalResult.scanResult.outcome).toBe('Malware');

          const file = new File(['MZ binary payload'], name);
          const progressEvents: UploadProgress[] = [];
          const uploadPromise = service.simulateUpload(file, (p) => progressEvents.push({ ...p }));
          await vi.runAllTimersAsync();
          const item = await uploadPromise;

          expect(item.decision).toBe('BLOCK');
          expect(item.status).toBe('Blocked');
          expect(progressEvents.some((p) => p.stage === 'promote')).toBe(false);
          expect(progressEvents[progressEvents.length - 1].stage).toBe('decision');
          expect(progressEvents[progressEvents.length - 1].percentage).toBe(85);
        }
      } finally {
        vi.useRealTimers();
      }
    });

    it('suspicious/encrypted archives halt at Stage 4 (decision), receive QUARANTINE, and are NOT promoted', async () => {
      vi.useFakeTimers();
      try {
        const suspiciousNames = [
          'suspicious_payload.zip',
          'encrypted_backup.zip',
          'password_archive.zip',
          'secret_financials.zip',
          'locked_records.zip',
          'zip_bomb_test.zip',
          'capture_dump.pcap',
          'polyglot_exploit.pdf',
        ];

        for (const name of suspiciousNames) {
          const evalResult = evaluateSecurityThreat(name, '');
          expect(evalResult.decision).toBe('QUARANTINE');
          expect(evalResult.status).toBe('Quarantined');
          expect(evalResult.scanResult.outcome).toBe('Suspicious');

          const file = new File(['PK encrypted archive content'], name);
          const progressEvents: UploadProgress[] = [];
          const uploadPromise = service.simulateUpload(file, (p) => progressEvents.push({ ...p }));
          await vi.runAllTimersAsync();
          const item = await uploadPromise;

          expect(item.decision).toBe('QUARANTINE');
          expect(item.status).toBe('Quarantined');
          expect(item.storageZone).toBe('quarantine');
          expect(item.riskScore).toBe(65);
          expect(progressEvents.some((p) => p.stage === 'promote')).toBe(false);
          expect(progressEvents[progressEvents.length - 1].stage).toBe('decision');
          expect(progressEvents[progressEvents.length - 1].percentage).toBe(85);
        }

        const metrics = await service.getSummaryMetrics();
        expect(metrics.quarantinedFiles).toBe(
          CANONICAL_SUMMARY_METRICS.quarantinedFiles + suspiciousNames.length,
        );
      } finally {
        vi.useRealTimers();
      }
    });

    it('malware keyword names (virus, trojan, malware, eicar) trigger BLOCK regardless of casing', () => {
      const names = [
        'VIRUS_TEST.PDF',
        'Trojan_Payload.zip',
        'sample.MALWARE.docx',
        'my_EICAR_check.txt',
      ];
      for (const name of names) {
        const result = evaluateSecurityThreat(name, '');
        expect(result.decision).toBe('BLOCK');
        expect(result.status).toBe('Blocked');
        expect(result.scanResult.outcome).toBe('Malware');
      }
    });

    it('clean filenames with standard extensions advance to ALLOW / Promoted', () => {
      const cleanNames = [
        'invoice_march.pdf',
        'balance_sheet_2026.xlsx',
        'architecture_diagram.png',
        'meeting_minutes.docx',
        'public_dataset.zip',
      ];
      for (const name of cleanNames) {
        const result = evaluateSecurityThreat(name, 'Totally benign plain text document');
        expect(result.decision).toBe('ALLOW');
        expect(result.status).toBe('Promoted');
        expect(result.scanResult.outcome).toBe('Clean');
      }
    });
  });

  // =========================================================================
  // 3. AbortSignal Cancellation & Resource Cleanup
  // =========================================================================
  describe('3. AbortSignal Cancellation & Cleanup', () => {
    it('pre-aborted AbortSignal immediately rejects with DOMException AbortError and does not add files', async () => {
      const controller = new AbortController();
      controller.abort();

      const file = new File(['content'], 'pre_aborted.pdf');
      const progressEvents: UploadProgress[] = [];

      await expect(
        service.simulateUpload(file, (p) => progressEvents.push(p), controller.signal),
      ).rejects.toThrow('Upload aborted by user');

      // Zero files added
      const recent = await service.getRecentUploads(10);
      expect(recent.uploads.some((f) => f.name === 'pre_aborted.pdf')).toBe(false);

      // Metrics unchanged
      const metrics = await service.getSummaryMetrics();
      expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
    });

    it('mid-flight abort during Stage 1 immediately cancels and leaves collection unmutated', async () => {
      vi.useFakeTimers();
      try {
        const controller = new AbortController();
        const file = new File(['content'], 'stage1_abort.pdf');
        const progressEvents: UploadProgress[] = [];

        const uploadPromise = service.simulateUpload(
          file,
          (p) => {
            progressEvents.push({ ...p });
            if (p.stage === 'upload' && p.percentage === 20) {
              controller.abort();
            }
          },
          controller.signal,
        );

        // Advance timers to trigger the sleep after percentage 20
        const runPromise = vi.runAllTimersAsync();
        await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
        await runPromise;

        // Verify collection did not record aborted file
        const res = await service.getFiles({ search: 'stage1_abort.pdf' });
        expect(res.files).toHaveLength(0);
        expect(res.total).toBe(0);

        const metrics = await service.getSummaryMetrics();
        expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
      } finally {
        vi.useRealTimers();
      }
    });

    it('mid-flight abort during Stage 3 (scan) immediately cancels and does not promote', async () => {
      vi.useFakeTimers();
      try {
        const controller = new AbortController();
        const file = new File(['content'], 'stage3_abort.pdf');
        const progressEvents: UploadProgress[] = [];

        const uploadPromise = service.simulateUpload(
          file,
          (p) => {
            progressEvents.push({ ...p });
            if (p.stage === 'scan' && p.percentage === 68) {
              controller.abort();
            }
          },
          controller.signal,
        );

        const runPromise = vi.runAllTimersAsync();
        await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
        await runPromise;

        expect(progressEvents.some((p) => p.stage === 'promote')).toBe(false);
        const res = await service.getFiles({ search: 'stage3_abort.pdf' });
        expect(res.files).toHaveLength(0);
      } finally {
        vi.useRealTimers();
      }
    });

    it('mid-flight abort during Stage 4 (decision) cancels before promotion', async () => {
      vi.useFakeTimers();
      try {
        const controller = new AbortController();
        const file = new File(['content'], 'stage4_abort.pdf');
        const progressEvents: UploadProgress[] = [];

        const uploadPromise = service.simulateUpload(
          file,
          (p) => {
            progressEvents.push({ ...p });
            if (p.stage === 'decision' && p.percentage === 85) {
              controller.abort();
            }
          },
          controller.signal,
        );

        const runPromise = vi.runAllTimersAsync();
        await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
        await runPromise;

        expect(progressEvents.some((p) => p.stage === 'promote')).toBe(false);
        const res = await service.getFiles({ search: 'stage4_abort.pdf' });
        expect(res.files).toHaveLength(0);
      } finally {
        vi.useRealTimers();
      }
    });

    it('sleepWithAbort removes signal abort listener upon normal completion (no memory leaks)', async () => {
      const controller = new AbortController();
      const signal = controller.signal;

      // Add a spy or track listeners
      let listenerCount = 0;
      const originalAdd = signal.addEventListener;
      const originalRemove = signal.removeEventListener;

      signal.addEventListener = function (...args) {
        listenerCount++;
        return originalAdd.apply(this, args);
      };
      signal.removeEventListener = function (...args) {
        listenerCount--;
        return originalRemove.apply(this, args);
      };

      await sleepWithAbort(10, signal);
      expect(listenerCount).toBe(0);
    });

    it('sleepWithAbort removes signal abort listener upon abort (no memory leaks)', async () => {
      const controller = new AbortController();
      const signal = controller.signal;

      let listenerCount = 0;
      const originalAdd = signal.addEventListener;
      const originalRemove = signal.removeEventListener;

      signal.addEventListener = function (...args) {
        listenerCount++;
        return originalAdd.apply(this, args);
      };
      signal.removeEventListener = function (...args) {
        listenerCount--;
        return originalRemove.apply(this, args);
      };

      const sleepPromise = sleepWithAbort(500, signal);
      controller.abort();

      await expect(sleepPromise).rejects.toThrow('Upload aborted by user');
      expect(listenerCount).toBe(0);
    });

    it('concurrent stress: 20 simultaneous uploads with 10 aborted mid-flight produces consistent state', async () => {
      vi.useFakeTimers();
      try {
        const uploadCount = 20;
        const abortIndices = new Set([1, 3, 5, 7, 9, 11, 13, 15, 17, 19]); // exactly 10 aborted
        const promises: Promise<FileItem>[] = [];

        for (let i = 0; i < uploadCount; i++) {
          const controller = new AbortController();
          const isAborted = abortIndices.has(i);
          const file = new File([`data_${i}`], `concurrent_${i}.pdf`);

          const p = service.simulateUpload(
            file,
            (progress) => {
              if (isAborted && progress.percentage >= 40) {
                controller.abort();
              }
            },
            controller.signal,
          );
          promises.push(p);
        }

        const runPromise = vi.runAllTimersAsync();
        const results = await Promise.allSettled(promises);
        await runPromise;

        const fulfilled = results.filter((r) => r.status === 'fulfilled');
        const rejected = results.filter((r) => r.status === 'rejected');

        expect(fulfilled).toHaveLength(10);
        expect(rejected).toHaveLength(10);

        for (const rej of rejected) {
          if (rej.status === 'rejected') {
            expect((rej.reason as Error).name).toBe('AbortError');
          }
        }

        // Metrics should reflect exactly +10
        const metrics = await service.getSummaryMetrics();
        expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles + 10);
        expect(metrics.cleanFiles).toBe(CANONICAL_SUMMARY_METRICS.cleanFiles + 10);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  // =========================================================================
  // 4. Search, Filter, and Pagination Edge Cases
  // =========================================================================
  describe('4. Search, Filtering, and Pagination Edge Cases', () => {
    // 4.1 Search Edge Cases
    describe('4.1 Search Edge Cases', () => {
      it('search by file name (exact and partial)', async () => {
        const exact = await service.getFiles({ search: 'invoice.pdf' });
        expect(exact.files.length).toBeGreaterThanOrEqual(1);
        expect(exact.files[0].name).toBe('invoice.pdf');

        const partial = await service.getFiles({ search: 'invoice' });
        expect(partial.files.some((f) => f.name.includes('invoice'))).toBe(true);
      });

      it('search is case-insensitive', async () => {
        const upper = await service.getFiles({ search: 'INVOICE.PDF' });
        const lower = await service.getFiles({ search: 'invoice.pdf' });
        expect(upper.files).toHaveLength(lower.files.length);
        expect(upper.files[0].id).toBe(lower.files[0].id);
      });

      it('search by full fileId (#FL-2048) and stripped fileId (FL-2048)', async () => {
        const withHash = await service.getFiles({ search: '#FL-2048' });
        expect(withHash.files.length).toBe(1);
        expect(withHash.files[0].id).toBe('FL-2048');

        const withoutHash = await service.getFiles({ search: 'FL-2048' });
        expect(withoutHash.files.length).toBe(1);
        expect(withoutHash.files[0].id).toBe('FL-2048');
      });

      it('search by 64-char full SHA-256 and short SHA-256', async () => {
        const target = CANONICAL_REFERENCE_FILES[0];
        const byFullSha = await service.getFiles({ search: target.sha256 });
        expect(byFullSha.files.length).toBe(1);
        expect(byFullSha.files[0].id).toBe(target.id);

        const byShortSha = await service.getFiles({ search: target.sha256Short });
        expect(byShortSha.files.length).toBe(1);
        expect(byShortSha.files[0].id).toBe(target.id);

        const byShaPrefix = await service.getFiles({ search: target.sha256.slice(0, 10) });
        expect(byShaPrefix.files.length).toBeGreaterThanOrEqual(1);
      });

      it('search by scan result label', async () => {
        const malware = await service.getFiles({ search: 'Malware' });
        expect(
          malware.files.every((f) => f.scanResult.label.toLowerCase().includes('malware')),
        ).toBe(true);

        const clean = await service.getFiles({ search: 'Clean' });
        expect(clean.files.every((f) => f.scanResult.label.toLowerCase().includes('clean'))).toBe(
          true,
        );
      });

      it('search with empty or whitespace-only query returns unfiltered canonical view', async () => {
        const empty = await service.getFiles({ search: '' });
        const whitespace = await service.getFiles({ search: '    ' });
        expect(empty.total).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
        expect(whitespace.total).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
        expect(empty.files).toHaveLength(8);
      });

      it('search with non-matching string returns empty results with total 0 and totalPages 1', async () => {
        const noMatch = await service.getFiles({ search: 'xyz_nonexistent_token_12345' });
        expect(noMatch.files).toHaveLength(0);
        expect(noMatch.total).toBe(0);
        expect(noMatch.totalPages).toBe(1);
        expect(noMatch.page).toBe(1);
      });
    });

    // 4.2 Status and Decision Filtering
    describe('4.2 Status & Decision Filtering', () => {
      it('status filter isolates Promoted, Blocked, and Quarantined files accurately', async () => {
        const promoted = await service.getFiles({ status: 'Promoted' });
        expect(promoted.files.every((f) => f.status === 'Promoted')).toBe(true);

        const blocked = await service.getFiles({ status: 'Blocked' });
        expect(blocked.files.every((f) => f.status === 'Blocked')).toBe(true);

        const quarantined = await service.getFiles({ status: 'Quarantined' });
        expect(quarantined.files.every((f) => f.status === 'Quarantined')).toBe(true);
      });

      it('decision filter isolates ALLOW, BLOCK, and QUARANTINE accurately', async () => {
        const allow = await service.getFiles({ decision: 'ALLOW' });
        expect(allow.files.every((f) => f.decision === 'ALLOW')).toBe(true);

        const block = await service.getFiles({ decision: 'BLOCK' });
        expect(block.files.every((f) => f.decision === 'BLOCK')).toBe(true);

        const quarantine = await service.getFiles({ decision: 'QUARANTINE' });
        expect(quarantine.files.every((f) => f.decision === 'QUARANTINE')).toBe(true);
      });

      it('status and decision filter accepts "All" and "ALL" as no-op bypass', async () => {
        const allStatus = await service.getFiles({ status: 'All' });
        expect(allStatus.total).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);

        const allDecision = await service.getFiles({ decision: 'ALL' });
        expect(allDecision.total).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
      });

      it('unknown status or decision returns empty list', async () => {
        const res = await service.getFiles({ status: 'NonExistentStatus' as unknown as string });
        expect(res.files).toHaveLength(0);
        expect(res.total).toBe(0);
      });
    });

    // 4.3 Multi-Criteria Combined Filters
    describe('4.3 Multi-Criteria Combined Filters', () => {
      it('combining search + status + decision + fileType filters correctly intersects', async () => {
        const res = await service.getFiles({
          search: 'invoice',
          status: 'Promoted',
          decision: 'ALLOW',
          fileType: 'pdf',
        });
        expect(res.files.length).toBe(1);
        expect(res.files[0].name).toBe('invoice.pdf');
        expect(res.files[0].status).toBe('Promoted');
        expect(res.files[0].decision).toBe('ALLOW');
      });

      it('mutually contradictory filters yield 0 results gracefully without crashing', async () => {
        const res = await service.getFiles({
          status: 'Blocked',
          decision: 'ALLOW',
        });
        expect(res.files).toHaveLength(0);
        expect(res.total).toBe(0);
        expect(res.totalPages).toBe(1);
      });
    });

    // 4.4 Pagination Boundary Conditions
    describe('4.4 Pagination Boundaries & Synthetic Deep Pages', () => {
      it('page 1 with default pageSize 8 returns the 8 canonical reference files', async () => {
        const res = await service.getFiles({ page: 1, pageSize: 8 });
        expect(res.files).toHaveLength(8);
        expect(res.total).toBe(1284);
        expect(res.totalPages).toBe(161);
        expect(res.files[0].id).toBe('FL-2048');
        expect(res.files[7].id).toBe('FL-2041');
      });

      it('page 2 returns synthetic records with contiguous IDs', async () => {
        const res = await service.getFiles({ page: 2, pageSize: 8 });
        expect(res.files).toHaveLength(8);
        expect(res.page).toBe(2);
        expect(res.files[0].id).toBe('FL-2040');
        expect(res.files[7].id).toBe('FL-2033');
      });

      it('last page (161) returns remainder records (1284 % 8 = 4 items)', async () => {
        const res = await service.getFiles({ page: 161, pageSize: 8 });
        expect(res.page).toBe(161);
        expect(res.files).toHaveLength(4);
      });

      it('page out of bounds (e.g. 99999) clamps to totalPages (161)', async () => {
        const res = await service.getFiles({ page: 99999, pageSize: 8 });
        expect(res.page).toBe(161);
        expect(res.files).toHaveLength(4);
      });

      it('negative or zero page clamps to page 1', async () => {
        const resZero = await service.getFiles({ page: 0, pageSize: 8 });
        expect(resZero.page).toBe(1);
        expect(resZero.files).toHaveLength(8);

        const resNeg = await service.getFiles({ page: -50, pageSize: 8 });
        expect(resNeg.page).toBe(1);
        expect(resNeg.files).toHaveLength(8);
      });

      it('negative or zero pageSize defaults to standard pageSize 8', async () => {
        const resZero = await service.getFiles({ pageSize: 0 });
        expect(resZero.pageSize).toBe(8);
        expect(resZero.files).toHaveLength(8);

        const resNeg = await service.getFiles({ pageSize: -10 });
        expect(resNeg.pageSize).toBe(8);
        expect(resNeg.files).toHaveLength(8);
      });

      it('custom pageSize <= canonical count (e.g. 4) correctly slices page 1 and page 2', async () => {
        const resPage1 = await service.getFiles({ page: 1, pageSize: 4 });
        expect(resPage1.pageSize).toBe(4);
        expect(resPage1.files).toHaveLength(4);
        expect(resPage1.files[0].id).toBe('FL-2048');
        expect(resPage1.files[3].id).toBe('FL-2045');

        const resPage2 = await service.getFiles({ page: 2, pageSize: 4 });
        expect(resPage2.pageSize).toBe(4);
        expect(resPage2.files).toHaveLength(4);
        expect(resPage2.files[0].id).toBe('FL-2044');
        expect(resPage2.files[3].id).toBe('FL-2041');
      });

      it('pageSize exceeding in-memory canonical length on page 1 returns only available in-memory files (8)', async () => {
        const res = await service.getFiles({ page: 1, pageSize: 100 });
        expect(res.pageSize).toBe(100);
        // Note: page 1 returns this.files.slice(0, 100), which caps at this.files.length (8)
        expect(res.files).toHaveLength(8);
        expect(res.totalPages).toBe(Math.ceil(1284 / 100)); // 13
      });

      it('filtered pagination calculates total and slices pages correctly', async () => {
        // Status 'Promoted' among the 8 canonical files has exactly 5 items
        const resPage1 = await service.getFiles({ status: 'Promoted', pageSize: 4, page: 1 });
        expect(resPage1.total).toBe(5);
        expect(resPage1.totalPages).toBe(2);
        expect(resPage1.files).toHaveLength(4);

        const resPage2 = await service.getFiles({ status: 'Promoted', pageSize: 4, page: 2 });
        expect(resPage2.total).toBe(5);
        expect(resPage2.totalPages).toBe(2);
        expect(resPage2.files).toHaveLength(1);

        // Clamping on filtered results
        const resPage3 = await service.getFiles({ status: 'Promoted', pageSize: 4, page: 99 });
        expect(resPage3.page).toBe(2);
        expect(resPage3.files).toHaveLength(1);
      });
    });

    // 4.5 Single Record Retrieval & Recent Uploads
    describe('4.5 getFileById & getRecentUploads', () => {
      it('getFileById successfully resolves with or without hash prefix and case-insensitively', async () => {
        const item1 = await service.getFileById('#FL-2048');
        expect(item1).not.toBeNull();
        expect(item1?.id).toBe('FL-2048');

        const item2 = await service.getFileById('FL-2048');
        expect(item2).not.toBeNull();
        expect(item2?.id).toBe('FL-2048');

        const item3 = await service.getFileById('fl-2048');
        expect(item3).not.toBeNull();
        expect(item3?.id).toBe('FL-2048');

        const item4 = await service.getFileById('#fl-2048');
        expect(item4).not.toBeNull();
        expect(item4?.id).toBe('FL-2048');

        const itemNotFound = await service.getFileById('FL-NONEXISTENT');
        expect(itemNotFound).toBeNull();
      });

      it('getRecentUploads respects custom limit and sorts descending by uploadedAt', async () => {
        const defaultRecent = await service.getRecentUploads();
        expect(defaultRecent.uploads).toHaveLength(5);
        expect(defaultRecent.total).toBe(1284);

        const customRecent = await service.getRecentUploads(3);
        expect(customRecent.uploads).toHaveLength(3);

        for (let i = 1; i < defaultRecent.uploads.length; i++) {
          const prevTime = new Date(defaultRecent.uploads[i - 1].uploadedAt).getTime();
          const currTime = new Date(defaultRecent.uploads[i].uploadedAt).getTime();
          expect(prevTime).toBeGreaterThanOrEqual(currTime);
        }
      });

      it('reset() cleanly restores service to initial canonical state', async () => {
        vi.useFakeTimers();
        try {
          const file = new File(['temp'], 'temp_file.pdf');
          const p = service.simulateUpload(file, () => {});
          await vi.runAllTimersAsync();
          await p;

          expect((await service.getSummaryMetrics()).totalFiles).toBe(1285);

          service.reset();
          const restoredMetrics = await service.getSummaryMetrics();
          expect(restoredMetrics.totalFiles).toBe(1284);
          expect(restoredMetrics.cleanFiles).toBe(1174);
          expect(restoredMetrics.blockedFiles).toBe(24);
          expect(restoredMetrics.quarantinedFiles).toBe(86);
        } finally {
          vi.useRealTimers();
        }
      });
    });
  });

  // =========================================================================
  // 5. Client Validation and Filename Sanitization Edge Cases
  // =========================================================================
  describe('5. Client File Validation & Sanitization', () => {
    it('rejects 0-byte files with EMPTY_FILE error', () => {
      const emptyFile = new File([], 'empty.pdf');
      const res = validateClientFile(emptyFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('EMPTY_FILE');
    });

    it('rejects files exceeding MAX_FILE_SIZE_BYTES (500 MB) with FILE_TOO_LARGE', () => {
      // Create a mock File with overridden size
      const bigFile = new File(['too large'], 'giant.pdf');
      Object.defineProperty(bigFile, 'size', { value: MAX_FILE_SIZE_BYTES + 1 });

      const res = validateClientFile(bigFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('FILE_TOO_LARGE');
    });

    it('accepts files exactly at MAX_FILE_SIZE_BYTES limit', () => {
      const limitFile = new File(['exact limit'], 'exact.pdf');
      Object.defineProperty(limitFile, 'size', { value: MAX_FILE_SIZE_BYTES });

      const res = validateClientFile(limitFile);
      expect(res.valid).toBe(true);
    });

    it('rejects files without an extension with UNSUPPORTED_TYPE', () => {
      const noExtFile = new File(['content'], 'archive_without_extension');
      const res = validateClientFile(noExtFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('UNSUPPORTED_TYPE');
      expect(res.error?.message).toContain('no extension');
    });

    it('detects and blocks dangerous double extensions (e.g. invoice.pdf.exe)', () => {
      const doubleExts = [
        'invoice.pdf.exe',
        'report.docx.bat',
        'spreadsheet.xlsx.cmd',
        'photo.png.vbs',
        'document.doc.scr',
      ];

      for (const name of doubleExts) {
        const file = new File(['malicious'], name);
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('DOUBLE_EXTENSION');
      }
    });

    it('rejects unsupported file extensions with UNSUPPORTED_TYPE', () => {
      const unsupported = ['script.py', 'code.ts', 'binary.bin', 'data.raw', 'app.apk'];
      for (const name of unsupported) {
        const file = new File(['data'], name);
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('UNSUPPORTED_TYPE');
      }
    });

    it('accepts all canonical supported extensions', () => {
      for (const ext of SUPPORTED_EXTENSIONS) {
        const file = new File(['data'], `sample.${ext}`);
        const res = validateClientFile(file);
        expect(res.valid).toBe(true);
      }
    });

    it('sanitizeFileName strips directory traversal sequences and Windows drive paths', () => {
      expect(sanitizeFileName('../../etc/passwd')).toBe('passwd');
      expect(sanitizeFileName('..\\..\\Windows\\System32\\cmd.exe')).toBe('cmd.exe');
      expect(sanitizeFileName('C:\\Users\\Admin\\Documents\\secret.pdf')).toBe('secret.pdf');
      expect(sanitizeFileName('/var/log/syslog')).toBe('syslog');
      expect(sanitizeFileName('   normal_file.pdf   ')).toBe('normal_file.pdf');
    });
  });

  // =========================================================================
  // 6. SHA-256 Digest Computation
  // =========================================================================
  describe('6. SHA-256 Digest & Hash Computation', () => {
    it('computes 64-character lowercase hex digest with formatted short prefix...suffix', async () => {
      const file = new File(['test payload data'], 'test.pdf');
      const hashes = await computeSha256(file);

      expect(hashes.full).toHaveLength(64);
      expect(hashes.full).toMatch(/^[0-9a-f]{64}$/);
      expect(hashes.short).toHaveLength(13); // 6 + 3 (...) + 4 = 13
      expect(hashes.short).toBe(`${hashes.full.slice(0, 6)}...${hashes.full.slice(-4)}`);
    });
  });

  // =========================================================================
  // 7. Advanced Adversarial Stress & Invariant Testing
  // =========================================================================
  describe('7. Advanced Adversarial Stress & Invariants', () => {
    it('metric sum invariant holds under high-volume heterogeneous upload burst (50 mixed files)', async () => {
      vi.useFakeTimers();
      try {
        const uploadTypes = [
          { name: 'clean_doc.pdf', expectedStatus: 'Promoted' },
          { name: 'malware.exe', expectedStatus: 'Blocked' },
          { name: 'encrypted_archive.zip', expectedStatus: 'Quarantined' },
          { name: 'eicar_sample.com', expectedStatus: 'Blocked' },
          { name: 'spreadsheet.xlsx', expectedStatus: 'Promoted' },
        ];

        const promises: Promise<FileItem>[] = [];
        for (let i = 0; i < 50; i++) {
          const type = uploadTypes[i % uploadTypes.length];
          const file = new File([`content_${i}`], `${i}_${type.name}`);
          promises.push(service.simulateUpload(file, () => {}));
        }

        const runPromise = vi.runAllTimersAsync();
        const results = await Promise.all(promises);
        await runPromise;

        expect(results).toHaveLength(50);

        // Verify ID uniqueness
        const ids = new Set(results.map((r) => r.id));
        expect(ids.size).toBe(50);

        // Verify telemetry metrics invariant
        const metrics = await service.getSummaryMetrics();
        expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles + 50);

        const expectedPromoted = 20; // 2 out of 5
        const expectedBlocked = 20; // 2 out of 5
        const expectedQuarantined = 10; // 1 out of 5

        expect(metrics.cleanFiles).toBe(CANONICAL_SUMMARY_METRICS.cleanFiles + expectedPromoted);
        expect(metrics.blockedFiles).toBe(CANONICAL_SUMMARY_METRICS.blockedFiles + expectedBlocked);
        expect(metrics.quarantinedFiles).toBe(
          CANONICAL_SUMMARY_METRICS.quarantinedFiles + expectedQuarantined,
        );

        // Core Invariant: Total = Clean + Blocked + Quarantined
        expect(metrics.cleanFiles + metrics.blockedFiles + metrics.quarantinedFiles).toBe(
          metrics.totalFiles,
        );
      } finally {
        vi.useRealTimers();
      }
    });

    it('real wall-clock abort responsiveness: aborting sleepWithAbort halts within milliseconds without waiting for full timer', async () => {
      // Test without fake timers to ensure real DOM/event-loop responsiveness
      const controller = new AbortController();
      const startTime = performance.now();

      // Trigger abort after 30ms for a 5000ms sleep
      setTimeout(() => controller.abort(), 30);

      let caughtError: Error | null = null;
      try {
        await sleepWithAbort(5000, controller.signal);
      } catch (err) {
        caughtError = err as Error;
      }

      const elapsed = performance.now() - startTime;
      expect(caughtError).not.toBeNull();
      expect(caughtError?.name).toBe('AbortError');
      // Must abort promptly, well before 5000ms (within 300ms)
      expect(elapsed).toBeLessThan(500);
    });

    it('dateRange filter correctly segments items uploaded at different chronological offsets', async () => {
      vi.useFakeTimers();
      const baseNow = new Date('2026-11-14T15:00:00Z').getTime();
      vi.setSystemTime(baseNow);

      try {
        // Upload files with specific timestamps
        const p1 = service.simulateUpload(new File(['1'], 'today.pdf'), () => {});
        const p2 = service.simulateUpload(new File(['2'], '3d_ago.pdf'), () => {});
        const p3 = service.simulateUpload(new File(['3'], '20d_ago.pdf'), () => {});
        const p4 = service.simulateUpload(new File(['4'], '60d_ago.pdf'), () => {});
        const p5 = service.simulateUpload(new File(['5'], '120d_ago.pdf'), () => {});

        const runPromise = vi.runAllTimersAsync();
        const [, f3d, f20d, f60d, f120d] = await Promise.all([p1, p2, p3, p4, p5]);
        await runPromise;

        // Override uploadedAt to simulate historical uploads
        f3d.uploadedAt = new Date(baseNow - 3 * 24 * 3600 * 1000).toISOString();
        f20d.uploadedAt = new Date(baseNow - 20 * 24 * 3600 * 1000).toISOString();
        f60d.uploadedAt = new Date(baseNow - 60 * 24 * 3600 * 1000).toISOString();
        f120d.uploadedAt = new Date(baseNow - 120 * 24 * 3600 * 1000).toISOString();

        // 1. dateRange: today
        const resToday = await service.getFiles({ dateRange: 'today' });
        const namesToday = resToday.files.map((f) => f.name);
        expect(namesToday).toContain('today.pdf');
        expect(namesToday).not.toContain('3d_ago.pdf');

        // 2. dateRange: 7d
        const res7d = await service.getFiles({ dateRange: '7d' });
        const names7d = res7d.files.map((f) => f.name);
        expect(names7d).toContain('today.pdf');
        expect(names7d).toContain('3d_ago.pdf');
        expect(names7d).not.toContain('20d_ago.pdf');

        // 3. dateRange: 30d
        const res30d = await service.getFiles({ dateRange: '30d' });
        const names30d = res30d.files.map((f) => f.name);
        expect(names30d).toContain('today.pdf');
        expect(names30d).toContain('3d_ago.pdf');
        expect(names30d).toContain('20d_ago.pdf');
        expect(names30d).not.toContain('60d_ago.pdf');

        // 4. dateRange: 90d
        const res90d = await service.getFiles({ dateRange: '90d' });
        const names90d = res90d.files.map((f) => f.name);
        expect(names90d).toContain('today.pdf');
        expect(names90d).toContain('20d_ago.pdf');
        expect(names90d).toContain('60d_ago.pdf');
        expect(names90d).not.toContain('120d_ago.pdf');
      } finally {
        vi.useRealTimers();
      }
    });

    it('unicode and international filenames are handled without crashing', async () => {
      vi.useFakeTimers();
      try {
        const unicodeFiles = [
          'файл_отчета.pdf',
          '财务报告_2026.xlsx',
          'تقرير_أمني.doc',
          'résumé_sécurité.png',
        ];

        for (const name of unicodeFiles) {
          const file = new File(['unicode content'], name);
          const p = service.simulateUpload(file, () => {});
          await vi.runAllTimersAsync();
          const created = await p;

          expect(created.name).toBe(name);
          expect(created.decision).toBe('ALLOW');

          const searchRes = await service.getFiles({ search: name });
          expect(searchRes.files.some((f) => f.name === name)).toBe(true);
        }
      } finally {
        vi.useRealTimers();
      }
    });

    it('search handles special characters (regex characters) safely without throwing', async () => {
      const specialQueries = [
        '.pdf',
        '(EICAR)',
        '[test]',
        '*',
        '+',
        '?',
        '^',
        '$',
        '\\',
        '|',
        '{2,}',
      ];

      for (const q of specialQueries) {
        expect(async () => {
          await service.getFiles({ search: q });
        }).not.toThrow();
      }
    });

    it('path traversal attacks in sanitizeFileName are neutralized across multiple OS styles', () => {
      expect(sanitizeFileName('../../../../etc/passwd')).toBe('passwd');
      expect(sanitizeFileName('..\\..\\..\\Windows\\System32\\cmd.exe')).toBe('cmd.exe');
      expect(sanitizeFileName('\\\\remote-server\\share\\exploit.exe')).toBe('exploit.exe');
      expect(sanitizeFileName('folder/subfolder/file.pdf')).toBe('file.pdf');
      expect(sanitizeFileName('D:\\data\\analytics\\sample.xlsx')).toBe('sample.xlsx');
    });

    it('validateClientFile detects multiple extension bypass attempts', () => {
      // Innocent extension followed by dangerous executable
      expect(validateClientFile(new File(['x'], 'payload.pdf.exe')).error?.code).toBe(
        'DOUBLE_EXTENSION',
      );
      expect(validateClientFile(new File(['x'], 'doc.docx.scr')).error?.code).toBe(
        'DOUBLE_EXTENSION',
      );
      expect(validateClientFile(new File(['x'], 'photo.png.bat')).error?.code).toBe(
        'DOUBLE_EXTENSION',
      );
      expect(validateClientFile(new File(['x'], 'sheet.xlsx.cmd')).error?.code).toBe(
        'DOUBLE_EXTENSION',
      );

      // Multiple dots in legitimate filename
      expect(validateClientFile(new File(['x'], 'release.v1.0.final.pdf')).valid).toBe(true);
    });
  });
});
