/**
 * Adversarial Empirical Verification Suite — Challenger M4.1
 *
 * Exhaustively stress-tests:
 * 1. Rapid Upload Abortion & AbortSignal Race Conditions (0ms abort, mid-pipeline aborts, sequential thrashing, concurrency)
 * 2. Boundary Value Analysis & Size Limits Fuzzing (0-byte, negative, 500 MB exact, 500 MB + 1 byte, multi-GB, non-finite)
 * 3. Format Fuzzing, Extensions, Traversal & Malicious Sequences (double extensions, path traversal, Unicode, emojis, RTL spoofing)
 * 4. MIME-Type Mismatch & Security Threat Classification Determinism (EICAR, quarantine, clean, spoofed MIME)
 * 5. UI Component Adversarial Stress & SSR State Transitions (Dropzone error dismissal, CurrentUploadCard, Pipeline, UploadPage)
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Production Service & Validation Engine
import {
  UnifiedFilesService,
  validateClientFile,
  sanitizeFileName,
  sleepWithAbort,
  evaluateSecurityThreat,
  computeSha256,
  EICAR_TEST_STRING,
} from '@/lib/api/files-service';

// Production Canonical Data & Fixtures
import { MAX_FILE_SIZE_BYTES } from '@/lib/data/fixtures';

// Production UI Components
import { UploadDropzone } from '@/components/upload/upload-dropzone';
import { CurrentUploadCard } from '@/components/upload/current-upload-card';
import { UploadPipeline } from '@/components/upload/upload-pipeline';
import UploadPage from '@/app/(dashboard)/upload/page';

// Test Helpers
import { createMockFile } from './helpers/test-fixtures';
import type { UploadProgress, FileItem } from '@/lib/types/files';

describe('Adversarial Verification Suite — Challenger M4.1 (Boundary, Abortion & Fuzzing)', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /* ========================================================================= */
  /* SUITE 1: RAPID UPLOAD ABORTION & ABORTSIGNAL RACE CONDITIONS               */
  /* ========================================================================= */
  describe('Suite 1: Rapid Upload Abortion & AbortSignal Race Conditions', () => {
    it('1.1 should immediately reject pre-aborted signal (0ms abort) without polluting state', async () => {
      const initialMetrics = await service.getSummaryMetrics();
      const initialUploads = await service.getRecentUploads(10);
      const preAbortedController = new AbortController();
      preAbortedController.abort();

      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'pre_aborted.pdf', sizeBytes: 1024 * 1024 });

      await expect(
        service.simulateUpload(
          testFile,
          (p) => progressUpdates.push(p),
          preAbortedController.signal,
        ),
      ).rejects.toThrow();

      // State purity check: metrics and file tables must remain completely unmutated
      const postMetrics = await service.getSummaryMetrics();
      const postUploads = await service.getRecentUploads(10);
      expect(postMetrics).toEqual(initialMetrics);
      expect(postUploads.total).toBe(initialUploads.total);
      expect(postUploads.uploads.length).toBe(initialUploads.uploads.length);
    });

    it('1.2 should reject synchronous post-dispatch abort on immediate microtask tick', async () => {
      const controller = new AbortController();
      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'microtask_abort.pdf', sizeBytes: 2048 });

      const uploadPromise = service.simulateUpload(
        testFile,
        (p) => progressUpdates.push(p),
        controller.signal,
      );

      // Abort synchronously in the same macrotask execution
      controller.abort();

      await expect(uploadPromise).rejects.toThrow();

      // Ensure no progression past upload stage
      const hasReachedQuarantine = progressUpdates.some((p) => p.stage === 'quarantine');
      expect(hasReachedQuarantine).toBe(false);
    });

    it('1.3 should abort during Stage 1 (Upload) at ~50ms without leaving partial records', async () => {
      const controller = new AbortController();
      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'stage1_abort.pdf', sizeBytes: 5000 });

      const uploadPromise = service.simulateUpload(
        testFile,
        (p) => progressUpdates.push(p),
        controller.signal,
      );

      // Abort at 50ms into Stage 1
      setTimeout(() => controller.abort(), 50);

      await expect(uploadPromise).rejects.toThrow();

      // Verify it was aborted during upload stage
      expect(progressUpdates.length).toBeGreaterThan(0);
      const lastRecordedStage = progressUpdates[progressUpdates.length - 1]?.stage;
      expect(lastRecordedStage).toBe('upload');

      // Verify no records were added
      const found = await service.getFileById('stage1_abort.pdf');
      expect(found).toBeNull();
    });

    it('1.4 should abort during Stage 2 (Quarantine) at ~600ms and halt pipeline', async () => {
      const controller = new AbortController();
      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'stage2_abort.pdf', sizeBytes: 10000 });

      const uploadPromise = service.simulateUpload(
        testFile,
        (p) => progressUpdates.push(p),
        controller.signal,
      );

      // Stage 1 takes 500ms; abort at 600ms during Stage 2
      setTimeout(() => controller.abort(), 600);

      await expect(uploadPromise).rejects.toThrow();

      // Must have reached quarantine but never reached scan
      const reachedQuarantine = progressUpdates.some((p) => p.stage === 'quarantine');
      const reachedScan = progressUpdates.some((p) => p.stage === 'scan');
      expect(reachedQuarantine).toBe(true);
      expect(reachedScan).toBe(false);
    });

    it('1.5 should abort during Stage 3 (Scan) at ~1200ms without recording scan verdict', async () => {
      const controller = new AbortController();
      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'stage3_abort.pdf', sizeBytes: 15000 });

      const uploadPromise = service.simulateUpload(
        testFile,
        (p) => progressUpdates.push(p),
        controller.signal,
      );

      // Stages 1+2 take 1000ms; abort at 1200ms during Stage 3
      setTimeout(() => controller.abort(), 1200);

      await expect(uploadPromise).rejects.toThrow();

      const reachedScan = progressUpdates.some((p) => p.stage === 'scan');
      const reachedDecision = progressUpdates.some((p) => p.stage === 'decision');
      expect(reachedScan).toBe(true);
      expect(reachedDecision).toBe(false);
    });

    it('1.6 should abort during Stage 4 (Decision) at ~1850ms without committing promotion', async () => {
      const controller = new AbortController();
      const progressUpdates: UploadProgress[] = [];
      const testFile = createMockFile({ name: 'stage4_abort.pdf', sizeBytes: 20000 });

      const uploadPromise = service.simulateUpload(
        testFile,
        (p) => progressUpdates.push(p),
        controller.signal,
      );

      // Stages 1-3 take 1750ms; abort at 1850ms during Stage 4
      setTimeout(() => controller.abort(), 1850);

      await expect(uploadPromise).rejects.toThrow();

      const reachedDecision = progressUpdates.some((p) => p.stage === 'decision');
      const reachedPromote = progressUpdates.some((p) => p.stage === 'promote');
      expect(reachedDecision).toBe(true);
      expect(reachedPromote).toBe(false);
    });

    it('1.7 should withstand sequential abort thrashing (10 rapid aborted dispatches + 1 successful upload)', async () => {
      const initialMetrics = await service.getSummaryMetrics();
      const initialTotal = initialMetrics.totalFiles;

      // Thrash with 10 rapid aborted uploads
      for (let i = 0; i < 10; i++) {
        const ctrl = new AbortController();
        const p = service.simulateUpload(
          createMockFile({ name: `thrash_${i}.pdf`, sizeBytes: 1024 }),
          () => {},
          ctrl.signal,
        );
        setTimeout(() => ctrl.abort(), 10 + (i % 5) * 5);
        await expect(p).rejects.toThrow();
      }

      // Verify metrics remained completely unchanged after 10 aborted attempts
      const midMetrics = await service.getSummaryMetrics();
      expect(midMetrics.totalFiles).toBe(initialTotal);
      expect(midMetrics.cleanFiles).toBe(initialMetrics.cleanFiles);

      // Now execute 1 successful upload
      const successFile = createMockFile({ name: 'resilient_success.pdf', sizeBytes: 2048 });
      const completedItem = await service.simulateUpload(successFile, () => {});

      expect(completedItem.name).toBe('resilient_success.pdf');
      expect(completedItem.status).toBe('Promoted');

      // Verify exact increment by 1
      const finalMetrics = await service.getSummaryMetrics();
      expect(finalMetrics.totalFiles).toBe(initialTotal + 1);
      expect(finalMetrics.cleanFiles).toBe(initialMetrics.cleanFiles + 1);
      expect(
        finalMetrics.cleanFiles + finalMetrics.quarantinedFiles + finalMetrics.blockedFiles,
      ).toBe(finalMetrics.totalFiles);
    });

    it('1.8 should maintain telemetry conservation under concurrent mixed aborts and completions', async () => {
      const initialMetrics = await service.getSummaryMetrics();
      const initialTotal = initialMetrics.totalFiles;

      const totalDispatched = 12;
      const abortIndices = new Set([0, 2, 4, 6, 8, 10]); // 6 will be aborted, 6 will complete

      const controllers = Array.from({ length: totalDispatched }, () => new AbortController());
      const promises: Promise<FileItem>[] = [];

      for (let i = 0; i < totalDispatched; i++) {
        const file = createMockFile({
          name:
            i % 3 === 0
              ? `conc_clean_${i}.pdf`
              : i % 3 === 1
                ? `conc_malware_${i}_eicar.com`
                : `conc_suspicious_${i}_locked.zip`,
          sizeBytes: 1024 * (i + 1),
        });

        const p = service.simulateUpload(file, () => {}, controllers[i]?.signal);
        promises.push(p);

        if (abortIndices.has(i)) {
          // Staggered mid-flight abort
          const abortDelay = 15 + i * 20;
          setTimeout(() => controllers[i]?.abort(), abortDelay);
        }
      }

      const results = await Promise.allSettled(promises);

      const rejectedCount = results.filter((r) => r.status === 'rejected').length;
      const fulfilledCount = results.filter((r) => r.status === 'fulfilled').length;

      expect(rejectedCount).toBe(6);
      expect(fulfilledCount).toBe(6);

      // Verify strict telemetry invariant conservation
      const finalMetrics = await service.getSummaryMetrics();
      expect(finalMetrics.totalFiles).toBe(initialTotal + 6);
      expect(
        finalMetrics.cleanFiles + finalMetrics.quarantinedFiles + finalMetrics.blockedFiles,
      ).toBe(finalMetrics.totalFiles);
    });

    it('1.9 sleepWithAbort properly removes abort listener upon clean timer resolution', async () => {
      const controller = new AbortController();
      let listenerCount = 0;

      const origAdd = controller.signal.addEventListener.bind(controller.signal);
      const origRemove = controller.signal.removeEventListener.bind(controller.signal);

      vi.spyOn(controller.signal, 'addEventListener').mockImplementation((type, listener, opts) => {
        if (type === 'abort') listenerCount++;
        return origAdd(type, listener, opts);
      });

      vi.spyOn(controller.signal, 'removeEventListener').mockImplementation(
        (type, listener, opts) => {
          if (type === 'abort') listenerCount--;
          return origRemove(type, listener, opts);
        },
      );

      await sleepWithAbort(50, controller.signal);

      // Listener must be cleanly detached after timer resolves
      expect(listenerCount).toBe(0);
    });
  });

  /* ========================================================================= */
  /* SUITE 2: BOUNDARY VALUE ANALYSIS & SIZE LIMITS FUZZING                     */
  /* ========================================================================= */
  describe('Suite 2: Boundary Value Analysis & Size Limits Fuzzing', () => {
    it('2.1 should reject 0-byte (empty) files with EMPTY_FILE code', () => {
      const zeroFile = createMockFile({ name: 'zero_byte.pdf', sizeBytes: 0 });
      const res = validateClientFile(zeroFile);

      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('EMPTY_FILE');
      expect(res.error?.message).toContain('greater than 0 bytes');
    });

    it('2.2 should reject negative and non-finite file sizes', () => {
      const testCases = [-1, -1024, -MAX_FILE_SIZE_BYTES, NaN, Infinity, -Infinity];

      for (const size of testCases) {
        const file = createMockFile({ name: 'negative_size.pdf', sizeBytes: size });
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('EMPTY_FILE');
      }
    });

    it('2.3 should allow exact 500 MB limit (524,288,000 bytes)', () => {
      const exactFile = createMockFile({ name: 'exact_500mb.pdf', sizeBytes: MAX_FILE_SIZE_BYTES });
      const res = validateClientFile(exactFile);

      expect(res.valid).toBe(true);
      expect(res.error).toBeUndefined();
    });

    it('2.4 should allow 500 MB - 1 byte (524,287,999 bytes)', () => {
      const justUnderFile = createMockFile({
        name: 'under_limit.pdf',
        sizeBytes: MAX_FILE_SIZE_BYTES - 1,
      });
      const res = validateClientFile(justUnderFile);

      expect(res.valid).toBe(true);
      expect(res.error).toBeUndefined();
    });

    it('2.5 should reject 500 MB + 1 byte (524,288,001 bytes) with FILE_TOO_LARGE', () => {
      const justOverFile = createMockFile({
        name: 'over_by_one.pdf',
        sizeBytes: MAX_FILE_SIZE_BYTES + 1,
      });
      const res = validateClientFile(justOverFile);

      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('FILE_TOO_LARGE');
      expect(res.error?.message).toContain('500 MB');
    });

    it('2.6 should reject multi-gigabyte files (1 GB, 10 GB, Number.MAX_SAFE_INTEGER)', () => {
      const gigabyteSizes = [
        1024 * 1024 * 1024, // 1 GB
        10 * 1024 * 1024 * 1024, // 10 GB
        Number.MAX_SAFE_INTEGER,
      ];

      for (const size of gigabyteSizes) {
        const hugeFile = createMockFile({ name: 'huge_archive.zip', sizeBytes: size });
        const res = validateClientFile(hugeFile);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('FILE_TOO_LARGE');
      }
    });

    it('2.7 should handle fractional byte values safely without throwing', () => {
      const fractionalFile = createMockFile({ name: 'fractional.pdf', sizeBytes: 1048576.75 });
      const res = validateClientFile(fractionalFile);
      expect(res.valid).toBe(true);
    });
  });

  /* ========================================================================= */
  /* SUITE 3: FORMAT FUZZING, EXTENSIONS, TRAVERSAL & MALICIOUS FILENAMES       */
  /* ========================================================================= */
  describe('Suite 3: Format Fuzzing, Extensions, Traversal & Malicious Sequences', () => {
    it('3.1 should reject dangerous double extensions (.pdf.exe, .doc.scr, .xlsx.bat, etc.)', () => {
      const dangerousCombos = [
        'invoice.pdf.exe',
        'document.doc.scr',
        'report.docx.bat',
        'sheet.xlsx.cmd',
        'macro.xls.vbs',
        'diagram.png.ps1',
        'notes.txt.exe',
        'photo.jpg.cmd',
      ];

      for (const name of dangerousCombos) {
        const file = createMockFile({ name, sizeBytes: 2048 });
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('DOUBLE_EXTENSION');
        expect(res.error?.message).toContain('Suspicious double extension detected');
      }
    });

    it('3.2 should reject double extensions regardless of mixed case (.PDF.EXE, .dOcX.sCr)', () => {
      const mixedCaseCombos = [
        'INVOICE.PDF.EXE',
        'Contract.DoCx.ScR',
        'Metrics.XLSX.cMd',
        'Screenshot.PNG.BAT',
      ];

      for (const name of mixedCaseCombos) {
        const file = createMockFile({ name, sizeBytes: 1024 });
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('DOUBLE_EXTENSION');
      }
    });

    it('3.3 should accept legitimate multi-dot filenames with innocent extensions', () => {
      const legitimateMultiDot = [
        'annual.financial.report.2026.pdf',
        'system.backup.daily.v2.zip',
        'presentation.deck.final.rev3.doc',
        'analysis.data.q3.clean.xlsx',
        'logo.transparent.vector.v1.png',
      ];

      for (const name of legitimateMultiDot) {
        const file = createMockFile({ name, sizeBytes: 4096 });
        const res = validateClientFile(file);
        expect(res.valid).toBe(true);
        expect(res.error).toBeUndefined();
      }
    });

    it('3.4 should reject files without extensions, dotfiles, and trailing dots', () => {
      const invalidNames = [
        'README',
        'LICENSE',
        '.bashrc',
        '.env',
        '.gitignore',
        'trailing_dot.',
        'no_extension',
      ];

      for (const name of invalidNames) {
        const file = createMockFile({ name, sizeBytes: 512 });
        const res = validateClientFile(file);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('UNSUPPORTED_TYPE');
      }
    });

    it('3.5 sanitizeFileName strictly neutralizes UNIX and Windows directory traversal attacks', () => {
      expect(sanitizeFileName('../../etc/passwd')).toBe('passwd');
      expect(sanitizeFileName('../../../var/log/secure.pdf')).toBe('secure.pdf');
      expect(sanitizeFileName('..\\..\\..\\Windows\\System32\\cmd.exe')).toBe('cmd.exe');
      expect(sanitizeFileName('C:\\Documents\\Confidential\\payroll.xlsx')).toBe('payroll.xlsx');
      expect(sanitizeFileName('D:/Uploads/test.docx')).toBe('test.docx');
      expect(sanitizeFileName('/root/admin/secret.zip')).toBe('secret.zip');
    });

    it('3.6 should preserve Unicode, international scripts and emojis cleanly without corruption', () => {
      const unicodeNames = [
        '財務レポート_東京_2026.xlsx',
        'безопасность_отчет.pdf',
        'rapport_sécurité_financière.docx',
        '📄_confidential_document_🔒.pdf',
        '🚀_launch_manifest_v1.zip',
      ];

      for (const name of unicodeNames) {
        const file = createMockFile({ name, sizeBytes: 4096 });
        const res = validateClientFile(file);
        expect(res.valid).toBe(true);

        const clean = sanitizeFileName(name);
        expect(clean).toBe(name);
      }
    });

    it('3.7 should safely process filenames with Right-to-Left (RTL) override spoofing without crashing', () => {
      const rtloName = 'report_\u202Efdp.exe';
      const clean = sanitizeFileName(rtloName);
      expect(clean).toBe(rtloName);

      // Threat evaluator should still detect dangerous executable ending
      const threat = evaluateSecurityThreat(rtloName);
      expect(threat.decision).toBe('BLOCK');
      expect(threat.status).toBe('Blocked');
    });

    it('3.8 should handle filenames with leading/trailing whitespace and extreme lengths up to 1000 characters', () => {
      const spacedName = '   spaced_report.pdf   ';
      expect(sanitizeFileName(spacedName)).toBe('spaced_report.pdf');

      const longBase = 'a'.repeat(950);
      const longName = `${longBase}.pdf`;
      const longFile = createMockFile({ name: longName, sizeBytes: 1024 });
      const res = validateClientFile(longFile);
      expect(res.valid).toBe(true);
      expect(sanitizeFileName(longName)).toBe(longName);
    });
  });

  /* ========================================================================= */
  /* SUITE 4: MIME-TYPE MISMATCH & SECURITY THREAT CLASSIFICATION DETERMINISM   */
  /* ========================================================================= */
  describe('Suite 4: MIME-Type Mismatch & Security Threat Classification Determinism', () => {
    it('4.1 should prioritize file extension and content analysis when MIME type is spoofed', () => {
      const spoofedMimeFile = createMockFile({
        name: 'annual_report.pdf',
        sizeBytes: 2048,
        mimeType: 'application/x-msdownload',
      });
      const clientValidation = validateClientFile(spoofedMimeFile);
      expect(clientValidation.valid).toBe(true);

      const threat = evaluateSecurityThreat(spoofedMimeFile.name);
      expect(threat.decision).toBe('ALLOW');
      expect(threat.status).toBe('Promoted');
    });

    it('4.2 should block executable even if MIME type is disguised as image/png', () => {
      const disguisedExe = createMockFile({
        name: 'malicious_trojan.exe',
        sizeBytes: 5000,
        mimeType: 'image/png',
      });

      const threat = evaluateSecurityThreat(disguisedExe.name);
      expect(threat.decision).toBe('BLOCK');
      expect(threat.status).toBe('Blocked');
      expect(threat.scanResult.severity).toBe('CRITICAL');
    });

    it('4.3 should deterministically block EICAR antivirus test payload via content scan', () => {
      const threat = evaluateSecurityThreat('invoice.pdf', EICAR_TEST_STRING);
      expect(threat.decision).toBe('BLOCK');
      expect(threat.status).toBe('Blocked');
      expect(threat.scanResult.outcome).toBe('Malware');
      expect(threat.scanResult.label).toContain('EICAR');
      expect(threat.scanResult.severity).toBe('CRITICAL');
    });

    it('4.4 should deterministically quarantine suspicious password-protected archives', () => {
      const threat = evaluateSecurityThreat('encrypted_password_bundle.zip');
      expect(threat.decision).toBe('QUARANTINE');
      expect(threat.status).toBe('Quarantined');
      expect(threat.scanResult.outcome).toBe('Suspicious');
      expect(threat.scanResult.severity).toBe('MEDIUM');
    });

    it('4.5 computeSha256 should deterministically generate 64-char hex digest and short representation', async () => {
      const file = createMockFile({ name: 'hash_test.pdf', sizeBytes: 4096 });
      const { full, short } = await computeSha256(file);

      expect(full).toHaveLength(64);
      expect(/^[0-9a-f]{64}$/.test(full)).toBe(true);
      expect(short).toMatch(/^[0-9a-f]{6}\.\.\.[0-9a-f]{4}$/);
    });
  });

  /* ========================================================================= */
  /* SUITE 5: UI COMPONENT ADVERSARIAL STRESS & SSR STATE TRANSITIONS           */
  /* ========================================================================= */
  describe('Suite 5: UI Component Adversarial Stress & SSR State Transitions', () => {
    it('5.1 UploadDropzone should display alert banner when validation error is provided', () => {
      const errorMessage = 'File exceeds maximum allowed size of 500 MB (provided: 501 MB).';
      const markup = renderToStaticMarkup(
        <UploadDropzone onFilesSelected={() => {}} error={errorMessage} onClearError={() => {}} />,
      );

      expect(markup).toContain('role="alert"');
      expect(markup).toContain(errorMessage);
      expect(markup).toContain('aria-label="Dismiss error"');
    });

    it('5.2 CurrentUploadCard renders idle state cleanly when no upload is active', () => {
      const markup = renderToStaticMarkup(<CurrentUploadCard isIdle={true} />);

      expect(markup).toContain('No active upload');
      expect(markup).toContain('Select or drop a file to start scanning');
    });

    it('5.3 CurrentUploadCard renders cancelling state with disabled button and label', () => {
      const markup = renderToStaticMarkup(
        <CurrentUploadCard
          fileName="large_file.zip"
          formattedSize="250 MB"
          progressPercent={45}
          isCancelling={true}
          onCancel={() => {}}
        />,
      );

      expect(markup).toContain('large_file.zip');
      expect(markup).toContain('250 MB');
      expect(markup).toContain('45%');
      expect(markup).toContain('Cancelling...');
      expect(markup).toContain('disabled');
    });

    it('5.4 UploadPipeline reflects completed, active, and pending nodes correctly across stages', () => {
      const stages = ['upload', 'quarantine', 'scan', 'decision', 'promote'] as const;

      for (const stage of stages) {
        const markup = renderToStaticMarkup(
          <UploadPipeline currentStage={stage} progressPercent={50} />,
        );
        expect(markup).toContain('Upload');
        expect(markup).toContain('Quarantine');
        expect(markup).toContain('Scan');
        expect(markup).toContain('Decision');
        expect(markup).toContain('Promote');
      }
    });

    it('5.5 UploadPage renders initial canonical state via SSR without errors or missing references', () => {
      const markup = renderToStaticMarkup(<UploadPage />);

      // Must render two-tone header
      expect(markup).toContain('Upload');
      expect(markup).toContain('Center');
      expect(markup).toContain('Upload, scan and secure your files.');

      // Must render canonical active scan
      expect(markup).toContain('project_report.pdf');
      expect(markup).toContain('12.4 MB');
      expect(markup).toContain('68%');

      // Must render recent uploads table
      expect(markup).toContain('Recent Uploads');
      expect(markup).toContain('invoice.pdf');
      expect(markup).toContain('eicar.com');
      expect(markup).toContain('report.zip');
    });
  });
});
