/**
 * Adversarial Empirical Verification Suite — Challenger 1 (Milestone 2)
 *
 * Screen 1: Upload Center Implementation Stress Harness
 *
 * Exhaustively stress-tests:
 * 1. File validation edge cases (0-byte, 501MB, unsupported extensions, double extensions, dotfiles, long names)
 * 2. Upload cancellation semantics (AbortController lifecycle, UI idle transitions, no unhandled rejections)
 * 3. Recent Uploads search filtering edge cases (empty, whitespace, case, nonexistent, special characters, regex injection)
 * 4. Timeframe filtering & deep pagination bounds (pageSize=5, terminal page 257 with 4 items, boundary clamping)
 * 5. Component SSR & visual contract parity (Dropzone, Pipeline, CurrentUploadCard, RecentUploadsTable, UploadPage)
 */

import { describe, it, expect, vi } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Domain fixtures and service
import { CANONICAL_RECENT_UPLOADS, MAX_FILE_SIZE_BYTES } from '@/lib/data/fixtures';
import { UnifiedFilesService, validateClientFile, sleepWithAbort } from '@/lib/api/files-service';
import type { UploadProgress } from '@/lib/types/files';

// Screen 1 Components under test
import { UploadDropzone } from '@/components/upload/upload-dropzone';
import { UploadPipeline } from '@/components/upload/upload-pipeline';
import { CurrentUploadCard } from '@/components/upload/current-upload-card';
import { RecentUploadsTable } from '@/components/upload/recent-uploads-table';
import UploadPage from '@/app/(dashboard)/upload/page';

// Helper to create synthetic File objects in Node/Vitest environment
function createMockFile(name: string, size: number, type = 'application/octet-stream'): File {
  const blob = new Blob([new Uint8Array(Math.min(size, 1024))], { type });
  const file = new File([blob], name, { type });
  Object.defineProperty(file, 'size', { value: size, writable: false });
  return file;
}

describe('Milestone 2 — Challenger 1: Upload Center Adversarial Stress Suite', () => {
  /* ========================================================================= */
  /* 1. FILE VALIDATION & SECURITY REJECTION EDGE CASES                        */
  /* ========================================================================= */
  describe('1. File Validation Engine & Rejection Integrity', () => {
    it('1.1 should cleanly reject 0-byte (empty) files with specific error message', () => {
      const emptyFile = createMockFile('empty.pdf', 0, 'application/pdf');
      const result = validateClientFile(emptyFile);

      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('EMPTY_FILE');
      expect(result.error?.message).toContain('Empty file cannot be processed');
      expect(result.error?.message).toContain('greater than 0 bytes');
    });

    it('1.2 should cleanly reject files exceeding 500 MB (501 MB file)', () => {
      const oversizedBytes = 501 * 1024 * 1024; // 525,336,576 bytes
      const oversizedFile = createMockFile('large_payload.zip', oversizedBytes, 'application/zip');
      const result = validateClientFile(oversizedFile);

      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('FILE_TOO_LARGE');
      expect(result.error?.message).toContain('maximum allowed size of 500 MB');
      expect(result.error?.message).toContain('501 MB');
    });

    it('1.3 should strictly enforce exact boundary limits: 500 MB allowed, 500 MB + 1 byte rejected', () => {
      const exactLimit = MAX_FILE_SIZE_BYTES; // 524,288,000 bytes
      const exactFile = createMockFile('boundary.pdf', exactLimit, 'application/pdf');
      const validBoundary = validateClientFile(exactFile);
      expect(validBoundary.valid).toBe(true);
      expect(validBoundary.error).toBeUndefined();

      const exceedLimit = MAX_FILE_SIZE_BYTES + 1; // 524,288,001 bytes
      const exceedFile = createMockFile('boundary_exceed.pdf', exceedLimit, 'application/pdf');
      const invalidBoundary = validateClientFile(exceedFile);
      expect(invalidBoundary.valid).toBe(false);
      expect(invalidBoundary.error?.code).toBe('FILE_TOO_LARGE');
    });

    it('1.4 should cleanly reject unsupported file extensions (.xyz, .sh, .bat)', () => {
      const testCases = [
        { name: 'malicious.xyz', ext: '.xyz' },
        { name: 'install.sh', ext: '.sh' },
        { name: 'run_payload.bat', ext: '.bat' },
        { name: 'image.bin', ext: '.bin' },
        { name: 'disk.iso', ext: '.iso' },
        { name: 'app.dmg', ext: '.dmg' },
      ];

      for (const tc of testCases) {
        const file = createMockFile(tc.name, 1024);
        const result = validateClientFile(file);
        expect(result.valid).toBe(false);
        expect(result.error?.code).toBe('UNSUPPORTED_TYPE');
        expect(result.error?.message).toContain(`Unsupported file type: ${tc.ext}`);
      }
    });

    it('1.5 should detect and reject dangerous double extensions (e.g. invoice.pdf.exe)', () => {
      const doubleExtensionAttacks = [
        'invoice.pdf.exe',
        'payroll.xlsx.cmd',
        'statement.docx.bat',
        'photo.png.scr',
        'notes.txt.vbs',
        'document.doc.ps1',
      ];

      for (const name of doubleExtensionAttacks) {
        const file = createMockFile(name, 2048);
        const result = validateClientFile(file);
        expect(result.valid).toBe(false);
        expect(result.error?.code).toBe('DOUBLE_EXTENSION');
        expect(result.error?.message).toContain('Suspicious double extension detected');
        expect(result.error?.message).toContain('Upload blocked for security');
      }
    });

    it('1.6 should be case-insensitive when detecting double extensions (e.g. INVOICE.PDF.EXE)', () => {
      const upperFile = createMockFile('INVOICE.PDF.EXE', 2048);
      const resultUpper = validateClientFile(upperFile);
      expect(resultUpper.valid).toBe(false);
      expect(resultUpper.error?.code).toBe('DOUBLE_EXTENSION');

      const mixedFile = createMockFile('contract.PdF.eXe', 2048);
      const resultMixed = validateClientFile(mixedFile);
      expect(resultMixed.valid).toBe(false);
      expect(resultMixed.error?.code).toBe('DOUBLE_EXTENSION');
    });

    it('1.7 should reject extensionless files, dotfiles, and anomalous filenames', () => {
      const extensionless = createMockFile('no_extension', 1024);
      expect(validateClientFile(extensionless).valid).toBe(false);

      const dotBashrc = createMockFile('.bashrc', 1024);
      expect(validateClientFile(dotBashrc).valid).toBe(false);

      const dotEnv = createMockFile('.env', 1024);
      expect(validateClientFile(dotEnv).valid).toBe(false);
    });

    it('1.8 should accept all valid canonical file extensions in upper and lower case', () => {
      const validExtensions = ['pdf', 'com', 'zip', 'doc', 'docx', 'png', 'xlsx', 'exe'];
      for (const ext of validExtensions) {
        const lowerFile = createMockFile(`document.${ext}`, 4096);
        expect(validateClientFile(lowerFile).valid).toBe(true);

        const upperFile = createMockFile(`DOCUMENT.${ext.toUpperCase()}`, 4096);
        expect(validateClientFile(upperFile).valid).toBe(true);
      }
    });

    it('1.9 Dropzone Component: renders alert box with error message and dismiss trigger when error is present', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          error: 'Suspicious double extension detected: .pdf.exe. Upload blocked for security.',
        }),
      );

      expect(html).toContain('role="alert"');
      expect(html).toContain('aria-live="assertive"');
      expect(html).toContain('Suspicious double extension detected: .pdf.exe');
      expect(html).toContain('aria-label="Dismiss error"');
    });

    it('1.10 Dropzone Component: does not render alert box when error is null or undefined', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          error: null,
        }),
      );

      expect(html).not.toContain('role="alert"');
      expect(html).toContain('Drag &amp; drop files here');
      expect(html).toContain('Browse Files');
      expect(html).toContain('Max size: 500 MB');
    });
  });

  /* ========================================================================= */
  /* 2. UPLOAD CANCELLATION & ABORTCONTROLLER RESILIENCE                       */
  /* ========================================================================= */
  describe('2. Upload Cancellation & AbortController Simulation', () => {
    it('2.1 sleepWithAbort: aborts immediately when signal aborts', async () => {
      const controller = new AbortController();
      const sleepPromise = sleepWithAbort(5000, controller.signal);

      // Trigger abort after 10ms
      setTimeout(() => controller.abort(), 10);

      await expect(sleepPromise).rejects.toThrow('Upload aborted by user');
    });

    it('2.2 sleepWithAbort: immediately rejects if signal is already aborted', async () => {
      const controller = new AbortController();
      controller.abort();

      await expect(sleepWithAbort(1000, controller.signal)).rejects.toThrow(
        'Upload aborted by user',
      );
    });

    it('2.3 simulateUpload: in-flight cancellation terminates without unhandled rejections', async () => {
      const service = new UnifiedFilesService();
      const initialMetrics = await service.getSummaryMetrics();
      const controller = new AbortController();
      const mockFile = createMockFile('large_upload.pdf', 10 * 1024 * 1024, 'application/pdf');

      const progressSteps: UploadProgress[] = [];
      const uploadPromise = service.simulateUpload(
        mockFile,
        (progress) => {
          progressSteps.push(progress);
          // Abort during Quarantine stage (step 2)
          if (progress.stage === 'quarantine') {
            controller.abort();
          }
        },
        controller.signal,
      );

      await expect(uploadPromise).rejects.toThrow();

      // Verify execution did NOT continue through to Promote stage
      expect(progressSteps.some((p) => p.stage === 'promote')).toBe(false);
      expect(progressSteps.some((p) => p.percentage === 100)).toBe(false);

      // Verify cancelled file was NOT committed to storage / table
      const postMetrics = await service.getSummaryMetrics();
      expect(postMetrics.totalFiles).toBe(initialMetrics.totalFiles);
      expect(postMetrics.cleanFiles).toBe(initialMetrics.cleanFiles);
    });

    it('2.4 CurrentUploadCard: renders active streaming metadata with Cancel button and progress percentage', () => {
      const onCancelMock = vi.fn();
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'project_report.pdf',
          formattedSize: '12.4 MB',
          statusText: '12.4 MB • Uploading...',
          progressPercent: 68,
          onCancel: onCancelMock,
          isCancelling: false,
          isIdle: false,
        }),
      );

      expect(html).toContain('project_report.pdf');
      expect(html).toContain('12.4 MB');
      expect(html).toContain('68%');
      expect(html).toContain('Cancel');
      expect(html).toContain('aria-label="Cancel upload"');
      expect(html).toContain('style="width:68%"');
    });

    it('2.5 CurrentUploadCard: renders idle placeholder when file is cancelled or empty', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: undefined,
          isIdle: true,
        }),
      );

      expect(html).toContain('No active upload');
      expect(html).toContain('Select or drop a file to start scanning');
      expect(html).not.toContain('Cancel');
    });

    it('2.6 CurrentUploadCard: reflects disabled "Cancelling..." state while cancellation is pending', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'contract.docx',
          formattedSize: '3.1 MB',
          statusText: 'Cancelling...',
          progressPercent: 30,
          onCancel: () => {},
          isCancelling: true,
          isIdle: false,
        }),
      );

      expect(html).toContain('Cancelling...');
      expect(html).toContain('disabled=""');
    });

    it('2.7 UploadPipeline: renders 5 distinct nodes with completed checkmarks and active lime ring', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, {
          currentStage: 'scan',
          progressPercent: 68,
        }),
      );

      // Verify all 5 stage labels are present
      expect(html).toContain('Upload');
      expect(html).toContain('Quarantine');
      expect(html).toContain('Scan');
      expect(html).toContain('Decision');
      expect(html).toContain('Promote');

      // Completed checkmark container (Upload & Quarantine)
      expect(html).toContain('bg-[#d2f84b]');

      // Active indicator (Scan) with ring and border
      expect(html).toContain('border-[#d2f84b]');
    });

    it('2.8 UploadPipeline: renders all nodes as pending when upload is cancelled (currentStage=null)', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, {
          currentStage: null,
        }),
      );

      expect(html).toContain('Upload');
      expect(html).toContain('Promote');
      // No active ring or neon lime filled nodes
      expect(html).not.toContain('shadow-[0_0_12px_rgba(210,248,75,0.25)]');
    });
  });

  /* ========================================================================= */
  /* 3. RECENT UPLOADS SEARCH FILTERING EDGE CASES                             */
  /* ========================================================================= */
  describe('3. Recent Uploads Search Filtering Edge Cases', () => {
    let service: UnifiedFilesService;

    beforeEach(() => {
      service = new UnifiedFilesService();
    });

    it('3.1 empty search string should return unfiltered recent uploads', async () => {
      const res = await service.getFiles({ search: '' });
      expect(res.total).toBe(1284);
      expect(res.files.length).toBeGreaterThanOrEqual(5);
    });

    it('3.2 whitespace-only search string should be treated as unfiltered', async () => {
      const res = await service.getFiles({ search: '   \t  \n  ' });
      expect(res.total).toBe(1284);
      expect(res.files.length).toBeGreaterThanOrEqual(5);
    });

    it('3.3 case-insensitivity on file name search (invoice.pdf vs INVOICE.PDF)', async () => {
      const lowerRes = await service.getFiles({ search: 'invoice.pdf' });
      const upperRes = await service.getFiles({ search: 'INVOICE.PDF' });
      const mixedRes = await service.getFiles({ search: 'InVoIcE.PdF' });

      expect(lowerRes.total).toBe(upperRes.total);
      expect(lowerRes.total).toBe(mixedRes.total);
      expect(lowerRes.files[0]?.name).toBe('invoice.pdf');
    });

    it('3.4 search by file ID with or without leading hashtag (#FL-2048 vs FL-2048)', async () => {
      const withHash = await service.getFiles({ search: '#FL-2048' });
      const withoutHash = await service.getFiles({ search: 'FL-2048' });
      const lowerHash = await service.getFiles({ search: 'fl-2048' });

      expect(withHash.total).toBe(1);
      expect(withoutHash.total).toBe(1);
      expect(lowerHash.total).toBe(1);
      expect(withHash.files[0]?.id).toBe('FL-2048');
    });

    it('3.5 nonexistent query returns 0 results gracefully without exceptions', async () => {
      const res = await service.getFiles({ search: 'nonexistent_random_token_999999' });
      expect(res.total).toBe(0);
      expect(res.files).toHaveLength(0);
      expect(res.totalPages).toBe(1);
    });

    it('3.6 adversarial search strings containing regex metacharacters do not crash with SyntaxError', async () => {
      const regexStrings = [
        '.*',
        '([a-z]+)',
        'invoice|contract',
        '[0-9]{4}',
        '\\d+\\w+',
        '^start',
        'end$',
        '???',
        '***',
        '+++',
        '\\\\',
      ];

      for (const pattern of regexStrings) {
        // String.prototype.includes should be used, never unescaped RegExp
        expect(async () => {
          await service.getFiles({ search: pattern });
        }).not.toThrow();
      }
    });

    it('3.7 adversarial search strings containing HTML/XSS injection vectors', async () => {
      const xssStrings = [
        '<script>alert(1)</script>',
        '<img src=x onerror=alert(1)>',
        '"><svg onload=alert(1)>',
      ];

      for (const vector of xssStrings) {
        const res = await service.getFiles({ search: vector });
        expect(res.total).toBe(0);
        expect(res.files).toHaveLength(0);
      }
    });

    it('3.8 RecentUploadsTable: displays "No matching files found." on empty filtered results', () => {
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: [],
          totalCount: 0,
          currentPage: 1,
          pageSize: 5,
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );

      expect(html).toContain('No matching files found.');
      expect(html).toContain('Total: 0');
    });
  });

  /* ========================================================================= */
  /* 4. TIMEFRAME FILTERING & DEEP PAGINATION BOUNDS                           */
  /* ========================================================================= */
  describe('4. Timeframe Filtering & Pagination Bounds', () => {
    let service: UnifiedFilesService;

    beforeEach(() => {
      service = new UnifiedFilesService();
    });

    it('4.1 Upload Center page size must be strictly 5 items per page', async () => {
      const res = await service.getFiles({ page: 1, pageSize: 5 });
      expect(res.pageSize).toBe(5);
      expect(res.files).toHaveLength(5);
      expect(res.total).toBe(1284);
      expect(res.totalPages).toBe(257); // Math.ceil(1284 / 5) = 257
    });

    it('4.2 terminal page 257 must return exactly 4 remainder items (1284 % 5 = 4)', async () => {
      const res = await service.getFiles({ page: 257, pageSize: 5 });
      expect(res.page).toBe(257);
      expect(res.files).toHaveLength(4);
    });

    it('4.3 out-of-bounds page clamping: negative pages clamp to page 1, overflow clamps to page 257', async () => {
      const negRes = await service.getFiles({ page: -10, pageSize: 5 });
      expect(negRes.page).toBe(1);
      expect(negRes.files).toHaveLength(5);

      const zeroRes = await service.getFiles({ page: 0, pageSize: 5 });
      expect(zeroRes.page).toBe(1);

      const overflowRes = await service.getFiles({ page: 9999, pageSize: 5 });
      expect(overflowRes.page).toBe(257);
      expect(overflowRes.files).toHaveLength(4);
    });

    it('4.4 timeframe filtering handles Today, Week, Month, and All Time', async () => {
      const timeframes = ['Today', 'Week', 'Month', 'All Time'];
      for (const tf of timeframes) {
        const res = await service.getFiles({ dateRange: tf, pageSize: 5 });
        expect(res.files).toBeDefined();
        expect(Array.isArray(res.files)).toBe(true);
      }
    });

    it('4.5 RecentUploadsTable: renders 8 canonical columns and pagination summary', () => {
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: CANONICAL_RECENT_UPLOADS,
          totalCount: 1284,
          currentPage: 1,
          pageSize: 5,
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );

      // Verify all 8 column headers
      expect(html).toContain('Time');
      expect(html).toContain('File ID');
      expect(html).toContain('File Name');
      expect(html).toContain('Size');
      expect(html).toContain('Scan Result');
      expect(html).toContain('Decision');
      expect(html).toContain('Status');
      expect(html).toContain('Action');

      // Verify all 5 canonical files are rendered
      expect(html).toContain('invoice.pdf');
      expect(html).toContain('eicar.com');
      expect(html).toContain('report.zip');
      expect(html).toContain('contract.docx');
      expect(html).toContain('design.png');

      // Verify pagination text
      expect(html).toContain('Showing');
      expect(html).toContain('1–5 of 1,284');
    });
  });

  /* ========================================================================= */
  /* 5. UPLOAD CENTER PAGE SSR & TOP-LEVEL INTEGRATION                         */
  /* ========================================================================= */
  describe('5. Upload Center Page SSR & Composition', () => {
    it('5.1 UploadPage: renders two-tone header "Upload Center" with neon-lime accent', () => {
      const html = renderToStaticMarkup(React.createElement(UploadPage));

      expect(html).toContain('Upload');
      expect(html).toContain('Center');
      expect(html).toContain('text-[#d2f84b]');
      expect(html).toContain('Upload, scan and secure your files.');
    });

    it('5.2 UploadPage: renders 2-column upper grid with dropzone and pipeline/card cards', () => {
      const html = renderToStaticMarkup(React.createElement(UploadPage));

      expect(html).toContain('grid-cols-1 lg:grid-cols-2');
      expect(html).toContain('File upload dropzone');
      expect(html).toContain('Upload Pipeline');
      expect(html).toContain('Current Upload');
    });

    it('5.3 UploadPage: mounts with canonical demonstration snapshot from Reference Image 1', () => {
      const html = renderToStaticMarkup(React.createElement(UploadPage));

      // Current upload demonstration snapshot
      expect(html).toContain('project_report.pdf');
      expect(html).toContain('12.4 MB');
      expect(html).toContain('68%');

      // Recent uploads table
      expect(html).toContain('Recent Uploads');
      expect(html).toContain('Total: 1,284');
      expect(html).toContain('invoice.pdf');
    });
  });
});
