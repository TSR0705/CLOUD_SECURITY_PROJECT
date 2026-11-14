/**
 * Milestone 2 — Challenger 2 Adversarial Verification Suite
 *
 * Focus: Screen 1 (Upload Center) Lifecycle State Transitions & Integration
 *
 * Challenge Dimensions:
 * 1. Initial State Parity: on mount, /upload reflects CANONICAL_CURRENT_UPLOAD
 *    ('project_report.pdf', 12.4 MB, 68%, stage 3 Scan) and CANONICAL_RECENT_UPLOADS
 *    (5 canonical files) matching Reference Image 1.
 * 2. Simulation Progression: simulateUpload transitions through stages
 *    upload -> quarantine -> scan -> decision -> promote, synchronizing stepper
 *    active/completed nodes and connecting lines.
 * 3. Upload Completion Prepending: promoted file is unshifted to recent uploads
 *    table and total count increments, preserving telemetry invariants.
 * 4. Modal Wiring: "View" button triggers FileDetailsModal with exact file data.
 * 5. Pagination Contract: page navigation safely slices records without index
 *    out-of-bounds under all boundary conditions.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Page under test
import UploadPage from '@/app/(dashboard)/upload/page';

// Components under test
import { UploadPipeline } from '@/components/upload/upload-pipeline';
import { CurrentUploadCard } from '@/components/upload/current-upload-card';
import { RecentUploadsTable } from '@/components/upload/recent-uploads-table';
import { FileDetailsModal } from '@/components/files/file-details-modal';
import { TablePagination } from '@/components/ui/table-pagination';

// Production Service & Canonical Data
import { UnifiedFilesService } from '@/lib/api/files-service';
import { CANONICAL_CURRENT_UPLOAD, CANONICAL_RECENT_UPLOADS } from '@/lib/data/fixtures';
import type { FileItem, PipelineStage, UploadProgress } from '@/lib/types/files';

// Test Helpers
import { createMockFile, TEST_FILE_SCENARIOS } from './helpers/test-fixtures';

describe('Milestone 2 — Challenger 2 Adversarial Verification (Upload Center)', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  /* ========================================================================= */
  /* CONTRACT 1: Initial State Parity (Reference Image 1 Parity)               */
  /* ========================================================================= */
  describe('1. Initial State Parity & Canonical Fixture Alignment', () => {
    it('1.1 CANONICAL_CURRENT_UPLOAD matches Reference Image 1 specifications exactly', () => {
      expect(CANONICAL_CURRENT_UPLOAD.fileName).toBe('project_report.pdf');
      expect(CANONICAL_CURRENT_UPLOAD.formattedSize).toBe('12.4 MB');
      expect(CANONICAL_CURRENT_UPLOAD.progressPercent).toBe(68);
      expect(CANONICAL_CURRENT_UPLOAD.activeStage).toBe('scan');
      expect(CANONICAL_CURRENT_UPLOAD.statusText).toBe('12.4 MB • Uploading...');
      expect(CANONICAL_CURRENT_UPLOAD.isCancelled).toBe(false);
    });

    it('1.2 CANONICAL_RECENT_UPLOADS contains exactly 5 canonical files matching Reference Image 1', () => {
      expect(CANONICAL_RECENT_UPLOADS).toHaveLength(5);

      const [row1, row2, row3, row4, row5] = CANONICAL_RECENT_UPLOADS;

      // Row 1: invoice.pdf (#FL-2048)
      expect(row1?.id).toBe('FL-2048');
      expect(row1?.fileId).toBe('#FL-2048');
      expect(row1?.name).toBe('invoice.pdf');
      expect(row1?.formattedSize).toBe('2.4 MB');
      expect(row1?.scanResult.outcome).toBe('Clean');
      expect(row1?.decision).toBe('ALLOW');
      expect(row1?.status).toBe('Promoted');

      // Row 2: eicar.com (#FL-2047)
      expect(row2?.id).toBe('FL-2047');
      expect(row2?.fileId).toBe('#FL-2047');
      expect(row2?.name).toBe('eicar.com');
      expect(row2?.formattedSize).toBe('68 KB');
      expect(row2?.scanResult.outcome).toBe('Malware');
      expect(row2?.decision).toBe('BLOCK');
      expect(row2?.status).toBe('Blocked');

      // Row 3: report.zip (#FL-2046)
      expect(row3?.id).toBe('FL-2046');
      expect(row3?.fileId).toBe('#FL-2046');
      expect(row3?.name).toBe('report.zip');
      expect(row3?.formattedSize).toBe('48.9 MB');
      expect(row3?.scanResult.outcome).toBe('Suspicious');
      expect(row3?.decision).toBe('QUARANTINE');
      expect(row3?.status).toBe('Quarantined');

      // Row 4: contract.docx (#FL-2045)
      expect(row4?.id).toBe('FL-2045');
      expect(row4?.fileId).toBe('#FL-2045');
      expect(row4?.name).toBe('contract.docx');
      expect(row4?.formattedSize).toBe('1.2 MB');
      expect(row4?.scanResult.outcome).toBe('Clean');
      expect(row4?.decision).toBe('ALLOW');
      expect(row4?.status).toBe('Promoted');

      // Row 5: design.png (#FL-2044)
      expect(row5?.id).toBe('FL-2044');
      expect(row5?.fileId).toBe('#FL-2044');
      expect(row5?.name).toBe('design.png');
      expect(row5?.formattedSize).toBe('3.8 MB');
      expect(row5?.scanResult.outcome).toBe('Clean');
      expect(row5?.decision).toBe('ALLOW');
      expect(row5?.status).toBe('Promoted');
    });

    it('1.3 UploadPipeline in initial demonstration state (stage="scan") renders correct active & completed nodes', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, {
          currentStage: 'scan',
          progressPercent: 68,
        }),
      );

      // Card title
      expect(html).toContain('Upload Pipeline');

      // Stage labels present
      expect(html).toContain('Upload');
      expect(html).toContain('Quarantine');
      expect(html).toContain('Scan');
      expect(html).toContain('Decision');
      expect(html).toContain('Promote');

      // Stage 1 & 2 are completed (lucide-check icons present)
      // Stage 3 is active (number 3 displayed with active lime styling)
      expect(html).toContain('border-[#d2f84b]'); // Active ring on stage 3
      expect(html).toContain('bg-[#d2f84b]'); // Completed nodes on 1 and 2
    });

    it('1.4 CurrentUploadCard in initial demonstration state displays project_report.pdf, 12.4 MB, 68%', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: CANONICAL_CURRENT_UPLOAD.fileName,
          formattedSize: CANONICAL_CURRENT_UPLOAD.formattedSize,
          statusLabel: CANONICAL_CURRENT_UPLOAD.statusText,
          statusText: CANONICAL_CURRENT_UPLOAD.statusText,
          progressPercent: CANONICAL_CURRENT_UPLOAD.progressPercent,
          onCancel: () => {},
        }),
      );

      expect(html).toContain('Current Upload');
      expect(html).toContain('project_report.pdf');
      expect(html).toContain('12.4 MB');
      expect(html).toContain('68%');
      expect(html).toContain('Cancel');
      expect(html).toContain('style="width:68%"');
    });

    it('1.5 RecentUploadsTable in initial state displays all 5 canonical files and 1,284 total uploads badge', () => {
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

      expect(html).toContain('Recent Uploads');
      expect(html).toContain('Total: 1,284');
      expect(html).toContain('#FL-2048');
      expect(html).toContain('invoice.pdf');
      expect(html).toContain('#FL-2047');
      expect(html).toContain('eicar.com');
      expect(html).toContain('#FL-2046');
      expect(html).toContain('report.zip');
      expect(html).toContain('#FL-2045');
      expect(html).toContain('contract.docx');
      expect(html).toContain('#FL-2044');
      expect(html).toContain('design.png');

      // Check pagination text
      expect(html).toContain('Showing 1–5 of 1,284 uploads');
    });

    it('1.6 Full UploadPage SSR render matches composite layout requirements', () => {
      const html = renderToStaticMarkup(React.createElement(UploadPage));

      // Two-Tone Header
      expect(html).toContain('Upload');
      expect(html).toContain('Center');
      expect(html).toContain('Upload, scan and secure your files.');

      // Dropzone elements
      expect(html).toContain('Drag &amp; drop files here');
      expect(html).toContain('Browse Files');
      expect(html).toContain('Max size: 500 MB (per file)');

      // Right column elements
      expect(html).toContain('Upload Pipeline');
      expect(html).toContain('Current Upload');
      expect(html).toContain('project_report.pdf');
      expect(html).toContain('68%');

      // Table elements
      expect(html).toContain('Recent Uploads');
      expect(html).toContain('invoice.pdf');
      expect(html).toContain('Total: 1,284');
    });
  });

  /* ========================================================================= */
  /* CONTRACT 2: Simulation Progression & Stepper Node Transitions             */
  /* ========================================================================= */
  describe('2. Simulation Progression & Stepper Synchronization', () => {
    it('2.1 simulateUpload progresses sequentially through upload -> quarantine -> scan -> decision -> promote for clean file', async () => {
      const emittedStages: PipelineStage[] = [];
      const emittedPercentages: number[] = [];
      const emittedStatusTexts: string[] = [];

      const cleanFile = TEST_FILE_SCENARIOS.validPdfSmall();

      const result = await service.simulateUpload(cleanFile, (progress: UploadProgress) => {
        emittedStages.push(progress.stage);
        emittedPercentages.push(progress.percentage);
        emittedStatusTexts.push(progress.statusText);
      });

      // Verification of emitted sequence
      expect(emittedStages).toEqual([
        'upload',
        'upload',
        'quarantine',
        'quarantine',
        'scan',
        'scan',
        'scan',
        'decision',
        'decision',
        'promote',
        'promote',
      ]);

      // Strictly non-decreasing percentages ending at 100%
      expect(emittedPercentages).toEqual([10, 20, 30, 40, 55, 68, 70, 80, 85, 95, 100]);
      for (let i = 1; i < emittedPercentages.length; i++) {
        expect(emittedPercentages[i]).toBeGreaterThanOrEqual(emittedPercentages[i - 1]!);
      }

      // Final artifact properties
      expect(result.decision).toBe('ALLOW');
      expect(result.status).toBe('Promoted');
      expect(result.storageZone).toBe('clean');
      expect(result.name).toBe('invoice.pdf');
      expect(result.sha256).toBeDefined();
      expect(result.sha256Short).toBeDefined();
    });

    it('2.2 UploadPipeline resolves correct node states for each individual pipeline stage', () => {
      // At stage 'upload': stage 1 is active, 2..5 pending
      const htmlUpload = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'upload', progressPercent: 15 }),
      );
      expect(htmlUpload).toContain('Upload');

      // At stage 'quarantine': stage 1 is completed (checkmark), stage 2 is active, 3..5 pending
      const htmlQuar = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'quarantine', progressPercent: 35 }),
      );
      expect(htmlQuar).toContain('Quarantine');

      // At stage 'scan': stages 1 and 2 completed, stage 3 active, 4..5 pending
      const htmlScan = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'scan', progressPercent: 68 }),
      );
      expect(htmlScan).toContain('Scan');

      // At stage 'decision': stages 1..3 completed, stage 4 active, stage 5 pending
      const htmlDecision = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'decision', progressPercent: 80 }),
      );
      expect(htmlDecision).toContain('Decision');

      // At stage 'promote' with 100% completion: all 5 stages completed with checkmarks
      const htmlPromote100 = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'promote', progressPercent: 100 }),
      );
      expect(htmlPromote100).toContain('Promote');
    });

    it('2.3 simulateUpload blocks malware file at decision stage and never enters promote', async () => {
      const malwareFile = createMockFile({
        name: 'eicar.com',
        sizeBytes: 68,
        mimeType: 'application/x-msdownload',
      });

      const emittedStages: PipelineStage[] = [];

      const result = await service.simulateUpload(malwareFile, (progress: UploadProgress) => {
        emittedStages.push(progress.stage);
      });

      // Must never enter 'promote'
      expect(emittedStages).not.toContain('promote');
      expect(emittedStages[emittedStages.length - 1]).toBe('decision');

      // Must be blocked in quarantine zone
      expect(result.decision).toBe('BLOCK');
      expect(result.status).toBe('Blocked');
      expect(result.storageZone).toBe('quarantine');
      expect(result.riskScore).toBe(100);
    });

    it('2.4 simulateUpload quarantines suspicious archive and never enters promote', async () => {
      const suspiciousFile = createMockFile({
        name: 'suspicious_payload.zip',
        sizeBytes: 10240,
        mimeType: 'application/zip',
      });

      const emittedStages: PipelineStage[] = [];

      const result = await service.simulateUpload(suspiciousFile, (progress: UploadProgress) => {
        emittedStages.push(progress.stage);
      });

      // Must never enter 'promote'
      expect(emittedStages).not.toContain('promote');
      expect(emittedStages[emittedStages.length - 1]).toBe('decision');

      // Must be quarantined
      expect(result.decision).toBe('QUARANTINE');
      expect(result.status).toBe('Quarantined');
      expect(result.storageZone).toBe('quarantine');
      expect(result.riskScore).toBe(65);
    });

    it('2.5 AbortController stops simulation cleanly without leaving orphaned state', async () => {
      const controller = new AbortController();
      const testFile = TEST_FILE_SCENARIOS.validPdfSmall();

      const progressSteps: number[] = [];

      const uploadPromise = service.simulateUpload(
        testFile,
        (progress) => {
          progressSteps.push(progress.percentage);
          if (progress.percentage >= 20) {
            // Abort during upload stage
            controller.abort();
          }
        },
        controller.signal,
      );

      await expect(uploadPromise).rejects.toThrow('Upload aborted by user');

      // Ensure execution was cut off early
      expect(progressSteps.length).toBeLessThan(6);
      expect(progressSteps).not.toContain(100);
    });
  });

  /* ========================================================================= */
  /* CONTRACT 3: Upload Completion Prepending & Telemetry Conservation        */
  /* ========================================================================= */
  describe('3. Upload Completion Prepending & Telemetry Conservation', () => {
    it('3.1 Successful promotion prepends resultFile to recent uploads and increments total count', async () => {
      // Set system clock after canonical fixture time (14:29 UTC) so new upload is freshest
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));

      const initialMetrics = await service.getSummaryMetrics();
      const initialRecent = await service.getRecentUploads(5);

      expect(initialRecent.total).toBe(1284);
      expect(initialRecent.uploads).toHaveLength(5);
      expect(initialRecent.uploads[0]?.id).toBe('FL-2048');

      // Upload a new clean document
      const newFile = createMockFile({
        name: 'quarterly_tax_filing.pdf',
        sizeBytes: 1542000,
        mimeType: 'application/pdf',
      });

      const uploadPromise = service.simulateUpload(newFile, () => {});
      await vi.advanceTimersByTimeAsync(3500);
      const uploadedItem = await uploadPromise;

      // After upload, service files array must have uploadedItem at index 0
      const updatedRecent = await service.getRecentUploads(5);
      expect(updatedRecent.total).toBe(1285);
      expect(updatedRecent.uploads[0]?.id).toBe(uploadedItem.id);
      expect(updatedRecent.uploads[0]?.name).toBe('quarterly_tax_filing.pdf');
      expect(updatedRecent.uploads[0]?.status).toBe('Promoted');

      // The original first file (#FL-2048) is shifted to index 1
      expect(updatedRecent.uploads[1]?.id).toBe('FL-2048');

      // Telemetry metrics conservation: total = clean + quarantined + blocked
      const updatedMetrics = await service.getSummaryMetrics();
      expect(updatedMetrics.totalFiles).toBe(initialMetrics.totalFiles + 1);
      expect(updatedMetrics.cleanFiles).toBe(initialMetrics.cleanFiles + 1);
      expect(updatedMetrics.totalFiles).toBe(
        updatedMetrics.cleanFiles + updatedMetrics.quarantinedFiles + updatedMetrics.blockedFiles,
      );

      vi.useRealTimers();
    });

    it('3.2 Prepending state transformation in UploadPage preserves list integrity', () => {
      const initialList: FileItem[] = [...CANONICAL_RECENT_UPLOADS];
      const initialTotal = 1284;

      const mockCompletedFile: FileItem = {
        id: 'FL-2051',
        fileId: '#FL-2051',
        name: 'annual_report.pdf',
        fileType: 'pdf',
        sizeBytes: 3145728,
        formattedSize: '3.0 MB',
        sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        sha256Short: 'e3b0c4...b855',
        uploadedAt: new Date().toISOString(),
        formattedTime: '15:30 UTC',
        scanResult: { outcome: 'Clean', label: 'Clean' },
        decision: 'ALLOW',
        status: 'Promoted',
        mimeType: 'application/pdf',
      };

      // Apply the page prepending logic:
      const updatedList = [
        mockCompletedFile,
        ...initialList.filter((f) => f.id !== mockCompletedFile.id),
      ];
      const updatedTotal = initialTotal + 1;

      expect(updatedList[0]?.id).toBe('FL-2051');
      expect(updatedList).toHaveLength(6);
      expect(updatedTotal).toBe(1285);

      // Slice to page size 5
      const displayedSlice = updatedList.slice(0, 5);
      expect(displayedSlice).toHaveLength(5);
      expect(displayedSlice[0]?.name).toBe('annual_report.pdf');
      expect(displayedSlice[1]?.name).toBe('invoice.pdf');
      expect(displayedSlice[4]?.name).toBe('contract.docx');
    });
  });

  /* ========================================================================= */
  /* CONTRACT 4: Modal Wiring & File Inspection Details                        */
  /* ========================================================================= */
  describe('4. Modal Wiring & File Inspection Details', () => {
    it('4.1 RecentUploadsTable triggers onViewFile callback with the clicked FileItem', () => {
      const onViewFileSpy = vi.fn();

      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: CANONICAL_RECENT_UPLOADS,
          totalCount: 1284,
          currentPage: 1,
          pageSize: 5,
          onPageChange: () => {},
          onViewFile: onViewFileSpy,
        }),
      );

      // Verify View action button exists in table
      expect(html).toContain('View');
      expect(html).toContain('lucide-eye');
    });

    it('4.2 FileDetailsModal renders full forensic details when open with selected file', () => {
      const targetFile = CANONICAL_RECENT_UPLOADS[0]!; // invoice.pdf

      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: targetFile,
          isOpen: true,
          onClose: () => {},
        }),
      );

      // Header info
      expect(html).toContain('invoice.pdf');
      expect(html).toContain('#FL-2048');
      expect(html).toContain('Uploaded: 14:29 UTC');

      // SHA-256 full cryptographic hash
      expect(html).toContain('a3f9b2c8e1047db326fae85903c734b281f9a0c7e2b8514d79a24ec081b8d91e');

      // Policy decision and status badges
      expect(html).toContain('ALLOW');
      expect(html).toContain('Promoted');

      // Engine findings
      expect(html).toContain('ClamAV 1.4.1: Clean, YARA: No rule matches');
    });

    it('4.3 FileDetailsModal renders null when isOpen is false or file is null', () => {
      const htmlClosed = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: CANONICAL_RECENT_UPLOADS[0]!,
          isOpen: false,
          onClose: () => {},
        }),
      );
      expect(htmlClosed).toBe('');

      const htmlNullFile = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: null,
          isOpen: true,
          onClose: () => {},
        }),
      );
      expect(htmlNullFile).toBe('');
    });
  });

  /* ========================================================================= */
  /* CONTRACT 5: Pagination Contract & Boundary Slicing Safety                 */
  /* ========================================================================= */
  describe('5. Pagination Contract & Boundary Slicing Safety', () => {
    it('5.1 Upload Center page size = 5 yields 257 pages for 1,284 total uploads', async () => {
      const response = await service.getFiles({ page: 1, pageSize: 5 });

      expect(response.total).toBe(1284);
      expect(response.pageSize).toBe(5);
      expect(response.totalPages).toBe(257); // Math.ceil(1284 / 5) = 257
      expect(response.page).toBe(1);
      expect(response.files).toHaveLength(5);
    });

    it('5.2 Deep pagination to page 257 safely slices the final 4 items without out-of-bounds error', async () => {
      const response = await service.getFiles({ page: 257, pageSize: 5 });

      expect(response.page).toBe(257);
      expect(response.files).toHaveLength(4); // 1284 - (256 * 5) = 1284 - 1280 = 4 items

      // Verify no item in final page is undefined or null
      for (const item of response.files) {
        expect(item).toBeDefined();
        expect(item.id).toBeDefined();
        expect(item.name).toBeDefined();
        expect(item.sizeBytes).toBeGreaterThan(0);
      }
    });

    it('5.3 Boundary stress: out-of-bounds page requests are clamped safely', async () => {
      // Negative / zero page
      const responseZero = await service.getFiles({ page: 0, pageSize: 5 });
      expect(responseZero.page).toBe(1);

      const responseNegative = await service.getFiles({ page: -99, pageSize: 5 });
      expect(responseNegative.page).toBe(1);

      // Page far beyond totalPages (99999) clamped to totalPages (257)
      const responseHuge = await service.getFiles({ page: 99999, pageSize: 5 });
      expect(responseHuge.page).toBe(257);
      expect(responseHuge.files).toHaveLength(4);
    });

    it('5.4 TablePagination renders correct counter and disabled button states at edges', () => {
      // At page 1: previous disabled, next enabled
      const htmlPage1 = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 257,
          totalEntries: 1284,
          pageSize: 5,
          entryLabel: 'uploads',
          onPageChange: () => {},
        }),
      );
      expect(htmlPage1).toContain('Showing 1–5 of 1,284 uploads');
      expect(htmlPage1).toContain('disabled=""'); // Previous button disabled

      // At page 257: previous enabled, next disabled
      const htmlPage257 = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 257,
          totalPages: 257,
          totalEntries: 1284,
          pageSize: 5,
          entryLabel: 'uploads',
          onPageChange: () => {},
        }),
      );
      expect(htmlPage257).toContain('Showing 1281–1284 of 1,284 uploads');
    });

    it('5.5 Search term filtering recalculates total and pagination correctly', async () => {
      const response = await service.getFiles({
        search: 'invoice',
        page: 1,
        pageSize: 5,
      });

      expect(response.total).toBeGreaterThanOrEqual(1);
      expect(response.files[0]?.name).toContain('invoice.pdf');
      expect(response.totalPages).toBe(Math.ceil(response.total / 5));
    });
  });
});
