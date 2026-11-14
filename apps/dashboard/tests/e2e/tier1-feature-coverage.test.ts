/**
 * Tier 1: Feature Coverage E2E Test Suite
 *
 * Verifies all 12 core features from ORIGINAL_REQUEST.md & visual references:
 * 1. File Upload Dropzone (UploadDropzone component SSR)
 * 2. Client-Side File Validation (validateClientFile)
 * 3. 5-Stage Pipeline Stepper (UploadPipeline component SSR)
 * 4. Current Upload Streaming Card (CurrentUploadCard component SSR)
 * 5. Upload Cancellation Action (UnifiedFilesService & AbortController)
 * 6. Recent Uploads Table Card (RecentUploadsTable component SSR)
 * 7. 4 Neon-Lime Metric Summary Cards (FileMetricsCards component SSR)
 * 8. Multi-Criteria Filter Toolbar (FileFilterToolbar component SSR)
 * 9. Uploaded Files Table Card (UploadedFilesTable component SSR)
 * 10. Reusable Pagination Component (TablePagination component SSR)
 * 11. Search and Hash Matching (UnifiedFilesService)
 * 12. Table Data Export & Refresh (TwoToneHeader SSR, FileDetailsModal SSR, CSV export)
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Production Service & Validation
import { UnifiedFilesService, validateClientFile, formatBytes } from '@/lib/api/files-service';

// Production Canonical Data
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
} from '@/lib/data/fixtures';

// Production UI Components
import { UploadDropzone, DEFAULT_ACCEPTED_EXTENSIONS } from '@/components/upload/upload-dropzone';
import { UploadPipeline, CANONICAL_PIPELINE_STAGES } from '@/components/upload/upload-pipeline';
import { CurrentUploadCard } from '@/components/upload/current-upload-card';
import { RecentUploadsTable } from '@/components/upload/recent-uploads-table';
import { FileMetricsCards } from '@/components/files/file-metrics-cards';
import { FileFilterToolbar } from '@/components/files/file-filter-toolbar';
import { UploadedFilesTable } from '@/components/files/uploaded-files-table';
import { TablePagination } from '@/components/ui/table-pagination';
import { TwoToneHeader } from '@/components/ui/two-tone-header';
import { StatusBadge, DecisionBadge } from '@/components/ui/status-badge';
import { FileTypeBadge } from '@/components/ui/file-type-badge';
import { FileDetailsModal } from '@/components/files/file-details-modal';

// Test Helpers
import { createMockFile, exportToCsv } from './helpers/test-fixtures';

describe('Tier 1: Feature Coverage Test Suite', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  // --------------------------------------------------------------------------
  // Feature 1: File Upload Dropzone
  // --------------------------------------------------------------------------
  describe('Feature 1: File Upload Dropzone', () => {
    it('1.1 should render dropzone with dashed border and surface styling via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {} }),
      );
      expect(html).toContain('border-dashed');
      expect(html).toContain('border-[#d2f84b]');
      expect(html).toContain('bg-[#141614]');
      expect(html).toContain('rounded-2xl');
      expect(html).toContain('role="region"');
      expect(html).toContain('aria-label="File upload dropzone"');
    });

    it('1.2 should render upload cloud icon with neon-lime accent in markup', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {} }),
      );
      expect(html).toContain('lucide-upload-cloud');
      expect(html).toContain('text-[#d2f84b]');
    });

    it('1.3 should contain "Drag & drop files here" text, "or" divider, and "Browse Files" button', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {} }),
      );
      expect(html).toContain('Drag &amp; drop files here');
      expect(html).toContain('or');
      expect(html).toContain('Browse Files');
      expect(html).toContain('lucide-folder-open');
    });

    it('1.4 should list supported format extensions in caption matching default accepted types', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {} }),
      );
      expect(html).toContain('Supported: PDF, DOCX, PPTX, XLSX, ZIP, IMG, etc.');
      expect(DEFAULT_ACCEPTED_EXTENSIONS).toContain('pdf');
      expect(DEFAULT_ACCEPTED_EXTENSIONS).toContain('zip');
      expect(DEFAULT_ACCEPTED_EXTENSIONS).toContain('xlsx');
    });

    it('1.5 should indicate maximum file size limit of 500 MB in caption', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {} }),
      );
      expect(html).toContain('Max size: 500 MB');
      expect(MAX_FILE_SIZE_BYTES).toBe(500 * 1024 * 1024);
      expect(formatBytes(MAX_FILE_SIZE_BYTES)).toBe('500 MB');
    });

    it('1.6 should render "Browse Files" button with neon-lime background and disabled state when uploading', () => {
      const normalHtml = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {}, isUploading: false }),
      );
      expect(normalHtml).toContain('bg-[#d2f84b]');
      expect(normalHtml).toContain('text-[#0a0b0a]');
      expect(normalHtml).not.toContain('disabled=""');

      const uploadingHtml = renderToStaticMarkup(
        React.createElement(UploadDropzone, { onFilesSelected: () => {}, isUploading: true }),
      );
      expect(uploadingHtml).toContain('disabled=""');
    });

    it('1.7 should render accessible error alert banner when error prop is provided', () => {
      const errorMessage = 'File exceeds maximum allowed size of 500 MB.';
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          error: errorMessage,
        }),
      );
      expect(html).toContain('role="alert"');
      expect(html).toContain('aria-live="assertive"');
      expect(html).toContain(errorMessage);
      expect(html).toContain('border-[#ef5555]');
      expect(html).toContain('aria-label="Dismiss error"');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 2: Client-Side File Validation
  // --------------------------------------------------------------------------
  describe('Feature 2: Client-Side File Validation', () => {
    it('2.1 should accept valid PDF file within size limits', () => {
      const file = createMockFile({ name: 'invoice.pdf', sizeBytes: 2516582 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(true);
      expect(result.error).toBeUndefined();
    });

    it('2.2 should reject file exceeding 500 MB limit with FILE_TOO_LARGE error code', () => {
      const file = createMockFile({ name: 'oversized.zip', sizeBytes: MAX_FILE_SIZE_BYTES + 1 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('FILE_TOO_LARGE');
      expect(result.error?.message).toContain('500 MB');
    });

    it('2.3 should accept file at exact 500 MB boundary limit', () => {
      const file = createMockFile({ name: 'exact-500mb.zip', sizeBytes: MAX_FILE_SIZE_BYTES });
      const result = validateClientFile(file);
      expect(result.valid).toBe(true);
    });

    it('2.4 should reject file without extension with UNSUPPORTED_TYPE error code', () => {
      const file = createMockFile({ name: 'noextensionfile', sizeBytes: 1024 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('UNSUPPORTED_TYPE');
      expect(result.error?.message).toContain('File has no extension');
    });

    it('2.5 should reject suspicious double extension (e.g. invoice.pdf.exe) with DOUBLE_EXTENSION code', () => {
      const file = createMockFile({ name: 'invoice.pdf.exe', sizeBytes: 1024 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('DOUBLE_EXTENSION');
      expect(result.error?.message).toContain('Suspicious double extension detected');
    });

    it('2.6 should reject unsupported extension (e.g. script.sh) with UNSUPPORTED_TYPE code', () => {
      const file = createMockFile({ name: 'script.sh', sizeBytes: 1024 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('UNSUPPORTED_TYPE');
      expect(result.error?.message).toContain('.sh');
    });

    it('2.7 should reject empty 0-byte file with EMPTY_FILE code', () => {
      const file = createMockFile({ name: 'empty.pdf', sizeBytes: 0 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('EMPTY_FILE');
      expect(result.error?.message).toContain('greater than 0 bytes');
    });

    it('2.8 should reject negative-size file with EMPTY_FILE code', () => {
      const file = createMockFile({ name: 'invalid-negative.pdf', sizeBytes: -1 });
      const result = validateClientFile(file);
      expect(result.valid).toBe(false);
      expect(result.error?.code).toBe('EMPTY_FILE');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 3: 5-Stage Pipeline Stepper
  // --------------------------------------------------------------------------
  describe('Feature 3: 5-Stage Pipeline Stepper', () => {
    it('3.1 should render all 5 stages in UploadPipeline via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { stages: CANONICAL_PIPELINE_STAGES }),
      );
      expect(html).toContain('Upload');
      expect(html).toContain('Quarantine');
      expect(html).toContain('Scan');
      expect(html).toContain('Decision');
      expect(html).toContain('Promote');
      expect(CANONICAL_PIPELINE_STAGES).toHaveLength(5);
    });

    it('3.2 should render checkmark icons for completed stages with neon-lime styling', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'scan' }),
      );
      expect(html).toContain('lucide-check');
      expect(html).toContain('bg-[#d2f84b]');
      expect(html).toContain('text-[#0a0b0a]');
    });

    it('3.3 should render active stage with pulsing ring and neon-lime accent', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'scan' }),
      );
      expect(html).toContain('border-[#d2f84b]');
      expect(html).toContain('ring-[#d2f84b]/20');
      expect(html).toContain('3'); // Stage 3 number indicator
    });

    it('3.4 should render pending stages with neutral borders and dimmed numbers', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: 'quarantine' }),
      );
      expect(html).toContain('border-[#2e322e]');
      expect(html).toContain('bg-[#1a1d1a]');
      expect(html).toContain('text-neutral-400');
    });

    it('3.5 should render all stages as completed when currentStage is promote and complete', () => {
      const completedStages = CANONICAL_PIPELINE_STAGES.map((s) => ({
        ...s,
        state: 'completed' as const,
      }));
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { stages: completedStages }),
      );
      const checkMatches = html.match(/lucide-check/g);
      expect(checkMatches?.length).toBe(5);
    });

    it('3.6 should render all stages in pending state when currentStage is null', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadPipeline, { currentStage: null }),
      );
      expect(html).not.toContain('lucide-check');
      expect(html).toContain('1');
      expect(html).toContain('5');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 4: Current Upload Streaming Card
  // --------------------------------------------------------------------------
  describe('Feature 4: Current Upload Streaming Card', () => {
    it('4.1 should render active upload with filename, size, and file icon via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'quarterly_audit.pdf',
          formattedSize: '2.4 MB',
          progressPercent: 68,
        }),
      );
      expect(html).toContain('quarterly_audit.pdf');
      expect(html).toContain('2.4 MB');
      expect(html).toContain('lucide-file-text');
    });

    it('4.2 should render real-time telemetry statusText in card markup', () => {
      const statusText = 'Streaming encrypted chunks via TLS 1.3...';
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'audit.pdf',
          statusText,
          progressPercent: 20,
        }),
      );
      expect(html).toContain(statusText);
    });

    it('4.3 should render progress percentage text corresponding to upload telemetry', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'audit.pdf',
          progressPercent: 68,
        }),
      );
      expect(html).toContain('68%');
    });

    it('4.4 should render neon-lime progress bar fill matching specified percentage width', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'audit.pdf',
          progressPercent: 68,
        }),
      );
      expect(html).toContain('style="width:68%"');
      expect(html).toContain('bg-[#d2f84b]');
    });

    it('4.5 should render idle state when isIdle is true or no fileName is provided', () => {
      const html = renderToStaticMarkup(React.createElement(CurrentUploadCard, { isIdle: true }));
      expect(html).toContain('Current Upload');
      expect(html).toContain('No active upload');
      expect(html).toContain('Select or drop a file to start scanning');
    });

    it('4.6 should render cancelling state with disabled styling when isCancelling is true', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'audit.pdf',
          progressPercent: 45,
          onCancel: () => {},
          isCancelling: true,
        }),
      );
      expect(html).toContain('Cancelling...');
      expect(html).toContain('disabled=""');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 5: Upload Cancellation Action
  // --------------------------------------------------------------------------
  describe('Feature 5: Upload Cancellation Action', () => {
    it('5.1 should render accessible cancel button with aria-label on CurrentUploadCard', () => {
      const html = renderToStaticMarkup(
        React.createElement(CurrentUploadCard, {
          fileName: 'audit.pdf',
          progressPercent: 50,
          onCancel: () => {},
        }),
      );
      expect(html).toContain('aria-label="Cancel upload"');
      expect(html).toContain('lucide-x');
    });

    it('5.2 should immediately abort upload when AbortSignal is already cancelled', async () => {
      const abortController = new AbortController();
      abortController.abort();

      const file = createMockFile({ name: 'cancel-test.pdf', sizeBytes: 1024 });
      await expect(service.simulateUpload(file, () => {}, abortController.signal)).rejects.toThrow(
        'Upload aborted by user',
      );
    });

    it('5.3 should halt mid-flight upload when AbortController aborts during execution', async () => {
      vi.useFakeTimers();
      const abortController = new AbortController();
      const file = createMockFile({ name: 'mid-flight-abort.pdf', sizeBytes: 2048 });

      const stagesReached: string[] = [];
      const uploadPromise = service.simulateUpload(
        file,
        (p) => stagesReached.push(p.stage),
        abortController.signal,
      );

      await vi.advanceTimersByTimeAsync(250);
      abortController.abort();

      await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
      expect(stagesReached).toContain('upload');
      expect(stagesReached).not.toContain('promote');
      vi.useRealTimers();
    });

    it('5.4 should not update telemetry metrics when an upload is aborted', async () => {
      const initialMetrics = await service.getSummaryMetrics();
      const abortController = new AbortController();
      abortController.abort();

      const file = createMockFile({ name: 'cancelled-file.pdf', sizeBytes: 1024 });
      try {
        await service.simulateUpload(file, () => {}, abortController.signal);
      } catch {
        // Expected cancellation
      }

      const postMetrics = await service.getSummaryMetrics();
      expect(postMetrics.totalFiles).toBe(initialMetrics.totalFiles);
      expect(postMetrics.cleanFiles).toBe(initialMetrics.cleanFiles);
    });

    it('5.5 should not insert aborted upload into recent uploads list', async () => {
      const abortController = new AbortController();
      abortController.abort();

      const file = createMockFile({ name: 'aborted-ghost.pdf', sizeBytes: 1024 });
      try {
        await service.simulateUpload(file, () => {}, abortController.signal);
      } catch {
        // Expected cancellation
      }

      const recent = await service.getRecentUploads(10);
      const ghost = recent.uploads.find((f) => f.name === 'aborted-ghost.pdf');
      expect(ghost).toBeUndefined();
    });
  });

  // --------------------------------------------------------------------------
  // Feature 6: Recent Uploads Table Card
  // --------------------------------------------------------------------------
  describe('Feature 6: Recent Uploads Table Card', () => {
    it('6.1 should render all 8 canonical column headers via SSR', async () => {
      const recent = await service.getRecentUploads(5);
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: recent.uploads,
          totalCount: recent.total,
          currentPage: 1,
          pageSize: 5,
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );
      expect(html).toContain('Time');
      expect(html).toContain('File ID');
      expect(html).toContain('File Name');
      expect(html).toContain('Size');
      expect(html).toContain('Scan Result');
      expect(html).toContain('Decision');
      expect(html).toContain('Status');
      expect(html).toContain('Action');
    });

    it('6.2 should render exactly 5 recent upload rows from UnifiedFilesService', async () => {
      const recent = await service.getRecentUploads(5);
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: recent.uploads,
          totalCount: recent.total,
          currentPage: 1,
          pageSize: 5,
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );
      expect(recent.uploads).toHaveLength(5);
      expect(html).toContain(recent.uploads[0]!.fileId);
      expect(html).toContain(recent.uploads[4]!.fileId);
    });

    it('6.3 should render search input with placeholder in table toolbar', () => {
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: CANONICAL_REFERENCE_FILES.slice(0, 5),
          totalCount: 1284,
          currentPage: 1,
          pageSize: 5,
          searchTerm: 'invoice',
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );
      expect(html).toContain('placeholder="Search by file name or ID..."');
      expect(html).toContain('value="invoice"');
      expect(html).toContain('lucide-search');
    });

    it('6.4 should render timeframe selector filter button in table controls', () => {
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: CANONICAL_REFERENCE_FILES.slice(0, 5),
          totalCount: 1284,
          currentPage: 1,
          pageSize: 5,
          timeframe: 'Week',
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );
      expect(html).toContain('Week');
      expect(html).toContain('lucide-sliders-horizontal');
      expect(html).toContain('lucide-chevron-down');
    });

    it('6.5 should render empty state when files array is empty', () => {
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
    });

    it('6.6 should render loading state when isLoading prop is true', () => {
      const html = renderToStaticMarkup(
        React.createElement(RecentUploadsTable, {
          files: [],
          totalCount: 0,
          currentPage: 1,
          pageSize: 5,
          isLoading: true,
          onPageChange: () => {},
          onViewFile: () => {},
        }),
      );
      expect(html).toContain('Loading uploads...');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 7: 4 Neon-Lime Metric Summary Cards
  // --------------------------------------------------------------------------
  describe('Feature 7: 4 Neon-Lime Metric KPI Cards', () => {
    it('7.1 should render "Total Files" KPI card with 1,284 and +12.4% trend via SSR', async () => {
      const metrics = await service.getSummaryMetrics();
      const html = renderToStaticMarkup(React.createElement(FileMetricsCards, { metrics }));
      expect(html).toContain('Total Files');
      expect(html).toContain('1,284');
      expect(html).toContain('+12.4%');
      expect(html).toContain('lucide-layers');
    });

    it('7.2 should render "Clean Files" KPI card with 1,174 and +14.1% trend via SSR', async () => {
      const metrics = await service.getSummaryMetrics();
      const html = renderToStaticMarkup(React.createElement(FileMetricsCards, { metrics }));
      expect(html).toContain('Clean Files');
      expect(html).toContain('1,174');
      expect(html).toContain('+14.1%');
      expect(html).toContain('lucide-shield-check');
    });

    it('7.3 should render "Quarantined" KPI card with 86 and +18.6% trend via SSR', async () => {
      const metrics = await service.getSummaryMetrics();
      const html = renderToStaticMarkup(React.createElement(FileMetricsCards, { metrics }));
      expect(html).toContain('Quarantined');
      expect(html).toContain('86');
      expect(html).toContain('+18.6%');
      expect(html).toContain('lucide-alert-triangle');
    });

    it('7.4 should render "Blocked Files" KPI card with 24 and +33.3% trend via SSR', async () => {
      const metrics = await service.getSummaryMetrics();
      const html = renderToStaticMarkup(React.createElement(FileMetricsCards, { metrics }));
      expect(html).toContain('Blocked Files');
      expect(html).toContain('24');
      expect(html).toContain('+33.3%');
      expect(html).toContain('lucide-ban');
    });

    it('7.5 should satisfy strict telemetry conservation invariant (clean + quarantined + blocked = total)', async () => {
      const metrics = await service.getSummaryMetrics();
      expect(metrics.cleanFiles + metrics.quarantinedFiles + metrics.blockedFiles).toBe(
        metrics.totalFiles,
      );
      expect(1174 + 86 + 24).toBe(1284);
    });

    it('7.6 should render loading skeletons when isLoading is true', () => {
      const html = renderToStaticMarkup(React.createElement(FileMetricsCards, { isLoading: true }));
      expect(html).toContain('data-testid="file-metrics-skeleton"');
      expect(html).toContain('animate-pulse');
      expect(html).toContain('bg-[#d2f84b]/20');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 8: Multi-Criteria Filter Toolbar
  // --------------------------------------------------------------------------
  describe('Feature 8: Multi-Criteria Filter Toolbar', () => {
    it('8.1 should render search input with placeholder in FileFilterToolbar', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'All',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
        }),
      );
      expect(html).toContain('placeholder="Search by file name, file ID or hash..."');
      expect(html).toContain('lucide-search');
    });

    it('8.2 should render Status filter dropdown button with label prefix', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'Promoted',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
        }),
      );
      expect(html).toContain('Status:');
      expect(html).toContain('Promoted');
      expect(html).toContain('data-testid="filter-status-dropdown"');
    });

    it('8.3 should render Decision filter dropdown button with label prefix', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'All',
          onStatusChange: () => {},
          decision: 'ALLOW',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
        }),
      );
      expect(html).toContain('Decision:');
      expect(html).toContain('ALLOW');
      expect(html).toContain('data-testid="filter-decision-dropdown"');
    });

    it('8.4 should render File Type and Date Range filter dropdown buttons', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'All',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'pdf',
          onFileTypeChange: () => {},
          dateRange: 'Today',
          onDateRangeChange: () => {},
        }),
      );
      expect(html).toContain('File Type:');
      expect(html).toContain('Date:');
      expect(html).toContain('data-testid="filter-filetype-dropdown"');
      expect(html).toContain('data-testid="filter-daterange-dropdown"');
    });

    it('8.5 should filter records by compound criteria in UnifiedFilesService', async () => {
      const response = await service.getFiles({
        status: 'Quarantined',
        decision: 'QUARANTINE',
      });
      expect(response.files.length).toBeGreaterThan(0);
      response.files.forEach((file) => {
        expect(file.status).toBe('Quarantined');
        expect(file.decision).toBe('QUARANTINE');
      });
    });

    it('8.6 should filter records by fileType correctly in UnifiedFilesService', async () => {
      const response = await service.getFiles({ fileType: 'pdf' });
      expect(response.files.length).toBeGreaterThan(0);
      response.files.forEach((file) => {
        expect(file.fileType).toBe('pdf');
      });
    });
  });

  // --------------------------------------------------------------------------
  // Feature 9: Uploaded Files Table Card
  // --------------------------------------------------------------------------
  describe('Feature 9: Uploaded Files Table Card', () => {
    it('9.1 should render all 8 table headers and selection checkbox via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: CANONICAL_REFERENCE_FILES,
          totalFiles: 1284,
          selectedIds: [],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('File Name');
      expect(html).toContain('File ID');
      expect(html).toContain('Size');
      expect(html).toContain('SHA-256 (Short)');
      expect(html).toContain('Uploaded');
      expect(html).toContain('Decision');
      expect(html).toContain('Status');
      expect(html).toContain('Action');
      expect(html).toContain('aria-label="Select all files on current page"');
    });

    it('9.2 should render selected row checkbox state correctly', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: CANONICAL_REFERENCE_FILES,
          totalFiles: 1284,
          selectedIds: ['FL-2048'],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('aria-label="Select file invoice.pdf"');
      expect(html).toContain('checked=""');
    });

    it('9.3 should render FileTypeBadge for supported file types', () => {
      const pdfBadge = renderToStaticMarkup(React.createElement(FileTypeBadge, { type: 'pdf' }));
      expect(pdfBadge).toContain('PDF');

      const zipBadge = renderToStaticMarkup(React.createElement(FileTypeBadge, { type: 'zip' }));
      expect(zipBadge).toContain('ZIP');

      const exeBadge = renderToStaticMarkup(React.createElement(FileTypeBadge, { type: 'exe' }));
      expect(exeBadge).toContain('EXE');
    });

    it('9.4 should render StatusBadge for Promoted, Blocked, and Quarantined statuses', () => {
      const promotedBadge = renderToStaticMarkup(
        React.createElement(StatusBadge, { status: 'Promoted' }),
      );
      expect(promotedBadge).toContain('Promoted');
      expect(promotedBadge).toContain('text-[#24c875]');

      const blockedBadge = renderToStaticMarkup(
        React.createElement(StatusBadge, { status: 'Blocked' }),
      );
      expect(blockedBadge).toContain('Blocked');
      expect(blockedBadge).toContain('text-[#ef5555]');

      const quarantinedBadge = renderToStaticMarkup(
        React.createElement(StatusBadge, { status: 'Quarantined' }),
      );
      expect(quarantinedBadge).toContain('Quarantined');
      expect(quarantinedBadge).toContain('text-[#e8b84c]');
    });

    it('9.5 should render DecisionBadge with distinct semantic colors for ALLOW, BLOCK, QUARANTINE', () => {
      const allowBadge = renderToStaticMarkup(
        React.createElement(DecisionBadge, { decision: 'ALLOW' }),
      );
      expect(allowBadge).toContain('ALLOW');
      expect(allowBadge).toContain('text-[#24c875]');

      const blockBadge = renderToStaticMarkup(
        React.createElement(DecisionBadge, { decision: 'BLOCK' }),
      );
      expect(blockBadge).toContain('BLOCK');
      expect(blockBadge).toContain('text-[#ef5555]');

      const quarantineBadge = renderToStaticMarkup(
        React.createElement(DecisionBadge, { decision: 'QUARANTINE' }),
      );
      expect(quarantineBadge).toContain('QUARANTINE');
      expect(quarantineBadge).toContain('text-[#e8b84c]');
    });

    it('9.6 should render empty state when files array is empty', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: [],
          totalFiles: 0,
          selectedIds: [],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 1,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('No files found');
      expect(html).toContain('lucide-folder-open');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 10: Reusable Pagination Component
  // --------------------------------------------------------------------------
  describe('Feature 10: Reusable Pagination Component', () => {
    it('10.1 should render range description "Showing 1–8 of 1,284 entries" on page 1 via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 161,
          totalEntries: 1284,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('Showing 1–8 of 1,284 entries');
    });

    it('10.2 should render active page button with solid neon-lime styling', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 161,
          totalEntries: 1284,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('bg-[#d2f84b]');
      expect(html).toContain('text-[#0a0b0a]');
      expect(html).toContain('aria-current="page"');
    });

    it('10.3 should disable Previous button on first page', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 161,
          totalEntries: 1284,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('aria-label="Previous page"');
      expect(html).toContain('disabled=""');
    });

    it('10.4 should disable Next button on last page', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 161,
          totalPages: 161,
          totalEntries: 1284,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('aria-label="Next page"');
      expect(html).toContain('disabled=""');
    });

    it('10.5 should render range description "Showing 1281–1284 of 1,284 entries" on final page', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 161,
          totalPages: 161,
          totalEntries: 1284,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('Showing 1281–1284 of 1,284 entries');
    });

    it('10.6 should render "Showing 0–0 of 0 entries" when totalEntries is 0', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 1,
          totalEntries: 0,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('Showing 0–0 of 0 entries');
    });

    it('10.7 should render all consecutive page buttons without ellipses when totalPages <= 7', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 2,
          totalPages: 4,
          totalEntries: 32,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );
      expect(html).not.toContain('...');
      expect(html).toContain('>1<');
      expect(html).toContain('>2<');
      expect(html).toContain('>3<');
      expect(html).toContain('>4<');
    });
  });

  // --------------------------------------------------------------------------
  // Feature 11: Search and Hash Matching
  // --------------------------------------------------------------------------
  describe('Feature 11: Search and Hash Matching', () => {
    it('11.1 should match file by exact file name in UnifiedFilesService', async () => {
      const res = await service.getFiles({ search: 'invoice.pdf' });
      expect(res.files.length).toBeGreaterThan(0);
      expect(res.files[0]?.name).toBe('invoice.pdf');
    });

    it('11.2 should match file by file ID with or without hash prefix', async () => {
      const resWithHash = await service.getFiles({ search: '#FL-2047' });
      expect(resWithHash.files.length).toBeGreaterThan(0);
      expect(resWithHash.files[0]?.id).toBe('FL-2047');

      const resWithoutHash = await service.getFiles({ search: 'FL-2047' });
      expect(resWithoutHash.files.length).toBeGreaterThan(0);
      expect(resWithoutHash.files[0]?.id).toBe('FL-2047');
    });

    it('11.3 should match file by short SHA-256 prefix', async () => {
      const res = await service.getFiles({ search: 'b7d2e1' });
      expect(res.files.length).toBeGreaterThan(0);
      expect(res.files[0]?.sha256Short).toContain('b7d2e1');
    });

    it('11.4 should match file by full 64-character SHA-256 digest', async () => {
      const targetSha = CANONICAL_REFERENCE_FILES[0]!.sha256;
      const res = await service.getFiles({ search: targetSha });
      expect(res.files.length).toBe(1);
      expect(res.files[0]?.sha256).toBe(targetSha);
    });

    it('11.5 should return empty result when search term does not match any file', async () => {
      const res = await service.getFiles({ search: 'nonexistent_query_xyz_999' });
      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });

    it('11.6 should perform case-insensitive search matching', async () => {
      const lowerRes = await service.getFiles({ search: 'invoice' });
      const upperRes = await service.getFiles({ search: 'INVOICE' });
      expect(lowerRes.files.length).toBe(upperRes.files.length);
      expect(lowerRes.files[0]?.id).toBe(upperRes.files[0]?.id);
    });
  });

  // --------------------------------------------------------------------------
  // Feature 12: Table Data Export & Refresh
  // --------------------------------------------------------------------------
  describe('Feature 12: Table Data Export & Refresh', () => {
    it('12.1 should render TwoToneHeader with neon-lime accent on "Explorer" via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(TwoToneHeader, {
          title: 'File Explorer',
          accentWord: 'Explorer',
          subtitle: 'Browse, search and manage all uploaded files.',
        }),
      );
      expect(html).toContain('File');
      expect(html).toContain('Explorer');
      expect(html).toContain('text-[#d2f84b]');
      expect(html).toContain('Browse, search and manage all uploaded files.');
    });

    it('12.2 should render TwoToneHeader with neon-lime accent on "Center" via SSR', () => {
      const html = renderToStaticMarkup(
        React.createElement(TwoToneHeader, {
          primaryTitle: 'Upload',
          accentTitle: 'Center',
          subtitle: 'Upload, scan and secure your files.',
        }),
      );
      expect(html).toContain('Upload');
      expect(html).toContain('Center');
      expect(html).toContain('text-[#d2f84b]');
      expect(html).toContain('Upload, scan and secure your files.');
    });

    it('12.3 should generate valid CSV export with header and canonical records', () => {
      const csv = exportToCsv(CANONICAL_REFERENCE_FILES);
      expect(csv).toContain('File ID,File Name,Size,SHA-256,Decision,Status,Uploaded');
      const lines = csv.trim().split('\n');
      expect(lines).toHaveLength(9); // 1 header + 8 rows
    });

    it('12.4 should accurately map all 7 fields in exported CSV rows', () => {
      const csv = exportToCsv(CANONICAL_REFERENCE_FILES.slice(0, 1));
      const lines = csv.trim().split('\n');
      const dataRow = lines[1]!;
      expect(dataRow).toContain('"#FL-2048"');
      expect(dataRow).toContain('"invoice.pdf"');
      expect(dataRow).toContain('"2.4 MB"');
      expect(dataRow).toContain('"ALLOW"');
      expect(dataRow).toContain('"Promoted"');
    });

    it('12.5 should reset files and metrics back to initial canonical state on service.reset()', async () => {
      service.reset();
      const metrics = await service.getSummaryMetrics();
      expect(metrics.totalFiles).toBe(CANONICAL_SUMMARY_METRICS.totalFiles);
      expect(metrics.cleanFiles).toBe(CANONICAL_SUMMARY_METRICS.cleanFiles);
    });

    it('12.6 should render FileDetailsModal with full record metadata when isOpen is true', () => {
      const file = CANONICAL_REFERENCE_FILES[0]!;
      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          isOpen: true,
          file,
          onClose: () => {},
        }),
      );
      expect(html).toContain('invoice.pdf');
      expect(html).toContain('#FL-2048');
      expect(html).toContain('2.4 MB');
      expect(html).toContain(file.sha256);
      expect(html).toContain('aria-label="Close modal"');
    });

    it('12.7 should render empty content when FileDetailsModal isOpen is false', () => {
      const file = CANONICAL_REFERENCE_FILES[0]!;
      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          isOpen: false,
          file,
          onClose: () => {},
        }),
      );
      expect(html).toBe('');
    });
  });
});
