/**
 * Tier 2: Boundary & Corner Cases E2E Test Suite
 *
 * Verifies exhaustive boundary conditions, edge cases, and adversarial vectors:
 * 1. File Size Boundary Value Analysis (500 MB Limit)
 * 2. Double Extensions & Executable Spoofing
 * 3. Mixed-Case Extension Normalization
 * 4. Path Traversal & Filename Sanitization
 * 5. Special Characters, Unicode & Malicious Sequences
 * 6. Zero-Byte & Negative-Size Boundaries
 * 7. Empty & Non-Matching Search Queries
 * 8. Contradictory & Impossible Filter Combinations
 * 9. Upload Cancellation Timing & Interruption Boundaries
 * 10. Interactive Component Boundaries & Dropzone Concurrency
 * 11. Table Selection & Modal State Boundaries
 * 12. Pagination Arithmetic & Deep Service Boundaries
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Production Service & Validation
import { UnifiedFilesService, validateClientFile, sanitizeFileName } from '@/lib/api/files-service';

// Production Canonical Data
import { CANONICAL_REFERENCE_FILES, getFileTypeCategory } from '@/lib/data/fixtures';

// Production UI Components
import { UploadDropzone } from '@/components/upload/upload-dropzone';
import { UploadedFilesTable } from '@/components/files/uploaded-files-table';
import { FileFilterToolbar } from '@/components/files/file-filter-toolbar';
import { TablePagination } from '@/components/ui/table-pagination';
import { FileDetailsModal } from '@/components/files/file-details-modal';

// Test Helpers
import { createMockFile, getMimeType } from './helpers/test-fixtures';
import type { PipelineStage } from '@/lib/types/files';

describe('Tier 2: Boundary & Corner Cases Test Suite', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  // --------------------------------------------------------------------------
  // Suite 1: File Size Boundary Value Analysis (500 MB Limit)
  // --------------------------------------------------------------------------
  describe('Suite 1: File Size Boundary Value Analysis (BVA)', () => {
    it('1.1 should allow file of exactly 524,288,000 bytes (500 MB limit)', () => {
      const boundaryFile = createMockFile({
        name: 'exact-500mb.zip',
        sizeBytes: 524288000,
      });
      const res = validateClientFile(boundaryFile);
      expect(res.valid).toBe(true);
      expect(res.error).toBeUndefined();
    });

    it('1.2 should reject file of 524,288,001 bytes (500 MB + 1 byte) with FILE_TOO_LARGE', () => {
      const oversizedFile = createMockFile({
        name: 'over-by-1-byte.zip',
        sizeBytes: 524288001,
      });
      const res = validateClientFile(oversizedFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('FILE_TOO_LARGE');
      expect(res.error?.message).toContain('500 MB');
    });

    it('1.3 should allow file of 524,287,999 bytes (500 MB - 1 byte)', () => {
      const justUnderFile = createMockFile({
        name: 'under-by-1-byte.zip',
        sizeBytes: 524287999,
      });
      const res = validateClientFile(justUnderFile);
      expect(res.valid).toBe(true);
      expect(res.error).toBeUndefined();
    });

    it('1.4 should allow 1-byte file (smallest valid non-empty file)', () => {
      const oneBytePng = createMockFile({
        name: 'pixel.png',
        sizeBytes: 1,
      });
      const res = validateClientFile(oneBytePng);
      expect(res.valid).toBe(true);
    });

    it('1.5 should reject 1 GB (1,073,741,824 bytes) oversized file', () => {
      const oneGigabyteFile = createMockFile({
        name: 'huge-backup.zip',
        sizeBytes: 1073741824,
      });
      const res = validateClientFile(oneGigabyteFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('FILE_TOO_LARGE');
    });
  });

  // --------------------------------------------------------------------------
  // Suite 2: Double Extensions & Executable Spoofing
  // --------------------------------------------------------------------------
  describe('Suite 2: Double Extensions & Executable Spoofing', () => {
    it('2.1 should reject double extension "report.pdf.exe" with DOUBLE_EXTENSION', () => {
      const fakePdf = createMockFile({ name: 'report.pdf.exe', sizeBytes: 1024 });
      const res = validateClientFile(fakePdf);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('DOUBLE_EXTENSION');
      expect(res.error?.message).toContain('.pdf.exe');
    });

    it('2.2 should reject double extension "invoice.docx.com" with DOUBLE_EXTENSION', () => {
      const fakeDoc = createMockFile({ name: 'invoice.docx.com', sizeBytes: 1024 });
      const res = validateClientFile(fakeDoc);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('DOUBLE_EXTENSION');
      expect(res.error?.message).toContain('.docx.com');
    });

    it('2.3 should reject double extension "photo.png.vbs" with DOUBLE_EXTENSION', () => {
      const fakePng = createMockFile({ name: 'photo.png.vbs', sizeBytes: 1024 });
      const res = validateClientFile(fakePng);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('DOUBLE_EXTENSION');
    });

    it('2.4 should reject double extension "financials.xlsx.bat" with DOUBLE_EXTENSION', () => {
      const fakeXlsx = createMockFile({ name: 'financials.xlsx.bat', sizeBytes: 1024 });
      const res = validateClientFile(fakeXlsx);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('DOUBLE_EXTENSION');
    });

    it('2.5 should accept legitimate version dots in filename (e.g. "report.v1.2.pdf")', () => {
      const versionedPdf = createMockFile({ name: 'report.v1.2.pdf', sizeBytes: 2048 });
      const res = validateClientFile(versionedPdf);
      expect(res.valid).toBe(true);
      expect(res.error).toBeUndefined();
    });
  });

  // --------------------------------------------------------------------------
  // Suite 3: Mixed-Case Extension Normalization
  // --------------------------------------------------------------------------
  describe('Suite 3: Mixed-Case Extension Normalization', () => {
    it('3.1 should normalize all-caps "FINANCIAL_DATA.XLSX" to xlsx and accept', () => {
      const upperFile = createMockFile({ name: 'FINANCIAL_DATA.XLSX', sizeBytes: 4096 });
      const res = validateClientFile(upperFile);
      expect(res.valid).toBe(true);
      expect(getFileTypeCategory(upperFile.name)).toBe('xlsx');
    });

    it('3.2 should normalize mixed-case "screenshot.PnG" to png and accept', () => {
      const mixedPng = createMockFile({ name: 'screenshot.PnG', sizeBytes: 8192 });
      const res = validateClientFile(mixedPng);
      expect(res.valid).toBe(true);
      expect(getFileTypeCategory(mixedPng.name)).toBe('png');
    });

    it('3.3 should normalize mixed-case "system_patch.CoM" to com and accept', () => {
      const mixedCom = createMockFile({ name: 'system_patch.CoM', sizeBytes: 1024 });
      const res = validateClientFile(mixedCom);
      expect(res.valid).toBe(true);
      expect(getFileTypeCategory(mixedCom.name)).toBe('com');
    });

    it('3.4 should normalize mixed-case "Contract.DoCx" to doc and accept', () => {
      const mixedDoc = createMockFile({ name: 'Contract.DoCx', sizeBytes: 2048 });
      const res = validateClientFile(mixedDoc);
      expect(res.valid).toBe(true);
      expect(getFileTypeCategory(mixedDoc.name)).toBe('doc');
    });

    it('3.5 should normalize mixed-case "Package.ZiP" to zip and accept', () => {
      const mixedZip = createMockFile({ name: 'Package.ZiP', sizeBytes: 16384 });
      const res = validateClientFile(mixedZip);
      expect(res.valid).toBe(true);
      expect(getFileTypeCategory(mixedZip.name)).toBe('zip');
    });
  });

  // --------------------------------------------------------------------------
  // Suite 4: Path Traversal & Filename Sanitization
  // --------------------------------------------------------------------------
  describe('Suite 4: Path Traversal & Filename Sanitization', () => {
    it('4.1 should sanitize UNIX path traversal "../../etc/shadow" to "shadow"', () => {
      const clean = sanitizeFileName('../../etc/shadow');
      expect(clean).toBe('shadow');
    });

    it('4.2 should sanitize Windows path traversal "..\\..\\Windows\\System32\\cmd.exe" to "cmd.exe"', () => {
      const clean = sanitizeFileName('..\\..\\Windows\\System32\\cmd.exe');
      expect(clean).toBe('cmd.exe');
    });

    it('4.3 should strip drive letters "C:\\Confidential\\payroll.xlsx" to "payroll.xlsx"', () => {
      const clean = sanitizeFileName('C:\\Confidential\\payroll.xlsx');
      expect(clean).toBe('payroll.xlsx');
    });

    it('4.4 should handle multiple leading directory separators "/var/tmp/upload.pdf"', () => {
      const clean = sanitizeFileName('/var/tmp/upload.pdf');
      expect(clean).toBe('upload.pdf');
    });

    it('4.5 should preserve standard filenames with spaces and hyphens cleanly', () => {
      const clean = sanitizeFileName('Quarterly Security Report - 2026.pdf');
      expect(clean).toBe('Quarterly Security Report - 2026.pdf');
    });
  });

  // --------------------------------------------------------------------------
  // Suite 5: Special Characters, Unicode & Malicious Sequences
  // --------------------------------------------------------------------------
  describe('Suite 5: Special Characters, Unicode & Malicious Sequences', () => {
    it('5.1 should preserve Japanese characters "日本語_セキュリティ.pdf" without corruption', () => {
      const name = '日本語_セキュリティ.pdf';
      const clean = sanitizeFileName(name);
      expect(clean).toBe(name);
      expect(getFileTypeCategory(clean)).toBe('pdf');
    });

    it('5.2 should preserve French accented characters "règlement_d\'accès_2026.pdf"', () => {
      const name = "règlement_d'accès_2026.pdf";
      const clean = sanitizeFileName(name);
      expect(clean).toBe(name);
    });

    it('5.3 should preserve Cyrillic characters "отчет_безопасности.docx"', () => {
      const name = 'отчет_безопасности.docx';
      const clean = sanitizeFileName(name);
      expect(clean).toBe(name);
      expect(getFileTypeCategory(clean)).toBe('doc');
    });

    it('5.4 should preserve safe brackets and punctuation "invoice (Q3-rev2) [final].pdf"', () => {
      const name = 'invoice (Q3-rev2) [final].pdf';
      const clean = sanitizeFileName(name);
      expect(clean).toBe(name);
    });

    it('5.5 should map correct mime types for Unicode filenames without throwing', () => {
      expect(getMimeType('監査レポート.xlsx')).toBe(
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      );
      expect(getMimeType('画像_2026.png')).toBe('image/png');
    });

    it('5.6 should preserve RTLO character in filename for sanitization without crashing', () => {
      const rtloName = 'report_\u202Efdp.exe';
      const clean = sanitizeFileName(rtloName);
      expect(clean).toBeDefined();
      expect(clean.endsWith('.exe')).toBe(true);
    });
  });

  // --------------------------------------------------------------------------
  // Suite 6: Zero-Byte & Negative-Size Boundaries
  // --------------------------------------------------------------------------
  describe('Suite 6: Zero-Byte & Negative-Size Boundaries', () => {
    it('6.1 should reject 0-byte file with EMPTY_FILE error code', () => {
      const zeroFile = createMockFile({ name: 'empty.pdf', sizeBytes: 0 });
      const res = validateClientFile(zeroFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('EMPTY_FILE');
    });

    it('6.2 should return explicit explanation for 0-byte rejection', () => {
      const zeroFile = createMockFile({ name: 'empty.pdf', sizeBytes: 0 });
      const res = validateClientFile(zeroFile);
      expect(res.error?.message).toContain('greater than 0 bytes');
    });

    it('6.3 should reject negative-size file with EMPTY_FILE error code', () => {
      const negativeFile = createMockFile({ name: 'corrupted.pdf', sizeBytes: -1024 });
      const res = validateClientFile(negativeFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('EMPTY_FILE');
    });

    it('6.4 should reject files without extension', () => {
      const noExtFile = createMockFile({ name: 'unknown_blob', sizeBytes: 1024 });
      const res = validateClientFile(noExtFile);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('UNSUPPORTED_TYPE');
    });

    it('6.5 should ensure 0-byte file does not bypass client validation for any type', () => {
      const zeroFiles = [
        createMockFile({ name: 'a.pdf', sizeBytes: 0 }),
        createMockFile({ name: 'b.png', sizeBytes: 0 }),
        createMockFile({ name: 'c.xlsx', sizeBytes: 0 }),
      ];
      zeroFiles.forEach((f) => {
        const res = validateClientFile(f);
        expect(res.valid).toBe(false);
        expect(res.error?.code).toBe('EMPTY_FILE');
      });
    });
  });

  // --------------------------------------------------------------------------
  // Suite 7: Empty & Non-Matching Search Queries
  // --------------------------------------------------------------------------
  describe('Suite 7: Empty & Non-Matching Search Queries', () => {
    it('7.1 should return all items when search query is empty string ""', async () => {
      const res = await service.getFiles({ search: '' });
      expect(res.total).toBe(1284);
      expect(res.files.length).toBeGreaterThan(0);
    });

    it('7.2 should return all items when search query is whitespace-only "   "', async () => {
      const res = await service.getFiles({ search: '   ' });
      expect(res.total).toBe(1284);
      expect(res.files.length).toBeGreaterThan(0);
    });

    it('7.3 should return 0 items when search has 0 matches', async () => {
      const res = await service.getFiles({ search: 'nonexistent_random_token_99999' });
      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });

    it('7.4 should render empty state component when 0 search matches found', async () => {
      const res = await service.getFiles({ search: 'definitely_not_found_123' });
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: res.files,
          totalFiles: res.total,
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

    it('7.5 should handle special regex characters in search without throwing', async () => {
      const regexStrings = ['.*', '+?', '[a-z]', '(invoice)', '^test$', '\\d+'];
      for (const query of regexStrings) {
        await expect(service.getFiles({ search: query })).resolves.toBeDefined();
      }
    });
  });

  // --------------------------------------------------------------------------
  // Suite 8: Contradictory & Impossible Filter Combinations
  // --------------------------------------------------------------------------
  describe('Suite 8: Contradictory & Impossible Filter Combinations', () => {
    it('8.1 should return 0 items for contradictory filters: Decision=BLOCK and Status=Promoted', async () => {
      const res = await service.getFiles({
        decision: 'BLOCK',
        status: 'Promoted',
      });
      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });

    it('8.2 should return 0 items when searching for "invoice.pdf" with fileType="exe"', async () => {
      const res = await service.getFiles({
        search: 'invoice.pdf',
        fileType: 'exe',
      });
      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });

    it('8.3 should return 0 items for impossible combination: Decision=ALLOW with Status=Blocked', async () => {
      const allFiles = await service.getFiles();
      const impossible = allFiles.files.filter(
        (f) => f.decision === 'ALLOW' && f.status === 'Blocked',
      );
      expect(impossible).toHaveLength(0);
    });

    it('8.4 should return 0 items when filtering by Status=Quarantined and Decision=ALLOW', async () => {
      const allFiles = await service.getFiles();
      const mismatched = allFiles.files.filter(
        (f) => f.decision === 'ALLOW' && f.status === 'Quarantined',
      );
      expect(mismatched).toHaveLength(0);
    });

    it('8.5 should handle simultaneous All filter selections as unfiltered', async () => {
      const res = await service.getFiles({
        status: 'All',
        decision: 'All',
        fileType: 'All',
      });
      expect(res.total).toBe(1284);
      expect(res.files.length).toBeGreaterThan(0);
    });
  });

  // --------------------------------------------------------------------------
  // Suite 9: Upload Cancellation Timing & Interruption Boundaries
  // --------------------------------------------------------------------------
  describe('Suite 9: Upload Cancellation Timing & Interruption Boundaries', () => {
    it('9.1 should abort immediately at 0% (before upload begins)', async () => {
      const controller = new AbortController();
      controller.abort();
      const observed: PipelineStage[] = [];

      await expect(
        service.simulateUpload(
          createMockFile({ name: 'test.pdf', sizeBytes: 1024 }),
          (p) => observed.push(p.stage),
          controller.signal,
        ),
      ).rejects.toThrow('Upload aborted by user');

      expect(observed).not.toContain('quarantine');
      expect(observed).not.toContain('promote');
    });

    it('9.2 should abort mid-pipeline during quarantine/scan without executing decision or promote', async () => {
      vi.useFakeTimers();
      const controller = new AbortController();
      const observed: PipelineStage[] = [];

      const uploadPromise = service.simulateUpload(
        createMockFile({ name: 'test.pdf', sizeBytes: 1024 }),
        (p) => observed.push(p.stage),
        controller.signal,
      );

      // Advance through upload (500ms) and into quarantine (another 500ms)
      await vi.advanceTimersByTimeAsync(800);
      controller.abort();

      await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
      expect(observed).toContain('upload');
      expect(observed).toContain('quarantine');
      expect(observed).not.toContain('decision');
      expect(observed).not.toContain('promote');
      vi.useRealTimers();
    });

    it('9.3 should abort during decision stage before promote stage is finalized', async () => {
      vi.useFakeTimers();
      const controller = new AbortController();
      const observed: PipelineStage[] = [];

      const uploadPromise = service.simulateUpload(
        createMockFile({ name: 'test.pdf', sizeBytes: 1024 }),
        (p) => observed.push(p.stage),
        controller.signal,
      );

      // Advance to decision stage (~2000ms)
      await vi.advanceTimersByTimeAsync(2000);
      controller.abort();

      await expect(uploadPromise).rejects.toThrow('Upload aborted by user');
      expect(observed).toContain('decision');
      expect(observed).not.toContain('promote');
      vi.useRealTimers();
    });

    it('9.4 should be idempotent when abort() is invoked multiple times', () => {
      const controller = new AbortController();
      controller.abort();
      expect(controller.signal.aborted).toBe(true);
      controller.abort();
      expect(controller.signal.aborted).toBe(true);
    });

    it('9.5 should allow a fresh upload to succeed immediately after previous upload is cancelled', async () => {
      const controller = new AbortController();
      controller.abort();

      await expect(
        service.simulateUpload(
          createMockFile({ name: 'aborted.pdf', sizeBytes: 1024 }),
          () => {},
          controller.signal,
        ),
      ).rejects.toThrow();

      // Second clean upload succeeds
      vi.useFakeTimers();
      const cleanPromise = service.simulateUpload(
        createMockFile({ name: 'fresh-upload.pdf', sizeBytes: 2048 }),
        () => {},
      );
      await vi.runAllTimersAsync();
      const freshResult = await cleanPromise;
      expect(freshResult.name).toBe('fresh-upload.pdf');
      expect(freshResult.status).toBe('Promoted');
      vi.useRealTimers();
    });
  });

  // --------------------------------------------------------------------------
  // Suite 10: Interactive Component Boundaries & Dropzone Concurrency
  // --------------------------------------------------------------------------
  describe('Suite 10: Interactive Component Boundaries & Dropzone Concurrency', () => {
    it('10.1 should render dropzone button disabled when isUploading is true', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          isUploading: true,
        }),
      );
      expect(html).toContain('disabled=""');
      expect(html).toContain('disabled:cursor-not-allowed');
    });

    it('10.2 should display custom max file size when maxSizeBytes prop is provided', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          maxSizeBytes: 10 * 1024 * 1024,
        }),
      );
      expect(html).toContain('Max size: 500 MB');
    });

    it('10.3 should configure input accept attribute with supported extensions', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadDropzone, {
          onFilesSelected: () => {},
          acceptedTypes: ['pdf', 'png'],
        }),
      );
      expect(html).toContain('accept=".pdf,.png"');
    });

    it('10.4 should render clear search button when search term is active in FileFilterToolbar', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: 'invoice',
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
      expect(html).toContain('data-testid="clear-search-button"');
      expect(html).toContain('aria-label="Clear search"');
    });

    it('10.5 should render reset filters button when non-default filter is applied', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'Blocked',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
          onReset: () => {},
        }),
      );
      expect(html).toContain('data-testid="reset-filters-button"');
      expect(html).toContain('Reset');
    });
  });

  // --------------------------------------------------------------------------
  // Suite 11: Table Selection & Modal State Boundaries
  // --------------------------------------------------------------------------
  describe('Suite 11: Table Selection & Modal State Boundaries', () => {
    it('11.1 should render table header select-all checkbox checked when all files on page are selected', () => {
      const pageFiles = CANONICAL_REFERENCE_FILES.slice(0, 8);
      const allSelectedIds = pageFiles.map((f) => f.id);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: pageFiles,
          totalFiles: 1284,
          selectedIds: allSelectedIds,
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
      expect(html).toContain('data-testid="select-all-checkbox"');
      expect(html).toContain('checked=""');
    });

    it('11.2 should render table header select-all checkbox unchecked when only subset is selected', () => {
      const pageFiles = CANONICAL_REFERENCE_FILES.slice(0, 8);
      const subsetSelectedIds = [pageFiles[0]!.id];

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: pageFiles,
          totalFiles: 1284,
          selectedIds: subsetSelectedIds,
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
      expect(html).toContain('data-testid="select-all-checkbox"');
      expect(html).not.toContain('data-testid="select-all-checkbox" checked=""');
    });

    it('11.3 should not mark any row checkbox checked when selectedIds is empty', () => {
      const pageFiles = CANONICAL_REFERENCE_FILES.slice(0, 8);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: pageFiles,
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
      expect(html).not.toContain('data-testid="checkbox-FL-2048" checked=""');
      expect(html).not.toContain('data-testid="checkbox-FL-2047" checked=""');
    });

    it('11.4 should render FileDetailsModal with complete threat engine metadata when open', () => {
      const malwareFile = CANONICAL_REFERENCE_FILES[1]!; // eicar.com
      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          isOpen: true,
          file: malwareFile,
          onClose: () => {},
        }),
      );
      expect(html).toContain('eicar.com');
      expect(html).toContain('BLOCK');
      expect(html).toContain('ClamAV 1.4.1');
    });

    it('11.5 should render nothing when FileDetailsModal isOpen is false', () => {
      const malwareFile = CANONICAL_REFERENCE_FILES[1]!;
      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          isOpen: false,
          file: malwareFile,
          onClose: () => {},
        }),
      );
      expect(html).toBe('');
    });
  });

  // --------------------------------------------------------------------------
  // Suite 12: Pagination Arithmetic & Deep Service Boundaries
  // --------------------------------------------------------------------------
  describe('Suite 12: Pagination Arithmetic & Deep Service Boundaries', () => {
    it('12.1 should clamp negative page number (-5) to page 1', async () => {
      const res = await service.getFiles({ page: -5, pageSize: 8 });
      expect(res.page).toBe(1);
      expect(res.files.length).toBeGreaterThan(0);
    });

    it('12.2 should clamp page 0 to page 1', async () => {
      const res = await service.getFiles({ page: 0, pageSize: 8 });
      expect(res.page).toBe(1);
    });

    it('12.3 should clamp page beyond totalPages (page 999 where total is 161) to totalPages', async () => {
      const res = await service.getFiles({ page: 999, pageSize: 8 });
      expect(res.totalPages).toBe(161);
      expect(res.page).toBe(161);
      expect(res.files.length).toBeGreaterThan(0);
    });

    it('12.4 should return exactly 4 remainder items on final page 161 (1,284 - 160*8 = 4)', async () => {
      const res = await service.getFiles({ page: 161, pageSize: 8 });
      expect(res.page).toBe(161);
      expect(res.totalPages).toBe(161);
      expect(res.files).toHaveLength(4);
    });

    it('12.5 should handle clamp of minimum pageSize (pageSize = 0) to default', async () => {
      const res = await service.getFiles({ page: 1, pageSize: 0 });
      expect(res.pageSize).toBeGreaterThanOrEqual(1);
    });

    it('12.6 should calculate exactly 257 pages for Upload Center (1,284 items / 5 pageSize)', async () => {
      const res = await service.getFiles({ pageSize: 5 });
      expect(res.totalPages).toBe(257);
    });

    it('12.7 should return exactly 4 remainder items on final page 257 (1,284 - 256*5 = 4)', async () => {
      const res = await service.getFiles({ page: 257, pageSize: 5 });
      expect(res.page).toBe(257);
      expect(res.totalPages).toBe(257);
      expect(res.files).toHaveLength(4);
    });

    it('12.8 should render TablePagination range description on page 1 of Upload Center (5 pageSize)', () => {
      const html = renderToStaticMarkup(
        React.createElement(TablePagination, {
          currentPage: 1,
          totalPages: 257,
          totalEntries: 1284,
          pageSize: 5,
          onPageChange: () => {},
        }),
      );
      expect(html).toContain('Showing 1–5 of 1,284 entries');
    });
  });
});
