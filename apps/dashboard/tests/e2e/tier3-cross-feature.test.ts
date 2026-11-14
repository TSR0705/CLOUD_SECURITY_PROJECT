import { describe, it, expect, beforeEach, vi } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  createMockFile,
  exportToCsv,
  parseCsv,
  TEST_FILE_SCENARIOS,
} from './helpers/test-fixtures';
import { UnifiedFilesService, validateClientFile } from '@/lib/api/files-service';
import { FileDetailsModal } from '@/components/files/file-details-modal';
import type { UploadProgress, PipelineStage } from '@/lib/types/files';

describe('Tier 3: Cross-Feature Combinations & Compound Interactions', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  // --------------------------------------------------------------------------
  // Interaction 1: Search + Multi-filter compound intersection
  // --------------------------------------------------------------------------
  describe('1. Search + Multi-filter compound intersection', () => {
    it('1.1 should filter to exact matching subset when search, status, and fileType intersect', async () => {
      const res = await service.getFiles({
        search: 'invoice',
        status: 'Promoted',
        fileType: 'pdf',
      });

      expect(res.files).toHaveLength(1);
      const match = res.files[0]!;
      expect(match.id).toBe('FL-2048');
      expect(match.name).toBe('invoice.pdf');
      expect(match.status).toBe('Promoted');
      expect(match.fileType).toBe('pdf');
      expect(res.total).toBe(1);
    });

    it('1.2 should return zero records when search matches but status filter contradicts', async () => {
      const res = await service.getFiles({
        search: 'invoice',
        status: 'Blocked',
      });

      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });

    it('1.3 should return zero records when search matches but fileType filter contradicts', async () => {
      const res = await service.getFiles({
        search: 'invoice',
        fileType: 'zip',
      });

      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 2: Selection persistence across pagination
  // --------------------------------------------------------------------------
  describe('2. Selection persistence across pagination', () => {
    it('2.1 should retain selected row IDs when navigating between pages and returning', async () => {
      const selectedIds = new Set<string>();

      const page1 = await service.getFiles({ page: 1, pageSize: 5 });
      expect(page1.files).toHaveLength(5);

      selectedIds.add(page1.files[0]!.id);
      selectedIds.add(page1.files[1]!.id);
      expect(selectedIds.size).toBe(2);

      const page2 = await service.getFiles({ page: 2, pageSize: 5 });
      expect(page2.files.length).toBeGreaterThan(0);

      selectedIds.add(page2.files[0]!.id);
      expect(selectedIds.size).toBe(3);

      const page1Again = await service.getFiles({ page: 1, pageSize: 5 });
      const page1Selected = page1Again.files.filter((f) => selectedIds.has(f.id));
      expect(page1Selected).toHaveLength(2);
      expect(page1Selected.map((f) => f.id)).toEqual(['FL-2048', 'FL-2047']);
      expect(selectedIds.has(page2.files[0]!.id)).toBe(true);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 3: Filter + Selection + Export
  // --------------------------------------------------------------------------
  describe('3. Filter + Selection + Export', () => {
    it('3.1 should export CSV containing only selected subset of filtered records', async () => {
      const res = await service.getFiles({ decision: 'ALLOW' });
      expect(res.files.length).toBeGreaterThan(0);
      res.files.forEach((f) => expect(f.decision).toBe('ALLOW'));

      const selectedIds = new Set<string>([res.files[0]!.id, res.files[1]!.id]);
      const exportItems = res.files.filter((f) => selectedIds.has(f.id));
      expect(exportItems).toHaveLength(2);

      const csv = exportToCsv(exportItems);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(2);
      expect(parsed[0]!['File ID']).toBe(exportItems[0]!.fileId);
      expect(parsed[0]!['Decision']).toBe('ALLOW');
      expect(parsed[1]!['File ID']).toBe(exportItems[1]!.fileId);
      expect(parsed[1]!['Decision']).toBe('ALLOW');
    });

    it('3.2 should export all filtered records if selection is empty', async () => {
      const res = await service.getFiles({ status: 'Blocked' });
      expect(res.files.length).toBe(2);

      const selectedIds = new Set<string>();
      const exportItems =
        selectedIds.size > 0 ? res.files.filter((f) => selectedIds.has(f.id)) : res.files;

      const csv = exportToCsv(exportItems);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(2);
      expect(parsed.every((r) => r['Status'] === 'Blocked')).toBe(true);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 4: Upload + Lifecycle + Table update
  // --------------------------------------------------------------------------
  describe('4. Upload + Lifecycle + Table update', () => {
    it('4.1 should stream stages, issue ALLOW, prepend to recent uploads, and increment clean count', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));
      const metricsBefore = await service.getSummaryMetrics();
      const recentBefore = await service.getRecentUploads(5);

      const stagesEmitted: PipelineStage[] = [];
      const cleanFile = createMockFile({
        name: 'annual_report.pdf',
        sizeBytes: 1572864,
      });

      const uploadPromise = service.simulateUpload(cleanFile, (p: UploadProgress) => {
        stagesEmitted.push(p.stage);
      });
      await vi.runAllTimersAsync();
      const uploadedItem = await uploadPromise;

      expect(stagesEmitted).toContain('upload');
      expect(stagesEmitted).toContain('quarantine');
      expect(stagesEmitted).toContain('scan');
      expect(stagesEmitted).toContain('decision');
      expect(stagesEmitted).toContain('promote');
      expect(uploadedItem.decision).toBe('ALLOW');
      expect(uploadedItem.status).toBe('Promoted');
      expect(uploadedItem.storageZone).toBe('clean');

      const recentAfter = await service.getRecentUploads(5);
      expect(recentAfter.uploads[0]!.id).toBe(uploadedItem.id);
      expect(recentAfter.uploads[0]!.name).toBe('annual_report.pdf');
      expect(recentAfter.uploads[0]!.id).not.toBe(recentBefore.uploads[0]!.id);
      expect(recentAfter.total).toBe(metricsBefore.totalFiles + 1);

      const metricsAfter = await service.getSummaryMetrics();
      expect(metricsAfter.cleanFiles).toBe(metricsBefore.cleanFiles + 1);
      expect(metricsAfter.totalFiles).toBe(metricsBefore.totalFiles + 1);
      expect(metricsAfter.quarantinedFiles).toBe(metricsBefore.quarantinedFiles);
      expect(metricsAfter.blockedFiles).toBe(metricsBefore.blockedFiles);
      vi.useRealTimers();
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 5: Upload + Malware detection + Block update
  // --------------------------------------------------------------------------
  describe('5. Upload + Malware detection + Block update', () => {
    it('5.1 should detect EICAR, issue BLOCK, quarantine file, and increment blocked count', async () => {
      vi.useFakeTimers();
      const metricsBefore = await service.getSummaryMetrics();

      const stages: PipelineStage[] = [];
      const eicarFile = TEST_FILE_SCENARIOS.malwareEicar();

      const uploadPromise = service.simulateUpload(eicarFile, (p) => {
        stages.push(p.stage);
      });
      await vi.runAllTimersAsync();
      const item = await uploadPromise;

      expect(stages).toContain('scan');
      expect(stages).toContain('decision');
      expect(item.decision).toBe('BLOCK');
      expect(item.status).toBe('Blocked');
      expect(item.storageZone).toBe('quarantine');
      expect(item.scanResult.outcome).toBe('Malware');
      expect(item.scanResult.engineDetails).toContain('EICAR');

      const metricsAfter = await service.getSummaryMetrics();
      expect(metricsAfter.blockedFiles).toBe(metricsBefore.blockedFiles + 1);
      expect(metricsAfter.totalFiles).toBe(metricsBefore.totalFiles + 1);
      expect(metricsAfter.cleanFiles).toBe(metricsBefore.cleanFiles);
      expect(metricsAfter.quarantinedFiles).toBe(metricsBefore.quarantinedFiles);
      vi.useRealTimers();
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 6: Validation error recovery
  // --------------------------------------------------------------------------
  describe('6. Validation error recovery', () => {
    it('6.1 should display error for invalid file and reset upon valid file selection', () => {
      let currentError: string | null = null;
      let isUploading = false;

      const handleFileSelected = (file: File) => {
        const validation = validateClientFile(file);
        if (!validation.valid) {
          currentError = validation.error?.message || 'Invalid file';
          isUploading = false;
        } else {
          currentError = null;
          isUploading = true;
        }
      };

      const oversized = TEST_FILE_SCENARIOS.oversizedBoundary();
      handleFileSelected(oversized);
      expect(currentError).toContain('exceeds maximum allowed size of 500 MB');
      expect(isUploading).toBe(false);

      const validFile = TEST_FILE_SCENARIOS.validPdfSmall();
      handleFileSelected(validFile);
      expect(currentError).toBeNull();
      expect(isUploading).toBe(true);
    });

    it('6.2 should reject double extension file and allow subsequent valid file upload', () => {
      let currentError: string | null = null;

      const validateAndSet = (file: File) => {
        const res = validateClientFile(file);
        currentError = res.valid ? null : (res.error?.message ?? 'Error');
        return res.valid;
      };

      const badFile = TEST_FILE_SCENARIOS.doubleExtensionRejected();
      expect(validateAndSet(badFile)).toBe(false);
      expect(currentError).toContain('double extension detected');

      const goodFile = TEST_FILE_SCENARIOS.validPng();
      expect(validateAndSet(goodFile)).toBe(true);
      expect(currentError).toBeNull();
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 7: Upload cancellation recovery
  // --------------------------------------------------------------------------
  describe('7. Upload cancellation recovery', () => {
    it('7.1 should abort mid-flight upload, reset pipeline, and permit new upload immediately', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));
      const abortController = new AbortController();
      let lastProgress = 0;
      let errorCaught: Error | null = null;

      const file1 = createMockFile({ name: 'cancelled_upload.pdf', sizeBytes: 2516582 });

      const uploadPromise = service
        .simulateUpload(
          file1,
          (p) => {
            lastProgress = p.percentage;
            if (p.percentage >= 40) {
              abortController.abort();
            }
          },
          abortController.signal,
        )
        .catch((err) => {
          errorCaught = err as Error;
        });

      // Advance timers to trigger the abort at percentage >= 40
      await vi.advanceTimersByTimeAsync(1200);
      await uploadPromise;

      expect(errorCaught).not.toBeNull();
      expect(errorCaught?.name).toBe('AbortError');
      expect(lastProgress).toBeLessThan(100);

      const recent = await service.getRecentUploads(1);
      expect(recent.uploads[0]!.name).not.toBe('cancelled_upload.pdf');

      const file2 = TEST_FILE_SCENARIOS.validPng();
      const progressList: number[] = [];
      const secondUploadPromise = service.simulateUpload(file2, (p) => {
        progressList.push(p.percentage);
      });
      await vi.runAllTimersAsync();
      const item2 = await secondUploadPromise;

      expect(item2.name).toBe('design.png');
      expect(progressList).toContain(100);
      vi.useRealTimers();
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 8: Refresh under active filters
  // --------------------------------------------------------------------------
  describe('8. Refresh under active filters', () => {
    it('8.1 should preserve active search and status filter parameters during refresh', async () => {
      const activeFilters = {
        search: 'pdf',
        status: 'Promoted',
        page: 1,
        pageSize: 5,
      };

      const initial = await service.getFiles(activeFilters);
      expect(initial.files.length).toBeGreaterThan(0);
      initial.files.forEach((f) => {
        expect(f.status).toBe('Promoted');
        expect(f.name.toLowerCase()).toContain('pdf');
      });

      const refreshed = await service.getFiles(activeFilters);

      expect(refreshed.total).toBe(initial.total);
      expect(refreshed.page).toBe(initial.page);
      expect(refreshed.pageSize).toBe(initial.pageSize);
      expect(refreshed.files.map((f) => f.id)).toEqual(initial.files.map((f) => f.id));
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 9: Pagination and Page Size adjustment
  // --------------------------------------------------------------------------
  describe('9. Pagination and Page Size adjustment', () => {
    it('9.1 should recalculate totalPages and clamp current page when pageSize changes', async () => {
      const total = CANONICAL_SUMMARY_METRICS.totalFiles;
      const initialPageSize = 10;
      const totalPages10 = Math.ceil(total / initialPageSize);
      expect(totalPages10).toBe(129);

      const newPageSize = 25;
      const totalPages25 = Math.ceil(total / newPageSize);
      expect(totalPages25).toBe(52);

      let currentPage = 100;
      if (currentPage > totalPages25) {
        currentPage = totalPages25;
      }
      expect(currentPage).toBe(52);

      const res = await service.getFiles({ page: currentPage, pageSize: newPageSize });
      expect(res.page).toBe(52);
      expect(res.pageSize).toBe(25);
    });

    it('9.2 should correctly compute item range numbers (Showing X to Y of Z)', () => {
      const computeRange = (page: number, pageSize: number, total: number) => {
        const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
        const end = Math.min(page * pageSize, total);
        return { start, end, total };
      };

      expect(computeRange(1, 8, 1284)).toEqual({ start: 1, end: 8, total: 1284 });
      expect(computeRange(2, 8, 1284)).toEqual({ start: 9, end: 16, total: 1284 });
      expect(computeRange(161, 8, 1284)).toEqual({ start: 1281, end: 1284, total: 1284 });
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 10: Decision and Status consistency
  // --------------------------------------------------------------------------
  describe('10. Decision and Status consistency', () => {
    it('10.1 should guarantee semantic consistency across all canonical reference items', () => {
      CANONICAL_REFERENCE_FILES.forEach((f) => {
        if (f.decision === 'ALLOW') {
          expect(f.status).toBe('Promoted');
          expect(f.storageZone).toBe('clean');
        } else if (f.decision === 'BLOCK') {
          expect(f.status).toBe('Blocked');
          expect(f.storageZone).toBe('quarantine');
        } else if (f.decision === 'QUARANTINE') {
          expect(f.status).toBe('Quarantined');
          expect(f.storageZone).toBe('quarantine');
        }
      });
    });

    it('10.2 should return empty set for contradictory decision-status filter combinations', async () => {
      const res = await service.getFiles({ decision: 'BLOCK', status: 'Promoted' });
      expect(res.files).toHaveLength(0);
      expect(res.total).toBe(0);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 11: Search by short SHA-256 with format filter
  // --------------------------------------------------------------------------
  describe('11. Search by short SHA-256 with format filter', () => {
    it('11.1 should locate record by short SHA-256 prefix with format filter', async () => {
      const res = await service.getFiles({
        search: 'a3f9b2',
        fileType: 'pdf',
      });

      expect(res.files).toHaveLength(1);
      expect(res.files[0]!.id).toBe('FL-2048');
      expect(res.files[0]!.sha256Short).toBe('a3f9b2...d91e');
    });

    it('11.2 should locate record by short SHA-256 suffix with format filter', async () => {
      const res = await service.getFiles({
        search: '7e2b',
        fileType: 'zip',
      });

      expect(res.files).toHaveLength(1);
      expect(res.files[0]!.id).toBe('FL-2046');
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 12: Batch selection with Select All, individual uncheck, and batch export
  // --------------------------------------------------------------------------
  describe('12. Batch selection with Select All, individual uncheck, and batch export', () => {
    it('12.1 should select all rows, uncheck 1 row, and export exactly (count - 1) rows', async () => {
      const pageRes = await service.getFiles({ page: 1, pageSize: 8 });
      expect(pageRes.files).toHaveLength(8);

      const selected = new Set<string>(pageRes.files.map((f) => f.id));
      expect(selected.size).toBe(8);

      selected.delete('FL-2048');
      expect(selected.size).toBe(7);

      const exportItems = pageRes.files.filter((f) => selected.has(f.id));
      expect(exportItems).toHaveLength(7);

      const csv = exportToCsv(exportItems);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(7);
      expect(parsed.some((r) => r['File ID'] === '#FL-2048')).toBe(false);
      expect(parsed.some((r) => r['File ID'] === '#FL-2047')).toBe(true);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 13: Sequential multi-file upload flow
  // --------------------------------------------------------------------------
  describe('13. Sequential multi-file upload flow', () => {
    it('13.1 should upload file 1 then file 2, preserving reverse-chronological order in Recent Uploads', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));
      const file1 = createMockFile({ name: 'first_file.pdf', sizeBytes: 1000000 });
      const file2 = createMockFile({ name: 'second_file.png', sizeBytes: 2000000 });

      const p1 = service.simulateUpload(file1, () => {});
      await vi.runAllTimersAsync();
      const item1 = await p1;
      expect(item1.name).toBe('first_file.pdf');

      // Advance time so second upload is chronologically newer
      vi.setSystemTime(new Date('2026-11-14T16:05:00Z'));
      const p2 = service.simulateUpload(file2, () => {});
      await vi.runAllTimersAsync();
      const item2 = await p2;
      expect(item2.name).toBe('second_file.png');

      const recent = await service.getRecentUploads(5);
      expect(recent.uploads[0]!.name).toBe('second_file.png');
      expect(recent.uploads[1]!.name).toBe('first_file.pdf');
      vi.useRealTimers();
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 14: Search reset flow
  // --------------------------------------------------------------------------
  describe('14. Search reset flow', () => {
    it('14.1 should show empty state on non-matching query and restore full list when cleared', async () => {
      const initial = await service.getFiles();
      expect(initial.total).toBe(1284);
      expect(initial.files).toHaveLength(8);

      const nonExistent = await service.getFiles({ search: 'nonexistent-string-999999' });
      expect(nonExistent.files).toHaveLength(0);
      expect(nonExistent.total).toBe(0);

      const restored = await service.getFiles({ search: '' });
      expect(restored.total).toBe(1284);
      expect(restored.files).toHaveLength(8);
      expect(restored.files[0]!.id).toBe(initial.files[0]!.id);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 15: Detail Inspection Modal and filter interplay
  // --------------------------------------------------------------------------
  describe('15. Detail Inspection Modal and filter interplay', () => {
    it('15.1 should display comprehensive forensic details and keep table filters untouched upon close', async () => {
      const activeFilters = {
        status: 'Quarantined',
        page: 1,
        pageSize: 5,
      };

      const tableState = await service.getFiles(activeFilters);
      expect(tableState.files).toHaveLength(1);
      const quarantinedRecord = tableState.files[0]!;
      expect(quarantinedRecord.id).toBe('FL-2046');

      const modalHtml = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          isOpen: true,
          file: quarantinedRecord,
          onClose: () => {},
        }),
      );

      expect(modalHtml).toContain('report.zip');
      expect(modalHtml).toContain('#FL-2046');
      expect(modalHtml).toContain(quarantinedRecord.sha256);
      expect(modalHtml).toContain('ArchiveAnalyzer: Encrypted entry with high entropy subfile');
      expect(modalHtml).toContain('Suspicious Archive');

      const tableStateAfter = await service.getFiles(activeFilters);
      expect(tableStateAfter.files).toHaveLength(tableState.files.length);
      expect(tableStateAfter.files[0]!.id).toBe(quarantinedRecord.id);
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 16: Compound Decision + Type Intersection
  // --------------------------------------------------------------------------
  describe('16. Compound Decision + Type Intersection', () => {
    it('16.1 should locate malicious binary with decision=BLOCK and fileType=exe', async () => {
      const res = await service.getFiles({ decision: 'BLOCK', fileType: 'exe' });
      expect(res.files).toHaveLength(1);
      expect(res.files[0]!.id).toBe('FL-2042');
      expect(res.files[0]!.name).toBe('setup.exe');
      expect(res.files[0]!.decision).toBe('BLOCK');
      expect(res.files[0]!.fileType).toBe('exe');
    });

    it('16.2 should locate quarantined archive with decision=QUARANTINE and fileType=zip', async () => {
      const res = await service.getFiles({ decision: 'QUARANTINE', fileType: 'zip' });
      expect(res.files).toHaveLength(1);
      expect(res.files[0]!.id).toBe('FL-2046');
      expect(res.files[0]!.decision).toBe('QUARANTINE');
      expect(res.files[0]!.fileType).toBe('zip');
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 17: Date Range + Status Compound Filtering
  // --------------------------------------------------------------------------
  describe('17. Date Range + Status Compound Filtering', () => {
    it('17.1 should match records uploaded within date range having specified status', async () => {
      const res = await service.getFiles({
        dateRange: 'Today',
        status: 'Quarantined',
      });

      expect(res.files).toHaveLength(1);
      expect(res.files[0]!.id).toBe('FL-2046');
      expect(res.files[0]!.status).toBe('Quarantined');
    });
  });

  // --------------------------------------------------------------------------
  // Interaction 18: Selection handling during search query update
  // --------------------------------------------------------------------------
  describe('18. Selection handling during search query update', () => {
    it('18.1 should properly prune or isolate selections from previous search queries', async () => {
      const selected = new Set<string>();

      const res1 = await service.getFiles({ search: 'invoice' });
      expect(res1.files).toHaveLength(1);
      selected.add(res1.files[0]!.id);

      const res2 = await service.getFiles({ search: 'eicar' });
      expect(res2.files).toHaveLength(1);

      const isCurrentResultSelected = res2.files.some((f) => selected.has(f.id));
      expect(isCurrentResultSelected).toBe(false);

      selected.add(res2.files[0]!.id);
      expect(selected.size).toBe(2);
      expect(selected.has('FL-2048')).toBe(true);
      expect(selected.has('FL-2047')).toBe(true);
    });
  });
});
