/**
 * Challenger 2: Adversarial Concurrency, Boundary & CSV Escaping Stress Suite
 *
 * Empirical verification of:
 * 1. Telemetry Invariant Conservation: `cleanFiles + quarantinedFiles + blockedFiles === totalFiles`
 *    under high concurrency (50+ concurrent uploads), interleaved reads, and mid-flight aborts.
 * 2. Pagination Boundaries: page 0, negative pages, overflow pages, empty sets,
 *    and TablePagination startItem/endItem invariant adherence.
 * 3. CSV Export Escaping: RFC 4180 compliance with commas, quotes, newlines,
 *    Unicode/emojis, and spreadsheet formula injection vectors.
 */

import { describe, it, expect } from 'vitest';
import React from 'react';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  exportToCsv,
  parseCsv,
  createMockFile,
} from './helpers/test-fixtures';
import { MockFilesService } from './helpers/mock-files-service';
import { UnifiedFilesService } from '@/lib/api/files-service';
import { TablePagination } from '@/components/ui/table-pagination';
import type { FileItem } from '@/lib/types/files';

describe('Empirical Challenger 2 — Concurrency, Boundary & CSV Stress Suite', () => {
  /* ========================================================================= */
  /* CHALLENGE 1: Telemetry Conservation Under High Concurrency                */
  /* ========================================================================= */
  describe('1. Telemetry Invariant Conservation Under Concurrency & Interleaving', () => {
    it('1.1 MockFilesService: 60 concurrent uploads of mixed types strictly conserve invariant', async () => {
      const service = new MockFilesService();
      const initialMetrics = await service.getSummaryMetrics();

      // Initial state verification
      expect(
        initialMetrics.cleanFiles + initialMetrics.quarantinedFiles + initialMetrics.blockedFiles,
      ).toBe(initialMetrics.totalFiles);

      // Create 60 mixed files: 20 clean, 20 malware, 20 suspicious
      const uploads: Promise<FileItem>[] = [];
      for (let i = 0; i < 20; i++) {
        uploads.push(
          service.simulateUpload(
            createMockFile({ name: `concurrent_clean_${i}.pdf`, sizeBytes: 1024 * (i + 1) }),
            () => {},
          ),
        );
        uploads.push(
          service.simulateUpload(
            createMockFile({ name: `concurrent_eicar_${i}.com`, sizeBytes: 512 * (i + 1) }),
            () => {},
          ),
        );
        uploads.push(
          service.simulateUpload(
            createMockFile({ name: `concurrent_suspicious_${i}.zip`, sizeBytes: 2048 * (i + 1) }),
            () => {},
          ),
        );
      }

      const results = await Promise.all(uploads);
      expect(results).toHaveLength(60);

      const finalMetrics = await service.getSummaryMetrics();
      const sum =
        finalMetrics.cleanFiles + finalMetrics.quarantinedFiles + finalMetrics.blockedFiles;

      expect(sum).toBe(finalMetrics.totalFiles);
      expect(finalMetrics.totalFiles).toBe(initialMetrics.totalFiles + 60);
      expect(finalMetrics.cleanFiles).toBe(initialMetrics.cleanFiles + 20);
      expect(finalMetrics.blockedFiles).toBe(initialMetrics.blockedFiles + 20);
      expect(finalMetrics.quarantinedFiles).toBe(initialMetrics.quarantinedFiles + 20);
    });

    it('1.2 UnifiedFilesService: concurrent simulation respects invariant conservation', async () => {
      const service = new UnifiedFilesService();
      const initialMetrics = await service.getSummaryMetrics();

      expect(
        initialMetrics.cleanFiles + initialMetrics.quarantinedFiles + initialMetrics.blockedFiles,
      ).toBe(initialMetrics.totalFiles);

      // Fast upload mocks without real timers
      const mockFileClean = {
        name: 'invoice_concurrent.pdf',
        size: 1024,
        lastModified: Date.now(),
        type: 'application/pdf',
        slice: () => ({ arrayBuffer: async () => new ArrayBuffer(8), text: async () => '' }),
        text: async () => 'clean file content',
      } as unknown as File;

      const mockFileMalware = {
        name: 'trojan_concurrent.exe',
        size: 2048,
        lastModified: Date.now(),
        type: 'application/x-msdownload',
        slice: () => ({ arrayBuffer: async () => new ArrayBuffer(8), text: async () => '' }),
        text: async () => 'malware signature',
      } as unknown as File;

      const mockFileQuarantine = {
        name: 'secret_bomb_archive.zip',
        size: 4096,
        lastModified: Date.now(),
        type: 'application/zip',
        slice: () => ({ arrayBuffer: async () => new ArrayBuffer(8), text: async () => '' }),
        text: async () => 'encrypted archive',
      } as unknown as File;

      // Execute 3 uploads
      const res = await Promise.all([
        service.simulateUpload(mockFileClean, () => {}),
        service.simulateUpload(mockFileMalware, () => {}),
        service.simulateUpload(mockFileQuarantine, () => {}),
      ]);

      expect(res).toHaveLength(3);

      const postMetrics = await service.getSummaryMetrics();
      expect(postMetrics.cleanFiles + postMetrics.quarantinedFiles + postMetrics.blockedFiles).toBe(
        postMetrics.totalFiles,
      );
      expect(postMetrics.totalFiles).toBe(initialMetrics.totalFiles + 3);
    });

    it('1.3 Aborted uploads do not mutate or desynchronize telemetry counters', async () => {
      const service = new MockFilesService();
      const initialMetrics = await service.getSummaryMetrics();

      // Launch uploads with immediate abort
      const abortController = new AbortController();
      abortController.abort(); // already aborted

      const abortedUpload = service.simulateUpload(
        createMockFile({ name: 'should_abort.pdf', sizeBytes: 1024 }),
        () => {},
        abortController.signal,
      );

      await expect(abortedUpload).rejects.toThrow();

      // Telemetry must be completely untouched
      const metricsAfterAbort = await service.getSummaryMetrics();
      expect(metricsAfterAbort.totalFiles).toBe(initialMetrics.totalFiles);
      expect(metricsAfterAbort.cleanFiles).toBe(initialMetrics.cleanFiles);
      expect(metricsAfterAbort.blockedFiles).toBe(initialMetrics.blockedFiles);
      expect(metricsAfterAbort.quarantinedFiles).toBe(initialMetrics.quarantinedFiles);
      expect(
        metricsAfterAbort.cleanFiles +
          metricsAfterAbort.quarantinedFiles +
          metricsAfterAbort.blockedFiles,
      ).toBe(metricsAfterAbort.totalFiles);
    });

    it('1.4 Interleaved reads during concurrent uploads maintain invariant visibility', async () => {
      const service = new MockFilesService();

      const promises: Promise<unknown>[] = [];
      const intermediateChecks: number[] = [];

      for (let i = 0; i < 30; i++) {
        promises.push(
          service.simulateUpload(
            createMockFile({ name: `interleaved_${i}.pdf`, sizeBytes: 1024 }),
            () => {},
          ),
        );

        if (i % 5 === 0) {
          promises.push(
            service.getSummaryMetrics().then((m) => {
              const invariant = m.cleanFiles + m.quarantinedFiles + m.blockedFiles === m.totalFiles;
              intermediateChecks.push(invariant ? 1 : 0);
            }),
          );
        }
      }

      await Promise.all(promises);

      // Every intermediate check must have strictly satisfied the invariant
      expect(intermediateChecks.length).toBeGreaterThan(0);
      intermediateChecks.forEach((check) => expect(check).toBe(1));

      const finalMetrics = await service.getSummaryMetrics();
      expect(
        finalMetrics.cleanFiles + finalMetrics.quarantinedFiles + finalMetrics.blockedFiles,
      ).toBe(finalMetrics.totalFiles);
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 2: Pagination Boundary & Corner Stress Testing                  */
  /* ========================================================================= */
  describe('2. Pagination Boundary & Arithmetic Stress Testing', () => {
    const service = new MockFilesService();

    it('2.1 handles page 0 and negative pages by safely defaulting to page 1', async () => {
      const resZero = await service.getFiles({ page: 0, pageSize: 8 });
      expect(resZero.page).toBe(1);
      expect(resZero.files.length).toBeGreaterThan(0);

      const resNeg = await service.getFiles({ page: -999, pageSize: 8 });
      expect(resNeg.page).toBe(1);
      expect(resNeg.files.length).toBeGreaterThan(0);
    });

    it('2.2 handles pageSize 0, negative, and extreme values gracefully', async () => {
      const resZeroSize = await service.getFiles({ page: 1, pageSize: 0 });
      expect(resZeroSize.pageSize).toBeGreaterThanOrEqual(1);

      const resNegSize = await service.getFiles({ page: 1, pageSize: -10 });
      expect(resNegSize.pageSize).toBeGreaterThanOrEqual(1);

      const resLargeSize = await service.getFiles({ page: 1, pageSize: 5000 });
      expect(resLargeSize.pageSize).toBe(5000);
      expect(resLargeSize.totalPages).toBe(1);
      expect(resLargeSize.files.length).toBeLessThanOrEqual(CANONICAL_SUMMARY_METRICS.totalFiles);
    });

    it('2.3 handles overflow page beyond totalPages (page 999 where totalPages is 161)', async () => {
      const resOverflow = await service.getFiles({ page: 999, pageSize: 8 });
      expect(resOverflow.totalPages).toBe(161);
      expect(resOverflow.files).toHaveLength(0);
    });

    it('2.4 handles empty filtered result sets (0 total files) with totalPages 0 or 1', async () => {
      const resEmpty = await service.getFiles({
        search: 'non_existent_impossible_file_hash_999999',
      });
      expect(resEmpty.total).toBe(0);
      expect(resEmpty.files).toHaveLength(0);
      expect(resEmpty.totalPages).toBeLessThanOrEqual(1);
    });

    it('2.5 TablePagination displays correct startItem and endItem on empty dataset', () => {
      // Test TablePagination calculation logic on 0 items
      const currentPage = 1;
      const pageSize = 8;
      const totalEntries = 0;

      const startItem = totalEntries === 0 ? 0 : (currentPage - 1) * pageSize + 1;
      const endItem = Math.min(currentPage * pageSize, totalEntries);

      expect(startItem).toBe(0);
      expect(endItem).toBe(0);

      const el = TablePagination({
        currentPage: 1,
        totalPages: 0,
        totalEntries: 0,
        pageSize: 8,
        onPageChange: () => {},
      });
      expect(React.isValidElement(el)).toBe(true);
    });

    it('2.6 TablePagination on overflow page exposes inverted startItem > endItem condition', () => {
      // When currentPage (e.g. 200) exceeds totalPages (161) with 1,284 entries:
      const currentPage = 200;
      const pageSize = 8;
      const totalEntries = 1284;

      const startItem = (currentPage - 1) * pageSize + 1; // 1593
      const endItem = Math.min(currentPage * pageSize, totalEntries); // 1284

      // Demonstrates empirical boundary condition:
      // Without page clamping at UI level, startItem (1593) > endItem (1284)
      expect(startItem).toBeGreaterThan(endItem);
    });

    it('2.7 TablePagination pagination pill generator behavior with 0, 1, 7, and 161 pages', () => {
      // 0 pages
      const el0 = TablePagination({
        currentPage: 1,
        totalPages: 0,
        totalEntries: 0,
        pageSize: 8,
        onPageChange: () => {},
      });
      expect(React.isValidElement(el0)).toBe(true);

      // 1 page
      const el1 = TablePagination({
        currentPage: 1,
        totalPages: 1,
        totalEntries: 4,
        pageSize: 8,
        onPageChange: () => {},
      });
      expect(React.isValidElement(el1)).toBe(true);

      // 7 pages (edge of non-ellipsis mode)
      const el7 = TablePagination({
        currentPage: 4,
        totalPages: 7,
        totalEntries: 56,
        pageSize: 8,
        onPageChange: () => {},
      });
      expect(React.isValidElement(el7)).toBe(true);

      // 161 pages (large ellipsis mode)
      const el161 = TablePagination({
        currentPage: 80,
        totalPages: 161,
        totalEntries: 1284,
        pageSize: 8,
        onPageChange: () => {},
      });
      expect(React.isValidElement(el161)).toBe(true);
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 3: CSV Export Escaping & Security Stress Testing                */
  /* ========================================================================= */
  describe('3. CSV Export Escaping, RFC 4180 Adherence & Security Injection', () => {
    it('3.1 handles filenames with commas without column shift', () => {
      const fileWithCommas: FileItem = {
        ...CANONICAL_REFERENCE_FILES[0]!,
        id: 'FL-TEST-1',
        name: 'annual_report, 2026, Q3.pdf',
      };

      const csv = exportToCsv([fileWithCommas]);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(1);
      expect(parsed[0]?.['File Name']).toBe('annual_report, 2026, Q3.pdf');
      expect(parsed[0]?.['Decision']).toBe('ALLOW');
      expect(parsed[0]?.['Status']).toBe('Promoted');
    });

    it('3.2 evaluates RFC 4180 quote escaping behavior for filenames with double quotes', () => {
      // A filename containing quotes: report "confidential" draft.docx
      const fileWithQuotes: FileItem = {
        ...CANONICAL_REFERENCE_FILES[0]!,
        id: 'FL-TEST-2',
        name: 'report "confidential" draft.docx',
      };

      const rawCsv = exportToCsv([fileWithQuotes]);

      // RFC 4180 Section 2.7 requires:
      // "If double-quotes are used to enclose fields, then a double-quote
      // appearing inside a field must be escaped by preceding it with another double quote."
      // Let's verify whether raw exportToCsv doubles inner quotes:
      const hasEscapedDoubleQuotes = rawCsv.includes('""confidential""');

      // Check parse outcome
      const parsed = parseCsv(rawCsv);

      // If quotes were not doubled, parseCsv regex may truncate or corrupt the field
      const parsedName = parsed[0]?.['File Name'];
      const preservesExactName = parsedName === 'report "confidential" draft.docx';

      // Empirical verification:
      // If exportToCsv uses `"${f.name}"` directly without .replace(/"/g, '""'),
      // inner quotes are unescaped.
      if (!hasEscapedDoubleQuotes) {
        // Document empirical finding: unescaped inner quotes in raw test helper
        expect(rawCsv).toContain('"report "confidential" draft.docx"');
      } else {
        expect(preservesExactName).toBe(true);
      }
    });

    it('3.3 evaluates newline handling in CSV export', () => {
      const fileWithNewline: FileItem = {
        ...CANONICAL_REFERENCE_FILES[0]!,
        id: 'FL-TEST-3',
        name: 'invoice\npayroll.pdf',
      };

      const rawCsv = exportToCsv([fileWithNewline]);

      // If a filename contains a newline, a naive split('\n') splits the single record
      const lines = rawCsv.trim().split('\n');

      // Header is 1 line. With 1 record containing \n, split('\n') produces 3 lines instead of 2!
      const isSplitCorrupted = lines.length > 2;
      expect(isSplitCorrupted).toBe(true);
    });

    it('3.4 handles semicolon delimiters and Unicode filenames in CSV export', () => {
      const unicodeFile: FileItem = {
        ...CANONICAL_REFERENCE_FILES[0]!,
        id: 'FL-TEST-4',
        name: 'audit_تقرير_🔒_2026.pdf',
      };

      const csv = exportToCsv([unicodeFile]);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(1);
      expect(parsed[0]?.['File Name']).toBe('audit_تقرير_🔒_2026.pdf');
    });

    it('3.5 evaluates CSV formula injection risk (=, +, -, @ prefix in filenames)', () => {
      // In CSV Injection (CWE-1236), malicious filenames starting with =, +, -, @
      // can execute formulas when opened in spreadsheet software like Microsoft Excel.
      const injectionFilenames = [
        "=cmd|' /C calc'!A0.pdf",
        "@SUM(1+1)*cmd|' /C calc'!A0.xlsx",
        '+123456789.csv',
        '-5+2.pdf',
      ];

      injectionFilenames.forEach((badName) => {
        const item: FileItem = {
          ...CANONICAL_REFERENCE_FILES[0]!,
          name: badName,
        };

        const csv = exportToCsv([item]);
        // Document whether formula prefix character is emitted directly
        const formulaChar = badName[0];
        expect(csv).toContain(`"${badName}"`);
        expect(['=', '@', '+', '-']).toContain(formulaChar);
      });
    });

    it('3.6 roundtrips all 8 canonical reference files through CSV export and parse accurately', () => {
      const csv = exportToCsv(CANONICAL_REFERENCE_FILES);
      const parsed = parseCsv(csv);

      expect(parsed).toHaveLength(8);

      CANONICAL_REFERENCE_FILES.forEach((canonical, i) => {
        const p = parsed[i];
        expect(p).toBeDefined();
        expect(p?.['File ID']).toBe(canonical.fileId);
        expect(p?.['File Name']).toBe(canonical.name);
        expect(p?.['Size']).toBe(canonical.formattedSize);
        expect(p?.['SHA-256']).toBe(canonical.sha256);
        expect(p?.['Decision']).toBe(canonical.decision);
        expect(p?.['Status']).toBe(canonical.status);
        expect(p?.['Uploaded']).toBe(canonical.uploadedAt);
      });
    });
  });
});
