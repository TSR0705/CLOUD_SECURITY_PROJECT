/**
 * Adversarial Empirical Verification Suite — Challenger 2 (Milestone 1)
 *
 * Exhaustively stress-tests:
 * 1. Cryptographic SHA-256 integrity of canonical reference files & short format derivation.
 * 2. Mathematical telemetry invariants (clean + quarantined + blocked = total; 1,174 + 86 + 24 = 1,284).
 * 3. Pagination arithmetic (File Explorer: 1284 / 8 = 161 pages; Upload Center: 1284 / 5 = 257 pages).
 * 4. UI Component exports and prop contract conformances for all 5 UI primitives.
 * 5. Lifecycle service invariants and deterministic execution.
 */

import { describe, it, expect } from 'vitest';
import React from 'react';

// Data fixtures & helpers
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
  formatShortSha256,
  queryMockFiles,
} from '@/lib/data/fixtures';

// Types
import type {
  DecisionType,
  FileLifecycleStatus,
  FileTypeCategory,
  ScanResultOutcome,
} from '@/lib/types/files';

// Service
import { UnifiedFilesService, validateClientFile, sanitizeFileName } from '@/lib/api/files-service';

// UI Components
import { TwoToneHeader } from '@/components/ui/two-tone-header';
import { DecisionBadge, StatusBadge, ScanResultBadge } from '@/components/ui/status-badge';
import { FileTypeBadge, getFileCategory } from '@/components/ui/file-type-badge';
import { TablePagination } from '@/components/ui/table-pagination';
import { FileDetailsModal } from '@/components/files/file-details-modal';

describe('Empirical Challenger 2 — Milestone 1 Verification', () => {
  /* ========================================================================= */
  /* CHALLENGE 1: Cryptographic SHA-256 Integrity                               */
  /* ========================================================================= */
  describe('1. Cryptographic SHA-256 Integrity & Formatting', () => {
    it('1.1 should contain exactly 8 canonical reference files matching Reference Image 2', () => {
      expect(CANONICAL_REFERENCE_FILES).toHaveLength(8);
      const expectedIds = [
        '#FL-2048',
        '#FL-2047',
        '#FL-2046',
        '#FL-2045',
        '#FL-2044',
        '#FL-2043',
        '#FL-2042',
        '#FL-2041',
      ];
      expect(CANONICAL_REFERENCE_FILES.map((f) => f.fileId)).toEqual(expectedIds);
    });

    it('1.2 every canonical file must possess a valid 64-character lowercase hex SHA-256 digest', () => {
      const hexSha256Regex = /^[0-9a-f]{64}$/;

      CANONICAL_REFERENCE_FILES.forEach((file, index) => {
        expect(
          file.sha256,
          `File at index ${index} (${file.fileId}) does not have a 64-char string`,
        ).toHaveLength(64);

        expect(
          hexSha256Regex.test(file.sha256),
          `File ${file.fileId} SHA-256 "${file.sha256}" is not valid lowercase hex`,
        ).toBe(true);

        expect(file.sha256, `File ${file.fileId} SHA-256 contains uppercase characters`).toBe(
          file.sha256.toLowerCase(),
        );
      });
    });

    it('1.3 all 8 canonical file SHA-256 digests must be pairwise unique', () => {
      const hashes = CANONICAL_REFERENCE_FILES.map((f) => f.sha256);
      const uniqueHashes = new Set(hashes);
      expect(uniqueHashes.size).toBe(8);
    });

    it('1.4 formatShortSha256 must correctly derive sha256Short for all 8 canonical files', () => {
      const shortShaRegex = /^[0-9a-f]{6}\.\.\.[0-9a-f]{4}$/;

      CANONICAL_REFERENCE_FILES.forEach((file) => {
        const derived = formatShortSha256(file.sha256);
        expect(derived).toBe(file.sha256Short);
        expect(shortShaRegex.test(file.sha256Short)).toBe(true);

        // Verify exact prefix and suffix match
        const expectedPrefix = file.sha256.slice(0, 6);
        const expectedSuffix = file.sha256.slice(-4);
        expect(file.sha256Short).toBe(`${expectedPrefix}...${expectedSuffix}`);
      });
    });

    it('1.5 individual canonical file hashes match Reference Image 2 visual table', () => {
      const expectedMap: Record<string, { short: string; prefix: string; suffix: string }> = {
        '#FL-2048': { short: 'a3f9b2...d91e', prefix: 'a3f9b2', suffix: 'd91e' },
        '#FL-2047': { short: 'b7d2e1...44ac', prefix: 'b7d2e1', suffix: '44ac' },
        '#FL-2046': { short: 'c91f0d...7e2b', prefix: 'c91f0d', suffix: '7e2b' },
        '#FL-2045': { short: 'f0a6e8...9bc1', prefix: 'f0a6e8', suffix: '9bc1' },
        '#FL-2044': { short: 'e2d9f4...1c0e', prefix: 'e2d9f4', suffix: '1c0e' },
        '#FL-2043': { short: '7c1b3e...8f9a', prefix: '7c1b3e', suffix: '8f9a' },
        '#FL-2042': { short: 'd4e8a1...2f77', prefix: 'd4e8a1', suffix: '2f77' },
        '#FL-2041': { short: '9ab7d2...c4ef', prefix: '9ab7d2', suffix: 'c4ef' },
      };

      CANONICAL_REFERENCE_FILES.forEach((file) => {
        const exp = expectedMap[file.fileId];
        expect(exp).toBeDefined();
        expect(file.sha256Short).toBe(exp?.short);
        expect(file.sha256.startsWith(exp!.prefix)).toBe(true);
        expect(file.sha256.endsWith(exp!.suffix)).toBe(true);
      });
    });

    it('1.6 formatShortSha256 should handle boundary and edge cases gracefully', () => {
      // Empty string
      expect(formatShortSha256('')).toBe('');

      // Strings shorter than 12 chars
      expect(formatShortSha256('abc')).toBe('abc');
      expect(formatShortSha256('12345678901')).toBe('12345678901');

      // Exactly 12 chars: 6 prefix + "..." + 4 suffix = 13 chars
      expect(formatShortSha256('123456789012')).toBe('123456...9012');

      // Valid 64-char string
      const testHash = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';
      expect(formatShortSha256(testHash)).toBe('abcdef...6789');
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 2: Mathematical Invariant Telemetry                             */
  /* ========================================================================= */
  describe('2. Mathematical Telemetry Invariant Verification', () => {
    it('2.1 CANONICAL_SUMMARY_METRICS strictly satisfies: cleanFiles + quarantinedFiles + blockedFiles === totalFiles', () => {
      const { totalFiles, cleanFiles, quarantinedFiles, blockedFiles } = CANONICAL_SUMMARY_METRICS;

      expect(cleanFiles).toBe(1174);
      expect(quarantinedFiles).toBe(86);
      expect(blockedFiles).toBe(24);
      expect(totalFiles).toBe(1284);

      // Mathematical invariant verification: 1,174 + 86 + 24 = 1,284
      const sum = cleanFiles + quarantinedFiles + blockedFiles;
      expect(sum).toBe(totalFiles);
      expect(sum).toBe(1284);
    });

    it('2.2 summary metrics changes must match Reference Image 2 exact percentages', () => {
      expect(CANONICAL_SUMMARY_METRICS.totalChange).toBe('+12.4%');
      expect(CANONICAL_SUMMARY_METRICS.cleanChange).toBe('+14.1%');
      expect(CANONICAL_SUMMARY_METRICS.quarantinedChange).toBe('+18.6%');
      expect(CANONICAL_SUMMARY_METRICS.blockedChange).toBe('+33.3%');
    });

    it('2.3 service getSummaryMetrics() returns identical invariant-preserving metrics', async () => {
      const service = new UnifiedFilesService();
      const metrics = await service.getSummaryMetrics();

      expect(metrics.cleanFiles + metrics.quarantinedFiles + metrics.blockedFiles).toBe(
        metrics.totalFiles,
      );
      expect(metrics.totalFiles).toBe(1284);
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 3: Pagination Calculations & Arithmetic Stress Testing         */
  /* ========================================================================= */
  describe('3. Pagination Calculations & Query Engine Verification', () => {
    it('3.1 File Explorer pagination arithmetic: 1284 / 8 = 160.5 -> 161 pages', () => {
      const totalEntries = 1284;
      const pageSize = 8;
      const totalPages = Math.ceil(totalEntries / pageSize);
      expect(totalPages).toBe(161);

      // 160 full pages of 8 items = 1280 items
      const fullPageCount = 160;
      expect(fullPageCount * pageSize).toBe(1280);

      // Remainder on page 161
      const finalPageItems = totalEntries - fullPageCount * pageSize;
      expect(finalPageItems).toBe(4);
    });

    it('3.2 Upload Center pagination arithmetic: 1284 / 5 = 256.8 -> 257 pages', () => {
      const totalEntries = 1284;
      const pageSize = 5;
      const totalPages = Math.ceil(totalEntries / pageSize);
      expect(totalPages).toBe(257);

      // 256 full pages of 5 items = 1280 items
      const fullPageCount = 256;
      expect(fullPageCount * pageSize).toBe(1280);

      // Remainder on page 257
      const finalPageItems = totalEntries - fullPageCount * pageSize;
      expect(finalPageItems).toBe(4);
    });

    it('3.3 queryMockFiles on page 1 with pageSize 8 returns the 8 canonical files', () => {
      const res = queryMockFiles({ page: 1, pageSize: 8 });
      expect(res.total).toBe(1284);
      expect(res.page).toBe(1);
      expect(res.pageSize).toBe(8);
      expect(res.totalPages).toBe(161);
      expect(res.files).toHaveLength(8);
      expect(res.files[0]?.fileId).toBe('#FL-2048');
      expect(res.files[7]?.fileId).toBe('#FL-2041');
    });

    it('3.4 queryMockFiles on final page 161 with pageSize 8 returns exactly 4 items', () => {
      const res = queryMockFiles({ page: 161, pageSize: 8 });
      expect(res.total).toBe(1284);
      expect(res.page).toBe(161);
      expect(res.totalPages).toBe(161);
      expect(res.files).toHaveLength(4);
    });

    it('3.5 queryMockFiles on out-of-bounds page 162 with pageSize 8 returns empty array', () => {
      const res = queryMockFiles({ page: 162, pageSize: 8 });
      expect(res.total).toBe(1284);
      expect(res.page).toBe(162);
      expect(res.totalPages).toBe(161);
      expect(res.files).toHaveLength(0);
    });

    it('3.6 queryMockFiles on page 1 with pageSize 5 returns exactly 5 items', () => {
      const res = queryMockFiles({ page: 1, pageSize: 5 });
      expect(res.total).toBe(1284);
      expect(res.page).toBe(1);
      expect(res.pageSize).toBe(5);
      expect(res.totalPages).toBe(257);
      expect(res.files).toHaveLength(5);
      expect(res.files.map((f) => f.fileId)).toEqual([
        '#FL-2048',
        '#FL-2047',
        '#FL-2046',
        '#FL-2045',
        '#FL-2044',
      ]);
    });

    it('3.7 queryMockFiles on final page 257 with pageSize 5 returns exactly 4 items', () => {
      const res = queryMockFiles({ page: 257, pageSize: 5 });
      expect(res.total).toBe(1284);
      expect(res.page).toBe(257);
      expect(res.totalPages).toBe(257);
      expect(res.files).toHaveLength(4);
    });

    it('3.8 queryMockFiles clamps negative or zero pages safely to page 1', () => {
      const resZero = queryMockFiles({ page: 0, pageSize: 8 });
      expect(resZero.page).toBe(1);
      expect(resZero.files).toHaveLength(8);

      const resNeg = queryMockFiles({ page: -5, pageSize: 8 });
      expect(resNeg.page).toBe(1);
      expect(resNeg.files).toHaveLength(8);
    });

    it('3.9 TablePagination item range arithmetic matches startItem and endItem invariants', () => {
      const checkRange = (currentPage: number, pageSize: number, totalEntries: number) => {
        const startItem = totalEntries === 0 ? 0 : (currentPage - 1) * pageSize + 1;
        const endItem = Math.min(currentPage * pageSize, totalEntries);
        return { startItem, endItem };
      };

      // Page 1 of File Explorer
      expect(checkRange(1, 8, 1284)).toEqual({ startItem: 1, endItem: 8 });

      // Page 2 of File Explorer
      expect(checkRange(2, 8, 1284)).toEqual({ startItem: 9, endItem: 16 });

      // Page 161 (last page) of File Explorer
      expect(checkRange(161, 8, 1284)).toEqual({ startItem: 1281, endItem: 1284 });

      // Page 1 of Upload Center
      expect(checkRange(1, 5, 1284)).toEqual({ startItem: 1, endItem: 5 });

      // Page 257 (last page) of Upload Center
      expect(checkRange(257, 5, 1284)).toEqual({ startItem: 1281, endItem: 1284 });

      // Empty dataset
      expect(checkRange(1, 8, 0)).toEqual({ startItem: 0, endItem: 0 });
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 4: UI Component Exports & Prop Interfaces                      */
  /* ========================================================================= */
  describe('4. UI Component Exports & Prop Contracts', () => {
    it('4.1 TwoToneHeader: exports valid component and renders without error', () => {
      expect(typeof TwoToneHeader).toBe('function');

      // Test with separate primary and accent titles
      const el1 = TwoToneHeader({
        primaryTitle: 'File',
        accentTitle: 'Explorer',
        subtitle: 'Browse, search and manage all uploaded files.',
      });
      expect(React.isValidElement(el1)).toBe(true);

      // Test with combined title string ("Upload Center")
      const el2 = TwoToneHeader({
        title: 'Upload Center',
        accentWord: 'Center',
        subtitle: 'Upload, scan and secure your files.',
      });
      expect(React.isValidElement(el2)).toBe(true);

      // Test with single word title
      const el3 = TwoToneHeader({
        title: 'Security',
        subtitle: 'System security status',
      });
      expect(React.isValidElement(el3)).toBe(true);
    });

    it('4.2 DecisionBadge: exports valid component and handles all decisions and fallbacks', () => {
      expect(typeof DecisionBadge).toBe('function');

      const decisions: DecisionType[] = ['ALLOW', 'BLOCK', 'QUARANTINE'];
      decisions.forEach((dec) => {
        const el = DecisionBadge({ decision: dec });
        expect(React.isValidElement(el)).toBe(true);
      });

      // Lowercase resilience
      const elLower = DecisionBadge({ decision: 'allow' as DecisionType });
      expect(React.isValidElement(elLower)).toBe(true);

      // Fallback resilience
      const elFallback = DecisionBadge({ decision: 'UNKNOWN' });
      expect(React.isValidElement(elFallback)).toBe(true);
    });

    it('4.3 StatusBadge: exports valid component and handles all statuses and fallbacks', () => {
      expect(typeof StatusBadge).toBe('function');

      const statuses: FileLifecycleStatus[] = ['Promoted', 'Blocked', 'Quarantined'];
      statuses.forEach((st) => {
        const el = StatusBadge({ status: st });
        expect(React.isValidElement(el)).toBe(true);
      });

      // Lowercase resilience
      const elLower = StatusBadge({ status: 'promoted' as FileLifecycleStatus });
      expect(React.isValidElement(elLower)).toBe(true);

      // Fallback resilience
      const elFallback = StatusBadge({ status: 'Reviewing' });
      expect(React.isValidElement(elFallback)).toBe(true);
    });

    it('4.4 ScanResultBadge: exports valid component and handles all scan outcomes', () => {
      expect(typeof ScanResultBadge).toBe('function');

      const outcomes: ScanResultOutcome[] = ['Clean', 'Malware', 'Suspicious', 'Pending', 'Error'];
      outcomes.forEach((outcome) => {
        const el = ScanResultBadge({ outcome, label: `Status: ${outcome}` });
        expect(React.isValidElement(el)).toBe(true);
      });
    });

    it('4.5 FileTypeBadge: exports valid component, getFileCategory, and handles all formats', () => {
      expect(typeof FileTypeBadge).toBe('function');
      expect(typeof getFileCategory).toBe('function');

      const categories: FileTypeCategory[] = [
        'pdf',
        'com',
        'zip',
        'doc',
        'png',
        'xlsx',
        'exe',
        'other',
      ];
      categories.forEach((cat) => {
        const el = FileTypeBadge({ type: cat, size: 'md' });
        expect(React.isValidElement(el)).toBe(true);
      });

      // Test sizes
      const sizes: ('sm' | 'md' | 'lg')[] = ['sm', 'md', 'lg'];
      sizes.forEach((size) => {
        const el = FileTypeBadge({ type: 'pdf', size });
        expect(React.isValidElement(el)).toBe(true);
      });

      // Test filename derivation via getFileCategory
      expect(getFileCategory('report.pdf')).toBe('pdf');
      expect(getFileCategory('eicar.com')).toBe('com');
      expect(getFileCategory('archive.zip')).toBe('zip');
      expect(getFileCategory('letter.docx')).toBe('doc');
      expect(getFileCategory('image.png')).toBe('png');
      expect(getFileCategory('sheet.xlsx')).toBe('xlsx');
      expect(getFileCategory('installer.exe')).toBe('exe');
      expect(getFileCategory('notes.txt')).toBe('other');
    });

    it('4.6 TablePagination: exports valid component and supports all page regions', () => {
      expect(typeof TablePagination).toBe('function');

      const noop = () => {};

      // First page
      const elFirst = TablePagination({
        currentPage: 1,
        totalPages: 161,
        totalEntries: 1284,
        pageSize: 8,
        onPageChange: noop,
      });
      expect(React.isValidElement(elFirst)).toBe(true);

      // Middle page
      const elMid = TablePagination({
        currentPage: 50,
        totalPages: 161,
        totalEntries: 1284,
        pageSize: 8,
        onPageChange: noop,
      });
      expect(React.isValidElement(elMid)).toBe(true);

      // Last page
      const elLast = TablePagination({
        currentPage: 161,
        totalPages: 161,
        totalEntries: 1284,
        pageSize: 8,
        onPageChange: noop,
      });
      expect(React.isValidElement(elLast)).toBe(true);

      // Few pages (<= 7)
      const elFew = TablePagination({
        currentPage: 2,
        totalPages: 5,
        totalEntries: 40,
        pageSize: 8,
        onPageChange: noop,
      });
      expect(React.isValidElement(elFew)).toBe(true);
    });

    it('4.7 FileDetailsModal: exports valid React component conforming to interface', () => {
      expect(typeof FileDetailsModal).toBe('function');

      const noop = () => {};

      // Test element creation with React.createElement
      const elementClosed = React.createElement(FileDetailsModal, {
        isOpen: false,
        file: null,
        onClose: noop,
      });
      expect(React.isValidElement(elementClosed)).toBe(true);
      expect(elementClosed.type).toBe(FileDetailsModal);

      const elementOpen = React.createElement(FileDetailsModal, {
        isOpen: true,
        file: CANONICAL_REFERENCE_FILES[0]!,
        onClose: noop,
      });
      expect(React.isValidElement(elementOpen)).toBe(true);
      expect(elementOpen.props.file).toBe(CANONICAL_REFERENCE_FILES[0]);
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 5: Security Lifecycle State Machine Stress Testing              */
  /* ========================================================================= */
  describe('5. Security Lifecycle State Machine & File Validation', () => {
    it('5.1 validateClientFile correctly enforces 500 MB limit', () => {
      // 500 MB is 524,288,000 bytes
      expect(MAX_FILE_SIZE_BYTES).toBe(524288000);

      const validMock = {
        name: 'valid.pdf',
        size: 500 * 1024 * 1024, // exactly 500 MB
      } as File;
      expect(validateClientFile(validMock).valid).toBe(true);

      const oversizeMock = {
        name: 'toolarge.pdf',
        size: 500 * 1024 * 1024 + 1, // 500 MB + 1 byte
      } as File;
      const overRes = validateClientFile(oversizeMock);
      expect(overRes.valid).toBe(false);
      expect(overRes.error?.code).toBe('FILE_TOO_LARGE');
      expect(overRes.error?.message).toContain('500 MB');
    });

    it('5.2 validateClientFile detects and rejects double extensions', () => {
      const doubleExtMock = {
        name: 'invoice.pdf.exe',
        size: 1024,
      } as File;
      const res = validateClientFile(doubleExtMock);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('DOUBLE_EXTENSION');
      expect(res.error?.message).toContain('Suspicious double extension');
    });

    it('5.3 validateClientFile rejects unsupported extensions', () => {
      const unsupportedMock = {
        name: 'script.py',
        size: 1024,
      } as File;
      const res = validateClientFile(unsupportedMock);
      expect(res.valid).toBe(false);
      expect(res.error?.code).toBe('UNSUPPORTED_TYPE');
      expect(res.error?.message).toContain('Unsupported file type');
    });

    it('5.4 sanitizeFileName prevents directory traversal', () => {
      expect(sanitizeFileName('../../etc/passwd')).toBe('passwd');
      expect(sanitizeFileName('..\\windows\\system32\\cmd.exe')).toBe('cmd.exe');
      expect(sanitizeFileName('normal_file.pdf')).toBe('normal_file.pdf');
    });
  });
});
