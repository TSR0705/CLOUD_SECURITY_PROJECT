/**
 * Tier 4: Real-World Security Workload Scenarios E2E Test Suite
 *
 * Exercises comprehensive, end-to-end security lifecycle scenarios using
 * the production UnifiedFilesService and canonical fixtures:
 * 1. Clean Invoice Ingestion Flow (Upload -> Quarantine -> Scan -> Decision -> Promote -> ALLOW)
 * 2. Malware Defense & Quarantine Flow (EICAR payload -> BLOCK -> Quarantine storage zone)
 * 3. Suspicious Archive Triage Flow (Suspicious heuristics -> QUARANTINE -> Forensic details)
 * 4. Security Admin Audit Investigation Flow (Search by SHA-256 -> Metadata inspection -> CSV export)
 * 5. High-Volume File Management & Batch Export Flow (Multi-page browsing, compound filters, batch export)
 * 6. Clean ZIP Archive Ingestion (Clean .zip files allowed, not unconditionally quarantined)
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import {
  createMockFile,
  createSyntheticFiles,
  exportToCsv,
  parseCsv,
  TEST_FILE_SCENARIOS,
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
} from './helpers/test-fixtures';
import {
  UnifiedFilesService,
  validateClientFile,
  type UploadProgress,
} from '@/lib/api/files-service';
import type { FileItem, PipelineStage } from '@/lib/types/files';

describe('Tier 4: Real-World Security Workload Scenarios', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  // ==========================================================================
  // Scenario 1: Clean Invoice Ingestion Flow
  // ==========================================================================
  describe('Scenario 1: Clean Invoice Ingestion Flow', () => {
    it('should complete full end-to-end ingestion: validate, stream 5 stages, emit ALLOW, update Recent Uploads, and increment clean files KPI', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));

      // Step 1: Pre-condition inspection
      const initialMetrics = await service.getSummaryMetrics();
      const initialClean = initialMetrics.cleanFiles; // 1,174
      const initialTotal = initialMetrics.totalFiles; // 1,284
      const initialRecent = await service.getRecentUploads(5);

      // Step 2: User drops valid invoice.pdf (2.4 MB)
      const invoiceFile = createMockFile({
        name: 'invoice_nov2026.pdf',
        sizeBytes: 2516582, // 2.4 MB
        mimeType: 'application/pdf',
      });

      // Step 3: Client-side validation
      const validation = validateClientFile(invoiceFile);
      expect(validation.valid).toBe(true);
      expect(validation.error).toBeUndefined();

      // Step 4: 5-Stage horizontal pipeline streaming
      const telemetryTimeline: Array<{ stage: PipelineStage; percentage: number; text: string }> =
        [];

      const uploadPromise = service.simulateUpload(invoiceFile, (p: UploadProgress) => {
        telemetryTimeline.push({
          stage: p.stage,
          percentage: p.percentage,
          text: p.statusText,
        });
      });
      await vi.runAllTimersAsync();
      const resultItem = await uploadPromise;

      // Verify all 5 stages fired in sequence
      const stagesSeen = telemetryTimeline.map((t) => t.stage);
      expect(stagesSeen).toContain('upload');
      expect(stagesSeen).toContain('quarantine');
      expect(stagesSeen).toContain('scan');
      expect(stagesSeen).toContain('decision');
      expect(stagesSeen).toContain('promote');
      expect(telemetryTimeline[telemetryTimeline.length - 1]!.percentage).toBe(100);

      // Step 5: Security Decision and Status
      expect(resultItem.decision).toBe('ALLOW');
      expect(resultItem.status).toBe('Promoted');
      expect(resultItem.storageZone).toBe('clean');
      expect(resultItem.scanResult.outcome).toBe('Clean');
      expect(resultItem.scanResult.engineDetails).toContain('ClamAV');

      // Step 6: Recent Uploads Table Card updated (prepended at index 0)
      const updatedRecent = await service.getRecentUploads(5);
      expect(updatedRecent.uploads[0]!.id).toBe(resultItem.id);
      expect(updatedRecent.uploads[0]!.name).toBe('invoice_nov2026.pdf');
      expect(updatedRecent.uploads[0]!.decision).toBe('ALLOW');
      expect(updatedRecent.uploads[0]!.status).toBe('Promoted');
      expect(updatedRecent.total).toBe(initialTotal + 1);

      // Verify previous first item is shifted to index 1
      expect(updatedRecent.uploads[1]!.id).toBe(initialRecent.uploads[0]!.id);

      // Step 7: Neon-lime summary metrics card updated
      const updatedMetrics = await service.getSummaryMetrics();
      expect(updatedMetrics.cleanFiles).toBe(initialClean + 1); // 1,174 -> 1,175
      expect(updatedMetrics.totalFiles).toBe(initialTotal + 1); // 1,284 -> 1,285
      expect(updatedMetrics.quarantinedFiles).toBe(initialMetrics.quarantinedFiles); // Unchanged 86
      expect(updatedMetrics.blockedFiles).toBe(initialMetrics.blockedFiles); // Unchanged 24

      // Step 8: File Explorer search verification
      const explorerSearch = await service.getFiles({ search: resultItem.id });
      expect(explorerSearch.files).toHaveLength(1);
      expect(explorerSearch.files[0]!.id).toBe(resultItem.id);
      vi.useRealTimers();
    });
  });

  // ==========================================================================
  // Scenario 2: Malware Defense & Quarantine Flow
  // ==========================================================================
  describe('Scenario 2: Malware Defense & Quarantine Flow', () => {
    it('should detect EICAR payload, stream pipeline, trigger BLOCK decision, isolate in quarantine zone, and increment blocked KPI', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));

      // Step 1: Baseline metrics
      const baselineMetrics = await service.getSummaryMetrics();
      const baselineBlocked = baselineMetrics.blockedFiles; // 24
      const baselineTotal = baselineMetrics.totalFiles; // 1,284

      // Step 2: User uploads EICAR test string file
      const eicarFile = TEST_FILE_SCENARIOS.malwareEicar();

      // Step 3: Client validation passes (supported extension .com)
      const validation = validateClientFile(eicarFile);
      expect(validation.valid).toBe(true);

      // Step 4: Pipeline execution
      const stageHistory: PipelineStage[] = [];
      const uploadPromise = service.simulateUpload(eicarFile, (p) => {
        stageHistory.push(p.stage);
      });
      await vi.runAllTimersAsync();
      const blockedItem = await uploadPromise;

      // Pipeline streamed through stages
      expect(stageHistory).toContain('upload');
      expect(stageHistory).toContain('quarantine');
      expect(stageHistory).toContain('scan');
      expect(stageHistory).toContain('decision');
      expect(stageHistory).not.toContain('promote'); // Blocked files never promoted

      // Step 5: Verification of Block decision and isolation
      expect(blockedItem.decision).toBe('BLOCK');
      expect(blockedItem.status).toBe('Blocked');
      expect(blockedItem.storageZone).toBe('quarantine');
      expect(blockedItem.scanResult.outcome).toBe('Malware');
      expect(blockedItem.scanResult.label).toContain('Malware (EICAR)');
      expect(blockedItem.scanResult.severity).toBe('CRITICAL');

      // Step 6: Recent Uploads reflects BLOCK badge
      const recent = await service.getRecentUploads(5);
      expect(recent.uploads[0]!.id).toBe(blockedItem.id);
      expect(recent.uploads[0]!.decision).toBe('BLOCK');
      expect(recent.uploads[0]!.status).toBe('Blocked');

      // Step 7: Blocked Files KPI count incremented (24 -> 25)
      const finalMetrics = await service.getSummaryMetrics();
      expect(finalMetrics.blockedFiles).toBe(baselineBlocked + 1); // 24 -> 25
      expect(finalMetrics.totalFiles).toBe(baselineTotal + 1); // 1,284 -> 1,285
      expect(finalMetrics.cleanFiles).toBe(baselineMetrics.cleanFiles); // Clean untouched (1,174)
      expect(finalMetrics.quarantinedFiles).toBe(baselineMetrics.quarantinedFiles); // Quarantined untouched (86)
      vi.useRealTimers();
    });
  });

  // ==========================================================================
  // Scenario 3: Suspicious Archive Triage Flow
  // ==========================================================================
  describe('Scenario 3: Suspicious Archive Triage Flow', () => {
    it('should ingest suspicious archive, trigger QUARANTINE decision, isolate payload, and display threat heuristics in details modal', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));

      // Step 1: Pre-condition inspection
      const initialMetrics = await service.getSummaryMetrics();
      const initialQuarantined = initialMetrics.quarantinedFiles; // 86

      // Step 2: User uploads suspicious zip archive (48.9 MB)
      const suspiciousArchive = createMockFile({
        name: 'suspicious-locked-archive.zip',
        sizeBytes: 51275366, // 48.9 MB
        mimeType: 'application/zip',
      });

      // Step 3: Client validation passes (zip is supported, size < 500 MB)
      const validation = validateClientFile(suspiciousArchive);
      expect(validation.valid).toBe(true);

      // Step 4: Pipeline execution
      const stageTelemetry: UploadProgress[] = [];
      const uploadPromise = service.simulateUpload(suspiciousArchive, (p) => {
        stageTelemetry.push(p);
      });
      await vi.runAllTimersAsync();
      const quarantinedItem = await uploadPromise;

      // Step 5: Verification of Quarantine decision
      expect(quarantinedItem.decision).toBe('QUARANTINE');
      expect(quarantinedItem.status).toBe('Quarantined');
      expect(quarantinedItem.storageZone).toBe('quarantine');
      expect(quarantinedItem.scanResult.outcome).toBe('Suspicious');
      expect(quarantinedItem.scanResult.label).toBe('Suspicious Archive');
      expect(quarantinedItem.scanResult.engineDetails).toContain('ArchiveAnalyzer');
      expect(quarantinedItem.scanResult.severity).toBe('MEDIUM');

      // Step 6: Quarantined KPI count increments from 86 to 87
      const updatedMetrics = await service.getSummaryMetrics();
      expect(updatedMetrics.quarantinedFiles).toBe(initialQuarantined + 1); // 86 -> 87
      expect(updatedMetrics.cleanFiles).toBe(initialMetrics.cleanFiles);
      expect(updatedMetrics.blockedFiles).toBe(initialMetrics.blockedFiles);

      // Step 7: User inspects threat heuristics via Detail View
      const fetchedDetails = await service.getFileById(quarantinedItem.id);
      expect(fetchedDetails).not.toBeNull();
      expect(fetchedDetails?.name).toBe('suspicious-locked-archive.zip');
      expect(fetchedDetails?.scanResult.label).toBe('Suspicious Archive');
      expect(fetchedDetails?.storageZone).toBe('quarantine');
      vi.useRealTimers();
    });
  });

  // ==========================================================================
  // Scenario 4: Security Admin Audit Investigation Flow
  // ==========================================================================
  describe('Scenario 4: Security Admin Audit Investigation Flow', () => {
    it('should allow admin to locate quarantined incident by short SHA-256, inspect forensic metadata, and export verified CSV audit record', async () => {
      // Step 1: Admin searches for short SHA-256 "c91f0d" with status="Quarantined"
      const searchRes = await service.getFiles({
        search: 'c91f0d',
        status: 'Quarantined',
      });

      // Verify exact incident record #FL-2046 is located
      expect(searchRes.files).toHaveLength(1);
      const incident = searchRes.files[0]!;
      expect(incident.id).toBe('FL-2046');
      expect(incident.fileId).toBe('#FL-2046');
      expect(incident.name).toBe('report.zip');
      expect(incident.formattedSize).toBe('48.9 MB');
      expect(incident.sha256Short).toBe('c91f0d...7e2b');
      expect(incident.formattedTime).toBe('14:21 UTC');
      expect(incident.decision).toBe('QUARANTINE');
      expect(incident.status).toBe('Quarantined');

      // Step 2: Admin inspects full SHA-256 cryptographic digest
      expect(incident.sha256).toBe(
        'c91f0d3a7b2e8194dc6f821b045e739a8c1f9b52a4e6d830b7c1e5f892a07e2b',
      );
      expect(incident.sha256).toHaveLength(64);
      expect(incident.sha256.startsWith('c91f0d')).toBe(true);
      expect(incident.sha256.endsWith('7e2b')).toBe(true);

      // Step 3: Admin inspects scan engine findings
      expect(incident.scanResult.outcome).toBe('Suspicious');
      expect(incident.scanResult.label).toBe('Suspicious Archive');
      expect(incident.scanResult.engineDetails).toBe(
        'ArchiveAnalyzer: Encrypted entry with high entropy subfile',
      );
      expect(incident.scanResult.severity).toBe('MEDIUM');
      expect(incident.storageZone).toBe('quarantine');

      // Step 4: Admin exports audit record to CSV
      const csvOutput = exportToCsv([incident]);
      const parsedRecords = parseCsv(csvOutput);

      // Step 5: Verify CSV structure, headers, and values
      expect(parsedRecords).toHaveLength(1);
      const auditRow = parsedRecords[0]!;

      expect(auditRow['File ID']).toBe('#FL-2046');
      expect(auditRow['File Name']).toBe('report.zip');
      expect(auditRow['Size']).toBe('48.9 MB');
      expect(auditRow['SHA-256']).toBe(
        'c91f0d3a7b2e8194dc6f821b045e739a8c1f9b52a4e6d830b7c1e5f892a07e2b',
      );
      expect(auditRow['Decision']).toBe('QUARANTINE');
      expect(auditRow['Status']).toBe('Quarantined');
      expect(auditRow['Uploaded']).toBe('2026-11-14T14:21:00Z');
    });
  });

  // ==========================================================================
  // Scenario 5: High-Volume File Management & Batch Export Flow
  // ==========================================================================
  describe('Scenario 5: High-Volume File Management & Batch Export Flow', () => {
    it('should browse full dataset, filter by date range and PDF, paginate (10/page), select 5 records across pages, and batch export', async () => {
      // Step 1: Initialize service with 30 synthetic PDF records + canonical records
      const syntheticPdfs = createSyntheticFiles(30, {
        fileType: 'pdf',
        decision: 'ALLOW',
        status: 'Promoted',
        startIndex: 0,
      });

      const batchService = new UnifiedFilesService(
        [...syntheticPdfs, ...CANONICAL_REFERENCE_FILES],
        {
          ...CANONICAL_SUMMARY_METRICS,
          totalFiles: CANONICAL_SUMMARY_METRICS.totalFiles + 30,
          cleanFiles: CANONICAL_SUMMARY_METRICS.cleanFiles + 30,
        },
      );

      // Step 2: Query dataset filtering by dateRange="Last 7 Days" and fileType="pdf" with pageSize=10
      const page1Res = await batchService.getFiles({
        dateRange: 'Last 7 Days',
        fileType: 'pdf',
        page: 1,
        pageSize: 10,
      });

      // Total PDF files in range: 30 synthetic + 2 canonical (invoice.pdf, proposal.pdf) = 32
      expect(page1Res.total).toBe(32);
      expect(page1Res.totalPages).toBe(4); // 32 / 10 = 3.2 -> 4 pages
      expect(page1Res.files).toHaveLength(10);
      page1Res.files.forEach((f) => expect(f.fileType).toBe('pdf'));

      // Step 3: Admin selects 3 records on Page 1
      const globalSelectedIds = new Set<string>();
      const page1Selection = [page1Res.files[0]!, page1Res.files[1]!, page1Res.files[2]!];
      page1Selection.forEach((f) => globalSelectedIds.add(f.id));
      expect(globalSelectedIds.size).toBe(3);

      // Step 4: Admin navigates to Page 2
      const page2Res = await batchService.getFiles({
        dateRange: 'Last 7 Days',
        fileType: 'pdf',
        page: 2,
        pageSize: 10,
      });

      expect(page2Res.page).toBe(2);
      expect(page2Res.files).toHaveLength(10);

      // Step 5: Admin selects 2 records on Page 2
      const page2Selection = [page2Res.files[0]!, page2Res.files[1]!];
      page2Selection.forEach((f) => globalSelectedIds.add(f.id));

      // Invariant: Exactly 5 records selected across pages
      expect(globalSelectedIds.size).toBe(5);

      // Step 6: Batch Export of selected records
      const allSelectedItems: FileItem[] = [];
      for (const id of globalSelectedIds) {
        const item = await batchService.getFileById(id);
        if (item) allSelectedItems.push(item);
      }
      expect(allSelectedItems).toHaveLength(5);

      // Step 7: Export to CSV and validate schema & exact records
      const exportCsv = exportToCsv(allSelectedItems);
      const parsedExport = parseCsv(exportCsv);

      expect(parsedExport).toHaveLength(5);

      const expectedKeys = [
        'File ID',
        'File Name',
        'Size',
        'SHA-256',
        'Decision',
        'Status',
        'Uploaded',
      ];
      parsedExport.forEach((row, idx) => {
        expectedKeys.forEach((key) => {
          expect(row).toHaveProperty(key);
          expect(row[key]).toBeTruthy();
        });
        expect(row['File ID']).toBe(allSelectedItems[idx]!.fileId);
        expect(row['File Name']).toBe(allSelectedItems[idx]!.name);
        expect(row['SHA-256']).toBe(allSelectedItems[idx]!.sha256);
        expect(row['Decision']).toBe(allSelectedItems[idx]!.decision);
        expect(row['Status']).toBe(allSelectedItems[idx]!.status);
      });

      // Step 8: Clear selection post-export
      globalSelectedIds.clear();
      expect(globalSelectedIds.size).toBe(0);
    });
  });

  // ==========================================================================
  // Scenario 6: Multi-Stage Threat Defense, Clean Archive Allowance & Invariants
  // ==========================================================================
  describe('Scenario 6: Multi-Stage Threat Defense, Clean Archive Allowance & Invariants', () => {
    it('should process clean ZIP archive as ALLOW and preserve telemetry invariant', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-14T16:00:00Z'));
      const initial = await service.getSummaryMetrics();
      expect(initial.cleanFiles + initial.quarantinedFiles + initial.blockedFiles).toBe(
        initial.totalFiles,
      );

      // File A: Clean ZIP archive -> MUST be classified as Clean and ALLOW, NOT Quarantined!
      const cleanZip = createMockFile({ name: 'quarterly_reports.zip', sizeBytes: 15000000 });
      const uploadA = service.simulateUpload(cleanZip, () => {});
      await vi.runAllTimersAsync();
      const itemA = await uploadA;

      expect(itemA.decision).toBe('ALLOW');
      expect(itemA.status).toBe('Promoted');
      expect(itemA.storageZone).toBe('clean');
      expect(itemA.scanResult.outcome).toBe('Clean');

      // File B: EICAR malware -> BLOCK
      const fileB = TEST_FILE_SCENARIOS.malwareEicar();
      const uploadB = service.simulateUpload(fileB, () => {});
      await vi.runAllTimersAsync();
      const itemB = await uploadB;
      expect(itemB.decision).toBe('BLOCK');

      // File C: Suspicious archive with locked flag -> QUARANTINE
      const fileC = createMockFile({ name: 'secret_locked_payload.zip', sizeBytes: 5000000 });
      const uploadC = service.simulateUpload(fileC, () => {});
      await vi.runAllTimersAsync();
      const itemC = await uploadC;
      expect(itemC.decision).toBe('QUARANTINE');

      // Verify Telemetry Conservation Invariant holds
      const postMetrics = await service.getSummaryMetrics();
      expect(postMetrics.cleanFiles).toBe(initial.cleanFiles + 1);
      expect(postMetrics.blockedFiles).toBe(initial.blockedFiles + 1);
      expect(postMetrics.quarantinedFiles).toBe(initial.quarantinedFiles + 1);
      expect(postMetrics.totalFiles).toBe(initial.totalFiles + 3);

      expect(postMetrics.cleanFiles + postMetrics.quarantinedFiles + postMetrics.blockedFiles).toBe(
        postMetrics.totalFiles,
      );

      // Verify Recent Uploads LIFO ordering
      const recent = await service.getRecentUploads(3);
      expect(recent.uploads[0]!.name).toBe('secret_locked_payload.zip'); // Most recent
      expect(recent.uploads[1]!.name).toBe('eicar.com');
      expect(recent.uploads[2]!.name).toBe('quarterly_reports.zip');
      vi.useRealTimers();
    });
  });
});
