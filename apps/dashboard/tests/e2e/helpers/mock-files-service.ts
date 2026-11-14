import { createHash } from 'node:crypto';
import type {
  FileItem,
  FileFilters,
  PaginatedFilesResponse,
  SummaryMetrics,
  FilesService,
  UploadProgress,
  PipelineStage,
} from '@/lib/types/files';
import {
  UnifiedFilesService,
  validateClientFile,
  sanitizeFileName,
  evaluateSecurityThreat,
  type FileValidationError,
} from '@/lib/api/files-service';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
  SUPPORTED_EXTENSIONS,
  formatFileSize,
  formatShortSha256,
  getFileCategory,
  getMimeType,
} from './test-fixtures';

export {
  validateClientFile,
  sanitizeFileName,
  evaluateSecurityThreat,
  type FileValidationError,
  MAX_FILE_SIZE_BYTES,
  SUPPORTED_EXTENSIONS,
};

/**
 * MockFilesService provides a test harness that mirrors production UnifiedFilesService
 * while providing synchronous/instant microtask hooks for high-concurrency test suites.
 */
export class MockFilesService extends UnifiedFilesService implements FilesService {
  private customFiles: FileItem[] = [];
  private currentMetrics: SummaryMetrics;

  constructor(initialFiles?: FileItem[], initialMetrics?: SummaryMetrics) {
    super(initialFiles, initialMetrics);
    this.currentMetrics = initialMetrics ? { ...initialMetrics } : { ...CANONICAL_SUMMARY_METRICS };
  }

  override reset(): void {
    super.reset();
    this.customFiles = [];
    this.currentMetrics = { ...CANONICAL_SUMMARY_METRICS };
  }

  seedFiles(files: FileItem[]): void {
    this.customFiles.push(...files);
  }

  private getAllItems(): FileItem[] {
    return [...this.customFiles, ...CANONICAL_REFERENCE_FILES];
  }

  override async getSummaryMetrics(): Promise<SummaryMetrics> {
    return { ...this.currentMetrics };
  }

  override async getRecentUploads(
    limit: number = 5,
  ): Promise<{ uploads: FileItem[]; total: number }> {
    const all = this.getAllItems();
    return {
      uploads: all.slice(0, limit),
      total: this.currentMetrics.totalFiles,
    };
  }

  override async getFileById(id: string): Promise<FileItem | null> {
    const cleanId = id.replace(/^#/, '').toLowerCase();
    const found = this.getAllItems().find(
      (f) => f.id.toLowerCase() === cleanId || f.fileId.toLowerCase() === `#${cleanId}`,
    );
    return found ? { ...found } : null;
  }

  override async getFiles(filters?: FileFilters): Promise<PaginatedFilesResponse> {
    const all = this.getAllItems();
    let result = [...all];

    if (filters?.search && filters.search.trim().length > 0) {
      const q = filters.search.toLowerCase().trim();
      result = result.filter(
        (f) =>
          f.name.toLowerCase().includes(q) ||
          f.id.toLowerCase().includes(q) ||
          f.fileId.toLowerCase().includes(q) ||
          f.sha256.toLowerCase().includes(q) ||
          f.sha256Short.toLowerCase().includes(q),
      );
    }

    if (filters?.status && filters.status !== 'All' && filters.status !== 'ALL') {
      const s = filters.status.toLowerCase();
      result = result.filter((f) => f.status.toLowerCase() === s);
    }

    if (filters?.decision && filters.decision !== 'All' && filters.decision !== 'ALL') {
      const d = filters.decision.toUpperCase();
      result = result.filter((f) => f.decision.toUpperCase() === d);
    }

    if (filters?.fileType && filters.fileType !== 'All' && filters.fileType !== 'ALL') {
      const t = filters.fileType.toLowerCase();
      result = result.filter((f) => f.fileType.toLowerCase() === t);
    }

    if (
      filters?.dateRange &&
      filters.dateRange !== 'All' &&
      filters.dateRange !== 'ALL' &&
      filters.dateRange !== 'All Time'
    ) {
      const range = filters.dateRange.toLowerCase();
      const now = Date.now();
      result = result.filter((f) => {
        const itemTime = new Date(f.uploadedAt).getTime();
        const diffDays = (now - itemTime) / (1000 * 3600 * 24);
        if (range === 'today') return diffDays <= 1;
        if (range === '7d' || range.includes('7')) return diffDays <= 7;
        if (range === '30d' || range.includes('30')) return diffDays <= 30;
        if (range === '90d' || range.includes('90')) return diffDays <= 90;
        return true;
      });
    }

    const isUnfiltered =
      !filters?.search &&
      (!filters?.status || filters.status === 'All' || filters.status === 'ALL') &&
      (!filters?.decision || filters.decision === 'All' || filters.decision === 'ALL') &&
      (!filters?.fileType || filters.fileType === 'All' || filters.fileType === 'ALL') &&
      (!filters?.dateRange ||
        filters.dateRange === 'All' ||
        filters.dateRange === 'ALL' ||
        filters.dateRange === 'All Time');

    const total = isUnfiltered ? this.currentMetrics.totalFiles : result.length;
    const pageSize = filters?.pageSize && filters.pageSize > 0 ? filters.pageSize : 8;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const requestedPage = filters?.page && filters.page > 0 ? filters.page : 1;
    const page = Math.min(Math.max(1, requestedPage), totalPages);

    if (filters?.page && filters.page > totalPages) {
      return {
        files: [],
        total,
        page: filters.page,
        pageSize,
        totalPages,
      };
    }

    const startIndex = (page - 1) * pageSize;
    let paginatedSlice = result.slice(startIndex, startIndex + pageSize);

    if (paginatedSlice.length === 0 && page <= totalPages && isUnfiltered) {
      paginatedSlice = Array.from({ length: Math.min(pageSize, total - startIndex) }, (_, i) => {
        const idx = startIndex + i + 1;
        const fileIdNum = 2040 - idx;
        const types: FileItem['fileType'][] = ['pdf', 'png', 'zip', 'doc', 'xlsx'];
        const type = types[idx % types.length] ?? 'pdf';
        const hex = (idx * 9973).toString(16).padStart(8, '0');
        const hash = `${hex}f9b20e11893a7e4b52c3848123cba70f7a63459128de14f52e391b453c${hex}`.slice(
          0,
          64,
        );
        return {
          id: `FL-${fileIdNum}`,
          fileId: `#FL-${fileIdNum}`,
          name: `historical_file_${idx}.${type}`,
          fileType: type,
          sizeBytes: 1024 * 1024 * (1 + (idx % 10)),
          formattedSize: `${1 + (idx % 10)} MB`,
          sha256: hash,
          sha256Short: formatShortSha256(hash),
          uploadedAt: new Date(Date.now() - idx * 86400000).toISOString(),
          formattedTime: '10:00 UTC',
          scanResult: {
            outcome: 'Clean',
            label: 'Clean',
            engineDetails: 'ClamAV 1.4.1: Clean, YARA: No rule matches',
            severity: 'INFO',
            confidence: 'CONFIRMED',
          },
          decision: 'ALLOW',
          status: 'Promoted',
          mimeType: getMimeType(`historical_file_${idx}.${type}`),
          storageZone: 'clean',
        };
      });
    }

    return {
      files: paginatedSlice,
      total,
      page,
      pageSize,
      totalPages,
    };
  }

  override async simulateUpload(
    file: File,
    onProgress?: (progress: UploadProgress) => void,
    abortSignal?: AbortSignal,
  ): Promise<FileItem> {
    const checkAborted = () => {
      if (abortSignal?.aborted) {
        throw new DOMException('Upload aborted by user', 'AbortError');
      }
    };

    checkAborted();

    const stages: Array<{ stage: PipelineStage; percentage: number; text: string }> = [
      { stage: 'upload', percentage: 20, text: `${file.name} • Uploading to gateway...` },
      {
        stage: 'quarantine',
        percentage: 40,
        text: `${file.name} • Moving to quarantine isolation...`,
      },
      { stage: 'scan', percentage: 70, text: `${file.name} • Deep scanning with ClamAV & YARA...` },
      {
        stage: 'decision',
        percentage: 90,
        text: `${file.name} • Evaluating policy engine rules...`,
      },
      { stage: 'promote', percentage: 100, text: `${file.name} • Finalizing promotion...` },
    ];

    if (onProgress) {
      for (const step of stages) {
        checkAborted();
        onProgress({
          stage: step.stage,
          percentage: step.percentage,
          statusText: step.text,
        });
      }
    }

    checkAborted();

    // Use evaluateSecurityThreat from @/lib/api/files-service
    // to ensure 100% alignment with production classification logic
    const threat = evaluateSecurityThreat(file.name);
    const outcome = threat.scanResult.outcome;
    const label = threat.scanResult.label;
    const decision = threat.decision;
    const status = threat.status;

    if (decision === 'BLOCK') {
      this.currentMetrics.blockedFiles += 1;
      this.currentMetrics.totalFiles += 1;
    } else if (decision === 'QUARANTINE') {
      this.currentMetrics.quarantinedFiles += 1;
      this.currentMetrics.totalFiles += 1;
    } else {
      this.currentMetrics.cleanFiles += 1;
      this.currentMetrics.totalFiles += 1;
    }

    const newId = `FL-${2049 + this.customFiles.length}`;
    // Real cryptographic SHA-256 calculation
    const hashData = `${file.name}:${file.size}:${file.lastModified || 0}:${this.customFiles.length}`;
    const syntheticSha = createHash('sha256').update(hashData).digest('hex');

    const engineDetails = threat.scanResult.engineDetails;
    const severity = threat.scanResult.severity;

    const newItem: FileItem = {
      id: newId,
      fileId: `#${newId}`,
      name: sanitizeFileName(file.name),
      fileType: getFileCategory(file.name),
      sizeBytes: file.size,
      formattedSize: formatFileSize(file.size),
      sha256: syntheticSha,
      sha256Short: formatShortSha256(syntheticSha),
      uploadedAt: new Date().toISOString(),
      formattedTime: `${new Date().getUTCHours().toString().padStart(2, '0')}:${new Date().getUTCMinutes().toString().padStart(2, '0')} UTC`,
      scanResult: {
        outcome,
        label,
        engineDetails,
        severity,
        confidence: 'CONFIRMED',
      },
      decision,
      status,
      mimeType: file.type || getMimeType(file.name),
      storageZone: decision === 'ALLOW' ? 'clean' : 'quarantine',
    };

    this.customFiles.unshift(newItem);
    return newItem;
  }
}
