/**
 * @sug/dashboard - Unified Files Service & Security Lifecycle State Machine
 *
 * Implements:
 * - 5-Stage Lifecycle: Upload -> Quarantine -> Scan -> Decision -> Promote
 * - Deterministic Security Outcomes: EICAR (BLOCK), Suspicious (QUARANTINE), Clean (ALLOW)
 * - AbortSignal cancellation support for user-initiated termination
 * - Stateful in-memory repository with pagination, search, and multi-criteria filtering
 * - Dynamic telemetry metrics updating in real-time
 */

import type {
  FileItem,
  SummaryMetrics,
  DecisionType,
  FileLifecycleStatus,
  FileTypeCategory,
  ScanResultInfo,
  FileFilters,
  PaginatedFilesResponse,
  UploadProgress,
  FilesService,
} from '../types/files';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  INITIAL_FILES,
  INITIAL_METRICS,
  SUPPORTED_EXTENSIONS,
  MAX_FILE_SIZE_BYTES,
  formatShortSha256,
  getFileTypeCategory,
} from '../data/fixtures';

export { type UploadProgress, type FileFilters, type PaginatedFilesResponse, type FilesService };

export interface FileValidationError {
  code: 'FILE_TOO_LARGE' | 'UNSUPPORTED_TYPE' | 'EMPTY_FILE' | 'DOUBLE_EXTENSION' | 'INVALID_NAME';
  message: string;
}

/**
 * Strips path traversal sequences (e.g. ../../etc/passwd -> passwd) from filename.
 */
export function sanitizeFileName(name: string): string {
  let clean = name.replace(/^[a-zA-Z]:[/\\]/, '');
  clean = clean.split(/[/\\]/).pop() || name;
  return clean.trim();
}

/**
 * Validates a client-selected file against size and format policies.
 */
export function validateClientFile(file: File): { valid: boolean; error?: FileValidationError } {
  if (file.size <= 0 || !Number.isFinite(file.size)) {
    return {
      valid: false,
      error: {
        code: 'EMPTY_FILE',
        message: 'Empty file cannot be processed. File size must be greater than 0 bytes.',
      },
    };
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      valid: false,
      error: {
        code: 'FILE_TOO_LARGE',
        message: `File exceeds maximum allowed size of 500 MB (provided: ${formatBytes(file.size)}).`,
      },
    };
  }

  const nameParts = file.name.split('.');
  if (nameParts.length < 2) {
    return {
      valid: false,
      error: {
        code: 'UNSUPPORTED_TYPE',
        message: 'File has no extension.',
      },
    };
  }

  // Suspicious double extension detection (e.g. invoice.pdf.exe)
  if (nameParts.length > 2) {
    const secondLast = nameParts[nameParts.length - 2]?.toLowerCase() ?? '';
    const last = nameParts[nameParts.length - 1]?.toLowerCase() ?? '';
    const dangerousExtensions = ['exe', 'com', 'bat', 'cmd', 'vbs', 'ps1', 'scr'];
    const innocentExtensions = ['pdf', 'doc', 'docx', 'xlsx', 'xls', 'png', 'jpg', 'txt'];
    if (innocentExtensions.includes(secondLast) && dangerousExtensions.includes(last)) {
      return {
        valid: false,
        error: {
          code: 'DOUBLE_EXTENSION',
          message: `Suspicious double extension detected: .${secondLast}.${last}. Upload blocked for security.`,
        },
      };
    }
  }

  const ext = nameParts[nameParts.length - 1]?.toLowerCase() ?? '';
  if (!(SUPPORTED_EXTENSIONS as readonly string[]).includes(ext)) {
    return {
      valid: false,
      error: {
        code: 'UNSUPPORTED_TYPE',
        message: `Unsupported file type: .${ext}. Allowed types: ${SUPPORTED_EXTENSIONS.join(', ').toUpperCase()}.`,
      },
    };
  }

  return { valid: true };
}

export const EICAR_TEST_STRING =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

/**
 * Abortable sleep utility that halts immediately if abortSignal fires.
 */
export function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(new DOMException('Upload aborted by user', 'AbortError'));
    }

    let timer: ReturnType<typeof setTimeout> | null = null;

    const onAbort = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      reject(new DOMException('Upload aborted by user', 'AbortError'));
    };

    timer = setTimeout(() => {
      timer = null;
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
      resolve();
    }, ms);

    if (signal) {
      signal.addEventListener('abort', onAbort);
    }
  });
}

/**
 * Formats byte size into human-readable representation.
 */
export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  const sizeUnit = sizes[i] ?? 'B';
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizeUnit}`;
}

/**
 * Maps filename extension to standardized FileTypeCategory.
 */
export function determineFileType(filename: string): FileTypeCategory {
  return getFileTypeCategory(filename);
}

/**
 * Computes SHA-256 digest of a file with fallback.
 */
export async function computeSha256(file: File): Promise<{ full: string; short: string }> {
  try {
    if (typeof window !== 'undefined' && window.crypto && window.crypto.subtle) {
      const buffer = await file.slice(0, 5 * 1024 * 1024).arrayBuffer();
      const hashBuffer = await window.crypto.subtle.digest('SHA-256', buffer);
      const hashArray = Array.from(new Uint8Array(hashBuffer));
      const full = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
      const short = formatShortSha256(full);
      return { full, short };
    }
  } catch {
    // fallback if crypto.subtle fails
  }

  // Deterministic pseudo-hash from name, size, and lastModified
  let hash = 0;
  const seed = `${file.name}:${file.size}:${file.lastModified}`;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash << 5) - hash + seed.charCodeAt(i);
    hash |= 0;
  }
  const hex = Math.abs(hash).toString(16).padStart(8, '0');
  const full = `${hex}a3f9b2c81d7e4b5f0a2c8d1e4f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e${hex}`.slice(
    0,
    64,
  );
  const short = formatShortSha256(full);
  return { full, short };
}

/**
 * Deterministically evaluates security threat level based on file content and metadata.
 */
export function evaluateSecurityThreat(
  fileName: string,
  contentText?: string,
): {
  decision: DecisionType;
  status: FileLifecycleStatus;
  scanResult: ScanResultInfo;
} {
  const lowerName = fileName.toLowerCase();
  const text = contentText || '';

  // 1. Malware / EICAR Test String / Executables
  const isEicar =
    text.includes(EICAR_TEST_STRING) ||
    lowerName.includes('eicar') ||
    lowerName.includes('malware') ||
    lowerName.includes('virus') ||
    lowerName.includes('trojan') ||
    lowerName.endsWith('.exe') ||
    lowerName.endsWith('.com') ||
    lowerName.endsWith('.bat') ||
    lowerName.endsWith('.cmd') ||
    lowerName.endsWith('.vbs') ||
    lowerName.endsWith('.scr');

  if (isEicar) {
    return {
      decision: 'BLOCK',
      status: 'Blocked',
      scanResult: {
        outcome: 'Malware',
        label: lowerName.endsWith('.exe') ? 'Policy Blocked (EXE)' : 'Malware (EICAR)',
        engineDetails: lowerName.endsWith('.exe')
          ? 'PolicyEngine: Binary executable disallowed by tenant policy P-102'
          : 'ClamAV 1.4.1: Win.Test.EICAR_HDB-1, YARA: eicar_test_file',
        severity: 'CRITICAL',
        confidence: 'CONFIRMED',
      },
    };
  }

  // 2. Suspicious / Password-Protected / Encrypted Archive
  const isSuspicious =
    lowerName.includes('quarantine') ||
    lowerName.includes('suspicious') ||
    lowerName.includes('encrypted') ||
    lowerName.includes('password') ||
    lowerName.includes('bomb') ||
    lowerName.includes('pcap') ||
    lowerName.includes('polyglot') ||
    (lowerName.endsWith('.zip') && (lowerName.includes('secret') || lowerName.includes('locked')));

  if (isSuspicious) {
    return {
      decision: 'QUARANTINE',
      status: 'Quarantined',
      scanResult: {
        outcome: 'Suspicious',
        label: 'Suspicious Archive',
        engineDetails: 'ArchiveAnalyzer: Encrypted entry with high entropy subfile',
        severity: 'MEDIUM',
        confidence: 'HIGH',
      },
    };
  }

  // 3. Clean Standard Document
  return {
    decision: 'ALLOW',
    status: 'Promoted',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'All security engines passed (ClamAV, YARA, Heuristics)',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
  };
}

/**
 * Deterministic helper to generate a synthetic file record for deep pagination browsing.
 */
function createSyntheticFileRecord(index: number): FileItem {
  const fileNum = 2040 - index;
  const id = `FL-${fileNum}`;
  const fileId = `#FL-${fileNum}`;
  const types: FileTypeCategory[] = ['pdf', 'doc', 'xlsx', 'png', 'zip'];
  const type: FileTypeCategory = types[index % types.length] ?? 'pdf';
  const names = [
    `audit_log_${index}.pdf`,
    `memo_${index}.docx`,
    `metrics_q3_${index}.xlsx`,
    `diagram_${index}.png`,
    `archive_bundle_${index}.zip`,
  ];
  const name: string = names[index % names.length] ?? `file_${index}.pdf`;
  const sizeMb = (1.1 + (index % 15) * 0.4).toFixed(1);
  const sizeBytes = Math.round(parseFloat(sizeMb) * 1024 * 1024);

  const hexPrefix = ((index * 9973 + 12345) & 0xffffff).toString(16).padStart(6, '0');
  const hexSuffix = ((index * 7919 + 54321) & 0xffff).toString(16).padStart(4, '0');
  const sha256 =
    `${hexPrefix}e41c8f03a6b9d2e5c8f1a473b0d6e9c2a5f8b1d7e4a0c3b6d9f2e1${hexSuffix}`.slice(0, 64);
  const sha256Short = `${hexPrefix}...${hexSuffix}`;

  const hour = 13 - Math.floor(index / 10);
  const minute = (50 - (index % 60) + 60) % 60;
  const formattedTime = `${String(Math.max(0, hour)).padStart(2, '0')}:${String(minute).padStart(2, '0')} UTC`;

  return {
    id,
    fileId,
    name,
    fileType: type,
    sizeBytes,
    formattedSize: `${sizeMb} MB`,
    sha256,
    sha256Short,
    uploadedAt: new Date(Date.now() - (index + 1) * 3600000).toISOString(),
    formattedTime,
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, YARA: No rule matches',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType:
      type === 'pdf'
        ? 'application/pdf'
        : type === 'png'
          ? 'image/png'
          : type === 'xlsx'
            ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            : type === 'doc'
              ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
              : 'application/zip',
  };
}

/**
 * UnifiedFilesService Implementation.
 */
export class UnifiedFilesService implements FilesService {
  private files: FileItem[];
  private metrics: SummaryMetrics;
  private totalSystemFiles: number;
  private idCounter: number;

  constructor(initialFiles?: FileItem[], initialMetrics?: SummaryMetrics) {
    this.files = initialFiles ? [...initialFiles] : [...CANONICAL_REFERENCE_FILES];
    this.metrics = initialMetrics ? { ...initialMetrics } : { ...CANONICAL_SUMMARY_METRICS };
    this.totalSystemFiles = this.metrics.totalFiles;
    this.idCounter = 2050;
  }

  public reset(): void {
    this.files = [...INITIAL_FILES];
    this.metrics = { ...INITIAL_METRICS };
    this.totalSystemFiles = this.metrics.totalFiles;
    this.idCounter = 2050;
  }

  public async getSummaryMetrics(): Promise<SummaryMetrics> {
    return { ...this.metrics };
  }

  public async getRecentUploads(
    limit: number = 5,
  ): Promise<{ uploads: FileItem[]; total: number }> {
    const sorted = [...this.files].sort(
      (a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime(),
    );
    return {
      uploads: sorted
        .slice(0, limit)
        .map((item) => ({ ...item, scanResult: { ...item.scanResult } })),
      total: this.totalSystemFiles,
    };
  }

  public async getFileById(id: string): Promise<FileItem | null> {
    const cleanId = id.replace(/^#/, '').toLowerCase();
    const found = this.files.find(
      (f) =>
        f.id.toLowerCase() === cleanId ||
        f.fileId.toLowerCase() === `#${cleanId}` ||
        f.fileId.toLowerCase() === cleanId,
    );
    return found ? { ...found, scanResult: { ...found.scanResult } } : null;
  }

  public async getFiles(filters?: FileFilters): Promise<PaginatedFilesResponse> {
    let result = [...this.files];

    // Search query match
    if (filters?.search && filters.search.trim().length > 0) {
      const q = filters.search.toLowerCase().trim();
      result = result.filter(
        (f) =>
          f.name.toLowerCase().includes(q) ||
          f.id.toLowerCase().includes(q) ||
          f.fileId.toLowerCase().includes(q) ||
          f.sha256.toLowerCase().includes(q) ||
          f.sha256Short.toLowerCase().includes(q) ||
          f.scanResult.label.toLowerCase().includes(q),
      );
    }

    // Status filter
    if (filters?.status && filters.status !== 'All' && filters.status !== 'ALL') {
      const s = filters.status.toLowerCase();
      result = result.filter((f) => f.status.toLowerCase() === s);
    }

    // Decision filter
    if (filters?.decision && filters.decision !== 'All' && filters.decision !== 'ALL') {
      const d = filters.decision.toUpperCase();
      result = result.filter((f) => f.decision.toUpperCase() === d);
    }

    // File type filter
    if (filters?.fileType && filters.fileType !== 'All' && filters.fileType !== 'ALL') {
      const t = filters.fileType.toLowerCase();
      result = result.filter((f) => f.fileType.toLowerCase() === t);
    }

    // Date range filter
    if (
      filters?.dateRange &&
      filters.dateRange !== 'All' &&
      filters.dateRange !== 'ALL' &&
      filters.dateRange !== 'All Time'
    ) {
      const now = Date.now();
      const range = filters.dateRange.toLowerCase();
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

    const isFiltered =
      Boolean(filters?.search?.trim()) ||
      (filters?.status && filters.status !== 'All' && filters.status !== 'ALL') ||
      (filters?.decision && filters.decision !== 'All' && filters.decision !== 'ALL') ||
      (filters?.fileType && filters.fileType !== 'All' && filters.fileType !== 'ALL') ||
      (filters?.dateRange &&
        filters.dateRange !== 'All' &&
        filters.dateRange !== 'ALL' &&
        filters.dateRange !== 'All Time');

    const total = isFiltered ? result.length : this.totalSystemFiles;
    const pageSize = filters?.pageSize && filters.pageSize > 0 ? filters.pageSize : 8;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const requestedPage = filters?.page && filters.page > 0 ? filters.page : 1;
    const page = Math.min(Math.max(1, requestedPage), totalPages);

    let paginatedFiles: FileItem[];

    if (isFiltered) {
      const startIndex = (page - 1) * pageSize;
      paginatedFiles = result.slice(startIndex, startIndex + pageSize);
    } else {
      const startIndex = (page - 1) * pageSize;
      if (page === 1) {
        paginatedFiles = this.files.slice(0, pageSize);
      } else {
        paginatedFiles = [];
        const inMemoryAvailable = this.files.slice(startIndex, startIndex + pageSize);
        paginatedFiles.push(...inMemoryAvailable);
        for (let i = paginatedFiles.length; i < pageSize && startIndex + i < total; i++) {
          paginatedFiles.push(createSyntheticFileRecord(startIndex + i - this.files.length));
        }
      }
    }

    return {
      files: paginatedFiles.map((item) => ({
        ...item,
        scanResult: { ...item.scanResult },
      })),
      total,
      page,
      pageSize,
      totalPages,
    };
  }

  public async simulateUpload(
    file: File,
    onProgress: (progress: UploadProgress) => void,
    abortSignal?: AbortSignal,
  ): Promise<FileItem> {
    const cleanFileName = sanitizeFileName(file.name);
    const fileIdNum = this.idCounter++;
    const id = `FL-${fileIdNum}`;
    const fileId = `#FL-${fileIdNum}`;
    const fileType = determineFileType(cleanFileName);
    const formattedSize = formatBytes(file.size);

    // Read initial slice to inspect for signatures or EICAR string
    let contentSnippet = '';
    try {
      if (file.size < 256 * 1024) {
        contentSnippet = await file.text();
      } else {
        const slice = file.slice(0, 64 * 1024);
        contentSnippet = await slice.text();
      }
    } catch {
      contentSnippet = '';
    }

    const threat = evaluateSecurityThreat(cleanFileName, contentSnippet);
    const hashes = await computeSha256(file);

    // Stage 1: Upload (0% -> 20%)
    onProgress({
      stage: 'upload',
      percentage: 10,
      statusText: 'Connecting to Secure Ingestion Gateway...',
    });
    await sleepWithAbort(250, abortSignal);

    onProgress({
      stage: 'upload',
      percentage: 20,
      statusText: 'Streaming encrypted chunks via TLS 1.3...',
    });
    await sleepWithAbort(250, abortSignal);

    // Stage 2: Quarantine (20% -> 40%)
    onProgress({
      stage: 'quarantine',
      percentage: 30,
      statusText: 'Isolating object in zero-trust quarantine bucket...',
    });
    await sleepWithAbort(250, abortSignal);

    onProgress({
      stage: 'quarantine',
      percentage: 40,
      statusText: 'Verifying SHA-256 integrity and establishing quarantine lock...',
    });
    await sleepWithAbort(250, abortSignal);

    // Stage 3: Scan (40% -> 70%)
    onProgress({
      stage: 'scan',
      percentage: 55,
      statusText: 'Dispatching payload to ClamAV & YARA inspection workers...',
    });
    await sleepWithAbort(300, abortSignal);

    onProgress({
      stage: 'scan',
      percentage: 68,
      statusText: 'Analyzing active macros and container structures...',
    });
    await sleepWithAbort(300, abortSignal);

    onProgress({
      stage: 'scan',
      percentage: 70,
      statusText: 'Aggregating security detector signals...',
    });
    await sleepWithAbort(150, abortSignal);

    // Stage 4: Decision (70% -> 85%)
    onProgress({
      stage: 'decision',
      percentage: 80,
      statusText: 'Evaluating security policies and risk score matrices...',
    });
    await sleepWithAbort(250, abortSignal);

    onProgress({
      stage: 'decision',
      percentage: 85,
      statusText: `Policy decision reached: ${threat.decision}`,
    });
    await sleepWithAbort(250, abortSignal);

    // Stage 5: Promote (85% -> 100%) - ONLY if decision is ALLOW
    if (threat.decision === 'ALLOW') {
      onProgress({
        stage: 'promote',
        percentage: 95,
        statusText: 'Enforcing TOCTOU check and AES-256-GCM envelope encryption...',
      });
      await sleepWithAbort(250, abortSignal);

      onProgress({
        stage: 'promote',
        percentage: 100,
        statusText: 'Artifact promoted to clean production storage.',
      });
    } else if (threat.decision === 'BLOCK') {
      onProgress({
        stage: 'decision',
        percentage: 85,
        statusText: 'Artifact blocked: Malware signature confirmed.',
      });
    } else {
      onProgress({
        stage: 'decision',
        percentage: 85,
        statusText: 'Artifact quarantined: Suspicious structural anomaly.',
      });
    }

    const now = new Date();
    const hours = String(now.getUTCHours()).padStart(2, '0');
    const mins = String(now.getUTCMinutes()).padStart(2, '0');
    const formattedTime = `${hours}:${mins} UTC`;

    const createdItem: FileItem = {
      id,
      fileId,
      name: cleanFileName,
      fileType,
      sizeBytes: file.size,
      formattedSize,
      sha256: hashes.full,
      sha256Short: hashes.short,
      uploadedAt: now.toISOString(),
      formattedTime,
      scanResult: threat.scanResult,
      decision: threat.decision,
      status: threat.status,
      mimeType: file.type || 'application/octet-stream',
      storageZone: threat.decision === 'ALLOW' ? 'clean' : 'quarantine',
      riskScore: threat.decision === 'BLOCK' ? 100 : threat.decision === 'QUARANTINE' ? 65 : 0,
    };

    // Prepend to files list
    this.files.unshift(createdItem);

    // Update telemetry summary metrics and total count
    this.totalSystemFiles += 1;
    this.metrics.totalFiles += 1;
    if (threat.status === 'Promoted') {
      this.metrics.cleanFiles += 1;
    } else if (threat.status === 'Blocked') {
      this.metrics.blockedFiles += 1;
    } else if (threat.status === 'Quarantined') {
      this.metrics.quarantinedFiles += 1;
    }

    return { ...createdItem, scanResult: { ...createdItem.scanResult } };
  }
}

export const filesService = new UnifiedFilesService();
