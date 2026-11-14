/**
 * Canonical reference datasets and fixtures for Secure Upload Gateway.
 * Directly reflects Reference Image 1 (Upload Center) & Reference Image 2 (File Explorer).
 */

import type {
  FileItem,
  SummaryMetrics,
  CurrentUploadProgress,
  FileTypeCategory,
  FileFilters,
  PaginatedFilesResponse,
} from '../types/files';

/**
 * Derives FileTypeCategory from filename extension.
 */
export function getFileTypeCategory(filename: string): FileTypeCategory {
  if (!filename) return 'other';
  const ext = filename.split('.').pop()?.toLowerCase();
  switch (ext) {
    case 'pdf':
      return 'pdf';
    case 'com':
      return 'com';
    case 'zip':
    case 'tar':
    case 'gz':
    case '7z':
    case 'rar':
      return 'zip';
    case 'doc':
    case 'docx':
    case 'odt':
    case 'rtf':
      return 'doc';
    case 'png':
    case 'jpg':
    case 'jpeg':
    case 'gif':
    case 'webp':
    case 'svg':
      return 'png';
    case 'xlsx':
    case 'xls':
    case 'csv':
      return 'xlsx';
    case 'exe':
    case 'msi':
    case 'bat':
    case 'cmd':
    case 'sh':
    case 'vbs':
      return 'exe';
    default:
      return 'other';
  }
}

/**
 * Shortens a 64-character SHA-256 hash to "xxxxxx...yyyy" matching Reference Image 2.
 */
export function formatShortSha256(sha256: string): string {
  if (!sha256 || sha256.length < 12) return sha256 || '';
  return `${sha256.slice(0, 6)}...${sha256.slice(-4)}`;
}

/**
 * 4 Neon-Lime Metric Cards telemetry matching Reference Image 2.
 * Total (1,284) = Clean (1,174) + Quarantined (86) + Blocked (24).
 */
export const CANONICAL_SUMMARY_METRICS: SummaryMetrics = {
  totalFiles: 1284,
  cleanFiles: 1174,
  quarantinedFiles: 86,
  blockedFiles: 24,
  totalChange: '+12.4%',
  cleanChange: '+14.1%',
  quarantinedChange: '+18.6%',
  blockedChange: '+33.3%',
};

export const INITIAL_METRICS = CANONICAL_SUMMARY_METRICS;

/**
 * Canonical upload constraints matching Reference Image 1.
 */
export const SUPPORTED_EXTENSIONS = [
  'pdf',
  'com',
  'zip',
  'doc',
  'docx',
  'png',
  'xlsx',
  'exe',
] as const;
export const MAX_FILE_SIZE_BYTES = 524288000; // 500 MB exactly (500 * 1024 * 1024)

/**
 * Exact 8 Canonical Files visible in Reference Image 2 (File Explorer),
 * with the first 5 visible in Reference Image 1 (Recent Uploads).
 */
export const CANONICAL_REFERENCE_FILES: FileItem[] = [
  {
    id: 'FL-2048',
    fileId: '#FL-2048',
    name: 'invoice.pdf',
    fileType: 'pdf',
    sizeBytes: 2516582,
    formattedSize: '2.4 MB',
    sha256: 'a3f9b2c8e1047db326fae85903c734b281f9a0c7e2b8514d79a24ec081b8d91e',
    sha256Short: 'a3f9b2...d91e',
    uploadedAt: '2026-11-14T14:29:00Z',
    formattedTime: '14:29 UTC',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, YARA: No rule matches',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType: 'application/pdf',
    riskScore: 0,
    applicationId: 'app_prod_finance',
    fileVersionId: 'fv_018f3a5e_2048',
    storageVersionId: 's3_ver_2048_clean',
    cleanStorageVersionId: 'clean_obj_2048',
    storageZone: 'clean',
  },
  {
    id: 'FL-2047',
    fileId: '#FL-2047',
    name: 'eicar.com',
    fileType: 'com',
    sizeBytes: 69632,
    formattedSize: '68 KB',
    sha256: 'b7d2e1f4094a1d8a8e8b0a9907c1e57c6b5e0a6d91b4f2c830a7d51e941444ac',
    sha256Short: 'b7d2e1...44ac',
    uploadedAt: '2026-11-14T14:27:00Z',
    formattedTime: '14:27 UTC',
    scanResult: {
      outcome: 'Malware',
      label: 'Malware (EICAR)',
      engineDetails: 'ClamAV 1.4.1: Win.Test.EICAR_HDB-1, YARA: eicar_test_file',
      severity: 'CRITICAL',
      confidence: 'CONFIRMED',
    },
    decision: 'BLOCK',
    status: 'Blocked',
    mimeType: 'application/x-msdownload',
    riskScore: 100,
    applicationId: 'app_prod_gateway',
    fileVersionId: 'fv_018f3a5e_2047',
    storageVersionId: 's3_ver_2047_quar',
    storageZone: 'quarantine',
  },
  {
    id: 'FL-2046',
    fileId: '#FL-2046',
    name: 'report.zip',
    fileType: 'zip',
    sizeBytes: 51275366,
    formattedSize: '48.9 MB',
    sha256: 'c91f0d3a7b2e8194dc6f821b045e739a8c1f9b52a4e6d830b7c1e5f892a07e2b',
    sha256Short: 'c91f0d...7e2b',
    uploadedAt: '2026-11-14T14:21:00Z',
    formattedTime: '14:21 UTC',
    scanResult: {
      outcome: 'Suspicious',
      label: 'Suspicious Archive',
      engineDetails: 'ArchiveAnalyzer: Encrypted entry with high entropy subfile',
      severity: 'MEDIUM',
      confidence: 'HIGH',
    },
    decision: 'QUARANTINE',
    status: 'Quarantined',
    mimeType: 'application/zip',
    riskScore: 65,
    applicationId: 'app_prod_reporting',
    fileVersionId: 'fv_018f3a5e_2046',
    storageVersionId: 's3_ver_2046_quar',
    storageZone: 'quarantine',
  },
  {
    id: 'FL-2045',
    fileId: '#FL-2045',
    name: 'contract.docx',
    fileType: 'doc',
    sizeBytes: 1258291,
    formattedSize: '1.2 MB',
    sha256: 'f0a6e8b417c92d53e81a0b7c934f61e2a5d89c0b1e4f7a2d83c6b5e194a09bc1',
    sha256Short: 'f0a6e8...9bc1',
    uploadedAt: '2026-11-14T14:18:00Z',
    formattedTime: '14:18 UTC',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, MacroAnalyzer: No VBA macros detected',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    riskScore: 0,
    applicationId: 'app_prod_legal',
    fileVersionId: 'fv_018f3a5e_2045',
    storageVersionId: 's3_ver_2045_clean',
    cleanStorageVersionId: 'clean_obj_2045',
    storageZone: 'clean',
  },
  {
    id: 'FL-2044',
    fileId: '#FL-2044',
    name: 'design.png',
    fileType: 'png',
    sizeBytes: 3984588,
    formattedSize: '3.8 MB',
    sha256: 'e2d9f4a18b7c03e5d92f6a8b1c4e739a5b8c2d0f3e6a9b1c7d4e8f2a0b5c1c0e',
    sha256Short: 'e2d9f4...1c0e',
    uploadedAt: '2026-11-14T14:10:00Z',
    formattedTime: '14:10 UTC',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, PolyglotDetector: Valid PNG header',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType: 'image/png',
    riskScore: 0,
    applicationId: 'app_prod_design',
    fileVersionId: 'fv_018f3a5e_2044',
    storageVersionId: 's3_ver_2044_clean',
    cleanStorageVersionId: 'clean_obj_2044',
    storageZone: 'clean',
  },
  {
    id: 'FL-2043',
    fileId: '#FL-2043',
    name: 'data.xlsx',
    fileType: 'xlsx',
    sizeBytes: 2202009,
    formattedSize: '2.1 MB',
    sha256: '7c1b3e8a4d9f02c5e7b1a8d3c6f49e0b2a5d8c1e7f3a9b0c4e8d2a6b1f5c8f9a',
    sha256Short: '7c1b3e...8f9a',
    uploadedAt: '2026-11-14T14:05:00Z',
    formattedTime: '14:05 UTC',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, FormulaInspector: No external links/DDE',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    riskScore: 0,
    applicationId: 'app_prod_analytics',
    fileVersionId: 'fv_018f3a5e_2043',
    storageVersionId: 's3_ver_2043_clean',
    cleanStorageVersionId: 'clean_obj_2043',
    storageZone: 'clean',
  },
  {
    id: 'FL-2042',
    fileId: '#FL-2042',
    name: 'setup.exe',
    fileType: 'exe',
    sizeBytes: 101082726,
    formattedSize: '96.4 MB',
    sha256: 'd4e8a1f72b9c03e5a8d1c6f4b2e973a0c5f8b1d4e7a2c9b3e6f0a8d2c4e12f77',
    sha256Short: 'd4e8a1...2f77',
    uploadedAt: '2026-11-14T13:58:00Z',
    formattedTime: '13:58 UTC',
    scanResult: {
      outcome: 'Malware',
      label: 'Policy Blocked (EXE)',
      engineDetails: 'PolicyEngine: Binary executable disallowed by tenant policy P-102',
      severity: 'HIGH',
      confidence: 'CONFIRMED',
    },
    decision: 'BLOCK',
    status: 'Blocked',
    mimeType: 'application/vnd.microsoft.portable-executable',
    riskScore: 90,
    applicationId: 'app_prod_gateway',
    fileVersionId: 'fv_018f3a5e_2042',
    storageVersionId: 's3_ver_2042_quar',
    storageZone: 'quarantine',
  },
  {
    id: 'FL-2041',
    fileId: '#FL-2041',
    name: 'proposal.pdf',
    fileType: 'pdf',
    sizeBytes: 4823449,
    formattedSize: '4.6 MB',
    sha256: '9ab7d2e41c8f03a6b9d2e5c8f1a473b0d6e9c2a5f8b1d7e4a0c3b6d9f2e1c4ef',
    sha256Short: '9ab7d2...c4ef',
    uploadedAt: '2026-11-14T13:51:00Z',
    formattedTime: '13:51 UTC',
    scanResult: {
      outcome: 'Clean',
      label: 'Clean',
      engineDetails: 'ClamAV 1.4.1: Clean, PDFParser: No embedded JavaScript',
      severity: 'INFO',
      confidence: 'CONFIRMED',
    },
    decision: 'ALLOW',
    status: 'Promoted',
    mimeType: 'application/pdf',
    riskScore: 0,
    applicationId: 'app_prod_sales',
    fileVersionId: 'fv_018f3a5e_2041',
    storageVersionId: 's3_ver_2041_clean',
    cleanStorageVersionId: 'clean_obj_2041',
    storageZone: 'clean',
  },
];

export const INITIAL_FILES = CANONICAL_REFERENCE_FILES;

/**
 * 5 Canonical Recent Uploads visible in Reference Image 1 (Upload Center).
 */
export const CANONICAL_RECENT_UPLOADS: FileItem[] = CANONICAL_REFERENCE_FILES.slice(0, 5);
export const INITIAL_RECENT_UPLOADS = CANONICAL_RECENT_UPLOADS;

/**
 * Current Upload Progress matching Reference Image 1 (Right Panel).
 */
export const CANONICAL_CURRENT_UPLOAD: CurrentUploadProgress = {
  fileName: 'project_report.pdf',
  fileSizeBytes: 13002342,
  formattedSize: '12.4 MB',
  progressPercent: 68,
  activeStage: 'scan',
  statusText: '12.4 MB • Uploading...',
  isCancelled: false,
};

/**
 * Deterministic helper to generate a synthetic file record for deep pagination browsing.
 */
function createSyntheticFile(index: number): FileItem {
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

  // Deterministic hex digest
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
 * Deterministic full-dataset mock query resolver.
 * Ensures that pagination (1,284 total items), search, and filtering
 * work seamlessly with total = 1,284 while always returning the 8 canonical files on page 1.
 */
export function queryMockFiles(params: FileFilters = {}): PaginatedFilesResponse {
  const page = Math.max(1, params.page || 1);
  const pageSize = Math.max(1, params.pageSize || 8);
  const total = 1284;

  let filtered = [...CANONICAL_REFERENCE_FILES];

  // Apply search
  if (params.search?.trim()) {
    const q = params.search.trim().toLowerCase();
    filtered = filtered.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        f.id.toLowerCase().includes(q) ||
        f.fileId.toLowerCase().includes(q) ||
        f.sha256.toLowerCase().includes(q) ||
        f.sha256Short.toLowerCase().includes(q) ||
        f.scanResult.label.toLowerCase().includes(q),
    );
  }

  // Apply status filter
  if (params.status && params.status !== 'All' && params.status !== 'ALL') {
    filtered = filtered.filter((f) => f.status.toLowerCase() === params.status?.toLowerCase());
  }

  // Apply decision filter
  if (params.decision && params.decision !== 'All' && params.decision !== 'ALL') {
    filtered = filtered.filter((f) => f.decision.toUpperCase() === params.decision?.toUpperCase());
  }

  // Apply fileType filter
  if (params.fileType && params.fileType !== 'All' && params.fileType !== 'ALL') {
    filtered = filtered.filter((f) => f.fileType.toLowerCase() === params.fileType?.toLowerCase());
  }

  const isFiltered =
    Boolean(params.search?.trim()) ||
    (params.status && params.status !== 'All' && params.status !== 'ALL') ||
    (params.decision && params.decision !== 'All' && params.decision !== 'ALL') ||
    (params.fileType && params.fileType !== 'All' && params.fileType !== 'ALL');

  const effectiveTotal = isFiltered ? filtered.length : total;
  const totalPages = Math.max(1, Math.ceil(effectiveTotal / pageSize));

  let pageFiles: FileItem[];

  if (isFiltered) {
    const startIndex = (page - 1) * pageSize;
    pageFiles = filtered.slice(startIndex, startIndex + pageSize);
  } else {
    // Unfiltered full collection
    const startIndex = (page - 1) * pageSize;
    if (page === 1) {
      pageFiles = CANONICAL_REFERENCE_FILES.slice(0, pageSize);
    } else {
      // Deterministically generate synthetic files for requested page
      pageFiles = [];
      for (let i = 0; i < pageSize && startIndex + i < total; i++) {
        pageFiles.push(createSyntheticFile(startIndex + i - 8));
      }
    }
  }

  return {
    files: pageFiles,
    total: effectiveTotal,
    page,
    pageSize,
    totalPages,
  };
}
