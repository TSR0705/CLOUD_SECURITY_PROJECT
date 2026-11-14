import type { FileItem, FileTypeCategory } from '@/lib/types/files';
import {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
  SUPPORTED_EXTENSIONS,
  getFileTypeCategory,
  formatShortSha256 as formatShortSha256Canonical,
} from '@/lib/data/fixtures';
import { formatBytes } from '@/lib/api/files-service';

export {
  CANONICAL_REFERENCE_FILES,
  CANONICAL_SUMMARY_METRICS,
  MAX_FILE_SIZE_BYTES,
  SUPPORTED_EXTENSIONS,
};

export const CANONICAL_RECENT_UPLOADS = CANONICAL_REFERENCE_FILES.slice(0, 5);

export function getFileCategory(filename: string): FileTypeCategory {
  return getFileTypeCategory(filename);
}

export function getMimeType(filename: string): string {
  const category = getFileCategory(filename);
  switch (category) {
    case 'pdf':
      return 'application/pdf';
    case 'com':
      return 'application/x-msdownload';
    case 'zip':
      return 'application/zip';
    case 'doc':
      return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    case 'png':
      return 'image/png';
    case 'xlsx':
      return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
    case 'exe':
      return 'application/x-msdownload';
    default:
      return 'application/octet-stream';
  }
}

export function formatShortSha256(sha256: string): string {
  return formatShortSha256Canonical(sha256);
}

export function formatFileSize(bytes: number): string {
  return formatBytes(bytes);
}

export interface MockFileOptions {
  name: string;
  sizeBytes: number;
  mimeType?: string;
  lastModified?: number;
}

export function createMockFile(options: MockFileOptions): File {
  const { name, sizeBytes, mimeType, lastModified = Date.now() } = options;
  const resolvedMime = mimeType || getMimeType(name);

  if (typeof globalThis.File !== 'undefined') {
    try {
      const sampleContent = new Uint8Array(Math.min(Math.max(0, sizeBytes), 1024));
      const blob = new Blob([sampleContent], { type: resolvedMime });
      const f = new File([blob], name, {
        type: resolvedMime,
        lastModified,
      });
      Object.defineProperty(f, 'size', {
        value: sizeBytes,
        writable: false,
        configurable: true,
      });
      return f;
    } catch {
      // Fallback
    }
  }

  const dummyFile: unknown = {
    name,
    size: sizeBytes,
    type: resolvedMime,
    lastModified,
    slice: () => new Blob([]),
    text: async () => '',
    arrayBuffer: async () => new ArrayBuffer(0),
    stream: () => ({}) as unknown as ReadableStream,
  };
  return dummyFile as File;
}

export const TEST_FILE_SCENARIOS = {
  validPdfSmall: () => createMockFile({ name: 'invoice.pdf', sizeBytes: 2516582 }),
  validPng: () => createMockFile({ name: 'design.png', sizeBytes: 3984588 }),
  validMaxBoundary: () =>
    createMockFile({ name: 'archive-500mb.zip', sizeBytes: MAX_FILE_SIZE_BYTES }),
  oversizedBoundary: () =>
    createMockFile({ name: 'oversized.zip', sizeBytes: MAX_FILE_SIZE_BYTES + 1 }),
  oversizedHuge: () => createMockFile({ name: 'giant-backup.iso', sizeBytes: 1024 * 1024 * 1024 }),
  zeroByte: () => createMockFile({ name: 'empty.pdf', sizeBytes: 0 }),
  malwareEicar: () => createMockFile({ name: 'eicar.com', sizeBytes: 68 }),
  executableBlocked: () => createMockFile({ name: 'setup.exe', sizeBytes: 96 * 1024 * 1024 }),
  doubleExtensionRejected: () => createMockFile({ name: 'report.pdf.exe', sizeBytes: 1024 }),
  mixedCaseValid: () => createMockFile({ name: 'FINANCIAL_DATA.XLSX', sizeBytes: 5000 }),
  pathTraversal: () => createMockFile({ name: '../../etc/shadow', sizeBytes: 2048 }),
  unicodeFilename: () =>
    createMockFile({ name: '日本語_セキュリティ_2026.pdf', sizeBytes: 1500000 }),
};

export function createSyntheticFiles(
  count: number,
  options?: {
    fileType?: FileTypeCategory;
    status?: FileItem['status'];
    decision?: FileItem['decision'];
    startIndex?: number;
  },
): FileItem[] {
  const result: FileItem[] = [];
  const start = options?.startIndex ?? 1;

  for (let i = 0; i < count; i++) {
    const idx = start + i;
    const fileIdNum = 3000 + idx;
    const fileType =
      options?.fileType ?? (['pdf', 'png', 'zip', 'doc', 'xlsx'][idx % 5] as FileTypeCategory);
    const decision =
      options?.decision ?? (idx % 10 === 0 ? 'BLOCK' : idx % 7 === 0 ? 'QUARANTINE' : 'ALLOW');
    const status =
      options?.status ??
      (decision === 'ALLOW' ? 'Promoted' : decision === 'BLOCK' ? 'Blocked' : 'Quarantined');
    const name = `test_file_${idx}.${fileType}`;
    const hex = (idx * 12345).toString(16).padStart(8, '0');
    const sha256 = `${hex}f9b20e11893a7e4b52c3848123cba70f7a63459128de14f52e391b453c${hex}`.slice(
      0,
      64,
    );
    const sha256Short = formatShortSha256(sha256);

    result.push({
      id: `FL-${fileIdNum}`,
      fileId: `#FL-${fileIdNum}`,
      name,
      fileType,
      sizeBytes: 1024 * (idx + 1),
      formattedSize: formatFileSize(1024 * (idx + 1)),
      sha256,
      sha256Short,
      uploadedAt: new Date(Date.now() - (idx + 1) * 3600000).toISOString(),
      formattedTime: '12:00 UTC',
      scanResult: {
        outcome: decision === 'ALLOW' ? 'Clean' : decision === 'BLOCK' ? 'Malware' : 'Suspicious',
        label:
          decision === 'ALLOW'
            ? 'Clean'
            : decision === 'BLOCK'
              ? 'Malware Detected'
              : 'Suspicious Archive',
        engineDetails:
          decision === 'ALLOW'
            ? 'ClamAV 1.4.1: Clean, YARA: No rule matches'
            : 'Threat heuristics flagged',
        severity: decision === 'ALLOW' ? 'INFO' : decision === 'BLOCK' ? 'CRITICAL' : 'HIGH',
        confidence: 'CONFIRMED',
      },
      decision,
      status,
      mimeType: getMimeType(name),
      storageZone: decision === 'ALLOW' ? 'clean' : 'quarantine',
    });
  }

  return result;
}

export const CSV_HEADER = 'File ID,File Name,Size,SHA-256,Decision,Status,Uploaded';

export function exportToCsv(files: FileItem[]): string {
  const rows = files.map(
    (f) =>
      `"${f.fileId}","${f.name}","${f.formattedSize}","${f.sha256}","${f.decision}","${f.status}","${f.uploadedAt}"`,
  );
  return [CSV_HEADER, ...rows].join('\n');
}

export function parseCsv(csv: string): Array<Record<string, string>> {
  const lines = csv.trim().split('\n');
  if (lines.length === 0) return [];
  const header = lines[0].split(',').map((h) => h.trim().replace(/^"|"$/g, ''));
  const rows = lines.slice(1);

  return rows.map((line) => {
    const values: string[] = [];
    const regex = /(?:^|,)(?:"([^"]*(?:""[^"]*)*)"|([^,]*))/g;
    let match: RegExpExecArray | null;
    while ((match = regex.exec(line)) !== null) {
      const val = match[1] !== undefined ? match[1].replace(/""/g, '"') : match[2];
      values.push(val);
      if (regex.lastIndex >= line.length) break;
    }

    const rowObj: Record<string, string> = {};
    header.forEach((key, i) => {
      rowObj[key] = values[i] ?? '';
    });
    return rowObj;
  });
}
