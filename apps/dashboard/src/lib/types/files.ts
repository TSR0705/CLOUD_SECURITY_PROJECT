/**
 * Core type definitions for Secure Upload Gateway files and security lifecycle workflows.
 * Corresponds to Reference Image 1 (Upload Center) & Reference Image 2 (File Explorer).
 */

export type DecisionType = 'ALLOW' | 'BLOCK' | 'QUARANTINE';

export type FileLifecycleStatus = 'Promoted' | 'Blocked' | 'Quarantined';

export type FileTypeCategory = 'pdf' | 'com' | 'zip' | 'doc' | 'png' | 'xlsx' | 'exe' | 'other';

export type ScanResultOutcome = 'Clean' | 'Malware' | 'Suspicious' | 'Pending' | 'Error';

export interface ScanResultInfo {
  outcome: ScanResultOutcome;
  label: string; // e.g. "Clean", "Malware (EICAR)", "Suspicious Archive"
  engineDetails?: string; // e.g. "ClamAV 1.4.1: Clean, YARA: No rule matches"
  severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  confidence?: 'CONFIRMED' | 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface FileItem {
  id: string; // e.g. "FL-2048"
  fileId: string; // e.g. "#FL-2048"
  name: string; // e.g. "invoice.pdf"
  fileType: FileTypeCategory;
  sizeBytes: number;
  formattedSize: string; // e.g. "2.4 MB"
  sha256: string; // 64-char lowercase hexadecimal digest
  sha256Short: string; // e.g. "a3f9b2...d91e"
  uploadedAt: string; // ISO 8601 string
  formattedTime: string; // e.g. "14:29 UTC"
  scanResult: ScanResultInfo;
  decision: DecisionType;
  status: FileLifecycleStatus;
  mimeType: string;
  // Optional backend linkage / forensic metadata
  applicationId?: string;
  fileVersionId?: string;
  storageVersionId?: string;
  cleanStorageVersionId?: string;
  storageZone?: 'clean' | 'quarantine';
  riskScore?: number;
}

export interface SummaryMetrics {
  totalFiles: number; // 1,284
  cleanFiles: number; // 1,174
  quarantinedFiles: number; // 86
  blockedFiles: number; // 24
  totalChange: string; // "+12.4%"
  cleanChange: string; // "+14.1%"
  quarantinedChange: string; // "+18.6%"
  blockedChange: string; // "+33.3%"
}

export type PipelineStage = 'upload' | 'quarantine' | 'scan' | 'decision' | 'promote';

export type StageState = 'completed' | 'active' | 'pending';

export interface PipelineStageInfo {
  id: PipelineStage;
  stageNumber: number;
  label: string;
  state: StageState;
}

export interface CurrentUploadProgress {
  fileName: string;
  fileSizeBytes: number;
  formattedSize: string;
  progressPercent: number; // e.g. 68
  activeStage: PipelineStage;
  statusText: string; // e.g. "12.4 MB • Uploading..."
  isCancelled?: boolean;
}

export interface UploadProgress {
  stage: PipelineStage;
  percentage: number;
  statusText: string;
}

export interface FileFilters {
  search?: string;
  status?: string; // 'All' | 'Promoted' | 'Blocked' | 'Quarantined'
  decision?: string; // 'All' | 'ALLOW' | 'BLOCK' | 'QUARANTINE'
  fileType?: string; // 'All' | 'pdf' | 'com' | 'zip' | 'doc' | 'png' | 'xlsx' | 'exe'
  dateRange?: string; // 'Last 7 Days' | 'Today' | 'Last 30 Days' | 'All Time'
  page?: number;
  pageSize?: number;
}

export type FileFilterParams = FileFilters;

export interface PaginatedFilesResponse {
  files: FileItem[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export type FileListResponse = PaginatedFilesResponse;

export interface FilesService {
  getFiles(filters?: FileFilters): Promise<PaginatedFilesResponse>;
  getSummaryMetrics(): Promise<SummaryMetrics>;
  getRecentUploads(limit?: number): Promise<{ uploads: FileItem[]; total: number }>;
  simulateUpload(
    file: File,
    onProgress: (progress: UploadProgress) => void,
    abortSignal?: AbortSignal,
  ): Promise<FileItem>;
  getFileById(id: string): Promise<FileItem | null>;
  reset?(): void;
}
