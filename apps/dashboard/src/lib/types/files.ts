/**
 * Core type definitions for Secure Upload Gateway files and security lifecycle workflows.
 * Corresponds to Reference Image 1 (Upload Center) & Reference Image 2 (File Explorer).
 */

export type DecisionType = 'ALLOW' | 'BLOCK' | 'QUARANTINE' | 'ERROR' | 'PENDING';

export type FileLifecycleStatus = 'Promoted' | 'Blocked' | 'Quarantined' | 'Deleted';

export type FileTypeCategory = 'pdf' | 'com' | 'zip' | 'doc' | 'png' | 'xlsx' | 'exe' | 'other';

export type ScanResultOutcome = 'Clean' | 'Malware' | 'Suspicious' | 'Pending' | 'Error';

export interface ScanResultInfo {
  outcome: ScanResultOutcome;
  label: string; // e.g. "Clean", "Malware (EICAR)", "Suspicious Archive"
  engineDetails?: string | undefined; // e.g. "ClamAV 1.4.1: Clean, YARA: No rule matches"
  severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | undefined;
  confidence?: 'CONFIRMED' | 'HIGH' | 'MEDIUM' | 'LOW' | undefined;
}

export interface FileItem {
  id: string; // file UUID
  fileId: string; // display id, e.g. "#FL-1A2B3C4D" (last 8 hex of the UUID)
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
  applicationId?: string | undefined;
  fileVersionId?: string | undefined;
  storageVersionId?: string | undefined;
  cleanStorageVersionId?: string | undefined;
  storageZone?: 'clean' | 'quarantine' | undefined;
  riskScore?: number | undefined;
  riskLevel?: 'Low' | 'Medium' | 'High' | null | undefined;
  lifecycleStatus?: string | undefined;
  scanStatus?: string | null | undefined;
  applicationName?: string | undefined;
  decisionId?: string | null | undefined;
}

export interface SummaryMetrics {
  totalFiles: number;
  cleanFiles: number;
  quarantinedFiles: number;
  blockedFiles: number;
  totalChange: string;
  cleanChange: string;
  quarantinedChange: string;
  blockedChange: string;
  changeBasis?: string | undefined;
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
  isCancelled?: boolean | undefined;
}

export interface UploadProgress {
  stage: PipelineStage;
  percentage: number;
  statusText: string;
}

export interface FileFilters {
  search?: string | undefined;
  status?: string | undefined; // 'All' | 'Promoted' | 'Blocked' | 'Quarantined'
  decision?: string | undefined; // 'All' | 'ALLOW' | 'BLOCK' | 'QUARANTINE'
  fileType?: string | undefined; // 'All' | 'pdf' | 'com' | 'zip' | 'doc' | 'png' | 'xlsx' | 'exe'
  dateRange?: string | undefined; // 'Last 7 Days' | 'Today' | 'Last 30 Days' | 'All Time'
  page?: number | undefined;
  pageSize?: number | undefined;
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

export interface UploadOutcome {
  fileId: string;
  sessionId: string;
  sha256: string;
  file: FileItem | null;
}

export interface FilesService {
  getFiles(filters?: FileFilters): Promise<PaginatedFilesResponse>;
  getSummaryMetrics(): Promise<SummaryMetrics>;
  getRecentUploads(limit?: number): Promise<{ uploads: FileItem[]; total: number }>;
  upload(
    file: File,
    onProgress: (progress: UploadProgress) => void,
    abortSignal?: AbortSignal,
    applicationId?: string,
  ): Promise<UploadOutcome>;
  getFileById(id: string): Promise<FileItem | null>;
}
