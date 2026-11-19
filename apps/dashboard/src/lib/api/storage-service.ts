/**
 * @sug/dashboard - Trusted Storage service (live API only).
 * Downloads use GET /api/v1/files/:id, which decrypts and verifies before releasing plaintext.
 */
import { apiClient, downloadAttachment } from './client';
import { qs } from './qs';
import type {
  IntegrityResult,
  PaginatedTrustedFiles,
  StorageMetricsData,
  TrustedFilesQueryParams,
} from '../types/domain';

export class StorageService {
  getStorageMetrics(trend = 'Week'): Promise<StorageMetricsData> {
    return apiClient.get<StorageMetricsData>(`/api/v1/storage/metrics${qs({ trend })}`);
  }

  getTrustedFiles(params: TrustedFilesQueryParams = {}): Promise<PaginatedTrustedFiles> {
    return apiClient.get<PaginatedTrustedFiles>(
      `/api/v1/storage/files${qs({ page: params.page ?? 1, pageSize: params.pageSize ?? 5, search: params.search, fileType: params.fileType, timeframe: params.timeframe })}`,
    );
  }

  downloadFile(fileId: string, fileName: string): Promise<void> {
    return downloadAttachment(`/api/v1/files/${encodeURIComponent(fileId)}`, fileName);
  }

  verifyIntegrity(fileId: string): Promise<IntegrityResult> {
    return apiClient.post<IntegrityResult>(
      `/api/v1/storage/files/${encodeURIComponent(fileId)}/verify`,
    );
  }

  verifyAll(): Promise<{
    checked: number;
    verified: number;
    failed: number;
    failures: { fileId: string; fileName: string; reason: string }[];
  }> {
    return apiClient.post('/api/v1/storage/verify-all');
  }

  deleteFile(fileId: string): Promise<void> {
    return apiClient.delete<void>(`/api/v1/files/${encodeURIComponent(fileId)}`);
  }
}

export const storageService = new StorageService();
