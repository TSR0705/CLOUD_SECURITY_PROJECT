/**
 * @sug/dashboard - Quarantine service (live API only).
 * Release/block use the human-review endpoint (superseding decision + justification + audit).
 */
import { apiClient, downloadAttachment } from './client';
import { qs } from './qs';
import type {
  PaginatedQuarantineFiles,
  QuarantineFile,
  QuarantineManagementMetrics,
  QuarantineOperationalMetrics,
  QuarantineQueryParams,
  ReviewResult,
} from '../types/domain';

function query(p: QuarantineQueryParams) {
  return qs({
    page: p.page ?? 1,
    pageSize: p.pageSize ?? 5,
    search: p.search,
    riskLevel: p.riskLevel,
    status: p.status,
    scanStatus: p.scanStatus,
    fileType: p.fileType,
    dateRange: p.dateRange,
  });
}

export class QuarantineService {
  getOperationalMetrics(): Promise<QuarantineOperationalMetrics> {
    return apiClient.get('/api/v1/quarantine/operational/metrics');
  }

  getManagementMetrics(): Promise<QuarantineManagementMetrics> {
    return apiClient.get('/api/v1/quarantine/management/metrics');
  }

  getFiles(params: QuarantineQueryParams = {}): Promise<PaginatedQuarantineFiles<QuarantineFile>> {
    return apiClient.get(`/api/v1/quarantine/files${query(params)}`);
  }

  review(
    decisionId: string,
    action: 'ALLOW' | 'BLOCK',
    justification: string,
  ): Promise<ReviewResult> {
    return apiClient.post(`/api/v1/security-decisions/${encodeURIComponent(decisionId)}/review`, {
      action,
      justification,
    });
  }

  deleteFile(fileId: string): Promise<void> {
    return apiClient.delete<void>(`/api/v1/files/${encodeURIComponent(fileId)}`);
  }

  rescanStalled(): Promise<{ candidates: number; queued: number }> {
    return apiClient.post('/api/v1/quarantine/rescan-stalled');
  }

  export(format: 'csv' | 'json', params: QuarantineQueryParams = {}): Promise<void> {
    const rest = { ...params };
    delete rest.page;
    delete rest.pageSize;
    return downloadAttachment(
      `/api/v1/quarantine/export${qs({ format, ...rest })}`,
      `sug-quarantine.${format}`,
    );
  }
}

export const quarantineService = new QuarantineService();
