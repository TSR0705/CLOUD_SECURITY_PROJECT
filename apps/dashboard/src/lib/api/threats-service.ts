/**
 * @sug/dashboard - Threat Detection service (live API only).
 */
import { apiClient } from './client';
import { qs } from './qs';
import type {
  FileInspection,
  PaginatedScanResults,
  RescannableFile,
  ScanResultQueryParams,
  ThreatMetricsData,
} from '../types/domain';

export class ThreatsService {
  getThreatMetrics(timeframe = 'Week'): Promise<ThreatMetricsData> {
    return apiClient.get<ThreatMetricsData>(`/api/v1/threats/metrics${qs({ timeframe })}`);
  }

  getScanResults(params: ScanResultQueryParams = {}): Promise<PaginatedScanResults> {
    return apiClient.get<PaginatedScanResults>(
      `/api/v1/scans${qs({
        page: params.page ?? 1,
        pageSize: params.pageSize ?? 5,
        search: params.search,
        riskLevel: params.riskLevel,
        decision: params.decision,
        timeframe: params.timeframe,
      })}`,
    );
  }

  getRescannable(): Promise<{ files: RescannableFile[] }> {
    return apiClient.get<{ files: RescannableFile[] }>('/api/v1/scans/rescannable');
  }

  rescan(fileId: string): Promise<{ scanJobId: string; status: string; fileId: string }> {
    return apiClient.post('/api/v1/scans/rescan', { fileId });
  }

  inspect(fileId: string): Promise<FileInspection> {
    return apiClient.get<FileInspection>(
      `/api/v1/dashboard/files/${encodeURIComponent(fileId)}/inspection`,
    );
  }
}

export const threatsService = new ThreatsService();
