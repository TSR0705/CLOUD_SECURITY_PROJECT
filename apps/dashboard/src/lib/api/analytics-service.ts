/**
 * @sug/dashboard - Analytics & Reports service (live API only).
 */
import { apiClient, downloadAttachment } from './client';
import { qs } from './qs';
import type {
  AnalyticsSummaryData,
  ReportItem,
  ReportDetail,
  ReportQueryParams,
  PaginatedReports,
} from '../types/domain';

export class AnalyticsService {
  getAnalyticsSummary(range = '30d'): Promise<AnalyticsSummaryData> {
    return apiClient.get<AnalyticsSummaryData>(`/api/v1/analytics/summary${qs({ range })}`);
  }

  getReports(params: ReportQueryParams = {}): Promise<PaginatedReports> {
    return apiClient.get<PaginatedReports>(
      `/api/v1/reports${qs({ page: params.page ?? 1, pageSize: params.pageSize ?? 5, search: params.search, type: params.type })}`,
    );
  }

  generateReport(type: string, period: string): Promise<ReportItem> {
    return apiClient.post<ReportItem>('/api/v1/reports/generate', { type, period });
  }

  getReport(id: string): Promise<ReportDetail> {
    return apiClient.get<ReportDetail>(`/api/v1/reports/${encodeURIComponent(id)}`);
  }

  downloadReport(id: string, format: 'csv' | 'json' = 'csv'): Promise<void> {
    return downloadAttachment(
      `/api/v1/reports/${encodeURIComponent(id)}/download?format=${format}`,
      `report.${format}`,
    );
  }
}

export const analyticsService = new AnalyticsService();
