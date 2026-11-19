/**
 * @sug/dashboard - System Audit Log service (live API only).
 */
import { apiClient, downloadAttachment } from './client';
import { qs } from './qs';
import type {
  AuditLogEntry,
  AuditLogQueryParams,
  AuditMetricsData,
  AuditVerifyResult,
  PaginatedAuditLogs,
} from '../types/domain';

export class AuditService {
  getAuditMetrics(range = '7d'): Promise<AuditMetricsData> {
    return apiClient.get<AuditMetricsData>(`/api/v1/audit/metrics${qs({ range })}`);
  }

  getAuditLogs(params: AuditLogQueryParams = {}): Promise<PaginatedAuditLogs> {
    return apiClient.get<PaginatedAuditLogs>(
      `/api/v1/audit/logs${qs({
        page: params.page ?? 1,
        pageSize: params.pageSize ?? 5,
        search: params.search,
        severity: params.severity,
        category: params.category,
        range: params.range,
      })}`,
    );
  }

  getAuditEvent(seq: number): Promise<AuditLogEntry> {
    return apiClient.get<AuditLogEntry>(`/api/v1/audit/logs/${seq}`);
  }

  verifyAuditChain(): Promise<AuditVerifyResult> {
    return apiClient.get<AuditVerifyResult>('/api/v1/audit/verify', { timeoutMs: 120_000 });
  }

  exportLogs(format: 'csv' | 'json', params: AuditLogQueryParams = {}): Promise<void> {
    return downloadAttachment(
      `/api/v1/audit/export${qs({ format, search: params.search, severity: params.severity, category: params.category, range: params.range })}`,
      `sug-audit.${format}`,
    );
  }
}

export const auditService = new AuditService();
