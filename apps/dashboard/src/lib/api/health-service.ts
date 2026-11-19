/**
 * @sug/dashboard - System Health service (live API only).
 */
import { apiClient } from './client';
import { qs } from './qs';
import type { HealthTelemetryData, PaginatedSystemEvents } from '../types/domain';

export class HealthService {
  getHealthTelemetry(): Promise<HealthTelemetryData> {
    return apiClient.get<HealthTelemetryData>('/api/v1/health/telemetry');
  }

  getEvents(
    params: {
      page?: number | undefined;
      pageSize?: number | undefined;
      severity?: string | undefined;
      search?: string | undefined;
    } = {},
  ): Promise<PaginatedSystemEvents> {
    return apiClient.get<PaginatedSystemEvents>(
      `/api/v1/health/events${qs({ page: params.page ?? 1, pageSize: params.pageSize ?? 5, severity: params.severity, search: params.search })}`,
    );
  }
}

export const healthService = new HealthService();
