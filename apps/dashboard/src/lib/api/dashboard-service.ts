/**
 * @sug/dashboard - Overview, profile, notifications and application list (live API only).
 */
import { apiClient } from './client';
import type {
  ApplicationOption,
  DashboardProfile,
  NotificationItem,
  OverviewData,
} from '../types/domain';

export class DashboardService {
  getOverview(range = '30d'): Promise<OverviewData> {
    return apiClient.get<OverviewData>(
      `/api/v1/dashboard/overview?range=${encodeURIComponent(range)}`,
    );
  }

  getProfile(): Promise<DashboardProfile> {
    return apiClient.get<DashboardProfile>('/api/v1/dashboard/me');
  }

  getNotifications(): Promise<{ items: NotificationItem[]; count: number }> {
    return apiClient.get('/api/v1/dashboard/notifications');
  }

  getApplications(): Promise<{
    applications: ApplicationOption[];
    defaultApplicationId: string | null;
  }> {
    return apiClient.get('/api/v1/dashboard/applications');
  }
}

export const dashboardService = new DashboardService();
