/**
 * @sug/dashboard - Settings service (live API only). Saves are validated server-side; policy
 * settings create a new immutable policy version.
 */
import { apiClient } from './client';
import { qs } from './qs';
import type { SaveResult, SettingsUpdate, SystemSettings } from '../types/domain';

export class SettingsService {
  getSettings(applicationId?: string): Promise<SystemSettings> {
    return apiClient.get<SystemSettings>(`/api/v1/settings${qs({ applicationId })}`);
  }

  saveSettings(update: SettingsUpdate): Promise<SaveResult> {
    return apiClient.put<SaveResult>('/api/v1/settings', update);
  }

  resetDefaults(): Promise<SaveResult> {
    return apiClient.post<SaveResult>('/api/v1/settings/reset');
  }
}

export const settingsService = new SettingsService();
