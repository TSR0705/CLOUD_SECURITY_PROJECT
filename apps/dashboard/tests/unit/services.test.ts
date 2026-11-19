/**
 * Every dashboard service talks to the live gateway API: these tests pin the endpoint, method
 * and query/body each screen relies on (no in-browser data).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { dashboardService } from '@/lib/api/dashboard-service';
import { filesService } from '@/lib/api/files-service';
import { policiesService } from '@/lib/api/policies-service';
import { quarantineService } from '@/lib/api/quarantine-service';
import { usersService } from '@/lib/api/users-service';
import { settingsService } from '@/lib/api/settings-service';
import { healthService } from '@/lib/api/health-service';
import { analyticsService } from '@/lib/api/analytics-service';
import { threatsService } from '@/lib/api/threats-service';
import { storageService } from '@/lib/api/storage-service';

const fetchMock = vi.fn();
const last = () => {
  const [url, init] = fetchMock.mock.calls.at(-1)!;
  return {
    url: String(url),
    method: (init?.method ?? 'GET') as string,
    body: init?.body ? JSON.parse(String(init.body)) : undefined,
  };
};

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(
    async () =>
      new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }),
  );
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe('dashboard services → gateway endpoints', () => {
  it('overview, profile, notifications, applications', async () => {
    await dashboardService.getOverview();
    expect(last()).toMatchObject({ url: '/api/v1/dashboard/overview?range=30d', method: 'GET' });
    await dashboardService.getOverview('7d');
    expect(last().url).toBe('/api/v1/dashboard/overview?range=7d');
    await dashboardService.getNotifications();
    expect(last().url).toBe('/api/v1/dashboard/notifications');
    await dashboardService.getApplications();
    expect(last().url).toBe('/api/v1/dashboard/applications');
  });

  it('file list forwards filters and omits "All Time"', async () => {
    await filesService.getFiles({
      page: 2,
      pageSize: 8,
      search: 'inv',
      decision: 'BLOCK',
      dateRange: 'All Time',
    });
    expect(last().url).toBe('/api/v1/dashboard/files?page=2&pageSize=8&search=inv&decision=BLOCK');
    await filesService.getFiles({ dateRange: 'Last 7 Days' });
    expect(last().url).toContain('dateRange=Last+7+Days');
  });

  it('policies: history, restore and save create new versions server-side', async () => {
    await policiesService.getVersions('app-1');
    expect(last().url).toBe('/api/v1/dashboard/policies/applications/app-1');
    await policiesService.restore('pol-1');
    expect(last()).toMatchObject({
      url: '/api/v1/dashboard/policies/pol-1/restore',
      method: 'POST',
    });
    await policiesService.saveDocument('app-1', { name: 'p' });
    expect(last()).toMatchObject({
      url: '/api/v1/dashboard/policies/applications/app-1',
      method: 'PUT',
      body: { document: { name: 'p' } },
    });
  });

  it('quarantine review goes through the security-decision review endpoint', async () => {
    await quarantineService.review('dec-1', 'ALLOW', 'verified benign by analyst');
    expect(last()).toMatchObject({
      url: '/api/v1/security-decisions/dec-1/review',
      method: 'POST',
      body: { action: 'ALLOW', justification: 'verified benign by analyst' },
    });
    await quarantineService.getFiles({ status: 'Blocked', riskLevel: 'All', page: 1, pageSize: 5 });
    expect(last().url).toBe('/api/v1/quarantine/files?page=1&pageSize=5&status=Blocked');
  });

  it('users, settings, health, analytics, threats, storage', async () => {
    await usersService.updateUser('u-1', { status: 'Locked' });
    expect(last()).toMatchObject({
      url: '/api/v1/users/u-1',
      method: 'PUT',
      body: { status: 'Locked' },
    });
    await usersService.deleteUser('u-1');
    expect(last()).toMatchObject({ url: '/api/v1/users/u-1', method: 'DELETE' });
    await settingsService.saveSettings({ configuration: { allowFileUploads: false } });
    expect(last()).toMatchObject({ url: '/api/v1/settings', method: 'PUT' });
    await healthService.getEvents({ page: 1, pageSize: 5, severity: 'Critical' });
    expect(last().url).toBe('/api/v1/health/events?page=1&pageSize=5&severity=Critical');
    await analyticsService.generateReport('Security', 'Last 7 Days');
    expect(last()).toMatchObject({
      url: '/api/v1/reports/generate',
      method: 'POST',
      body: { type: 'Security', period: 'Last 7 Days' },
    });
    await threatsService.rescan('f-1');
    expect(last()).toMatchObject({
      url: '/api/v1/scans/rescan',
      method: 'POST',
      body: { fileId: 'f-1' },
    });
    await storageService.verifyIntegrity('f-1');
    expect(last()).toMatchObject({ url: '/api/v1/storage/files/f-1/verify', method: 'POST' });
  });
});
