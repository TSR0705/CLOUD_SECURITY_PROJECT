import { describe, it, expect, vi } from 'vitest';
import {
  formatBytes,
  truncateHash,
  formatDate,
  formatRelativeTime,
  cn,
} from '../../../apps/dashboard/src/lib/utils.js';
import { NAVIGATION_GROUPS } from '../../../apps/dashboard/src/lib/constants/navigation.js';
import {
  ApiClient,
  ApiError,
  type ProblemDetails,
} from '../../../apps/dashboard/src/lib/api/client.js';
import { variants, transitions } from '../../../apps/dashboard/src/lib/animations/index.js';
import type { UserRole } from '../../../apps/dashboard/src/types/navigation.js';

describe('Phase P31: Dashboard Foundation & Core Architecture', () => {
  // =========================================================================
  // 1. Utility Functions
  // =========================================================================
  describe('Formatting Utilities', () => {
    it('formatBytes converts raw byte values into human-readable strings', () => {
      expect(formatBytes(0)).toBe('0 B');
      expect(formatBytes(1024)).toBe('1 KB');
      expect(formatBytes(1048576)).toBe('1 MB');
      expect(formatBytes(1572864)).toBe('1.5 MB');
      expect(formatBytes(1073741824)).toBe('1 GB');
    });

    it('truncateHash preserves short strings and truncates 64-char hashes', () => {
      expect(truncateHash('')).toBe('');
      expect(truncateHash('short')).toBe('short');

      const sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      const truncated = truncateHash(sha256, 8, 8);
      expect(truncated).toBe('e3b0c442...7852b855');
      expect(truncated.length).toBe(19);
    });

    it('formatDate formats ISO timestamps into localized strings', () => {
      const iso = '2026-10-21T12:00:00.000Z';
      const formatted = formatDate(iso);
      expect(formatted).toContain('2026');
      expect(formatDate('invalid-date')).toBe('Invalid date');
    });

    it('formatRelativeTime produces accurate humanized intervals', () => {
      const now = Date.now();
      expect(formatRelativeTime(new Date(now - 2000))).toBe('just now');
      expect(formatRelativeTime(new Date(now - 30000))).toBe('30s ago');
      expect(formatRelativeTime(new Date(now - 120000))).toBe('2m ago');
      expect(formatRelativeTime(new Date(now - 7200000))).toBe('2h ago');
      expect(formatRelativeTime(new Date(now - 86400000))).toBe('1d ago');
    });

    it('cn merges class names and safely resolves Tailwind conflicts', () => {
      expect(cn('px-2 py-1', 'bg-black')).toBe('px-2 py-1 bg-black');
      expect(cn('p-4', 'p-2')).toBe('p-2');
      expect(cn('text-red-500', false && 'text-blue-500', 'text-green-500')).toBe('text-green-500');
    });
  });

  // =========================================================================
  // 2. Navigation & Permission Model
  // =========================================================================
  describe('Navigation & RBAC Visibility', () => {
    function getVisibleItems(role?: UserRole): string[] {
      return NAVIGATION_GROUPS.flatMap((group) =>
        group.items
          .filter((item) => {
            if (!item.requiredRoles || item.requiredRoles.length === 0) return true;
            if (!role) return false;
            return item.requiredRoles.includes(role);
          })
          .map((item) => item.id),
      );
    }

    it('enforces expected group structure (Workspace, Security Operations, Governance & Insights, Platform Owner, Administration)', () => {
      const groupIds = NAVIGATION_GROUPS.map((g) => g.id);
      expect(groupIds).toEqual([
        'workspace',
        'security-operations',
        'governance-insights',
        'platform-owner',
        'administration',
      ]);
      expect(NAVIGATION_GROUPS.reduce((acc, g) => acc + g.items.length, 0)).toBe(13);
    });

    it('contains all 13 canonical routes with correct paths', () => {
      const allHrefs = NAVIGATION_GROUPS.flatMap((g) => g.items.map((i) => i.href));
      expect(allHrefs).toEqual([
        '/overview',
        '/upload',
        '/files',
        '/threats',
        '/quarantine',
        '/storage',
        '/policies',
        '/audit',
        '/analytics',
        '/admin',
        '/users',
        '/health',
        '/settings',
      ]);
    });

    it('allows admin role to view all 13 navigation items', () => {
      const adminItems = getVisibleItems('admin');
      expect(adminItems).toHaveLength(13);
      expect(adminItems).toContain('owner-console');
      expect(adminItems).toContain('policies');
      expect(adminItems).toContain('storage');
      expect(adminItems).toContain('users');
      expect(adminItems).toContain('health');
    });

    it('restricts analyst role from platform administration items', () => {
      const analystItems = getVisibleItems('analyst');
      expect(analystItems).toContain('overview');
      expect(analystItems).toContain('threats');
      expect(analystItems).toContain('quarantine');
      expect(analystItems).toContain('policies');
      expect(analystItems).not.toContain('storage');
      expect(analystItems).not.toContain('users');
      expect(analystItems).not.toContain('health');
      expect(analystItems).not.toContain('owner-console');
    });

    it('restricts auditor role to audit and public items', () => {
      const auditorItems = getVisibleItems('auditor');
      expect(auditorItems).toContain('overview');
      expect(auditorItems).toContain('audit');
      expect(auditorItems).not.toContain('threats');
      expect(auditorItems).not.toContain('quarantine');
      expect(auditorItems).not.toContain('storage');
      expect(auditorItems).not.toContain('users');
      expect(auditorItems).not.toContain('health');
    });

    it('restricts unauthenticated visitors to non-role items only', () => {
      const publicItems = getVisibleItems(undefined);
      expect(publicItems).toContain('overview');
      expect(publicItems).toContain('upload');
      expect(publicItems).toContain('files');
      expect(publicItems).toContain('analytics');
      expect(publicItems).toContain('settings');
      expect(publicItems).not.toContain('threats');
      expect(publicItems).not.toContain('storage');
      expect(publicItems).not.toContain('users');
    });
  });

  // =========================================================================
  // 3. Centralized API Client & Problem Details Normalization
  // =========================================================================
  describe('Centralized ApiClient & Error Normalization', () => {
    it('normalizes HTTP error responses into RFC 7807 ApiError', async () => {
      const problemPayload: ProblemDetails = {
        type: 'urn:sug:error:validation',
        title: 'Validation Error',
        status: 400,
        detail: 'filename is required',
        instance: '/api/v1/upload/session',
      };

      global.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 400,
        json: async () => problemPayload,
      });

      const client = new ApiClient('http://127.0.0.1:3000');

      await expect(client.get('/api/v1/policies')).rejects.toThrow(ApiError);

      try {
        await client.get('/api/v1/policies');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(400);
        expect(apiErr.problem.detail).toBe('filename is required');
        expect(apiErr.problem.type).toBe('urn:sug:error:validation');
      }
    });

    it('retries request once upon 401 when onUnauthorized returns fresh token', async () => {
      let callCount = 0;
      global.fetch = vi.fn().mockImplementation(async () => {
        callCount++;
        if (callCount === 1) {
          return {
            ok: false,
            status: 401,
            json: async () => ({
              type: 'urn:sug:error:unauthorized',
              title: 'Unauthorized',
              status: 401,
              detail: 'Token expired',
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({ data: 'authenticated_success' }),
        };
      });

      const onUnauthorized = vi.fn().mockResolvedValue('fresh_rotated_jwt');
      const client = new ApiClient('http://127.0.0.1:3000');

      const result = await client.get<{ data: string }>('/api/v1/secure', {
        token: 'expired_jwt',
        onUnauthorized,
      });

      expect(callCount).toBe(2);
      expect(onUnauthorized).toHaveBeenCalledTimes(1);
      expect(result).toEqual({ data: 'authenticated_success' });
    });

    it('fails closed when network connection drops', async () => {
      global.fetch = vi.fn().mockRejectedValue(new Error('Connection refused'));
      const client = new ApiClient('http://127.0.0.1:3000');

      await expect(client.get('/api/v1/policies')).rejects.toThrow(ApiError);
      try {
        await client.get('/api/v1/policies');
      } catch (err) {
        const apiErr = err as ApiError;
        expect(apiErr.status).toBe(500);
        expect(apiErr.problem.type).toBe('urn:sug:error:network');
      }
    });
  });

  // =========================================================================
  // 4. Animation Variants & Design System Tokens
  // =========================================================================
  describe('Animation Variants & Specifications', () => {
    it('enforces exact sidebar widths (248px expanded, 72px collapsed)', () => {
      expect(variants.sidebar.expanded.width).toBe(248);
      expect(variants.sidebar.collapsed.width).toBe(72);
      expect(transitions.sidebar.duration).toBe(0.2); // 200ms
    });

    it('enforces timing bounds across shell components', () => {
      expect(transitions.navigation.duration).toBe(0.16); // 160ms (140-180ms range)
      expect(transitions.tooltip.duration).toBe(0.12); // 120ms (100-140ms range)
      expect(transitions.drawer.duration).toBe(0.24); // 240ms (220-260ms range)
      expect(transitions.dialog.duration).toBe(0.18); // 180ms (160-200ms range)
    });
  });
});
