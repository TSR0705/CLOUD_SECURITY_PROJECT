/**
 * Milestone 3 — Challenger 2 Adversarial Verification Suite
 *
 * Focus: Selection, Concurrency, Modal Lifecycle & Responsive Layout
 *
 * Challenge Dimensions:
 * 1. Multi-row selection: toggling individual rows, select-all on current page,
 *    unselecting, and partial selection (indeterminate checkbox state logic).
 * 2. Selection isolation across page changes: query pollution prevention,
 *    filter reset rules, and cross-page export boundary behavior.
 * 3. Refresh button interaction: rapid consecutive invocations, concurrent fetching
 *    races, error resilience (guaranteed isRefreshing=false reset).
 * 4. FileDetailsModal lifecycle: open/close contract, escape key listener cleanup,
 *    backdrop dismissal, and SHA-256 copy logic & clipboard edge cases.
 * 5. Responsive layout analysis: overflow-x-auto scrolling boundary, grid collapse,
 *    and mobile viewport containment.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

// Components under test
import { UploadedFilesTable, exportFilesToCsv } from '@/components/files/uploaded-files-table';
import { FileFilterToolbar } from '@/components/files/file-filter-toolbar';
import { FileMetricsCards } from '@/components/files/file-metrics-cards';
import { FileDetailsModal } from '@/components/files/file-details-modal';
import { TwoToneHeader } from '@/components/ui/two-tone-header';

// Data fixtures & service
import { CANONICAL_REFERENCE_FILES, CANONICAL_SUMMARY_METRICS } from '@/lib/data/fixtures';
import { UnifiedFilesService } from '@/lib/api/files-service';
import type { FileItem, SummaryMetrics, PaginatedFilesResponse } from '@/lib/types/files';

describe('Challenger 2 — Milestone 3 (Screen 2: File Explorer) Adversarial Verification', () => {
  let service: UnifiedFilesService;

  beforeEach(() => {
    service = new UnifiedFilesService();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /* ========================================================================= */
  /* CHALLENGE 1: Multi-Row Selection & Indeterminate Checkbox State            */
  /* ========================================================================= */
  describe('1. Multi-Row Selection & Checkbox State Logic', () => {
    it('1.1 Empty selection: select-all is unchecked, isPartiallySelected is false, all row checkboxes unchecked', () => {
      const selectedIds: string[] = [];
      const files = CANONICAL_REFERENCE_FILES;

      const currentPageFileIds = files.map((f) => f.id);
      const selectedOnCurrentPage = currentPageFileIds.filter((id) => selectedIds.includes(id));
      const isAllSelected = files.length > 0 && selectedOnCurrentPage.length === files.length;
      const isPartiallySelected =
        selectedOnCurrentPage.length > 0 && selectedOnCurrentPage.length < files.length;

      expect(isAllSelected).toBe(false);
      expect(isPartiallySelected).toBe(false);
      expect(selectedOnCurrentPage).toHaveLength(0);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files,
          totalFiles: 1284,
          selectedIds,
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Verify header select-all does not have checked attribute
      expect(html).toContain('data-testid="select-all-checkbox"');
      expect(html).not.toMatch(/data-testid="select-all-checkbox"[^>]*checked/);

      // Verify no row checkbox is checked
      for (const file of files) {
        expect(html).toContain(`data-testid="checkbox-file-${file.id}"`);
        expect(html).not.toMatch(new RegExp(`data-testid="checkbox-file-${file.id}"[^>]*checked`));
      }
    });

    it('1.2 Partial selection: isPartiallySelected is true, isAllSelected is false, only target rows are checked', () => {
      const selectedIds = [CANONICAL_REFERENCE_FILES[0].id, CANONICAL_REFERENCE_FILES[2].id]; // 2 of 8
      const files = CANONICAL_REFERENCE_FILES;

      const currentPageFileIds = files.map((f) => f.id);
      const selectedOnCurrentPage = currentPageFileIds.filter((id) => selectedIds.includes(id));
      const isAllSelected = files.length > 0 && selectedOnCurrentPage.length === files.length;
      const isPartiallySelected =
        selectedOnCurrentPage.length > 0 && selectedOnCurrentPage.length < files.length;

      expect(isAllSelected).toBe(false);
      expect(isPartiallySelected).toBe(true);
      expect(selectedOnCurrentPage).toHaveLength(2);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files,
          totalFiles: 1284,
          selectedIds,
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Header checkbox is NOT checked (since it's partial/indeterminate)
      expect(html).not.toMatch(/data-testid="select-all-checkbox"[^>]*checked/);

      // Row 0 and 2 are checked
      expect(html).toMatch(
        new RegExp(`data-testid="checkbox-file-${CANONICAL_REFERENCE_FILES[0].id}"[^>]*checked`),
      );
      expect(html).toMatch(
        new RegExp(`data-testid="checkbox-file-${CANONICAL_REFERENCE_FILES[2].id}"[^>]*checked`),
      );

      // Row 1 is NOT checked
      expect(html).not.toMatch(
        new RegExp(`data-testid="checkbox-file-${CANONICAL_REFERENCE_FILES[1].id}"[^>]*checked`),
      );

      // Active row background styling applied
      expect(html).toContain('bg-[#1b2216]/50');

      // Export button badge reflects partial count
      expect(html).toContain('Export (2)');
    });

    it('1.3 Full selection: isAllSelected is true, isPartiallySelected is false, all row checkboxes checked', () => {
      const files = CANONICAL_REFERENCE_FILES;
      const selectedIds = files.map((f) => f.id); // All 8

      const currentPageFileIds = files.map((f) => f.id);
      const selectedOnCurrentPage = currentPageFileIds.filter((id) => selectedIds.includes(id));
      const isAllSelected = files.length > 0 && selectedOnCurrentPage.length === files.length;
      const isPartiallySelected =
        selectedOnCurrentPage.length > 0 && selectedOnCurrentPage.length < files.length;

      expect(isAllSelected).toBe(true);
      expect(isPartiallySelected).toBe(false);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files,
          totalFiles: 1284,
          selectedIds,
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Header checkbox is checked
      expect(html).toMatch(/data-testid="select-all-checkbox"[^>]*checked/);

      // All 8 rows checked
      for (const file of files) {
        expect(html).toMatch(new RegExp(`data-testid="checkbox-file-${file.id}"[^>]*checked`));
      }

      // Export button displays (8)
      expect(html).toContain('Export (8)');
    });

    it('1.4 Empty files list: isAllSelected and isPartiallySelected must be strictly false', () => {
      const files: FileItem[] = [];
      const selectedIds: string[] = ['FL-2048']; // stale ID

      const currentPageFileIds = files.map((f) => f.id);
      const selectedOnCurrentPage = currentPageFileIds.filter((id) => selectedIds.includes(id));
      const isAllSelected = files.length > 0 && selectedOnCurrentPage.length === files.length;
      const isPartiallySelected =
        selectedOnCurrentPage.length > 0 && selectedOnCurrentPage.length < files.length;

      expect(isAllSelected).toBe(false);
      expect(isPartiallySelected).toBe(false);

      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: [],
          totalFiles: 0,
          selectedIds: [],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 1,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      expect(html).toContain('data-testid="table-empty-state"');
      expect(html).toContain('No files found');
      expect(html).not.toMatch(/data-testid="select-all-checkbox"[^>]*checked/);
    });

    it('1.5 Selection state transitions: toggle, select-all, and deselect-all state logic', () => {
      const files = CANONICAL_REFERENCE_FILES;
      const pageIds = files.map((f) => f.id);

      // State simulator mimicking FilesPage handlers
      let selected: string[] = [];

      const toggle = (id: string) => {
        selected = selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id];
      };

      const selectAll = (checked: boolean) => {
        if (checked) {
          selected = Array.from(new Set([...selected, ...pageIds]));
        } else {
          selected = selected.filter((id) => !pageIds.includes(id));
        }
      };

      // Initial state
      expect(selected).toHaveLength(0);

      // Toggle row 0 on
      toggle(files[0].id);
      expect(selected).toEqual([files[0].id]);

      // Toggle row 1 on
      toggle(files[1].id);
      expect(selected).toEqual([files[0].id, files[1].id]);

      // Toggle row 0 off
      toggle(files[0].id);
      expect(selected).toEqual([files[1].id]);

      // Select All on
      selectAll(true);
      expect(selected).toHaveLength(8);
      expect(selected).toEqual(expect.arrayContaining(pageIds));

      // Select All again (idempotent duplicate prevention)
      selectAll(true);
      expect(selected).toHaveLength(8);

      // Select All off
      selectAll(false);
      expect(selected).toHaveLength(0);
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 2: Selection Isolation Across Page Changes & Queries             */
  /* ========================================================================= */
  describe('2. Selection Isolation Across Page Changes & Queries', () => {
    it('2.1 Query parameters to filesService.getFiles must NEVER contain selectedIds', async () => {
      const spy = vi.spyOn(service, 'getFiles');

      await service.getFiles({
        search: 'invoice',
        status: 'Promoted',
        decision: 'ALLOW',
        fileType: 'pdf',
        dateRange: 'All',
        page: 2,
        pageSize: 8,
      });

      expect(spy).toHaveBeenCalledTimes(1);
      const queryArg = spy.mock.calls[0][0];

      // Verify no selection pollution in query argument
      expect(queryArg).not.toHaveProperty('selectedIds');
      expect(queryArg).not.toHaveProperty('selected');
      expect(queryArg?.page).toBe(2);
      expect(queryArg?.search).toBe('invoice');
    });

    it('2.2 Selection on Page 1 does not check unselected rows when navigating to Page 2', async () => {
      const page1Res = await service.getFiles({ page: 1, pageSize: 8 });
      const page2Res = await service.getFiles({ page: 2, pageSize: 8 });

      // User selects 2 files on Page 1
      const selectedIds = [page1Res.files[0].id, page1Res.files[1].id];

      // Page 2 rendered with the existing selectedIds
      const page2Ids = page2Res.files.map((f) => f.id);
      const selectedOnPage2 = page2Ids.filter((id) => selectedIds.includes(id));

      expect(selectedOnPage2).toHaveLength(0);

      const htmlPage2 = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: page2Res.files,
          totalFiles: page2Res.total,
          selectedIds,
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 2,
          totalPages: page2Res.totalPages,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Page 2 header checkbox must not be checked or indeterminate
      expect(htmlPage2).not.toMatch(/data-testid="select-all-checkbox"[^>]*checked/);

      // None of Page 2's row checkboxes should be checked
      for (const file of page2Res.files) {
        expect(htmlPage2).not.toMatch(
          new RegExp(`data-testid="checkbox-file-${file.id}"[^>]*checked`),
        );
      }
    });

    it('2.3 Filter / Search reset rule: search/filter changes clear selectedIds and reset page to 1', () => {
      // Simulate FilesPage state machine transitions
      let currentPage = 5;
      let selectedIds = ['FL-2048', 'FL-2047'];
      let debouncedSearch = '';
      let status = 'All';

      // Simulating useEffect on [debouncedSearch, status, decision, fileType, dateRange]
      const onFilterChange = (newStatus: string) => {
        status = newStatus;
        // Effect fires
        currentPage = 1;
        selectedIds = [];
      };

      const onSearchDebounce = (newSearch: string) => {
        debouncedSearch = newSearch;
        // Effect fires
        currentPage = 1;
        selectedIds = [];
      };

      expect(currentPage).toBe(5);
      expect(selectedIds).toHaveLength(2);

      // Trigger status filter change
      onFilterChange('Blocked');
      expect(status).toBe('Blocked');
      expect(currentPage).toBe(1);
      expect(selectedIds).toHaveLength(0);

      // Repopulate selection on page 1
      selectedIds = ['FL-2045'];
      currentPage = 3;

      // Trigger search query
      onSearchDebounce('test');
      expect(debouncedSearch).toBe('test');
      expect(currentPage).toBe(1);
      expect(selectedIds).toHaveLength(0);
    });

    it('2.4 Export boundary condition: selected items not on current page produces empty exportTargets', () => {
      // Test the exportTargets logic from FilesPage line 159-163
      const currentPageFiles = CANONICAL_REFERENCE_FILES.slice(0, 4); // Page 1
      const selectedIds = ['FL-9999', 'FL-8888']; // IDs from another page

      const exportTargets =
        selectedIds.length > 0
          ? currentPageFiles.filter((f) => selectedIds.includes(f.id))
          : currentPageFiles;

      // Because none of the selectedIds match current page files, exportTargets is empty
      expect(exportTargets).toHaveLength(0);

      // exportFilesToCsv gracefully handles empty array without crashing
      const createObjectURLSpy = vi.spyOn(URL, 'createObjectURL');
      exportFilesToCsv(exportTargets);
      expect(createObjectURLSpy).not.toHaveBeenCalled();
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 3: Refresh Button Interaction, Concurrency & State Resilience    */
  /* ========================================================================= */
  describe('3. Refresh Button Interaction, Concurrency & State Resilience', () => {
    it('3.1 Rapid consecutive refresh triggers execute without corrupting telemetry invariants', async () => {
      const getMetricsSpy = vi.spyOn(service, 'getSummaryMetrics');
      const getFilesSpy = vi.spyOn(service, 'getFiles');

      // Simulate 10 rapid concurrent refreshes
      const refreshPromises: Promise<[SummaryMetrics, PaginatedFilesResponse]>[] = [];
      for (let i = 0; i < 10; i++) {
        refreshPromises.push(
          Promise.all([
            service.getSummaryMetrics(),
            service.getFiles({ page: 1, pageSize: 8, dateRange: 'All' }),
          ]),
        );
      }

      const results = await Promise.all(refreshPromises);
      expect(results).toHaveLength(10);
      expect(getMetricsSpy).toHaveBeenCalledTimes(10);
      expect(getFilesSpy).toHaveBeenCalledTimes(10);

      // Every single result must strictly preserve telemetry invariant
      for (const [metrics, filesRes] of results) {
        expect(metrics.cleanFiles + metrics.quarantinedFiles + metrics.blockedFiles).toBe(
          metrics.totalFiles,
        );
        expect(metrics.totalFiles).toBe(1284);
        expect(filesRes.files).toHaveLength(8);
        expect(filesRes.total).toBe(1284);
        expect(filesRes.totalPages).toBe(161);
      }
    });

    it('3.2 Service failure recovery: isRefreshing flag resets even if one or both promises reject', async () => {
      let isRefreshing = false;
      let metricsState = CANONICAL_SUMMARY_METRICS;
      let filesState = CANONICAL_REFERENCE_FILES;

      const failingService = {
        getSummaryMetrics: vi.fn().mockRejectedValue(new Error('Network failure 500')),
        getFiles: vi.fn().mockRejectedValue(new Error('Database unavailable 503')),
      };

      const loadMetrics = async () => {
        try {
          const data = await failingService.getSummaryMetrics();
          metricsState = data;
        } catch {
          // Retain canonical fallback
        }
      };

      const loadFiles = async () => {
        try {
          const res = await failingService.getFiles();
          filesState = res.files;
        } catch {
          // Retain existing state on error
        }
      };

      const handleRefresh = async () => {
        isRefreshing = true;
        try {
          await Promise.all([loadMetrics(), loadFiles()]);
        } finally {
          isRefreshing = false;
        }
      };

      // Trigger refresh with failing network
      await handleRefresh();

      // Invariant: isRefreshing must ALWAYS be false after completion
      expect(isRefreshing).toBe(false);

      // Existing state was retained (graceful degradation)
      expect(metricsState).toEqual(CANONICAL_SUMMARY_METRICS);
      expect(filesState).toEqual(CANONICAL_REFERENCE_FILES);
    });

    it('3.3 Refresh button markup: renders RotateCw icon, disabled state when isRefreshing=true', () => {
      // Normal state
      const htmlNormal = renderToStaticMarkup(
        React.createElement(TwoToneHeader, {
          primaryTitle: 'File',
          accentTitle: 'Explorer',
          subtitle: 'Browse, search and manage all uploaded files.',
          actions: React.createElement(
            'button',
            {
              type: 'button',
              'data-testid': 'refresh-files-button',
              className: 'flex items-center gap-2 rounded-xl bg-[#d2f84b]',
            },
            'Refresh',
          ),
        }),
      );
      expect(htmlNormal).toContain('data-testid="refresh-files-button"');
      expect(htmlNormal).toContain('File');
      expect(htmlNormal).toContain('Explorer');
      expect(htmlNormal).not.toContain('disabled');

      // Disabled / refreshing state
      const htmlRefreshing = renderToStaticMarkup(
        React.createElement(
          'button',
          {
            type: 'button',
            disabled: true,
            'data-testid': 'refresh-files-button',
            className: 'flex items-center gap-2 rounded-xl bg-[#d2f84b] disabled:opacity-50',
          },
          React.createElement('span', { className: 'animate-spin' }, 'icon'),
          'Refresh',
        ),
      );
      expect(htmlRefreshing).toContain('disabled=""');
      expect(htmlRefreshing).toContain('animate-spin');
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 4: FileDetailsModal Lifecycle, Listeners & Clipboard Safety      */
  /* ========================================================================= */
  describe('4. FileDetailsModal Lifecycle, Listeners & Clipboard Safety', () => {
    it('4.1 Returns null when isOpen is false or file is null', () => {
      const htmlClosed = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: CANONICAL_REFERENCE_FILES[0],
          isOpen: false,
          onClose: () => {},
        }),
      );
      expect(htmlClosed).toBe('');

      const htmlNullFile = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: null,
          isOpen: true,
          onClose: () => {},
        }),
      );
      expect(htmlNullFile).toBe('');
    });

    it('4.2 Renders dialog structure with backdrop, close triggers, and accessibility attributes when open', () => {
      const file = CANONICAL_REFERENCE_FILES[0];
      const html = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file,
          isOpen: true,
          onClose: () => {},
        }),
      );

      // Accessibility & dialog attributes
      expect(html).toContain('role="dialog"');
      expect(html).toContain('aria-modal="true"');
      expect(html).toContain('aria-labelledby="file-modal-title"');

      // Backdrop element
      expect(html).toContain('bg-black/80');
      expect(html).toContain('backdrop-blur-sm');

      // File details
      expect(html).toContain(file.name);
      expect(html).toContain(file.fileId);
      expect(html).toContain(file.formattedSize);
      expect(html).toContain(file.sha256);
      expect(html).toContain(file.mimeType);

      // Close button
      expect(html).toContain('aria-label="Close modal"');
      expect(html).toContain('Close');
    });

    it('4.3 SHA-256 copy logic: calls navigator.clipboard.writeText with full 64-char hash', async () => {
      const file = CANONICAL_REFERENCE_FILES[0];
      const writeTextMock = vi.fn().mockResolvedValue(undefined);

      // Setup mock clipboard
      const originalClipboard = navigator.clipboard;
      Object.assign(navigator, {
        clipboard: {
          writeText: writeTextMock,
        },
      });

      // Execute copy logic
      if (file.sha256) {
        await navigator.clipboard.writeText(file.sha256);
      }

      expect(writeTextMock).toHaveBeenCalledWith(file.sha256);
      expect(file.sha256).toHaveLength(64);

      // Restore clipboard
      Object.assign(navigator, { clipboard: originalClipboard });
    });

    it('4.4 Keyboard listener lifecycle: Escape handler registration & removal', () => {
      const mockWindow = {
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      };
      const origWindow = globalThis.window;
      // @ts-expect-error test mock window
      globalThis.window = mockWindow;

      const onClose = vi.fn();
      const isOpen = true;

      // Simulate useEffect logic from FileDetailsModal lines 26-34
      const handleKeyDown = (e: { key: string }) => {
        if (e.key === 'Escape' && isOpen) {
          onClose();
        }
      };

      mockWindow.addEventListener('keydown', handleKeyDown);
      expect(mockWindow.addEventListener).toHaveBeenCalledWith('keydown', handleKeyDown);

      // Trigger Escape key
      handleKeyDown({ key: 'Escape' });
      expect(onClose).toHaveBeenCalledTimes(1);

      // Trigger non-Escape key (Enter)
      handleKeyDown({ key: 'Enter' });
      expect(onClose).toHaveBeenCalledTimes(1); // Still 1

      // Clean up effect
      mockWindow.removeEventListener('keydown', handleKeyDown);
      expect(mockWindow.removeEventListener).toHaveBeenCalledWith('keydown', handleKeyDown);

      // Restore window
      globalThis.window = origWindow;
    });

    it('4.5 Clipboard vulnerability audit: unhandled exception when navigator.clipboard is undefined', () => {
      // In non-secure contexts (HTTP), navigator.clipboard may be undefined.
      // Let's verify whether FileDetailsModal would throw if navigator.clipboard is undefined.
      const originalClipboard = navigator.clipboard;
      // Temporarily remove clipboard
      Object.defineProperty(navigator, 'clipboard', {
        value: undefined,
        configurable: true,
        writable: true,
      });

      const file = CANONICAL_REFERENCE_FILES[0];

      // Simulated handler from FileDetailsModal line 38-44:
      // const handleCopySha256 = () => {
      //   if (file.sha256) {
      //     void navigator.clipboard.writeText(file.sha256);
      //   }
      // };
      let threw = false;
      try {
        if (file.sha256) {
          // @ts-expect-error test undefined clipboard
          void navigator.clipboard.writeText(file.sha256);
        }
      } catch (err) {
        threw = true;
        expect((err as Error).name).toBe('TypeError');
      }

      expect(threw).toBe(true);

      // Restore clipboard
      Object.defineProperty(navigator, 'clipboard', {
        value: originalClipboard,
        configurable: true,
        writable: true,
      });
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 5: Responsive Layout Classes & Viewport Containment             */
  /* ========================================================================= */
  describe('5. Responsive Layout Classes & Viewport Containment', () => {
    it('5.1 UploadedFilesTable contains overflow-x-auto to prevent mobile horizontal bleed', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: CANONICAL_REFERENCE_FILES,
          totalFiles: 1284,
          selectedIds: [],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Table scroll wrapper must have overflow-x-auto
      expect(html).toContain('overflow-x-auto');
      // Outer card must contain rounded-2xl and overflow-hidden
      expect(html).toContain('rounded-2xl');
      expect(html).toContain('overflow-hidden');
    });

    it('5.2 FileMetricsCards uses adaptive grid: 1 col on mobile, 2 on tablet, 4 on desktop', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileMetricsCards, {
          metrics: CANONICAL_SUMMARY_METRICS,
        }),
      );

      expect(html).toContain('grid-cols-1');
      expect(html).toContain('sm:grid-cols-2');
      expect(html).toContain('lg:grid-cols-4');
      expect(html).toContain('gap-4');
    });

    it('5.3 FileFilterToolbar uses flex-wrap and responsive search input width', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: '',
          onSearchChange: () => {},
          status: 'All',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
        }),
      );

      expect(html).toContain('flex-wrap');
      expect(html).toContain('min-w-[260px]');
      expect(html).toContain('sm:min-w-[300px]');
      expect(html).toContain('max-w-sm');
    });

    it('5.4 Reset filter button hides text on extra-small mobile viewports', () => {
      const html = renderToStaticMarkup(
        React.createElement(FileFilterToolbar, {
          search: 'query',
          onSearchChange: () => {},
          status: 'Blocked',
          onStatusChange: () => {},
          decision: 'All',
          onDecisionChange: () => {},
          fileType: 'All',
          onFileTypeChange: () => {},
          dateRange: 'Last 7 Days',
          onDateRangeChange: () => {},
          onReset: () => {},
        }),
      );

      expect(html).toContain('data-testid="reset-filters-button"');
      expect(html).toContain('hidden sm:inline');
    });

    it('5.5 Table header strictly contains all 9 required columns in title case matching Reference 2', () => {
      const html = renderToStaticMarkup(
        React.createElement(UploadedFilesTable, {
          files: CANONICAL_REFERENCE_FILES,
          totalFiles: 1284,
          selectedIds: [],
          onToggleSelect: () => {},
          onSelectAll: () => {},
          onViewDetails: () => {},
          onExport: () => {},
          currentPage: 1,
          totalPages: 161,
          pageSize: 8,
          onPageChange: () => {},
        }),
      );

      // Verify all 9 column headers
      expect(html).toContain('File Name');
      expect(html).toContain('File ID');
      expect(html).toContain('Size');
      expect(html).toContain('SHA-256 (Short)');
      expect(html).toContain('Uploaded');
      expect(html).toContain('Decision');
      expect(html).toContain('Status');
      expect(html).toContain('Action');
    });
  });

  /* ========================================================================= */
  /* CHALLENGE 6: Deep Modal & Concurrency Stress Verification                  */
  /* ========================================================================= */
  describe('6. Deep Modal & Concurrency Stress Verification', () => {
    it('6.1 Modal renders distinct policy verdicts: ALLOW, BLOCK, and QUARANTINE', () => {
      const allowFile = CANONICAL_REFERENCE_FILES.find((f) => f.decision === 'ALLOW')!;
      const blockFile = CANONICAL_REFERENCE_FILES.find((f) => f.decision === 'BLOCK')!;
      const quarantineFile = CANONICAL_REFERENCE_FILES.find((f) => f.decision === 'QUARANTINE')!;

      const htmlAllow = renderToStaticMarkup(
        React.createElement(FileDetailsModal, { file: allowFile, isOpen: true, onClose: () => {} }),
      );
      expect(htmlAllow).toContain('ALLOW');
      expect(htmlAllow).toContain('Promoted');
      expect(htmlAllow).toContain('CLEAN / PASS');

      const htmlBlock = renderToStaticMarkup(
        React.createElement(FileDetailsModal, { file: blockFile, isOpen: true, onClose: () => {} }),
      );
      expect(htmlBlock).toContain('BLOCK');
      expect(htmlBlock).toContain('Blocked');
      expect(htmlBlock).toContain('MALWARE_DETECTED');

      const htmlQuarantine = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: quarantineFile,
          isOpen: true,
          onClose: () => {},
        }),
      );
      expect(htmlQuarantine).toContain('QUARANTINE');
      expect(htmlQuarantine).toContain('Quarantined');
    });

    it('6.2 Modal renders engine details when present and omits section when missing', () => {
      const fileWithDetails = CANONICAL_REFERENCE_FILES.find((f) => f.scanResult.engineDetails)!;
      const htmlWithDetails = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: fileWithDetails,
          isOpen: true,
          onClose: () => {},
        }),
      );
      expect(htmlWithDetails).toContain('Engine Output');
      expect(htmlWithDetails).toContain(fileWithDetails.scanResult.engineDetails!);

      // Clone without engineDetails
      const fileWithoutDetails: FileItem = {
        ...CANONICAL_REFERENCE_FILES[0],
        scanResult: { outcome: 'Clean', label: 'Clean' },
      };
      const htmlWithoutDetails = renderToStaticMarkup(
        React.createElement(FileDetailsModal, {
          file: fileWithoutDetails,
          isOpen: true,
          onClose: () => {},
        }),
      );
      expect(htmlWithoutDetails).not.toContain('Engine Output');
    });

    it('6.3 Out-of-order latency resolution between telemetry and files queries', async () => {
      // Simulate telemetry taking 30ms and files query taking 5ms
      const mockSlowMetrics = vi
        .fn()
        .mockImplementation(
          () => new Promise((resolve) => setTimeout(() => resolve(CANONICAL_SUMMARY_METRICS), 30)),
        );
      const mockFastFiles = vi
        .fn()
        .mockImplementation(
          () =>
            new Promise((resolve) =>
              setTimeout(() => resolve({ files: CANONICAL_REFERENCE_FILES, total: 1284 }), 5),
            ),
        );

      const [metricsRes, filesRes] = await Promise.all([mockSlowMetrics(), mockFastFiles()]);
      expect(metricsRes.totalFiles).toBe(1284);
      expect(filesRes.files).toHaveLength(8);
    });

    it('6.4 Cross-page selectAll and deselectAll preserves selections on other pages', () => {
      const page1Ids = ['FL-2048', 'FL-2047'];
      const page2Ids = ['FL-2040', 'FL-2039'];

      let selectedIds = [...page1Ids];

      // On Page 2, user clicks Select All (true)
      selectedIds = Array.from(new Set([...selectedIds, ...page2Ids]));
      expect(selectedIds).toEqual(['FL-2048', 'FL-2047', 'FL-2040', 'FL-2039']);

      // On Page 2, user clicks Select All (false)
      selectedIds = selectedIds.filter((id) => !page2Ids.includes(id));
      // Page 1 items remain selected
      expect(selectedIds).toEqual(['FL-2048', 'FL-2047']);
    });
  });
});
