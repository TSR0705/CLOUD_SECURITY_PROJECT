/**
 * Overview / Upload Center components render only what they are given (no built-in sample
 * data), handle empty data honestly, and derive their badges from the data.
 */
import { describe, it, expect } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { UploadActivityChart } from '@/components/dashboard/upload-activity-chart';
import { ProcessingOperationsChart } from '@/components/dashboard/processing-operations-chart';
import { ScanTrendChart } from '@/components/dashboard/scan-trend-chart';
import { ScanSuccessGauge } from '@/components/dashboard/scan-success-gauge';
import { RecentSecurityEvents } from '@/components/dashboard/recent-security-events';
import { UploadPipeline } from '@/components/upload/upload-pipeline';

const h = React.createElement;
const html = (el: React.ReactElement) => renderToStaticMarkup(el);
const months = (vals: number[]) => vals.map((value, i) => ({ label: `M${i}`, value }));

describe('Overview components', () => {
  it('UploadActivityChart: empty state and peak-vs-previous badge', () => {
    expect(html(h(UploadActivityChart, { months: months([0, 0, 0]) }))).toContain(
      'No uploads in the last 7 months',
    );
    const out = html(h(UploadActivityChart, { months: months([2, 4, 10, 5]) }));
    expect(out).toContain('+150%'); // 10 vs 4
    expect(out).not.toContain('+78%');
  });

  it('ProcessingOperationsChart: shares are computed from the series', () => {
    const series = Array.from({ length: 32 }, (_, i) => ({
      label: `d${i}`,
      value: i < 14 ? 1 : 2,
    }));
    const out = html(h(ProcessingOperationsChart, { series, total: 50 }));
    expect(out).toContain('28%'); // 14 / 50
    expect(out).toContain('72%');
    expect(out).toContain('50');
    const empty = html(
      h(ProcessingOperationsChart, { series: series.map((p) => ({ ...p, value: 0 })), total: 0 }),
    );
    expect(empty).not.toContain('35%');
    expect(empty).toContain('—');
  });

  it('ScanTrendChart: empty period and real totals in the legend', () => {
    const zero = { scanned: months([0, 0]), threats: months([0, 0]) };
    expect(html(h(ScanTrendChart, { trend: { Day: zero, Week: zero, Month: zero } }))).toContain(
      'No scans in this period',
    );
    const week = { scanned: months([3, 4]), threats: months([0, 2]) };
    const out = html(h(ScanTrendChart, { trend: { Day: zero, Week: week, Month: zero } }));
    expect(out).toContain('Scanned (7)');
    expect(out).toContain('Threats (2)');
    expect(out).toContain('2 hits');
  });

  it('ScanSuccessGauge shows the API ratio and "—" without data', () => {
    expect(html(h(ScanSuccessGauge, { rate: 87.5, successCount: 7, totalCount: 8 }))).toContain(
      '87.5%',
    );
    expect(html(h(ScanSuccessGauge, { rate: 0, successCount: 0, totalCount: 0 }))).toContain('—');
  });

  it('RecentSecurityEvents renders given rows only', () => {
    const empty = html(
      h(RecentSecurityEvents, {
        events: [],
        total: 0,
        timeframe: 'Day',
        onTimeframeChange: () => {},
      }),
    );
    expect(empty).toContain('No uploads today');
    expect(empty).not.toContain('invoice.pdf');
    const one = html(
      h(RecentSecurityEvents, {
        events: [
          {
            id: '1',
            time: '10:00 UTC',
            fileId: '#FL-1',
            fileName: 'a.pdf',
            decision: 'ERROR',
            status: 'Error',
          },
        ],
        total: 1,
        timeframe: 'Week',
        onTimeframeChange: () => {},
      }),
    );
    expect(one).toContain('a.pdf');
    expect(one).toContain('ERROR');
    expect(one).toContain('Total (Last 7 days): 1');
  });
});

describe('UploadPipeline', () => {
  it('starts with every stage pending (no demo state)', () => {
    const out = html(h(UploadPipeline, { currentStage: null }));
    // Pending steps show their number; nothing is pre-completed.
    for (const n of [1, 2, 3, 4, 5]) expect(out).toMatch(new RegExp(`>${n}<`));
  });
  it('a blocked file completes Decision but never Promote', () => {
    const blocked = html(h(UploadPipeline, { currentStage: 'decision', progressPercent: 100 }));
    const promoted = html(h(UploadPipeline, { currentStage: 'promote', progressPercent: 100 }));
    // Promote shows its step number while pending, a check mark once completed.
    expect(blocked).toMatch(/>5</);
    expect(promoted).not.toMatch(/>5</);
  });
});
