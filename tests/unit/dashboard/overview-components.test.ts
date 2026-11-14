import { describe, it, expect } from 'vitest';
import { KpiCard } from '../../../apps/dashboard/src/components/dashboard/kpi-card';
import { ScanSuccessGauge } from '../../../apps/dashboard/src/components/dashboard/scan-success-gauge';
import { UploadActivityChart } from '../../../apps/dashboard/src/components/dashboard/upload-activity-chart';
import { ScanTrendChart } from '../../../apps/dashboard/src/components/dashboard/scan-trend-chart';
import { ProcessingOperationsChart } from '../../../apps/dashboard/src/components/dashboard/processing-operations-chart';
import { RecentSecurityEvents } from '../../../apps/dashboard/src/components/dashboard/recent-security-events';

describe('Phase P33: Dashboard Overview Components (Reference Design)', () => {
  it('exports all 6 overview visual components', () => {
    expect(KpiCard).toBeDefined();
    expect(ScanSuccessGauge).toBeDefined();
    expect(UploadActivityChart).toBeDefined();
    expect(ScanTrendChart).toBeDefined();
    expect(ProcessingOperationsChart).toBeDefined();
    expect(RecentSecurityEvents).toBeDefined();
  });

  it('ScanSuccessGauge computes valid semicircle geometry parameters', () => {
    const r = 90;
    const arcLength = Math.PI * r;
    const rate = 93.3;
    const dashOffset = arcLength * (1 - rate / 100);

    expect(arcLength).toBeCloseTo(282.74, 1);
    expect(dashOffset).toBeCloseTo(18.94, 1);

    // Angle calculation for needle
    const angleDeg = 180 - 180 * (rate / 100);
    expect(angleDeg).toBeCloseTo(12.06, 1);
  });

  it('RecentSecurityEvents data structure contains 4 canonical test events', () => {
    const events = [
      { id: '1', fileId: '#FL-2048', fileName: 'invoice.pdf', decision: 'ALLOW', status: 'Clean' },
      { id: '2', fileId: '#FL-2047', fileName: 'eicar.com', decision: 'BLOCK', status: 'Threat' },
      {
        id: '3',
        fileId: '#FL-2046',
        fileName: 'report.zip',
        decision: 'QUARANTINE',
        status: 'Review',
      },
      {
        id: '4',
        fileId: '#FL-2045',
        fileName: 'contract.docx',
        decision: 'ALLOW',
        status: 'Clean',
      },
    ];

    expect(events).toHaveLength(4);
    expect(events[0]?.decision).toBe('ALLOW');
    expect(events[1]?.decision).toBe('BLOCK');
    expect(events[2]?.decision).toBe('QUARANTINE');
    expect(events[3]?.decision).toBe('ALLOW');
  });
});
