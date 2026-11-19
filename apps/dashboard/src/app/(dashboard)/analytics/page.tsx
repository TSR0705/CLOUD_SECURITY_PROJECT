'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import { ArrowDownToLine } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { Button } from '../../../components/ui/button';
import {
  AnalyticsKpiGrid,
  AnalyticsChartsGrid,
  ReportsTable,
  GenerateReportModal,
  ReportViewModal,
} from '../../../components/analytics';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { analyticsService } from '../../../lib/api';
import { errorMessage } from '../../../lib/api/client';
import { usePageRange, RANGE_LABEL } from '../../../lib/range/range-context';
import type { ReportItem } from '../../../lib/types/domain';

export default function AnalyticsPage() {
  const range = usePageRange('30d');
  const qc = useQueryClient();
  const [search, setSearch] = useState('');
  const [type, setType] = useState('All');
  const [page, setPage] = useState(1);
  const [isGenerateOpen, setIsGenerateOpen] = useState(false);
  const [viewingReport, setViewingReport] = useState<ReportItem | null>(null);

  const summary = useQuery({
    queryKey: ['analytics', 'summary', range],
    queryFn: () => analyticsService.getAnalyticsSummary(range),
    refetchInterval: 60_000,
  });
  const reports = useQuery({
    queryKey: ['analytics', 'reports', { page, search: search.trim(), type }],
    queryFn: () =>
      analyticsService.getReports({ page, pageSize: 5, search: search.trim() || undefined, type }),
    placeholderData: keepPreviousData,
  });

  const download = async (report: ReportItem, format: 'csv' | 'json' = 'csv') => {
    try {
      await analyticsService.downloadReport(report.id, format);
    } catch (err) {
      toast.error(`Download failed: ${errorMessage(err)}`);
    }
  };

  const handleGenerateReport = async (reportType: string, period: string, format?: string) => {
    let created: ReportItem;
    try {
      created = await analyticsService.generateReport(reportType, period);
    } catch (err) {
      throw new Error(errorMessage(err));
    }
    toast.success(`${created.name} generated (${created.period})`);
    setPage(1);
    await qc.invalidateQueries({ queryKey: ['analytics', 'reports'] });
    await download(created, format === 'JSON' ? 'json' : 'csv');
  };

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Analytics &"
        accentTitle="Reports"
        subtitle={`Insights, trends and security reports · ${RANGE_LABEL[range]}`}
        actions={
          <Button
            type="button"
            onClick={() => setIsGenerateOpen(true)}
            className="bg-[#d2f84b] text-black hover:bg-[#e2fa6c] font-semibold rounded-xl px-4 py-2 flex items-center gap-2 cursor-pointer transition-colors"
          >
            <ArrowDownToLine className="h-4 w-4" />
            <span>Generate Report</span>
          </Button>
        }
      />

      {summary.isLoading ? (
        <LoadingBlock height={320} />
      ) : summary.isError ? (
        <ErrorBlock error={summary.error} onRetry={() => void summary.refetch()} />
      ) : summary.data ? (
        <>
          <AnalyticsKpiGrid metrics={summary.data.metrics} />
          <AnalyticsChartsGrid summary={summary.data} onRefresh={() => void summary.refetch()} />
        </>
      ) : null}

      {reports.isError ? (
        <ErrorBlock error={reports.error} onRetry={() => void reports.refetch()} />
      ) : (
        <ReportsTable
          reports={reports.data?.reports ?? []}
          total={reports.data?.total ?? 0}
          page={reports.data?.page ?? page}
          pageSize={reports.data?.pageSize ?? 5}
          totalPages={reports.data?.totalPages ?? 1}
          search={search}
          type={type}
          onSearchChange={(val) => {
            setSearch(val);
            setPage(1);
          }}
          onTypeChange={(val) => {
            setType(val);
            setPage(1);
          }}
          onPageChange={(p) => setPage(p)}
          onDownload={(r) => void download(r, 'csv')}
          onView={(report) => setViewingReport(report)}
        />
      )}

      <GenerateReportModal
        isOpen={isGenerateOpen}
        onClose={() => setIsGenerateOpen(false)}
        onGenerate={handleGenerateReport}
      />

      <ReportViewModal
        report={viewingReport}
        isOpen={Boolean(viewingReport)}
        onClose={() => setViewingReport(null)}
        onDownload={(r, f) => void download(r, f)}
      />
    </div>
  );
}
