'use client';

import React, { useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { Radar } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import {
  ThreatMetricsCards,
  DetectionRatePanel,
  ScanResultsChartPanel,
  ThreatTrendPanel,
  ScanResultsTable,
  RunScanModal,
} from '../../../components/threats';
import { FileInspectionModal } from '../../../components/inspection/file-inspection-modal';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { threatsService } from '../../../lib/api/threats-service';
import { useAuth } from '../../../lib/auth/context';
import { usePageRange } from '../../../lib/range/range-context';

const RANGE_TO_TF: Record<string, string> = {
  '24h': 'Today',
  '7d': 'Week',
  '30d': 'Month',
  '90d': 'Month',
};

export default function ThreatsPage() {
  const range = usePageRange('7d');
  const { user } = useAuth();
  const canOperate = user?.role === 'admin' || user?.role === 'analyst';
  const [trendTf, setTrendTf] = useState<string | null>(null);
  const metricsTf = trendTf ?? RANGE_TO_TF[range] ?? 'Week';
  const [currentPage, setCurrentPage] = useState(1);
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('All');
  const [riskFilter, setRiskFilter] = useState('All');
  const [tableTf, setTableTf] = useState('All Time');
  const [isRunScanOpen, setIsRunScanOpen] = useState(false);
  const [inspectId, setInspectId] = useState<string | null>(null);

  const metrics = useQuery({
    queryKey: ['threats', 'metrics', metricsTf],
    queryFn: () => threatsService.getThreatMetrics(metricsTf),
    refetchInterval: 30_000,
  });
  const scans = useQuery({
    queryKey: [
      'threats',
      'scans',
      { currentPage, search: search.trim(), decisionFilter, riskFilter, tableTf },
    ],
    queryFn: () =>
      threatsService.getScanResults({
        page: currentPage,
        pageSize: 5,
        search: search.trim() || undefined,
        decision: decisionFilter,
        riskLevel: riskFilter,
        timeframe: tableTf,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });

  const m = metrics.data;
  return (
    <div className="space-y-6" data-testid="threat-detection-screen">
      <TwoToneHeader
        primaryTitle="Threat"
        accentTitle="Detection"
        subtitle="Scan results, threats and analysis details"
        actions={
          <button
            type="button"
            onClick={() => setIsRunScanOpen(true)}
            aria-label="Run Scan"
            className="flex items-center gap-2 rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#e2fa6c] transition-colors shadow-xs cursor-pointer"
          >
            <Radar className="h-4 w-4 text-black" />
            <span>Run Scan</span>
          </button>
        }
      />

      {metrics.isLoading ? (
        <LoadingBlock height={330} />
      ) : metrics.isError ? (
        <ErrorBlock error={metrics.error} onRetry={() => void metrics.refetch()} />
      ) : m ? (
        <>
          <ThreatMetricsCards metrics={m.metrics} />
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <DetectionRatePanel
              ratePercent={m.detectionRate.ratePercent}
              ratioLabel={m.detectionRate.ratioLabel}
              floatingPill={m.detectionRate.floatingPill}
              onRefresh={() => void metrics.refetch()}
            />
            <ScanResultsChartPanel
              data={m.sevenDayResults.bars}
              peakIndex={m.sevenDayResults.peakIndex}
              peakLabel={m.sevenDayResults.peakLabel}
              onRefresh={() => void metrics.refetch()}
            />
            <ThreatTrendPanel
              filesScanned={m.threatTrend.filesScanned}
              threatsDetected={m.threatTrend.threatsDetected}
              peakLabel={m.threatTrend.peakLabel}
              timeframe={metricsTf}
              onTimeframeChange={setTrendTf}
            />
          </div>
        </>
      ) : null}

      {scans.isError && !scans.data ? (
        <ErrorBlock error={scans.error} onRetry={() => void scans.refetch()} />
      ) : (
        <ScanResultsTable
          results={scans.data?.results ?? []}
          total={scans.data?.total ?? 0}
          currentPage={scans.data?.page ?? currentPage}
          totalPages={scans.data?.totalPages ?? 1}
          pageSize={5}
          search={search}
          onSearchChange={(q) => {
            setSearch(q);
            setCurrentPage(1);
          }}
          decisionFilter={decisionFilter}
          onDecisionFilterChange={(d) => {
            setDecisionFilter(d);
            setCurrentPage(1);
          }}
          riskFilter={riskFilter}
          onRiskFilterChange={(r) => {
            setRiskFilter(r);
            setCurrentPage(1);
          }}
          timeframe={tableTf}
          onTimeframeChange={(tf) => {
            setTableTf(tf);
            setCurrentPage(1);
          }}
          onPageChange={setCurrentPage}
          onViewDetails={(r) => setInspectId(r.id)}
        />
      )}

      <RunScanModal
        open={isRunScanOpen}
        onClose={() => setIsRunScanOpen(false)}
        canOperate={canOperate}
      />
      <FileInspectionModal
        fileId={inspectId}
        onClose={() => setInspectId(null)}
        title="Scan Analysis"
      />
    </div>
  );
}
