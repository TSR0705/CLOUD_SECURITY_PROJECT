'use client';

import React, { useState } from 'react';
import { Search, Filter, ChevronDown, CheckCircle2, AlertTriangle } from 'lucide-react';
import { DecisionBadge } from '../ui/status-badge';
import { TablePagination } from '../ui/table-pagination';
import type { ScanResultRecord } from '../../lib/types/domain';

export interface ScanResultsTableProps {
  results: ScanResultRecord[];
  total?: number;
  currentPage?: number;
  totalPages?: number;
  pageSize?: number;
  search?: string;
  onSearchChange?: (search: string) => void;
  decisionFilter?: string;
  onDecisionFilterChange?: (decision: string) => void;
  riskFilter?: string;
  onRiskFilterChange?: (risk: string) => void;
  timeframe?: string;
  onTimeframeChange?: (timeframe: string) => void;
  onPageChange?: (page: number) => void;
  onViewDetails?: (record: ScanResultRecord) => void;
}

export function ScanResultsTable({
  results,
  total = 0,
  currentPage = 1,
  totalPages = 1,
  pageSize = 5,
  search = '',
  onSearchChange,
  decisionFilter = 'All',
  onDecisionFilterChange,
  riskFilter = 'All',
  onRiskFilterChange,
  timeframe = 'Week',
  onTimeframeChange,
  onPageChange = () => {},
  onViewDetails = () => {},
}: ScanResultsTableProps) {
  const [filterOpen, setFilterOpen] = useState(false);
  const [timeframeOpen, setTimeframeOpen] = useState(false);

  const getRiskBadge = (risk: string) => {
    switch (risk.toLowerCase()) {
      case 'high':
        return (
          <span className="inline-flex items-center rounded-md border border-[#ef5555]/30 bg-[#ef5555]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#f26b6b]">
            High
          </span>
        );
      case 'medium':
        return (
          <span className="inline-flex items-center rounded-md border border-[#e8b84c]/30 bg-[#e8b84c]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#e8b84c]">
            Medium
          </span>
        );
      case 'low':
      default:
        return (
          <span className="inline-flex items-center rounded-md border border-[#24c875]/30 bg-[#24c875]/15 px-2 py-0.5 font-mono text-xs font-semibold text-[#24c875]">
            Low
          </span>
        );
    }
  };

  const renderEngineChip = (res: { engine: string; status: string; label?: string }) => {
    if (res.status === 'none' || res.label === '—') {
      return (
        <span
          key={res.engine}
          className="inline-flex items-center gap-1 rounded-md border border-[#242724] bg-[#101210] px-1.5 py-0.5 font-mono text-[10px] text-neutral-500"
        >
          {res.engine}: —
        </span>
      );
    }

    const isPass = res.status === 'pass';
    const isFail = res.status === 'fail';

    return (
      <span
        key={res.engine}
        className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[10px] ${
          isPass
            ? 'border-[#24c875]/30 bg-[#122216] text-[#24c875]'
            : isFail
              ? 'border-[#ef5555]/30 bg-[#261313] text-[#ef5555]'
              : 'border-[#e8b84c]/30 bg-[#241f12] text-[#e8b84c]'
        }`}
      >
        {isPass ? (
          <CheckCircle2 className="h-3 w-3 text-[#24c875]" />
        ) : (
          <AlertTriangle className={`h-3 w-3 ${isFail ? 'text-[#ef5555]' : 'text-[#e8b84c]'}`} />
        )}
        <span>{res.engine}</span>
      </span>
    );
  };

  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5 space-y-4">
      {/* Header Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2">
        {/* Title + Count */}
        <div className="flex items-center gap-3">
          <h2 className="text-base sm:text-lg font-bold text-white tracking-tight">Scan Results</h2>
          <span className="rounded-full border border-[#2b302b] bg-[#1c1f1c] px-2.5 py-0.5 font-mono text-xs text-neutral-300">
            Total: {total.toLocaleString()}
          </span>
        </div>

        {/* Right Controls: Search, Filter Popover, Timeframe */}
        <div className="flex items-center gap-2.5 flex-wrap sm:flex-nowrap">
          {/* Search Input */}
          <div className="relative flex-1 sm:w-72">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-neutral-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange?.(e.target.value)}
              placeholder="Search by file name, file ID or hash..."
              className="w-full rounded-xl border border-[#242724] bg-[#0b0c0b] pl-9 pr-3 py-2 text-xs text-white placeholder-neutral-500 outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Filter Popover Button */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setFilterOpen((v) => !v)}
              aria-label="Filter results"
              className={`flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs transition-colors ${
                decisionFilter !== 'All' || riskFilter !== 'All'
                  ? 'border-[#d2f84b] bg-[#d2f84b]/10 text-[#d2f84b] font-bold'
                  : 'border-[#242724] bg-[#141614] text-neutral-300 hover:text-white hover:border-[#383e38]'
              }`}
            >
              <Filter className="h-3.5 w-3.5" />
              <span>Filter</span>
            </button>

            {filterOpen && (
              <div className="absolute right-0 top-full mt-2 z-30 w-64 rounded-xl border border-[#242724] bg-[#141614] p-3 shadow-xl space-y-3">
                <div>
                  <label className="text-[11px] font-semibold text-neutral-400 block mb-1">
                    Decision
                  </label>
                  <select
                    value={decisionFilter}
                    onChange={(e) => onDecisionFilterChange?.(e.target.value)}
                    className="w-full rounded-lg border border-[#242724] bg-[#0b0c0b] px-2.5 py-1.5 text-xs text-white outline-none focus:border-[#d2f84b]"
                  >
                    <option value="All">All Decisions</option>
                    <option value="ALLOW">ALLOW</option>
                    <option value="BLOCK">BLOCK</option>
                    <option value="QUARANTINE">QUARANTINE</option>
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-semibold text-neutral-400 block mb-1">
                    Risk Level
                  </label>
                  <select
                    value={riskFilter}
                    onChange={(e) => onRiskFilterChange?.(e.target.value)}
                    className="w-full rounded-lg border border-[#242724] bg-[#0b0c0b] px-2.5 py-1.5 text-xs text-white outline-none focus:border-[#d2f84b]"
                  >
                    <option value="All">All Risk Levels</option>
                    <option value="Low">Low</option>
                    <option value="Medium">Medium</option>
                    <option value="High">High</option>
                  </select>
                </div>
                <div className="pt-1 flex justify-end">
                  <button
                    type="button"
                    onClick={() => {
                      onDecisionFilterChange?.('All');
                      onRiskFilterChange?.('All');
                      setFilterOpen(false);
                    }}
                    className="text-[11px] text-neutral-400 hover:text-[#d2f84b]"
                  >
                    Reset Filters
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Timeframe Dropdown */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setTimeframeOpen((v) => !v)}
              aria-label="Timeframe selector"
              className="flex items-center gap-1.5 rounded-xl border border-[#242724] bg-[#141614] px-3 py-2 text-xs text-neutral-300 hover:text-white hover:border-[#383e38] transition-colors"
            >
              <span>{timeframe}</span>
              <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
            </button>
            {timeframeOpen && (
              <div className="absolute right-0 top-full mt-2 z-30 w-32 rounded-xl border border-[#242724] bg-[#141614] py-1 shadow-lg">
                {['Today', 'Week', 'Month', 'All Time'].map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    onClick={() => {
                      onTimeframeChange?.(tf);
                      setTimeframeOpen(false);
                    }}
                    className={`w-full px-3 py-1.5 text-left text-xs ${
                      timeframe === tf
                        ? 'bg-[#d2f84b]/10 font-bold text-[#d2f84b]'
                        : 'text-neutral-300 hover:bg-[#1a1d1a]'
                    }`}
                  >
                    {tf}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left text-xs">
          <thead>
            <tr className="border-b border-[#242724] text-neutral-400 font-semibold uppercase tracking-wider text-[11px]">
              <th className="py-3 px-3">Time</th>
              <th className="py-3 px-3">File ID</th>
              <th className="py-3 px-3">File Name</th>
              <th className="py-3 px-3">Scanner Results</th>
              <th className="py-3 px-3">Overall Finding</th>
              <th className="py-3 px-3">Risk Level</th>
              <th className="py-3 px-3">Decision</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e211e]">
            {results.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-8 text-center text-neutral-500 font-mono">
                  No scan records matching your filter criteria.
                </td>
              </tr>
            ) : (
              results.map((r) => (
                <tr key={r.id} className="hover:bg-[#1a1d1a]/50 transition-colors">
                  <td className="py-3.5 px-3 font-mono text-neutral-400">{r.time}</td>
                  <td className="py-3.5 px-3 font-mono font-bold text-[#d2f84b]">{r.fileId}</td>
                  <td className="py-3.5 px-3 font-medium text-white">{r.fileName}</td>
                  <td className="py-3.5 px-3">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      {r.scannerResults.map(renderEngineChip)}
                    </div>
                  </td>
                  <td className="py-3.5 px-3 font-medium text-neutral-200">{r.overallFinding}</td>
                  <td className="py-3.5 px-3">
                    {r.riskLevel ? (
                      getRiskBadge(r.riskLevel)
                    ) : (
                      <span className="text-neutral-500">—</span>
                    )}
                  </td>
                  <td className="py-3.5 px-3">
                    <DecisionBadge decision={r.decision} />
                  </td>
                  <td className="py-3.5 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => onViewDetails(r)}
                      aria-label={`View details for ${r.fileName}`}
                      className="text-neutral-400 hover:text-white underline text-xs cursor-pointer transition-colors"
                    >
                      View
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <TablePagination
        currentPage={currentPage}
        totalPages={totalPages}
        totalEntries={total}
        pageSize={pageSize}
        entryLabel="results"
        onPageChange={onPageChange}
      />
    </div>
  );
}
