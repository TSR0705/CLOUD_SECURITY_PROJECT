'use client';

import React, { useState } from 'react';
import { useQuery, keepPreviousData } from '@tanstack/react-query';
import { healthService } from '../../lib/api/health-service';
import { Search, Filter, ChevronDown, CheckCircle2, Clock } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '../ui/card';
import { Badge } from '../ui/badge';
import { TablePagination } from '../ui/table-pagination';
import { cn } from '../../lib/utils';
import type { SystemEventItem } from '../../lib/types/domain';

export interface RecentEventsTableProps {
  pageSize?: number;
  className?: string;
}

/** System events recorded by the API health sampler (state changes, signature updates). */
export function RecentEventsTable({ pageSize = 5, className }: RecentEventsTableProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState<'All' | 'Info' | 'Warning' | 'Critical'>(
    'All',
  );
  const [currentPage, setCurrentPage] = useState(1);

  const [showFilters, setShowFilters] = useState(true);
  const q = useQuery({
    queryKey: [
      'health',
      'events',
      { currentPage, searchTerm: searchTerm.trim(), selectedSeverity },
    ],
    queryFn: () =>
      healthService.getEvents({
        page: currentPage,
        pageSize,
        search: searchTerm.trim() || undefined,
        severity: selectedSeverity === 'All' ? undefined : selectedSeverity,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });
  const paginatedEvents: SystemEventItem[] = q.data?.events ?? [];
  const totalPages = q.data?.totalPages ?? 1;
  const effectivePage = q.data?.page ?? currentPage;
  const totalEntries = q.data?.total ?? 0;

  return (
    <Card className={cn('border-[#242724] bg-[#141614] rounded-2xl p-5 space-y-4', className)}>
      <CardHeader className="p-0 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 space-y-0">
        <CardTitle className="text-base font-semibold text-white">Recent System Events</CardTitle>

        {/* Toolbar: Search, Filter, Severity dropdown */}
        <div className="flex flex-wrap items-center gap-2.5 w-full sm:w-auto">
          {/* Search Input */}
          <div className="relative flex-1 sm:w-56">
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-neutral-500" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search events..."
              aria-label="Search events"
              className="w-full rounded-xl border border-[#242724] bg-[#0f110f] pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-500 outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Filter icon button */}
          <button
            type="button"
            aria-label="Toggle severity filter"
            aria-pressed={showFilters}
            onClick={() => {
              setShowFilters((v) => !v);
              if (showFilters) setSelectedSeverity('All');
            }}
            className="rounded-xl border border-[#242724] bg-[#101210] p-2 text-neutral-400 hover:text-white hover:bg-[#151815] transition-colors cursor-pointer"
          >
            <Filter className="h-3.5 w-3.5" />
          </button>

          {/* Severity Select Dropdown */}
          <div className={cn('relative', !showFilters && 'hidden')}>
            <select
              aria-label="Filter by severity"
              value={selectedSeverity}
              onChange={(e) => {
                setSelectedSeverity(e.target.value as 'All' | 'Info' | 'Warning' | 'Critical');
                setCurrentPage(1);
              }}
              className="appearance-none rounded-xl border border-[#242724] bg-[#101210] pl-3 pr-8 py-1.5 text-xs text-neutral-300 outline-none focus:border-[#d2f84b] transition-colors cursor-pointer"
            >
              <option value="All" className="bg-[#141614] text-white">
                All Severity
              </option>
              <option value="Info" className="bg-[#141614] text-white">
                Info
              </option>
              <option value="Warning" className="bg-[#141614] text-white">
                Warning
              </option>
              <option value="Critical" className="bg-[#141614] text-white">
                Critical
              </option>
            </select>
            <ChevronDown className="pointer-events-none absolute right-2.5 top-2.5 h-3.5 w-3.5 text-neutral-500" />
          </div>
        </div>
      </CardHeader>

      <CardContent className="p-0">
        <div className="overflow-x-auto" tabIndex={0}>
          <table
            className="w-full min-w-[640px] text-left text-xs"
            aria-label="Recent System Events Table"
          >
            <thead>
              <tr className="border-b border-[#242724] text-neutral-400 font-semibold select-none">
                <th scope="col" className="pb-3 font-semibold">
                  Time
                </th>
                <th scope="col" className="pb-3 font-semibold">
                  Component
                </th>
                <th scope="col" className="pb-3 font-semibold">
                  Event
                </th>
                <th scope="col" className="pb-3 font-semibold">
                  Details
                </th>
                <th scope="col" className="pb-3 font-semibold">
                  Severity
                </th>
                <th scope="col" className="pb-3 text-right font-semibold">
                  Status
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1e211e]">
              {paginatedEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-neutral-500">
                    No matching events found
                  </td>
                </tr>
              ) : (
                paginatedEvents.map((item) => {
                  const isWarning = item.severity === 'Warning';
                  const isCritical = item.severity === 'Critical';
                  const isResolved = item.status === 'Resolved';

                  return (
                    <tr key={item.id} className="hover:bg-[#191c19]/60 transition-colors">
                      <td className="py-3 font-mono text-neutral-400 whitespace-nowrap">
                        {item.time}
                      </td>
                      <td className="py-3 font-medium text-neutral-200 whitespace-nowrap">
                        {item.component}
                      </td>
                      <td className="py-3 font-semibold text-white">{item.event}</td>
                      <td className="py-3 text-neutral-400 truncate max-w-xs">{item.details}</td>
                      <td className="py-3">
                        <Badge
                          variant={isCritical ? 'critical' : isWarning ? 'warning' : 'info'}
                          size="sm"
                          className="font-mono text-[11px]"
                        >
                          {item.severity}
                        </Badge>
                      </td>
                      <td className="py-3 text-right">
                        <span
                          className={cn(
                            'inline-flex items-center gap-1 font-mono text-[11px] font-semibold',
                            isResolved ? 'text-[#24c875]' : 'text-[#e8b84c]',
                          )}
                        >
                          {isResolved ? (
                            <CheckCircle2 className="h-3 w-3" />
                          ) : (
                            <Clock className="h-3 w-3" />
                          )}
                          <span>{item.status}</span>
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination footer matching reference image */}
        <div className="pt-4 border-t border-[#1f221f]">
          <TablePagination
            currentPage={effectivePage}
            totalPages={totalPages}
            totalEntries={totalEntries}
            pageSize={pageSize}
            entryLabel="events"
            onPageChange={setCurrentPage}
          />
        </div>
      </CardContent>
    </Card>
  );
}
