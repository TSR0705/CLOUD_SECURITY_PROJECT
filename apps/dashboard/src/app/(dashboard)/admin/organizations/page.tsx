'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { Search, SlidersHorizontal } from 'lucide-react';
import { TwoToneHeader } from '../../../../components/ui/two-tone-header';
import { TablePagination } from '../../../../components/ui/table-pagination';
import { ChartMenu } from '../../../../components/ui/chart-menu';
import { LoadingBlock, ErrorBlock } from '../../../../components/ui/state-panels';
import { usePointInTime } from '../../../../lib/range/range-context';
import {
  AdminNav,
  AdminOnly,
  Initials,
  StatusPill,
  TableSearch,
  TotalChip,
  panel,
  selectClass,
  tbl,
  useAdmin,
  usePage,
  when,
} from '../admin-ui';

interface Org {
  id: string;
  name: string;
  slug: string;
  status: string;
  plan: string;
  createdAt: string;
  owner: string | null;
  members: number;
  projects: number;
  uploads30d: number;
  blockedOrError30d: number;
  lastUploadAt: string | null;
}

function Content() {
  usePointInTime();
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('All');
  const [showStatusFilter, setShowStatusFilter] = useState(false);
  const qs = new URLSearchParams();
  if (search.trim()) qs.set('search', search.trim());
  if (status !== 'All') qs.set('status', status.toLowerCase());
  const q = useAdmin<{ organizations: Org[] }>(`/api/v1/admin/organizations?${qs}`);
  const orgs = q.data?.organizations ?? [];
  const pg = usePage(orgs);

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Customer"
        accentTitle="Organizations"
        subtitle="Every customer organization with its owner, size and upload outcomes in the last 30 days"
      />
      <AdminNav />

      {q.loading ? (
        <LoadingBlock height={360} />
      ) : q.error && !q.data ? (
        <ErrorBlock error={q.error} onRetry={q.reload} />
      ) : (
        <div className={panel}>
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-4 border-b border-[#242724]">
            <div className="flex items-center gap-2.5">
              <h2 className="text-base font-semibold text-white">Organization List</h2>
              <TotalChip n={orgs.length} />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative min-w-[200px] sm:min-w-[260px]">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-400" />
                <TableSearch
                  value={search}
                  onChange={(v) => {
                    setSearch(v);
                    pg.setPage(1);
                  }}
                  placeholder="Search by name or slug..."
                />
              </div>
              <button
                type="button"
                onClick={() => setShowStatusFilter((v) => !v)}
                className={`p-2 border rounded-xl transition-colors cursor-pointer ${showStatusFilter || status !== 'All' ? 'border-[#d2f84b]/60 text-[#d2f84b] bg-[#1a1f14]' : 'border-[#242724] bg-[#0e100e] text-neutral-400 hover:text-white'}`}
                aria-label="Filter by organization status"
                aria-pressed={showStatusFilter}
              >
                <SlidersHorizontal className="h-3.5 w-3.5" />
              </button>
              {(showStatusFilter || status !== 'All') && (
                <select
                  value={status}
                  onChange={(e) => {
                    setStatus(e.target.value);
                    pg.setPage(1);
                  }}
                  aria-label="Filter organizations by status"
                  className={selectClass}
                >
                  <option value="All">Status: All</option>
                  <option value="Active">Active</option>
                  <option value="Suspended">Suspended</option>
                </select>
              )}
              <ChartMenu
                label="Organization List"
                onRefresh={q.reload}
                exportName="sug-organizations"
                columns={[
                  'Organization',
                  'Slug',
                  'Owner',
                  'Status',
                  'Members',
                  'Projects',
                  'Uploads 30d',
                  'Blocked or error 30d',
                  'Last upload',
                  'Registered',
                ]}
                rows={orgs.map((o) => [
                  o.name,
                  o.slug,
                  o.owner,
                  o.status,
                  o.members,
                  o.projects,
                  o.uploads30d,
                  o.blockedOrError30d,
                  o.lastUploadAt,
                  o.createdAt,
                ])}
              />
            </div>
          </div>

          <div className="overflow-x-auto" tabIndex={0}>
            <table className={tbl.table}>
              <thead>
                <tr className={tbl.headRow}>
                  <th className={tbl.th}>Organization</th>
                  <th className={tbl.th}>Owner</th>
                  <th className={tbl.th}>Status</th>
                  <th className={`${tbl.th} text-right`}>Members</th>
                  <th className={`${tbl.th} text-right`}>Projects</th>
                  <th className={`${tbl.th} text-right`}>Uploads 30d</th>
                  <th className={`${tbl.th} text-right`}>Blocked/Error 30d</th>
                  <th className={tbl.th}>Last Upload</th>
                  <th className={tbl.th}>Registered</th>
                </tr>
              </thead>
              <tbody className={tbl.body}>
                {pg.rows.length === 0 ? (
                  <tr>
                    <td colSpan={9} className={tbl.empty}>
                      No organizations found matching your criteria.
                    </td>
                  </tr>
                ) : (
                  pg.rows.map((o) => (
                    <tr key={o.id} className={tbl.row}>
                      <td className={tbl.td}>
                        <div className="flex items-center gap-2.5">
                          <Initials text={o.name} />
                          <div>
                            <Link
                              href={`/admin/organizations/${o.id}`}
                              className="font-medium text-white hover:text-[#d2f84b] transition-colors"
                            >
                              {o.name}
                            </Link>
                            <div className="font-mono text-[11px] text-neutral-500">{o.slug}</div>
                          </div>
                        </div>
                      </td>
                      <td className={`${tbl.td} text-neutral-300`}>{o.owner ?? '—'}</td>
                      <td className={tbl.td}>
                        <StatusPill status={o.status} />
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {o.members}
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {o.projects}
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {o.uploads30d.toLocaleString()}
                      </td>
                      <td className={`${tbl.td} text-right font-mono text-neutral-300`}>
                        {o.blockedOrError30d.toLocaleString()}
                      </td>
                      <td className={`${tbl.td} font-mono text-neutral-400`}>
                        {when(o.lastUploadAt)}
                      </td>
                      <td className={`${tbl.td} font-mono text-neutral-400`}>
                        {when(o.createdAt)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <TablePagination
            currentPage={pg.page}
            totalPages={pg.totalPages}
            totalEntries={orgs.length}
            pageSize={pg.pageSize}
            entryLabel="organizations"
            onPageChange={pg.setPage}
          />
        </div>
      )}
    </div>
  );
}

export default function Page() {
  return (
    <AdminOnly>
      <Content />
    </AdminOnly>
  );
}
