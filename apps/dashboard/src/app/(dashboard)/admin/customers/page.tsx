'use client';

import React, { useState } from 'react';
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

interface Customer {
  id: string;
  email: string;
  displayName: string | null;
  registeredAt: string;
  lastLoginAt: string | null;
  active: boolean;
  locked: boolean;
  organizations: number;
  memberships: string;
}

const statusOf = (c: Customer) => (!c.active ? 'Inactive' : c.locked ? 'Locked' : 'Active');

function Content() {
  usePointInTime();
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('All');
  const [showStatusFilter, setShowStatusFilter] = useState(false);
  const q = useAdmin<{ customers: Customer[] }>(
    `/api/v1/admin/customers${search.trim() ? `?search=${encodeURIComponent(search.trim())}` : ''}`,
  );
  const all = q.data?.customers ?? [];
  const customers = status === 'All' ? all : all.filter((c) => statusOf(c) === status);
  const pg = usePage(customers);

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Customer"
        accentTitle="Accounts"
        subtitle="Developer accounts registered through the customer console. Staff accounts are managed in User Management."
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
              <h2 className="text-base font-semibold text-white">Account List</h2>
              <TotalChip n={customers.length} />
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
                  placeholder="Search by name or email..."
                />
              </div>
              <button
                type="button"
                onClick={() => setShowStatusFilter((v) => !v)}
                className={`p-2 border rounded-xl transition-colors cursor-pointer ${showStatusFilter || status !== 'All' ? 'border-[#d2f84b]/60 text-[#d2f84b] bg-[#1a1f14]' : 'border-[#242724] bg-[#0e100e] text-neutral-400 hover:text-white'}`}
                aria-label="Filter by account status"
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
                  aria-label="Filter accounts by status"
                  className={selectClass}
                >
                  <option value="All">Status: All</option>
                  <option value="Active">Active</option>
                  <option value="Locked">Locked</option>
                  <option value="Inactive">Inactive</option>
                </select>
              )}
              <ChartMenu
                label="Account List"
                onRefresh={q.reload}
                exportName="sug-customer-accounts"
                columns={['Name', 'Email', 'Organizations', 'Status', 'Registered', 'Last login']}
                rows={customers.map((c) => [
                  c.displayName,
                  c.email,
                  c.memberships,
                  statusOf(c),
                  c.registeredAt,
                  c.lastLoginAt,
                ])}
              />
            </div>
          </div>

          <div className="overflow-x-auto" tabIndex={0}>
            <table className={tbl.table}>
              <thead>
                <tr className={tbl.headRow}>
                  <th className={tbl.th}>Name</th>
                  <th className={tbl.th}>Email</th>
                  <th className={tbl.th}>Organizations</th>
                  <th className={tbl.th}>Status</th>
                  <th className={tbl.th}>Registered</th>
                  <th className={tbl.th}>Last Login</th>
                </tr>
              </thead>
              <tbody className={tbl.body}>
                {pg.rows.length === 0 ? (
                  <tr>
                    <td colSpan={6} className={tbl.empty}>
                      No accounts found matching your criteria.
                    </td>
                  </tr>
                ) : (
                  pg.rows.map((c) => (
                    <tr key={c.id} className={tbl.row}>
                      <td className={tbl.td}>
                        <div className="flex items-center gap-2.5">
                          <Initials text={c.displayName ?? c.email} />
                          <span className="font-medium text-white">{c.displayName ?? '—'}</span>
                        </div>
                      </td>
                      <td className={`${tbl.td} text-neutral-300`}>{c.email}</td>
                      <td className={`${tbl.td} text-neutral-300`}>{c.memberships || '—'}</td>
                      <td className={tbl.td}>
                        <StatusPill status={statusOf(c)} label={statusOf(c)} />
                      </td>
                      <td className={`${tbl.td} font-mono text-neutral-400`}>
                        {when(c.registeredAt)}
                      </td>
                      <td className={`${tbl.td} font-mono text-neutral-400`}>
                        {c.lastLoginAt ? when(c.lastLoginAt) : 'Never'}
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
            totalEntries={customers.length}
            pageSize={pg.pageSize}
            entryLabel="accounts"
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
