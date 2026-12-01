'use client';

import React from 'react';
import { Search, SlidersHorizontal, Pencil, Trash2 } from 'lucide-react';
import { TablePagination } from '../ui/table-pagination';
import type { User, UserRole, UserStatus } from '../../lib/types/domain';

export interface UsersTableProps {
  users: User[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  search: string;
  role: string;
  status?: string;
  onStatusChange?: (status: string) => void;
  canManage?: boolean;
  onBulkLock?: (ids: string[]) => void;
  onBulkDelete?: (ids: string[]) => void;
  selectedUserIds: string[];
  onSelectAll: (checked: boolean) => void;
  onSelectUser: (id: string, checked: boolean) => void;
  onSearchChange: (search: string) => void;
  onRoleChange: (role: string) => void;
  onPageChange: (page: number) => void;
  onEditUser: (user: User) => void;
  onDeleteUser: (user: User) => void;
}

export function UsersTable({
  users,
  total,
  page,
  pageSize,
  totalPages,
  search,
  role,
  status = 'All',
  onStatusChange,
  canManage = true,
  onBulkLock,
  onBulkDelete,
  selectedUserIds,
  onSelectAll,
  onSelectUser,
  onSearchChange,
  onRoleChange,
  onPageChange,
  onEditUser,
  onDeleteUser,
}: UsersTableProps) {
  const [showStatusFilter, setShowStatusFilter] = React.useState(status !== 'All');
  const allCurrentPageSelected =
    users.length > 0 && users.every((u) => selectedUserIds.includes(u.id));

  const renderRoleBadge = (uRole: UserRole) => {
    switch (uRole) {
      case 'Admin':
        return (
          <span className="inline-flex items-center rounded-full bg-[#242b1a] border border-[#3e4a24] text-[#d2f84b] px-2.5 py-0.5 text-[11px] font-semibold">
            Admin
          </span>
        );
      case 'Analyst':
        return (
          <span className="inline-flex items-center rounded-full bg-[#1a2b22] border border-[#254d38] text-[#24c875] px-2.5 py-0.5 text-[11px] font-semibold">
            Analyst
          </span>
        );
      case 'Auditor':
      default:
        return (
          <span className="inline-flex items-center rounded-full bg-[#2b271a] border border-[#4a4224] text-[#e8b84c] px-2.5 py-0.5 text-[11px] font-semibold">
            Auditor
          </span>
        );
    }
  };

  const renderStatusBadge = (uStatus: UserStatus) => {
    switch (uStatus) {
      case 'Active':
        return (
          <span className="inline-flex items-center rounded-full bg-[#19331e] border border-[#24c875]/30 text-[#24c875] px-2.5 py-0.5 text-[11px] font-medium">
            Active
          </span>
        );
      case 'Pending':
        return (
          <span className="inline-flex items-center rounded-full bg-[#332614] border border-[#e8b84c]/30 text-[#e8b84c] px-2.5 py-0.5 text-[11px] font-medium">
            Pending
          </span>
        );
      case 'Locked':
        return (
          <span className="inline-flex items-center rounded-full bg-[#331616] border border-[#ef5555]/30 text-[#ef5555] px-2.5 py-0.5 text-[11px] font-medium">
            Locked
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center rounded-full bg-neutral-800 text-neutral-400 px-2.5 py-0.5 text-[11px]">
            {uStatus}
          </span>
        );
    }
  };

  return (
    <div className="rounded-2xl border border-[#242724] bg-[#141614] p-5">
      {/* Header & Controls Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-4 border-b border-[#242724]">
        <div className="flex items-center gap-2.5">
          <h2 className="text-base font-semibold text-white">User List</h2>
          <span className="rounded-full bg-[#1c1f1c] border border-[#2a2c2a] px-2.5 py-0.5 text-xs text-neutral-300 font-mono">
            Total: {total.toLocaleString()}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Search Input */}
          <div className="relative min-w-[200px] sm:min-w-[260px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-neutral-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search by name, email or username..."
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl pl-9 pr-3 py-1.5 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors"
            />
          </div>

          {/* Filter Icon Button */}
          <button
            type="button"
            onClick={() => setShowStatusFilter((v) => !v)}
            className={`p-2 border rounded-xl transition-colors cursor-pointer ${showStatusFilter || status !== 'All' ? 'border-[#d2f84b]/60 text-[#d2f84b] bg-[#1a1f14]' : 'border-[#242724] bg-[#0e100e] text-neutral-400 hover:text-white'}`}
            aria-label="Filter by account status"
            aria-pressed={showStatusFilter}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
          </button>
          {showStatusFilter && onStatusChange && (
            <select
              value={status}
              onChange={(e) => onStatusChange(e.target.value)}
              aria-label="Filter users by status"
              className="bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] cursor-pointer"
            >
              <option value="All">Status: All</option>
              <option value="Active">Active</option>
              <option value="Pending">Pending</option>
              <option value="Locked">Locked</option>
            </select>
          )}

          {/* Role Filter Select */}
          <div className="relative">
            <select
              value={role}
              onChange={(e) => onRoleChange(e.target.value)}
              aria-label="Filter users by role"
              className="bg-[#0e100e] border border-[#242724] rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors cursor-pointer"
            >
              <option value="All Roles">All Roles</option>
              <option value="Admin">Admin</option>
              <option value="Analyst">Analyst</option>
              <option value="Auditor">Auditor</option>
            </select>
          </div>
        </div>
      </div>

      {selectedUserIds.length > 0 && canManage && (
        <div className="mt-3 flex flex-wrap items-center gap-3 rounded-xl border border-[#2a2c2a] bg-[#0e100e] px-3 py-2 text-xs">
          <span className="text-neutral-300">{selectedUserIds.length} selected</span>
          {onBulkLock && (
            <button
              type="button"
              onClick={() => onBulkLock(selectedUserIds)}
              className="rounded-lg border border-[#4a4224] px-2.5 py-1 text-[#e8b84c] hover:bg-[#2b271a] cursor-pointer"
            >
              Lock selected
            </button>
          )}
          {onBulkDelete && (
            <button
              type="button"
              onClick={() => onBulkDelete(selectedUserIds)}
              className="rounded-lg border border-red-900/60 px-2.5 py-1 text-[#ef5555] hover:bg-[#201515] cursor-pointer"
            >
              Delete selected
            </button>
          )}
        </div>
      )}

      {/* Users Data Table */}
      <div className="overflow-x-auto" tabIndex={0}>
        <table className="w-full min-w-[640px] text-left border-collapse">
          <thead>
            <tr className="border-b border-[#242724] text-[11px] font-semibold text-neutral-400 uppercase tracking-wider">
              <th className="py-3 px-3 w-10">
                <input
                  type="checkbox"
                  checked={allCurrentPageSelected}
                  onChange={(e) => onSelectAll(e.target.checked)}
                  aria-label="Select all users on page"
                  className="rounded border-[#333] bg-[#0e100e] accent-[#d2f84b] cursor-pointer h-3.5 w-3.5"
                />
              </th>
              <th className="py-3 px-3">Name</th>
              <th className="py-3 px-3">Username</th>
              <th className="py-3 px-3">Email</th>
              <th className="py-3 px-3">Role</th>
              <th className="py-3 px-3">Status</th>
              <th className="py-3 px-3">Last Login</th>
              <th className="py-3 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1e221e] text-xs">
            {users.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-12 text-center text-neutral-400 text-xs">
                  No users found matching your criteria.
                </td>
              </tr>
            ) : (
              users.map((user) => (
                <tr key={user.id} className="hover:bg-[#191d19]/60 transition-colors group">
                  <td className="py-3.5 px-3">
                    <input
                      type="checkbox"
                      checked={selectedUserIds.includes(user.id)}
                      onChange={(e) => onSelectUser(user.id, e.target.checked)}
                      aria-label={`Select user ${user.name}`}
                      className="rounded border-[#333] bg-[#0e100e] accent-[#d2f84b] cursor-pointer h-3.5 w-3.5"
                    />
                  </td>
                  <td className="py-3.5 px-3">
                    <div className="flex items-center gap-2.5">
                      <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-[#222622] border border-[#333733] text-xs font-bold text-neutral-200 shrink-0">
                        {user.initials}
                      </div>
                      <span className="font-medium text-white">{user.name}</span>
                    </div>
                  </td>
                  <td className="py-3.5 px-3 font-mono text-neutral-400">{user.username}</td>
                  <td className="py-3.5 px-3 text-neutral-300">{user.email}</td>
                  <td className="py-3.5 px-3">{renderRoleBadge(user.role)}</td>
                  <td className="py-3.5 px-3">{renderStatusBadge(user.status)}</td>
                  <td className="py-3.5 px-3 font-mono text-neutral-400">{user.lastLogin}</td>
                  <td className="py-3.5 px-3 text-right">
                    <div className="inline-flex items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => onEditUser(user)}
                        disabled={!canManage}
                        title={canManage ? 'Edit user' : 'Only administrators can edit users'}
                        className="text-neutral-400 hover:text-white p-1 transition-colors disabled:opacity-30 disabled:cursor-not-allowed cursor-pointer"
                        aria-label={`Edit user ${user.name}`}
                      >
                        <Pencil className="h-4 w-4" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteUser(user)}
                        disabled={!canManage}
                        title={canManage ? 'Delete user' : 'Only administrators can delete users'}
                        className="text-neutral-400 hover:text-[#ef5555] p-1 transition-colors disabled:opacity-30 disabled:cursor-not-allowed cursor-pointer"
                        aria-label={`Delete user ${user.name}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <TablePagination
        currentPage={page}
        totalPages={totalPages}
        totalEntries={total}
        pageSize={pageSize}
        entryLabel="users"
        onPageChange={onPageChange}
      />
    </div>
  );
}
