'use client';

import React, { useState } from 'react';
import { useQuery, useQueryClient, keepPreviousData } from '@tanstack/react-query';
import { toast } from 'sonner';
import { Plus } from 'lucide-react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { Button } from '../../../components/ui/button';
import {
  UsersKpiGrid,
  UsersChartsGrid,
  UsersTable,
  AddUserModal,
  EditUserModal,
  DeleteUserDialog,
} from '../../../components/users';
import { LoadingBlock, ErrorBlock } from '../../../components/ui/state-panels';
import { usersService } from '../../../lib/api';
import { ApiError, errorMessage } from '../../../lib/api/client';
import { useAuth } from '../../../lib/auth/context';
import { usePointInTime } from '../../../lib/range/range-context';
import type { User, AddUserInput, UpdateUserInput } from '../../../lib/types/domain';

export default function UsersPage() {
  usePointInTime();
  const { user: me } = useAuth();
  const isAdmin = me?.role === 'admin';
  const qc = useQueryClient();
  const [search, setSearch] = useState('');
  const [role, setRole] = useState('All Roles');
  const [status, setStatus] = useState('All');
  const [page, setPage] = useState(1);
  const [selectedUserIds, setSelectedUserIds] = useState<string[]>([]);
  const [addUserOpen, setAddUserOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [deletingUser, setDeletingUser] = useState<User | null>(null);

  const users = useQuery({
    queryKey: ['users', { page, search: search.trim(), role, status }],
    queryFn: () =>
      usersService.getUsers({
        page,
        pageSize: 5,
        search: search.trim() || undefined,
        role: role === 'All Roles' ? undefined : role,
        status: status === 'All' ? undefined : status,
      }),
    placeholderData: keepPreviousData,
  });

  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] });
  const rethrow = (err: unknown): never => {
    throw new Error(errorMessage(err));
  };

  const handleAddUser = async (data: AddUserInput) => {
    const created = await usersService.addUser(data).catch(rethrow);
    toast.success(`User ${created.email} created`);
    setPage(1);
    await refresh();
  };
  const handleUpdateUser = async (id: string, data: UpdateUserInput) => {
    await usersService.updateUser(id, data).catch(rethrow);
    toast.success('User updated');
    await refresh();
  };
  const handleDeleteUser = async (id: string) => {
    await usersService.deleteUser(id).catch(rethrow);
    toast.success('User deleted (deactivated and sessions revoked)');
    setSelectedUserIds((prev) => prev.filter((item) => item !== id));
    await refresh();
  };
  const bulk = async (ids: string[], op: 'lock' | 'delete') => {
    let ok = 0;
    const failures: string[] = [];
    for (const id of ids) {
      try {
        if (op === 'lock') await usersService.updateUser(id, { status: 'Locked' });
        else await usersService.deleteUser(id);
        ok++;
      } catch (err) {
        failures.push(err instanceof ApiError ? err.problem.detail : errorMessage(err));
      }
    }
    if (ok) toast.success(`${op === 'lock' ? 'Locked' : 'Deleted'} ${ok} user(s)`);
    if (failures.length) toast.error(`${failures.length} failed: ${failures[0]}`);
    setSelectedUserIds([]);
    await refresh();
  };

  const data = users.data;
  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="User"
        accentTitle="Management"
        subtitle="Manage users, roles and access to the Secure Upload Gateway"
        actions={
          <Button
            type="button"
            onClick={() => setAddUserOpen(true)}
            disabled={!isAdmin}
            title={isAdmin ? 'Create a dashboard account' : 'Only administrators can add users'}
            className="bg-[#d2f84b] text-black hover:bg-[#e2fa6c] font-semibold rounded-xl px-4 py-2 flex items-center gap-2 cursor-pointer transition-colors disabled:opacity-50"
          >
            <Plus className="h-4 w-4" />
            <span>Add User</span>
          </Button>
        }
      />

      {users.isLoading ? (
        <LoadingBlock height={360} />
      ) : users.isError && !data ? (
        <ErrorBlock error={users.error} onRetry={() => void users.refetch()} />
      ) : data ? (
        <>
          <UsersKpiGrid metrics={data.metrics} />
          <UsersChartsGrid data={data} onRefresh={() => void users.refetch()} />
          <UsersTable
            users={data.users}
            total={data.total}
            page={data.page}
            pageSize={data.pageSize}
            totalPages={data.totalPages}
            search={search}
            role={role}
            status={status}
            onStatusChange={(v) => {
              setStatus(v);
              setPage(1);
            }}
            canManage={isAdmin}
            onBulkLock={(ids) => void bulk(ids, 'lock')}
            onBulkDelete={(ids) => void bulk(ids, 'delete')}
            selectedUserIds={selectedUserIds}
            onSelectAll={(checked) => {
              const ids = data.users.map((u) => u.id);
              setSelectedUserIds((prev) =>
                checked
                  ? Array.from(new Set([...prev, ...ids]))
                  : prev.filter((id) => !ids.includes(id)),
              );
            }}
            onSelectUser={(id, checked) =>
              setSelectedUserIds((prev) => (checked ? [...prev, id] : prev.filter((x) => x !== id)))
            }
            onSearchChange={(val) => {
              setSearch(val);
              setPage(1);
            }}
            onRoleChange={(val) => {
              setRole(val);
              setPage(1);
            }}
            onPageChange={(p) => setPage(p)}
            onEditUser={(u) => setEditingUser(u)}
            onDeleteUser={(u) => setDeletingUser(u)}
          />
        </>
      ) : null}

      <AddUserModal
        isOpen={addUserOpen}
        onClose={() => setAddUserOpen(false)}
        onAddUser={handleAddUser}
      />
      <EditUserModal
        user={editingUser}
        isOpen={Boolean(editingUser)}
        onClose={() => setEditingUser(null)}
        onUpdateUser={handleUpdateUser}
      />
      <DeleteUserDialog
        user={deletingUser}
        isOpen={Boolean(deletingUser)}
        onClose={() => setDeletingUser(null)}
        onConfirmDelete={handleDeleteUser}
      />
    </div>
  );
}
