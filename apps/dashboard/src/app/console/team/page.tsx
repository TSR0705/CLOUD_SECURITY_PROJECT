'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { Building2, UserPlus } from 'lucide-react';
import { can, useConsole, when } from '../../../lib/console/context';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { Initials, TotalChip, panel, selectClass, tbl } from '../../../components/ui/data-kit';
import {
  Btn,
  ConfirmDialog,
  Field,
  Notice,
  Panel,
  Pill,
  RequireCustomer,
  inputClass,
} from '../../../components/console/ui';

interface Member {
  userId: string;
  email: string;
  displayName: string | null;
  role: string;
  addedAt: string;
}
const ROLES = ['viewer', 'developer', 'admin', 'owner'];

function Team() {
  const { org, me, api, reload } = useConsole();
  const [members, setMembers] = useState<Member[] | null>(null);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('developer');
  const [orgName, setOrgName] = useState('');
  const [msg, setMsg] = useState<{ tone: 'error' | 'success'; text: string } | null>(null);
  const [removing, setRemoving] = useState<Member | null>(null);

  const load = useCallback(async () => {
    if (!org) return;
    setMembers((await api<{ members: Member[] }>(`/organizations/${org.id}/members`)).members);
  }, [api, org]);
  useEffect(() => {
    void load();
  }, [load]);

  async function act(fn: () => Promise<unknown>, ok: string) {
    setMsg(null);
    try {
      await fn();
      setMsg({ tone: 'success', text: ok });
      await load();
    } catch (err) {
      setMsg({ tone: 'error', text: (err as Error).message });
    }
  }
  if (!org) return null;
  const admin = can(org.role, 'admin');
  const self = removing?.userId === me?.user.id;

  return (
    <div className="space-y-6">
      <TwoToneHeader
        primaryTitle="Team"
        accentTitle="Members"
        subtitle={`${org.name} · viewer: read · developer: + API keys · admin: + projects, policies, members · owner: + owners`}
      />
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}

      <div className={panel}>
        <div className="flex items-center gap-2.5 pb-4 border-b border-[#242724]">
          <h2 className="text-base font-semibold text-white">Member List</h2>
          <TotalChip n={members?.length ?? 0} />
        </div>
        <div className="overflow-x-auto" tabIndex={0}>
          <table className={tbl.table}>
            <thead>
              <tr className={tbl.headRow}>
                <th className={tbl.th}>Name</th>
                <th className={tbl.th}>Email</th>
                <th className={tbl.th}>Role</th>
                <th className={tbl.th}>Since</th>
                <th className={`${tbl.th} text-right`}>Action</th>
              </tr>
            </thead>
            <tbody className={tbl.body}>
              {members === null ? (
                <tr>
                  <td colSpan={5} className={tbl.empty}>
                    Loading…
                  </td>
                </tr>
              ) : (
                members.map((m) => (
                  <tr key={m.userId} className={tbl.row}>
                    <td className={tbl.td}>
                      <div className="flex items-center gap-2.5">
                        <Initials text={m.displayName ?? m.email} />
                        <span className="font-medium text-white">{m.displayName ?? m.email}</span>
                      </div>
                    </td>
                    <td className={`${tbl.td} text-neutral-300`}>{m.email}</td>
                    <td className={tbl.td}>
                      {admin && m.userId !== me?.user.id ? (
                        <select
                          aria-label={`Role of ${m.email}`}
                          className={selectClass}
                          value={m.role}
                          onChange={(e) =>
                            void act(
                              () =>
                                api(`/organizations/${org.id}/members/${m.userId}`, {
                                  method: 'PUT',
                                  body: { role: e.target.value },
                                }),
                              'Role updated.',
                            )
                          }
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <Pill value={m.role} />
                      )}
                    </td>
                    <td className={`${tbl.td} font-mono text-neutral-400`}>{when(m.addedAt)}</td>
                    <td className={`${tbl.td} text-right`}>
                      {(admin || m.userId === me?.user.id) && (
                        <Btn variant="danger" onClick={() => setRemoving(m)}>
                          {m.userId === me?.user.id ? 'Leave' : 'Remove'}
                        </Btn>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {admin && (
          <Panel
            title="Add a Member"
            description="They need a SUG account first (e-mail invitations are not available yet)."
          >
            <form
              className="flex flex-wrap items-end gap-3"
              onSubmit={(e) => {
                e.preventDefault();
                void act(
                  () =>
                    api(`/organizations/${org.id}/members`, {
                      method: 'POST',
                      body: { email, role },
                    }),
                  `${email} added.`,
                ).then(() => setEmail(''));
              }}
            >
              <div className="min-w-[220px] flex-1">
                <Field label="E-mail of their SUG account">
                  <input
                    className={inputClass}
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </Field>
              </div>
              <div className="w-36">
                <Field label="Role">
                  <select
                    className={`${inputClass} cursor-pointer`}
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                  >
                    {ROLES.filter((r) => r !== 'owner' || org.role === 'owner').map((r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <Btn variant="accent" type="submit">
                <UserPlus className="h-4 w-4" />
                <span>Add Member</span>
              </Btn>
            </form>
          </Panel>
        )}
        <Panel
          title="Create Another Organization"
          description="You become its owner. Switch between organizations with the selector at the top."
        >
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void act(async () => {
                await api('/organizations', { method: 'POST', body: { name: orgName } });
                setOrgName('');
                await reload();
              }, 'Organization created. Switch to it with the selector at the top.');
            }}
          >
            <div className="min-w-[220px] flex-1">
              <Field label="Name">
                <input
                  className={inputClass}
                  required
                  minLength={2}
                  maxLength={80}
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                />
              </Field>
            </div>
            <Btn type="submit">
              <Building2 className="h-4 w-4" />
              <span>Create</span>
            </Btn>
          </form>
        </Panel>
      </div>

      <ConfirmDialog
        open={removing !== null}
        danger
        title={self ? 'Leave Organization' : 'Remove Member'}
        subtitle="Recorded in the audit log"
        confirmLabel={self ? 'Leave' : 'Remove'}
        onClose={() => setRemoving(null)}
        onConfirm={async () => {
          if (!removing) return;
          const m = removing;
          await api(`/organizations/${org.id}/members/${m.userId}`, { method: 'DELETE' });
          setMsg({ tone: 'success', text: 'Member removed.' });
          if (m.userId === me?.user.id) await reload();
          else await load();
        }}
      >
        <p>
          {self ? (
            <>
              Leave <strong className="text-white">{org.name}</strong>?
            </>
          ) : (
            <>
              Remove <strong className="text-white">{removing?.email}</strong> from{' '}
              <strong className="text-white">{org.name}</strong>?
            </>
          )}
        </p>
        <p className="text-neutral-400">
          Access to its projects, keys and files ends immediately. The last owner cannot be removed.
        </p>
      </ConfirmDialog>
    </div>
  );
}

export default function Page() {
  return (
    <RequireCustomer>
      <Team />
    </RequireCustomer>
  );
}
