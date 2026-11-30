'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { can, useConsole, when } from '../../../lib/console/context';
import {
  Btn,
  Field,
  Notice,
  Panel,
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

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Team · {org.name}</h1>
      {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
      <Panel
        title="Roles"
        description="viewer: read · developer: + API keys · admin: + projects, policies, members · owner: + owners"
      >
        {members === null ? (
          <p className="text-sm text-[var(--color-text-secondary)]">Loading…</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-[var(--color-text-secondary)]">
              <tr>
                <th className="py-2">Member</th>
                <th>Role</th>
                <th>Since</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.userId} className="border-t border-[var(--color-border)]">
                  <td className="py-2">
                    {m.displayName ?? m.email}
                    <div className="text-xs text-[var(--color-text-secondary)]">{m.email}</div>
                  </td>
                  <td>
                    {admin && m.userId !== me?.user.id ? (
                      <select
                        aria-label={`Role of ${m.email}`}
                        className={`${inputClass} max-w-[140px]`}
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
                      m.role
                    )}
                  </td>
                  <td>{when(m.addedAt)}</td>
                  <td className="text-right">
                    {(admin || m.userId === me?.user.id) && (
                      <Btn
                        variant="danger"
                        onClick={() => {
                          if (
                            !window.confirm(
                              m.userId === me?.user.id
                                ? 'Leave this organization?'
                                : `Remove ${m.email}?`,
                            )
                          )
                            return;
                          void act(async () => {
                            await api(`/organizations/${org.id}/members/${m.userId}`, {
                              method: 'DELETE',
                            });
                            if (m.userId === me?.user.id) await reload();
                          }, 'Member removed.');
                        }}
                      >
                        {m.userId === me?.user.id ? 'Leave' : 'Remove'}
                      </Btn>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      {admin && (
        <Panel
          title="Add a member"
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
            <div className="min-w-[240px] flex-1">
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
            <Field label="Role">
              <select className={inputClass} value={role} onChange={(e) => setRole(e.target.value)}>
                {ROLES.filter((r) => r !== 'owner' || org.role === 'owner').map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </Field>
            <Btn variant="accent" type="submit">
              Add
            </Btn>
          </form>
        </Panel>
      )}
      <Panel title="Create another organization">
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
          <div className="min-w-[240px] flex-1">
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
          <Btn type="submit">Create</Btn>
        </form>
      </Panel>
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
