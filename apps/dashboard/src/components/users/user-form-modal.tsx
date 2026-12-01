'use client';

import React, { useEffect, useState } from 'react';
import { X, UserPlus, Edit2, Loader2 } from 'lucide-react';
import { Button } from '../ui/button';
import type { User, UserRole } from '../../lib/types/domain';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

const INPUT =
  'w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3.5 py-2 text-xs text-white placeholder-neutral-500 focus:outline-none focus:border-[#d2f84b] transition-colors disabled:opacity-60';

export interface UserFormValues {
  name: string;
  username: string;
  email: string;
  role: UserRole;
  status: 'Active' | 'Locked';
  password: string;
}

export function passwordProblem(pw: string): string | null {
  if (pw.length < 12) return 'At least 12 characters';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw))
    return 'Use upper-case, lower-case and numbers';
  return null;
}

interface Props {
  mode: 'add' | 'edit';
  user?: User | null;
  isOpen: boolean;
  onClose: () => void;
  onSubmit: (values: UserFormValues) => Promise<void>;
}

/** Add / edit form. All rules are re-validated by the API; its error message is shown here. */
export function UserFormModal({ mode, user, isOpen, onClose, onSubmit }: Props) {
  const [v, setV] = useState<UserFormValues>({
    name: '',
    username: '',
    email: '',
    role: 'Analyst',
    status: 'Active',
    password: '',
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!isOpen) return;
    setErrors({});
    setServerError(null);
    if (mode === 'edit' && user) {
      setV({
        name: user.name,
        username: user.username,
        email: user.email,
        role: user.role,
        status: user.status === 'Locked' ? 'Locked' : 'Active',
        password: '',
      });
    } else {
      setV({ name: '', username: '', email: '', role: 'Analyst', status: 'Active', password: '' });
    }
  }, [isOpen, mode, user]);

  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) onClose();
    };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [isOpen, onClose]);

  useDialogFocus(isOpen);
  if (!isOpen || (mode === 'edit' && !user)) return null;

  const set = <K extends keyof UserFormValues>(k: K, val: UserFormValues[K]) =>
    setV((p) => ({ ...p, [k]: val }));

  const validate = () => {
    const e: Record<string, string> = {};
    if (!v.name.trim()) e.name = 'Name is required';
    if (!/^[a-z0-9][a-z0-9._-]{1,38}[a-z0-9]$/.test(v.username.trim().toLowerCase()))
      e.username = '3–40 chars: a–z, 0–9, . _ -';
    if (mode === 'add' && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v.email.trim()))
      e.email = 'Valid email required';
    if (mode === 'add' || v.password) {
      const p = passwordProblem(v.password);
      if (p) e.password = p;
    }
    setErrors(e);
    return Object.keys(e).length === 0;
  };

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    if (!validate()) return;
    setBusy(true);
    setServerError(null);
    try {
      await onSubmit({
        ...v,
        name: v.name.trim(),
        username: v.username.trim().toLowerCase(),
        email: v.email.trim().toLowerCase(),
      });
      onClose();
    } catch (err) {
      setServerError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  const Icon = mode === 'add' ? UserPlus : Edit2;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="user-form-title"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-lg rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white">
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#242b1a] border border-[#d2f84b]/30 text-[#d2f84b]">
              <Icon className="h-4 w-4" />
            </div>
            <div>
              <h2 id="user-form-title" className="text-base font-semibold text-white">
                {mode === 'add' ? 'Add New User' : 'Edit User'}
              </h2>
              <p className="text-xs text-neutral-400">
                {mode === 'add'
                  ? 'Create a dashboard account (admin, analyst or auditor).'
                  : user?.email}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white p-1 rounded-lg cursor-pointer"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={submit} className="mt-5 space-y-4" noValidate>
          <Field id="uf-name" label="Full Name" error={errors.name}>
            <input
              id="uf-name"
              className={INPUT}
              value={v.name}
              onChange={(e) => set('name', e.target.value)}
              placeholder="e.g. Raeesah Nuzhat"
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="uf-username" label="Username" error={errors.username}>
              <input
                id="uf-username"
                className={INPUT}
                value={v.username}
                onChange={(e) => set('username', e.target.value)}
                placeholder="e.g. raeesah.nuzhat"
              />
            </Field>
            <Field id="uf-email" label="Email Address (sign-in)" error={errors.email}>
              <input
                id="uf-email"
                type="email"
                className={INPUT}
                value={v.email}
                disabled={mode === 'edit'}
                onChange={(e) => set('email', e.target.value)}
                placeholder="name@example.com"
              />
            </Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field id="uf-role" label="Role">
              <select
                id="uf-role"
                className={INPUT}
                value={v.role}
                onChange={(e) => set('role', e.target.value as UserRole)}
              >
                <option value="Admin">Admin — full control</option>
                <option value="Analyst">Analyst — review &amp; operate</option>
                <option value="Auditor">Auditor — read &amp; audit</option>
              </select>
            </Field>
            {mode === 'edit' ? (
              <Field id="uf-status" label="Account Status">
                <select
                  id="uf-status"
                  className={INPUT}
                  value={v.status}
                  onChange={(e) => set('status', e.target.value as 'Active' | 'Locked')}
                >
                  <option value="Active">Active (unlock)</option>
                  <option value="Locked">Locked (deactivate)</option>
                </select>
              </Field>
            ) : (
              <div className="text-[11px] text-neutral-500 self-end pb-2">
                New accounts show as Pending until their first sign-in.
              </div>
            )}
          </div>
          <Field
            id="uf-password"
            label={mode === 'add' ? 'Initial Password' : 'New Password (optional)'}
            error={errors.password}
          >
            <input
              id="uf-password"
              type="password"
              autoComplete="new-password"
              className={INPUT}
              value={v.password}
              onChange={(e) => set('password', e.target.value)}
              placeholder={
                mode === 'add'
                  ? 'Min. 12 chars, upper/lower case and a number'
                  : 'Leave blank to keep the current password'
              }
            />
          </Field>
          {serverError && (
            <div
              role="alert"
              className="rounded-xl border border-red-900/60 bg-[#1a1111] px-3 py-2 text-xs text-red-300"
            >
              {serverError}
            </div>
          )}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onClose}
              disabled={busy}
              className="rounded-xl"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="accent"
              size="sm"
              disabled={busy}
              className="rounded-xl font-semibold text-black"
            >
              {busy ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
                  Saving…
                </>
              ) : mode === 'add' ? (
                'Add User'
              ) : (
                'Save Changes'
              )}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}

function Field({
  id,
  label,
  error,
  children,
}: {
  id: string;
  label: string;
  error?: string | undefined;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={id} className="block text-xs font-medium text-neutral-300 mb-1">
        {label}
      </label>
      {children}
      {error && <p className="text-[11px] text-[#ef5555] mt-1">{error}</p>}
    </div>
  );
}
