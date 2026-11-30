'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useConsole } from '../../../lib/console/context';
import { Btn, Field, Notice, inputClass } from '../../../components/console/ui';

export default function ConsoleSignupPage() {
  const { register } = useConsole();
  const router = useRouter();
  const [form, setForm] = useState({
    displayName: '',
    email: '',
    organizationName: '',
    password: '',
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [k]: e.target.value });

  return (
    <main className="flex min-h-screen items-center justify-center bg-[var(--color-bg)] px-4 py-10 text-[var(--color-text-primary)]">
      <form
        className="w-full max-w-md space-y-4 rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] p-6"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await register(form);
            router.push('/console');
          } catch (err) {
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <h1 className="text-xl font-semibold">Create your developer account</h1>
        <p className="text-sm text-[var(--color-text-secondary)]">
          Free developer beta: up to 3 projects, 10 active API keys, 1,000 uploads a month and 25 MB
          per file. No payment details are needed.
        </p>
        {error && <Notice tone="error">{error}</Notice>}
        <Field label="Your name">
          <input
            className={inputClass}
            required
            maxLength={80}
            value={form.displayName}
            onChange={set('displayName')}
          />
        </Field>
        <Field label="Work e-mail">
          <input
            className={inputClass}
            type="email"
            autoComplete="email"
            required
            value={form.email}
            onChange={set('email')}
          />
        </Field>
        <Field
          label="Organization name"
          hint="Your company or team. You can invite teammates later."
        >
          <input
            className={inputClass}
            required
            minLength={2}
            maxLength={80}
            value={form.organizationName}
            onChange={set('organizationName')}
          />
        </Field>
        <Field
          label="Password"
          hint="At least 12 characters with upper-case, lower-case and a number."
        >
          <input
            className={inputClass}
            type="password"
            autoComplete="new-password"
            required
            minLength={12}
            value={form.password}
            onChange={set('password')}
          />
        </Field>
        <Notice tone="warning">
          E-mail addresses are not verified yet during the beta, so use an address you control.
        </Notice>
        <Btn variant="accent" type="submit" className="w-full" disabled={busy}>
          {busy ? 'Creating account…' : 'Create account'}
        </Btn>
        <p className="text-sm text-[var(--color-text-secondary)]">
          Already have an account?{' '}
          <Link className="text-[var(--color-accent)]" href="/console/login">
            Sign in
          </Link>
        </p>
      </form>
    </main>
  );
}
