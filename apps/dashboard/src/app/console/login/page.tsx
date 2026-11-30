'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useConsole } from '../../../lib/console/context';
import { Btn, Field, Notice, inputClass } from '../../../components/console/ui';

export default function ConsoleLoginPage() {
  const { login } = useConsole();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  return (
    <main className="flex min-h-screen items-center justify-center bg-[var(--color-bg)] px-4 text-[var(--color-text-primary)]">
      <form
        className="w-full max-w-sm space-y-4 rounded-md border border-[var(--color-border)] bg-[var(--color-surface)] p-6"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await login(email, password);
            router.push('/console');
          } catch (err) {
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        <h1 className="text-xl font-semibold">Sign in to SUG</h1>
        <p className="text-sm text-[var(--color-text-secondary)]">
          Developer console for your projects and API keys.
        </p>
        {error && <Notice tone="error">{error}</Notice>}
        <Field label="E-mail">
          <input
            className={inputClass}
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </Field>
        <Field label="Password">
          <input
            className={inputClass}
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </Field>
        <Btn variant="accent" type="submit" className="w-full" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </Btn>
        <p className="text-sm text-[var(--color-text-secondary)]">
          New to SUG?{' '}
          <Link className="text-[var(--color-accent)]" href="/console/signup">
            Create a free developer account
          </Link>
        </p>
        <p className="text-xs text-[var(--color-text-tertiary)]">
          Platform operators sign in at{' '}
          <Link href="/login" className="underline">
            /login
          </Link>
          .
        </p>
      </form>
    </main>
  );
}
