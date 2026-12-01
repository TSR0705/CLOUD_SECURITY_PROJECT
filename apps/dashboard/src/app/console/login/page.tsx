'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { KeyRound, Lock, Mail } from 'lucide-react';
import { useConsole } from '../../../lib/console/context';
import { describeError } from '../../../lib/api/problem-message';
import {
  AuthError,
  AuthField,
  AuthShell,
  AuthSubmit,
  authInput,
} from '../../../components/layout/auth-shell';

export default function ConsoleLoginPage() {
  const { login } = useConsole();
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  return (
    <AuthShell
      tagline="Developer Console"
      icon={KeyRound}
      title="Sign In"
      subtitle="Manage your projects, upload policies and API keys."
      footer={
        <>
          Platform operators sign in at{' '}
          <Link href="/login" className="text-neutral-300 underline hover:text-white">
            /login
          </Link>
          . Customer and operator accounts are separate.
        </>
      }
    >
      <form
        method="post"
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await login(email, password);
            router.push('/console');
          } catch (err) {
            setError(describeError(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        {error && <AuthError>{error}</AuthError>}
        <AuthField id="console-email" label="E-mail" icon={Mail}>
          <input
            id="console-email"
            className={authInput}
            type="email"
            autoComplete="email"
            placeholder="you@company.com"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </AuthField>
        <AuthField id="console-password" label="Password" icon={Lock}>
          <input
            id="console-password"
            className={authInput}
            type="password"
            autoComplete="current-password"
            placeholder="••••••••••••"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </AuthField>
        <AuthSubmit busy={busy}>Sign In</AuthSubmit>
        <p className="text-center text-xs text-neutral-400">
          New to SUG?{' '}
          <Link
            className="text-[#d2f84b] underline underline-offset-2 hover:text-[#e2fa6c]"
            href="/console/signup"
          >
            Create a free developer account
          </Link>
        </p>
      </form>
    </AuthShell>
  );
}
