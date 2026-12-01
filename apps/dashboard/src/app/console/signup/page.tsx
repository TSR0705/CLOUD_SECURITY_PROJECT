'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Building2, Lock, Mail, User, UserPlus } from 'lucide-react';
import { useConsole } from '../../../lib/console/context';
import { describeError } from '../../../lib/api/problem-message';
import {
  AuthError,
  AuthField,
  AuthShell,
  AuthSubmit,
  authInput,
} from '../../../components/layout/auth-shell';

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
    <AuthShell
      tagline="Developer Console"
      icon={UserPlus}
      title="Create Your Developer Account"
      subtitle="Free beta: 3 projects, 10 active API keys, 1,000 uploads a month, 25 MB per file. No payment details."
      footer="E-mail addresses are not verified yet during the beta, so use an address you control."
    >
      <form
        method="post"
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setError(null);
          try {
            await register(form);
            router.push('/console');
          } catch (err) {
            setError(describeError(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        {error && <AuthError>{error}</AuthError>}
        <AuthField id="signup-name" label="Your name" icon={User}>
          <input
            id="signup-name"
            className={authInput}
            required
            maxLength={80}
            value={form.displayName}
            onChange={set('displayName')}
          />
        </AuthField>
        <AuthField id="signup-email" label="Work e-mail" icon={Mail}>
          <input
            id="signup-email"
            className={authInput}
            type="email"
            autoComplete="email"
            placeholder="you@company.com"
            required
            value={form.email}
            onChange={set('email')}
          />
        </AuthField>
        <AuthField
          id="signup-org"
          label="Organization name"
          icon={Building2}
          hint="Your company or team. You can invite teammates later."
        >
          <input
            id="signup-org"
            className={authInput}
            required
            minLength={2}
            maxLength={80}
            value={form.organizationName}
            onChange={set('organizationName')}
          />
        </AuthField>
        <AuthField
          id="signup-password"
          label="Password"
          icon={Lock}
          hint="At least 12 characters with upper-case, lower-case and a number."
        >
          <input
            id="signup-password"
            className={authInput}
            type="password"
            autoComplete="new-password"
            placeholder="••••••••••••"
            required
            minLength={12}
            value={form.password}
            onChange={set('password')}
          />
        </AuthField>
        <AuthSubmit busy={busy}>Create Account</AuthSubmit>
        <p className="text-center text-xs text-neutral-400">
          Already have an account?{' '}
          <Link
            className="text-[#d2f84b] underline underline-offset-2 hover:text-[#e2fa6c]"
            href="/console/login"
          >
            Sign in
          </Link>
        </p>
      </form>
    </AuthShell>
  );
}
