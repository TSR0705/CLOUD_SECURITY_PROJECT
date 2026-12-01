'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { Lock, Mail, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../../lib/auth/context';
import { describeError } from '../../../lib/api/problem-message';
import {
  AuthError,
  AuthField,
  AuthShell,
  AuthSubmit,
  authInput,
} from '../../../components/layout/auth-shell';

interface LoginFormData {
  email: string;
  password: string;
}

export default function LoginPage() {
  const { user, login } = useAuth();
  const router = useRouter();
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  React.useEffect(() => {
    if (user) {
      router.replace('/overview');
    }
  }, [user, router]);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginFormData>({
    defaultValues: {
      email: '',
      password: '',
    },
  });

  const onSubmit = async (data: LoginFormData) => {
    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      await login(data.email, data.password);
      router.push('/overview');
    } catch (err: unknown) {
      setErrorMessage(describeError(err, 'Invalid credentials'));
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <AuthShell
      tagline="Security Operations Console"
      icon={ShieldCheck}
      title="Operator Sign In"
      subtitle="Use your RBAC credentials to access security analysis, policies and audit logs."
      footer={
        <>
          Restricted system: every action is hash-chained and logged to the audit stream. Customers
          sign in at{' '}
          <Link href="/console/login" className="text-neutral-300 underline hover:text-white">
            /console/login
          </Link>
          .
        </>
      }
    >
      <form method="post" onSubmit={handleSubmit(onSubmit)} className="space-y-4" noValidate>
        {errorMessage && <AuthError>{errorMessage}</AuthError>}
        <AuthField
          id="operator-email"
          label="Operator e-mail"
          icon={Mail}
          error={errors.email?.message}
        >
          <input
            id="operator-email"
            type="email"
            autoComplete="email"
            placeholder="analyst@corp.internal"
            className={authInput}
            aria-invalid={!!errors.email}
            {...register('email', {
              required: 'Email is required',
              pattern: {
                value: /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i,
                message: 'Valid email address required',
              },
            })}
          />
        </AuthField>
        <AuthField
          id="operator-password"
          label="Password"
          icon={Lock}
          error={errors.password?.message}
        >
          <input
            id="operator-password"
            type="password"
            autoComplete="current-password"
            placeholder="••••••••••••"
            className={authInput}
            aria-invalid={!!errors.password}
            {...register('password', {
              required: 'Password is required',
            })}
          />
        </AuthField>
        <AuthSubmit busy={isSubmitting}>Sign In</AuthSubmit>
      </form>
    </AuthShell>
  );
}
