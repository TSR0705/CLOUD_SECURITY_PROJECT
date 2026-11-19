'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { ShieldAlert, Lock, Mail, ArrowRight, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../../lib/auth/context';
import { Button } from '../../../components/ui/button';
import { Input } from '../../../components/ui/input';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '../../../components/ui/card';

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
      setErrorMessage(err instanceof Error ? err.message : 'Invalid credentials');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen w-screen items-center justify-center p-4 bg-[var(--color-bg)] bg-dotted-grid">
      <div className="w-full max-w-md space-y-6">
        {/* Gateway Branding */}
        <div className="flex flex-col items-center text-center space-y-2">
          <div className="flex h-12 w-12 items-center justify-center rounded-md bg-[var(--color-accent-subtle)] border border-[var(--color-accent)] text-[var(--color-accent)] shadow-sm">
            <ShieldCheck className="h-7 w-7" />
          </div>
          <h1 className="text-xl font-bold tracking-tight text-[var(--color-text-primary)]">
            Secure Upload Gateway
          </h1>
          <p className="text-xs text-[var(--color-text-secondary)] font-mono">
            Zone 8 Administrative Security Control Plane
          </p>
        </div>

        {/* Login Card */}
        <Card className="border-[var(--color-border)] bg-[var(--color-surface)] shadow-lg">
          <CardHeader className="space-y-1">
            <CardTitle className="text-base font-semibold">Operator Authentication</CardTitle>
            <CardDescription>
              Sign in with your RBAC credentials to access security analysis, policies, and audit
              logs.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
              {errorMessage && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-sm border border-[var(--color-status-critical)] bg-[var(--color-status-critical-bg)] p-3 text-xs text-[var(--color-status-critical)]"
                >
                  <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                  <span className="font-mono">{errorMessage}</span>
                </div>
              )}

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-[var(--color-text-secondary)]">
                  Operator Email
                </label>
                <div className="relative">
                  <Mail className="absolute left-3 top-2.5 h-4 w-4 text-[var(--color-text-tertiary)]" />
                  <Input
                    type="email"
                    placeholder="analyst@corp.internal"
                    className="pl-9"
                    error={!!errors.email}
                    {...register('email', {
                      required: 'Email is required',
                      pattern: {
                        value: /^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$/i,
                        message: 'Valid email address required',
                      },
                    })}
                  />
                </div>
                {errors.email && (
                  <p className="text-[11px] text-[var(--color-status-critical)] font-mono">
                    {errors.email.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-[var(--color-text-secondary)]">
                  Password
                </label>
                <div className="relative">
                  <Lock className="absolute left-3 top-2.5 h-4 w-4 text-[var(--color-text-tertiary)]" />
                  <Input
                    type="password"
                    placeholder="••••••••••••"
                    className="pl-9"
                    error={!!errors.password}
                    {...register('password', {
                      required: 'Password is required',
                    })}
                  />
                </div>
                {errors.password && (
                  <p className="text-[11px] text-[var(--color-status-critical)] font-mono">
                    {errors.password.message}
                  </p>
                )}
              </div>

              <Button
                type="submit"
                variant="accent"
                className="w-full mt-2"
                isLoading={isSubmitting}
              >
                <span>Authenticate Session</span>
                <ArrowRight className="h-4 w-4" />
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Security Warning Notice */}
        <div className="rounded-xs border border-[var(--color-border-subtle)] bg-[var(--color-sidebar)] p-3 text-center">
          <p className="text-[10px] text-[var(--color-text-tertiary)] font-mono">
            RESTRICTED SYSTEM: All actions are cryptographically hash-chained and logged to the
            immutable audit stream.
          </p>
        </div>
      </div>
    </div>
  );
}
