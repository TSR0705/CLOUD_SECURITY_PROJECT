'use client';

import React from 'react';
import { Shield, Lock, RefreshCw, CheckCircle2 } from 'lucide-react';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '../../../components/ui/card';
import { Badge } from '../../../components/ui/badge';
import { Button } from '../../../components/ui/button';
import { useAuth } from '../../../lib/auth/context';
import { toast } from 'sonner';

export default function SettingsPage() {
  const { user, refresh } = useAuth();
  const [isRefreshing, setIsRefreshing] = React.useState(false);

  const handleManualRefresh = async () => {
    setIsRefreshing(true);
    try {
      const token = await refresh();
      if (token) {
        toast.success('Session token rotated successfully');
      } else {
        toast.error('Token rotation failed');
      }
    } finally {
      setIsRefreshing(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight text-[var(--color-text-primary)]">
          System & Operator Settings
        </h1>
        <p className="text-xs text-[var(--color-text-secondary)]">
          Control plane configuration, active operator session, and security policies.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Active Session & Operator Profile */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Shield className="h-4 w-4 text-[var(--color-accent)]" />
              <span>Operator Identity & RBAC</span>
            </CardTitle>
            <CardDescription>
              Authenticated identity claims verified from Ed25519 access token.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2 text-xs">
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-subtle)]">
                <span className="text-[var(--color-text-secondary)]">Operator Email:</span>
                <span className="font-mono text-[var(--color-text-primary)]">
                  {user?.email || 'N/A'}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-subtle)]">
                <span className="text-[var(--color-text-secondary)]">Assigned RBAC Role:</span>
                <Badge variant="accent" size="sm" className="uppercase font-mono">
                  {user?.role || 'NONE'}
                </Badge>
              </div>
              <div className="flex justify-between py-1.5 border-b border-[var(--color-border-subtle)]">
                <span className="text-[var(--color-text-secondary)]">Operator UUID:</span>
                <span className="font-mono text-[11px] text-[var(--color-text-secondary)]">
                  {user?.id || 'N/A'}
                </span>
              </div>
              <div className="flex justify-between py-1.5">
                <span className="text-[var(--color-text-secondary)]">Access Token Lifetime:</span>
                <span className="font-mono text-[var(--color-text-primary)]">15 mins (900s)</span>
              </div>
            </div>

            <div className="pt-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleManualRefresh()}
                isLoading={isRefreshing}
                className="gap-2"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>Rotate Session Token Now</span>
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Security & Architectural Boundaries */}
        <Card>
          <CardHeader>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Lock className="h-4 w-4 text-[var(--color-accent)]" />
              <span>Zone 8 Boundary Invariants</span>
            </CardTitle>
            <CardDescription>
              Security constraints enforced by Next.js architecture (ADR 0006).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="rounded-sm border border-[var(--color-border)] bg-[var(--color-sidebar)] p-3 space-y-2 text-xs">
              <div className="flex items-start gap-2">
                <CheckCircle2 className="h-4 w-4 text-[var(--color-status-success)] shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-[var(--color-text-primary)]">
                    Zero Database Access
                  </div>
                  <div className="text-[11px] text-[var(--color-text-secondary)]">
                    Dashboard container holds no database credentials and has no PostgreSQL pool.
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2">
                <CheckCircle2 className="h-4 w-4 text-[var(--color-status-success)] shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-[var(--color-text-primary)]">
                    Zero Storage Keys
                  </div>
                  <div className="text-[11px] text-[var(--color-text-secondary)]">
                    Dashboard container holds no AWS access keys and no KEK encryption material.
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2">
                <CheckCircle2 className="h-4 w-4 text-[var(--color-status-success)] shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-[var(--color-text-primary)]">
                    Content Security Policy
                  </div>
                  <div className="text-[11px] text-[var(--color-text-secondary)]">
                    Frame ancestors denied, script-src restricted, base-uri locked to self.
                  </div>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
