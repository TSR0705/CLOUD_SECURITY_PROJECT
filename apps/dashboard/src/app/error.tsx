'use client';

import React, { useEffect } from 'react';
import { AlertTriangle, RefreshCcw } from 'lucide-react';
import { Button } from '../components/ui/button';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/card';

export default function ErrorBoundary({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    // Log unexpected errors safely without leaking sensitive information
    console.error('Unhandled dashboard presentation error:', error.message);
  }, [error]);

  return (
    <div className="flex min-h-[50vh] w-full items-center justify-center p-4">
      <Card className="max-w-md border-[var(--color-status-critical)] bg-[var(--color-surface)] shadow-lg">
        <CardHeader>
          <div className="flex items-center gap-2 text-[var(--color-status-critical)]">
            <AlertTriangle className="h-5 w-5" />
            <CardTitle className="text-base">Presentation Error Encountered</CardTitle>
          </div>
          <CardDescription>
            The dashboard encountered an unexpected error while rendering this view.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="rounded-sm bg-[var(--color-sidebar)] border border-[var(--color-border)] p-3 font-mono text-xs text-[var(--color-text-secondary)] break-all">
            {error.message || 'Unknown application error'}
          </div>

          <Button variant="accent" size="sm" onClick={() => reset()} className="w-full gap-2">
            <RefreshCcw className="h-3.5 w-3.5" />
            <span>Attempt Recovery</span>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
