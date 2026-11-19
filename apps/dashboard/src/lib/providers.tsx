'use client';

import React, { useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from './auth/context';
import { RangeProvider } from './range/range-context';
import { Toaster } from 'sonner';

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10_000, // 10s default cache validity
            refetchOnWindowFocus: false,
            retry: (failureCount, error: unknown) => {
              // Do not retry 401 or 403 authorization failures
              const status = (error as { status?: number })?.status;
              if (status === 401 || status === 403 || status === 404) return false;
              return failureCount < 2;
            },
          },
        },
      }),
  );

  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <RangeProvider>{children}</RangeProvider>
        <Toaster
          theme="dark"
          position="bottom-right"
          toastOptions={{
            style: {
              background: '#191B19',
              border: '1px solid #292C28',
              color: '#F4F5F1',
            },
          }}
        />
      </AuthProvider>
    </QueryClientProvider>
  );
}
