'use client';

import React from 'react';
import { Database, HardDrive } from 'lucide-react';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '../../../components/ui/card';
import { Badge } from '../../../components/ui/badge';

export default function StoragePage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
            <Database className="h-6 w-6 text-[#d2f84b]" />
            Trusted Storage
          </h1>
          <p className="text-xs text-neutral-400 mt-1">
            AES-256-GCM encrypted clean storage tiers and multi-region replica health.
          </p>
        </div>
        <Badge variant="accent" size="md">
          SECURITY OPERATIONS
        </Badge>
      </div>

      <Card className="border-[#242724] bg-[#141614]">
        <CardHeader>
          <CardTitle className="text-base text-white">Trusted Storage Infrastructure</CardTitle>
          <CardDescription className="text-xs text-neutral-400">
            Route: /storage • Group: Security Operations
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center p-12 text-center border border-dashed border-[#2b2f2a] rounded-2xl bg-[#0f110f]">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#1b2216] border border-[#d2f84b]/40 text-[#d2f84b] mb-4">
              <HardDrive className="h-6 w-6" />
            </div>
            <h3 className="text-sm font-semibold text-white mb-1">Global Layout Ready</h3>
            <p className="text-xs text-neutral-400 max-w-md">
              The Trusted Storage view is wired to the global dashboard layout. KEK rotation
              controls, S3/GCS bucket health, and envelope encryption status will be implemented in
              Phase 2.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
