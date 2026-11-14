'use client';

import React from 'react';
import { FileText, Shield } from 'lucide-react';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '../../../components/ui/card';
import { Badge } from '../../../components/ui/badge';

export default function AuditPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
            <FileText className="h-6 w-6 text-[#d2f84b]" />
            System Audit Log
          </h1>
          <p className="text-xs text-neutral-400 mt-1">
            Cryptographic hash-chained event stream and Ed25519 tamper-evident checkpoints.
          </p>
        </div>
        <Badge variant="accent" size="md">
          GOVERNANCE & INSIGHTS
        </Badge>
      </div>

      <Card className="border-[#242724] bg-[#141614]">
        <CardHeader>
          <CardTitle className="text-base text-white">Cryptographic Audit Trail</CardTitle>
          <CardDescription className="text-xs text-neutral-400">
            Route: /audit • Group: Governance & Insights
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center p-12 text-center border border-dashed border-[#2b2f2a] rounded-2xl bg-[#0f110f]">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#1b2216] border border-[#d2f84b]/40 text-[#d2f84b] mb-4">
              <Shield className="h-6 w-6" />
            </div>
            <h3 className="text-sm font-semibold text-white mb-1">Global Layout Ready</h3>
            <p className="text-xs text-neutral-400 max-w-md">
              The System Audit Log view is connected to the global dashboard layout. Live event
              stream filtering, sequence gap validation, and Ed25519 signature verifications will be
              implemented in Phase 2.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
