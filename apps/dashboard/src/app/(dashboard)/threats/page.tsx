'use client';

import React from 'react';
import { ShieldAlert, AlertTriangle } from 'lucide-react';
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from '../../../components/ui/card';
import { Badge } from '../../../components/ui/badge';

export default function ThreatsPage() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
            <ShieldAlert className="h-6 w-6 text-[#d2f84b]" />
            Threat Detection
          </h1>
          <p className="text-xs text-neutral-400 mt-1">
            ClamAV antivirus signatures, YARA-X rule matches, and format violation inspector.
          </p>
        </div>
        <Badge variant="warning" size="md">
          SECURITY OPERATIONS
        </Badge>
      </div>

      <Card className="border-[#242724] bg-[#141614]">
        <CardHeader>
          <CardTitle className="text-base text-white">Threat Detection Center</CardTitle>
          <CardDescription className="text-xs text-neutral-400">
            Route: /threats • Group: Security Operations
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col items-center justify-center p-12 text-center border border-dashed border-[#2b2f2a] rounded-2xl bg-[#0f110f]">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#2a1c16] border border-[#e8b84c]/40 text-[#e8b84c] mb-4">
              <AlertTriangle className="h-6 w-6" />
            </div>
            <h3 className="text-sm font-semibold text-white mb-1">Global Layout Ready</h3>
            <p className="text-xs text-neutral-400 max-w-md">
              The Threat Detection view is wired to the global dashboard layout. Live scan
              telemetry, rule signature ages, and polyglot findings will be implemented in Phase 2.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
