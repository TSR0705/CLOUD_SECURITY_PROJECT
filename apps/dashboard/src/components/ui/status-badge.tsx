'use client';

import React from 'react';
import { CheckCircle2, AlertTriangle, Shield } from 'lucide-react';
import { cn } from '../../lib/utils';
import type { DecisionType, FileLifecycleStatus, ScanResultOutcome } from '../../lib/types/files';

/* -------------------------------------------------------------------------- */
/* Decision Badge (ALLOW, BLOCK, QUARANTINE)                                   */
/* -------------------------------------------------------------------------- */

export interface DecisionBadgeProps {
  decision: DecisionType | string;
  className?: string;
}

const decisionStyles: Record<string, string> = {
  ALLOW: 'bg-[#13281c] border-[#24c875]/40 text-[#24c875]',
  BLOCK: 'bg-[#281313] border-[#ef5555]/40 text-[#ef5555]',
  QUARANTINE: 'bg-[#282113] border-[#e8b84c]/40 text-[#e8b84c]',
};

export function DecisionBadge({ decision, className }: DecisionBadgeProps) {
  const normalized = (decision || '').toUpperCase();
  const style = decisionStyles[normalized] ?? 'bg-[#1c1f1c] border-[#303430] text-neutral-400';

  return (
    <span
      className={cn(
        'inline-flex items-center justify-center rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold tracking-wide uppercase select-none',
        style,
        className,
      )}
    >
      {normalized}
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Status Badge (Promoted, Blocked, Quarantined)                              */
/* -------------------------------------------------------------------------- */

export interface StatusBadgeProps {
  status: FileLifecycleStatus | string;
  className?: string;
}

const statusStyles: Record<string, string> = {
  Promoted: 'bg-[#112419] border-[#24c875]/50 text-[#24c875]',
  Blocked: 'bg-[#241313] border-[#ef5555]/50 text-[#ef5555]',
  Quarantined: 'bg-[#241e12] border-[#e8b84c]/50 text-[#e8b84c]',
  // Case-insensitive fallbacks
  promoted: 'bg-[#112419] border-[#24c875]/50 text-[#24c875]',
  blocked: 'bg-[#241313] border-[#ef5555]/50 text-[#ef5555]',
  quarantined: 'bg-[#241e12] border-[#e8b84c]/50 text-[#e8b84c]',
};

export function StatusBadge({ status, className }: StatusBadgeProps) {
  const style = statusStyles[status] ?? 'bg-[#1a1d1a] border-[#2e322e] text-neutral-400';

  return (
    <span
      className={cn(
        'inline-flex items-center justify-center rounded-full border px-2.5 py-0.5 text-[11px] font-medium select-none capitalize',
        style,
        className,
      )}
    >
      {status}
    </span>
  );
}

/* -------------------------------------------------------------------------- */
/* Scan Result Badge / Row Item (Clean, Malware, Suspicious)                   */
/* -------------------------------------------------------------------------- */

export interface ScanResultBadgeProps {
  outcome: ScanResultOutcome | string;
  label?: string;
  className?: string;
}

export function ScanResultBadge({ outcome, label, className }: ScanResultBadgeProps) {
  const displayLabel = label || outcome;
  const outcomeLower = (outcome || '').toLowerCase();
  const isClean = outcomeLower === 'clean';
  const isMalware = outcomeLower.includes('malware');
  const isSuspicious = outcomeLower.includes('suspicious');

  if (isClean) {
    return (
      <span className={cn('inline-flex items-center gap-1.5 text-xs text-neutral-200', className)}>
        <CheckCircle2 className="h-4 w-4 text-[#24c875] shrink-0" />
        <span>{displayLabel}</span>
      </span>
    );
  }

  if (isMalware) {
    return (
      <span className={cn('inline-flex items-center gap-1.5 text-xs text-neutral-200', className)}>
        <AlertTriangle className="h-4 w-4 text-[#ef5555] shrink-0" />
        <span>{displayLabel}</span>
      </span>
    );
  }

  if (isSuspicious) {
    return (
      <span className={cn('inline-flex items-center gap-1.5 text-xs text-neutral-200', className)}>
        <AlertTriangle className="h-4 w-4 text-[#e8b84c] shrink-0" />
        <span>{displayLabel}</span>
      </span>
    );
  }

  return (
    <span className={cn('inline-flex items-center gap-1.5 text-xs text-neutral-400', className)}>
      <Shield className="h-4 w-4 text-neutral-400 shrink-0" />
      <span>{displayLabel}</span>
    </span>
  );
}
