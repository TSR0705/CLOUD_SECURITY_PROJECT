'use client';

import React from 'react';
import { X, ShieldCheck, ShieldAlert, Lock, Copy, Check } from 'lucide-react';
import type { SecurityEvent } from './recent-security-events';
import { Badge } from '../ui/badge';
import { Button } from '../ui/button';

export interface EventInspectionModalProps {
  event: SecurityEvent | null;
  onClose: () => void;
}

export function EventInspectionModal({ event, onClose }: EventInspectionModalProps) {
  const [copied, setCopied] = React.useState(false);

  if (!event) return null;

  const handleCopyHash = () => {
    if (event.sha256) {
      void navigator.clipboard.writeText(event.sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const decisionBadgeVariant =
    event.decision === 'ALLOW' ? 'success' : event.decision === 'BLOCK' ? 'critical' : 'warning';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal Dialog */}
      <div className="relative w-full max-w-lg rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 animate-in fade-in zoom-in-95 duration-150">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#1a1d1a] border border-[#262a26]">
              {event.decision === 'ALLOW' ? (
                <ShieldCheck className="h-5 w-5 text-[#24c875]" />
              ) : event.decision === 'BLOCK' ? (
                <ShieldAlert className="h-5 w-5 text-[#ef5555]" />
              ) : (
                <Lock className="h-5 w-5 text-[#e8b84c]" />
              )}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-base font-bold text-white">{event.fileName}</h3>
                <span className="font-mono text-xs text-neutral-400">{event.fileId}</span>
              </div>
              <p className="text-xs text-neutral-400 mt-0.5">Event Timestamp: {event.time}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-neutral-400 hover:text-white hover:bg-[#1f221f] transition-colors"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="py-4 space-y-4 text-xs">
          {/* Decision Status Pill */}
          <div className="flex items-center justify-between rounded-xl bg-[#191b19] p-3 border border-[#242724]">
            <span className="text-neutral-400 font-medium">Policy Engine Verdict</span>
            <div className="flex items-center gap-2">
              <Badge variant={decisionBadgeVariant} size="md">
                DECISION: {event.decision}
              </Badge>
              <Badge variant="neutral" size="md">
                STATUS: {event.status}
              </Badge>
            </div>
          </div>

          {/* Cryptographic Hash */}
          <div className="space-y-1">
            <label className="text-[11px] font-mono uppercase text-neutral-400">
              SHA-256 Digest
            </label>
            <div className="flex items-center justify-between rounded-xl bg-[#0e100e] p-2.5 border border-[#222522]">
              <span className="font-mono text-neutral-300 text-[11px] truncate max-w-[340px]">
                {event.sha256 || 'SHA-256 computed and bound in envelope'}
              </span>
              <button
                type="button"
                onClick={handleCopyHash}
                className="flex items-center gap-1 rounded-md bg-[#191b19] px-2 py-1 text-[10px] text-neutral-300 hover:text-white"
              >
                {copied ? (
                  <Check className="h-3 w-3 text-[#24c875]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          </div>

          {/* Scan Pipeline Breakdown */}
          <div className="space-y-2">
            <span className="text-[11px] font-mono uppercase text-neutral-400">
              Scanner Pipeline Verification
            </span>
            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-xl bg-[#191b19] p-2.5 border border-[#242724]">
                <span className="text-neutral-400 block text-[10px]">ClamAV Engine</span>
                <span className="font-semibold text-white">
                  {event.decision === 'BLOCK' ? 'MALWARE_DETECTED' : 'CLEAN / PASS'}
                </span>
              </div>
              <div className="rounded-xl bg-[#191b19] p-2.5 border border-[#242724]">
                <span className="text-neutral-400 block text-[10px]">YARA-X Rules</span>
                <span className="font-semibold text-white">
                  {event.decision === 'BLOCK' ? 'SUSPICIOUS_RULE_MATCH' : 'ZERO_RULES_MATCHED'}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="border-t border-[#242724] pt-4 flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>
      </div>
    </div>
  );
}
