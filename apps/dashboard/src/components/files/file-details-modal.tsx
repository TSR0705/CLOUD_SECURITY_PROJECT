'use client';

import React, { useState, useEffect } from 'react';
import { X, Copy, Check, Calendar, Fingerprint } from 'lucide-react';
import type { FileItem } from '../../lib/types/files';
import { DecisionBadge, StatusBadge, ScanResultBadge } from '../ui/status-badge';
import { FileTypeBadge } from '../ui/file-type-badge';
import { Button } from '../ui/button';

export interface FileDetailsModalProps {
  file: FileItem | null;
  isOpen: boolean;
  onClose: () => void;
}

export function FileDetailsModal({ file, isOpen, onClose }: FileDetailsModalProps) {
  const [copied, setCopied] = useState(false);

  // Close on Escape key press
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen || !file) return null;

  const handleCopySha256 = () => {
    if (file.sha256) {
      void navigator.clipboard.writeText(file.sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="file-modal-title"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal Dialog Card */}
      <div className="relative w-full max-w-xl rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 animate-in fade-in zoom-in-95 duration-150 text-white">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-3">
            <FileTypeBadge fileName={file.name} type={file.fileType} size="lg" />
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h3 id="file-modal-title" className="text-base font-bold text-white">
                  {file.name}
                </h3>
                <span className="font-mono text-xs text-neutral-400 bg-[#1c1f1c] px-2 py-0.5 rounded-md border border-[#262a26]">
                  {file.fileId}
                </span>
              </div>
              <p className="text-xs text-neutral-400 mt-1 flex items-center gap-1.5">
                <Calendar className="h-3.5 w-3.5 text-neutral-500" />
                Uploaded: {file.formattedTime}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-neutral-400 hover:text-white hover:bg-[#1f221f] transition-colors"
            aria-label="Close modal"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="py-4 space-y-4 text-xs">
          {/* Policy Decision & Status Row */}
          <div className="flex items-center justify-between rounded-xl bg-[#191b19] p-3 border border-[#242724]">
            <span className="text-neutral-400 font-medium">Policy Verdict & Lifecycle</span>
            <div className="flex items-center gap-2">
              <DecisionBadge decision={file.decision} />
              <StatusBadge status={file.status} />
            </div>
          </div>

          {/* Metadata Grid */}
          <div className="grid grid-cols-3 gap-2">
            <div className="rounded-xl bg-[#0e100e] p-3 border border-[#222522]">
              <span className="text-neutral-500 block text-[10px] uppercase font-mono mb-1">
                File Size
              </span>
              <span className="font-semibold text-neutral-200">{file.formattedSize}</span>
            </div>
            <div className="rounded-xl bg-[#0e100e] p-3 border border-[#222522]">
              <span className="text-neutral-500 block text-[10px] uppercase font-mono mb-1">
                Format Category
              </span>
              <span className="font-semibold text-neutral-200 uppercase">{file.fileType}</span>
            </div>
            <div className="rounded-xl bg-[#0e100e] p-3 border border-[#222522]">
              <span className="text-neutral-500 block text-[10px] uppercase font-mono mb-1">
                MIME Type
              </span>
              <span className="font-mono text-neutral-300 text-[11px] truncate block">
                {file.mimeType}
              </span>
            </div>
          </div>

          {/* Cryptographic SHA-256 Digest */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-[11px] font-mono uppercase text-neutral-400 flex items-center gap-1.5">
                <Fingerprint className="h-3.5 w-3.5 text-[#d2f84b]" />
                SHA-256 Digest
              </label>
              <span className="text-[10px] text-neutral-500">64 characters</span>
            </div>
            <div className="flex items-center justify-between rounded-xl bg-[#0e100e] p-2.5 border border-[#222522]">
              <span className="font-mono text-neutral-300 text-[11px] break-all select-all pr-2">
                {file.sha256}
              </span>
              <button
                type="button"
                onClick={handleCopySha256}
                className="flex items-center gap-1.5 rounded-lg bg-[#191b19] px-2.5 py-1 text-[11px] text-neutral-300 hover:text-white border border-[#282c28] transition-colors shrink-0"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-[#24c875]" />
                    <span className="text-[#24c875]">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Scanner Pipeline Breakdown */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-mono uppercase text-neutral-400">
                Security Scanner Findings
              </span>
              <ScanResultBadge outcome={file.scanResult.outcome} label={file.scanResult.label} />
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-xl bg-[#191b19] p-2.5 border border-[#242724]">
                <span className="text-neutral-400 block text-[10px]">ClamAV Engine</span>
                <span className="font-semibold text-white">
                  {file.decision === 'BLOCK' ? 'MALWARE_DETECTED' : 'CLEAN / PASS'}
                </span>
              </div>
              <div className="rounded-xl bg-[#191b19] p-2.5 border border-[#242724]">
                <span className="text-neutral-400 block text-[10px]">YARA-X Rules</span>
                <span className="font-semibold text-white">
                  {file.decision === 'BLOCK' ? 'SUSPICIOUS_RULE_MATCH' : 'ZERO_RULES_MATCHED'}
                </span>
              </div>
            </div>

            {file.scanResult.engineDetails && (
              <div className="rounded-xl bg-[#0e100e] p-2.5 border border-[#222522] text-neutral-300 text-[11px]">
                <span className="text-neutral-500 block text-[10px] mb-0.5 font-mono uppercase">
                  Engine Output
                </span>
                {file.scanResult.engineDetails}
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="border-t border-[#242724] pt-4 flex items-center justify-between gap-3">
          <span className="text-[11px] text-neutral-500">
            {file.status === 'Promoted' ? 'Verified in storage' : 'Held in quarantine'}
          </span>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
