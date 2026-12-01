'use client';

import React from 'react';
import { FileText, X, Upload } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface CurrentUploadCardProps {
  fileName?: string | undefined;
  formattedSize?: string | undefined;
  statusLabel?: string | undefined;
  statusText?: string | undefined;
  progressPercent?: number | undefined;
  onCancel?: (() => void) | undefined;
  isCancelling?: boolean | undefined;
  isIdle?: boolean | undefined;
  /** True while bytes are streaming or the pipeline is being followed; otherwise the button clears the card. */
  isActive?: boolean | undefined;
  className?: string | undefined;
}

export function CurrentUploadCard({
  fileName,
  formattedSize,
  statusLabel,
  statusText,
  progressPercent = 0,
  onCancel,
  isCancelling = false,
  isIdle = false,
  isActive = true,
  className,
}: CurrentUploadCardProps) {
  const displayStatus = statusText ?? statusLabel ?? 'Uploading...';
  const showIdle = isIdle || !fileName;
  const clampedProgress = Math.min(100, Math.max(0, Math.round(progressPercent)));

  if (showIdle) {
    return (
      <div
        className={cn(
          'rounded-2xl border border-[#242724] bg-[#141614] p-5 sm:p-6 flex flex-col justify-between',
          className,
        )}
      >
        <h2 className="text-base font-semibold text-white tracking-tight mb-4">Current Upload</h2>

        <div className="flex items-center gap-3.5 py-1">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#2a2d2a] bg-[#181a18] text-neutral-500">
            <Upload className="h-5 w-5 stroke-[1.5]" />
          </div>
          <div>
            <p className="text-sm font-medium text-neutral-400">No active upload</p>
            <p className="text-xs text-neutral-500 mt-0.5">
              Select or drop a file to start scanning
            </p>
          </div>
        </div>

        <div className="mt-4 w-full h-2 rounded-full bg-[#1f221f] overflow-hidden">
          <div className="h-full rounded-full bg-neutral-800 w-0" />
        </div>
      </div>
    );
  }

  return (
    <div
      className={cn(
        'rounded-2xl border border-[#242724] bg-[#141614] p-5 sm:p-6 flex flex-col justify-between',
        className,
      )}
    >
      <h2 className="text-base font-semibold text-white tracking-tight mb-4">Current Upload</h2>

      <div className="flex items-center justify-between gap-4">
        {/* Left: Icon and file metadata */}
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#2a2d2a] bg-[#181a18] text-neutral-200">
            <FileText className="h-5 w-5 stroke-[1.75]" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-medium text-white truncate max-w-[180px] sm:max-w-xs md:max-w-sm">
              {fileName}
            </p>
            <p className="text-xs text-neutral-400 flex items-center gap-1.5 mt-0.5 truncate">
              {formattedSize && <span>{formattedSize}</span>}
              {formattedSize && <span>•</span>}
              <span className="truncate">{displayStatus}</span>
            </p>
          </div>
        </div>

        {/* Right: Percentage and Cancel button */}
        <div className="flex items-center gap-3 sm:gap-4 shrink-0">
          <span className="font-mono text-base sm:text-lg font-bold text-[#d2f84b]">
            {clampedProgress}%
          </span>
          {onCancel && (
            <button
              type="button"
              onClick={onCancel}
              disabled={isCancelling}
              aria-label={isActive ? 'Cancel upload' : 'Clear'}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#2e322e] bg-[#191c19] hover:bg-[#222622] hover:border-neutral-600 px-3 py-1.5 text-xs font-medium text-neutral-300 hover:text-white transition-colors cursor-pointer disabled:opacity-50 select-none"
            >
              <X className="h-3.5 w-3.5 text-neutral-400" />
              <span>{isCancelling ? 'Cancelling...' : isActive ? 'Cancel' : 'Clear'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Progress Bar */}
      <div className="mt-4 w-full h-2 rounded-full bg-[#1f221f] overflow-hidden">
        <div
          className="h-full rounded-full bg-[#d2f84b] transition-all duration-300 ease-out"
          style={{ width: `${clampedProgress}%` }}
        />
      </div>
    </div>
  );
}
