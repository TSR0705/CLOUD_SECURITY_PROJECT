'use client';

import React, { useState, useEffect } from 'react';
import { X, ArrowDownToLine, Loader2 } from 'lucide-react';
import { Button } from '../ui/button';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface GenerateReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  onGenerate: (type: string, period: string, format: string) => Promise<void>;
}

export function GenerateReportModal({ isOpen, onClose, onGenerate }: GenerateReportModalProps) {
  const [type, setType] = useState('Activity');
  const [period, setPeriod] = useState('Last 7 Days');
  const [format, setFormat] = useState('CSV');
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  useDialogFocus(isOpen);
  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSubmitting(true);
    setError(null);
    try {
      await onGenerate(type, period, format);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="generate-report-title"
    >
      {/* Backdrop */}
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Modal Card */}
      <div className="relative w-full max-w-lg rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white animate-in fade-in zoom-in-95 duration-150">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#242b1a] border border-[#d2f84b]/30 text-[#d2f84b]">
              <ArrowDownToLine className="h-4 w-4" />
            </div>
            <div>
              <h2 id="generate-report-title" className="text-base font-semibold text-white">
                Generate Report
              </h2>
              <p className="text-xs text-neutral-400">
                Configure parameters to generate a compliance or analytics report.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white transition-colors p-1 rounded-lg"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          <div>
            <label
              htmlFor="report-type"
              className="block text-xs font-medium text-neutral-300 mb-1.5"
            >
              Report Type
            </label>
            <select
              id="report-type"
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3.5 py-2 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors"
            >
              <option value="Activity">Activity Summary</option>
              <option value="Security">Threat & Security Analysis</option>
              <option value="Quarantine">Quarantine & Incident Log</option>
              <option value="Storage">Trusted Storage Verification</option>
              <option value="Audit">System Audit Trail</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="report-period"
              className="block text-xs font-medium text-neutral-300 mb-1.5"
            >
              Timeframe Period
            </label>
            <select
              id="report-period"
              value={period}
              onChange={(e) => setPeriod(e.target.value)}
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3.5 py-2 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors"
            >
              <option value="Last 24 Hours">Last 24 Hours</option>
              <option value="Last 7 Days">Last 7 Days</option>
              <option value="Last 30 Days">Last 30 Days</option>
              <option value="Last 90 Days">Last 90 Days</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="report-format"
              className="block text-xs font-medium text-neutral-300 mb-1.5"
            >
              Export Format
            </label>
            <select
              id="report-format"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
              className="w-full bg-[#0e100e] border border-[#242724] rounded-xl px-3.5 py-2 text-xs text-white focus:outline-none focus:border-[#d2f84b] transition-colors"
            >
              <option value="CSV">Comma Separated Values (.csv)</option>
              <option value="JSON">JSON with snapshot hash (.json)</option>
            </select>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-xl border border-red-900/60 bg-[#1a1111] px-3 py-2 text-xs text-red-300"
            >
              {error}
            </div>
          )}
          <p className="text-[11px] text-neutral-500">
            The report is a snapshot computed from the live database and stored with a SHA-256 of
            its content. It downloads in the selected format once generated.
          </p>

          {/* Footer Actions */}
          <div className="flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onClose}
              disabled={isSubmitting}
              className="rounded-xl"
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="accent"
              size="sm"
              disabled={isSubmitting}
              className="rounded-xl font-semibold text-black"
            >
              {isSubmitting ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
                  Generating...
                </>
              ) : (
                'Generate Report'
              )}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
