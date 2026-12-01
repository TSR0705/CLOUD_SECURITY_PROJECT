'use client';

import React, { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { X, FileText, ArrowDownToLine, Calendar, Clock, CheckCircle, Hash } from 'lucide-react';
import { Button } from '../ui/button';
import { analyticsService } from '../../lib/api/analytics-service';
import { errorMessage } from '../../lib/api/client';
import type { ReportItem } from '../../lib/types/domain';
import { useDialogFocus } from '../../lib/hooks/use-dialog-focus';

export interface ReportViewModalProps {
  report: ReportItem | null;
  isOpen: boolean;
  onClose: () => void;
  onDownload: (report: ReportItem, format: 'csv' | 'json') => void;
}

export function ReportViewModal({ report, isOpen, onClose, onDownload }: ReportViewModalProps) {
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const detail = useQuery({
    queryKey: ['report', report?.id],
    queryFn: () => analyticsService.getReport(report!.id),
    enabled: isOpen && !!report,
  });

  useDialogFocus(isOpen && !!report);
  if (!isOpen || !report) return null;
  const d = detail.data;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-view-title"
    >
      <div
        className="fixed inset-0 bg-black/80 backdrop-blur-sm"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-3xl max-h-[90vh] overflow-y-auto rounded-2xl border border-[#242724] bg-[#141614] p-6 shadow-2xl z-10 text-white">
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#1f2618] border border-[#d2f84b]/30 text-[#d2f84b]">
              <FileText className="h-5 w-5" />
            </div>
            <div>
              <h2 id="report-view-title" className="text-base font-semibold text-white">
                {report.name}
              </h2>
              <p className="text-xs font-mono text-neutral-400">ID: {report.id}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-neutral-400 hover:text-white p-1 rounded-lg cursor-pointer"
            aria-label="Close dialog"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="mt-5 grid grid-cols-2 md:grid-cols-4 gap-3">
          <Info label="Category" value={report.type} />
          <Info
            label="Period"
            value={report.period}
            icon={<Calendar className="h-3.5 w-3.5 text-neutral-400" />}
          />
          <Info
            label="Generated"
            value={report.generatedOn}
            icon={<Clock className="h-3.5 w-3.5 text-neutral-400" />}
            mono
          />
          <div className="rounded-xl border border-[#242724] bg-[#0e100e] p-3">
            <span className="text-[11px] text-neutral-400 font-medium">Status</span>
            <div className="mt-1">
              <span className="inline-flex items-center gap-1 rounded-full bg-[#19331e] border border-[#24c875]/30 text-[#24c875] px-2.5 py-0.5 text-[11px] font-medium">
                <CheckCircle className="h-3 w-3" />
                {report.status}
              </span>
            </div>
          </div>
        </div>

        {detail.isLoading && (
          <p className="mt-5 text-xs text-neutral-400">Loading report snapshot…</p>
        )}
        {detail.isError && (
          <p className="mt-5 text-xs text-red-300">{errorMessage(detail.error)}</p>
        )}
        {d && (
          <div className="mt-5 space-y-4">
            <div className="rounded-xl border border-[#242724] bg-[#0e100e] p-3 flex items-start gap-2">
              <Hash className="h-3.5 w-3.5 mt-0.5 text-neutral-400 shrink-0" />
              <div className="min-w-0">
                <span className="text-[11px] text-neutral-400">
                  Snapshot SHA-256 (content stored at generation time)
                </span>
                <p className="text-[11px] font-mono text-neutral-200 break-all">
                  {d.contentSha256 ?? '—'}
                </p>
              </div>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {Object.entries(d.content.summary).map(([k, v]) => (
                <Info key={k} label={k} value={String(v)} mono />
              ))}
            </div>
            <div className="rounded-xl border border-[#242724] overflow-x-auto">
              <table className="w-full text-left text-[11px]">
                <thead>
                  <tr className="border-b border-[#242724] text-neutral-400">
                    {d.content.columns.map((c) => (
                      <th key={c} className="px-3 py-2 font-semibold whitespace-nowrap">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1e221e]">
                  {d.content.rows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={d.content.columns.length}
                        className="px-3 py-6 text-center text-neutral-500"
                      >
                        No rows in this period.
                      </td>
                    </tr>
                  ) : (
                    d.content.rows.map((r, i) => (
                      <tr key={i}>
                        {r.map((cell, j) => (
                          <td
                            key={j}
                            className="px-3 py-1.5 font-mono text-neutral-300 whitespace-nowrap max-w-[260px] truncate"
                            title={cell === null ? '' : String(cell)}
                          >
                            {cell === null ? '—' : String(cell)}
                          </td>
                        ))}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            {d.content.totalRows > d.content.rows.length && (
              <p className="text-[11px] text-neutral-500">
                Showing {d.content.rows.length} of {d.content.totalRows} rows — download for the
                full report.
              </p>
            )}
          </div>
        )}

        <div className="mt-6 flex items-center justify-end gap-3 pt-4 border-t border-[#242724]">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            className="rounded-xl"
          >
            Close
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onDownload(report, 'json')}
            className="rounded-xl"
          >
            JSON
          </Button>
          <Button
            type="button"
            variant="accent"
            size="sm"
            onClick={() => onDownload(report, 'csv')}
            className="rounded-xl font-semibold text-black inline-flex items-center gap-1.5"
          >
            <ArrowDownToLine className="h-3.5 w-3.5" />
            Download CSV
          </Button>
        </div>
      </div>
    </div>
  );
}

function Info({
  label,
  value,
  icon,
  mono,
}: {
  label: string;
  value: string;
  icon?: React.ReactNode;
  mono?: boolean;
}) {
  return (
    <div className="rounded-xl border border-[#242724] bg-[#0e100e] p-3 min-w-0">
      <span className="text-[11px] text-neutral-400 font-medium">{label}</span>
      <p
        className={`text-xs text-white mt-1 flex items-center gap-1.5 break-words ${mono ? 'font-mono' : 'font-semibold'}`}
      >
        {icon}
        {value}
      </p>
    </div>
  );
}
