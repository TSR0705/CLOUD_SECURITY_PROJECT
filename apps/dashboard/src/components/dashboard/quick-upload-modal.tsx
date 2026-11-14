'use client';

import React, { useState } from 'react';
import { X, UploadCloud, Shield, CheckCircle2 } from 'lucide-react';
import { Button } from '../ui/button';

export interface QuickUploadModalProps {
  open: boolean;
  onClose: () => void;
}

export function QuickUploadModal({ open, onClose }: QuickUploadModalProps) {
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadSuccess, setUploadSuccess] = useState(false);
  const [fileName, setFileName] = useState('');

  if (!open) return null;

  const handleSimulatedUpload = (name: string) => {
    setFileName(name);
    setUploading(true);
    setTimeout(() => {
      setUploading(false);
      setUploadSuccess(true);
      setTimeout(() => {
        setUploadSuccess(false);
        onClose();
      }, 1500);
    }, 1200);
  };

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
        <div className="flex items-center justify-between border-b border-[#242724] pb-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#1b2216] border border-[#d2f84b]/40 text-[#d2f84b]">
              <UploadCloud className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">Upload Ingestion Gateway</h3>
              <p className="text-xs text-neutral-400">Stream file to Zone 1 Quarantine</p>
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

        {/* Dropzone Area */}
        <div className="py-6">
          {uploadSuccess ? (
            <div className="flex flex-col items-center justify-center py-8 text-center">
              <CheckCircle2 className="h-12 w-12 text-[#24c875] mb-3 animate-in zoom-in-75 duration-200" />
              <h4 className="text-sm font-bold text-white">Upload Stream Complete</h4>
              <p className="text-xs text-neutral-400 mt-1">
                Artifact &quot;{fileName}&quot; ingested and enqueued for scanning.
              </p>
            </div>
          ) : (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragActive(false);
                const file = e.dataTransfer.files[0];
                if (file) {
                  handleSimulatedUpload(file.name);
                }
              }}
              className={`flex flex-col items-center justify-center rounded-2xl border-2 border-dashed p-8 text-center transition-all ${
                dragActive
                  ? 'border-[#d2f84b] bg-[#d2f84b]/5'
                  : 'border-[#292c29] bg-[#0e100e] hover:border-[#383c38]'
              }`}
            >
              <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#1a1d1a] border border-[#262a26] text-neutral-300 mb-3">
                <UploadCloud className="h-6 w-6" />
              </div>
              <h4 className="text-sm font-semibold text-white">Drag & Drop your file here</h4>
              <p className="text-xs text-neutral-400 mt-1">
                PDF, Office documents, text, images (Max 50MB)
              </p>

              <label className="mt-4 inline-flex items-center justify-center rounded-xl bg-[#d2f84b] px-4 py-2 text-xs font-bold text-black hover:bg-[#caef6e] transition-colors cursor-pointer">
                <span>Browse Files</span>
                <input
                  type="file"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      handleSimulatedUpload(file.name);
                    }
                  }}
                />
              </label>

              {uploading && (
                <div className="mt-4 flex items-center gap-2 text-xs text-[#d2f84b] font-mono">
                  <span className="animate-spin">⟳</span>
                  <span>Streaming chunks to Quarantine Storage...</span>
                </div>
              )}
            </div>
          )}

          {/* Security Notice */}
          <div className="mt-4 flex items-start gap-2 rounded-xl bg-[#171a17] p-3 border border-[#242724] text-[11px] text-neutral-400">
            <Shield className="h-4 w-4 text-[#d2f84b] shrink-0 mt-0.5" />
            <span>
              All uploads are quarantined with zero clean writes until ClamAV signatures, YARA-X
              rules, and format checks pass deterministically.
            </span>
          </div>
        </div>

        {/* Footer */}
        <div className="border-t border-[#242724] pt-4 flex justify-end">
          <Button variant="outline" size="sm" onClick={onClose} disabled={uploading}>
            Cancel
          </Button>
        </div>
      </div>
    </div>
  );
}
