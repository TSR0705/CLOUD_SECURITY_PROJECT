'use client';

import React, { useState, useRef, useCallback } from 'react';
import { UploadCloud, FolderOpen, AlertCircle, X } from 'lucide-react';
import { cn } from '../../lib/utils';
import { formatBytes } from '../../lib/api/files-service';
import { MAX_FILE_SIZE_BYTES } from '../../lib/data/fixtures';

export const DEFAULT_ACCEPTED_EXTENSIONS: readonly string[] = [
  'pdf',
  'doc',
  'docx',
  'ppt',
  'pptx',
  'xls',
  'xlsx',
  'zip',
  'png',
  'jpg',
  'jpeg',
  'img',
  'com',
  'exe',
] as const;

export interface UploadDropzoneProps {
  onFilesSelected: (files: File[]) => void;
  isUploading?: boolean | undefined;
  error?: string | null | undefined;
  onClearError?: (() => void) | undefined;
  maxSizeBytes?: number | undefined;
  acceptedTypes?: readonly string[] | undefined;
  className?: string | undefined;
}

export function UploadDropzone({
  onFilesSelected,
  isUploading = false,
  error: externalError,
  onClearError,
  maxSizeBytes = MAX_FILE_SIZE_BYTES,
  acceptedTypes = DEFAULT_ACCEPTED_EXTENSIONS,
  className,
}: UploadDropzoneProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [internalError, setInternalError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const displayError = externalError ?? internalError;

  const handleDismissError = useCallback(() => {
    setInternalError(null);
    onClearError?.();
  }, [onClearError]);

  const validateFile = useCallback(
    (file: File): { valid: boolean; errorMessage?: string } => {
      if (file.size === 0) {
        return {
          valid: false,
          errorMessage: 'Empty file cannot be processed. File size must be greater than 0 bytes.',
        };
      }

      if (file.size > maxSizeBytes) {
        return {
          valid: false,
          errorMessage: `File exceeds maximum allowed size of 500 MB (provided: ${formatBytes(file.size)}).`,
        };
      }

      const nameParts = file.name.split('.');
      if (nameParts.length < 2) {
        return {
          valid: false,
          errorMessage: 'File has no extension. Please select a valid file.',
        };
      }

      // Suspicious double extension detection (e.g. invoice.pdf.exe)
      if (nameParts.length > 2) {
        const secondLast = nameParts[nameParts.length - 2]?.toLowerCase() ?? '';
        const last = nameParts[nameParts.length - 1]?.toLowerCase() ?? '';
        const dangerousExtensions = ['exe', 'com', 'bat', 'cmd', 'vbs', 'ps1', 'scr'];
        const innocentExtensions = ['pdf', 'doc', 'docx', 'xlsx', 'xls', 'png', 'jpg', 'txt'];
        if (innocentExtensions.includes(secondLast) && dangerousExtensions.includes(last)) {
          return {
            valid: false,
            errorMessage: `Suspicious double extension detected: .${secondLast}.${last}. Upload blocked for security.`,
          };
        }
      }

      const ext = nameParts[nameParts.length - 1]?.toLowerCase() ?? '';
      const allowed = acceptedTypes.map((t) => t.toLowerCase().replace(/^\./, ''));
      if (!allowed.includes(ext)) {
        return {
          valid: false,
          errorMessage: `Unsupported file format: .${ext}. Allowed formats: PDF, DOCX, PPTX, XLSX, ZIP, IMG, etc.`,
        };
      }

      return { valid: true };
    },
    [maxSizeBytes, acceptedTypes],
  );

  const processFiles = useCallback(
    (rawFiles: FileList | File[]) => {
      const fileList = Array.from(rawFiles);
      if (fileList.length === 0) return;

      const validFiles: File[] = [];
      let firstError: string | null = null;

      for (const file of fileList) {
        const validation = validateFile(file);
        if (!validation.valid) {
          firstError = validation.errorMessage || 'File validation failed';
          break;
        } else {
          validFiles.push(file);
        }
      }

      if (firstError) {
        setInternalError(firstError);
        return;
      }

      setInternalError(null);
      onClearError?.();
      if (validFiles.length > 0) {
        onFilesSelected(validFiles);
      }
    },
    [validateFile, onFilesSelected, onClearError],
  );

  const handleDragEnter = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    // Only reset if leaving the dropzone element itself
    if (e.currentTarget.contains(e.relatedTarget as Node)) {
      return;
    }
    setIsDragging(false);
  }, []);

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setIsDragging(false);

      if (isUploading) return;

      const dt = e.dataTransfer;
      if (dt && dt.files && dt.files.length > 0) {
        processFiles(dt.files);
      }
    },
    [isUploading, processFiles],
  );

  const handleBrowseClick = useCallback(() => {
    if (isUploading) return;
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
      fileInputRef.current.click();
    }
  }, [isUploading]);

  const handleFileInputChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      if (e.target.files && e.target.files.length > 0) {
        processFiles(e.target.files);
      }
    },
    [processFiles],
  );

  return (
    <div
      role="region"
      aria-label="File upload dropzone"
      onDragEnter={handleDragEnter}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={cn(
        'relative rounded-2xl border-2 border-dashed transition-all duration-200 p-8 sm:p-10 flex flex-col items-center justify-center text-center bg-[#141614] min-h-[310px] h-full',
        isDragging
          ? 'border-[#d2f84b] bg-[#d2f84b]/10 shadow-[0_0_24px_rgba(210,248,75,0.15)] ring-2 ring-[#d2f84b]/20'
          : 'border-[#d2f84b] hover:border-[#e2fa6c]',
        displayError && 'border-[#ef5555]/80 bg-[#281313]/20',
        className,
      )}
    >
      <input
        ref={fileInputRef}
        type="file"
        multiple
        tabIndex={-1}
        className="hidden"
        accept={acceptedTypes.map((ext) => (ext.startsWith('.') ? ext : `.${ext}`)).join(',')}
        onChange={handleFileInputChange}
      />

      <UploadCloud className="h-14 w-14 text-[#d2f84b] stroke-[1.75] mb-3 select-none" />

      <h2 className="text-lg font-bold text-white tracking-tight">Drag &amp; drop files here</h2>

      <div className="flex items-center gap-3 w-48 max-w-full my-4">
        <div className="h-px flex-1 bg-[#242724]" />
        <span className="text-xs text-neutral-400 font-medium">or</span>
        <div className="h-px flex-1 bg-[#242724]" />
      </div>

      <button
        type="button"
        onClick={handleBrowseClick}
        disabled={isUploading}
        className="inline-flex items-center gap-2 rounded-lg bg-[#d2f84b] hover:bg-[#e2fa6c] active:bg-[#c4eb3e] px-5 py-2.5 text-xs sm:text-sm font-semibold text-[#0a0b0a] shadow-sm transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed select-none"
      >
        <FolderOpen className="h-4 w-4 text-[#0a0b0a] stroke-[2.2]" />
        <span>Browse Files</span>
      </button>

      <div className="mt-5 space-y-1 text-xs text-neutral-400">
        <p>Supported: PDF, DOCX, PPTX, XLSX, ZIP, IMG, etc.</p>
        <p className="text-neutral-400">Max size: 500 MB (per file)</p>
      </div>

      {displayError && (
        <div
          role="alert"
          aria-live="assertive"
          className="mt-4 flex items-center justify-between gap-3 rounded-xl border border-[#ef5555]/40 bg-[#281313] px-3.5 py-2.5 text-xs text-[#ef5555] max-w-md w-full animate-in fade-in"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="h-4 w-4 shrink-0 text-[#ef5555]" />
            <span className="text-left break-words">{displayError}</span>
          </div>
          <button
            type="button"
            onClick={handleDismissError}
            aria-label="Dismiss error"
            className="shrink-0 p-1 rounded-md hover:bg-[#ef5555]/10 text-[#ef5555] transition-colors cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
    </div>
  );
}
