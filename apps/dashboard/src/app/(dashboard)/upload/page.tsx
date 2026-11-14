'use client';

import React, { useState, useRef, useEffect, useCallback, useMemo } from 'react';
import { TwoToneHeader } from '../../../components/ui/two-tone-header';
import { UploadDropzone } from '../../../components/upload/upload-dropzone';
import { UploadPipeline } from '../../../components/upload/upload-pipeline';
import { CurrentUploadCard } from '../../../components/upload/current-upload-card';
import { RecentUploadsTable } from '../../../components/upload/recent-uploads-table';
import { FileDetailsModal } from '../../../components/files/file-details-modal';
import {
  CANONICAL_CURRENT_UPLOAD,
  CANONICAL_RECENT_UPLOADS,
  CANONICAL_SUMMARY_METRICS,
} from '../../../lib/data/fixtures';
import { filesService, formatBytes } from '../../../lib/api/files-service';
import type {
  FileItem,
  PipelineStage,
  CurrentUploadProgress,
  UploadProgress,
} from '../../../lib/types/files';

export default function UploadPage() {
  // Current Upload state: initialized with canonical demonstration state from Ref Image 1
  const [currentUpload, setCurrentUpload] = useState<CurrentUploadProgress | null>(
    CANONICAL_CURRENT_UPLOAD,
  );
  const [activeStage, setActiveStage] = useState<PipelineStage | null>('scan');
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [isCancelling, setIsCancelling] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  // Table state: initialized with canonical demonstration state from Ref Image 1
  const [recentFiles, setRecentFiles] = useState<FileItem[]>(CANONICAL_RECENT_UPLOADS);
  const [totalCount, setTotalCount] = useState<number>(CANONICAL_SUMMARY_METRICS.totalFiles);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [timeframe, setTimeframe] = useState<string>('Week');
  const [pageFiles, setPageFiles] = useState<FileItem[]>([]);
  const [filteredTotal, setFilteredTotal] = useState<number | null>(null);
  const [isLoadingPage, setIsLoadingPage] = useState<boolean>(false);

  // Modal inspection state
  const [selectedFile, setSelectedFile] = useState<FileItem | null>(null);
  const [isModalOpen, setIsModalOpen] = useState<boolean>(false);

  // AbortController ref for in-flight upload cancellation
  const abortControllerRef = useRef<AbortController | null>(null);

  const isFiltered = Boolean(searchTerm.trim()) || timeframe !== 'Week' || currentPage > 1;

  // Fetch page files when navigating to page > 1 or when search/timeframe changes
  useEffect(() => {
    let isSubscribed = true;

    async function loadPage() {
      if (!isFiltered && currentPage === 1) {
        setIsLoadingPage(false);
        setFilteredTotal(null);
        return;
      }

      setIsLoadingPage(true);
      try {
        const filters: { page: number; pageSize: number; search: string; dateRange?: string } = {
          page: currentPage,
          pageSize: 5,
          search: searchTerm,
        };
        if (timeframe !== 'Week') {
          filters.dateRange = timeframe;
        }

        const response = await filesService.getFiles(filters);
        if (isSubscribed) {
          setPageFiles(response.files);
          setFilteredTotal(response.total);
        }
      } catch (err) {
        console.error('Failed to load page data:', err);
      } finally {
        if (isSubscribed) {
          setIsLoadingPage(false);
        }
      }
    }

    void loadPage();

    return () => {
      isSubscribed = false;
    };
  }, [currentPage, searchTerm, timeframe, isFiltered]);

  // Clean up abort controller on unmount
  useEffect(() => {
    return () => {
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
    };
  }, []);

  // Determine files to display in table
  const displayedRecentFiles = useMemo(() => {
    if (isFiltered) {
      return pageFiles;
    }
    return recentFiles.slice(0, 5);
  }, [isFiltered, pageFiles, recentFiles]);

  const effectiveTotalCount = filteredTotal ?? totalCount;

  // Handle file selection from dropzone or browse picker
  const handleFilesSelected = useCallback(async (files: File[]) => {
    const file = files[0];
    if (!file) return;

    // Abort existing in-flight upload if any
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }

    const controller = new AbortController();
    abortControllerRef.current = controller;

    setUploadError(null);
    setIsUploading(true);
    setIsCancelling(false);

    // Initialize upload stream
    setCurrentUpload({
      fileName: file.name,
      fileSizeBytes: file.size,
      formattedSize: formatBytes(file.size),
      progressPercent: 0,
      activeStage: 'upload',
      statusText: `${formatBytes(file.size)} • Connecting to Secure Ingestion Gateway...`,
      isCancelled: false,
    });
    setActiveStage('upload');

    try {
      const resultFile = await filesService.simulateUpload(
        file,
        (progress: UploadProgress) => {
          setCurrentUpload((prev) => {
            if (!prev) return null;
            return {
              ...prev,
              progressPercent: progress.percentage,
              activeStage: progress.stage,
              statusText: `${formatBytes(file.size)} • ${progress.statusText}`,
            };
          });
          setActiveStage(progress.stage);
        },
        controller.signal,
      );

      // Prepend to recent files on successful upload
      setRecentFiles((prev) => [resultFile, ...prev.filter((f) => f.id !== resultFile.id)]);
      setTotalCount((prev) => prev + 1);
      setIsUploading(false);
      abortControllerRef.current = null;
    } catch (err: unknown) {
      if ((err as Error)?.name === 'AbortError') {
        // Handled cleanly via user cancellation
        setCurrentUpload(null);
        setActiveStage(null);
        setIsUploading(false);
        setIsCancelling(false);
        abortControllerRef.current = null;
      } else {
        setUploadError((err as Error)?.message || 'Upload failed unexpectedly');
        setIsUploading(false);
        abortControllerRef.current = null;
      }
    }
  }, []);

  // Handle cancellation action
  const handleCancelUpload = useCallback(() => {
    if (abortControllerRef.current) {
      setIsCancelling(true);
      abortControllerRef.current.abort();
    } else {
      // Clear demonstration snapshot cleanly
      setCurrentUpload(null);
      setActiveStage(null);
    }
  }, []);

  // Handle View File details
  const handleViewFile = useCallback((file: FileItem) => {
    setSelectedFile(file);
    setIsModalOpen(true);
  }, []);

  // Handle search term change
  const handleSearch = useCallback((term: string) => {
    setSearchTerm(term);
    setCurrentPage(1);
  }, []);

  // Handle timeframe change
  const handleTimeframeChange = useCallback((tf: string) => {
    setTimeframe(tf);
    setCurrentPage(1);
  }, []);

  // Handle pagination page change
  const handlePageChange = useCallback((page: number) => {
    setCurrentPage(page);
  }, []);

  return (
    <div className="space-y-6">
      {/* Two-Tone Header */}
      <TwoToneHeader
        primaryTitle="Upload"
        accentTitle="Center"
        subtitle="Upload, scan and secure your files."
      />

      {/* 2-Column Upper Grid: Dropzone and Pipeline + Current Upload */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        {/* Left Column: Drag & Drop Dropzone */}
        <UploadDropzone
          onFilesSelected={handleFilesSelected}
          isUploading={isUploading}
          error={uploadError}
          onClearError={() => setUploadError(null)}
        />

        {/* Right Column: Upload Pipeline Stepper & Current Upload Card */}
        <div className="flex flex-col gap-5 justify-between">
          <UploadPipeline
            currentStage={activeStage}
            progressPercent={currentUpload?.progressPercent}
          />

          <CurrentUploadCard
            fileName={currentUpload?.fileName}
            formattedSize={currentUpload?.formattedSize}
            statusLabel={currentUpload?.statusText}
            statusText={currentUpload?.statusText}
            progressPercent={currentUpload?.progressPercent ?? 0}
            onCancel={handleCancelUpload}
            isCancelling={isCancelling}
            isIdle={!currentUpload}
          />
        </div>
      </div>

      {/* Bottom Full-Width Recent Uploads Table Card */}
      <RecentUploadsTable
        files={displayedRecentFiles}
        totalCount={effectiveTotalCount}
        currentPage={currentPage}
        pageSize={5}
        onPageChange={handlePageChange}
        onSearch={handleSearch}
        searchTerm={searchTerm}
        onTimeframeChange={handleTimeframeChange}
        timeframe={timeframe}
        onViewFile={handleViewFile}
        isLoading={isLoadingPage}
      />

      {/* File Details Forensic Modal */}
      <FileDetailsModal
        file={selectedFile}
        isOpen={isModalOpen}
        onClose={() => setIsModalOpen(false)}
      />
    </div>
  );
}
