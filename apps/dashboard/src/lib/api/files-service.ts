/**
 * @sug/dashboard - Files service (Upload Center, File Explorer, Overview tables).
 *
 * Uploads use the gateway's real two-step protocol:
 *   1. POST /api/v1/dashboard/uploads → single-use upload session + EdDSA upload token
 *   2. PUT  /api/v1/upload/:sessionId  → bytes streamed into the versioned quarantine bucket
 * After that the file is followed through the real pipeline (scan → decision → promotion) by
 * polling GET /api/v1/dashboard/files/:id. Nothing is decided in the browser.
 */

import { ApiError, apiClient } from './client';
import { qs } from './qs';
import { guessMime, sha256OfFile } from '../files/file-utils';
import type {
  FileFilters,
  FileItem,
  FilesService,
  PaginatedFilesResponse,
  SummaryMetrics,
  UploadOutcome,
  UploadProgress,
} from '../types/files';

export { formatBytes, getFileTypeCategory, formatShortSha256 } from '../files/file-utils';
export type { UploadProgress, FileFilters, PaginatedFilesResponse, FilesService };

interface SessionResponse {
  sessionId: string;
  uploadToken: string;
  expiresAt: string;
  applicationId: string;
}

interface PutResponse {
  fileId: string;
  fileVersionId: string;
  scanJobId: string;
  status: string;
  sha256: string;
  size: number;
}

/** Streams the bytes with XHR so the progress bar reflects real network progress. */
function putWithProgress(
  url: string,
  token: string,
  file: File,
  mime: string,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
): Promise<PutResponse> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', url);
    xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    xhr.setRequestHeader('Content-Type', mime);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let body: unknown = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        /* non-JSON */
      }
      if (xhr.status >= 200 && xhr.status < 300) resolve(body as PutResponse);
      else {
        const p = (body ?? {}) as { title?: string; detail?: string; type?: string };
        reject(
          new ApiError(xhr.status, {
            type: p.type ?? 'urn:sug:error:upload',
            title: p.title ?? 'Upload failed',
            status: xhr.status,
            detail: p.detail ?? `Upload failed with HTTP ${xhr.status}`,
          }),
        );
      }
    };
    xhr.onerror = () =>
      reject(
        new ApiError(0, {
          type: 'urn:sug:error:network',
          title: 'Network Error',
          status: 0,
          detail: 'Upload connection failed',
        }),
      );
    xhr.onabort = () =>
      reject(
        new ApiError(499, {
          type: 'urn:sug:error:aborted',
          title: 'Upload cancelled',
          status: 499,
          detail: 'Upload cancelled by the user',
        }),
      );
    if (signal) {
      if (signal.aborted) {
        xhr.abort();
        return;
      }
      signal.addEventListener('abort', () => xhr.abort(), { once: true });
    }
    xhr.send(file);
  });
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(t);
        reject(
          new ApiError(499, {
            type: 'urn:sug:error:aborted',
            title: 'Cancelled',
            status: 499,
            detail: 'Tracking cancelled',
          }),
        );
      },
      { once: true },
    );
  });
}

export class GatewayFilesService implements FilesService {
  getFiles(filters: FileFilters = {}): Promise<PaginatedFilesResponse> {
    return apiClient.get<PaginatedFilesResponse>(
      `/api/v1/dashboard/files${qs({
        page: filters.page ?? 1,
        pageSize: filters.pageSize ?? 5,
        search: filters.search,
        status: filters.status,
        decision: filters.decision,
        fileType: filters.fileType,
        dateRange: filters.dateRange === 'All Time' ? undefined : filters.dateRange,
      })}`,
    );
  }

  getSummaryMetrics(): Promise<SummaryMetrics> {
    return apiClient.get<SummaryMetrics>('/api/v1/dashboard/files/metrics');
  }

  async getRecentUploads(limit = 5): Promise<{ uploads: FileItem[]; total: number }> {
    const res = await this.getFiles({ page: 1, pageSize: limit });
    return { uploads: res.files, total: res.total };
  }

  async getFileById(id: string): Promise<FileItem | null> {
    try {
      return await apiClient.get<FileItem>(`/api/v1/dashboard/files/${encodeURIComponent(id)}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  }

  /**
   * Uploads a file through the gateway and follows it until the pipeline reaches a terminal
   * state (promoted, blocked, awaiting review, error) or 90 s pass.
   */
  async upload(
    file: File,
    onProgress: (progress: UploadProgress) => void,
    abortSignal?: AbortSignal,
    applicationId?: string,
  ): Promise<UploadOutcome> {
    const mime = guessMime(file);
    onProgress({ stage: 'upload', percentage: 2, statusText: 'Hashing file (SHA-256)…' });
    const sha = await sha256OfFile(file);

    const session = await apiClient.post<SessionResponse>('/api/v1/dashboard/uploads', {
      filename: file.name,
      declaredSize: file.size,
      declaredMime: mime,
      ...(sha ? { declaredSha256: sha } : {}),
      ...(applicationId ? { applicationId } : {}),
    });
    onProgress({
      stage: 'upload',
      percentage: 5,
      statusText: 'Upload session issued — streaming to quarantine…',
    });

    const base = (process.env.NEXT_PUBLIC_API_URL || '').replace(/\/+$/, '');
    const put = await putWithProgress(
      `${base}/api/v1/upload/${encodeURIComponent(session.sessionId)}`,
      session.uploadToken,
      file,
      mime,
      (f) =>
        onProgress({
          stage: 'upload',
          percentage: 5 + Math.round(f * 55),
          statusText: `Uploading… ${Math.round(f * 100)}%`,
        }),
      abortSignal,
    );
    onProgress({
      stage: 'quarantine',
      percentage: 62,
      statusText: 'Stored in quarantine (versioned, hashed by the gateway)',
    });

    // Follow the real pipeline.
    const deadline = Date.now() + 90_000;
    let latest: FileItem | null = null;
    while (Date.now() < deadline) {
      await sleep(1000, abortSignal);
      latest = await this.getFileById(put.fileId);
      if (!latest) continue;
      const ls = latest.lifecycleStatus;
      if (latest.scanStatus === 'QUEUED' || latest.scanStatus === 'RUNNING') {
        onProgress({
          stage: 'scan',
          percentage: 72,
          statusText: 'Scanning (ClamAV, YARA-X, format checks)…',
        });
        continue;
      }
      if (latest.decision === 'PENDING') {
        onProgress({
          stage: 'decision',
          percentage: 82,
          statusText: 'Scan complete — awaiting decision…',
        });
        continue;
      }
      if (ls === 'SCANNED' || ls === 'PROMOTING') {
        onProgress({
          stage: 'promote',
          percentage: 90,
          statusText: 'ALLOW — re-verifying and encrypting for trusted storage…',
        });
        continue;
      }
      if (ls === 'PROMOTED') {
        onProgress({
          stage: 'promote',
          percentage: 100,
          statusText: 'Promoted to trusted storage (AES-256-GCM)',
        });
        break;
      }
      if (ls === 'BLOCKED') {
        onProgress({
          stage: 'decision',
          percentage: 100,
          statusText: `BLOCKED — ${latest.scanResult.label}`,
        });
        break;
      }
      if (ls === 'IN_REVIEW') {
        onProgress({
          stage: 'decision',
          percentage: 100,
          statusText: `QUARANTINE — held for analyst review (${latest.scanResult.label})`,
        });
        break;
      }
      if (ls === 'ERROR') {
        onProgress({
          stage: 'decision',
          percentage: 100,
          statusText: 'ERROR — failed closed; file stays in quarantine',
        });
        break;
      }
    }
    if (
      latest &&
      !['PROMOTED', 'BLOCKED', 'IN_REVIEW', 'ERROR'].includes(latest.lifecycleStatus ?? '')
    ) {
      onProgress({
        stage: 'scan',
        percentage: 70,
        statusText:
          'Still processing — check that the scanner and pipeline workers are running (System Health)',
      });
    }
    return { fileId: put.fileId, sessionId: session.sessionId, sha256: put.sha256, file: latest };
  }
}

export const filesService = new GatewayFilesService();
