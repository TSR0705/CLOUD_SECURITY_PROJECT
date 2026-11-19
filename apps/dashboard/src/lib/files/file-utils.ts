/**
 * Pure helpers for file names, sizes and hashes (no sample data).
 */
import type { FileTypeCategory } from '../types/files';

export function getFileTypeCategory(filename: string): FileTypeCategory {
  if (!filename) return 'other';
  const ext = filename.split('.').pop()?.toLowerCase();
  switch (ext) {
    case 'pdf':
      return 'pdf';
    case 'com':
      return 'com';
    case 'zip':
    case 'tar':
    case 'gz':
    case 'tgz':
    case '7z':
    case 'rar':
      return 'zip';
    case 'doc':
    case 'docx':
    case 'odt':
    case 'rtf':
    case 'txt':
      return 'doc';
    case 'png':
    case 'jpg':
    case 'jpeg':
    case 'gif':
    case 'webp':
    case 'svg':
      return 'png';
    case 'xlsx':
    case 'xls':
    case 'csv':
      return 'xlsx';
    case 'exe':
    case 'msi':
    case 'dll':
    case 'bat':
    case 'cmd':
    case 'sh':
    case 'vbs':
      return 'exe';
    default:
      return 'other';
  }
}

export function formatShortSha256(sha256: string): string {
  if (!sha256 || sha256.length < 12) return sha256 || '';
  return `${sha256.slice(0, 6)}...${sha256.slice(-4)}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i] ?? 'B'}`;
}

/** Gateway-wide upload ceiling (policy-engine MAX_POLICY_FILE_SIZE_BYTES = 50 MB). */
export const GATEWAY_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024;

/** Full SHA-256 of a file in the browser, sent as declaredSha256 so the gateway can cross-check. */
export async function sha256OfFile(file: Blob): Promise<string | null> {
  try {
    if (typeof window === 'undefined' || !window.crypto?.subtle) return null;
    const digest = await window.crypto.subtle.digest('SHA-256', await file.arrayBuffer());
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

/** Best-effort MIME type from the extension when the browser reports none. */
export function guessMime(file: File): string {
  if (file.type) return file.type;
  const ext = file.name.split('.').pop()?.toLowerCase() ?? '';
  const map: Record<string, string> = {
    pdf: 'application/pdf',
    txt: 'text/plain',
    csv: 'text/csv',
    json: 'application/json',
    png: 'image/png',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    gif: 'image/gif',
    webp: 'image/webp',
    zip: 'application/zip',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  };
  return map[ext] ?? 'application/octet-stream';
}

/** Extensions for the policy's file-type labels (mirror of the API's FILE_TYPE_CATALOG). */
const TYPE_EXTENSIONS: Record<string, string[]> = {
  PDF: ['.pdf'],
  DOCX: ['.docx'],
  XLSX: ['.xlsx'],
  PPTX: ['.pptx'],
  TXT: ['.txt'],
  CSV: ['.csv'],
  JSON: ['.json'],
  PNG: ['.png'],
  JPG: ['.jpg', '.jpeg'],
  GIF: ['.gif'],
  WEBP: ['.webp'],
  ZIP: ['.zip'],
};

export function extensionsForTypes(types: string[], extra: string[] = []): string[] {
  const out = new Set<string>();
  for (const t of types) for (const e of TYPE_EXTENSIONS[t] ?? []) out.add(e);
  for (const e of extra) out.add(e.startsWith('.') ? e.toLowerCase() : `.${e.toLowerCase()}`);
  return [...out];
}
