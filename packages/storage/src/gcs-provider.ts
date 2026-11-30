/**
 * Google Cloud Storage implementation of the SUG StorageProvider contract (Track 4, P26).
 *
 * Artifact identity on GCS: the object GENERATION plays the role of the S3 VersionId. It is a
 * decimal integer assigned by GCS on every successful write and never reused for that object
 * name, so (bucket, key, generation, SHA-256, size) identifies one exact immutable artifact.
 *
 * - putIfAbsent: write-once via the precondition ifGenerationMatch=0 (HTTP 412 if the name already
 *   exists). SHA-256 and the byte count are computed while streaming; if a caller-supplied
 *   SHA-256 or length does not match, the stream is failed BEFORE the upload request completes,
 *   so no object is created. CRC32C is validated end-to-end by the client library.
 * - getByVersion: reads ONLY the requested generation; never falls back to the live object.
 * - head: metadata of the requested generation (or the live object when no generation is given).
 *
 * Authentication is not handled here: pass a configured Storage client (for example one built
 * with a Workload Identity Federation auth client) or an emulator endpoint. No key files.
 */
import { Storage, type StorageOptions } from '@google-cloud/storage';
import { Readable, Transform, type TransformCallback } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createHash, type Hash } from 'node:crypto';
import type {
  StorageProvider,
  PutObjectParams,
  PutObjectResult,
  GetObjectParams,
  GetObjectResult,
  HeadObjectParams,
  HeadObjectResult,
  StorageBody,
} from './types.js';
import {
  StorageError,
  AlreadyExists,
  VersionMissing,
  NotFound,
  InvalidRequest,
  StorageUnavailable,
  PermissionDenied,
  sanitizeMessage,
} from './errors.js';

export interface GcsProviderOptions {
  /** A pre-configured client (preferred: carries the WIF auth client in real GCP). */
  storage?: Storage | undefined;
  /** Emulator or private endpoint, e.g. http://localhost:4443 for fake-gcs-server. */
  apiEndpoint?: string | undefined;
  projectId?: string | undefined;
}

/** GCS generations are positive decimal integers. */
const GENERATION_RE = /^[1-9][0-9]{0,19}$/;

export function isValidGcsGeneration(value: unknown): value is string {
  return typeof value === 'string' && GENERATION_RE.test(value);
}

class HashingCounter extends Transform {
  private readonly hash: Hash = createHash('sha256');
  bytes = 0;
  digestHex: string | undefined;

  constructor(
    private readonly expectedSha256Hex: string | undefined,
    private readonly expectedLength: number | undefined,
  ) {
    super();
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    this.hash.update(chunk);
    this.bytes += chunk.length;
    if (this.expectedLength !== undefined && this.bytes > this.expectedLength) {
      cb(new InvalidRequest('body is longer than the declared contentLength'));
      return;
    }
    cb(null, chunk);
  }

  override _flush(cb: TransformCallback): void {
    this.digestHex = this.hash.digest('hex');
    if (this.expectedLength !== undefined && this.bytes !== this.expectedLength) {
      cb(new InvalidRequest('body length does not match the declared contentLength'));
      return;
    }
    if (this.expectedSha256Hex && this.digestHex !== this.expectedSha256Hex) {
      // Failing here aborts the upload request before it completes: no object is created.
      cb(new InvalidRequest('body SHA-256 does not match the declared checksumSha256'));
      return;
    }
    cb();
  }
}

function toReadable(body: StorageBody): Readable {
  if (Buffer.isBuffer(body) || body instanceof Uint8Array || typeof body === 'string') {
    return Readable.from([Buffer.isBuffer(body) ? body : Buffer.from(body)]);
  }
  if (typeof (body as { getReader?: unknown }).getReader === 'function') {
    return Readable.fromWeb(body as Parameters<typeof Readable.fromWeb>[0]);
  }
  if (body instanceof Readable) return body;
  return Readable.from(body as AsyncIterable<Buffer>);
}

function normalizeExpectedSha(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const v = raw.trim();
  if (/^[a-fA-F0-9]{64}$/.test(v)) return v.toLowerCase();
  if (/^[A-Za-z0-9+/]{43}=*$/.test(v)) return Buffer.from(v, 'base64').toString('hex');
  throw new InvalidRequest(
    'checksumSha256 must be a 64-character hex string or 44-character base64 string',
  );
}

function requireName(bucket: unknown, key: unknown): void {
  if (!bucket || typeof bucket !== 'string' || bucket.trim() === '') {
    throw new InvalidRequest('bucket name is required and cannot be empty');
  }
  if (!key || typeof key !== 'string' || key.trim() === '') {
    throw new InvalidRequest('key is required and cannot be empty');
  }
}

function asStringRecord(v: unknown): Record<string, string> | undefined {
  if (!v || typeof v !== 'object') return undefined;
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (val !== null && val !== undefined) out[k] = String(val);
  }
  return out;
}

export class GcsProvider implements StorageProvider {
  readonly storage: Storage;

  constructor(options: GcsProviderOptions = {}) {
    if (options.storage) {
      this.storage = options.storage;
    } else {
      const cfg: StorageOptions = {
        ...(options.apiEndpoint ? { apiEndpoint: options.apiEndpoint } : {}),
        ...(options.projectId ? { projectId: options.projectId } : {}),
      };
      this.storage = new Storage(cfg);
    }
  }

  async putIfAbsent(params: PutObjectParams): Promise<PutObjectResult> {
    requireName(params.bucket, params.key);
    if (params.body === undefined || params.body === null) {
      throw new InvalidRequest('body is required for putIfAbsent');
    }
    const expectedSha = normalizeExpectedSha(params.checksumSha256);
    const counter = new HashingCounter(expectedSha, params.contentLength);
    const file = this.storage.bucket(params.bucket).file(params.key);
    const sink = file.createWriteStream({
      resumable: false,
      validation: 'crc32c',
      preconditionOpts: { ifGenerationMatch: 0 },
      metadata: {
        ...(params.contentType ? { contentType: params.contentType } : {}),
        ...(params.metadata ? { metadata: params.metadata } : {}),
      },
    });

    try {
      await pipeline(
        toReadable(params.body),
        counter,
        sink,
        ...(params.abortSignal ? [{ signal: params.abortSignal }] : []),
      );
    } catch (err) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      throw this.normalizeError(err, params.bucket, params.key);
    }

    const generation = file.metadata?.generation;
    const gen = generation === undefined || generation === null ? '' : String(generation);
    if (!isValidGcsGeneration(gen)) {
      throw new StorageError('GCS did not return a valid object generation', {
        code: 'STORAGE_UNAVAILABLE',
        statusCode: 500,
        bucket: params.bucket,
        key: params.key,
      });
    }
    const size = Number(file.metadata?.size ?? counter.bytes);
    if (size !== counter.bytes) {
      throw new StorageError('GCS stored size differs from the bytes sent', {
        code: 'STORAGE_UNAVAILABLE',
        statusCode: 500,
        bucket: params.bucket,
        key: params.key,
        versionId: gen,
      });
    }
    return {
      bucket: params.bucket,
      key: params.key,
      versionId: gen,
      etag: typeof file.metadata?.etag === 'string' ? file.metadata.etag : undefined,
      sha256: counter.digestHex,
      size: counter.bytes,
    };
  }

  async getByVersion(params: GetObjectParams): Promise<GetObjectResult> {
    requireName(params.bucket, params.key);
    if (
      !params.versionId ||
      typeof params.versionId !== 'string' ||
      params.versionId.trim() === ''
    ) {
      throw new InvalidRequest('versionId is required and cannot be empty for getByVersion', {
        bucket: params.bucket,
        key: params.key,
      });
    }
    if (!isValidGcsGeneration(params.versionId)) {
      throw new InvalidRequest('versionId must be a GCS object generation (decimal integer)', {
        bucket: params.bucket,
        key: params.key,
        versionId: params.versionId,
      });
    }
    const file = this.storage
      .bucket(params.bucket)
      .file(params.key, { generation: params.versionId });
    let md: Record<string, unknown>;
    try {
      [md] = (await file.getMetadata()) as unknown as [Record<string, unknown>];
    } catch (err) {
      throw this.normalizeError(err, params.bucket, params.key, params.versionId);
    }
    if (String(md.generation) !== params.versionId) {
      // Defensive: never hand back a different generation than the one requested.
      throw new VersionMissing(params.bucket, params.key, params.versionId);
    }
    const body = file.createReadStream({ validation: 'crc32c' });
    return {
      bucket: params.bucket,
      key: params.key,
      versionId: params.versionId,
      body,
      contentType: typeof md.contentType === 'string' ? md.contentType : undefined,
      contentLength: md.size !== undefined ? Number(md.size) : undefined,
      etag: typeof md.etag === 'string' ? md.etag : undefined,
      metadata: asStringRecord(md.metadata),
    };
  }

  async head(params: HeadObjectParams): Promise<HeadObjectResult> {
    requireName(params.bucket, params.key);
    if (params.versionId !== undefined && !isValidGcsGeneration(params.versionId)) {
      throw new InvalidRequest('versionId must be a GCS object generation when specified', {
        bucket: params.bucket,
        key: params.key,
      });
    }
    const file = this.storage
      .bucket(params.bucket)
      .file(params.key, params.versionId ? { generation: params.versionId } : {});
    try {
      const [md] = (await file.getMetadata()) as unknown as [Record<string, unknown>];
      return {
        bucket: params.bucket,
        key: params.key,
        versionId: md.generation !== undefined ? String(md.generation) : params.versionId,
        contentLength: Number(md.size ?? 0),
        contentType: typeof md.contentType === 'string' ? md.contentType : undefined,
        etag: typeof md.etag === 'string' ? md.etag : undefined,
        metadata: asStringRecord(md.metadata),
      };
    } catch (err) {
      throw this.normalizeError(err, params.bucket, params.key, params.versionId);
    }
  }

  /** Maps Google API errors to the typed StorageError hierarchy; never echoes tokens. */
  private normalizeError(
    err: unknown,
    bucket?: string,
    key?: string,
    versionId?: string,
  ): StorageError {
    if (err instanceof StorageError) return err;
    const e =
      typeof err === 'object' && err !== null
        ? (err as { code?: number | string; message?: string; name?: string })
        : {};
    const status = typeof e.code === 'number' ? e.code : Number(e.code);
    const msg = sanitizeMessage(e.message || 'GCS operation failed');
    if (status === 412) return new AlreadyExists(bucket ?? 'unknown', key ?? 'unknown', err);
    if (status === 404) {
      return versionId
        ? new VersionMissing(bucket ?? 'unknown', key ?? 'unknown', versionId, err)
        : new NotFound(bucket ?? 'unknown', key ?? 'unknown', err);
    }
    if (status === 401 || status === 403)
      return new PermissionDenied(`GCS access denied: ${msg}`, err);
    if (status === 400)
      return new InvalidRequest(`GCS rejected the request: ${msg}`, {
        bucket,
        key,
        versionId,
        cause: err,
      });
    const netCode = typeof e.code === 'string' ? e.code : '';
    if (
      (Number.isFinite(status) && status >= 500) ||
      status === 429 ||
      /ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN/.test(netCode + ' ' + msg)
    ) {
      return new StorageUnavailable(`GCS unavailable: ${msg}`, err);
    }
    return new StorageError(`GCS operation failed: ${msg}`, {
      code: 'UNKNOWN',
      statusCode: Number.isFinite(status) ? status : 500,
      bucket,
      key,
      versionId,
      cause: err,
    });
  }
}

export function createGcsProvider(options: GcsProviderOptions = {}): GcsProvider {
  return new GcsProvider(options);
}
