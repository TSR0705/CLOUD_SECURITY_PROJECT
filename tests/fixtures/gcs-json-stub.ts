/**
 * Minimal in-process stub of the Google Cloud Storage JSON API, for UNIT tests only.
 *
 * It implements just the wire behaviour GcsProvider relies on (multipart upload with
 * ifGenerationMatch, generation-scoped metadata and media reads, x-goog-hash CRC32C/MD5) so the
 * provider's own logic can be tested without Docker or a network. It is NOT evidence of how real
 * GCS or fake-gcs-server behave: those are covered by tests/integration/storage/gcs-provider.test.ts
 * (fake-gcs-server) and by the opt-in real-GCS run.
 */
import http from 'node:http';
import { createHash } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { CRC32C } from '@google-cloud/storage';

interface StoredGeneration {
  data: Buffer;
  meta: Record<string, unknown>;
}
interface StoredObject {
  live: string | null;
  gens: Map<string, StoredGeneration>;
}

export interface GcsJsonStub {
  endpoint: string;
  /** Every request seen, for assertions such as "ifGenerationMatch=0 was sent". */
  requests: Array<{ method: string; path: string; query: URLSearchParams }>;
  objectCount(bucket: string): number;
  close(): Promise<void>;
}

function crc(buf: Buffer): string {
  const c = new CRC32C();
  c.update(buf);
  return c.toString();
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  const s = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(s),
  });
  res.end(s);
}

function apiError(res: http.ServerResponse, status: number, message: string): void {
  sendJson(res, status, {
    error: { code: status, message, errors: [{ message, reason: 'stub' }] },
  });
}

function parseMultipart(
  body: Buffer,
  contentType: string,
): { meta: Record<string, unknown>; media: Buffer } {
  const m = /boundary="?([^";]+)"?/i.exec(contentType);
  if (!m) throw new Error('no boundary');
  const boundary = Buffer.from(`--${m[1]}`);
  const parts: Buffer[] = [];
  let idx = body.indexOf(boundary);
  while (idx !== -1) {
    const next = body.indexOf(boundary, idx + boundary.length);
    if (next === -1) break;
    parts.push(body.subarray(idx + boundary.length, next));
    idx = next;
  }
  const bodies = parts.map((p) => {
    const sep = p.indexOf('\r\n\r\n');
    let b = p.subarray(sep + 4);
    if (b.subarray(-2).toString() === '\r\n') b = b.subarray(0, -2);
    return b;
  });
  if (bodies.length < 2) throw new Error('expected metadata and media parts');
  return {
    meta: JSON.parse(bodies[0]!.toString('utf8')) as Record<string, unknown>,
    media: bodies[1]!,
  };
}

export async function startGcsJsonStub(): Promise<GcsJsonStub> {
  const buckets = new Map<string, Map<string, StoredObject>>();
  const requests: GcsJsonStub['requests'] = [];
  let nextGeneration = 1_700_000_000_000_000;

  const bucketOf = (name: string): Map<string, StoredObject> => {
    let b = buckets.get(name);
    if (!b) {
      b = new Map();
      buckets.set(name, b);
    }
    return b;
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://stub');
    requests.push({ method: req.method ?? '', path: url.pathname, query: url.searchParams });
    const chunks: Buffer[] = [];
    let aborted = false;
    req.on('aborted', () => (aborted = true));
    req.on('error', () => (aborted = true));
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      if (aborted) return; // an aborted upload must not create an object
      const up = /^\/upload\/storage\/v1\/b\/([^/]+)\/o$/.exec(url.pathname);
      if (req.method === 'POST' && up) {
        const bucket = decodeURIComponent(up[1]!);
        const name = url.searchParams.get('name') ?? '';
        const objects = bucketOf(bucket);
        const existing = objects.get(name);
        const igm = url.searchParams.get('ifGenerationMatch');
        if (igm !== null && (igm === '0' ? existing?.live != null : existing?.live !== igm)) {
          apiError(res, 412, 'At least one of the pre-conditions you specified did not hold.');
          return;
        }
        let parsed: { meta: Record<string, unknown>; media: Buffer };
        try {
          parsed = parseMultipart(Buffer.concat(chunks), String(req.headers['content-type'] ?? ''));
        } catch {
          apiError(res, 400, 'bad multipart body');
          return;
        }
        const generation = String(nextGeneration++);
        const meta: Record<string, unknown> = {
          kind: 'storage#object',
          bucket,
          name,
          generation,
          metageneration: '1',
          size: String(parsed.media.length),
          crc32c: crc(parsed.media),
          md5Hash: createHash('md5').update(parsed.media).digest('base64'),
          etag: `stub-${generation}`,
          contentType: parsed.meta.contentType ?? 'application/octet-stream',
          ...(parsed.meta.metadata ? { metadata: parsed.meta.metadata } : {}),
        };
        const obj = existing ?? { live: null, gens: new Map() };
        obj.gens.set(generation, { data: parsed.media, meta });
        obj.live = generation;
        objects.set(name, obj);
        sendJson(res, 200, meta);
        return;
      }
      const get = /^\/storage\/v1\/b\/([^/]+)\/o\/(.+)$/.exec(url.pathname);
      if (req.method === 'GET' && get) {
        const obj = bucketOf(decodeURIComponent(get[1]!)).get(decodeURIComponent(get[2]!));
        const gen = url.searchParams.get('generation') ?? obj?.live ?? '';
        const g = obj?.gens.get(gen);
        if (!g) {
          apiError(res, 404, 'No such object.');
          return;
        }
        if (url.searchParams.get('alt') === 'media') {
          res.writeHead(200, {
            'content-type': String(g.meta.contentType),
            'content-length': g.data.length,
            'x-goog-hash': `crc32c=${String(g.meta.crc32c)},md5=${String(g.meta.md5Hash)}`,
            'x-goog-generation': gen,
          });
          res.end(g.data);
          return;
        }
        sendJson(res, 200, g.meta);
        return;
      }
      apiError(res, 404, `stub: unsupported ${req.method} ${url.pathname}`);
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${port}`,
    requests,
    objectCount: (bucket) => [...bucketOf(bucket).values()].reduce((n, o) => n + o.gens.size, 0),
    close: () =>
      new Promise<void>((r) => {
        server.closeAllConnections();
        server.close(() => r());
      }),
  };
}
