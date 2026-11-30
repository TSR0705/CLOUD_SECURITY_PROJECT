import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { GET as healthGet } from '@/app/api/health/route';
import { GET as proxyGet, POST as proxyPost, PUT as proxyPut } from '@/app/api/v1/[...path]/route';

const fetchMock = vi.fn();

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  delete process.env.SUG_API_URL;
  vi.unstubAllGlobals();
});

describe('dashboard runtime API proxy and health route', () => {
  it('GET /api/health returns 200 ok', async () => {
    const res = await healthGet();
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ status: 'ok', service: 'sug-dashboard' });
  });

  it('forwards GET /api/v1/* dynamically using runtime SUG_API_URL', async () => {
    process.env.SUG_API_URL = 'http://api:3001/';
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-request-id': 'req-123' },
      }),
    );

    const req = new Request('http://localhost:3000/api/v1/dashboard/overview?range=7d', {
      method: 'GET',
      headers: { authorization: 'Bearer test-jwt' },
    });

    const res = await proxyGet(req, {
      params: Promise.resolve({ path: ['dashboard', 'overview'] }),
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [targetUrl, init] = fetchMock.mock.calls[0]!;
    expect(targetUrl).toBe('http://api:3001/api/v1/dashboard/overview?range=7d');
    expect(init.method).toBe('GET');
    expect((init.headers as Headers).get('authorization')).toBe('Bearer test-jwt');
    expect(res.status).toBe(200);
    expect(res.headers.get('x-request-id')).toBe('req-123');
    await expect(res.json()).resolves.toEqual({ ok: true });
  });

  it('streams PUT bodies and returns 503 ProblemDetails when upstream fails', async () => {
    process.env.SUG_API_URL = 'http://api:3001';
    fetchMock.mockRejectedValue(new Error('connect ECONNREFUSED'));

    const payload = new Uint8Array([1, 2, 3, 4]);
    const req = new Request('http://localhost:3000/api/v1/upload/sess-1', {
      method: 'PUT',
      headers: { 'content-type': 'application/octet-stream' },
      body: payload,
    });

    const res = await proxyPut(req, {
      params: Promise.resolve({ path: ['upload', 'sess-1'] }),
    });

    expect(res.status).toBe(503);
    const body = (await res.json()) as { type: string; detail: string };
    expect(body.type).toBe('urn:sug:error:gateway-unreachable');
    expect(body.detail).toContain('ECONNREFUSED');
  });
  it('buffers small JSON bodies and passes an upstream 401 through unchanged', async () => {
    process.env.SUG_API_URL = 'http://api:3001';
    fetchMock.mockResolvedValue(
      new Response(JSON.stringify({ status: 401, detail: 'Invalid e-mail or password' }), {
        status: 401,
        headers: { 'content-type': 'application/problem+json' },
      }),
    );
    const json = JSON.stringify({ email: 'a@example.test', password: 'wrong' });
    const req = new Request('http://localhost:3000/api/v1/console/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': String(json.length) },
      body: json,
    });

    const res = await proxyPost(req, { params: Promise.resolve({ path: ['console', 'login'] }) });

    const [, init] = fetchMock.mock.calls[0]!;
    expect(init.body).toBeInstanceOf(Uint8Array);
    expect(new TextDecoder().decode(init.body as Uint8Array)).toBe(json);
    expect(init.duplex).toBeUndefined();
    expect(res.status).toBe(401);
    await expect(res.json()).resolves.toMatchObject({ detail: 'Invalid e-mail or password' });
  });

  it('streams bodies above the buffering limit (file uploads)', async () => {
    process.env.SUG_API_URL = 'http://api:3001';
    fetchMock.mockResolvedValue(new Response(null, { status: 202 }));
    const size = 2 * 1024 * 1024;
    const req = new Request('http://localhost:3000/api/v1/upload/sess-2', {
      method: 'PUT',
      headers: { 'content-type': 'application/octet-stream', 'content-length': String(size) },
      body: new Uint8Array(size),
    });

    const res = await proxyPut(req, { params: Promise.resolve({ path: ['upload', 'sess-2'] }) });

    const [, init] = fetchMock.mock.calls[0]!;
    expect(init.body).toBeInstanceOf(ReadableStream);
    expect(init.duplex).toBe('half');
    expect(res.status).toBe(202);
  });
});
