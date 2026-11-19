/**
 * ApiClient: bearer token, one refresh-and-retry on 401, RFC 7807 errors.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { ApiClient, ApiError, configureApiAuth, errorMessage } from '@/lib/api/client';
import { qs } from '@/lib/api/qs';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('ApiClient', () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    configureApiAuth(null);
    vi.unstubAllGlobals();
  });

  it('attaches the in-memory access token', async () => {
    configureApiAuth({ getToken: () => 'tok-1', refresh: async () => null });
    fetchMock.mockResolvedValueOnce(json(200, { ok: true }));
    await new ApiClient().get('/api/v1/dashboard/me');
    const headers = fetchMock.mock.calls[0]![1].headers as Headers;
    expect(headers.get('Authorization')).toBe('Bearer tok-1');
  });

  it('refreshes once on 401 and retries with the new token', async () => {
    const refresh = vi.fn(async () => 'tok-2');
    configureApiAuth({ getToken: () => 'expired', refresh });
    fetchMock
      .mockResolvedValueOnce(json(401, { status: 401 }))
      .mockResolvedValueOnce(json(200, { n: 1 }));
    const out = await new ApiClient().get<{ n: number }>('/api/v1/users');
    expect(out.n).toBe(1);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect((fetchMock.mock.calls[1]![1].headers as Headers).get('Authorization')).toBe(
      'Bearer tok-2',
    );
  });

  it('does not loop when the refreshed token is also rejected', async () => {
    const refresh = vi.fn(async () => 'tok-2');
    configureApiAuth({ getToken: () => 'expired', refresh });
    fetchMock
      .mockResolvedValueOnce(json(401, { status: 401 }))
      .mockResolvedValueOnce(
        json(401, { type: 'x', title: 'Unauthorized', status: 401, detail: 'expired' }),
      );
    await expect(new ApiClient().get('/api/v1/users')).rejects.toBeInstanceOf(ApiError);
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('surfaces RFC 7807 problem details', async () => {
    fetchMock.mockResolvedValueOnce(
      json(409, {
        type: 'urn:sug:error:conflict',
        title: 'Conflict',
        status: 409,
        detail: 'Version 2 is already the active policy',
      }),
    );
    const err = await new ApiClient().post('/api/v1/dashboard/policies/x/restore').catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(409);
    expect(errorMessage(err)).toContain('already the active policy');
  });

  it('sends JSON bodies and returns undefined for 204', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    const out = await new ApiClient().put('/api/v1/settings', { a: 1 });
    expect(out).toBeUndefined();
    const init = fetchMock.mock.calls[0]![1];
    expect(init.method).toBe('PUT');
    expect(init.body).toBe('{"a":1}');
    expect((init.headers as Headers).get('Content-Type')).toBe('application/json');
  });
});

describe('qs', () => {
  it('drops empty values and encodes the rest', () => {
    expect(qs({ a: 'x y', b: undefined, c: '', d: 2, e: 'All' })).toBe('?a=x+y&d=2');
    expect(qs({})).toBe('');
  });
});
