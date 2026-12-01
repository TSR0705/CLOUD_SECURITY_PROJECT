import { describe, expect, it } from 'vitest';
import {
  NETWORK_MESSAGE,
  SERVICE_OFFLINE_MESSAGE,
  describeError,
  problemMessage,
} from '@/lib/api/problem-message';

describe('problemMessage', () => {
  it("hides the proxy's technical detail when the gateway is unreachable", () => {
    const body = {
      type: 'urn:sug:error:gateway-unreachable',
      title: 'Gateway Service Unavailable',
      detail: 'fetch failed (UND_ERR_CONNECT_TIMEOUT)',
    };
    const msg = problemMessage(503, body, 'Request failed');
    expect(msg).toBe(SERVICE_OFFLINE_MESSAGE);
    expect(msg).not.toMatch(/UND_ERR|fetch failed/);
  });

  it('treats 502, 503 and 504 without a body as the service being offline', () => {
    for (const status of [502, 503, 504]) {
      expect(problemMessage(status, null, 'Request failed')).toBe(SERVICE_OFFLINE_MESSAGE);
    }
  });

  it('passes gateway messages through unchanged', () => {
    expect(problemMessage(401, { detail: 'Invalid credentials' }, 'Login failed')).toBe(
      'Invalid credentials',
    );
    expect(
      problemMessage(429, { title: 'Too Many Requests', detail: 'Rate limit exceeded' }, 'x'),
    ).toBe('Rate limit exceeded');
    expect(problemMessage(400, { title: 'Bad Request' }, 'x')).toBe('Bad Request');
  });

  it('uses the fallback when the body has no text', () => {
    expect(problemMessage(400, {}, 'Request failed (400)')).toBe('Request failed (400)');
    expect(problemMessage(400, { detail: '   ' }, 'Request failed')).toBe('Request failed');
    expect(problemMessage(500, null, 'Request failed')).toBe('Request failed');
  });
});

describe('describeError', () => {
  it('explains a failed fetch as a connection problem', () => {
    expect(describeError(new TypeError('Failed to fetch'))).toBe(NETWORK_MESSAGE);
  });

  it('keeps messages from application errors', () => {
    expect(describeError(new Error('Invalid credentials'))).toBe('Invalid credentials');
  });

  it('falls back for values that are not errors', () => {
    expect(describeError('boom', 'Unexpected error')).toBe('Unexpected error');
    expect(describeError(undefined)).toBe('Something went wrong. Please try again.');
  });
});
