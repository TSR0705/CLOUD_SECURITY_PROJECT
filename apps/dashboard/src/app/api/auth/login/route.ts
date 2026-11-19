import { NextResponse } from 'next/server';
import { rescopeRefreshCookie } from '../../../../lib/auth/cookie-path';

const SUG_API_URL =
  process.env.SUG_API_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:3001';

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const apiRes = await fetch(`${SUG_API_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, application/problem+json',
      },
      body: JSON.stringify(body),
    });

    const data = await apiRes.json();
    const response = NextResponse.json(data, { status: apiRes.status });

    // Forward Set-Cookie header if present
    const setCookie = rescopeRefreshCookie(apiRes.headers.get('set-cookie'));
    if (setCookie) {
      response.headers.set('set-cookie', setCookie);
    }

    return response;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Authentication service unreachable';
    return NextResponse.json(
      {
        type: 'urn:sug:error:gateway-unreachable',
        title: 'Authentication Service Error',
        status: 503,
        detail: message,
      },
      { status: 503 },
    );
  }
}
