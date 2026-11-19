import { NextResponse } from 'next/server';
import { rescopeRefreshCookie } from '../../../../lib/auth/cookie-path';

const SUG_API_URL =
  process.env.SUG_API_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:3001';

export async function POST(request: Request) {
  try {
    const cookieHeader = request.headers.get('cookie') || '';
    if (!cookieHeader.includes('sug_refresh_token=')) {
      return NextResponse.json(
        {
          type: 'urn:sug:error:unauthorized',
          title: 'Unauthorized',
          status: 401,
          detail: 'No active session refresh token',
        },
        { status: 401 },
      );
    }

    const apiRes = await fetch(`${SUG_API_URL}/api/v1/auth/refresh`, {
      method: 'POST',
      headers: {
        Accept: 'application/json, application/problem+json',
        Cookie: cookieHeader,
      },
    });

    const data = await apiRes.json();
    const response = NextResponse.json(data, { status: apiRes.status });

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
