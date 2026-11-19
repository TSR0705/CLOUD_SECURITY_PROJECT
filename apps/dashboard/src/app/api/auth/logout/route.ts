import { NextResponse } from 'next/server';
import { rescopeRefreshCookie } from '../../../../lib/auth/cookie-path';

const SUG_API_URL =
  process.env.SUG_API_URL || process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:3001';

export async function POST(request: Request) {
  try {
    const cookieHeader = request.headers.get('cookie') || '';
    const apiRes = await fetch(`${SUG_API_URL}/api/v1/auth/logout`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        Cookie: cookieHeader,
      },
    });

    const data = await apiRes.json().catch(() => ({ success: true }));
    const response = NextResponse.json(data, { status: apiRes.status });

    const setCookie = rescopeRefreshCookie(apiRes.headers.get('set-cookie'));
    if (setCookie) {
      response.headers.set('set-cookie', setCookie);
    }

    return response;
  } catch {
    return NextResponse.json({ success: true }, { status: 200 });
  }
}
