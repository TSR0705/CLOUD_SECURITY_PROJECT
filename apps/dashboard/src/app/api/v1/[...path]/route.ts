import { NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';
export const runtime = 'nodejs';

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
]);

function getUpstreamBaseUrl(): string {
  return (
    process.env.SUG_API_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    'http://127.0.0.1:3001'
  ).replace(/\/+$/, '');
}

/** Request bodies up to this size are buffered instead of streamed (see proxyRequest). */
const BUFFERED_BODY_LIMIT = 1024 * 1024;

type RouteContext = {
  params: Promise<{ path: string[] }>;
};

async function proxyRequest(request: Request, context: RouteContext): Promise<Response> {
  const { path } = await context.params;
  const incomingUrl = new URL(request.url);
  const encodedPath = path.map((segment) => encodeURIComponent(segment)).join('/');
  const targetUrl = `${getUpstreamBaseUrl()}/api/v1/${encodedPath}${incomingUrl.search}`;

  const headers = new Headers();
  request.headers.forEach((value, key) => {
    if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
      headers.set(key, value);
    }
  });
  // Request uncompressed upstream payloads so streamed bodies keep exact Content-Length parity.
  headers.set('accept-encoding', 'identity');
  if (!headers.has('x-forwarded-host') && incomingUrl.host) {
    headers.set('x-forwarded-host', incomingUrl.host);
  }
  if (!headers.has('x-forwarded-proto')) {
    headers.set('x-forwarded-proto', incomingUrl.protocol.replace(/:$/, ''));
  }

  const method = request.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';

  try {
    const fetchInit: RequestInit & { duplex?: 'half' } = {
      method,
      headers,
      redirect: 'manual',
    };
    if (hasBody && request.body) {
      const declaredLength = Number(request.headers.get('content-length') ?? NaN);
      if (Number.isFinite(declaredLength) && declaredLength <= BUFFERED_BODY_LIMIT) {
        // Small bodies (JSON calls such as sign-in) are buffered. With a streamed body, every 401
        // from the API (e.g. a wrong password) reached the browser as 503 "fetch failed" on the
        // laptop (Next.js 16 dev, Node 24), because the upstream fetch rejected instead of
        // returning the response. Buffered bodies are passed through with the API's own status.
        fetchInit.body = new Uint8Array(await request.arrayBuffer());
      } else {
        // Large bodies (file uploads) are streamed so the proxy never holds a whole file in memory.
        fetchInit.body = request.body;
        fetchInit.duplex = 'half';
      }
    }

    const upstreamRes = await fetch(targetUrl, fetchInit);

    const resHeaders = new Headers();
    upstreamRes.headers.forEach((value, key) => {
      if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
        resHeaders.append(key, value);
      }
    });

    if (upstreamRes.status === 204 || upstreamRes.status === 304) {
      return new NextResponse(null, { status: upstreamRes.status, headers: resHeaders });
    }

    return new NextResponse(upstreamRes.body, {
      status: upstreamRes.status,
      headers: resHeaders,
    });
  } catch (err: unknown) {
    const cause =
      err instanceof Error
        ? (err.cause as { code?: string; message?: string } | undefined)
        : undefined;
    const detail =
      err instanceof Error
        ? `${err.message}${cause?.code || cause?.message ? ` (${cause.code ?? cause.message})` : ''}`
        : 'Upstream API unreachable';
    return NextResponse.json(
      {
        type: 'urn:sug:error:gateway-unreachable',
        title: 'Gateway Service Unavailable',
        status: 503,
        detail,
      },
      { status: 503 },
    );
  }
}

export async function GET(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function POST(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function PUT(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function PATCH(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function DELETE(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function HEAD(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}

export async function OPTIONS(request: Request, context: RouteContext) {
  return proxyRequest(request, context);
}
