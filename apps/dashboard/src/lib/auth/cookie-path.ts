/**
 * The API issues the HttpOnly refresh cookie with Path=/api/v1/auth. The browser talks to the
 * dashboard's own route handlers under /api/auth/*, so the cookie is re-scoped to that path —
 * otherwise it would never be sent to /api/auth/refresh and every page reload would sign out.
 */
export function rescopeRefreshCookie(setCookie: string | null): string | null {
  if (!setCookie) return null;
  return setCookie.replace(/Path=\/api\/v1\/auth/gi, 'Path=/api/auth');
}
