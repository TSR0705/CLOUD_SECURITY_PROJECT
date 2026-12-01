/**
 * Turns failed API responses and thrown errors into messages a person can act on.
 *
 * The dashboard reaches the gateway through the BFF proxy. When the gateway is down or asleep
 * the proxy answers 503 with type `urn:sug:error:gateway-unreachable` and a technical detail such
 * as "fetch failed (UND_ERR_CONNECT_TIMEOUT)". That detail is useful in logs but not on a sign-in
 * form, so it is replaced here. Messages from the gateway itself (wrong password, validation,
 * rate limit) are passed through unchanged.
 */

export const SERVICE_OFFLINE_MESSAGE =
  'The service is offline or cannot be reached right now. Nothing was sent or saved. Please try again later.';
export const NETWORK_MESSAGE =
  'Could not reach the server. Check your internet connection and try again.';

interface ProblemLike {
  type?: unknown;
  title?: unknown;
  detail?: unknown;
}

const UNREACHABLE_TYPE = 'urn:sug:error:gateway-unreachable';

/** Message for a non-OK response. `fallback` is used when the body has no usable text. */
export function problemMessage(
  status: number,
  data: ProblemLike | null | undefined,
  fallback: string,
): string {
  if (data?.type === UNREACHABLE_TYPE || status === 502 || status === 503 || status === 504) {
    return SERVICE_OFFLINE_MESSAGE;
  }
  const text = data?.detail ?? data?.title;
  return typeof text === 'string' && text.trim() ? text : fallback;
}

/** Message for anything caught around a request, including `fetch` itself failing. */
export function describeError(
  err: unknown,
  fallback = 'Something went wrong. Please try again.',
): string {
  if (err instanceof TypeError) return NETWORK_MESSAGE; // fetch() rejects with TypeError when offline
  if (err instanceof DOMException && err.name === 'AbortError') return NETWORK_MESSAGE;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}
