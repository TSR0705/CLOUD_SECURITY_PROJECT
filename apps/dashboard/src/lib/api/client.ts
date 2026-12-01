/**
 * Centralized Typesafe API Client for Secure Upload Gateway
 * Enforces RFC 7807 ProblemDetails normalization and automatic 401 token refresh.
 */

import { describeError, problemMessage } from './problem-message';

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string | undefined;
  requestId?: string | undefined;
  errors?: Record<string, string[]> | undefined;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly problem: ProblemDetails;

  constructor(status: number, problem: ProblemDetails) {
    super(problem.detail || problem.title || `API Error ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.problem = problem;
  }
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: BodyInit | null | undefined;
  timeoutMs?: number | undefined;
  token?: string | null | undefined;
  onUnauthorized?: (() => Promise<string | null>) | undefined;
}

export interface AuthHandlers {
  /** Current access token (in memory only). */
  getToken: () => string | null;
  /** Refreshes the session via the HttpOnly refresh cookie; returns the new token or null. */
  refresh: () => Promise<string | null>;
}

let authHandlers: AuthHandlers | null = null;

/** Called by AuthProvider so every service call carries the user's bearer token. */
export function configureApiAuth(handlers: AuthHandlers | null): void {
  authHandlers = handlers;
}

export class ApiClient {
  private readonly baseUrl: string;

  constructor(baseUrl?: string) {
    this.baseUrl = (baseUrl || process.env.NEXT_PUBLIC_API_URL || '').replace(/\/+$/, '');
  }

  public async request<T>(endpoint: string, options: RequestOptions = {}): Promise<T> {
    const url = `${this.baseUrl}${endpoint.startsWith('/') ? endpoint : `/${endpoint}`}`;
    const timeout = options.timeoutMs ?? 30_000;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    const headers = new Headers(options.headers);
    if (!headers.has('Accept')) {
      headers.set('Accept', 'application/json, application/problem+json');
    }
    const token = options.token !== undefined ? options.token : (authHandlers?.getToken() ?? null);
    if (token) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    const onUnauthorized =
      options.onUnauthorized ??
      (options.token === undefined && authHandlers ? authHandlers.refresh : undefined);

    try {
      const fetchInit: RequestInit = {
        headers,
        signal: options.signal || controller.signal,
      };

      if (options.method !== undefined) fetchInit.method = options.method;
      if (options.body !== undefined && options.body !== null) fetchInit.body = options.body;
      if (options.cache !== undefined) fetchInit.cache = options.cache;
      if (options.credentials !== undefined) fetchInit.credentials = options.credentials;
      if (options.integrity !== undefined) fetchInit.integrity = options.integrity;
      if (options.keepalive !== undefined) fetchInit.keepalive = options.keepalive;
      if (options.mode !== undefined) fetchInit.mode = options.mode;
      if (options.redirect !== undefined) fetchInit.redirect = options.redirect;
      if (options.referrer !== undefined) fetchInit.referrer = options.referrer;
      if (options.referrerPolicy !== undefined) fetchInit.referrerPolicy = options.referrerPolicy;

      const response = await fetch(url, fetchInit);

      clearTimeout(timeoutId);

      // Handle 401 Unauthorized with token refresh retry if handler provided
      if (response.status === 401 && onUnauthorized) {
        const newToken = await onUnauthorized();
        if (newToken) {
          headers.set('Authorization', `Bearer ${newToken}`);
          const retryOptions: RequestOptions = {
            ...options,
            token: newToken,
          };
          retryOptions.onUnauthorized = async () => null;
          return this.request<T>(endpoint, retryOptions);
        }
      }

      if (!response.ok) {
        let problem: ProblemDetails;
        try {
          problem = await response.json();
        } catch {
          problem = {
            type: 'urn:sug:error:http',
            title: response.statusText || 'HTTP Error',
            status: response.status,
            detail: `Server returned status ${response.status}`,
          };
        }
        throw new ApiError(response.status, problem);
      }

      if (response.status === 204) {
        return undefined as unknown as T;
      }

      return (await response.json()) as T;
    } catch (err: unknown) {
      clearTimeout(timeoutId);
      if (err instanceof ApiError) throw err;

      if ((err as { name?: string }).name === 'AbortError') {
        throw new ApiError(408, {
          type: 'urn:sug:error:timeout',
          title: 'Request Timeout',
          status: 408,
          detail: `Request to ${endpoint} timed out after ${timeout}ms`,
        });
      }

      throw new ApiError(500, {
        type: 'urn:sug:error:network',
        title: 'Network Error',
        status: 500,
        detail: err instanceof Error ? err.message : 'Failed to connect to gateway',
      });
    }
  }

  public get<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    const opts: RequestOptions = { ...options, method: 'GET' };
    return this.request<T>(endpoint, opts);
  }

  public put<T>(endpoint: string, body?: unknown, options?: RequestOptions): Promise<T> {
    const headers = new Headers(options?.headers);
    if (body !== undefined && !headers.has('Content-Type'))
      headers.set('Content-Type', 'application/json');
    const reqOptions: RequestOptions = { ...options, method: 'PUT', headers };
    if (body !== undefined) reqOptions.body = JSON.stringify(body);
    return this.request<T>(endpoint, reqOptions);
  }

  public delete<T>(endpoint: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(endpoint, { ...options, method: 'DELETE' });
  }

  public post<T>(endpoint: string, body?: unknown, options?: RequestOptions): Promise<T> {
    const headers = new Headers(options?.headers);
    if (body !== undefined && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    const reqOptions: RequestOptions = {
      ...options,
      method: 'POST',
      headers,
    };
    if (body !== undefined) {
      reqOptions.body = JSON.stringify(body);
    }
    return this.request<T>(endpoint, reqOptions);
  }
}

export const apiClient = new ApiClient();

/** Downloads an authenticated attachment (CSV/JSON export) and saves it through the browser. */
export async function downloadAttachment(endpoint: string, fallbackName: string): Promise<void> {
  const base = (process.env.NEXT_PUBLIC_API_URL || '').replace(/\/+$/, '');
  const doFetch = (tok: string | null) =>
    fetch(`${base}${endpoint}`, { headers: tok ? { Authorization: `Bearer ${tok}` } : {} });
  let res = await doFetch(authHandlers?.getToken() ?? null);
  if (res.status === 401 && authHandlers) {
    const t = await authHandlers.refresh();
    if (t) res = await doFetch(t);
  }
  if (!res.ok) {
    let problem: ProblemDetails;
    try {
      problem = (await res.json()) as ProblemDetails;
    } catch {
      problem = {
        type: 'urn:sug:error:http',
        title: 'Download failed',
        status: res.status,
        detail: `HTTP ${res.status}`,
      };
    }
    throw new ApiError(res.status, problem);
  }
  const disposition = res.headers.get('content-disposition') ?? '';
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = match?.[1] ?? fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Human-readable message for any error thrown by the API layer. */
export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return problemMessage(err.status, err.problem, err.message);
  return describeError(err, 'Unexpected error');
}
