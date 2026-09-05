import { CimError } from './error.js';

export type QueryValue = string | number | boolean | undefined;

export type FetchLike = typeof fetch;

/**
 * Extract the 32-hex trace id from a W3C `traceparent` response header
 * (`version-traceid-spanid-flags`). Returns null when the header is
 * missing or malformed.
 */
function traceIdFromTraceparent(headers: Headers): string | null {
  const traceparent = headers.get('traceparent');
  if (traceparent === null) return null;
  const parts = traceparent.split('-');
  if (parts.length !== 4) return null;
  const traceId = parts[1]!;
  return /^[0-9a-f]{32}$/.test(traceId) ? traceId : null;
}

interface RequestOptions {
  query?: Record<string, QueryValue> | undefined;
  json?: unknown;
  form?: Record<string, string> | undefined;
  auth?: boolean;
}

export interface HttpOptions {
  baseUrl: string;
  fetch?: FetchLike | undefined;
  getAccessToken?: (() => Promise<string | undefined>) | undefined;
  /**
   * Invoked once when an authenticated request answers 401. Return true
   * (e.g. the token was refreshed) to have the request retried exactly
   * once. Implements OAuth's "refresh and replay" without leaking retry
   * concerns into every resource client.
   */
  onUnauthorized?: (() => Promise<boolean>) | undefined;
}

/**
 * Minimal fetch transport: JSON bodies, bearer auth, query-string
 * serialization, `CimError` lifting for every non-2xx response, and a
 * single 401 → refresh → replay cycle.
 */
export class Http {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private readonly getAccessToken: () => Promise<string | undefined>;
  private readonly onUnauthorized: (() => Promise<boolean>) | undefined;

  constructor(options: HttpOptions) {
    // Same-origin default: an empty baseUrl in the browser means "this
    // origin" (dev proxy / server static mount); Node callers must pass
    // an absolute base.
    const fallback = (globalThis as { location?: { origin: string } }).location?.origin ?? '';
    this.baseUrl = (options.baseUrl || fallback).replace(/\/+$/, '');
    this.fetchImpl = options.fetch ?? fetch.bind(globalThis);
    this.getAccessToken = options.getAccessToken ?? (async () => undefined);
    this.onUnauthorized = options.onUnauthorized;
  }

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    let retried = false;
    for (;;) {
      const response = await this.fetchOnce(method, path, opts);
      if (response.ok || response.status !== 401) {
        return this.liftResponse<T>(response);
      }
      if (opts.auth && !retried && this.onUnauthorized) {
        retried = true;
        if (await this.onUnauthorized()) continue;
      }
      throw await this.liftError(response);
    }
  }

  private async fetchOnce(
    method: string,
    path: string,
    opts: RequestOptions,
  ): Promise<Response> {
    const url = new URL(this.baseUrl + path);
    for (const [key, value] of Object.entries(opts.query ?? {})) {
      if (value !== undefined) url.searchParams.set(key, String(value));
    }

    const headers: Record<string, string> = {};
    let body: string | undefined;
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.json);
    } else if (opts.form !== undefined) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(opts.form).toString();
    }
    if (opts.auth) {
      const token = await this.getAccessToken();
      if (token) headers['Authorization'] = `Bearer ${token}`;
    }

    const init: RequestInit = { method, headers };
    if (body !== undefined) init.body = body;
    return this.fetchImpl(url, init);
  }

  private async liftResponse<T>(response: Response): Promise<T> {
    if (!response.ok) throw await this.liftError(response);
    if (response.status === 204) return undefined as T;
    const text = await response.text();
    if (text.length === 0) return undefined as T;
    return JSON.parse(text) as T;
  }

  private async liftError(response: Response): Promise<CimError> {
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
    const traceId =
      typeof response.headers?.get === 'function' ? traceIdFromTraceparent(response.headers) : null;
    return new CimError(response.status, parsed, traceId);
  }

  get<T>(path: string, query?: Record<string, QueryValue>): Promise<T> {
    return this.request<T>('GET', path, { query, auth: true });
  }

  post<T>(path: string, json: unknown, query?: Record<string, QueryValue>): Promise<T> {
    return this.request<T>('POST', path, { json, query, auth: true });
  }

  put<T>(path: string, json: unknown): Promise<T> {
    return this.request<T>('PUT', path, { json, auth: true });
  }

  delete(path: string, json?: unknown): Promise<void> {
    const opts: RequestOptions = { auth: true };
    if (json !== undefined) opts.json = json;
    return this.request<void>('DELETE', path, opts);
  }

  /** Unauthenticated form POST (token endpoints). */
  postForm<T>(path: string, form: Record<string, string>): Promise<T> {
    return this.request<T>('POST', path, { form });
  }
}
