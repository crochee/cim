import type { QueryValue } from './http.js';
import type { Pagination } from './types.js';

/** Watch event envelope: externally-tagged enum on the SSE data line. */
export type WatchEvent<T> = { Add: T } | { Put: T } | { Delete: T };

export interface WatchHandlers<T> {
  onEvent(event: WatchEvent<T>): void;
  onError?(error: unknown): void;
}

export interface WatchOptions<T> extends WatchHandlers<T> {
  /** Aborting the signal closes the stream. */
  signal?: AbortSignal;
}

/**
 * SSE watch over a collection (`?watch=true`). Uses `EventSource` —
 * present in every browser and in Node ≥ 22. Returns the underlying
 * `EventSource` so callers can `close()` it.
 *
 * Note: `EventSource` cannot send the `Authorization` header, so watches
 * are only usable when the token rides a cookie or the deployment keeps
 * the API same-origin without strict auth on watch. Most consoles poll
 * instead; this helper exists for deployments that expose watches openly.
 */
export function watchCollection<T>(
  baseUrl: string,
  collection: string,
  params: Pagination | undefined,
  options: WatchOptions<T>,
): EventSource | undefined {
  const EventSourceCtor = globalThis.EventSource;
  if (EventSourceCtor === undefined) {
    options.onError?.(new Error('EventSource is not available in this runtime'));
    return undefined;
  }
  const url = new URL(baseUrl.replace(/\/+$/, '') + collection);
  url.searchParams.set('watch', 'true');
  for (const [key, value] of Object.entries((params ?? {}) as Record<string, QueryValue>)) {
    if (value !== undefined) url.searchParams.set(key, String(value));
  }
  const source = new EventSourceCtor(url.toString());
  source.onmessage = (message: MessageEvent) => {
    try {
      options.onEvent(JSON.parse(String(message.data)) as WatchEvent<T>);
    } catch (error) {
      options.onError?.(error);
    }
  };
  source.onerror = (event) => options.onError?.(event);
  options.signal?.addEventListener('abort', () => source.close());
  return source;
}
