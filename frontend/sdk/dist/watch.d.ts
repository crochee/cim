import type { Pagination } from './types.js';
/** Watch event envelope: externally-tagged enum on the SSE data line. */
export type WatchEvent<T> = {
    Add: T;
} | {
    Put: T;
} | {
    Delete: T;
};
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
export declare function watchCollection<T>(baseUrl: string, collection: string, params: Pagination | undefined, options: WatchOptions<T>): EventSource | undefined;
