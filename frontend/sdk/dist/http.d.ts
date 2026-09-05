export type QueryValue = string | number | boolean | undefined;
export type FetchLike = typeof fetch;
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
export declare class Http {
    private readonly baseUrl;
    private readonly fetchImpl;
    private readonly getAccessToken;
    private readonly onUnauthorized;
    constructor(options: HttpOptions);
    request<T>(method: string, path: string, opts?: RequestOptions): Promise<T>;
    private fetchOnce;
    private liftResponse;
    private liftError;
    get<T>(path: string, query?: Record<string, QueryValue>): Promise<T>;
    post<T>(path: string, json: unknown, query?: Record<string, QueryValue>): Promise<T>;
    put<T>(path: string, json: unknown): Promise<T>;
    delete(path: string, json?: unknown): Promise<void>;
    /** Unauthenticated form POST (token endpoints). */
    postForm<T>(path: string, form: Record<string, string>): Promise<T>;
}
export {};
