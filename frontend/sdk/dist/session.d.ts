import type { TokenResponse } from './types.js';
/** Serialized session — persist wherever the host app keeps state. */
export interface SessionState {
    accessToken: string;
    /** Opaque refresh token (JSON string); absent for token-type sessions. */
    refreshToken?: string;
    /** Access-token expiry, epoch ms. */
    expiresAt: number;
    /** Login identity (decoded id_token subject or username). */
    subject?: string;
}
export interface SessionStore {
    load(): SessionState | undefined | Promise<SessionState | undefined>;
    save(state: SessionState | undefined): void | Promise<void>;
}
/** In-memory store — the default when no persistence is wired. */
export declare class MemorySessionStore implements SessionStore {
    private state;
    load(): SessionState | undefined;
    save(state: SessionState | undefined): void;
}
export interface SessionOptions {
    /** Server origin, e.g. `http://localhost:30050` (same-origin: `''`). */
    baseUrl: string;
    /** Injectable fetch (tests, proxies). */
    fetch?: typeof fetch;
    /** Client credentials for the refresh grant; optional if the token endpoint is open. */
    clientId?: string;
    clientSecret?: string;
    store?: SessionStore;
    /** Refresh this many ms before actual expiry. Default 30s. */
    refreshMarginMs?: number;
    /** Called after every successful (re)login or logout for host-side persistence. */
    onStateChange?: ((state: SessionState | undefined) => void) | undefined;
}
/**
 * Owns the access/refresh token pair for one principal.
 *
 * - `getAccessToken()` returns a non-expired token, transparently
 *   refreshing when inside the skew margin.
 * - `forceRefresh()` backs the transport's 401 retry: an access token
 *   revoked server-side still refreshes cleanly if the refresh token
 *   lives.
 * - Concurrent refreshes share one in-flight promise, so a page issuing
 *   ten parallel list calls after expiry performs exactly one refresh.
 */
export declare class SessionManager {
    private readonly http;
    private readonly store;
    private readonly refreshMarginMs;
    private readonly onStateChange;
    private clientCredentials?;
    private state;
    private refreshing;
    constructor(options: SessionOptions);
    /**
     * Update the OAuth client credentials used by login/refresh grants.
     * The console calls this right before `loginPassword` so a freshly
     * typed pair is used even when the session was constructed earlier.
     */
    setClientCredentials(clientId: string | undefined, clientSecret: string | undefined): void;
    /** Restore a persisted session. Call once before first use. */
    restore(): Promise<SessionState | undefined>;
    state_snapshot(): SessionState | undefined;
    getAccessToken(): Promise<string | undefined>;
    /** Single-flight refresh; throws when the refresh token is dead. */
    forceRefresh(): Promise<SessionState>;
    /** Password-grant login (the console flow). Stores the new session. */
    loginPassword(username: string, password: string): Promise<SessionState>;
    /** Adopt any externally obtained TokenResponse (exchange, federation…). */
    adopt(response: TokenResponse, subject?: string): Promise<SessionState>;
    logout(): Promise<void>;
    private doRefresh;
}
