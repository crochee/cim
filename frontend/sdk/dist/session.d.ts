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
    store?: SessionStore;
    /** Refresh this many ms before actual expiry. Default 30s. */
    refreshMarginMs?: number;
    /** Called after every successful (re)login or logout for host-side persistence. */
    onStateChange?: ((state: SessionState | undefined) => void) | undefined;
}
/**
 * Owns the access/refresh token pair for one principal. The OAuth
 * client registry is retired: the password grant authenticates the
 * user alone, so the manager carries no client credentials.
 */
export declare class SessionManager {
    private readonly http;
    private readonly store;
    private readonly refreshMarginMs;
    private readonly onStateChange;
    private state;
    private refreshing;
    constructor(options: SessionOptions);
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
    /**
     * Best-effort RFC 7009 revocation: POST the refresh token to /revoke
     * so the session dies server-side too (not just locally — otherwise it
     * stays valid up to its 7d expiry). All errors are swallowed, then the
     * local state is cleared exactly as `logout` does.
     */
    revoke(): Promise<void>;
    logout(): Promise<void>;
    private doRefresh;
}
