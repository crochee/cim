import type { TokenResponse } from './types.js';
/**
 * `setInterval`'s handle: `NodeJS.Timeout` under Node (ref/unref-able),
 * `number` under browsers. Naming the alias keeps both runtime flavours
 * consistent without coupling consumers to either name.
 */
export type IntervalHandle = ReturnType<typeof setInterval>;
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
    /**
     * Refresh this many ms before actual expiry (covers clock skew +
     * round-trip). Default 60s. Applies to both the lazy `getAccessToken`
     * path and the active-timer scheduler.
     */
    refreshMarginMs?: number;
    /**
     * Background scheduler cadence (ms). The timer polls expiry and refreshes
     * once per tick if the access token is within `refreshMarginMs` of
     * expiring. Default 30s. 0 or negative disables the active timer; the
     * lazy refresh on `getAccessToken` still runs.
     */
    activeRefreshIntervalMs?: number;
    /** Called after every successful (re)login or logout for host-side persistence. */
    onStateChange?: ((state: SessionState | undefined) => void) | undefined;
}
/**
 * Owns the access/refresh token pair for one principal. The OAuth
 * grant surface lives in `TokenEndpoint`; this manager handles the
 * local lifecycle — restore on boot, adopt a fresh pair, refresh
 * silently, post `/revoke` on logout, and survive 401s.
 *
 * Two refresh modes cooperate:
 * - **lazy**: every `getAccessToken()` checks the local `expiresAt`
 *   against `refreshMarginMs` and refreshes if within the window.
 * - **active** (opt-in via `start()`): a `setInterval` polls the
 *   same condition. Solves the "open the console, walk away, come
 *   back after the token's expired" case — without an active timer
 *   the lazy refresh only fires when the user makes a request.
 */
export declare class SessionManager {
    private readonly http;
    private readonly store;
    private readonly refreshMarginMs;
    private readonly activeRefreshIntervalMs;
    private readonly onStateChange;
    private state;
    private refreshing;
    private activeTimer;
    constructor(options: SessionOptions);
    /** Restore a persisted session. Call once before first use. */
    restore(): Promise<SessionState | undefined>;
    state_snapshot(): SessionState | undefined;
    getAccessToken(): Promise<string | undefined>;
    /** Single-flight refresh; throws when the refresh token is dead. */
    forceRefresh(): Promise<SessionState>;
    /** Adopt any externally obtained TokenResponse (federation, …). */
    adopt(response: TokenResponse, subject?: string): Promise<SessionState>;
    /**
     * Best-effort RFC 7009 revocation: POST the refresh token to /revoke
     * so the session dies server-side too (not just locally — otherwise it
     * stays valid up to its 7d expiry). All errors are swallowed, then the
     * local state is cleared exactly as `logout` does.
     */
    revoke(): Promise<void>;
    logout(): Promise<void>;
    /**
     * Start the background refresh scheduler. Safe to call multiple times —
     * a running timer is replaced. `stop()` clears it; `logout()` and
     * `revoke()` also stop it. The timer is a `setInterval` so JS runtimes
     * that do not allow timers (workers, Deno deploy) keep the lazy
     * `getAccessToken()` path as a fallback.
     */
    start(): void;
    stop(): void;
    private tickRefresh;
    private doRefresh;
}
