import { CimError } from './error.js';
import { Http } from './http.js';
/** In-memory store — the default when no persistence is wired. */
export class MemorySessionStore {
    state;
    load() {
        return this.state;
    }
    save(state) {
        this.state = state;
    }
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
export class SessionManager {
    http;
    store;
    refreshMarginMs;
    activeRefreshIntervalMs;
    onStateChange;
    state;
    refreshing;
    activeTimer;
    constructor(options) {
        this.http = new Http({
            baseUrl: options.baseUrl,
            ...(options.fetch ? { fetch: options.fetch } : {}),
        });
        this.store = options.store ?? new MemorySessionStore();
        this.refreshMarginMs = options.refreshMarginMs ?? 60_000;
        this.activeRefreshIntervalMs = options.activeRefreshIntervalMs ?? 30_000;
        this.onStateChange = options.onStateChange;
    }
    /** Restore a persisted session. Call once before first use. */
    async restore() {
        if (this.state === undefined) {
            this.state = await this.store.load();
        }
        return this.state;
    }
    state_snapshot() {
        return this.state;
    }
    async getAccessToken() {
        const state = await this.restore();
        if (state === undefined)
            return undefined;
        if (state.expiresAt - Date.now() <= this.refreshMarginMs) {
            try {
                return (await this.forceRefresh()).accessToken;
            }
            catch {
                // Refresh failed (revoked/expired refresh token): surface the
                // stale token and let the API 401 drive the logout path.
                return state.accessToken;
            }
        }
        return state.accessToken;
    }
    /** Single-flight refresh; throws when the refresh token is dead. */
    async forceRefresh() {
        const state = await this.restore();
        if (state?.refreshToken === undefined) {
            throw new CimError(401, { code: '1010003', message: 'no refresh token available' }, null);
        }
        this.refreshing ??= this.doRefresh(state.refreshToken).finally(() => {
            this.refreshing = undefined;
        });
        return this.refreshing;
    }
    /** Adopt any externally obtained TokenResponse (federation, …). */
    async adopt(response, subject) {
        const next = {
            accessToken: response.access_token,
            ...(response.refresh_token ? { refreshToken: response.refresh_token } : {}),
            expiresAt: Date.now() + response.expires_in * 1000,
            ...(subject !== undefined ? { subject } : {}),
        };
        this.state = next;
        await this.store.save(next);
        this.onStateChange?.(next);
        return next;
    }
    /**
     * Best-effort RFC 7009 revocation: POST the refresh token to /revoke
     * so the session dies server-side too (not just locally — otherwise it
     * stays valid up to its 7d expiry). All errors are swallowed, then the
     * local state is cleared exactly as `logout` does.
     */
    async revoke() {
        const refreshToken = (await this.restore())?.refreshToken;
        if (refreshToken !== undefined) {
            try {
                await this.http.postForm('/revoke', {
                    token: refreshToken,
                    token_type_hint: 'refresh_token',
                });
            }
            catch {
                // Offline / server restart / already-revoked: logout regardless.
            }
        }
        this.stop();
        this.state = undefined;
        await this.store.save(undefined);
        this.onStateChange?.(undefined);
    }
    async logout() {
        this.stop();
        this.state = undefined;
        await this.store.save(undefined);
        this.onStateChange?.(undefined);
    }
    /**
     * Start the background refresh scheduler. Safe to call multiple times —
     * a running timer is replaced. `stop()` clears it; `logout()` and
     * `revoke()` also stop it. The timer is a `setInterval` so JS runtimes
     * that do not allow timers (workers, Deno deploy) keep the lazy
     * `getAccessToken()` path as a fallback.
     */
    start() {
        if (this.activeTimer !== undefined)
            return;
        if (this.activeRefreshIntervalMs <= 0)
            return;
        this.activeTimer = setInterval(() => {
            void this.tickRefresh();
        }, this.activeRefreshIntervalMs);
        // Node default keeps the event loop alive on intervals; unref so the
        // timer does not pin a shutting-down process.
        this.activeTimer.unref?.();
    }
    stop() {
        if (this.activeTimer !== undefined) {
            clearInterval(this.activeTimer);
            this.activeTimer = undefined;
        }
    }
    async tickRefresh() {
        const state = this.state;
        if (state?.refreshToken === undefined)
            return;
        if (state.expiresAt - Date.now() > this.refreshMarginMs)
            return;
        try {
            await this.forceRefresh();
        }
        catch {
            // Refresh failure (revoked/expired): leave the timer running — it
            // will retry on the next tick, and any caller that hits the API in
            // the meantime will get a 401 that drives the logout path.
        }
    }
    async doRefresh(refreshToken) {
        const form = {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
        };
        // A 400 "refresh token has already been used" (rotation reuse window)
        // or 401 both mean the session is dead — propagate so callers logout.
        const response = await this.http.postForm('/token', form);
        const subject = this.state?.subject;
        const next = {
            accessToken: response.access_token,
            ...(response.refresh_token ? { refreshToken: response.refresh_token } : {}),
            expiresAt: Date.now() + response.expires_in * 1000,
            ...(subject !== undefined ? { subject } : {}),
        };
        this.state = next;
        await this.store.save(next);
        this.onStateChange?.(next);
        return next;
    }
}
//# sourceMappingURL=session.js.map