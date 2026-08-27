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
 * Owns the access/refresh token pair for one principal. Caller-supplied
 * client credentials identify the SDK host to cim; rotate them via
 * [`setClientCredentials`] on rotation events.
 */
export class SessionManager {
    http;
    store;
    refreshMarginMs;
    onStateChange;
    clientCredentials;
    state;
    refreshing;
    constructor(options) {
        this.http = new Http({
            baseUrl: options.baseUrl,
            ...(options.fetch ? { fetch: options.fetch } : {}),
        });
        this.store = options.store ?? new MemorySessionStore();
        this.refreshMarginMs = options.refreshMarginMs ?? 30_000;
        this.onStateChange = options.onStateChange;
        this.clientCredentials = {
            client_id: options.clientId,
            client_secret: options.clientSecret,
        };
    }
    /**
     * Update the OAuth client credentials used by login/refresh grants.
     * The console calls this right before `loginPassword` so a freshly
     * typed pair is used even when the session was constructed earlier.
     */
    setClientCredentials(clientId, clientSecret) {
        this.clientCredentials = { client_id: clientId, client_secret: clientSecret };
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
    /** Password-grant login (the console flow). Stores the new session. */
    async loginPassword(username, password) {
        const form = {
            grant_type: 'password',
            username,
            password,
            scope: 'openid profile email offline_access',
            nonce: randomUuid(),
            client_id: this.clientCredentials.client_id,
            client_secret: this.clientCredentials.client_secret,
        };
        const response = await this.http.postForm('/token', form);
        return this.adopt(response, username);
    }
    /** Adopt any externally obtained TokenResponse (exchange, federation…). */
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
    async logout() {
        this.state = undefined;
        await this.store.save(undefined);
        this.onStateChange?.(undefined);
    }
    async doRefresh(refreshToken) {
        const form = {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            client_id: this.clientCredentials.client_id,
            client_secret: this.clientCredentials.client_secret,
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
function randomUuid() {
    const globalCrypto = globalThis.crypto;
    if (globalCrypto?.randomUUID)
        return globalCrypto.randomUUID();
    // Node >= 19 exposes WebCrypto on globalThis; older runtimes fall back
    // to Math.random, which is fine for a nonce (it never gates security).
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
        const r = (Math.random() * 16) | 0;
        const v = c === 'x' ? r : (r & 0x3) | 0x8;
        return v.toString(16);
    });
}
//# sourceMappingURL=session.js.map