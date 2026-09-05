import { CimError } from './error.js';
import { Http } from './http.js';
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
export class MemorySessionStore implements SessionStore {
  private state: SessionState | undefined;

  load(): SessionState | undefined {
    return this.state;
  }

  save(state: SessionState | undefined): void {
    this.state = state;
  }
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
export class SessionManager {
  private readonly http: Http;
  private readonly store: SessionStore;
  private readonly refreshMarginMs: number;
  private readonly activeRefreshIntervalMs: number;
  private readonly onStateChange: ((state: SessionState | undefined) => void) | undefined;
  private state: SessionState | undefined;
  private refreshing: Promise<SessionState> | undefined;
  private activeTimer: IntervalHandle | undefined;

  constructor(options: SessionOptions) {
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
  async restore(): Promise<SessionState | undefined> {
    if (this.state === undefined) {
      this.state = await this.store.load();
    }
    return this.state;
  }

  state_snapshot(): SessionState | undefined {
    return this.state;
  }

  async getAccessToken(): Promise<string | undefined> {
    const state = await this.restore();
    if (state === undefined) return undefined;
    if (state.expiresAt - Date.now() <= this.refreshMarginMs) {
      try {
        return (await this.forceRefresh()).accessToken;
      } catch {
        // Refresh failed (revoked/expired refresh token): surface the
        // stale token and let the API 401 drive the logout path.
        return state.accessToken;
      }
    }
    return state.accessToken;
  }

  /** Single-flight refresh; throws when the refresh token is dead. */
  async forceRefresh(): Promise<SessionState> {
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
  async adopt(response: TokenResponse, subject?: string): Promise<SessionState> {
    const next: SessionState = {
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
  async revoke(): Promise<void> {
    const refreshToken = (await this.restore())?.refreshToken;
    if (refreshToken !== undefined) {
      try {
        await this.http.postForm('/revoke', {
          token: refreshToken,
          token_type_hint: 'refresh_token',
        });
      } catch {
        // Offline / server restart / already-revoked: logout regardless.
      }
    }
    this.stop();
    this.state = undefined;
    await this.store.save(undefined);
    this.onStateChange?.(undefined);
  }

  async logout(): Promise<void> {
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
  start(): void {
    if (this.activeTimer !== undefined) return;
    if (this.activeRefreshIntervalMs <= 0) return;
    this.activeTimer = setInterval(() => {
      void this.tickRefresh();
    }, this.activeRefreshIntervalMs);
    // Node default keeps the event loop alive on intervals; unref so the
    // timer does not pin a shutting-down process.
    this.activeTimer.unref?.();
  }

  stop(): void {
    if (this.activeTimer !== undefined) {
      clearInterval(this.activeTimer);
      this.activeTimer = undefined;
    }
  }

  private async tickRefresh(): Promise<void> {
    const state = this.state;
    if (state?.refreshToken === undefined) return;
    if (state.expiresAt - Date.now() > this.refreshMarginMs) return;
    try {
      await this.forceRefresh();
    } catch {
      // Refresh failure (revoked/expired): leave the timer running — it
      // will retry on the next tick, and any caller that hits the API in
      // the meantime will get a 401 that drives the logout path.
    }
  }

  private async doRefresh(refreshToken: string): Promise<SessionState> {
    const form: Record<string, string> = {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    };
    // A 400 "refresh token has already been used" (rotation reuse window)
    // or 401 both mean the session is dead — propagate so callers logout.
    const response = await this.http.postForm<TokenResponse>('/token', form);
    const subject = this.state?.subject;
    const next: SessionState = {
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