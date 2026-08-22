import { CimError } from './error.js';
import { Http } from './http.js';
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
export class SessionManager {
  private readonly http: Http;
  private readonly store: SessionStore;
  private readonly refreshMarginMs: number;
  private readonly onStateChange: ((state: SessionState | undefined) => void) | undefined;
  private clientCredentials?: { client_id: string; client_secret: string } | undefined;
  private state: SessionState | undefined;
  private refreshing: Promise<SessionState> | undefined;

  constructor(options: SessionOptions) {
    this.http = new Http({
      baseUrl: options.baseUrl,
      ...(options.fetch ? { fetch: options.fetch } : {}),
    });
    this.store = options.store ?? new MemorySessionStore();
    this.refreshMarginMs = options.refreshMarginMs ?? 30_000;
    this.onStateChange = options.onStateChange;
    if (options.clientId !== undefined) {
      this.clientCredentials = {
        client_id: options.clientId,
        client_secret: options.clientSecret ?? '',
      };
    }
  }

  /**
   * Update the OAuth client credentials used by login/refresh grants.
   * The console calls this right before `loginPassword` so a freshly
   * typed pair is used even when the session was constructed earlier.
   */
  setClientCredentials(clientId: string | undefined, clientSecret: string | undefined): void {
    if (clientId === undefined || clientId.length === 0) {
      this.clientCredentials = undefined;
      return;
    }
    this.clientCredentials = {
      client_id: clientId,
      client_secret: clientSecret ?? '',
    };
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

  /** Password-grant login (the console flow). Stores the new session. */
  async loginPassword(username: string, password: string): Promise<SessionState> {
    const form: Record<string, string> = {
      grant_type: 'password',
      username,
      password,
      scope: 'openid profile email offline_access',
      nonce: randomUuid(),
    };
    if (this.clientCredentials) {
      form['client_id'] = this.clientCredentials.client_id;
      form['client_secret'] = this.clientCredentials.client_secret;
    }
    const response = await this.http.postForm<TokenResponse>('/token', form);
    return this.adopt(response, username);
  }

  /** Adopt any externally obtained TokenResponse (exchange, federation…). */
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

  async logout(): Promise<void> {
    this.state = undefined;
    await this.store.save(undefined);
    this.onStateChange?.(undefined);
  }

  private async doRefresh(refreshToken: string): Promise<SessionState> {
    const form: Record<string, string> = {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    };
    if (this.clientCredentials) {
      form['client_id'] = this.clientCredentials.client_id;
      form['client_secret'] = this.clientCredentials.client_secret;
    }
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

function randomUuid(): string {
  const globalCrypto = globalThis.crypto;
  if (globalCrypto?.randomUUID) return globalCrypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}
