/**
 * Single wired SDK instance for the console.
 *
 * The session persists to localStorage so a reload keeps the user
 * signed in; refresh rotation is transparent through the transport's
 * 401 retry hook. Same-origin deployment (dev proxy or the server's
 * static mount) keeps CORS out of the picture entirely.
 *
 * OAuth client credentials are NOT persisted: every login asks for
 * them again so the user keeps possession of the secret at the cost of
 * re-typing the random string each session.
 */
import { CimClient, SessionManager, type SessionState } from '@cim/sdk';

const STORAGE_KEY = 'cim.session';

const localStorageStore = {
  load(): SessionState | undefined {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw === null) return undefined;
    try {
      return JSON.parse(raw) as SessionState;
    } catch {
      return undefined;
    }
  },
  save(state: SessionState | undefined): void {
    if (state === undefined) {
      localStorage.removeItem(STORAGE_KEY);
      return;
    }
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  },
};

// Placeholder pair: the real credentials are typed at login and
// applied via `session.setClientCredentials(...)` right before
// `loginPassword`. The SDK's constructor requires the pair up front
// (the server's grants are confidential-client-only), so the console
// satisfies it with empty strings that no grant would ever accept.
export const session = new SessionManager({
  baseUrl: '',
  clientId: '',
  clientSecret: '',
  store: localStorageStore,
});

export const client = new CimClient({ baseUrl: '', session });