/**
 * Single wired SDK instance for the console.
 *
 * The session persists to localStorage so a reload keeps the user
 * signed in; refresh rotation is transparent through the transport's
 * 401 retry hook. Same-origin deployment (dev proxy or the server's
 * static mount) keeps CORS out of the picture entirely.
 *
 * Login is an OIDC authorization-code round-trip: the console holds no
 * login form, it redirects to the server's end-user page and adopts
 * the returned tokens via the /console/callback route (see auth/oidc).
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

export const session = new SessionManager({
  baseUrl: '',
  store: localStorageStore,
});

export const client = new CimClient({ baseUrl: '', session });
