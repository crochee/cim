/**
 * Single wired SDK instance for the console.
 *
 * The session persists to localStorage so a reload keeps the user
 * signed in; refresh rotation is transparent through the transport's
 * 401 retry hook. Same-origin deployment (dev proxy or the server's
 * static mount) keeps CORS out of the picture entirely.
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

/** OAuth client credentials, remembered between logins (last one wins). */
const CLIENT_KEY = 'cim.client';

export const clientCredentials = {
  load(): { clientId: string; clientSecret: string } {
    const raw = localStorage.getItem(CLIENT_KEY);
    if (raw === null) return { clientId: '', clientSecret: '' };
    try {
      const parsed = JSON.parse(raw) as { clientId?: string; clientSecret?: string };
      return { clientId: parsed.clientId ?? '', clientSecret: parsed.clientSecret ?? '' };
    } catch {
      return { clientId: '', clientSecret: '' };
    }
  },
  save(clientId: string, clientSecret: string): void {
    localStorage.setItem(CLIENT_KEY, JSON.stringify({ clientId, clientSecret }));
  },
};

const remembered = clientCredentials.load();

export const session = new SessionManager({
  baseUrl: '',
  ...(remembered.clientId ? { clientId: remembered.clientId } : {}),
  ...(remembered.clientSecret ? { clientSecret: remembered.clientSecret } : {}),
  store: localStorageStore,
});

export const client = new CimClient({ baseUrl: '', session });
