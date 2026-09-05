import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { client, session } from '../sdk';
import { isUnauthorized } from '@cim/sdk';
import type { SessionState } from '@cim/sdk';
import { exchangeAuthorizationCode } from './oidc';

interface AuthContextValue {
  state: SessionState | undefined;
  ready: boolean;
  logout: () => Promise<void>;
  /**
   * Finish an authorization-code round-trip: exchange the callback
   * code (PKCE) for tokens and adopt the session. Returns false when
   * the state does not match a pending flow — the caller restarts
   * login.
   */
  completeLogin: (code: string, state: string) => Promise<boolean>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState | undefined>(undefined);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      await session.restore();
      if (cancelled) return;
      setState(session.state_snapshot());
      setReady(true);
      // Background refresh timer: with 15min access tokens, the user
      // will go inactive (no fetches → no lazy refresh) long before
      // expiry. The active timer polls every 30s and refreshes
      // within `refreshMarginMs` of expiry. `logout` / `revoke`
      // already clear it on the SDK side.
      session.start();
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Global 401 sentinel: a dead refresh token (rotation reuse, server
  // restart) lands here via the transport's retry hook and drops the
  // session, bouncing the user to the server login page exactly once.
  useEffect(() => {
    const off = onUnauthorized(() => setState(undefined));
    return off;
  }, []);

  const completeLogin = useCallback(
    async (code: string, state: string): Promise<boolean> => {
      const next = await exchangeAuthorizationCode(code, state);
      if (next !== undefined) {
        setState(next);
        session.start();
      }
      return next !== undefined;
    },
    [],
  );

  const logout = useCallback(async () => {
    try {
      await session.revoke();
    } catch {
      // Revocation is best-effort; logout must never fail.
    }
    await session.logout();
    setState(undefined);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ state, ready, logout, completeLogin }),
    [state, ready, logout, completeLogin],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (ctx === undefined) {
    throw new Error('useAuth must be used inside <AuthProvider>');
  }
  return ctx;
}

// The SDK session surfaces refresh failures by throwing from
// `getAccessToken`; pages call `withAuth` around their fetches so any
// unauthorized error clears the session app-wide.
const unauthorizedListeners = new Set<() => void>();

export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

export async function withAuth<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (cause) {
    if (isUnauthorized(cause)) {
      for (const listener of unauthorizedListeners) {
        listener();
      }
    }
    throw cause;
  }
}

export { client };
