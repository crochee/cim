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

interface AuthContextValue {
  state: SessionState | undefined;
  ready: boolean;
  login: (username: string, password: string, clientId: string, clientSecret: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState | undefined>(undefined);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      await session.restore();
      if (!cancelled) {
        setState(session.state_snapshot());
        setReady(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Global 401 sentinel: a dead refresh token (rotation reuse, server
  // restart) lands here via the transport's retry hook and drops the
  // session, bouncing the user to the login page exactly once.
  useEffect(() => {
    const off = onUnauthorized(() => setState(undefined));
    return off;
  }, []);

  const login = useCallback(
    async (username: string, password: string, clientId: string, clientSecret: string) => {
      session.setClientCredentials(clientId, clientSecret);
      const next = await session.loginPassword(username, password);
      setState(next);
    },
    [],
  );

  const logout = useCallback(async () => {
    await session.logout();
    setState(undefined);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ state, ready, login, logout }),
    [state, ready, login, logout],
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
  } catch (err) {
    if (isUnauthorized(err)) {
      unauthorizedListeners.forEach((l) => l());
    }
    throw err;
  }
}

export { client };