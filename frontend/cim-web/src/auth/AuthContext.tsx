import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { client, clientCredentials, session } from '../sdk';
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
    // Restore any persisted session before the first render decisions.
    session.restore().then((restored) => {
      setState(restored);
      setReady(true);
    });
  }, []);

  // Global 401 sentinel: a dead refresh token (rotation reuse, server
  // restart) lands here via the transport's retry hook and drops the
  // session, bouncing the user to the login page exactly once.
  useEffect(() => {
    const onUnauthorized = (): void => {
      setState(undefined);
    };
    unauthorizedListeners.add(onUnauthorized);
    return () => {
      unauthorizedListeners.delete(onUnauthorized);
    };
  }, []);

  const login = useCallback(
    async (username: string, password: string, clientId: string, clientSecret: string) => {
      // Remember the OAuth client for the next visit; it identifies the
      // console itself, not a secret worth hiding from the user.
      clientCredentials.save(clientId, clientSecret);
      // The session was constructed before these were typed — apply them
      // so the password grant carries them.
      session.setClientCredentials(
        clientId.length > 0 ? clientId : undefined,
        clientSecret.length > 0 ? clientSecret : undefined,
      );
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
  const value = useContext(AuthContext);
  if (value === undefined) {
    throw new Error('useAuth must be used inside <AuthProvider>');
  }
  return value;
}

// The SDK session surfaces refresh failures by throwing from
// `getAccessToken`; pages call `guard` around their fetches so any
// unauthorized error clears the session app-wide.
const unauthorizedListeners = new Set<() => void>();

export async function withAuth<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (isUnauthorized(error)) {
      for (const listener of unauthorizedListeners) listener();
      await session.logout();
    }
    throw error;
  }
}

export { client };
