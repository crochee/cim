/**
 * OIDC authorization-code login for the console.
 *
 * The console has no login form: when a session is missing, the router
 * redirects the browser to `/authorize` (the server's OP surface),
 * which forwards to the end-user login page rendered from the
 * `oidc_provider` table. The callback route exchanges the returned
 * code (PKCE) for the access/refresh pair.
 *
 * The client registry is retired: `client_id` is fixed to the self
 * provider name 'cim' and no client secret is ever sent.
 */

const PENDING_KEY = 'cim.oauth';
const SELF_PROVIDER_CLIENT_ID = 'cim';
const SCOPE = 'openid profile email groups offline_access';
const CODE_CHALLENGE_METHOD = 'S256';

import { client, session } from '../sdk';
import type { SessionState } from '@cim/sdk';

export interface PendingAuth {
  state: string;
  verifier: string;
  redirectUri: string;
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

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomVerifier(): string {
  // RFC 7636: 43–128 chars. 64 random bytes → 86 base64url chars.
  const bytes = new Uint8Array(64);
  globalThis.crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function sha256Challenge(verifier: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(verifier),
  );
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * Where the OP redirects after login — the console's callback route.
 * Distinct from the server-owned `/callback` (the OIDC form post
 * target), so the post-login redirect lands on the SPA, not the OP.
 */
export function redirectUri(): string {
  return `${window.location.origin}/console/callback`;
}

/**
 * Build the `/authorize` URL for a fresh login round-trip and stash
 * the PKCE verifier (keyed by state) for the callback exchange.
 */
export async function buildAuthorizeUrl(): Promise<string> {
  const state = randomUuid();
  const nonce = randomUuid();
  const verifier = randomVerifier();
  const challenge = await sha256Challenge(verifier);
  const redirect = redirectUri();
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: SELF_PROVIDER_CLIENT_ID,
    redirect_uri: redirect,
    scope: SCOPE,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: CODE_CHALLENGE_METHOD,
  });
  const pending: PendingAuth = { state, verifier, redirectUri: redirect };
  sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending));
  return `/authorize?${params.toString()}`;
}

/**
 * Read and clear the pending authorize flow. Returns the flow only
 * when its state matches the callback's — a mismatch (stale or forged
 * callback) yields undefined and restarts the login.
 */
export function consumePending(state: string): PendingAuth | undefined {
  const raw = sessionStorage.getItem(PENDING_KEY);
  if (raw === null) return undefined;
  sessionStorage.removeItem(PENDING_KEY);
  try {
    const pending = JSON.parse(raw) as PendingAuth;
    return pending.state === state ? pending : undefined;
  } catch {
    return undefined;
  }
}

/** Send the browser to the server login page (fresh authorize round-trip). */
let redirecting = false;
export function redirectToLogin(): void {
  // StrictMode double-mounts effects in dev; the second navigation
  // would race the first's PKCE stash. Module state resets on every
  // page load, so this only collapses calls within one page.
  if (redirecting) return;
  redirecting = true;
  void buildAuthorizeUrl().then((url) => {
    window.location.assign(url);
  });
}

/** Decode the id_token payload to extract the numeric subject (the
 * user id). The console resolves the full profile row through this id
 * (`users.get(subject)`), so the session subject must be the `sub`
 * claim — human labels are display-only and live on the user row. */
export function subjectFromIdToken(idToken: string | undefined): string | undefined {
  if (idToken === undefined) return undefined;
  const payload = idToken.split('.')[1];
  if (payload === undefined) return undefined;
  try {
    const padded = payload.replace(/-/g, '+').replace(/_/g, '/');
    const json = JSON.parse(atob(padded + '='.repeat((4 - (padded.length % 4)) % 4)));
    // OIDC guarantees `sub`; fall back to the labels only when it is
    // missing so an odd token still yields a usable identity string.
    const sub = json.sub;
    if (typeof sub === 'string' && sub.length > 0) return sub;
    const label = json.preferred_username ?? json.name ?? json.email;
    return typeof label === 'string' && label.length > 0 ? label : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Exchange an authorization code and adopt the resulting session.
 * Single-flight per state: the callback route may run twice under
 * StrictMode, and both invocations must await the SAME exchange (the
 * code is single-use). Returns the adopted session, or undefined when
 * the state matches no pending flow.
 */
const pendingExchanges = new Map<string, Promise<SessionState | undefined>>();

export async function exchangeAuthorizationCode(
  code: string,
  state: string,
): Promise<SessionState | undefined> {
  const inflight = pendingExchanges.get(state);
  if (inflight !== undefined) return inflight;
  const pending = consumePending(state);
  if (pending === undefined) return undefined;
  const run = (async () => {
    try {
      const response = await client.tokens.authorizationCode({
        client_id: SELF_PROVIDER_CLIENT_ID,
        code,
        redirect_uri: pending.redirectUri,
        code_verifier: pending.verifier,
      });
      return await session.adopt(
        response,
        subjectFromIdToken(response.id_token),
      );
    } finally {
      pendingExchanges.delete(state);
    }
  })();
  pendingExchanges.set(state, run);
  return run;
}
