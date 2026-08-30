import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CimClient, MemorySessionStore, SessionManager } from '../src/index.js';

type Call = { url: URL; init: RequestInit };

let calls: Call[];
let responses: (() => Response)[];

function enqueue(status: number, body: unknown) {
  responses.push(
    () =>
      new Response(body === undefined ? null : JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      }),
  );
}

const fetchMock = vi.fn(async (url: URL, init: RequestInit) => {
  calls.push({ url, init });
  const producer = responses.shift();
  if (producer === undefined) throw new Error('no queued response');
  return producer();
});

beforeEach(() => {
  calls = [];
  responses = [];
  fetchMock.mockClear();
});

function tokenResponse(overrides: Record<string, unknown> = {}) {
  return {
    access_token: 'at',
    token_type: 'bearer',
    expires_in: 3600,
    refresh_token: 'rt',
    ...overrides,
  };
}

describe('TokenEndpoint', () => {
  const client = new CimClient({
    baseUrl: 'http://x',
    fetch: fetchMock as unknown as typeof fetch,
  });

  it('sends the refresh grant without client credentials', async () => {
    enqueue(200, tokenResponse());
    await client.tokens.refresh({
      refresh_token: 'rt',
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('rt');
    expect(body.get('client_id')).toBeNull();
    expect(body.get('client_secret')).toBeNull();
  });

  it('sends the authorization-code grant with PKCE', async () => {
    enqueue(200, tokenResponse());
    await client.tokens.authorizationCode({
      client_id: 'cim',
      code: 'c1',
      redirect_uri: 'http://localhost:3000/callback',
      code_verifier: 'v1',
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('client_id')).toBe('cim');
    expect(body.get('code')).toBe('c1');
    expect(body.get('redirect_uri')).toBe('http://localhost:3000/callback');
    expect(body.get('code_verifier')).toBe('v1');
    // The client registry is retired: no client secret on the wire.
    expect(body.get('client_secret')).toBeNull();
  });

  it('sends jwt-bearer assertions for federation', async () => {
    enqueue(200, {
      access_token: 's',
      token_type: 'bearer',
      expires_in: 3600,
    });
    await client.tokens.jwtBearer('assert');

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('urn:ietf:params:oauth:grant-type:jwt-bearer');
    expect(body.get('assertion')).toBe('assert');
  });

  it('sends RFC 8693 token exchanges for cross-account role assumption', async () => {
    enqueue(200, {
      access_token: 's',
      token_type: 'bearer',
      expires_in: 900,
    });
    await client.tokens.tokenExchange({
      subject_token: 'live-token',
      audience: '42',
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe(
      'urn:ietf:params:oauth:grant-type:token-exchange',
    );
    expect(body.get('subject_token')).toBe('live-token');
    expect(body.get('subject_token_type')).toBe(
      'urn:ietf:params:oauth:token-type:access_token',
    );
    expect(body.get('audience')).toBe('42');
  });

  it('sends client_credentials to /token for service accounts', async () => {
    enqueue(200, { access_token: 't', token_type: 'bearer', expires_in: 1800 });
    await client.tokens.clientCredentials({ client_id: 'sa1', client_secret: 'sec' });

    expect(calls[0]!.url.pathname).toBe('/token');
    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('client_credentials');
  });
});

describe('SessionManager', () => {
  it('stores the adopted session and rotates on refresh', async () => {
    const store = new MemorySessionStore();
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      store,
    });

    await session.adopt(tokenResponse(), 'admin');
    expect(store.load()?.accessToken).toBe('at');
    expect(store.load()?.refreshToken).toBe('rt');

    // Force expiry so the next getAccessToken triggers a refresh.
    const state = store.load()!;
    state.expiresAt = Date.now() - 1000;
    store.save(state);
    await session.restore();

    enqueue(200, tokenResponse({ access_token: 'at2', refresh_token: 'rt2' }));
    const token = await session.getAccessToken();
    expect(token).toBe('at2');
    expect(store.load()?.refreshToken).toBe('rt2');

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('rt');
    expect(body.get('client_id')).toBeNull();
    expect(body.get('client_secret')).toBeNull();
  });

  it('collapses concurrent refreshes into one request', async () => {
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
    });
    await session.adopt(tokenResponse(), 'u');

    const state = session.state_snapshot()!;
    state.expiresAt = Date.now() - 1000;

    enqueue(200, tokenResponse({ access_token: 'at3' }));
    const [a, b] = await Promise.all([
      session.forceRefresh(),
      session.forceRefresh(),
    ]);
    expect(a.accessToken).toBe('at3');
    expect(b.accessToken).toBe('at3');
    // adopt performs no network call — exactly one refresh request.
    expect(calls.length).toBe(1);
  });

  it('clears state on logout', async () => {
    const store = new MemorySessionStore();
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      store,
    });
    await session.adopt(tokenResponse(), 'u');

    await session.logout();
    expect(store.load()).toBeUndefined();
    expect(await session.getAccessToken()).toBeUndefined();
  });

  it('drives the client 401 refresh-and-replay path', async () => {
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
    });
    const wired = new CimClient({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      session,
    });

    await session.adopt(tokenResponse({ access_token: 'dead' }), 'u');
    // Simulate server-side revocation of the access token.
    const state = session.state_snapshot()!;
    state.expiresAt = Date.now() + 600_000;

    enqueue(401, { code: '1010003', message: 'revoked' });
    enqueue(200, tokenResponse({ access_token: 'alive' }));
    enqueue(200, { data: [{ id: 'r1' }], limit: 20, offset: 0 });

    const roles = await wired.roles.list();
    expect(roles.data[0]?.id).toBe('r1');
    // stale call, refresh, retry
    expect(calls.length).toBe(3);
    const retryAuth = new Headers(calls[2]!.init.headers).get('Authorization');
    expect(retryAuth).toBe('Bearer alive');
  });
});