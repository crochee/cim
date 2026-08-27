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

  it('sends the password grant with client credentials and scope', async () => {
    enqueue(200, tokenResponse());
    await client.tokens.password({
      username: 'admin',
      password: 'pw',
      client_id: 'cid',
      client_secret: 'cs',
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('password');
    expect(body.get('username')).toBe('admin');
    expect(body.get('scope')).toContain('offline_access');
    expect(body.get('nonce')).toMatch(/^[0-9a-f-]{36}$/);
    expect(body.get('client_id')).toBe('cid');
    expect(body.get('client_secret')).toBe('cs');
  });

  it('sends the refresh grant with client credentials', async () => {
    enqueue(200, tokenResponse());
    await client.tokens.refresh({
      refresh_token: 'rt',
      client_id: 'cid',
      client_secret: 'cs',
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('rt');
    expect(body.get('client_id')).toBe('cid');
    expect(body.get('client_secret')).toBe('cs');
  });

  it('sends the exchange grant with narrowing fields', async () => {
    enqueue(200, tokenResponse());
    await client.tokens.exchange('jwt', {
      account: ['a1', 'a2'],
      permission: 'crn:iam:user:get',
      duration_seconds: 900,
    });

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe(
      'urn:ietf:params:oauth:grant-type:token-exchange',
    );
    expect(body.get('account')).toBe('a1 a2');
    expect(body.get('permission')).toBe('crn:iam:user:get');
    expect(body.get('duration_seconds')).toBe('900');
  });

  it('sends jwt-bearer assertions for federation', async () => {
    enqueue(200, {
      access_token: 's',
      token_type: 'bearer',
      expires_in: 3600,
      access_key_id: 'AS' + 'x'.repeat(20),
      secret_access_key: 'k'.repeat(40),
    });
    await client.tokens.jwtBearer('assert');

    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('urn:ietf:params:oauth:grant-type:jwt-bearer');
    expect(body.get('assertion')).toBe('assert');
  });

  it('hits /v1/internal/token for service accounts', async () => {
    enqueue(200, { access_token: 't', token_type: 'bearer', expires_in: 1800 });
    await client.tokens.internalToken({ client_id: 'sa1', client_secret: 'sec' });

    expect(calls[0]!.url.pathname).toBe('/v1/internal/token');
    const body = new URLSearchParams(String(calls[0]!.init.body));
    expect(body.get('grant_type')).toBe('client_credentials');
  });
});

describe('SessionManager', () => {
  it('stores the session after password login and rotates on refresh', async () => {
    const store = new MemorySessionStore();
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      store,
      clientId: 'cid',
      clientSecret: 'cs',
    });

    enqueue(200, tokenResponse());
    await session.loginPassword('admin', 'pw');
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

    const body = new URLSearchParams(String(calls[1]!.init.body));
    expect(body.get('grant_type')).toBe('refresh_token');
    expect(body.get('refresh_token')).toBe('rt');
    expect(body.get('client_id')).toBe('cid');
    expect(body.get('client_secret')).toBe('cs');
  });

  it('collapses concurrent refreshes into one request', async () => {
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      clientId: 'cid',
      clientSecret: 'cs',
    });
    enqueue(200, tokenResponse());
    await session.loginPassword('u', 'p');

    const state = session.state_snapshot()!;
    state.expiresAt = Date.now() - 1000;

    enqueue(200, tokenResponse({ access_token: 'at3' }));
    const [a, b] = await Promise.all([
      session.forceRefresh(),
      session.forceRefresh(),
    ]);
    expect(a.accessToken).toBe('at3');
    expect(b.accessToken).toBe('at3');
    // login + exactly one refresh
    expect(calls.length).toBe(2);
  });

  it('clears state on logout', async () => {
    const store = new MemorySessionStore();
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      store,
      clientId: 'cid',
      clientSecret: 'cs',
    });
    enqueue(200, tokenResponse());
    await session.loginPassword('u', 'p');

    await session.logout();
    expect(store.load()).toBeUndefined();
    expect(await session.getAccessToken()).toBeUndefined();
  });

  it('drives the client 401 refresh-and-replay path', async () => {
    const session = new SessionManager({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      clientId: 'cid',
      clientSecret: 'cs',
    });
    const wired = new CimClient({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      session,
    });

    enqueue(200, tokenResponse({ access_token: 'dead' }));
    await session.loginPassword('u', 'p');
    // Simulate server-side revocation of the access token.
    const state = session.state_snapshot()!;
    state.expiresAt = Date.now() + 600_000;

    enqueue(401, { code: '1010003', message: 'revoked' });
    enqueue(200, tokenResponse({ access_token: 'alive' }));
    enqueue(200, { data: [{ id: 'r1' }], limit: 20, offset: 0 });

    const roles = await wired.roles.list();
    expect(roles.data[0]?.id).toBe('r1');
    // stale call, refresh, retry
    expect(calls.length).toBe(4);
    const retryAuth = new Headers(calls[3]!.init.headers).get('Authorization');
    expect(retryAuth).toBe('Bearer alive');
  });
});