import { beforeEach, describe, expect, it, vi } from 'vitest';
import { CimClient, CimError, Http } from '../src/index.js';

type Call = {
  url: URL;
  init: RequestInit;
};

let calls: Call[];
let responses: (() => Response)[];

function enqueue(status: number, body: unknown, headers?: Record<string, string>) {
  responses.push(() => {
    const bodyText = body === null || body === undefined ? null : JSON.stringify(body);
    return new Response(bodyText, {
      status,
      headers: headers ?? { 'Content-Type': 'application/json' },
    });
  });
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

describe('Http', () => {
  it('serializes queries, omits undefined values, sends bearer tokens', async () => {
    const http = new Http({
      baseUrl: 'http://x:1/',
      fetch: fetchMock as unknown as typeof fetch,
      getAccessToken: async () => 'tok',
    });
    enqueue(200, { data: [], limit: 20 });

    await http.get('/apis/v1/users', { limit: 10, cursor: undefined, id: '7' });

    const { url, init } = calls[0]!;
    expect(url.pathname).toBe('/apis/v1/users');
    expect(url.searchParams.get('limit')).toBe('10');
    expect(url.searchParams.get('id')).toBe('7');
    expect(url.searchParams.has('cursor')).toBe(false);
    expect(new Headers(init.headers).get('Authorization')).toBe('Bearer tok');
  });

  it('lifts non-2xx into CimError with envelope fields', async () => {
    const http = new Http({ baseUrl: 'http://x', fetch: fetchMock as unknown as typeof fetch });
    enqueue(403, { code: '1010005', message: 'Forbidden. no' }, {
      traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
    });

    const error = await http.get('/apis/v1/users').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CimError);
    const cimError = error as CimError;
    expect(cimError.status).toBe(403);
    expect(cimError.code).toBe('1010005');
    expect(cimError.message).toBe('Forbidden. no');
    expect(cimError.traceId).toBe('0af7651916cd43dd8448eb211c80319c');
  });

  it('retries exactly once on 401 when onUnauthorized refreshes', async () => {
    let refreshed = false;
    const http = new Http({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      getAccessToken: async () => (refreshed ? 'new' : 'old'),
      onUnauthorized: async () => {
        refreshed = true;
        return true;
      },
    });
    enqueue(401, { code: '1010003', message: 'expired' });
    enqueue(200, { data: [1], limit: 20 });

    const result = await http.get<{ data: number[] }>('/apis/v1/roles');
    expect(result.data).toEqual([1]);
    expect(calls.length).toBe(2);
    expect(refreshed).toBe(true);
  });

  it('propagates the 401 when the refresh hook declines', async () => {
    const http = new Http({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
      onUnauthorized: async () => false,
    });
    enqueue(401, { code: '1010003', message: 'expired' });

    await expect(http.get('/apis/v1/roles')).rejects.toMatchObject({ status: 401 });
    expect(calls.length).toBe(1);
  });

  it('encodes form bodies as urlencoded', async () => {
    const http = new Http({ baseUrl: 'http://x', fetch: fetchMock as unknown as typeof fetch });
    enqueue(200, { access_token: 'a', token_type: 'bearer', expires_in: 60 });

    await http.postForm('/token', { grant_type: 'refresh_token', refresh_token: 'rt' });

    const { init } = calls[0]!;
    expect(new Headers(init.headers).get('Content-Type')).toBe(
      'application/x-www-form-urlencoded',
    );
    expect(String(init.body)).toBe('grant_type=refresh_token&refresh_token=rt');
  });
});

describe('resources', () => {
  it('routes CRUD to the right paths with encoded ids', async () => {
    const client = new CimClient({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
    });

    enqueue(200, { data: [], limit: 20 });
    await client.users.list({ account_id: 'a1' });
    expect(calls[0]!.url.pathname).toBe('/apis/v1/users');
    expect(calls[0]!.url.searchParams.get('account_id')).toBe('a1');

    enqueue(201, { id: 'u1' });
    await client.users.create({ desc: 'd', password: 'SomePassword12345' });
    expect(calls[1]!.url.pathname).toBe('/apis/v1/users');
    expect(String(calls[1]!.init.body)).toContain('"desc":"d"');

    enqueue(204, null);
    await client.users.update('u 1', { desc: 'd2', password: 'SomePassword12345' });
    expect(calls[2]!.url.pathname).toBe('/apis/v1/users/u%201');

    enqueue(204, null);
    await client.users.remove('u1');
    expect(calls[3]!.url.pathname).toBe('/apis/v1/users/u1');

    // PUT service_accounts returns the rotated secret, not 204-nothing.
    enqueue(200, { id: 'sa1', client_id: 'sa1', client_secret: 's3cret' });
    const rotation = await client.serviceAccounts.rotate('sa1', {
      name: 'ci',
      desc: 'runner',
      account_id: 'a1',
    });
    expect(rotation.client_secret).toBe('s3cret');
    expect(calls[4]!.url.pathname).toBe('/apis/v1/service_accounts/sa1');
  });

  it('maps authz check responses to booleans', async () => {
    const client = new CimClient({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
    });
    enqueue(204, null);
    expect(await client.check({ resource: 'crn:iam:user:1', action: 'get' })).toBe(true);

    enqueue(403, { code: '1010005', message: 'Forbidden.' });
    expect(await client.check({ resource: 'crn:iam:user:1', action: 'delete' })).toBe(false);

    enqueue(500, { code: '1010001', message: 'boom' });
    await expect(client.check({ resource: 'crn:iam:user:1', action: 'get' })).rejects.toMatchObject(
      { status: 500 },
    );
  });

  it('routes password-reset flows to the public and admin endpoints', async () => {
    const client = new CimClient({
      baseUrl: 'http://x',
      fetch: fetchMock as unknown as typeof fetch,
    });

    // Public forgot: always resolves (server answers 202 regardless).
    enqueue(202, null);
    await client.users.passwordReset('alice@example.com');
    expect(calls[0]!.url.pathname).toBe('/apis/v1/password-reset');
    expect(String(calls[0]!.init.body)).toContain('"email":"alice@example.com"');

    // Public confirm: token + new_password body.
    enqueue(204, null);
    await client.users.passwordResetConfirm('tok-1', 'NewPassword12345');
    expect(calls[1]!.url.pathname).toBe('/apis/v1/password-reset/confirm');
    const confirmBody = String(calls[1]!.init.body);
    expect(confirmBody).toContain('"token":"tok-1"');
    expect(confirmBody).toContain('"new_password":"NewPassword12345"');

    // Admin reset: dev mode carries the code back.
    enqueue(200, { delivered: false, token: 'tok-2' });
    const reset = await client.users.adminResetPassword('u1');
    expect(calls[2]!.url.pathname).toBe('/apis/v1/users/u1/password-reset');
    expect(reset).toEqual({ delivered: false, token: 'tok-2' });

    // Admin reset: SMTP mode has no token field.
    enqueue(200, { delivered: true });
    const emailed = await client.users.adminResetPassword('u1');
    expect(emailed.delivered).toBe(true);
    expect(emailed.token).toBeUndefined();

    // An invite create carries the optional delivered/token fields.
    enqueue(201, { id: 'u2', delivered: false, token: 'inv-1' });
    const created = await client.users.create({ desc: 'invitee', invite: true });
    expect(created.id).toBe('u2');
    expect(created.token).toBe('inv-1');
    expect(String(calls[4]!.init.body)).toContain('"invite":true');
  });
});
