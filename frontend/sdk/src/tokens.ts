import type { Http } from './http.js';
import type {
  DiscoveryDocument,
  ExchangeNarrowing,
  FederationCredentials,
  TokenResponse,
} from './types.js';

export interface ClientCredentials {
  client_id: string;
  client_secret: string;
}

export interface PasswordGrantInput {
  username: string;
  password: string;
  /** Space-separated; include `offline_access` to receive a refresh token. */
  scope?: string;
  nonce?: string;
}

export interface AuthorizationCodeGrantInput {
  code: string;
  /** Must match the redirect_uri used in the /authorize request. */
  redirect_uri: string;
  /** PKCE verifier stored at authorize time. */
  code_verifier: string;
}

export interface RefreshGrantInput {
  refresh_token: string;
  scope?: string;
}

/** OAuth 2.0 / OIDC token endpoint (RFC 6749 §3.2) + discovery. */
export class TokenEndpoint {
  constructor(private readonly http: Http) {}

  discovery(): Promise<DiscoveryDocument> {
    return this.http.request<DiscoveryDocument>('GET', '/.well-known/openid-configuration');
  }

  /**
   * Resource-owner password grant. The management console's primary login
   * path: pass `scope: 'openid profile email offline_access'` to get a
   * rotating refresh token. The client registry is retired — the grant
   * authenticates the user alone (RFC 6749 §4.3).
   */
  password(input: PasswordGrantInput): Promise<TokenResponse> {
    return this.http.postForm<TokenResponse>('/token', {
      grant_type: 'password',
      username: input.username,
      password: input.password,
      scope: input.scope ?? 'openid profile email offline_access',
      nonce: input.nonce ?? cryptoRandomUuid(),
    });
  }

  /** Refresh grant with rotation. Refresh failures end the session. */
  refresh(input: RefreshGrantInput): Promise<TokenResponse> {
    return this.http.postForm<TokenResponse>('/token', {
      grant_type: 'refresh_token',
      refresh_token: input.refresh_token,
      ...(input.scope ? { scope: input.scope } : {}),
    });
  }

  /**
   * Authorization-code grant (PKCE). The console's login path: the
   * browser round-trips through the server's end-user page and lands
   * back on the console callback with a code; exchange it here for the
   * access/refresh pair. The client registry is retired, so no client
   * credentials are sent — the code itself names the issuer.
   */
  authorizationCode(input: AuthorizationCodeGrantInput): Promise<TokenResponse> {
    return this.http.postForm<TokenResponse>('/token', {
      grant_type: 'authorization_code',
      code: input.code,
      redirect_uri: input.redirect_uri,
      code_verifier: input.code_verifier,
    });
  }

  /** Client-credentials grant: the OAuth client itself is the subject. */
  clientCredentials(client: ClientCredentials): Promise<TokenResponse> {
    return this.http.postForm<TokenResponse>('/token', {
      grant_type: 'client_credentials',
      client_id: client.client_id,
      client_secret: client.client_secret,
    });
  }

  /**
   * RFC 8693 token exchange: narrow an existing JWT's accounts/permissions
   * and mint a fresh one. No client auth; the subject token is the proof.
   */
  exchange(subjectToken: string, narrowing: ExchangeNarrowing = {}): Promise<TokenResponse> {
    const account = joinList(narrowing.account);
    const permission = joinList(narrowing.permission);
    return this.http.postForm<TokenResponse>('/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: subjectToken,
      subject_token_type: 'urn:ietf:params:oauth:token-type:jwt',
      ...(narrowing.audience ? { audience: narrowing.audience } : {}),
      ...(account ? { account } : {}),
      ...(permission ? { permission } : {}),
      ...(narrowing.duration_seconds !== undefined
        ? { duration_seconds: String(narrowing.duration_seconds) }
        : {}),
    });
  }

  /**
   * RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC): exchange an
   * external IdP assertion for a session token + temporary AK/SK pair.
   */
  jwtBearer(assertion: string): Promise<FederationCredentials> {
    return this.http.postForm<FederationCredentials>('/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    });
  }

  /** Service-account machine token: POST /v1/internal/token. */
  internalToken(client: ClientCredentials): Promise<TokenResponse> {
    return this.http.postForm<TokenResponse>('/v1/internal/token', {
      grant_type: 'client_credentials',
      client_id: client.client_id,
      client_secret: client.client_secret,
    });
  }
}

/** GET /userinfo — claims for the current bearer token. */
export class UserInfoEndpoint {
  constructor(private readonly http: Http) {}

  claims(): Promise<Record<string, unknown>> {
    return this.http.request<Record<string, unknown>>('GET', '/userinfo', { auth: true });
  }
}

function joinList(value: string | string[] | undefined): string | undefined {
  if (value === undefined) return undefined;
  return Array.isArray(value) ? value.join(' ') : value;
}

function cryptoRandomUuid(): string {
  const globalCrypto = globalThis.crypto;
  if (globalCrypto?.randomUUID) return globalCrypto.randomUUID();
  // Node >= 19 exposes WebCrypto on globalThis; older runtimes fall back
  // to Math.random, which is fine for a nonce (it never gates security).
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}