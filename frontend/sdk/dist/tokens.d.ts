import type { Http } from './http.js';
import type { DiscoveryDocument, ExchangeNarrowing, FederationCredentials, TokenResponse } from './types.js';
export interface ClientCredentials {
    client_id: string;
    client_secret: string;
}
export interface PasswordGrantInput extends ClientCredentials {
    username: string;
    password: string;
    /** Space-separated; include `offline_access` to receive a refresh token. */
    scope?: string;
    nonce?: string;
}
export interface RefreshGrantInput extends ClientCredentials {
    refresh_token: string;
    scope?: string;
}
/** OAuth 2.0 / OIDC token endpoint (RFC 6749 §3.2) + discovery. */
export declare class TokenEndpoint {
    private readonly http;
    constructor(http: Http);
    discovery(): Promise<DiscoveryDocument>;
    /**
     * Resource-owner password grant. The management console's primary login
     * path: pass `scope: 'openid profile email offline_access'` to get a
     * rotating refresh token. Confidential-client only — both `client_id`
     * and `client_secret` are required (RFC 6749 §4.3, OAuth 2.1 §4.3).
     */
    password(input: PasswordGrantInput): Promise<TokenResponse>;
    /** Refresh grant with rotation. Refresh failures end the session. */
    refresh(input: RefreshGrantInput): Promise<TokenResponse>;
    /** Client-credentials grant: the OAuth client itself is the subject. */
    clientCredentials(client: ClientCredentials): Promise<TokenResponse>;
    /**
     * RFC 8693 token exchange: narrow an existing JWT's accounts/permissions
     * and mint a fresh one. No client auth; the subject token is the proof.
     */
    exchange(subjectToken: string, narrowing?: ExchangeNarrowing): Promise<TokenResponse>;
    /**
     * RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC): exchange an
     * external IdP assertion for a session token + temporary AK/SK pair.
     */
    jwtBearer(assertion: string): Promise<FederationCredentials>;
    /** Service-account machine token: POST /v1/internal/token. */
    internalToken(client: ClientCredentials): Promise<TokenResponse>;
}
/** GET /userinfo — claims for the current bearer token. */
export declare class UserInfoEndpoint {
    private readonly http;
    constructor(http: Http);
    claims(): Promise<Record<string, unknown>>;
}
