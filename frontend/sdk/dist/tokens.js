/** OAuth 2.0 / OIDC token endpoint (RFC 6749 §3.2) + discovery. */
export class TokenEndpoint {
    http;
    constructor(http) {
        this.http = http;
    }
    discovery() {
        return this.http.request('GET', '/.well-known/openid-configuration');
    }
    /** Refresh grant with rotation. Refresh failures end the session. */
    refresh(input) {
        return this.http.postForm('/token', {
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
    authorizationCode(input) {
        return this.http.postForm('/token', {
            grant_type: 'authorization_code',
            code: input.code,
            redirect_uri: input.redirect_uri,
            code_verifier: input.code_verifier,
        });
    }
    /** Client-credentials grant: the OAuth client itself is the subject. */
    clientCredentials(client) {
        return this.http.postForm('/token', {
            grant_type: 'client_credentials',
            client_id: client.client_id,
            client_secret: client.client_secret,
        });
    }
    /**
     * RFC 7523 jwt-bearer federation (AssumeRoleWithOIDC): exchange an
     * external IdP assertion for a session token + temporary AK/SK pair.
     */
    jwtBearer(assertion) {
        return this.http.postForm('/token', {
            grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            assertion,
        });
    }
    /** Service-account machine token: POST /v1/internal/token. */
    internalToken(client) {
        return this.http.postForm('/v1/internal/token', {
            grant_type: 'client_credentials',
            client_id: client.client_id,
            client_secret: client.client_secret,
        });
    }
}
/** GET /userinfo — claims for the current bearer token. */
export class UserInfoEndpoint {
    http;
    constructor(http) {
        this.http = http;
    }
    claims() {
        return this.http.request('GET', '/userinfo', { auth: true });
    }
}
//# sourceMappingURL=tokens.js.map