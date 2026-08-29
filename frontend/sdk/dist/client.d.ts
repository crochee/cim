import { Http } from './http.js';
import { TokenEndpoint, UserInfoEndpoint } from './tokens.js';
import type { SessionManager } from './session.js';
import { AccountsResource, AuditEventsResource, GroupUsersResource, GroupsResource, OidcProvidersResource, PoliciesResource, RefreshTokensResource, RoleAssignmentsResource, RolePolicyBindingsResource, RolesResource, ServiceAccountsResource, StsSessionsResource, UsersResource } from './resources.js';
import type { AuthzCheck } from './types.js';
export interface CimClientOptions {
    /** Server origin, e.g. `http://localhost:30050`. */
    baseUrl: string;
    /** Injectable fetch (tests, proxies). Defaults to global fetch. */
    fetch?: typeof fetch;
    /** Wired session for bearer auth + transparent refresh; omit for anonymous. */
    session?: SessionManager;
}
/**
 * Entry point of the SDK: one server, one optional session, typed
 * access to every resource family.
 *
 * ```ts
 * const client = new CimClient({ baseUrl, session });
 * // Establish a session first — e.g. adopt the authorization_code
 * // TokenResponse from the browser flow.
 * const users = await client.users.list({ limit: 50 });
 * ```
 */
export declare class CimClient {
    readonly http: Http;
    readonly session: SessionManager | undefined;
    readonly tokens: TokenEndpoint;
    readonly userinfo: UserInfoEndpoint;
    readonly users: UsersResource;
    readonly accounts: AccountsResource;
    readonly groups: GroupsResource;
    readonly groupUsers: GroupUsersResource;
    readonly serviceAccounts: ServiceAccountsResource;
    readonly roles: RolesResource;
    readonly policies: PoliciesResource;
    readonly rolePolicyBindings: RolePolicyBindingsResource;
    readonly roleAssignments: RoleAssignmentsResource;
    readonly auditEvents: AuditEventsResource;
    readonly refreshTokens: RefreshTokensResource;
    readonly stsSessions: StsSessionsResource;
    readonly oidcProviders: OidcProvidersResource;
    constructor(options: CimClientOptions);
    /**
     * PDP check against POST /authz. True ⇒ 204 allowed; False ⇒ 403
     * denied (other statuses throw `CimError`).
     */
    check(request: AuthzCheck): Promise<boolean>;
}
