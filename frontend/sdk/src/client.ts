import { CimError } from './error.js';
import { Http } from './http.js';
import { TokenEndpoint, UserInfoEndpoint } from './tokens.js';
import type { SessionManager } from './session.js';
import {
  AccountsResource,
  AuditEventsResource,
  GroupUsersResource,
  GroupsResource,
  OidcProvidersResource,
  PoliciesResource,
  RefreshTokensResource,
  RoleAssignmentsResource,
  RolePolicyBindingsResource,
  RolesResource,
  ServiceAccountsResource,
  StsSessionsResource,
  UsersResource,
} from './resources.js';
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
export class CimClient {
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

  constructor(options: CimClientOptions) {
    this.session = options.session;
    this.http = new Http({
      baseUrl: options.baseUrl,
      ...(options.fetch ? { fetch: options.fetch } : {}),
      ...(options.session
        ? {
            getAccessToken: () => options.session!.getAccessToken(),
            onUnauthorized: async () => {
              try {
                await options.session!.forceRefresh();
                return true;
              } catch {
                return false;
              }
            },
          }
        : {}),
    });
    this.tokens = new TokenEndpoint(this.http);
    this.userinfo = new UserInfoEndpoint(this.http);
    this.users = new UsersResource(this.http);
    this.accounts = new AccountsResource(this.http);
    this.groups = new GroupsResource(this.http);
    this.groupUsers = new GroupUsersResource(this.http);
    this.serviceAccounts = new ServiceAccountsResource(this.http);
    this.roles = new RolesResource(this.http);
    this.policies = new PoliciesResource(this.http);
    this.rolePolicyBindings = new RolePolicyBindingsResource(this.http);
    this.roleAssignments = new RoleAssignmentsResource(this.http);
    this.auditEvents = new AuditEventsResource(this.http);
    this.refreshTokens = new RefreshTokensResource(this.http);
    this.stsSessions = new StsSessionsResource(this.http);
    this.oidcProviders = new OidcProvidersResource(this.http);
  }

  /**
   * PDP check against POST /authz. True ⇒ 204 allowed; False ⇒ 403
   * denied (other statuses throw `CimError`).
   */
  async check(request: AuthzCheck): Promise<boolean> {
    try {
      await this.http.request<void>('POST', '/authz', { json: request, auth: true });
      return true;
    } catch (error) {
      if (error instanceof CimError && error.status === 403) return false;
      throw error;
    }
  }
}
