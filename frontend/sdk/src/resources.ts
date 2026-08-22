import type { Http, QueryValue } from './http.js';
import type {
  Account,
  AccountContent,
  AccountListParams,
  AuditEvent,
  AuditListParams,
  Created,
  Group,
  GroupContent,
  GroupListParams,
  GroupUser,
  GroupUserContent,
  GroupUserListParams,
  ListResult,
  OidcProvider,
  OidcProviderContent,
  OidcProviderListParams,
  Pagination,
  Policy,
  PolicyContent,
  PolicyListParams,
  PolicyRole,
  PolicyRoleContent,
  PolicyRoleListParams,
  Revocation,
  RevocationContent,
  RevocationListParams,
  Role,
  RoleAssignment,
  RoleAssignmentContent,
  RoleAssignmentListParams,
  RoleContent,
  RoleListParams,
  SecretRotation,
  ServiceAccount,
  ServiceAccountContent,
  ServiceAccountListParams,
  User,
  UserContent,
  UserListParams,
} from './types.js';

/** CRUD over one REST collection under /apis/v1. */
class CrudResource<T, C, L extends Pagination> {
  constructor(
    protected readonly http: Http,
    protected readonly collection: string,
  ) {}

  list(params?: L): Promise<ListResult<T>> {
    return this.http.get<ListResult<T>>(this.collection, toQuery(params));
  }

  create(content: C): Promise<Created> {
    return this.http.post<Created>(this.collection, content);
  }

  get(id: string): Promise<T> {
    return this.http.get<T>(`${this.collection}/${encodeURIComponent(id)}`);
  }

  update(id: string, content: C): Promise<void> {
    return this.http.put<void>(`${this.collection}/${encodeURIComponent(id)}`, content);
  }

  remove(id: string): Promise<void> {
    return this.http.delete(`${this.collection}/${encodeURIComponent(id)}`);
  }
}

export class UsersResource extends CrudResource<User, UserContent, UserListParams> {
  constructor(http: Http) {
    super(http, '/apis/v1/users');
  }
}

export class AccountsResource extends CrudResource<Account, AccountContent, AccountListParams> {
  constructor(http: Http) {
    super(http, '/apis/v1/accounts');
  }
}

export class GroupsResource extends CrudResource<Group, GroupContent, GroupListParams> {
  constructor(http: Http) {
    super(http, '/apis/v1/groups');
  }
}

export class GroupUsersResource extends CrudResource<
  GroupUser,
  GroupUserContent,
  GroupUserListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/group_users');
  }
}

export class ServiceAccountsResource extends CrudResource<
  ServiceAccount,
  ServiceAccountContent,
  ServiceAccountListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/service_accounts');
  }

  /**
   * Update + secret rotation in one call: PUT always returns a fresh
   * `client_secret` and kills the old one immediately.
   */
  rotate(id: string, content: ServiceAccountContent): Promise<SecretRotation> {
    return this.http.put<SecretRotation>(
      `/apis/v1/service_accounts/${encodeURIComponent(id)}`,
      content,
    );
  }
}

export class RolesResource extends CrudResource<Role, RoleContent, RoleListParams> {
  constructor(http: Http) {
    super(http, '/apis/v1/roles');
  }
}

export class PoliciesResource extends CrudResource<Policy, PolicyContent, PolicyListParams> {
  constructor(http: Http) {
    super(http, '/apis/v1/policies');
  }
}

export class PolicyRolesResource extends CrudResource<
  PolicyRole,
  PolicyRoleContent,
  PolicyRoleListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/policy_roles');
  }

  /** Attach a policy to a role — semantic alias for create. */
  attach(policyId: string, roleId: string): Promise<Created> {
    return this.create({ policy_id: policyId, role_id: roleId });
  }
}

export class RoleAssignmentsResource extends CrudResource<
  RoleAssignment,
  RoleAssignmentContent,
  RoleAssignmentListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/role_assignments');
  }

  /** Assign a role to a principal — semantic alias for create. */
  assign(
    roleId: string,
    principalType: RoleAssignmentContent['principal_type'],
    principalId: string,
  ): Promise<Created> {
    return this.create({
      role_id: roleId,
      ...(principalType ? { principal_type: principalType } : {}),
      principal_id: principalId,
    });
  }
}

export class RevocationsResource extends CrudResource<
  Revocation,
  RevocationContent,
  RevocationListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/revocations');
  }
}

export class OidcProvidersResource extends CrudResource<
  OidcProvider,
  OidcProviderContent,
  OidcProviderListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/oidc_providers');
  }
}

/** Append-only audit trail: list-only by design. */
export class AuditEventsResource {
  constructor(private readonly http: Http) {}

  list(params?: AuditListParams): Promise<ListResult<AuditEvent>> {
    return this.http.get<ListResult<AuditEvent>>('/apis/v1/audit_events', toQuery(params));
  }
}

function toQuery(params?: Pagination): Record<string, QueryValue> | undefined {
  if (params === undefined) return undefined;
  const query: Record<string, QueryValue> = {};
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) query[key] = value;
  }
  return Object.keys(query).length > 0 ? query : undefined;
}
