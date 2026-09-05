import type { Http, QueryValue } from './http.js';
import type {
  Account,
  AccountContent,
  AccountListParams,
  AdminPasswordReset,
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
  MfaEnrollment,
  OidcProvider,
  OidcProviderContent,
  OidcProviderListParams,
  Pagination,
  Policy,
  PolicyContent,
  PolicyListParams,
  RefreshTokenListParams,
  RefreshTokenSession,
  Role,
  RoleContent,
  RoleListParams,
  RolePolicyBinding,
  RolePolicyBindingContent,
  RolePolicyBindingListParams,
  RoleAssignment,
  RoleAssignmentContent,
  RoleAssignmentListParams,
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

  /**
   * Enroll a fresh TOTP secret (409 once MFA is enabled). Returns
   * the base32 secret + otpauth URI — shown exactly once.
   */
  mfaEnroll(userId: string): Promise<MfaEnrollment> {
    return this.http.post<MfaEnrollment>(
      `/apis/v1/users/${encodeURIComponent(userId)}/mfa/enroll`,
      undefined,
    );
  }

  /** Prove possession of the enrolled secret and enable MFA. */
  mfaVerify(userId: string, code: string): Promise<void> {
    return this.http.post<void>(
      `/apis/v1/users/${encodeURIComponent(userId)}/mfa/verify`,
      { code },
    );
  }

  /** Disable MFA, proving possession with a current code. */
  mfaDisable(userId: string, code: string): Promise<void> {
    return this.http.delete(
      `/apis/v1/users/${encodeURIComponent(userId)}/mfa`,
      { code },
    );
  }

  /**
   * Public self-service reset request: mints a one-time code for the
   * user owning `email` and emails it (SMTP configured) or returns it
   * in the response. Always resolves — the server answers 202 whether
   * or not the address matches a user.
   */
  passwordReset(email: string): Promise<void> {
    return this.http.post<void>('/apis/v1/password-reset', { email });
  }

  /**
   * Public one-time-code redemption: sets `newPassword` (and enables
   * the account when the code was an invitation). Throws CimError
   * with a generic message for unknown/expired/consumed codes.
   */
  passwordResetConfirm(token: string, newPassword: string): Promise<void> {
    return this.http.post<void>('/apis/v1/password-reset/confirm', {
      token,
      new_password: newPassword,
    });
  }

  /**
   * Admin-triggered reset: mints a code for one user and emails it
   * (SMTP) or returns it (dev mode). `delivered` distinguishes the
   * two; when false, hand `token` to the user out of band.
   */
  adminResetPassword(userId: string): Promise<AdminPasswordReset> {
    return this.http.post<AdminPasswordReset>(
      `/apis/v1/users/${encodeURIComponent(userId)}/password-reset`,
      undefined,
    );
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

export class RolePolicyBindingsResource extends CrudResource<
  RolePolicyBinding,
  RolePolicyBindingContent,
  RolePolicyBindingListParams
> {
  constructor(http: Http) {
    super(http, '/apis/v1/role_policy_bindings');
  }

  /** Bind a policy to a role — semantic alias for create. */
  bind(roleId: string, policyId: string): Promise<Created> {
    return this.create({ role_id: roleId, policy_id: policyId });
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

/** Live refresh-token sessions — list/get/revoke only. */
export class RefreshTokensResource {
  constructor(private readonly http: Http) {}

  list(params?: RefreshTokenListParams): Promise<ListResult<RefreshTokenSession>> {
    return this.http.get<ListResult<RefreshTokenSession>>(
      '/apis/v1/refresh_tokens',
      toQuery(params),
    );
  }

  get(id: string): Promise<RefreshTokenSession> {
    return this.http.get<RefreshTokenSession>(`/apis/v1/refresh_tokens/${id}`);
  }

  remove(id: string): Promise<void> {
    return this.http.delete(`/apis/v1/refresh_tokens/${id}`);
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
