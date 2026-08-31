import type { Http } from './http.js';
import type { Account, AccountContent, AccountListParams, AdminPasswordReset, AuditEvent, AuditListParams, Created, Group, GroupContent, GroupListParams, GroupUser, GroupUserContent, GroupUserListParams, ListResult, MfaEnrollment, OidcProvider, OidcProviderContent, OidcProviderListParams, Pagination, Policy, PolicyContent, PolicyListParams, RefreshTokenListParams, RefreshTokenSession, Role, RoleContent, RoleListParams, RolePolicyBinding, RolePolicyBindingContent, RolePolicyBindingListParams, RoleAssignment, RoleAssignmentContent, RoleAssignmentListParams, SecretRotation, ServiceAccount, ServiceAccountContent, ServiceAccountListParams, User, UserContent, UserListParams } from './types.js';
/** CRUD over one REST collection under /apis/v1. */
declare class CrudResource<T, C, L extends Pagination> {
    protected readonly http: Http;
    protected readonly collection: string;
    constructor(http: Http, collection: string);
    list(params?: L): Promise<ListResult<T>>;
    create(content: C): Promise<Created>;
    get(id: string): Promise<T>;
    update(id: string, content: C): Promise<void>;
    remove(id: string): Promise<void>;
}
export declare class UsersResource extends CrudResource<User, UserContent, UserListParams> {
    constructor(http: Http);
    /**
     * Enroll a fresh TOTP secret (409 once MFA is enabled). Returns
     * the base32 secret + otpauth URI — shown exactly once.
     */
    mfaEnroll(userId: string): Promise<MfaEnrollment>;
    /** Prove possession of the enrolled secret and enable MFA. */
    mfaVerify(userId: string, code: string): Promise<void>;
    /** Disable MFA, proving possession with a current code. */
    mfaDisable(userId: string, code: string): Promise<void>;
    /**
     * Public self-service reset request: mints a one-time code for the
     * user owning `email` and emails it (SMTP configured) or returns it
     * in the response. Always resolves — the server answers 202 whether
     * or not the address matches a user.
     */
    passwordReset(email: string): Promise<void>;
    /**
     * Public one-time-code redemption: sets `newPassword` (and enables
     * the account when the code was an invitation). Throws CimError
     * with a generic message for unknown/expired/consumed codes.
     */
    passwordResetConfirm(token: string, newPassword: string): Promise<void>;
    /**
     * Admin-triggered reset: mints a code for one user and emails it
     * (SMTP) or returns it (dev mode). `delivered` distinguishes the
     * two; when false, hand `token` to the user out of band.
     */
    adminResetPassword(userId: string): Promise<AdminPasswordReset>;
}
export declare class AccountsResource extends CrudResource<Account, AccountContent, AccountListParams> {
    constructor(http: Http);
}
export declare class GroupsResource extends CrudResource<Group, GroupContent, GroupListParams> {
    constructor(http: Http);
}
export declare class GroupUsersResource extends CrudResource<GroupUser, GroupUserContent, GroupUserListParams> {
    constructor(http: Http);
}
export declare class ServiceAccountsResource extends CrudResource<ServiceAccount, ServiceAccountContent, ServiceAccountListParams> {
    constructor(http: Http);
    /**
     * Update + secret rotation in one call: PUT always returns a fresh
     * `client_secret` and kills the old one immediately.
     */
    rotate(id: string, content: ServiceAccountContent): Promise<SecretRotation>;
}
export declare class RolesResource extends CrudResource<Role, RoleContent, RoleListParams> {
    constructor(http: Http);
}
export declare class PoliciesResource extends CrudResource<Policy, PolicyContent, PolicyListParams> {
    constructor(http: Http);
}
export declare class RolePolicyBindingsResource extends CrudResource<RolePolicyBinding, RolePolicyBindingContent, RolePolicyBindingListParams> {
    constructor(http: Http);
    /** Bind a policy to a role — semantic alias for create. */
    bind(roleId: string, policyId: string): Promise<Created>;
}
export declare class RoleAssignmentsResource extends CrudResource<RoleAssignment, RoleAssignmentContent, RoleAssignmentListParams> {
    constructor(http: Http);
    /** Assign a role to a principal — semantic alias for create. */
    assign(roleId: string, principalType: RoleAssignmentContent['principal_type'], principalId: string): Promise<Created>;
}
export declare class OidcProvidersResource extends CrudResource<OidcProvider, OidcProviderContent, OidcProviderListParams> {
    constructor(http: Http);
}
/** Append-only audit trail: list-only by design. */
export declare class AuditEventsResource {
    private readonly http;
    constructor(http: Http);
    list(params?: AuditListParams): Promise<ListResult<AuditEvent>>;
}
/** Live refresh-token sessions — list/get/revoke only. */
export declare class RefreshTokensResource {
    private readonly http;
    constructor(http: Http);
    list(params?: RefreshTokenListParams): Promise<ListResult<RefreshTokenSession>>;
    get(id: string): Promise<RefreshTokenSession>;
    remove(id: string): Promise<void>;
}
export {};
