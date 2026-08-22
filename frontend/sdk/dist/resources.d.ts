import type { Http } from './http.js';
import type { Account, AccountContent, AccountListParams, AuditEvent, AuditListParams, Created, Group, GroupContent, GroupListParams, GroupUser, GroupUserContent, GroupUserListParams, ListResult, OidcProvider, OidcProviderContent, OidcProviderListParams, Pagination, Policy, PolicyContent, PolicyListParams, PolicyRole, PolicyRoleContent, PolicyRoleListParams, Revocation, RevocationContent, RevocationListParams, Role, RoleAssignment, RoleAssignmentContent, RoleAssignmentListParams, RoleContent, RoleListParams, SecretRotation, ServiceAccount, ServiceAccountContent, ServiceAccountListParams, User, UserContent, UserListParams } from './types.js';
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
export declare class PolicyRolesResource extends CrudResource<PolicyRole, PolicyRoleContent, PolicyRoleListParams> {
    constructor(http: Http);
    /** Attach a policy to a role — semantic alias for create. */
    attach(policyId: string, roleId: string): Promise<Created>;
}
export declare class RoleAssignmentsResource extends CrudResource<RoleAssignment, RoleAssignmentContent, RoleAssignmentListParams> {
    constructor(http: Http);
    /** Assign a role to a principal — semantic alias for create. */
    assign(roleId: string, principalType: RoleAssignmentContent['principal_type'], principalId: string): Promise<Created>;
}
export declare class RevocationsResource extends CrudResource<Revocation, RevocationContent, RevocationListParams> {
    constructor(http: Http);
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
export {};
