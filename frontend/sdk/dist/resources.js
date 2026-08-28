/** CRUD over one REST collection under /apis/v1. */
class CrudResource {
    http;
    collection;
    constructor(http, collection) {
        this.http = http;
        this.collection = collection;
    }
    list(params) {
        return this.http.get(this.collection, toQuery(params));
    }
    create(content) {
        return this.http.post(this.collection, content);
    }
    get(id) {
        return this.http.get(`${this.collection}/${encodeURIComponent(id)}`);
    }
    update(id, content) {
        return this.http.put(`${this.collection}/${encodeURIComponent(id)}`, content);
    }
    remove(id) {
        return this.http.delete(`${this.collection}/${encodeURIComponent(id)}`);
    }
}
export class UsersResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/users');
    }
}
export class AccountsResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/accounts');
    }
}
export class GroupsResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/groups');
    }
}
export class GroupUsersResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/group_users');
    }
}
export class ServiceAccountsResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/service_accounts');
    }
    /**
     * Update + secret rotation in one call: PUT always returns a fresh
     * `client_secret` and kills the old one immediately.
     */
    rotate(id, content) {
        return this.http.put(`/apis/v1/service_accounts/${encodeURIComponent(id)}`, content);
    }
}
export class RolesResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/roles');
    }
}
export class PoliciesResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/policies');
    }
}
export class RolePolicyBindingsResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/role_policy_bindings');
    }
    /** Bind a policy to a role — semantic alias for create. */
    bind(roleId, policyId) {
        return this.create({ role_id: roleId, policy_id: policyId });
    }
}
export class RoleAssignmentsResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/role_assignments');
    }
    /** Assign a role to a principal — semantic alias for create. */
    assign(roleId, principalType, principalId) {
        return this.create({
            role_id: roleId,
            ...(principalType ? { principal_type: principalType } : {}),
            principal_id: principalId,
        });
    }
}
export class OidcProvidersResource extends CrudResource {
    constructor(http) {
        super(http, '/apis/v1/oidc_providers');
    }
}
/** Append-only audit trail: list-only by design. */
export class AuditEventsResource {
    http;
    constructor(http) {
        this.http = http;
    }
    list(params) {
        return this.http.get('/apis/v1/audit_events', toQuery(params));
    }
}
/** Live refresh-token sessions — list/get/revoke only. */
export class RefreshTokensResource {
    http;
    constructor(http) {
        this.http = http;
    }
    list(params) {
        return this.http.get('/apis/v1/refresh_tokens', toQuery(params));
    }
    get(id) {
        return this.http.get(`/apis/v1/refresh_tokens/${id}`);
    }
    remove(id) {
        return this.http.delete(`/apis/v1/refresh_tokens/${id}`);
    }
}
/** Federation STS sessions — list/get/revoke only. */
export class StsSessionsResource {
    http;
    constructor(http) {
        this.http = http;
    }
    list(params) {
        return this.http.get('/apis/v1/sts_sessions', toQuery(params));
    }
    get(id) {
        return this.http.get(`/apis/v1/sts_sessions/${id}`);
    }
    remove(id) {
        return this.http.delete(`/apis/v1/sts_sessions/${id}`);
    }
}
function toQuery(params) {
    if (params === undefined)
        return undefined;
    const query = {};
    for (const [key, value] of Object.entries(params)) {
        if (value !== undefined)
            query[key] = value;
    }
    return Object.keys(query).length > 0 ? query : undefined;
}
//# sourceMappingURL=resources.js.map