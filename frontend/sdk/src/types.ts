/**
 * Entity + request types mirroring the cim-server API contract
 * (crates/cim-storage/src/*.rs and crates/cim-server/src/services).
 *
 * Scalar conventions:
 * - ids are snowflake numeric strings
 * - timestamps are naive `YYYY-MM-DDTHH:MM:SS` strings
 * - raw-JSON fields (`attrs`, `condition`, `detail`, `meta`) surface as
 *   plain JSON values, never pre-parsed domain types
 */

// ---------------------------------------------------------------------------
// Shared shapes
// ---------------------------------------------------------------------------

/** Address claim (OIDC Core §5.1.1). */
export interface AddressClaim {
  formatted?: string;
  street_address?: string;
  locality?: string;
  region?: string;
  postal_code?: string;
  country?: string;
}

/**
 * OIDC profile claims. Flattened into users and token payloads by the
 * server (`#[serde(flatten)]` on `ClaimOpts`).
 */
export interface ClaimOpts {
  email?: string;
  email_verified?: boolean;
  name?: string;
  given_name?: string;
  family_name?: string;
  middle_name?: string;
  nickname?: string;
  preferred_username?: string;
  profile?: string;
  picture?: string;
  website?: string;
  gender?: string;
  birthday?: string;
  birthdate?: string;
  zoneinfo?: string;
  locale?: string;
  phone_number?: string;
  phone_number_verified?: boolean;
  address?: AddressClaim;
}

/** Pagination merged into every list query. */
export interface Pagination {
  /** Page size, default 20. */
  limit?: number;
  /** Page offset, default 0. */
  offset?: number;
  /**
   * SQL-ish ordering, e.g. `created_at desc` or `name asc,created_at desc`.
   * Server-validated: `^[a-z][a-z_]{0,30}[a-z](\s(asc|ASC|desc|DESC))?(,...)*$`.
   */
  order_by?: string;
}

/** List envelope returned by every collection GET. */
export interface ListResult<T> {
  data: T[];
  limit: number;
  offset: number;
  total?: number;
}

/** Create response: always an id, credentials only where the server returns them. */
export interface Created {
  id: string;
  /** Bootstrap user + service accounts only. */
  client_id?: string;
  client_secret?: string;
  /** Accounts created with an embedded admin only. */
  admin_id?: string;
  /** Bootstrap admin password, shown exactly once. Surface it to the caller. */
  admin_password?: string;
}

/** Policy statement — "RBAC as the skeleton, ABAC as the soul". */
export interface Statement {
  effect: 'Allow' | 'Deny';
  /**
   * Regex subjects/actions/resources. Entries wrapped as `<...>` are regex
   * bodies (the server unwraps them); bare entries are literals.
   */
  subjects: string[];
  actions: string[];
  resources: string[];
  conditions?: Record<string, Record<string, unknown>>;
  meta?: unknown;
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

export interface Account {
  id: string;
  name: string;
  desc: string;
  created_at: string;
  updated_at: string;
}

export interface AccountContent {
  name: string;
  desc: string;
  /** Provision the account's first admin (user + Admin group + AccountAdmin role). */
  admin?: AccountAdmin;
}

export interface AccountAdmin extends ClaimOpts {
  desc: string;
  password: string;
}

export interface AccountListParams extends Pagination {
  id?: string;
  name?: string;
}

export interface User extends ClaimOpts {
  id: string;
  account_id: string;
  desc: string;
  /** 1 enabled, 0 disabled. */
  status: number;
  /** Subject attributes for ABAC, exposed to conditions as `user.<key>`. */
  attrs?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface UserContent extends ClaimOpts {
  account_id?: string;
  desc: string;
  /** `^[a-zA-Z][a-zA-Z0-9_#@$]{14,254}$`. */
  password: string;
  /**
   * Required (and verified) by the server only when the caller edits
   * their own user; send it whenever the operator supplies one.
   */
  current_password?: string;
  attrs?: Record<string, unknown>;
}

export interface UserListParams extends Pagination {
  id?: string;
  account_id?: string;
  group_id?: string;
}

export interface Group {
  id: string;
  account_id: string;
  name: string;
  desc: string;
  created_at: string;
  updated_at: string;
}

export interface GroupContent {
  name: string;
  desc: string;
}

export interface GroupListParams extends Pagination {
  id?: string;
  account_id?: string;
}

export interface GroupUser {
  id: string;
  group_id: string;
  user_id: string;
  /** Owning account (denormalised from `group`). */
  account_id: string;
  created_at: string;
  updated_at: string;
}

export interface GroupUserContent {
  group_id: string;
  user_id: string;
}

export interface GroupUserListParams extends Pagination {
  id?: string;
  group_id?: string;
  user_id?: string;
}

export interface ServiceAccount {
  id: string;
  account_id: string;
  name: string;
  desc: string;
  credential_version: number;
  /** 1 enabled, 0 disabled. */
  status: number;
  created_at: string;
  updated_at: string;
}

export interface ServiceAccountContent {
  name: string;
  desc: string;
  account_id: string;
}

export interface ServiceAccountListParams extends Pagination {
  id?: string;
  account_id?: string;
  name?: string;
}

/** Service-account PUT response: the rotated secret, shown exactly once. */
export interface SecretRotation {
  id: string;
  client_id: string;
  client_secret: string;
}

// ---------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------

export interface Role {
  id: string;
  account_id: string;
  name: string;
  desc: string;
  created_at: string;
  updated_at: string;
}

export interface RoleContent {
  name: string;
  desc: string;
}

export interface RoleListParams extends Pagination {
  id?: string;
  account_id?: string;
  user_id?: string;
}

export interface Policy {
  id: string;
  /** null = global policy. */
  account_id: string | null;
  desc: string;
  version: string;
  statement: Statement[];
  created_at: string;
  updated_at: string;
}

export interface PolicyContent {
  desc: string;
  version: string;
  statement: Statement[];
}

export interface PolicyListParams extends Pagination {
  id?: string;
  version?: string;
  account_id?: string;
  group_id?: string;
  user_id?: string;
  role_id?: string;
}

export interface RolePolicyBinding {
  id: string;
  account_id: string;
  role_id: string;
  policy_id: string;
  condition?: string;
  created_at: string;
  updated_at: string;
}

export interface RolePolicyBindingContent {
  role_id: string;
  policy_id: string;
  condition?: string;
}

export interface RolePolicyBindingListParams extends Pagination {
  id?: string;
  policy_id?: string;
  role_id?: string;
}

export type PrincipalType = 'User' | 'Group' | 'ServiceAccount' | 'OidcProvider';

export interface RoleAssignment {
  id: string;
  /** Owning account (denormalised from `role`). */
  account_id: string;
  role_id: string;
  principal_type: PrincipalType;
  principal_id: string;
  condition?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}
export interface RoleAssignmentContent {
  role_id: string;
  principal_type?: PrincipalType;
  principal_id: string;
  condition?: Record<string, unknown>;
}

export interface RoleAssignmentListParams extends Pagination {
  id?: string;
  role_id?: string;
  principal_id?: string;
}

// ---------------------------------------------------------------------------
// STS
// ---------------------------------------------------------------------------

export interface AuditEvent {
  id: string;
  account_id: string | null;
  /** authn | token | authz | admin. */
  category: string;
  action: string;
  subject: string;
  ip: string | null;
  detail?: unknown;
  created_at: string;
}

export interface AuditListParams extends Pagination {
  category?: string;
  subject?: string;
}

export interface OidcProvider {
  id: string;
  account_id: string | null;
  name: string;
  issuer: string;
  jwks_uri: string | null;
  audience: string | null;
  /** Extra attributes (JSON); the self 'cim' row carries the discovery document. */
  attrs?: unknown;
  created_at: string;
  updated_at: string;
}

export interface OidcProviderContent {
  name: string;
  issuer: string;
  /** Empty string = discover from the issuer. */
  jwks_uri?: string;
  audience?: string;
  /** Statements persisted as a regular `policy` row, bound to the
   * same role as the provider through the polymorphic
   * `role_assignment` table. */
  statement: Statement[];
  role_id: string;
  account_id?: string;
}

export interface OidcProviderListParams extends Pagination {
  id?: string;
  name?: string;
}

/** A live refresh-token session (human login). */
export interface RefreshTokenSession {
  id: string;
  /** OIDC subject of the bound user. */
  sub: string;
  client_id: string;
  /** Granted scope set. */
  scopes: string[];
  /** Optional display fields from the linked user. */
  preferred_username?: string | null;
  last_used_at: string;
  created_at: string;
  /** Set when the session was revoked; NULL while alive. */
  revoked_at?: string | null;
}

export interface RefreshTokenListParams extends Pagination {
  id?: string;
  user_id?: string;
  client_id?: string;
}

/** Federation STS session (temporary AK/SK + session token). */
export interface StsSession {
  id: string;
  account_id: string | null;
  provider_id: string | null;
  role_id: string | null;
  /** External subject (sub claim). */
  subject: string;
  /** Temporary AccessKeyId — the secret hash never leaves the server. */
  access_key_id: string;
  /** Unix seconds. */
  expiry: number;
  created_at: string;
  updated_at: string;
}

export interface StsSessionListParams extends Pagination {
  id?: string;
  access_key_id?: string;
  account_id?: string;
}
// ---------------------------------------------------------------------------
// Token endpoints
// ---------------------------------------------------------------------------

/** POST /token response. */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  /** Opaque JSON string — pass back verbatim. */
  refresh_token?: string;
  id_token?: string;
  scopes?: string[];
}

/** RFC 7523 jwt-bearer response (federation). */
export interface FederationCredentials {
  access_token: string;
  token_type: string;
  expires_in: number;
  access_key_id: string;
  secret_access_key: string;
}

/** Token restrictions carried by exchanged tokens. */
export interface TokenRestriction {
  accounts: string[];
  permissions: string[];
}

/** Decoded JWT claims as issued by cim (also the /userinfo body). */
export interface TokenClaims extends ClaimOpts {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  nbf: number;
  jti: string;
  nonce?: string;
  client_id?: string;
  roles?: string[];
  /** Set on exchanged tokens: the parent token's subject. */
  act?: string;
  restriction?: TokenRestriction;
}

/** POST /authz request. */
export interface AuthzCheck {
  resource: string;
  action: string;
  account_id?: string;
  context?: Record<string, string>;
}

/** Exchange-grant narrowing parameters. */
export interface ExchangeNarrowing {
  audience?: string;
  account?: string | string[];
  permission?: string | string[];
  duration_seconds?: number;
}

export interface DiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint: string;
  grant_types_supported: string[];
  scopes_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  code_challenge_methods_supported: string[];
}
