//! RFC 7523 federation grant.
//!
//! External workloads (CI/CD, other clouds) present a short-lived JWT
//! from a trusted external IdP; cim verifies it against the provider's
//! JWKS, evaluates the provider's trust policy against the assertion
//! claims and — on Allow — issues a session JWT bound to the
//! provider's mapped role. This is the "AssumeRoleWithOIDC" flow;
//! repositories and pipelines keep zero long-lived secrets. The
//! session JWT is minted on the same `/token` envelope as every other
//! grant and no federation session is stored.
//!
//! Every external IdP fact used here (JWKS URI) comes
//! from the provider's OIDC Discovery document, resolved live from the
//! stored `issuer` and TTL-cached — the `oidc_provider` row stores
//! nothing derivable. The discovery lookup ([`provider_metadata`])
//! lives here too. Wrapping the flow as a [`Grant`] means the
//! dispatcher needs no special arm for federation.

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::Utc;
use http::HeaderMap;
use jsonwebtoken as jwt;
use serde::Deserialize;
use tokio::sync::RwLock;

use cim_slo::{errors, Result};
use cim_storage::{
    oidc_provider, oidc_provider::OidcProvider, Interface, List, Pagination,
};

use crate::oidc::authorize::{
    decode, Claims, Grant, Restriction, Token, TokenResponse,
};
use crate::oidc::store::OIDCStore;
use crate::oidc::tokenx::JwkKey;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct AssertionOpts {
    /// The external IdP JWT (RFC 7523 `assertion`).
    pub assertion: String,
}

/// The slice of an external IdP's OIDC Discovery document cim needs.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ProviderMetadata {
    pub(crate) jwks_uri: String,
}

/// issuer -> (metadata, fetched_at)
#[derive(Debug, Default)]
struct MetadataCache {
    entries: HashMap<String, (ProviderMetadata, i64)>,
}

static METADATA_CACHE: std::sync::OnceLock<RwLock<MetadataCache>> =
    std::sync::OnceLock::new();

fn metadata_cache() -> &'static RwLock<MetadataCache> {
    METADATA_CACHE.get_or_init(|| RwLock::new(MetadataCache::default()))
}

const METADATA_CACHE_TTL: i64 = 300;

/// Resolve an external IdP's discovery metadata (JWKS URI + token
/// endpoint) from its issuer well-known document, TTL-cached per
/// issuer. This is the single discovery path for every external
/// IdP operation — the stored row carries only the `issuer`.
pub(crate) async fn provider_metadata(
    issuer: &str,
) -> Result<ProviderMetadata> {
    let now = Utc::now().timestamp();
    if let Some((metadata, fetched_at)) =
        metadata_cache().read().await.entries.get(issuer)
    {
        if now - fetched_at < METADATA_CACHE_TTL {
            return Ok(metadata.clone());
        }
    }

    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = reqwest::get(&url).await.map_err(errors::any)?;
    let response = response.error_for_status().map_err(errors::any)?;
    let metadata: ProviderMetadata =
        response.json().await.map_err(errors::any)?;
    metadata_cache()
        .write()
        .await
        .entries
        .insert(issuer.to_owned(), (metadata.clone(), now));
    Ok(metadata)
}

/// issuer -> (keys, fetched_at)
#[derive(Debug, Default)]
struct JwksCache {
    entries: HashMap<String, (Vec<jsonwebkey::JsonWebKey>, i64)>,
}

static JWKS_CACHE: std::sync::OnceLock<RwLock<JwksCache>> =
    std::sync::OnceLock::new();

fn jwks_cache() -> &'static RwLock<JwksCache> {
    JWKS_CACHE.get_or_init(|| RwLock::new(JwksCache::default()))
}

const JWKS_CACHE_TTL: i64 = 300;

/// Fetch (and TTL-cache) the provider's signing keys from its
/// discovery-resolved JWKS URI.
async fn provider_keys(
    provider: &OidcProvider,
) -> Result<Vec<jsonwebkey::JsonWebKey>> {
    let now = Utc::now().timestamp();
    if let Some((keys, fetched_at)) =
        jwks_cache().read().await.entries.get(&provider.issuer)
    {
        if now - fetched_at < JWKS_CACHE_TTL {
            return Ok(keys.clone());
        }
    }

    let jwks_uri = provider_metadata(&provider.issuer).await?.jwks_uri;
    let response = reqwest::get(&jwks_uri).await.map_err(errors::any)?;
    let response = response.error_for_status().map_err(errors::any)?;
    let text = response.text().await.map_err(errors::any)?;
    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<jsonwebkey::JsonWebKey>,
    }
    let keys = serde_json::from_str::<Jwks>(&text)
        .map_err(errors::any)?
        .keys;
    jwks_cache()
        .write()
        .await
        .entries
        .insert(provider.issuer.clone(), (keys.clone(), now));
    Ok(keys)
}

/// Unverified claim peek to locate the provider by `iss`.
fn assertion_issuer(assertion: &str) -> Result<(String, Option<String>)> {
    let header = jwt::decode_header(assertion).map_err(errors::any)?;
    let mut payload = assertion.split('.');
    let _header = payload.next();
    let Some(body) = payload.next() else {
        return Err(errors::bad_request("malformed assertion"));
    };
    use base64::engine::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .map_err(errors::any)?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).map_err(errors::any)?;
    Ok((
        value
            .get("iss")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
        header.kid,
    ))
}

/// Verify a provider-signed JWT against its JWKS and return the
/// claims. `require_aud` is `false` when the operator has not
/// configured an `audience` for the provider — issuer validation
/// always applies.
fn verify_assertion(
    provider: &OidcProvider,
    require_aud: bool,
    assertion: &str,
    kid: Option<String>,
    keys: &[jsonwebkey::JsonWebKey],
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut last_err = errors::forbidden("no matching key");
    // IAM baseline §4.2: `aud` must match the configured audience
    // and `nbf` must be checked. Reject providers without a configured
    // audience when `require_aud` is on (default).
    if provider.audience.as_deref().is_none_or(str::is_empty) && require_aud {
        return Err(errors::bad_request(&format!(
            "oidc provider '{}' has no audience configured; set \
             audience or disable require_aud",
            provider.name
        )));
    }
    for key in keys.iter() {
        if let Some(kid) = &kid {
            if key.key_id.as_deref() != Some(kid.as_str()) {
                continue;
            }
        }
        let mut validation = jwt::Validation::new(jwt::Algorithm::RS256);
        validation.validate_exp = true;
        // Always validate nbf (was previously off; IAM baseline
        // §4.2 requires it).
        validation.validate_nbf = true;
        validation.set_issuer(&[provider.issuer.as_str()]);
        match &provider.audience {
            Some(aud) if !aud.is_empty() => {
                validation.set_audience(&[aud.as_str()]);
            }
            _ => {
                validation.validate_aud = false;
            }
        }
        match jwt::decode::<serde_json::Map<String, serde_json::Value>>(
            assertion,
            &JwkKey(*key.key.clone()).to_decoding_key()?,
            &validation,
        ) {
            Ok(data) => return Ok(data.claims),
            // An assertion that fails signature / iss / aud / exp /
            // nbf validation is a client-side credential failure
            // (RFC 7523 §3.1 `invalid_grant`), not a server fault.
            Err(err) => last_err = errors::bad_request(&err),
        }
    }
    Err(last_err)
}

pub struct JwtBearerGrantHandler;

#[async_trait]
impl Grant for JwtBearerGrantHandler {
    fn grant_type(&self) -> &'static str {
        crate::oidc::protocol::GRANT_TYPE_JWT_BEARER
    }

    async fn handle(
        &self,
        app: &AppState,
        form: &[u8],
        _headers: &HeaderMap,
    ) -> Result<TokenResponse> {
        let opts: AssertionOpts = decode(form)?;

        // -- The AssumeRoleWithOIDC flow --------------------------------
        // Locate the trusted provider by the assertion `iss`, resolve
        // its mapped role and federation policy, verify the assertion
        // against the provider's JWKS, gate on the policy, then mint
        // the session JWT.
        let (issuer, kid) = assertion_issuer(&opts.assertion)?;
        if issuer.is_empty() {
            return Err(errors::bad_request("assertion has no iss claim"));
        }

        let mut providers = List::<OidcProvider>::default();
        app.store
            .oidc_provider
            .list(
                &oidc_provider::ListParams {
                    id: None,
                    name: None,
                    // The exchange path has no caller account (the
                    // assertion itself is the credential), so the
                    // trust boundary is the provider's own `subjects`
                    // regex — every row is resolvable by issuer.
                    visible_account_id: None,
                    pagination: Pagination {
                        limit: 50,
                        count_disable: true,
                        ..Default::default()
                    },
                },
                &mut providers,
            )
            .await?;
        let provider = providers
            .data
            .into_iter()
            // The self 'cim' row represents cim's own OP — its tokens
            // are issued by us and must never be accepted as
            // federation assertions (it is also never bound to a role).
            .filter(|p| p.name != crate::oidc::SELF_PROVIDER_NAME)
            .find(|p| p.issuer == issuer)
            .ok_or_else(|| errors::forbidden("untrusted identity provider"))?;

        // The provider's role comes from its `role_assignment` edge;
        // the federation policy rides the same role via
        // `role_policy_binding`. Both live in storage — the server
        // never sees the join.
        let role_id =
            match app.store.oidc_provider.role_id_for(&provider.id).await? {
                Some(role_id) => role_id,
                None => {
                    return Err(errors::forbidden("oidc provider is unbound"));
                }
            };
        let statements = app.store.policy.statements_for_role(&role_id).await?;

        let keys = provider_keys(&provider).await?;
        let claims = verify_assertion(
            &provider,
            app.config.require_aud,
            &opts.assertion,
            kid,
            &keys,
        )?;
        // Statements evaluated over the assertion claims — same table
        // as authz, same matcher; only the request context differs.
        let subject = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let mut context = HashMap::new();
        for (k, v) in claims.iter() {
            if let Ok(raw) = serde_json::value::to_raw_value(v) {
                context.insert(k.clone(), raw);
            }
        }
        let req = cim_pim::Request {
            resource: format!("oidc-provider:{}", provider.name),
            action: "assume".to_owned(),
            subject: subject.clone(),
            context,
        };
        app.matcher
            .is_allow(&statements, &req)
            .map_err(|err| errors::forbidden(&err.to_string()))?;
        let resp = issue_session(app, &provider, role_id, &subject).await?;

        // The operator log keeps the token-surface shape: every
        // grant records `token.<grant_type>` with the subject.
        crate::services::audit::record_token_grant(
            app,
            "federation.jwt_bearer",
            "external",
            None,
            true,
        )
        .await;
        Ok(resp)
    }
}

/// Mint the federation session JWT — the terminal answer of the
/// jwt-bearer grant, shaped exactly like every other `/token`
/// response. The synthetic principal carries the mapped role and a
/// restriction scoping it to the provider's owning account; nothing
/// is stored (the token dies at its short expiry, the issuance is
/// audited by the grant handler). The audience is the resource
/// server — the self provider id (RFC 9068 §2), the same value every
/// other mint path stamps, so the API gate binds it.
async fn issue_session(
    app: &AppState,
    provider: &OidcProvider,
    role_id: String,
    subject: &str,
) -> Result<TokenResponse> {
    let ttl = app.config.sts_ttl;
    let session_subject = format!("oidc:{}:{}", provider.id, subject);
    let store = crate::oidc::store::OIDCStoreImpl::new(app.clone());
    let aud =
        crate::oidc::authorize::audience_for(&store.self_provider_id().await?);

    let claims = Claims {
        claim: cim_storage::Claim {
            sub: session_subject,
            ..Default::default()
        },
        aud,
        roles: vec![role_id],
        act: Some(subject.to_owned()),
        restriction: Some(Restriction {
            accounts: provider
                .account_id
                .clone()
                .map(|account| vec![account])
                .unwrap_or_default(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (session_token, expires_in) =
        app.access_token.token_with_ttl(&claims, ttl).await?;

    Ok(TokenResponse {
        access_token: session_token,
        token_type: "bearer".to_owned(),
        expires_in,
        refresh_token: None,
        id_token: None,
        scopes: None,
    })
}
