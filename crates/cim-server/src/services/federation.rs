//! RFC 7523 federation: external workloads (CI/CD, other clouds)
//! present a short-lived JWT from a trusted external IdP; cim verifies
//! it against the provider's JWKS, evaluates the provider's trust
//! policy against the assertion claims and — on Allow — issues
//! temporary credentials bound to the provider's mapped role. This is
//! the "AssumeRoleWithOIDC" flow; repositories and pipelines keep zero
//! long-lived secrets.

use rand::distr::SampleString;
use std::collections::HashMap;

use chrono::Utc;
use jsonwebtoken as jwt;
use serde::Deserialize;
use sqlx::Row;
use tokio::sync::RwLock;

use crate::{
    oidc::token::{tokenx::JwkKey, Claims, Restriction, Token},
    AppState,
};
use cim_slo::{crypto::password, errors, next_id, Result};
use cim_storage::{
    oidc_provider, oidc_provider::OidcProvider, sts_session::StsSession,
    Interface, List, Pagination,
};

#[derive(Debug, Deserialize)]
pub struct AssertionOpts {
    /// The external IdP JWT (RFC 7523 `assertion`).
    pub assertion: String,
}

#[derive(Debug, serde::Serialize)]
pub struct FederationCredentials {
    /// Short-lived session JWT: use as `Authorization: Bearer ...`.
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    /// Temporary credential triple (STS AK/SK). The session token is
    /// what authorizes API calls; the AK/SK pair identifies the
    /// session for tooling that expects AWS-style credentials.
    pub access_key_id: String,
    pub secret_access_key: String,
}

#[derive(Debug, Default)]
struct JwksCache {
    // issuer -> (keys, fetched_at)
    entries: HashMap<String, (Vec<jsonwebkey::JsonWebKey>, i64)>,
}

static JWKS_CACHE: std::sync::OnceLock<RwLock<JwksCache>> =
    std::sync::OnceLock::new();

fn jwks_cache() -> &'static RwLock<JwksCache> {
    JWKS_CACHE.get_or_init(|| RwLock::new(JwksCache::default()))
}

const JWKS_CACHE_TTL: i64 = 300;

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

    let jwks_uri = if provider.jwks_uri.is_empty() {
        discover_jwks_uri(&provider.issuer).await?
    } else {
        provider.jwks_uri.clone()
    };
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

async fn discover_jwks_uri(issuer: &str) -> Result<String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let response = reqwest::get(&url).await.map_err(errors::any)?;
    let response = response.error_for_status().map_err(errors::any)?;
    let text = response.text().await.map_err(errors::any)?;
    #[derive(Deserialize)]
    struct Discovery {
        jwks_uri: String,
    }
    let doc: Discovery = serde_json::from_str(&text).map_err(errors::any)?;
    Ok(doc.jwks_uri)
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
            Err(err) => last_err = errors::any(err),
        }
    }
    Err(last_err)
}

/// The AssumeRoleWithOIDC flow.
pub async fn assume_role_with_oidc(
    app: &AppState,
    opts: &AssertionOpts,
) -> Result<FederationCredentials> {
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
        // The self 'cim' row represents cim's own OP — its tokens are
        // issued by us and must never be accepted as federation
        // assertions (it is also never bound to a role).
        .filter(|p| p.name != crate::oidc::SELF_PROVIDER_NAME)
        .find(|p| p.issuer == issuer)
        .ok_or_else(|| errors::forbidden("untrusted identity provider"))?;

    let role_id_row = sqlx::query(
        r#"SELECT `role_id` FROM `role_assignment`
            WHERE `principal_type` = 5 AND `principal_id` = ? AND `deleted` = 0
            LIMIT 1"#,
    )
    .bind(&provider.id)
    .fetch_optional(&app.pool)
    .await
    .map_err(errors::any)?;
    let role_id = match role_id_row {
        Some(v) => v.try_get::<u64, _>("role_id").map_err(errors::any)?,
        None => return Err(errors::forbidden("oidc provider is unbound")),
    };
    let policy_rows = sqlx::query(
        r#"SELECT p.`statement`
             FROM `policy` p
             INNER JOIN `role_policy_binding` rpb
                 ON rpb.`policy_id` = p.id
                AND rpb.`role_id` = ?
                AND rpb.`deleted` = 0
            WHERE p.`deleted` = 0"#,
    )
    .bind(role_id)
    .fetch_all(&app.pool)
    .await
    .map_err(errors::any)?;
    let mut statements: Vec<cim_pim::Statement> = Vec::new();
    for row in policy_rows {
        let stmt: sqlx::types::Json<Vec<cim_pim::Statement>> =
            row.try_get("statement").map_err(errors::any)?;
        statements.extend(stmt.0);
    }

    let keys = provider_keys(&provider).await?;
    let claims = verify_assertion(
        &provider,
        app.config.require_aud,
        &opts.assertion,
        kid,
        &keys,
    )?;
    // Statements evaluated over the assertion claims — same table as
    // authz, same matcher; only the request context differs.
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
    issue_session(app, &provider, role_id.to_string(), &subject, claims).await
}

async fn issue_session(
    app: &AppState,
    provider: &OidcProvider,
    role_id: String,
    subject: &str,
    claims: serde_json::Map<String, serde_json::Value>,
) -> Result<FederationCredentials> {
    let ttl = app.config.sts_ttl;
    let session_subject = format!("oidc:{}:{}", provider.id, subject);

    // Session JWT: synthetic principal carrying the mapped role. The
    // session is scoped to the provider's owning account (restriction
    // only ever narrows), so API defaults target that account subtree.
    let id_token_claims = Claims {
        claim: cim_storage::Claim {
            sub: session_subject.clone(),
            ..Default::default()
        },
        roles: vec![role_id.clone()],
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
    let (session_token, _exp) = app
        .access_token
        .token_with_ttl(&id_token_claims, ttl)
        .await?;

    // Temporary AK/SK triple.
    let access_key_id = format!(
        "AS{}",
        rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 20)
    );
    let secret_access_key =
        rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 40);
    let secret_hash = password::encrypt(&secret_access_key, "")?;

    let id = next_id().map_err(errors::any)?;
    // `token_with_ttl` returns the RELATIVE TTL (RFC 6749 §4.2.2) per
    // `tokenx.rs`. StsSession.expiry is documented as unix seconds; a
    // consumer reading it would otherwise get a value `now-relative`
    // in the past. Compute the absolute time here.
    let session_exp = Utc::now().timestamp() + ttl;
    app.store
        .sts_session
        .put(&StsSession {
            id: id.to_string(),
            account_id: provider.account_id.clone(),
            provider_id: Some(provider.id.clone()),
            role_id: Some(role_id),
            subject: session_subject,
            access_key_id: access_key_id.clone(),
            secret_hash,
            expiry: session_exp,
            ..Default::default()
        })
        .await?;

    let _ = claims; // kept for future audit detail
    Ok(FederationCredentials {
        access_token: session_token,
        token_type: "bearer",
        expires_in: ttl,
        access_key_id,
        secret_access_key,
    })
}
