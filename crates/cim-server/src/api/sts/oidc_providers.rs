//! Trusted external OIDC providers (federation registry).
//!
//! A provider pins the external issuer, the JWKS, and the audience the
//! federation expects on assertions. The statements that gate the role
//! assumption are stored as a regular `policy` row and bound to the
//! same role the provider assumes — i.e. `oidc-provider`, role and
//! policy all meet via the polymorphic `role_assignment` table. From
//! the PDP's perspective there is no difference between a federation
//! policy and an authz policy: both end up as `principal_type = Policy`
//! rows on the same `role_id`.

use axum::{response::Response, routing::get, Json, Router};
use http::StatusCode;
use sqlx::{MySqlPool, Row};

use crate::error::Result;
use cim_slo::{errors, next_id};
use cim_storage::{
    oidc_provider::{Content, ListParams, OidcProvider},
    policy::Policy,
    role_assignment::{PrincipalType, RoleAssignment},
    role_policy_binding::RolePolicyBinding,
    Interface, WatchInterface, ID,
};

use crate::{
    api::list_watch,
    auth::Info,
    services::authorization::account_context,
    valid::{ListWatch, Valid, ValidPath},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/oidc_providers", get(list_provider).post(create_provider))
        .route(
            "/oidc_providers/{id}",
            get(get_provider).put(put_provider).delete(delete_provider),
        )
        .with_state(state)
}
/// Resolve the `policy.id` bound to the same role the provider
/// assumes. The federation policy is the `policy` row whose
/// `role_policy_binding.role_id` shares `role_id` with the
/// provider's `role_assignment(principal_type=OidcProvider)` row.
///
/// Returns `Ok(None)` when no provider→role binding exists yet, or
/// when the role has no policy attached yet. Returns `Err(bad_request)`
/// if more than one policy shares that role — the contract is one
/// federation policy per provider.
async fn find_provider_policy_id(
    pool: &MySqlPool,
    provider_id: &str,
) -> Result<Option<String>> {
    let rows = sqlx::query(
        r#"SELECT p.id
             FROM `policy` p
             INNER JOIN `role_policy_binding` rpb
                 ON rpb.`policy_id` = p.id
                AND rpb.`deleted` = 0
             INNER JOIN `role_assignment` ra_o
                 ON ra_o.`principal_type` = 5
                AND ra_o.`principal_id` = ?
                AND ra_o.`role_id` = rpb.`role_id`
                AND ra_o.`deleted` = 0
            WHERE p.`deleted` = 0"#,
    )
    .bind(provider_id)
    .fetch_all(pool)
    .await
    .map_err(errors::any)?;
    match rows.len() {
        0 => Ok(None),
        1 => Ok(Some(
            rows[0]
                .try_get::<u64, _>("id")
                .map_err(errors::any)?
                .to_string(),
        )),
        n => Err(crate::error::AppError::from(errors::bad_request(&format!(
            "expected at most one policy bound to oidc_provider {provider_id}, found {n}"
        )))),
    }
}

/// Resolve the `role_id` the provider is bound to via
/// `role_assignment(principal_type=OidcProvider)`.
async fn find_provider_role_id(
    pool: &MySqlPool,
    provider_id: &str,
) -> Result<Option<String>> {
    let row = sqlx::query(
        r#"SELECT `role_id` FROM `role_assignment`
            WHERE `principal_type` = 5 AND `principal_id` = ? AND `deleted` = 0"#,
    )
    .bind(provider_id)
    .fetch_optional(pool)
    .await
    .map_err(errors::any)?;
    Ok(match row {
        Some(v) => Some(
            v.try_get::<u64, _>("role_id")
                .map_err(errors::any)?
                .to_string(),
        ),
        None => None,
    })
}

async fn create_provider(
    mut info: Info,
    app: AppState,
    Valid(Json(input)): Valid<Json<Content>>,
) -> Result<(StatusCode, Json<ID>)> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let provider_id = next_id().map_err(errors::any)?;
    let policy_id = next_id().map_err(errors::any)?;
    let assignment_id = next_id().map_err(errors::any)?;
    let policy_binding_id = next_id().map_err(errors::any)?;
    let account_id = input.account_id.clone().unwrap_or_else(|| target.clone());

    // 1. Federation statement as a regular policy row.
    app.store
        .policy
        .create(&Policy {
            id: policy_id.to_string(),
            account_id: input.account_id.clone(),
            desc: format!("{}:policy", input.name),
            version: "v1.0.0".to_owned(),
            statement: input.statement.clone(),
            ..Default::default()
        })
        .await?;

    // 2. The provider row itself (no statement, no role id).
    app.store
        .oidc_provider
        .create(&OidcProvider {
            id: provider_id.to_string(),
            account_id: input.account_id,
            name: input.name,
            issuer: input.issuer,
            jwks_uri: input.jwks_uri,
            audience: input.audience,
            // `login_callback_uri` is the callback URI the login
            // flow hands the browser to. Operators must set it
            // explicitly: the self 'cim' row uses `CALLBACK_PATH`
            // (its own form handler); external rows point at their
            // IdP-side authorize / callback URL. We do not
            // auto-fill here — a missing `login_callback_uri` would
            // either dead-end the user or silently re-route them to
            // the built-in page.
            login_callback_uri: input.login_callback_uri,
            client_id: input.client_id,
            ..Default::default()
        })
        .await?;

    // 3. Provider → role via polymorphic role_assignment.
    app.store
        .role_assignment
        .create(&RoleAssignment {
            id: assignment_id.to_string(),
            role_id: input.role_id.clone(),
            principal_type: PrincipalType::OidcProvider,
            principal_id: provider_id.to_string(),
            condition: None,
            ..Default::default()
        })
        .await?;

    // 4. Policy → same role via the dedicated role_policy_binding
    //    table (mirrors the admin binding path).
    app.store
        .role_policy_binding
        .create(&RolePolicyBinding {
            id: policy_binding_id.to_string(),
            account_id,
            role_id: input.role_id,
            policy_id: policy_id.to_string(),
            condition: None,
            ..Default::default()
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(ID {
            id: provider_id.to_string(),
        }),
    ))
}
async fn list_provider(
    mut info: Info,
    app: AppState,
    list_params: ListWatch<ListParams>,
) -> Result<Response> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    list_watch(
        app.store.oidc_provider.clone(),
        list_params,
        |value, opts| {
            if let Some(v) = &opts.id {
                if value.id.ne(v) {
                    return true;
                }
            }
            if let Some(v) = &opts.name {
                if value.name.ne(v) {
                    return true;
                }
            }
            false
        },
    )
    .await
}

async fn get_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<OidcProvider>> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut result).await?;
    Ok(result.into())
}

async fn delete_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;

    // Tear down the symmetric bindings before soft-deleting the
    // provider itself. The principal→role edge lives on
    // `role_assignment`; the role↔policy edge lives on
    // `role_policy_binding`. Both are removed here.
    let role_id = find_provider_role_id(&app.pool, &id).await?;
    let policy_id = find_provider_policy_id(&app.pool, &id).await?;

    if let Some(role_id) = role_id {
        let rows = sqlx::query(
            r#"SELECT `id` FROM `role_assignment`
                WHERE `principal_type` = 5 AND `principal_id` = ? AND `role_id` = ?
                  AND `deleted` = 0"#,
        )
        .bind(&id)
        .bind(&role_id)
        .fetch_all(&app.pool)
        .await
        .map_err(errors::any)?;
        for row in rows {
            let row_id = row.try_get::<u64, _>("id").map_err(errors::any)?;
            sqlx::query(
                r#"UPDATE `role_assignment`
                      SET `deleted` = `id`, `deleted_at` = now()
                    WHERE `id` = ? AND `deleted` = 0"#,
            )
            .bind(row_id)
            .execute(&app.pool)
            .await
            .map_err(errors::any)?;
        }

        if let Some(policy_id) = policy_id.as_ref() {
            let rows = sqlx::query(
                r#"SELECT `id` FROM `role_policy_binding`
                    WHERE `role_id` = ? AND `policy_id` = ? AND `deleted` = 0"#,
            )
            .bind(&role_id)
            .bind(policy_id)
            .fetch_all(&app.pool)
            .await
            .map_err(errors::any)?;
            for row in rows {
                let row_id =
                    row.try_get::<u64, _>("id").map_err(errors::any)?;
                sqlx::query(
                    r#"UPDATE `role_policy_binding`
                          SET `deleted` = `id`, `deleted_at` = now()
                        WHERE `id` = ? AND `deleted` = 0"#,
                )
                .bind(row_id)
                .execute(&app.pool)
                .await
                .map_err(errors::any)?;
            }
        }
    }

    if let Some(policy_id) = policy_id {
        let mut policy = Policy {
            id: policy_id.clone(),
            ..Default::default()
        };
        app.store.policy.get(&mut policy).await?;
        app.store.policy.delete(&policy).await?;
    }

    let result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.delete(&result).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_provider(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<Content>>,
) -> Result<StatusCode> {
    let target = info.default_account();
    info.is_allow(&app, account_context(&target)).await?;
    let mut result = OidcProvider {
        id: id.clone(),
        ..Default::default()
    };
    app.store.oidc_provider.get(&mut result).await?;
    let new_name = content.name.clone();
    let new_statement = content.statement.clone();
    let new_role_id = content.role_id.clone();
    result.name = content.name;
    result.issuer = content.issuer;
    result.jwks_uri = content.jwks_uri;
    result.audience = content.audience;
    result.login_callback_uri = content.login_callback_uri;
    result.client_id = content.client_id;
    app.store.oidc_provider.put(&result).await?;

    // The provider row itself carries no role_id / statement; both
    // live on the polymorphic role_assignment graph. Updates to the
    // statements or the bound role reach those tables directly.
    let existing_policy_id = find_provider_policy_id(&app.pool, &id).await?;
    let policy_id = match &existing_policy_id {
        Some(v) => v.clone(),
        None => next_id().map_err(errors::any)?.to_string(),
    };

    let policy_account_id =
        content.account_id.clone().or(result.account_id.clone());
    let policy_desc = format!("{}:policy", new_name);
    if let Some(existing_id) = existing_policy_id.as_ref() {
        let mut policy = Policy {
            id: existing_id.clone(),
            ..Default::default()
        };
        app.store.policy.get(&mut policy).await?;
        policy.account_id = policy_account_id;
        policy.desc = policy_desc;
        policy.version = "v1.0.0".to_owned();
        policy.statement = new_statement.clone();
        app.store.policy.put(&policy).await?;
    } else {
        app.store
            .policy
            .create(&Policy {
                id: policy_id.clone(),
                account_id: policy_account_id,
                desc: policy_desc,
                version: "v1.0.0".to_owned(),
                statement: new_statement.clone(),
                ..Default::default()
            })
            .await?;
    }

    // If the role changed, re-issue the OidcProvider→role edge on
    // `role_assignment` and the role↔policy edge on
    // `role_policy_binding`, both on the new role.
    let prior_role = find_provider_role_id(&app.pool, &id).await?;
    if prior_role.as_deref() != Some(new_role_id.as_str()) {
        if let Some(role_id) = prior_role {
            let rows = sqlx::query(
                r#"SELECT `id` FROM `role_assignment`
                    WHERE `principal_type` = 5 AND `principal_id` = ? AND `role_id` = ?
                      AND `deleted` = 0"#,
            )
            .bind(&id)
            .bind(&role_id)
            .fetch_all(&app.pool)
            .await
            .map_err(errors::any)?;
            for row in rows {
                let row_id =
                    row.try_get::<u64, _>("id").map_err(errors::any)?;
                sqlx::query(
                    r#"UPDATE `role_assignment`
                          SET `deleted` = `id`, `deleted_at` = now()
                        WHERE `id` = ? AND `deleted` = 0"#,
                )
                .bind(row_id)
                .execute(&app.pool)
                .await
                .map_err(errors::any)?;
            }

            let rows = sqlx::query(
                r#"SELECT `id` FROM `role_policy_binding`
                    WHERE `role_id` = ? AND `policy_id` = ? AND `deleted` = 0"#,
            )
            .bind(&role_id)
            .bind(&policy_id)
            .fetch_all(&app.pool)
            .await
            .map_err(errors::any)?;
            for row in rows {
                let row_id =
                    row.try_get::<u64, _>("id").map_err(errors::any)?;
                sqlx::query(
                    r#"UPDATE `role_policy_binding`
                          SET `deleted` = `id`, `deleted_at` = now()
                        WHERE `id` = ? AND `deleted` = 0"#,
                )
                .bind(row_id)
                .execute(&app.pool)
                .await
                .map_err(errors::any)?;
            }
        }
        let provider_binding_id = next_id().map_err(errors::any)?.to_string();
        app.store
            .role_assignment
            .create(&RoleAssignment {
                id: provider_binding_id,
                role_id: new_role_id.clone(),
                principal_type: PrincipalType::OidcProvider,
                principal_id: id.clone(),
                condition: None,
                ..Default::default()
            })
            .await?;
        let policy_binding_id = next_id().map_err(errors::any)?.to_string();
        app.store
            .role_policy_binding
            .create(&RolePolicyBinding {
                id: policy_binding_id,
                policy_id,
                condition: None,
                ..Default::default()
            })
            .await?;
    }

    Ok(StatusCode::NO_CONTENT)
}
