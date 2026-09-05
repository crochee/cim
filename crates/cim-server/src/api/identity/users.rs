use axum::{
    response::Response,
    routing::{delete, get, post},
    Json, Router,
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::error::Result;
use cim_slo::errors;
use cim_slo::regexp::check_password;
use cim_storage::{hash_password_reset_token, user, user::User, Interface};

use crate::{
    api::list,
    auth::{Info, OptionalInfo},
    oidc::store::{OIDCStore, OIDCStoreImpl},
    services::{
        self,
        authorization::{account_context, is_platform_chain},
    },
    valid::{Valid, ValidPath},
    AppState,
};

pub fn new_router(state: AppState) -> Router {
    Router::new()
        .route("/users", get(list_user).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).put(put_user).delete(delete_user),
        )
        .route("/users/{id}/mfa/enroll", post(mfa_enroll))
        .route("/users/{id}/mfa/verify", post(mfa_verify))
        .route("/users/{id}/mfa", delete(mfa_disable))
        // Public (unauthenticated) one-time-code endpoints — the
        // forgot/confirm handlers take no `Info`, so a missing or
        // invalid bearer token is irrelevant here.
        .route("/password-reset", post(forgot_password))
        .route("/password-reset/confirm", post(confirm_password_reset))
        // Authenticated admin-triggered reset (PDP-gated, same as
        // every other user handler).
        .route("/users/{id}/password-reset", post(admin_password_reset))
        .with_state(state)
}

async fn create_user(
    app: AppState,
    OptionalInfo(mut info): OptionalInfo,
    Valid(Json(mut input)): Valid<Json<user::Content>>,
) -> Result<(StatusCode, Json<services::bootstrap::Created>)> {
    if let Some(info) = info.as_mut() {
        // Scoped collection-level check: the new user's account when
        // given, else the caller's home account — and creation defaults
        // to that same target.
        let target = input
            .account_id
            .clone()
            .unwrap_or_else(|| info.account_id.clone());
        info.is_allow(&app, account_context(&target)).await?;
        input.account_id = Some(target);
    }
    // No token: bootstrap path, only allowed while no account exists
    // (enforced by services::bootstrap::create_user).
    let created = services::bootstrap::create_user(app, input).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_user(
    mut info: Info,
    app: AppState,
    Valid(mut opts): Valid<user::ListParams>,
) -> Result<Response> {
    // Default the scope to the caller's (or restricted) account so tenant
    // listings never leak across accounts.
    let target = opts
        .account_id
        .clone()
        .unwrap_or_else(|| info.default_account());
    opts.account_id = Some(target.clone());
    info.is_allow(&app, account_context(&target)).await?;
    list(app.store.user.clone(), opts).await
}

async fn get_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<User>> {
    let mut result = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    result.secret = None;
    result.password = None;
    // The TOTP secret is shown exactly once, at enrollment time; it
    // never appears in user responses (`mfa_enabled` stays visible).
    result.mfa_secret = None;
    Ok(result.into())
}

async fn delete_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<StatusCode> {
    let mut result = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut result).await?;
    info.is_allow(&app, account_context(&result.account_id))
        .await?;
    app.store.user.delete(&result).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "user.delete",
        &info.subject,
        None,
        Some(&result.account_id),
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
async fn put_user(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(content)): Valid<Json<user::Content>>,
) -> Result<StatusCode> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;

    // Self-service edits must prove the current credential: without
    // this, any caller with user-update rights on the account could
    // rotate the tenant admin's password and take it over. Admin
    // resets of OTHER users stay on the plain policy check (and are
    // audited below).
    let self_edit = info.subject == user.id;
    if self_edit {
        let Some(current) = content.current_password.as_deref() else {
            return Err(errors::forbidden(
                "current password is required to change your own user",
            )
            .into());
        };
        let ok = cim_slo::crypto::password::verify(
            user.password.as_deref().unwrap_or_default(),
            current,
            user.secret.as_deref().unwrap_or_default(),
        )?;
        if !ok {
            return Err(errors::unauthorized().into());
        }
    }

    user.desc = content.desc;
    user.claim = content.claim;
    // Password is optional on PUT: an omitted password preserves the
    // stored credential (the storage layer omits the secret/password
    // columns); a carried one rotates it. `None` here is what signals
    // "leave the credential alone".
    let credential_reset = content.password.is_some();
    user.password = content.password;
    user.attrs = content.attrs;
    app.store.user.update(&user).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "user.update",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({
            "id": id,
            "self_edit": self_edit,
            "credential_reset": credential_reset,
        })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /apis/v1/users/{id}/mfa/enroll` response: the fresh base32
/// secret plus the otpauth provisioning URI. The secret is shown
/// exactly once — the API returns it here and never again.
#[derive(Debug, Serialize)]
pub struct MfaEnrollment {
    pub secret: String,
    pub otpauth_uri: String,
}

/// Body of `POST /apis/v1/users/{id}/mfa/verify` and
/// `DELETE /apis/v1/users/{id}/mfa`: a TOTP code proving possession
/// of the enrolled secret.
#[derive(Debug, Deserialize, Validate)]
pub struct MfaCodeBody {
    #[validate(length(min = 6, max = 8))]
    pub code: String,
}

/// MFA administration is self-service or platform-only: the user may
/// enroll / verify / disable their own second factor, and platform
/// administrators may manage any user's. Ordinary account admins can
/// read `mfa_enabled` but cannot touch the secret or the
/// proof-of-possession codes. The PDP `is_allow` check runs first,
/// same as every other user handler.
async fn mfa_gate(app: &AppState, info: &Info, user: &User) -> Result<()> {
    if info.subject == user.id {
        return Ok(());
    }
    let chain = app.store.account.chain(&user.account_id).await?;
    if is_platform_chain(app, &chain).await {
        return Ok(());
    }
    Err(
        errors::forbidden("MFA enrollment is self-service or platform-only")
            .into(),
    )
}

/// `POST /apis/v1/users/{id}/mfa/enroll`: generate a fresh TOTP
/// secret and store it (still disabled) so the caller can scan /
/// enter it into an authenticator app. Each call regenerates the
/// secret while MFA is not yet enabled; an already-enabled account
/// refuses (409).
async fn mfa_enroll(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<MfaEnrollment>> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;
    mfa_gate(&app, &info, &user).await?;
    if user.mfa_enabled {
        return Err(
            errors::conflict("MFA is already enabled for this user").into()
        );
    }
    let (secret, otpauth_uri) =
        crate::services::mfa::generate_enrollment(&user.id)?;
    user.mfa_secret = Some(secret.clone());
    // `User::password` means "plaintext new password" on update; the
    // envelope `get` filled in would be re-encrypted under a fresh
    // salt and destroy the credential. None = leave it alone.
    user.password = None;
    app.store.user.update(&user).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "mfa.enroll",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    Ok(Json(MfaEnrollment {
        secret,
        otpauth_uri,
    }))
}

/// `POST /apis/v1/users/{id}/mfa/verify`: verify a TOTP code against
/// the stored secret and enable MFA. Idempotent for an already-
/// enabled account (any enrolled user can re-verify); a wrong code
/// is a 400.
async fn mfa_verify(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(body)): Valid<Json<MfaCodeBody>>,
) -> Result<StatusCode> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;
    mfa_gate(&app, &info, &user).await?;
    let secret = user.mfa_secret.as_deref().unwrap_or_default();
    if !crate::services::mfa::verify_totp(secret, &body.code) {
        crate::services::audit::record(
            &app,
            "admin",
            "mfa.verify",
            &info.subject,
            None,
            Some(&user.account_id),
            Some(serde_json::json!({ "id": id, "ok": false })),
        )
        .await;
        return Err(errors::bad_request("invalid TOTP code").into());
    }
    user.mfa_enabled = true;
    // `User::password` means "plaintext new password" on update; the
    // envelope `get` filled in would be re-encrypted under a fresh
    // salt and destroy the credential. None = leave it alone.
    user.password = None;
    app.store.user.update(&user).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "mfa.verify",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({ "id": id, "ok": true })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /apis/v1/users/{id}/mfa`: disable MFA. Requires a valid
/// current TOTP code (proof of possession), then clears the secret
/// and the enabled flag.
async fn mfa_disable(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
    Valid(Json(body)): Valid<Json<MfaCodeBody>>,
) -> Result<StatusCode> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;
    mfa_gate(&app, &info, &user).await?;
    let secret = user.mfa_secret.as_deref().unwrap_or_default();
    if !crate::services::mfa::verify_totp(secret, &body.code) {
        crate::services::audit::record(
            &app,
            "admin",
            "mfa.disable",
            &info.subject,
            None,
            Some(&user.account_id),
            Some(serde_json::json!({ "id": id, "ok": false })),
        )
        .await;
        return Err(errors::bad_request("invalid TOTP code").into());
    }
    user.mfa_secret = None;
    user.mfa_enabled = false;
    // `User::password` means "plaintext new password" on update; the
    // envelope `get` filled in would be re-encrypted under a fresh
    // salt and destroy the credential. None = leave it alone.
    user.password = None;
    app.store.user.update(&user).await?;
    crate::services::audit::record(
        &app,
        "admin",
        "mfa.disable",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({ "id": id, "ok": true })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Body of the public `POST /apis/v1/password-reset`: the address to
/// send the reset code to. The endpoint deliberately answers 202 for
/// every input, so the address cannot be probed for existence.
#[derive(Debug, Deserialize, Validate)]
pub struct ForgotPasswordBody {
    #[validate(length(min = 3, max = 254))]
    pub email: String,
}

/// Body of the public `POST /apis/v1/password-reset/confirm`: the
/// one-time code plus the new password. The password policy is the
/// same one the user create / update path enforces.
#[derive(Debug, Deserialize, Validate)]
pub struct ConfirmPasswordResetBody {
    #[validate(length(min = 36, max = 64))]
    pub token: String,
    #[validate(custom(function = "check_password"))]
    pub new_password: String,
}

/// `POST /apis/v1/password-reset` (public): mint a 30-minute reset
/// code for the user owning `email` and deliver it. Always answers
/// 202 — whether or not the address matches a user — so the endpoint
/// cannot be used to enumerate accounts. The absent-address path
/// burns the same argon2 cost as a real code path (CIM-006
/// dummy-verify pattern); delivery failures are logged, never
/// surfaced.
async fn forgot_password(
    app: AppState,
    Valid(Json(body)): Valid<Json<ForgotPasswordBody>>,
) -> Result<StatusCode> {
    let user = match app.store.user.get_by_email(&body.email).await {
        Ok(user) => user,
        Err(_) => {
            services::password_reset::dummy_verify(&body.email);
            return Ok(StatusCode::ACCEPTED);
        }
    };
    let delivered = match services::password_reset::issue(
        &app,
        "reset",
        services::password_reset::RESET_TTL_SECS,
        &user,
    )
    .await
    {
        Ok(delivery) => delivery.delivered,
        Err(err) => {
            tracing::warn!(%err, "password reset delivery failed");
            false
        }
    };
    crate::services::audit::record(
        &app,
        "authn",
        "password.reset.requested",
        &user.id,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({
            "id": &user.id,
            "delivered": delivered,
        })),
    )
    .await;
    Ok(StatusCode::ACCEPTED)
}

/// `POST /apis/v1/password-reset/confirm` (public): redeem a one-time
/// code and set a new password. The code is single-use: unknown,
/// expired and already-consumed tokens all fail with the same generic
/// error (anti-enumeration). Invite codes also enable the account
/// (status 0 → 1). The user's live refresh sessions are revoked, so
/// every device must re-authenticate after the change.
async fn confirm_password_reset(
    app: AppState,
    Valid(Json(body)): Valid<Json<ConfirmPasswordResetBody>>,
) -> Result<StatusCode> {
    let token_hash = hash_password_reset_token(&body.token);
    let row = match app
        .store
        .password_reset
        .get_by_token_hash(&token_hash)
        .await
    {
        Ok(row) => row,
        Err(_) => {
            return Err(errors::bad_request("invalid or expired token").into());
        }
    };
    // Atomic single-use claim: exactly one concurrent confirm wins;
    // consumed and expired rows report the same generic error.
    if !app.store.password_reset.consume(&row.id).await? {
        return Err(errors::bad_request("invalid or expired token").into());
    }

    let mut user = User {
        id: row.user_id.clone(),
        ..Default::default()
    };
    // The user may have been deleted between mint and confirm; that is
    // indistinguishable from a bad token (anti-enumeration).
    if app.store.user.get(&mut user).await.is_err() {
        return Err(errors::bad_request("invalid or expired token").into());
    }
    // Same storage update path as put_user: a fresh secret is minted
    // and the credential re-encrypted; everything else (claim, attrs,
    // MFA) is preserved untouched.
    user.password = Some(body.new_password);
    if row.purpose == "invite" {
        user.status = 1;
    }
    app.store.user.update(&user).await?;

    // A changed password invalidates every offline session: end them
    // under the self provider, exactly like `/end_session` does.
    let store = OIDCStoreImpl::new(app.clone());
    let self_provider_id = store.self_provider_id().await?;
    store
        .revoke_sessions_for_subject(&self_provider_id, &user.id)
        .await?;

    crate::services::audit::record(
        &app,
        "authn",
        "password.reset.completed",
        &user.id,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({
            "id": user.id,
            "purpose": row.purpose,
        })),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /apis/v1/users/{id}/password-reset` response: how the code
/// left the server. `token` is present only in dev / self-host mode
/// (SMTP unconfigured or the user has no address).
#[derive(Debug, Serialize)]
pub struct AdminPasswordReset {
    /// True when the code was emailed.
    pub delivered: bool,
    /// The one-time code when SMTP delivery is unavailable; the
    /// caller must hand it to the user out of band.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// `POST /apis/v1/users/{id}/password-reset` (authenticated): mint a
/// 30-minute reset code for one user and deliver it. Any caller the
/// PDP allows to update the user may trigger it (the same
/// `is_allow(account_context)` gate every user handler runs).
async fn admin_password_reset(
    mut info: Info,
    app: AppState,
    ValidPath(id): ValidPath<String>,
) -> Result<Json<AdminPasswordReset>> {
    let mut user = User {
        id: id.clone(),
        ..Default::default()
    };
    app.store.user.get(&mut user).await?;
    info.is_allow(&app, account_context(&user.account_id))
        .await?;
    let delivery = services::password_reset::issue(
        &app,
        "reset",
        services::password_reset::RESET_TTL_SECS,
        &user,
    )
    .await?;
    crate::services::audit::record(
        &app,
        "admin",
        "password.reset.requested",
        &info.subject,
        None,
        Some(&user.account_id),
        Some(serde_json::json!({
            "id": id,
            "delivered": delivery.delivered,
        })),
    )
    .await;
    Ok(Json(AdminPasswordReset {
        delivered: delivery.delivered,
        token: delivery.token,
    }))
}
