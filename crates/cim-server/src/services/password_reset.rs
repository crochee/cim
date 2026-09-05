//! One-time password-reset / invite codes: minting, digest-only
//! persistence and delivery.
//!
//! Two flows mint codes here — self-service recovery
//! (`POST /apis/v1/password-reset`) and admin-triggered reset /
//! invitation (`POST /apis/v1/users/{id}/password-reset`, `invite:
//! true` on user create). The client is handed a random uuid v4 code
//! exactly once; only its SHA-256 hex digest is persisted (same
//! discipline as refresh tokens), rows are single-use (atomic
//! `consumed_at` claim at confirm time) and the cleanup loop bounds
//! table growth.
//!
//! Delivery: when the server is configured with both `smtp_url` and
//! `mail_from`, codes are emailed to the user's address. Otherwise —
//! or when the user has no address — the code is returned in the API
//! response (documented dev / self-host mode; the response type
//! marks the field as such).

use std::sync::LazyLock;

use lettre::message::{header::ContentType, Mailbox, Message};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use cim_slo::{
    crypto::password::{encrypt, verify},
    errors, Result,
};
use cim_storage::{password_reset::PasswordReset, user::User, Interface};

use crate::AppState;

/// Self-service reset codes stay valid 30 minutes.
pub const RESET_TTL_SECS: i64 = 30 * 60;
/// Invitation codes stay valid 7 days — the invitee may not check
/// mail the moment the admin clicks create.
pub const INVITE_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// How a one-time code left the server.
#[derive(Debug)]
pub struct Delivery {
    /// True when the code was emailed; false = dev / self-host mode
    /// and the caller must surface `token` to the user directly.
    pub delivered: bool,
    /// The one-time code when `delivered == false`; never set when
    /// SMTP delivery happened.
    pub token: Option<String>,
}

/// Mint a fresh one-time code — the only random value the user ever
/// holds. Its SHA-256 digest is what gets stored (`token_hash`).
pub fn mint_code() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Timing equaliser for the unknown-email path (CIM-006 pattern):
/// burn the same argon2 cost a real verification would, so response
/// latency cannot distinguish "no such email" from "code issued".
/// The dummy envelope is built once with the same helper the storage
/// layer uses for real passwords; the result is discarded.
pub fn dummy_verify(input: &str) {
    const DUMMY_PASSWORD: &str = "cim-dummy-password";
    const DUMMY_SECRET: &str = "cim-dummy-secret";
    static DUMMY_ENVELOPE: LazyLock<String> = LazyLock::new(|| {
        encrypt(DUMMY_PASSWORD, DUMMY_SECRET)
            .expect("static dummy envelope must encrypt")
    });
    let _ = verify(DUMMY_ENVELOPE.as_str(), input, DUMMY_SECRET);
}

/// Email a one-time code over SMTP. Only called when `smtp_url` AND
/// `mail_from` are configured and the recipient address is present.
async fn send_mail(
    app: &AppState,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<()> {
    let smtp_url =
        app.config.smtp_url.as_deref().ok_or_else(|| {
            errors::Error::internal("smtp_url is not configured")
        })?;
    let mail_from = app.config.mail_from.as_deref().ok_or_else(|| {
        errors::Error::internal("mail_from is not configured")
    })?;

    let email = Message::builder()
        .from(mail_from.parse::<Mailbox>().map_err(errors::any)?)
        .to(to.parse::<Mailbox>().map_err(errors::any)?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_owned())
        .map_err(errors::any)?;
    let mailer = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
        .map_err(errors::any)?
        .build();
    mailer.send(email).await.map_err(errors::any)?;
    Ok(())
}

/// Mint a one-time code for `user`, persist only its digest and
/// deliver it. Returns how the code left the server.
///
/// SMTP delivery happens only when the server is configured with
/// both `smtp_url` and `mail_from` AND the user carries an email
/// address; otherwise the caller receives the code back so the API
/// response can surface it (documented dev / self-host mode). An
/// SMTP transport failure propagates — the code is never silently
/// downgraded to a response token.
pub async fn issue(
    app: &AppState,
    purpose: &str,
    ttl_secs: i64,
    user: &User,
) -> Result<Delivery> {
    let code = mint_code();
    let row = PasswordReset {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        purpose: purpose.to_owned(),
        token_hash: cim_storage::hash_password_reset_token(&code),
        expiry: chrono::Utc::now().timestamp() + ttl_secs,
        ..Default::default()
    };
    app.store.password_reset.create(&row).await?;

    let confirm_url =
        format!("{}/password-reset?token={}", app.config.base_url(), code);
    if app.config.smtp_url.is_some() && app.config.mail_from.is_some() {
        if let Some(email) = user.claim.email.as_deref() {
            let (subject, body) = match purpose {
                "invite" => (
                    "cim account invitation",
                    format!(
                        "You have been invited to cim. Your one-time \
                         code is {code}\n\nClaim your account at \
                         {confirm_url}",
                    ),
                ),
                _ => (
                    "cim password reset code",
                    format!(
                        "Your one-time password reset code is {code}\n\n\
                         Confirm the new password at {confirm_url}",
                    ),
                ),
            };
            send_mail(app, email, subject, &body).await?;
            return Ok(Delivery {
                delivered: true,
                token: None,
            });
        }
        // SMTP configured but this user has no address — there is no
        // mailbox to send to, fall back to the dev-mode response.
    }
    Ok(Delivery {
        delivered: false,
        token: Some(code),
    })
}

#[cfg(test)]
mod tests {
    use super::{dummy_verify, mint_code};

    #[test]
    fn minted_codes_are_uuid_shaped_and_unique() {
        let a = mint_code();
        let b = mint_code();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(a.split('-').count(), 5);
    }

    #[test]
    fn dummy_verify_runs_without_panicking() {
        // The absent-user path burns this; it must never fail.
        dummy_verify("nobody@example.com");
    }
}
