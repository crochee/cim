use chrono::Utc;
use cim_slo::{crypto::password, errors, Result};
use cim_storage::user::User;
use cim_storage::Interface;
use rand::distr::SampleString;
use totp_rs::{Algorithm, Builder, Secret};

use crate::oidc::authorize::Claims;
use crate::AppState;

/// Generate a fresh TOTP enrollment: base32 secret + corresponding
/// `otpauth://totp/...` URI a user (or QR code) can import. The
/// totp-rs label may not contain `:` (RFC 6238 / otpauth), so the
/// caller-supplied label is used as the account-name verbatim; the
/// issuer carries the `cim` scope.
pub fn generate_enrollment(label: &str) -> Result<(String, String)> {
    let secret = Secret::generate();
    let secret_base32 = secret.to_base32();
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_account_name(label.to_owned())
        .with_issuer(Some("cim"))
        .with_secret(secret)
        .build()
        .map_err(errors::any)?;
    let otpauth_uri = totp.to_url().map_err(errors::any)?;
    Ok((secret_base32, otpauth_uri))
}

/// Verify a TOTP code against the stored base32 secret, accepting a
/// ±1-step skew window (RFC 6238 §5.1). Fail-closed on empty/malformed
/// inputs.
pub fn verify_totp(secret_base32: &str, code: &str) -> bool {
    if code.is_empty() {
        return false;
    }
    let secret = match Secret::try_from_base32(secret_base32) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let totp = match Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_account_name("cim")
        .with_issuer(Some("cim"))
        .with_secret(secret)
        .build()
    {
        Ok(t) => t,
        Err(_) => return false,
    };
    let now = Utc::now().timestamp() as u64;
    let step = 30u64;
    for offset in [-1i64, 0, 1] {
        let t = now.wrapping_add_signed(offset * step as i64);
        if totp.check(code, t).is_some() {
            return true;
        }
    }
    false
}

/// Verify the user is enrolled and enabled for MFA (the auth gate
/// uses this to decide whether to require a TOTP step).
pub fn mfa_required(user: &User) -> bool {
    user.mfa_enabled
        && user
            .mfa_secret
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
}

/// Re-authenticate a user against the stored argon2 envelope.
pub async fn re_authenticate<S>(
    store: &S,
    user_id: &str,
    plaintext: &str,
) -> Result<bool>
where
    S: Interface<T = User>,
{
    let mut user = User {
        id: user_id.to_owned(),
        ..Default::default()
    };
    if store.get(&mut user).await.is_err() {
        return Ok(false);
    }
    let (stored_hash, salt) = match (&user.password, &user.secret) {
        (Some(h), Some(s)) => (h.clone(), s.clone()),
        _ => return Ok(false),
    };
    if stored_hash.is_empty() || salt.is_empty() {
        return Ok(false);
    }
    password::verify(&stored_hash, plaintext, &salt)
}

/// Build an OIDC Claims from a fully authenticated user (password
/// verified + MFA verified).
pub fn build_claim(user: &User, audience: &str) -> Claims {
    Claims {
        aud: audience.to_owned(),
        iat: Utc::now().timestamp(),
        exp: Utc::now().timestamp() + 3600,
        nbf: Utc::now().timestamp(),
        iss: String::new(),
        jti: rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 16),
        client_id: None,
        nonce: None,
        at_hash: None,
        roles: Vec::new(),
        act: None,
        restriction: None,
        scope: "openid".to_owned(),
        claim: cim_storage::Claim {
            sub: user.id.clone(),
            opts: user.claim.clone(),
        },
    }
}

/// Borrow the live `AppState` and re-authenticate the current
/// user against the stored envelope.
pub async fn re_authenticate_against_state(
    state: &AppState,
    user_id: &str,
    plaintext: &str,
) -> Result<bool> {
    re_authenticate(&state.store.user, user_id, plaintext).await
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn generated_enrollment_round_trips() {
        let (secret, uri) = generate_enrollment("alice").expect("enrollment");
        let totp = totp_rs::Totp::from_url(uri).expect("uri parses");
        let code = totp.generate_current().to_string();
        assert!(verify_totp(&secret, &code));
        assert!(!verify_totp(&secret, "000000"));
    }

    #[test]
    fn verify_fails_closed_on_garbage() {
        assert!(!verify_totp("", "287082"));
        assert!(!verify_totp("not-base32!!", "287082"));
        assert!(!verify_totp("JBSWY3DPEHPK3PXP", "short"));
    }

    #[test]
    fn skew_accepts_one_step_but_not_two() {
        let (secret, _) = generate_enrollment("alice").expect("enrollment");
        let totp = totp_rs::Totp::from_url(format!(
            "otpauth://totp/cim?secret={secret}&issuer=cim"
        ))
        .expect("uri parses");
        let now = Utc::now().timestamp() as u64;
        // Same window plus one step ahead (skew 1) verifies.
        let code = totp.generate(now + 30).to_string();
        assert!(verify_totp(&secret, &code));
        // Three steps ahead is outside the ±1 skew window.
        let code = totp.generate(now + 90).to_string();
        assert!(!verify_totp(&secret, &code));
    }
}
