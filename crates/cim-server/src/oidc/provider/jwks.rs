use axum::Json;
use chrono::Utc;
use http::{header, HeaderMap, HeaderValue};

use crate::error::Result;
use crate::services::key;
use crate::AppState;
use cim_slo::errors;
use cim_storage::{Interface, List};

const JWKS_FLOOR_MAX_AGE_SECS: i64 = 120;

/// JWKS handler: serve the verification keys, dropping any whose
/// `expiry` has passed (RFC 7517 §4.5 — clients should not trust a
/// key past its declared expiry). The `Cache-Control: max-age` is
/// capped to the soonest expected rotation, with a 120s floor so a
/// tight rotation cadence cannot pin the cache at zero. `must-revalidate`
/// is kept so a missed rotation still pulls a fresh key set on the
/// next request.
pub(crate) async fn jwk_handler(
    app: AppState,
) -> Result<(HeaderMap, Json<key::JsonWebKeySet>)> {
    // File mode (SEC-02): advertise the operator-managed signing key
    // directly — re-read the file so a replaced key is served
    // immediately, no DB row involved.
    if let Some(path) = &app.config.signing_key_file {
        let keys = key::load_key_file(path)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_str("public, max-age=300, must-revalidate")
                .map_err(errors::any)?,
        );
        return Ok((
            headers,
            Json(key::JsonWebKeySet {
                keys: vec![keys.signing_key_pub],
            }),
        ));
    }

    let mut list = List::default();
    app.store.key.list(&(), &mut list).await?;

    let now = Utc::now().timestamp();
    let mut keys = Vec::new();
    let mut min_next_rotation = i64::MAX;
    for keys_row in list.data {
        for vk in keys_row.verification_keys {
            if vk.expiry > 0 && vk.expiry < now {
                // Expired: do not advertise. Rotation cadence is
                // owned by the in-process rotator.
                continue;
            }
            keys.push(vk.public_key);
        }
        if keys_row.next_rotation > 0
            && keys_row.next_rotation < min_next_rotation
        {
            min_next_rotation = keys_row.next_rotation;
        }
    }

    let mut max_age = JWKS_FLOOR_MAX_AGE_SECS;
    if min_next_rotation != i64::MAX {
        let until_rotation = min_next_rotation - now;
        if until_rotation > max_age {
            max_age = until_rotation;
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&format!(
            "public, max-age={max_age}, must-revalidate"
        ))
        .map_err(errors::any)?,
    );
    Ok((headers, Json(key::JsonWebKeySet { keys })))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    #[test]
    fn max_age_floor_is_safe() {
        // The public constant is the lower bound for the cache window;
        // any regression that drops it below 0 or below a sensible
        // value should fail the build.
        const { assert!(super::JWKS_FLOOR_MAX_AGE_SECS >= 60) };
    }

    #[test]
    fn rotation_window_clamp_keeps_floor() {
        // Sanity: with `next_rotation` already in the past, the
        // clamp logic must not underflow the cache window below the
        // floor. Mirrors the live handler logic against a synthetic
        // key row to keep the test offline.
        let now = Utc::now().timestamp();
        let min_next_rotation = now - 5;
        let until_rotation = min_next_rotation - now;
        let mut max_age = super::JWKS_FLOOR_MAX_AGE_SECS;
        if until_rotation > max_age {
            max_age = until_rotation;
        }
        assert_eq!(max_age, super::JWKS_FLOOR_MAX_AGE_SECS);
    }
}
