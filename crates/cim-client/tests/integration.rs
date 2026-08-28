//! Integration tests against an in-process axum mock of the cim API.
//! Exercises the full HTTP path: bearer injection, error envelopes,
//! the 401 → refresh → replay cycle, and the special PUT rotation.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::Path;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::json;
use tokio::net::TcpListener;

use cim_client::{CimClient, SessionManager};
use cim_slo::errors::Error;

/// Tokens accepted by /apis/v1/**. Empty ⇒ everything 401s.
type ValidTokens = Arc<Mutex<Vec<String>>>;

/// Bodies posted to /token, for form-field assertions.
type TokenBodies = Arc<Mutex<Vec<String>>>;

async fn spawn_mock(valid: ValidTokens) -> SocketAddr {
    spawn_mock_with_capture(valid, Arc::new(Mutex::new(vec![]))).await
}

async fn spawn_mock_with_capture(
    valid: ValidTokens,
    bodies: TokenBodies,
) -> SocketAddr {
    let users_state = valid.clone();
    let users = move |headers: HeaderMap| {
        let valid = users_state.clone();
        async move {
            let auth = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_default();
            let accepted = valid.lock().iter().any(|token| auth == *token);
            if !accepted {
                return (
                    axum::http::StatusCode::UNAUTHORIZED,
                    Json(json!({"code": "1010003", "message": "expired"})),
                )
                    .into_response();
            }
            Json(json!({
                "data": [{
                    "id": "1",
                    "account_id": "10",
                    "desc": "admin",
                    "email": "admin@example.com",
                    "status": 1,
                    "created_at": "2026-01-01T00:00:00",
                    "updated_at": "2026-01-01T00:00:00"
                }],
                "limit": 20,
                "offset": 0,
                "total": 1
            }))
            .into_response()
        }
    };

    let authz_state = valid.clone();
    let authz = move |headers: HeaderMap| {
        let valid = authz_state.clone();
        async move {
            let auth = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_default();
            let accepted = valid.lock().iter().any(|token| auth == *token);
            if accepted {
                axum::http::StatusCode::NO_CONTENT.into_response()
            } else {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    Json(json!({"code": "1010005", "message": "Forbidden. denied"})),
                )
                    .into_response()
            }
        }
    };

    let rotate = move |Path(id): Path<String>| async move {
        Json(json!({
            "id": id,
            "client_id": id,
            "client_secret": "rotated-secret"
        }))
    };

    let token = move |body: String| {
        let captured = bodies.clone();
        async move {
            captured.lock().push(body.clone());
            let grant = urlencoded_pairs(&body)
                .into_iter()
                .find(|(key, _)| key == "grant_type")
                .map(|(_, value)| value)
                .unwrap_or_default();
            match grant.as_str() {
                "password" => Json(json!({
                    "access_token": "t1",
                    "token_type": "bearer",
                    "expires_in": 3600,
                    "refresh_token": "r1",
                }))
                .into_response(),
                "refresh_token" => Json(json!({
                    "access_token": "t2",
                    "token_type": "bearer",
                    "expires_in": 3600,
                    "refresh_token": "r2",
                }))
                .into_response(),
                _ => (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(
                        json!({"code": "1010006", "message": "unknown grant"}),
                    ),
                )
                    .into_response(),
            }
        }
    };

    let app = Router::new()
        .route("/token", post(token))
        .route("/authz", post(authz))
        .route("/apis/v1/users", get(users))
        .route("/apis/v1/service_accounts/{id}", put(rotate));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn urlencoded_pairs(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect()
}

fn urlencoded_contains(body: &str, key: &str, value: &str) -> bool {
    urlencoded_pairs(body)
        .iter()
        .any(|(k, v)| k == key && v == value)
}

async fn logged_in_client(
    valid: &ValidTokens,
) -> (CimClient, Arc<SessionManager>) {
    let addr = spawn_mock(valid.clone()).await;
    let base = format!("http://{addr}");
    let session = Arc::new(SessionManager::new(&base).unwrap());
    let client = CimClient::new(&base).unwrap().with_session(session.clone());
    session
        .login_password("admin", "AdminPassword12345")
        .await
        .unwrap();
    (client, session)
}

#[tokio::test]
async fn login_and_list_users_roundtrip() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let (client, _) = logged_in_client(&valid).await;

    *valid.lock() = vec!["t1".into()];
    let users = client
        .users()
        .list(Default::default())
        .await
        .expect("list with fresh token");
    assert_eq!(users.data.len(), 1);
    assert_eq!(
        users.data[0].claim.email.as_deref(),
        Some("admin@example.com")
    );
    assert_eq!(users.total, Some(1));
}

#[tokio::test]
async fn revoked_token_refreshes_and_replays() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let (client, _) = logged_in_client(&valid).await;

    // The login token was revoked server-side; only the refreshed token
    // is accepted. The client must 401 → refresh → replay transparently.
    *valid.lock() = vec!["t2".into()];

    let users = client.users().list(Default::default()).await;
    assert!(users.is_ok(), "revocation must trigger refresh and replay");
}

#[tokio::test]
async fn dead_session_lifts_the_error_envelope() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let (client, _) = logged_in_client(&valid).await;

    // Nothing is accepted, including the refreshed token: the retry
    // 401s again and the envelope surfaces.
    let err = client
        .users()
        .list(Default::default())
        .await
        .expect_err("dead session must surface the envelope");
    assert!(err.is_unauthorized(), "expected 401, got {err}");
    match &err {
        Error::Api { code, message, .. } => {
            assert_eq!(code, "1010003");
            assert_eq!(message, "expired");
        }
        other => panic!("expected Api variant, got {other:?}"),
    }
}

#[tokio::test]
async fn service_account_rotation_returns_secret() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let (client, _) = logged_in_client(&valid).await;
    *valid.lock() = vec!["t1".into(), "t2".into()];

    let rotation = client
        .service_accounts()
        .rotate(
            "42",
            cim_client::ServiceAccountContent {
                name: "ci".into(),
                desc: "runner".into(),
                account_id: "10".into(),
            },
        )
        .await
        .expect("rotate should return the new secret");
    assert_eq!(rotation.client_id, "42");
    assert_eq!(rotation.client_secret, "rotated-secret");
}

#[tokio::test]
async fn authz_check_maps_status_to_bool() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let (client, _) = logged_in_client(&valid).await;

    let check = cim_client::AuthzCheck {
        resource: "crn:iam:user:1".into(),
        action: "get".into(),
        account_id: None,
        context: None,
    };

    // t1 rejected → 403 → Ok(false), not an error.
    assert!(!client.check(check.clone()).await.unwrap());

    *valid.lock() = vec!["t1".into()];
    assert!(client.check(check).await.unwrap());
}

#[tokio::test]
async fn password_grant_sends_required_form_fields() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let captured: TokenBodies = Arc::new(Mutex::new(vec![]));
    let addr = spawn_mock_with_capture(valid, captured.clone()).await;
    let base = format!("http://{addr}");

    let session = SessionManager::new(&base).unwrap();
    session
        .login_password("admin", "AdminPassword12345")
        .await
        .unwrap();

    let body = captured
        .lock()
        .first()
        .cloned()
        .expect("password grant body");
    assert!(urlencoded_contains(&body, "grant_type", "password"));
    assert!(urlencoded_contains(&body, "username", "admin"));
    assert!(urlencoded_contains(&body, "password", "AdminPassword12345"));
    assert!(urlencoded_contains(
        &body,
        "scope",
        "openid+profile+email+offline_access"
    ));
    assert!(body.contains("nonce="));
    // The client registry is retired: no client fields ride the form.
    assert!(!urlencoded_contains(&body, "client_id", "7"));
    assert!(!urlencoded_contains(&body, "client_secret", "s3cret"));
}
