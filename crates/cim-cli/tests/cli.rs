//! End-to-end CLI smoke test: parse argv through the real clap
//! command tree, run against an in-process axum mock, and assert on
//! the persisted config. `$HOME` is redirected to a temp directory so
//! the test never touches the developer's `~/.cim`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::json;
use tokio::net::TcpListener;

type ValidTokens = Arc<Mutex<Vec<String>>>;

fn spawn_mock(valid: ValidTokens) -> SocketAddr {
    // The CLI builds (and owns) its own tokio runtime; drive the mock
    // on a dedicated runtime thread blocked on `pending()` forever, so
    // the server keeps accepting for the whole test.
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let addr = spawn_mock_async(valid).await;
                sender.send(addr).unwrap();
                std::future::pending::<()>().await;
            });
    });
    receiver.recv().unwrap()
}

async fn spawn_mock_async(valid: ValidTokens) -> SocketAddr {
    let state = valid.clone();
    let users = move |headers: HeaderMap| {
        let valid = state.clone();
        async move {
            let auth = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_default();
            if !valid.lock().iter().any(|token| auth == *token) {
                return (
                    axum::http::StatusCode::UNAUTHORIZED,
                    Json(json!({"code": "1010003", "message": "expired"})),
                )
                    .into_response();
            }
            Json(json!({
                "data": [
                    {"id": "1", "account_id": "10", "desc": "admin",
                     "email": "admin@example.com", "status": 1,
                     "created_at": "2026-01-01T00:00:00",
                     "updated_at": "2026-01-01T00:00:00"}
                ],
                "limit": 20, "offset": 0, "total": 1
            }))
            .into_response()
        }
    };

    let token = move |_body: String| async move {
        Json(json!({
            "access_token": "t1",
            "token_type": "bearer",
            "expires_in": 3600,
            "refresh_token": "r1",
        }))
    };

    let user = move |axum::extract::Path(id): axum::extract::Path<String>| async move {
        if id == "1" {
            Json(json!({
                "id": "1", "account_id": "10", "desc": "admin",
                "email": "admin@example.com", "status": 1,
                "created_at": "2026-01-01T00:00:00",
                "updated_at": "2026-01-01T00:00:00"
            }))
            .into_response()
        } else {
            axum::http::StatusCode::NOT_FOUND.into_response()
        }
    };

    let app = Router::new()
        .route("/token", post(token))
        .route("/apis/v1/users", get(users))
        .route("/apis/v1/users/{id}", get(user));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

struct TempHome {
    previous: Option<String>,
    path: PathBuf,
}

impl TempHome {
    fn new() -> Self {
        let dir = std::env::temp_dir()
            .join(format!("cim-cli-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let previous = std::env::var("HOME").ok();
        // SAFETY: tests run sequentially within this process (single
        // #[tokio::test] at a time on the same thread pool); restoring
        // in Drop keeps the leak bounded to the test body.
        std::env::set_var("HOME", &dir);
        Self {
            previous,
            path: dir,
        }
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.path.join(".cim").join("config.toml"))
            .unwrap()
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        if let Some(previous) = &self.previous {
            std::env::set_var("HOME", previous);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str]) -> anyhow::Result<()> {
    let mut argv = vec!["cim"];
    argv.extend_from_slice(args);
    let matches = cim_cli::cli().get_matches_from(argv);
    cim_cli::run(&matches)
}

#[test]
fn session_list_logout_roundtrip() {
    let valid: ValidTokens = Arc::new(Mutex::new(vec![]));
    let addr = spawn_mock(valid.clone());
    let server = format!("http://{addr}");
    let home = TempHome::new();

    assert!(run_cli(&["users", "ls", "--json"]).is_err());

    // Seed a session directly (the password grant is retired): the CLI
    // reads it back from ~/.cim/config.toml. No client pair rides the
    // config (the client registry is retired).
    let expires = chrono::Utc::now().timestamp() + 3600;
    let home_dir = home.path.join(".cim");
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::write(
        home_dir.join("config.toml"),
        format!(
            "server = \"{server}\"\n\n[session]\naccess_token = \"t1\"\n\
             refresh_token = \"r1\"\nexpires_at = {expires}\nsubject = \"admin\"\n"
        ),
    )
    .unwrap();
    let config = home.config();
    assert!(
        !config.contains("client_id = \"7\""),
        "no client pair should persist: {config}"
    );

    *valid.lock() = vec!["t1".into()];
    run_cli(&["users", "ls", "--json"])
        .expect("ls should succeed with a session");
    run_cli(&["users", "ls"]).expect("table output should succeed");
    run_cli(&["users", "get", "1"]).expect("get should succeed");

    run_cli(&["logout"]).expect("logout should succeed");
    let config = home.config();
    assert!(!config.contains("access_token"), "config: {config}");
    assert!(config.contains(&format!("server = \"{server}\"")));
    drop(home);
}
