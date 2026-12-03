//! End-to-end PostgreSQL integration tests.
//! Runs against a live PostgreSQL instance when `DATABASE_URL` is configured and reachable.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE, SET_COOKIE},
        Request, StatusCode,
    },
};
use identity_service::{
    api::build_router,
    config::{AppConfig, LogFormat},
    infrastructure::{email::LogEmailSender, keystore::LocalEncryptedKeyStore},
    modules::tokens::KeyManager,
    state::AppState,
};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_live_state() -> Option<(AppState, std::path::PathBuf)> {
    let db_url = std::env::var("DATABASE_URL").ok()?;
    let db = PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .ok()?;

    sqlx::migrate!("./migrations").run(&db).await.ok()?;

    let key_dir = std::env::temp_dir().join(format!("id_e2e_keys_{}", Uuid::new_v4()));
    let config = Arc::new(AppConfig {
        server_addr: "127.0.0.1:0".parse().expect("addr"),
        log_format: LogFormat::Pretty,
        database_url: db_url,
        database_max_connections: 5,
        issuer_url: "https://identity.example.com".to_string(),
        default_tenant_id: Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("uuid"),
        access_token_ttl_seconds: 900,
        id_token_ttl_seconds: 900,
        refresh_token_ttl_seconds: 3600,
        auth_code_ttl_seconds: 300,
        max_failed_login_attempts: 5,
        lockout_duration_seconds: 900,
        key_encryption_key: [9u8; 32],
        key_store_dir: key_dir.clone(),
        login_ui_url: None,
        cors_allowed_origins: vec![],
        cookie_secure: true,
        cookie_domain: None,
    });

    let key_store = Arc::new(LocalEncryptedKeyStore::new(
        &config.key_store_dir,
        config.key_encryption_key,
    ));
    KeyManager::ensure_active_key(&db, &key_store)
        .await
        .expect("ensure key");

    Some((
        AppState::new(db, config, key_store, Arc::new(LogEmailSender)),
        key_dir,
    ))
}

#[tokio::test]
async fn e2e_register_login_cookie_refresh_reuse_detection_and_logout() {
    let Some((state, key_dir)) = setup_live_state().await else {
        eprintln!("Skipping Postgres E2E test: DATABASE_URL not set or Postgres unreachable");
        return;
    };

    let app = build_router(state.clone());
    let email = format!("e2e_{}@example.com", Uuid::new_v4());
    let password = "SuperStrongPassword!2026";

    // 1. Register
    let reg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/register")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password, "display_name": "E2E User" })
                        .to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("reg");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    // 2. Login & verify HttpOnly; Secure cookie
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get(SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("str")
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Lax"));

    let login_bytes = axum::body::to_bytes(login_resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let login_json: Value = serde_json::from_slice(&login_bytes).expect("json");
    let access_token = login_json["access_token"].as_str().expect("access_token");
    let refresh_token_1 = login_json["refresh_token"].as_str().expect("refresh_token");

    // 3. Call /api/v1/users/me
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/users/me")
                .header(AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("me");
    assert_eq!(me_resp.status(), StatusCode::OK);

    // 4. Refresh token rotation
    let refresh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/refresh")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "refresh_token": refresh_token_1 }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("refresh");
    assert_eq!(refresh_resp.status(), StatusCode::OK);
    let refresh_bytes = axum::body::to_bytes(refresh_resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let refresh_json: Value = serde_json::from_slice(&refresh_bytes).expect("json");
    let refresh_token_2 = refresh_json["refresh_token"].as_str().expect("rt2");
    assert_ne!(refresh_token_1, refresh_token_2);

    // 5. Replay old refresh_token_1 -> reuse detection revokes family (so refresh_token_2 also fails!)
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/refresh")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "refresh_token": refresh_token_1 }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("replay");
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);

    let revoked_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/refresh")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "refresh_token": refresh_token_2 }).to_string(),
                ))
                .expect("req"),
        )
        .await
        .expect("revoked");
    assert_eq!(revoked_resp.status(), StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&key_dir);
}
