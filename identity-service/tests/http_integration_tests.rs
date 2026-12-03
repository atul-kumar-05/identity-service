use std::{path::PathBuf, sync::Arc};

use axum::{
    body::Body,
    http::{header::CONTENT_TYPE, Request, StatusCode},
};
use identity_service::{
    api::build_router,
    config::{AppConfig, LogFormat},
    infrastructure::{email::LogEmailSender, keystore::LocalEncryptedKeyStore},
    state::AppState,
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

fn test_app_state() -> AppState {
    let config = Arc::new(AppConfig {
        server_addr: "127.0.0.1:0".parse().expect("addr"),
        log_format: LogFormat::Pretty,
        database_url: "postgres://identity:identity@127.0.0.1:5432/identity_db".to_string(),
        database_max_connections: 2,
        issuer_url: "https://identity.example.com".to_string(),
        default_tenant_id: Uuid::parse_str("00000000-0000-0000-0000-000000000001").expect("uuid"),
        access_token_ttl_seconds: 900,
        id_token_ttl_seconds: 900,
        refresh_token_ttl_seconds: 3600,
        auth_code_ttl_seconds: 300,
        max_failed_login_attempts: 5,
        lockout_duration_seconds: 900,
        key_encryption_key: [3u8; 32],
        key_store_dir: PathBuf::from("./data/test-keys"),
        login_ui_url: None,
        cors_allowed_origins: vec!["https://app.example.com".to_string()],
        cookie_secure: true,
        cookie_domain: None,
    });

    // connect_lazy does not open a TCP connection until a query is executed
    let db = PgPoolOptions::new()
        .max_connections(2)
        .connect_lazy(&config.database_url)
        .expect("lazy pool");

    let key_store = Arc::new(LocalEncryptedKeyStore::new(
        &config.key_store_dir,
        config.key_encryption_key,
    ));
    let email_sender = Arc::new(LogEmailSender);

    AppState::new(db, config, key_store, email_sender)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    serde_json::from_slice(&bytes).expect("valid json")
}

#[tokio::test]
async fn health_live_returns_ok() {
    let app = build_router(test_app_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health/live")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn metrics_endpoint_exposes_prometheus_text() {
    let app = build_router(test_app_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("bytes");
    let text = String::from_utf8(bytes.to_vec()).expect("utf8");
    assert!(text.contains("identity_db_pool_connections"));
}

#[tokio::test]
async fn openid_configuration_returns_compliant_discovery_document() {
    let app = build_router(test_app_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");

    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["issuer"], "https://identity.example.com");
    assert_eq!(
        body["jwks_uri"],
        "https://identity.example.com/.well-known/jwks.json"
    );
    assert_eq!(
        body["token_endpoint"],
        "https://identity.example.com/oauth2/token"
    );
    let grants = body["grant_types_supported"].as_array().expect("grants");
    assert!(grants.iter().any(|g| g == "authorization_code"));
    assert!(grants.iter().any(|g| g == "client_credentials"));
    assert!(!grants.iter().any(|g| g == "implicit"));
    assert!(!grants.iter().any(|g| g == "password"));
}

#[tokio::test]
async fn oauth_token_rejects_disallowed_grants_with_rfc6749_error() {
    for disallowed in ["implicit", "password"] {
        let app = build_router(test_app_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth2/token")
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("grant_type={disallowed}")))
                    .expect("req"),
            )
            .await
            .expect("oneshot");

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = read_json(resp).await;
        assert_eq!(body["error"], "unsupported_grant_type");
    }
}

#[tokio::test]
async fn protected_routes_reject_missing_and_malformed_bearer_tokens() {
    let protected_uris = [
        "/api/v1/users/me",
        "/api/v1/sessions",
        "/api/v1/admin/users",
        "/api/v1/admin/clients",
        "/oauth2/userinfo",
    ];

    for uri in protected_uris {
        let app = build_router(test_app_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        let body = read_json(resp).await;
        assert_eq!(body["error"]["code"], "AUTH_UNAUTHORIZED");
    }

    // Malformed JWT header
    let app = build_router(test_app_state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/users/me")
                .header("Authorization", "Bearer not-a-jwt")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
